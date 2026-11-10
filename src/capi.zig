//! The C ABI of tender, built as libtender: the same client behind flat
//! functions and plain structs, for babashka.ffi, ctypes, and anything else
//! that can call C. Every function that fails returns a negative code and
//! leaves the NFS status, when there is one, in tender_last_status.
//!
//! Return codes: 0 ok, -1 NFS error (see tender_last_status), a reply that could not be decoded, or READs that stopped
//! short of the file's end without saying so, -2 not found,
//! -3 connection lost, -4 out of memory or bad argument, -5 session lost
//! twice over, -6 no connection or no reply within timeout_ms (the next call makes a new session).
const std = @import("std");
const tender = @import("root.zig");
const Client = tender.Client;

const gpa = std.heap.c_allocator;
var threaded: std.Io.Threaded = undefined;
/// 0 not made, 1 being made, 2 ready: one Io for the whole library, made on first use.
var io_state: std.atomic.Value(u8) = .init(0);
fn io() std.Io {
    if (io_state.cmpxchgStrong(0, 1, .acq_rel, .acquire) == null) {
        threaded = std.Io.Threaded.init(gpa, .{});
        io_state.store(2, .release);
    } else while (io_state.load(.acquire) != 2) std.atomic.spinLoopHint();
    return threaded.io();
}

pub const CFh = extern struct {
    bytes: [tender.fh_size]u8,
    len: u32,

    fn from(f: tender.Fh) CFh {
        var c: CFh = .{ .bytes = undefined, .len = f.len };
        @memcpy(c.bytes[0..f.len], f.slice());
        return c;
    }
    fn to(c: *const CFh) ?tender.Fh {
        return tender.Fh.from(c.bytes[0..@min(c.len, tender.fh_size)]) catch null;
    }
};

pub const CEntry = extern struct {
    name: [*:0]u8,
    name_len: u32,
    kind: u32,
    size: u64,
    mtime_ms: i64,
    fileid: u64,
    err: u32,
    fh: CFh,
};

fn code(err: anyerror) c_int {
    return switch (err) {
        error.NotFound => -2,
        error.OutOfMemory, error.BadHandle => -4,
        error.SessionLost => -5,
        error.Timeout => -6,
        error.NfsError, error.AccessDenied, error.NotDirectory, error.StaleHandle, error.UnknownAttribute, error.ShortReply, error.UnexpectedOp, error.IncompleteRead => -1,
        else => -3, // the connection: refused, reset, closed, or a reply that was not RPC
    };
}

var hostname_buf: [std.posix.HOST_NAME_MAX]u8 = undefined;

/// owner may be NULL ("tender"); it is the compound tag and the first part of the identity, which is automatic:
/// `<owner>/<host id>/<slot>`, with a slot that no other live client of the owner on this machine holds and that a run
/// after one killed without tender_close takes back, so clients may share an owner and a restart replaces the records
/// its last run left. Its lock directory is $TENDER_LOCK_DIR, $XDG_RUNTIME_DIR/tender, $TMPDIR/tender-<uid> or
/// /tmp/tender-<uid>, the first that is set; where that cannot be used the identity is drawn per client instead.
/// timeout_ms bounds the TCP connect and every reply; 0 waits forever, and a connect as long as the OS allows.
/// keep_alive != 0 starts the lease thread. auth_sys != 0 sends AUTH_SYS with this process's uid and gid.
export fn tender_connect(host: [*:0]const u8, port: u16, owner: ?[*:0]const u8, timeout_ms: u32, keep_alive: c_int, auth_sys: c_int) ?*Client {
    return tender_connect_as(host, port, owner, null, timeout_ms, keep_alive, auth_sys);
}

/// tender_connect with a fixed EXCHANGE_ID identity, sent as it is; NULL makes the automatic one, as tender_connect
/// does. For a client that names itself, such as one TV that keeps a name of its own. Two live clients with one fixed
/// identity end each other's sessions. A new function rather than a seventh argument, so that bindings of
/// tender_connect keep working.
export fn tender_connect_as(host: [*:0]const u8, port: u16, owner: ?[*:0]const u8, identity: ?[*:0]const u8, timeout_ms: u32, keep_alive: c_int, auth_sys: c_int) ?*Client {
    const opts: tender.Options = .{
        .owner = if (owner) |o| std.mem.span(o) else "tender",
        .identity = if (identity) |i| .{ .fixed = std.mem.span(i) } else .auto,
        .timeout_ms = timeout_ms,
        .auth = if (auth_sys != 0) tender.Auth.current(&hostname_buf) else .none,
    };
    const c = Client.connect(io(), gpa, std.mem.span(host), port, opts) catch |e| {
        connect_error = @errorName(e);
        return null;
    };
    if (keep_alive != 0) c.startKeepAlive() catch {};
    return c;
}

/// The identity the client sends in EXCHANGE_ID, NUL-terminated, valid until tender_close: `<owner>/<host id>/<slot>`
/// when automatic, `<owner>/<16 hex digits>` when it had to be drawn, or the fixed one.
export fn tender_identity(c: *Client) [*:0]const u8 {
    return c.identity_buf[0..c.identity_len :0].ptr;
}

var connect_error: [:0]const u8 = "";

/// Why the last tender_connect in this process returned NULL: a Zig error name such as ConnectionRefused,
/// Timeout (no connection or no answer within timeout_ms), ConnectionLost (closed during the handshake) or ParseFailed
/// (a host that is not a numeric IPv4 or IPv6 address: there is no name lookup).
/// "" when none has failed.
export fn tender_connect_error() [*:0]const u8 {
    return connect_error.ptr;
}

export fn tender_close(c: *Client) void {
    c.close();
}

export fn tender_root(c: *Client, out: *CFh) c_int {
    const fh = c.root() catch |e| return code(e);
    out.* = CFh.from(fh);
    return 0;
}

/// base NULL means the export's root.
export fn tender_lookup(c: *Client, base: ?*const CFh, path: [*:0]const u8, out: *CFh) c_int {
    const b: ?tender.Fh = if (base) |p| (p.to() orelse return -4) else null;
    const fh = c.lookup(b, std.mem.span(path)) catch |e| return code(e);
    out.* = CFh.from(fh);
    return 0;
}

/// Fills out with the kind, size, mtime (ms since the epoch) and fileid of fh; kind as in tender.h.
export fn tender_stat(c: *Client, fh: *const CFh, out: *CEntry) c_int {
    const f = fh.to() orelse return -4;
    const a = c.getattr(f, null) catch |e| return code(e);
    out.* = .{ .name = @constCast(""), .name_len = 0, .kind = @intFromEnum(a.kind), .size = a.size, .mtime_ms = a.mtime_ms, .fileid = a.fileid, .err = 0, .fh = fh.* };
    return 0;
}

/// *out gets an array of *count entries, freed with tender_free_entries.
export fn tender_listdir(c: *Client, dir: *const CFh, out: *?[*]CEntry, count: *u32) c_int {
    const d = dir.to() orelse return -4;
    const entries = c.listDir(gpa, d) catch |e| return code(e);
    defer Client.freeEntries(gpa, entries);
    const arr = gpa.alloc(CEntry, entries.len) catch return -4;
    var made: usize = 0;
    errdefer tender_free_entries(arr.ptr, @intCast(made));
    for (entries, 0..) |e, i| {
        const z = gpa.allocSentinel(u8, e.name.len, 0) catch {
            tender_free_entries(arr.ptr, @intCast(made));
            return -4;
        };
        @memcpy(z, e.name);
        arr[i] = .{ .name = z, .name_len = @intCast(e.name.len), .kind = @intFromEnum(e.attrs.kind), .size = e.attrs.size, .mtime_ms = e.attrs.mtime_ms, .fileid = e.attrs.fileid, .err = e.attrs.rdattr_error, .fh = CFh.from(e.attrs.fh) };
        made += 1;
    }
    out.* = arr.ptr;
    count.* = @intCast(entries.len);
    return 0;
}

/// Lists several directories with every READDIR in flight at once. For each dirs[i], out[i] gets its entries
/// and counts[i] their number, with codes[i] 0; a directory that could not be listed gets NULL, 0 and its code.
/// Returns 0 when every directory was listed, else the first non-zero code. A call that fails as a whole puts its code
/// in every codes[i] and returns it, so a caller that reads only the codes never takes an unlisted directory for an
/// empty one: -6 for no connection or no reply within timeout_ms, -3 for a connection lost again or not made at all,
/// -5 for a session lost again, -1 for a new session the server refused or a reply that matched no request, -4 for no
/// memory. Free each out[i] with tender_free_entries.
export fn tender_listmany(c: *Client, dirs: [*]const CFh, n: u32, out: [*]?[*]CEntry, counts: [*]u32, codes: [*]c_int) c_int {
    for (0..n) |i| {
        out[i] = null;
        counts[i] = 0;
        codes[i] = 0;
    }
    const fhs = gpa.alloc(tender.Fh, n) catch return failEvery(codes, n, -4);
    defer gpa.free(fhs);
    for (0..n) |i| fhs[i] = dirs[i].to() orelse return failEvery(codes, n, -4);
    const lists = gpa.alloc([]tender.Entry, n) catch return failEvery(codes, n, -4);
    defer gpa.free(lists);
    const errs = gpa.alloc(?anyerror, n) catch return failEvery(codes, n, -4);
    defer gpa.free(errs);
    // A batch that failed as a whole comes back as every directory's error in errs; only OutOfMemory is returned, and
    // then every lists[i] is empty, so there is nothing to free.
    c.listManyWithErrors(gpa, fhs, lists, errs) catch |e| return failEvery(codes, n, code(e));
    var first: c_int = 0;
    for (0..n) |i| {
        const entries = lists[i];
        defer Client.freeEntries(gpa, entries);
        if (errs[i]) |e| {
            codes[i] = code(e);
            if (first == 0) first = codes[i];
            continue;
        }
        const arr = gpa.alloc(CEntry, entries.len) catch {
            codes[i] = -4;
            if (first == 0) first = -4;
            continue;
        };
        var made: usize = 0;
        for (entries, 0..) |e, k| {
            const z = gpa.allocSentinel(u8, e.name.len, 0) catch break;
            @memcpy(z, e.name);
            arr[k] = .{ .name = z, .name_len = @intCast(e.name.len), .kind = @intFromEnum(e.attrs.kind), .size = e.attrs.size, .mtime_ms = e.attrs.mtime_ms, .fileid = e.attrs.fileid, .err = e.attrs.rdattr_error, .fh = CFh.from(e.attrs.fh) };
            made += 1;
        }
        if (made != entries.len) {
            tender_free_entries(arr.ptr, @intCast(made));
            codes[i] = -4;
            if (first == 0) first = -4;
            continue;
        }
        out[i] = arr.ptr;
        counts[i] = @intCast(entries.len);
    }
    return first;
}

/// Puts rc in every codes[i] and returns it, for a tender_listmany that gave up before listing anything: codes[i] 0
/// means listed, and none of these directories was.
fn failEvery(codes: [*]c_int, n: u32, rc: c_int) c_int {
    for (0..n) |i| codes[i] = rc;
    return rc;
}

export fn tender_free_entries(entries: ?[*]CEntry, count: u32) void {
    const arr = (entries orelse return)[0..count];
    for (arr) |e| gpa.free(e.name[0..e.name_len :0]);
    gpa.free(arr);
}

export fn tender_entry_name(entries: [*]const CEntry, i: u32) [*:0]const u8 {
    return entries[i].name;
}
export fn tender_entry_kind(entries: [*]const CEntry, i: u32) u32 {
    return entries[i].kind;
}
export fn tender_entry_size(entries: [*]const CEntry, i: u32) u64 {
    return entries[i].size;
}
export fn tender_entry_mtime_ms(entries: [*]const CEntry, i: u32) i64 {
    return entries[i].mtime_ms;
}
export fn tender_entry_fileid(entries: [*]const CEntry, i: u32) u64 {
    return entries[i].fileid;
}
export fn tender_entry_error(entries: [*]const CEntry, i: u32) u32 {
    return entries[i].err;
}
export fn tender_entry_fh(entries: [*]const CEntry, i: u32, out: *CFh) void {
    out.* = entries[i].fh;
}

/// The whole file name in dir, to the end the server reports. size_hint < 0 means unknown; either way it only plans the
/// READs, and *len is the file's length as read. *out is freed with tender_free.
export fn tender_read(c: *Client, dir: *const CFh, name: [*:0]const u8, size_hint: i64, out: *?[*]u8, len: *u64) c_int {
    const d = dir.to() orelse return -4;
    const size: ?u64 = if (size_hint < 0) null else @intCast(size_hint);
    const bytes = c.readFile(gpa, d, std.mem.span(name), size) catch |e| return code(e);
    out.* = bytes.ptr;
    len.* = bytes.len;
    return 0;
}

/// The whole file at path below the root. *out is freed with tender_free.
export fn tender_read_path(c: *Client, path: [*:0]const u8, out: *?[*]u8, len: *u64) c_int {
    const bytes = c.readPath(gpa, std.mem.span(path)) catch |e| return code(e);
    out.* = bytes.ptr;
    len.* = bytes.len;
    return 0;
}

/// Up to len bytes of fh at offset in one READ; *eof set when that reached the end. Fewer bytes without *eof (one READ
/// carries at most chunk and what the granted reply holds, and a server may return less): ask again from offset plus
/// *out_len. *out is freed with tender_free.
export fn tender_read_range(c: *Client, fh: *const CFh, offset: u64, len: u32, out: *?[*]u8, out_len: *u64, eof: *c_int) c_int {
    const f = fh.to() orelse return -4;
    var at_end = false;
    const bytes = c.readRange(gpa, f, offset, len, &at_end) catch |e| return code(e);
    out.* = bytes.ptr;
    out_len.* = bytes.len;
    eof.* = @intFromBool(at_end);
    return 0;
}

export fn tender_free(p: ?[*]u8, len: u64) void {
    gpa.free((p orelse return)[0..@intCast(len)]);
}

export fn tender_last_status(c: *Client) u32 {
    return c.last_status;
}
export fn tender_status_name(status: u32) [*:0]const u8 {
    return switch (status) {
        inline 0, 1, 2, 5, 13, 17, 20, 21, 22, 28, 30, 63, 70, 10001, 10003, 10004, 10005, 10006, 10008, 10011, 10013, 10021, 10022, 10025, 10033, 10036, 10037, 10052, 10053, 10078 => |s| comptime (tender.statusName(s) ++ ""),
        else => "nfs error",
    };
}
export fn tender_slots(c: *Client) u32 {
    return c.slots;
}
export fn tender_max_response(c: *Client) u32 {
    return c.max_response;
}
export fn tender_lease(c: *Client) u32 {
    return c.lease;
}
export fn tender_version() [*:0]const u8 {
    return tender.version;
}

test "a listmany that fails as a whole puts its code in every codes[i]" {
    // A client whose connection was given up, against a port nobody listens on any more: the batch cannot make the
    // new session it needs, which fails every directory with -3.
    const t_io = std.testing.io;
    const any = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var server = try any.listen(t_io, .{});
    const addr = server.socket.address;
    server.deinit(t_io);
    var seqids: [1]u32 = .{0};
    const c = try std.testing.allocator.create(Client);
    defer std.testing.allocator.destroy(c);
    c.* = .{ .io = t_io, .gpa = std.testing.allocator, .opts = .{ .slots = 1 }, .addr = addr, .host = &.{}, .xid = 1, .seqids = &seqids, .dead = true };

    var dirs: [3]CFh = undefined;
    for (&dirs) |*d| d.* = CFh.from(try tender.Fh.from("d"));
    var out: [3]?[*]CEntry = undefined;
    var counts: [3]u32 = undefined;
    var codes: [3]c_int = undefined;
    try std.testing.expectEqual(@as(c_int, -3), tender_listmany(c, &dirs, dirs.len, &out, &counts, &codes));
    for (out, counts, codes) |o, n, rc| {
        try std.testing.expect(o == null);
        try std.testing.expectEqual(@as(u32, 0), n);
        try std.testing.expectEqual(@as(c_int, -3), rc);
    }
}
