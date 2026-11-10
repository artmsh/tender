//! An NFSv4.1/4.2 client for programs that read: one TCP connection, one
//! session, as many compounds in flight as the session has slots. It lists
//! directories with READDIR and reads files with READ carrying the anonymous
//! stateid, so it never OPENs, never locks and never writes. Grown from the
//! clients written for glance (Zig) and vitrine (Babashka) against barge.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const xdr = @import("xdr.zig");

pub const fh_size = 128; // NFS4_FHSIZE
/// NFS4_OPAQUE_LIMIT (RFC 8881 §2.4): the most an opaque such as EXCHANGE_ID's co_ownerid may hold.
pub const opaque_limit = 1024;

/// A filehandle: up to 128 opaque bytes that name a file or directory on the server.
pub const Fh = struct {
    bytes: [fh_size]u8 = undefined,
    len: u8 = 0,

    pub fn slice(f: *const Fh) []const u8 {
        return f.bytes[0..f.len];
    }
    pub fn from(b: []const u8) !Fh {
        if (b.len > fh_size) return error.BadHandle;
        var f: Fh = .{ .len = @intCast(b.len) };
        @memcpy(f.bytes[0..b.len], b);
        return f;
    }
    pub fn eql(a: *const Fh, b: *const Fh) bool {
        return std.mem.eql(u8, a.slice(), b.slice());
    }
};

/// The operations this client sends, by their RFC 8881 §16.2 numbers.
pub const Op = enum(u32) {
    access = 3,
    getattr = 9,
    getfh = 10,
    lookup = 15,
    putfh = 22,
    putrootfh = 24,
    read = 25,
    readdir = 26,
    exchange_id = 42,
    create_session = 43,
    destroy_session = 44,
    sequence = 53,
    destroy_clientid = 57,
    reclaim_complete = 58,
    _,
};

/// Attribute numbers, RFC 8881 §5.6 to §5.8.
pub const Attr = struct {
    pub const supported_attrs = 0;
    pub const kind = 1;
    pub const change = 3;
    pub const size = 4;
    pub const lease_time = 10;
    pub const rdattr_error = 11;
    pub const filehandle = 19;
    pub const fileid = 20;
    pub const mode = 33;
    pub const numlinks = 35;
    pub const time_access = 47;
    pub const time_metadata = 52;
    pub const time_modify = 53;
};

pub const Kind = enum(u32) {
    unknown = 0,
    reg = 1,
    dir = 2,
    blk = 3,
    chr = 4,
    lnk = 5,
    sock = 6,
    fifo = 7,
    attrdir = 8,
    named_attr = 9,
    _,
};

/// The attributes this client knows how to decode. Absent ones stay at their zero value.
pub const Attrs = struct {
    kind: Kind = .unknown,
    change: u64 = 0,
    size: u64 = 0,
    lease_time: u32 = 0,
    rdattr_error: u32 = 0,
    fh: Fh = .{},
    fileid: u64 = 0,
    mode: u32 = 0,
    numlinks: u32 = 0,
    atime_ms: i64 = 0,
    ctime_ms: i64 = 0,
    mtime_ms: i64 = 0,
};

/// One directory entry as READDIR described it.
pub const Entry = struct {
    name: []u8,
    cookie: u64,
    attrs: Attrs,

    pub fn kind(e: *const Entry) Kind {
        return e.attrs.kind;
    }
    pub fn size(e: *const Entry) u64 {
        return e.attrs.size;
    }
};

/// What a READ of one file came to.
pub const ReadResult = struct {
    bytes: ?[]u8 = null,
    err: ?anyerror = null,
};

pub const Auth = union(enum) {
    none,
    sys: Sys,

    pub const Sys = struct { uid: u32, gid: u32, machine: []const u8 };

    /// AUTH_SYS with the calling process's uid, gid and host name. Needs libc.
    pub fn current(machine_buf: *[std.posix.HOST_NAME_MAX]u8) Auth {
        if (!builtin.link_libc) return .none;
        const machine = std.posix.gethostname(machine_buf) catch "localhost";
        return .{ .sys = .{ .uid = @intCast(std.c.getuid()), .gid = @intCast(std.c.getgid()), .machine = machine } };
    }
};

/// What a client tells the server it is: the co_ownerid of EXCHANGE_ID. RFC 8881 §18.35 makes it the client's
/// identity, and a second EXCHANGE_ID with the same one and a new verifier is that client restarting (§18.35.4 case 5),
/// on which the server ends the earlier session. An identity therefore has to be unique among the clients that are
/// alive, or they end each other's sessions with NFS4ERR_BADSESSION, and is best stable across a restart, or every
/// process that ends without close (killed, crashed) leaves its client record on the server until the lease runs out
/// and the next run cannot take it over; barge before c3bdaf4 keeps 8 records and refuses the ninth client with
/// NFS4ERR_RESOURCE.
pub const Identity = union(enum) {
    /// `<owner>/<host id>/<slot>`, both stable and unique among live clients: the default. The host id is 16 hex digits
    /// kept in the file `host-id` of the lock directory (Options.lock_dir), written once with a random value, so that
    /// machines whose host names collide, such as two TVs, still differ. The slot is the lowest n for which the Client
    /// takes an exclusive lock (flock) on `<owner>.<n>.lock` there, held until close, across reconnects. The operating
    /// system drops a dead process's locks, so a program run again takes back the same slots in the same order and its
    /// EXCHANGE_IDs replace the records its last run left, while two live clients of one owner on one machine never
    /// hold one slot. Where that cannot be done (no usable directory, no locks, no environment without libc, all 1024
    /// slots taken) the identity is drawn instead and the log (Options.log) says why.
    auto,
    /// `<owner>/<16 hex digits drawn when the Client connects>`: unique without any file, never sent again, so a
    /// process that ends without close leaves its record to expire with the lease.
    drawn,
    /// Sent as it is, up to opaque_limit bytes, for a client that names itself, such as one TV that keeps a name across
    /// reboots. Two live clients with one fixed identity end each other's sessions, so it must name one client.
    fixed: []const u8,
};

pub const Options = struct {
    /// A name for the client: the tag on every compound, sent as it is, which the server shows in its log, and the
    /// first part of an automatic or drawn identity. Clients may share it, in one process, in several, or on several
    /// machines: the rest of the identity tells them apart.
    owner: []const u8 = "tender",
    /// The EXCHANGE_ID identity; see Identity. An automatic one (the default) falls back to a drawn one when it cannot be had.
    identity: Identity = .auto,
    /// Where an automatic identity keeps its host id and slot locks, made with mode 0700 if absent. null takes the
    /// first of these that is set: $TENDER_LOCK_DIR, $XDG_RUNTIME_DIR/tender, $TMPDIR/tender-<uid>, and otherwise
    /// /tmp/tender-<uid>. A directory that is set but cannot be used gives a drawn identity rather than the next one, so
    /// that every process with the same environment looks in the same place; so does one that others may write to,
    /// which would let them take or share a slot. A runtime directory rather than one in the home: the identity only
    /// has to outlive a process within one boot, and records from before a reboot expire with their lease. Without
    /// libc the environment cannot be read, and a program that does not link it passes lock_dir (from
    /// std.process.Init's environ_map, say) to have an automatic identity. Read only by connect.
    lock_dir: ?[]const u8 = null,
    auth: Auth = .none,
    /// 1 for NFSv4.1, 2 for NFSv4.2. Nothing this client sends differs between them.
    minor: u32 = 2,
    /// Slots asked for; the server may grant fewer.
    slots: u32 = 64,
    /// Bytes per READ, and the reply size asked for: chunk plus 4 KiB of headers. A READ asks for less when the server
    /// grants a smaller reply, because the reply could not carry more.
    chunk: u32 = 1 << 20,
    /// A TCP connect or a reply that does not come within this many milliseconds fails with Timeout and gives up the
    /// connection; 0 waits forever for a reply, and as long as the OS allows for a connect. The connect is bounded by
    /// running it as a concurrent task of the Io, so with an Io that cannot run one it too waits as long as the OS allows.
    timeout_ms: u32 = 10_000,
    /// Send RECLAIM_COMPLETE after CREATE_SESSION. A client that never OPENs or LOCKs does not owe one (§18.51), and some servers write a record to disk when they get it.
    /// A server that keeps such a record per client identity (barge#6) keeps one for every drawn identity ever sent and
    /// one for every slot an automatic identity has used, none of which will come back to reclaim anything: leave this
    /// off unless the server demands it.
    reclaim_complete: bool = false,
    /// Print one line per session event to stderr.
    log: bool = false,
};

/// How many identities this process has drawn without a random source, so that two Clients made in one clock tick
/// still differ. u32: 32-bit ARM has no 64-bit atomics, and two draws only need different counts, so wrapping is fine.
var fallback_draws: std.atomic.Value(u32) = .init(0);

/// 64 bits for a Client's identity that no other Client, in this process or elsewhere, should draw. They come from the
/// operating system through the Io: arc4random on macOS, the getrandom syscall on Linux, with or without libc, armv7
/// included. Where it has none to give, such as an Io without entropy or a Linux kernel older than getrandom (3.17), they
/// come from both clocks, a count of draws and `salt`, mixed. A cancelation that arrives during the draw is returned, not
/// taken for a missing source, so that the connect it belongs to stops.
fn identitySuffix(io: Io, salt: usize) error{Canceled}!u64 {
    var suffix: u64 = undefined;
    io.randomSecure(std.mem.asBytes(&suffix)) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.EntropyUnavailable => {
            const parts: [4]u64 = .{
                @bitCast(@as(i64, @truncate(Io.Clock.Timestamp.now(io, .real).raw.toNanoseconds()))),
                @bitCast(@as(i64, @truncate(Io.Clock.Timestamp.now(io, .awake).raw.toNanoseconds()))),
                fallback_draws.fetchAdd(1, .monotonic),
                salt,
            };
            suffix = std.hash.Wyhash.hash(0, std.mem.asBytes(&parts));
        },
    };
    return suffix;
}

/// The longest identity tender makes, drawn or automatic: 128 bytes, the most a co_ownerid may be for barge before
/// f767d48, which refuses a longer one with NFS4ERR_RESOURCE. The owner in it is there for a person reading the server's
/// state and the rest is what makes it unique, so the owner is cut short rather than the connect refused.
const identity_limit = 128;

/// A drawn co_ownerid: `<owner>/<suffix in 16 hex digits>`, the owner cut short where the whole would pass
/// identity_limit. The cut may split a UTF-8 sequence; co_ownerid is opaque, and the tag keeps the owner whole.
fn formatIdentity(buf: []u8, owner: []const u8, suffix: u64) []u8 {
    const tail = "/".len + 16;
    const name = owner[0..@min(owner.len, identity_limit - tail)];
    return std.fmt.bufPrint(buf, "{s}/{x:0>16}", .{ name, suffix }) catch unreachable;
}

/// How many slots an automatic identity tries before it gives up and draws one: more clients of one owner than a
/// machine runs at once, and few enough that the slot needs at most 4 digits.
const slot_limit = 1024;

/// The longest owner an automatic identity keeps: identity_limit less "/", the 16 hex digits of the host id, "/" and
/// the 4 digits of the highest slot. The cut is the same for every slot and the lock files are named after what is
/// left, so two owners alike in their first 106 bytes share one set of slots and never send one identity.
const auto_owner_limit = identity_limit - ("/".len + 16 + "/".len + 4);

fn autoOwner(owner: []const u8) []const u8 {
    return owner[0..@min(owner.len, auto_owner_limit)];
}

/// An automatic co_ownerid: `<owner>/<host id in 16 hex digits>/<slot>`, the owner already cut by autoOwner.
fn formatAutoIdentity(buf: []u8, owner_part: []const u8, host_id: u64, slot: u16) []u8 {
    std.debug.assert(owner_part.len <= auto_owner_limit and slot < slot_limit);
    return std.fmt.bufPrint(buf, "{s}/{x:0>16}/{d}", .{ owner_part, host_id, slot }) catch unreachable;
}

const lock_name_max = 2 * auto_owner_limit + ".1023.lock".len;

/// The lock file of one slot: `<owner>.<slot>.lock`, the owner as it is when it is a plain file name (letters,
/// digits, `-`, `_` and `.`) and in hex otherwise, at most 222 bytes. Owners whose names coincide here, such as `61`
/// and `a` in hex, only share one set of slots, which keeps them apart all the same.
fn lockName(buf: *[lock_name_max]u8, owner_part: []const u8, slot: u16) []u8 {
    const plain = owner_part.len > 0 and for (owner_part) |ch| {
        if (!(std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_' or ch == '.')) break false;
    } else true;
    if (plain) return std.fmt.bufPrint(buf, "{s}.{d}.lock", .{ owner_part, slot }) catch unreachable;
    return std.fmt.bufPrint(buf, "{x}.{d}.lock", .{ owner_part, slot }) catch unreachable;
}

/// A variable of the environment, null when it is unset or empty. Reading the environment needs libc: a library has
/// no other way to it, since Zig hands it to main only.
fn getenv(comptime name: [:0]const u8) ?[]const u8 {
    if (!builtin.link_libc) unreachable;
    const value = std.mem.span(std.c.getenv(name) orelse return null);
    return if (value.len == 0) null else value;
}

/// The effective uid, for a lock directory in a /tmp that other users share; null where there is none to be had.
fn userId() ?u32 {
    if (builtin.os.tag == .windows) return null;
    if (builtin.link_libc) return @intCast(std.c.geteuid());
    if (builtin.os.tag == .linux) return std.os.linux.geteuid();
    return null;
}

/// Where Options.lock_dir and the environment put the lock directory, and which of them did, for the log.
const LockDir = struct { path: []const u8, from: []const u8 };

/// The lock directory: `explicit` if given, else the first of $TENDER_LOCK_DIR, $XDG_RUNTIME_DIR/tender and
/// $TMPDIR/tender-<uid> that is set, else /tmp/tender-<uid>; a path that has to be put together is written into buf.
fn lockDir(buf: []u8, explicit: ?[]const u8) error{ EnvironmentUnreadable, NameTooLong }!LockDir {
    if (explicit) |path| return .{ .path = path, .from = "Options.lock_dir" };
    if (!builtin.link_libc) return error.EnvironmentUnreadable;
    if (getenv("TENDER_LOCK_DIR")) |path| return .{ .path = path, .from = "TENDER_LOCK_DIR" };
    if (getenv("XDG_RUNTIME_DIR")) |run| {
        const path = std.fmt.bufPrint(buf, "{s}/tender", .{std.mem.trimEnd(u8, run, "/")}) catch return error.NameTooLong;
        return .{ .path = path, .from = "XDG_RUNTIME_DIR" };
    }
    const tmp = getenv("TMPDIR");
    const base = std.mem.trimEnd(u8, tmp orelse "/tmp", "/");
    const path = if (userId()) |uid|
        std.fmt.bufPrint(buf, "{s}/tender-{d}", .{ base, uid }) catch return error.NameTooLong
    else
        std.fmt.bufPrint(buf, "{s}/tender", .{base}) catch return error.NameTooLong;
    return .{ .path = path, .from = if (tmp != null) "TMPDIR" else "/tmp" };
}

/// The host id in `dir`, written there first if it is not: 64 bits from identitySuffix's source.
fn hostId(io: Io, dir: Io.Dir) !u64 {
    if (readHostId(io, dir)) |id| return id else |err| if (err != error.FileNotFound) return err;
    return publishHostId(io, dir, try identitySuffix(io, @intFromPtr(&dir)));
}

/// The host id in the file `host-id`: exactly 16 hex digits, a newline aside. Anything else is refused rather than
/// replaced, because live clients may be using the one that is there.
fn readHostId(io: Io, dir: Io.Dir) !u64 {
    var buf: [64]u8 = undefined;
    const text = std.mem.trim(u8, try dir.readFile(io, "host-id", &buf), " \t\r\n");
    if (text.len != 16) return error.MalformedHostId;
    for (text) |ch| if (!std.ascii.isHex(ch)) return error.MalformedHostId;
    return std.fmt.parseInt(u64, text, 16) catch unreachable;
}

/// Makes `id` the host id unless another process got there first, and returns the one that is in place. The file is
/// written under a name of its own and then linked to `host-id`, which fails if the name is taken, so a reader never
/// sees half a file and of two processes that race, the second reads the first's. A rename that does not replace
/// stands in for the link on a file system without hard links.
fn publishHostId(io: Io, dir: Io.Dir, id: u64) !u64 {
    var name_buf: ["host-id..tmp".len + 16]u8 = undefined;
    const tmp = std.fmt.bufPrint(&name_buf, "host-id.{x:0>16}.tmp", .{id}) catch unreachable;
    var text: [17]u8 = undefined;
    _ = std.fmt.bufPrint(&text, "{x:0>16}\n", .{id}) catch unreachable;
    try dir.writeFile(io, .{ .sub_path = tmp, .data = &text, .flags = .{ .exclusive = true, .permissions = .fromMode(0o600) } });
    defer dir.deleteFile(io, tmp) catch {};
    dir.hardLink(tmp, dir, "host-id", io, .{}) catch |err| switch (err) {
        error.PathAlreadyExists => return readHostId(io, dir),
        error.Canceled => return error.Canceled,
        else => dir.renamePreserve(tmp, dir, "host-id", io) catch |e| switch (e) {
            error.PathAlreadyExists => return readHostId(io, dir),
            else => return e,
        },
    };
    return id;
}

/// The lowest slot of `owner_part` whose lock file this Client can lock, opened and locked. Each try opens the file
/// anew, and flock belongs to the open file, not the process, so a second Client in this process is refused the
/// slots the first holds just as another process would be. Files are never removed: a file unlinked while another
/// process has it open would let two processes lock two files under one name.
fn takeSlot(io: Io, dir: Io.Dir, owner_part: []const u8) !struct { file: Io.File, slot: u16 } {
    var name_buf: [lock_name_max]u8 = undefined;
    for (0..slot_limit) |n| {
        const slot: u16 = @intCast(n);
        const file = try openLockFile(io, dir, lockName(&name_buf, owner_part, slot));
        const locked = file.tryLock(io, .exclusive) catch |err| {
            file.close(io);
            return err;
        };
        if (locked) return .{ .file = file, .slot = slot };
        file.close(io);
    }
    return error.NoFreeSlot;
}

/// A lock file, made if absent. macOS (APFS) now and then answers an open that creates a file with ENOENT while other
/// processes create and remove names in the same directory, which is what several clients starting at once in a new
/// lock directory do: 16 of 1,600 such opens failed in a C reproduction, and none of 2,400 with a second try. A few
/// tries stand between that and a drawn identity; a directory that is really gone fails every one.
fn openLockFile(io: Io, dir: Io.Dir, name: []const u8) !Io.File {
    var tries: u8 = 0;
    while (true) {
        return dir.createFile(io, name, .{ .truncate = false, .permissions = .fromMode(0o600) }) catch |err| {
            tries += 1;
            if (err == error.FileNotFound and tries < 8) continue;
            return err;
        };
    }
}

/// The identity connect settles on, written into the buffer it was given, and for an automatic one the open lock
/// file that holds its slot, or the reason it was drawn instead.
const Chosen = struct {
    identity: []const u8,
    lock: ?Io.File = null,
    slot: u16 = 0,
    dir: ?LockDir = null,
    fallback: ?anyerror = null,
};

/// Makes the identity of `want` into `buf` (opaque_limit + 1 bytes, for the NUL the C ABI reads). An automatic one
/// that cannot be had is drawn, with the reason in `fallback`; only a cancelation fails the call.
fn chooseIdentity(io: Io, buf: []u8, path_buf: []u8, owner: []const u8, want: Identity, lock_dir: ?[]const u8) error{Canceled}!Chosen {
    switch (want) {
        .fixed => |fixed| {
            const n = @min(fixed.len, opaque_limit);
            @memcpy(buf[0..n], fixed[0..n]);
            return .{ .identity = buf[0..n] };
        },
        .drawn => return .{ .identity = formatIdentity(buf, owner, try identitySuffix(io, @intFromPtr(buf.ptr))) },
        .auto => {
            const where = lockDir(path_buf, lock_dir) catch |err| {
                return .{ .identity = formatIdentity(buf, owner, try identitySuffix(io, @intFromPtr(buf.ptr))), .fallback = err };
            };
            const owner_part = autoOwner(owner);
            const held = holdSlot(io, where.path, owner_part) catch |err| {
                if (err == error.Canceled) return error.Canceled;
                return .{ .identity = formatIdentity(buf, owner, try identitySuffix(io, @intFromPtr(buf.ptr))), .dir = where, .fallback = err };
            };
            return .{ .identity = formatAutoIdentity(buf, owner_part, held.host_id, held.slot), .lock = held.file, .slot = held.slot, .dir = where };
        },
    }
}

/// Opens the lock directory, making it with mode 0700 if absent, and takes the host id and a slot in it. A directory
/// that others may write to is refused: they could take every slot, or remove a lock file and let two clients lock
/// one name.
fn holdSlot(io: Io, path: []const u8, owner_part: []const u8) !struct { file: Io.File, host_id: u64, slot: u16 } {
    var dir = try Io.Dir.cwd().createDirPathOpen(io, path, .{ .permissions = .fromMode(0o700) });
    defer dir.close(io);
    if ((try dir.stat(io)).permissions.toMode() & 0o022 != 0) return error.WritableByOthers;
    const host_id = try hostId(io, dir);
    const taken = try takeSlot(io, dir, owner_part);
    return .{ .file = taken.file, .host_id = host_id, .slot = taken.slot };
}

pub const Error = error{
    ShortReply,
    /// READ replies that stopped short of the file's end without saying so: one returned no bytes and no eof.
    IncompleteRead,
    UnexpectedOp,
    NfsError,
    NotFound,
    AccessDenied,
    NotDirectory,
    StaleHandle,
    SessionLost,
    RpcRejected,
    Fragmented,
    BadHandle,
    UnknownAttribute,
    ConnectionLost,
    Timeout,
} || std.mem.Allocator.Error;

pub fn statusName(status: u32) []const u8 {
    return switch (status) {
        0 => "ok",
        1 => "perm",
        2 => "noent",
        5 => "io",
        13 => "access",
        17 => "exist",
        20 => "notdir",
        21 => "isdir",
        22 => "inval",
        28 => "nospc",
        30 => "rofs",
        63 => "nametoolong",
        70 => "stale",
        10001 => "badhandle",
        10003 => "bad_cookie",
        10004 => "notsupp",
        10005 => "toosmall",
        10006 => "serverfault",
        10008 => "badtype",
        10011 => "expired",
        10013 => "grace",
        10021 => "minor_vers_mismatch",
        10022 => "stale_clientid",
        10025 => "bad_stateid",
        10033 => "no_grace",
        10036 => "req_too_big",
        10037 => "rep_too_big",
        10052 => "badsession",
        10053 => "badslot",
        10078 => "deadsession",
        else => "nfs error",
    };
}

pub const Client = struct {
    io: Io,
    gpa: std.mem.Allocator,
    opts: Options,
    addr: Io.net.IpAddress,
    host: []u8,
    /// Our copy of opts.owner, the compound tag: a caller may free theirs after connect (babashka.ffi does).
    owner: []u8 = &.{},
    /// The EXCHANGE_ID co_ownerid (see Identity), made in connect and kept for the life of the Client, with a NUL after
    /// it for the C ABI. The verifier changes with every open, so a reopen is this client restarting and replaces its
    /// own dead session (RFC 8881 §18.35.4 case 5); no other live client has an automatic or drawn identity to end it with.
    identity_buf: [opaque_limit + 1]u8 = undefined,
    identity_len: u16 = 0,
    /// The lock file of an automatic identity's slot, open and locked from connect to close, across reconnects, so that
    /// no other client takes the slot while this one may still send its identity.
    slot_lock: ?Io.File = null,
    /// Whether `stream` holds an open socket, so a connection is never closed twice.
    stream_open: bool = false,
    /// How many times this connection has died, and whether the last death was a timeout: a reply, or a connect, that
    /// never came. A caller that queued on the mutex while a timeout was running out fails at once instead of waiting
    /// its own timeout: six requests against a server that stopped answering all fail together after one wait, not one
    /// after another.
    deaths: std.atomic.Value(u32) = .init(0), // u32: 32-bit ARM has no 64-bit atomics; only inequality matters, so wrapping is fine
    died_of_timeout: bool = false,
    stream: Io.net.Stream = undefined,
    reader: Io.net.Stream.Reader = undefined,
    writer: Io.net.Stream.Writer = undefined,
    rbuf: [64 * 1024]u8 = undefined,
    wbuf: [64 * 1024]u8 = undefined,
    clientid: u64 = 0,
    session: [16]u8 = undefined,
    /// The next sequence number of each slot (§2.10.6.1); slot k carries one compound at a time.
    seqids: []u32 = &.{},
    slots: u32 = 1,
    max_request: u32 = 0,
    max_response: u32 = 0,
    /// The server's lease_time attribute, in seconds; any SEQUENCE renews it.
    lease: u32 = 90,
    xid: u32,
    mutex: Io.Mutex = .init,
    /// The NFS status of the last operation that failed, for callers that want the number.
    last_status: u32 = 0,
    dead: bool = false,
    keep_alive: ?std.Thread = null,
    stop: std.atomic.Value(bool) = .init(false),

    /// The anonymous stateid (§8.2.3): a READ that carries it holds no open and asks for none.
    const anonymous: [16]u8 = @splat(0);
    const header_room: u32 = 4096;

    /// The bytes a reply may carry beyond its headers: the granted reply size less 4 KiB. A grant of 8 KiB or less
    /// gets half of it instead, so that a server granting 4 KiB or less is asked for something rather than for an
    /// underflowed 4 GiB, which panics in a safe build; never 0, which would ask for nothing forever.
    fn replyRoom(c: *const Client) u32 {
        const room = if (c.max_response > 2 * header_room) c.max_response - header_room else c.max_response / 2;
        return @max(1, room);
    }

    /// Bytes per READ: `chunk`, or less when the granted reply size leaves less room. A server caps a READ at what its
    /// reply can carry (barge does) or refuses the reply (NFS4ERR_REP_TOO_BIG), so asking for more than the grant buys
    /// only a short read and a second round trip. Never 0, also with a chunk of 0.
    fn readCount(c: *const Client) u32 {
        return @max(1, @min(c.opts.chunk, c.replyRoom()));
    }

    /// Connect and make a session: EXCHANGE_ID, CREATE_SESSION, and a GETATTR of the root for lease_time. A session lost
    /// during this handshake is not tried again: no other live client has an automatic or drawn identity, and a fixed
    /// one is the caller's to keep unique, so only the server can have dropped it, and a caller is better told so than
    /// made to wait a second handshake.
    pub fn connect(io: Io, gpa: std.mem.Allocator, host: []const u8, port: u16, opts: Options) !*Client {
        const c = try gpa.create(Client);
        errdefer gpa.destroy(c);
        c.* = .{
            .io = io,
            .gpa = gpa,
            .opts = opts,
            .addr = try Io.net.IpAddress.resolve(io, host, port),
            .host = try gpa.dupe(u8, host),
            .owner = try gpa.dupe(u8, opts.owner),
            .xid = @truncate(@as(u64, @bitCast(Io.Clock.Timestamp.now(io, .real).raw.toMilliseconds())) *% 2654435761),
        };
        errdefer gpa.free(c.host);
        errdefer gpa.free(c.owner);
        c.opts.owner = c.owner;
        var path_buf: [Io.Dir.max_path_bytes]u8 = undefined;
        const chosen = try chooseIdentity(io, &c.identity_buf, &path_buf, c.owner, opts.identity, opts.lock_dir);
        c.identity_len = @intCast(chosen.identity.len);
        c.identity_buf[c.identity_len] = 0;
        c.slot_lock = chosen.lock;
        errdefer c.releaseSlot();
        // The caller's copies may be freed, as the owner's may; lock_dir is read only here.
        if (opts.identity == .fixed) c.opts.identity = .{ .fixed = c.identity() };
        c.opts.lock_dir = null;
        if (chosen.fallback) |err| {
            if (chosen.dir) |d|
                c.log("identity {s}, drawn: the lock directory {s} (from {s}) cannot be used: {s}", .{ c.identity(), d.path, d.from, @errorName(err) })
            else
                c.log("identity {s}, drawn: no lock directory: {s}{s}", .{ c.identity(), @errorName(err), if (err == error.EnvironmentUnreadable) " (no libc to read it with; pass Options.lock_dir)" else "" });
        } else if (chosen.lock != null) c.log("identity {s}: slot {d} in {s} (from {s})", .{ c.identity(), chosen.slot, chosen.dir.?.path, chosen.dir.?.from });
        c.seqids = try gpa.alloc(u32, opts.slots);
        errdefer gpa.free(c.seqids);
        try c.open();
        return c;
    }

    /// The co_ownerid this Client sends in EXCHANGE_ID: `<owner>/<host id>/<slot>` when automatic, `<owner>/<16 hex
    /// digits>` when drawn, or the fixed identity it was given.
    pub fn identity(c: *const Client) []const u8 {
        return c.identity_buf[0..c.identity_len];
    }

    /// Gives the slot of an automatic identity up: unlocked, then closed, so that it is free even if a fork shares the file.
    fn releaseSlot(c: *Client) void {
        const file = c.slot_lock orelse return;
        file.unlock(c.io);
        file.close(c.io);
        c.slot_lock = null;
    }

    fn log(c: *Client, comptime fmt: []const u8, args: anytype) void {
        if (c.opts.log) std.debug.print("tender: " ++ fmt ++ "\n", args);
    }

    fn open(c: *Client) !void {
        const io = c.io;
        const gpa = c.gpa;
        c.stream = try c.dial();
        c.stream_open = true;
        errdefer {
            c.stream.close(io);
            c.stream_open = false;
        }
        c.reader = c.stream.reader(io, &c.rbuf);
        c.writer = c.stream.writer(io, &c.wbuf);
        @memset(c.seqids, 0);
        c.dead = false;
        if (c.opts.timeout_ms > 0) c.setTimeout(c.opts.timeout_ms);

        // EXCHANGE_ID: who we are. The identity is this Client's for its life and the verifier is new on every open, so
        // after a lost connection the server sees this client restarting and lets its old session go (§18.35.4 case 5).
        var req = try c.begin(null);
        try req.op(.exchange_id);
        try req.w.hyper(@bitCast(@as(i64, @truncate(Io.Clock.Timestamp.now(io, .real).raw.toNanoseconds()))));
        try req.w.bytes(c.identity());
        try req.w.word(0); // flags
        try req.w.word(0); // SP4_NONE
        try req.w.word(0); // no implementation id
        try c.send(&req);
        var rep = try c.receive(gpa);
        defer gpa.free(rep.buf);
        try rep.next(c, .exchange_id);
        c.clientid = try rep.r.hyper();
        // From here the server keeps a client record for this identity. A handshake that fails past this point gives it
        // back, as close does, while the connection still answers: a drawn identity is never sent again, and an
        // automatic one only when its slot is next taken, so its record would otherwise hold one of the server's places
        // (barge before c3bdaf4 has 8) until then or until the lease ran out. After a timeout or a lost connection the
        // connection is dead and there is nobody to tell.
        var session_made = false;
        errdefer if (!c.dead) c.goodbye(session_made);
        const sequence = try rep.r.word();

        // CREATE_SESSION: the channel. What we ask for and what we get can differ; the reply says.
        const channel = c.opts.chunk + header_room;
        req = try c.begin(null);
        try req.op(.create_session);
        try req.w.hyper(c.clientid);
        try req.w.word(sequence);
        try req.w.word(0); // no back channel, so no delegations are offered
        for (0..2) |_| { // fore and back channel: headerpad, maxrequest, maxresponse, maxresponse_cached, maxops, maxrequests, no rdma
            try req.w.word(0);
            try req.w.word(channel);
            try req.w.word(channel);
            try req.w.word(header_room);
            try req.w.word(256);
            try req.w.word(c.opts.slots);
            try req.w.word(0);
        }
        try req.w.word(0x40000000); // callback program, unused
        try req.w.word(1); // one callback security flavour
        try req.w.word(0); // AUTH_NONE
        try req.w.bytes("");
        try c.send(&req);
        var rep2 = try c.receive(gpa);
        defer gpa.free(rep2.buf);
        try rep2.next(c, .create_session);
        @memcpy(&c.session, try rep2.r.fixed(16));
        session_made = true;
        _ = try rep2.r.word(); // sequence
        _ = try rep2.r.word(); // flags
        _ = try rep2.r.word(); // fore channel: headerpad
        c.max_request = try rep2.r.word();
        c.max_response = try rep2.r.word();
        _ = try rep2.r.word(); // maxresponse_cached
        _ = try rep2.r.word(); // maxops
        c.slots = @min(try rep2.r.word(), c.opts.slots);

        if (c.opts.reclaim_complete) {
            req = try c.begin(0);
            try req.op(.reclaim_complete);
            try req.w.word(0);
            try c.send(&req);
            var rep3 = try c.receive(gpa);
            defer gpa.free(rep3.buf);
            try rep3.next(c, .sequence);
            try rep3.skipSequence();
            try rep3.next(c, .reclaim_complete);
        }

        // The lease we have to keep, from the root's attributes.
        req = try c.begin(0);
        try req.op(.putrootfh);
        try req.op(.getattr);
        try writeBitmap(&req.w, &.{Attr.lease_time});
        try c.send(&req);
        var rep4 = try c.receive(gpa);
        defer gpa.free(rep4.buf);
        try rep4.next(c, .sequence);
        try rep4.skipSequence();
        try rep4.next(c, .putrootfh);
        try rep4.next(c, .getattr);
        const a = try readAttrs(&rep4.r);
        if (a.lease_time > 0) c.lease = a.lease_time;
        c.log("session with {s}:{d} as {s}, {d} slots, {d}-byte replies, {d} s lease", .{ c.host, c.addr.getPort(), c.identity(), c.slots, c.max_response, c.lease });
    }

    /// The TCP connect, given up after timeout_ms with error.Timeout. A connect that ran out of time, by timeout_ms or
    /// by the OS's own connect timeout when that comes first, counts as a death by timeout, so that callers queued on
    /// the mutex behind a reopen fail at once instead of each waiting out its own connect.
    fn dial(c: *Client) !Io.net.Stream {
        const t0 = Io.Clock.Timestamp.now(c.io, .awake);
        return c.connectWithin() catch |err| {
            if (err == error.Timeout) {
                const waited = t0.durationTo(Io.Clock.Timestamp.now(c.io, .awake)).raw.toMilliseconds();
                c.log("no connection to {s}:{d} in {d} ms", .{ c.host, c.addr.getPort(), waited });
                c.died_of_timeout = true;
                _ = c.deaths.fetchAdd(1, .release);
            }
            return err;
        };
    }

    /// The TCP connect, bounded by timeout_ms. A host that drops packets would otherwise hold the caller for the OS's
    /// own connect timeout, 75 s on macOS, and the socket's receive timeout is no help because it is set after the
    /// connect. Zig 0.17's threaded Io panics on a connect with a timeout option, so the connect runs as a task of its
    /// own while this thread waits for it until the deadline, then cancels it: the Io interrupts the connect with a
    /// signal and closes the socket. With 0, or an Io that cannot run a task concurrently, the connect waits as long as
    /// the OS allows.
    fn connectWithin(c: *Client) !Io.net.Stream {
        const io = c.io;
        if (c.opts.timeout_ms == 0) return connectTcp(c.addr, io, null);
        const limit: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(c.opts.timeout_ms), .clock = .awake } };
        // A deadline rather than a duration: Event.waitTimeout passes its argument to every futex wait, so a
        // duration would start over after a spurious wakeup.
        const deadline = limit.toDeadline(io);
        var done: Io.Event = .unset;
        var attempt = io.concurrent(connectTcp, .{ c.addr, io, &done }) catch return connectTcp(c.addr, io, null);
        done.waitTimeout(io, deadline) catch |e| {
            // The connect may have finished between the deadline and the cancel; that socket is closed unused, so
            // that a connect reported as timed out never leaves one open.
            if (attempt.cancel(io)) |late| late.close(io) else |_| {}
            return e;
        };
        return attempt.await(io);
    }

    /// One TCP connect, which sets `done` when it has finished, however it finished.
    fn connectTcp(addr: Io.net.IpAddress, io: Io, done: ?*Io.Event) Io.net.IpAddress.ConnectError!Io.net.Stream {
        defer if (done) |d| d.set(io);
        return addr.connect(io, .{ .mode = .stream, .protocol = .tcp });
    }

    fn setTimeout(c: *Client, ms: u32) void {
        const tv: std.posix.timeval = .{ .sec = @intCast(ms / 1000), .usec = @intCast((ms % 1000) * 1000) };
        const fd = c.stream.socket.handle;
        std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch {};
        std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, std.mem.asBytes(&tv)) catch {};
    }

    /// The server no longer knows the session, or the connection is gone: make a new one. Handles stay valid; they name files, not sessions.
    fn reopen(c: *Client) !void {
        c.log("session lost, making a new one", .{});
        if (c.stream_open) c.stream.close(c.io);
        c.stream_open = false;
        c.dead = true;
        try c.open();
    }

    /// DESTROY_SESSION, DESTROY_CLIENTID, close: leave no lease for the server to wait out. Then gives up the slot of an
    /// automatic identity, once the keep-alive thread, which may reconnect, has stopped. Frees the client.
    pub fn close(c: *Client) void {
        c.stop.store(true, .release);
        c.mutex.lockUncancelable(c.io);
        if (!c.dead) c.goodbye(true);
        if (c.stream_open) c.stream.close(c.io);
        c.stream_open = false;
        c.dead = true;
        c.mutex.unlock(c.io);
        if (c.keep_alive) |t| t.join();
        c.releaseSlot();
        c.gpa.free(c.seqids);
        c.gpa.free(c.host);
        c.gpa.free(c.owner);
        c.gpa.destroy(c);
    }

    /// DESTROY_SESSION when there is a session, then DESTROY_CLIENTID, each answer read and dropped: nothing is left
    /// to do about a goodbye the server refuses.
    fn goodbye(c: *Client, session: bool) void {
        var req: Request = undefined;
        var rep: Reply = undefined;
        if (session) {
            req = c.begin(null) catch return;
            req.op(.destroy_session) catch return;
            req.w.fixed(&c.session) catch return;
            c.send(&req) catch return;
            rep = c.receive(c.gpa) catch return;
            c.gpa.free(rep.buf);
        }
        req = c.begin(null) catch return;
        req.op(.destroy_clientid) catch return;
        req.w.hyper(c.clientid) catch return;
        c.send(&req) catch return;
        rep = c.receive(c.gpa) catch return;
        c.gpa.free(rep.buf);
    }

    /// A thread that sends one SEQUENCE every half lease, so an idle client stays one the server knows (§8.3). Stopped by close.
    pub fn startKeepAlive(c: *Client) !void {
        if (c.keep_alive != null) return;
        c.keep_alive = try std.Thread.spawn(.{}, keepAlive, .{c});
    }

    fn keepAlive(c: *Client) void {
        while (!c.stop.load(.acquire)) {
            const half: u32 = @max(1, c.lease / 2);
            var waited: u32 = 0;
            while (waited < half and !c.stop.load(.acquire)) : (waited += 1) {
                Io.sleep(c.io, .fromSeconds(1), .awake) catch return;
            }
            if (c.stop.load(.acquire)) return;
            c.mutex.lockUncancelable(c.io);
            defer c.mutex.unlock(c.io);
            c.renew() catch |err| switch (err) {
                error.OutOfMemory => return,
                else => c.reopen() catch return,
            };
        }
    }

    fn renew(c: *Client) !void {
        var req = try c.begin(0);
        try c.send(&req);
        var rep = try c.receive(c.gpa);
        defer c.gpa.free(rep.buf);
        try rep.next(c, .sequence);
    }

    // ----- one compound: build it, send it, read the reply -----

    pub const Request = struct {
        w: xdr.Writer,
        xid: u32,
        slot: ?u32,
        count: u32 = 0,
        count_at: usize,

        pub fn op(req: *Request, code: Op) !void {
            req.count += 1;
            try req.w.word(@intFromEnum(code));
        }
        pub fn deinit(req: *Request) void {
            req.w.deinit();
        }
    };

    fn writeCredential(c: *Client, w: *xdr.Writer) !void {
        switch (c.opts.auth) {
            .none => {
                try w.word(0);
                try w.word(0);
            },
            .sys => |s| {
                var body: xdr.Writer = .{ .gpa = c.gpa };
                defer body.deinit();
                try body.word(@truncate(@as(u64, @bitCast(@divTrunc(Io.Clock.Timestamp.now(c.io, .real).raw.toMilliseconds(), 1000)))));
                try body.bytes(s.machine);
                try body.word(s.uid);
                try body.word(s.gid);
                try body.word(0); // no supplementary gids
                try w.word(1); // AUTH_SYS
                try w.bytes(body.list.items);
            },
        }
        try w.word(0); // verifier AUTH_NONE
        try w.word(0);
    }

    /// The RPC call header and the COMPOUND header. With a slot, the first operation is SEQUENCE on it; without (the session operations), there is none.
    pub fn begin(c: *Client, slot: ?u32) !Request {
        c.xid +%= 1;
        var req: Request = .{ .w = .{ .gpa = c.gpa }, .xid = c.xid, .slot = slot, .count_at = 0 };
        errdefer req.deinit();
        const w = &req.w;
        try w.word(0); // record mark, patched in send
        try w.word(req.xid);
        try w.word(0); // CALL
        try w.word(2); // RPC version
        try w.word(100003); // NFS
        try w.word(4); // version
        try w.word(1); // COMPOUND
        try c.writeCredential(w);
        try w.bytes(c.opts.owner); // the compound's tag
        try w.word(c.opts.minor);
        req.count_at = w.list.items.len;
        try w.word(0); // operation count, patched in send
        if (slot) |s| {
            try req.op(.sequence);
            try w.fixed(&c.session);
            try w.word(c.seqids[s] + 1);
            try w.word(s);
            try w.word(c.slots - 1);
            try w.word(0); // cachethis
        }
        return req;
    }

    /// Patch the two counts and write the record: one fragment with the last-fragment bit (RFC 5531 §11).
    pub fn send(c: *Client, req: *Request) !void {
        defer req.deinit();
        req.w.patch(req.count_at, req.count);
        req.w.patch(0, 0x80000000 | @as(u32, @intCast(req.w.list.items.len - 4)));
        c.writer.interface.writeAll(req.w.list.items) catch return error.ConnectionLost;
        c.writer.interface.flush() catch return error.ConnectionLost;
        if (req.slot) |s| c.seqids[s] += 1;
    }

    pub const Reply = struct {
        buf: []u8,
        r: xdr.Reader,
        xid: u32,
        status: u32,
        count: u32,

        /// The next result must be `expected` and must have succeeded.
        pub fn next(rep: *Reply, c: *Client, expected: Op) Error!void {
            const code = try rep.r.word();
            const st = try rep.r.word();
            if (code != @intFromEnum(expected)) return error.UnexpectedOp;
            if (st != 0) {
                c.last_status = st;
                return switch (st) {
                    2 => error.NotFound,
                    13 => error.AccessDenied,
                    20 => error.NotDirectory,
                    70, 10001 => error.StaleHandle,
                    // BADSESSION, BADSLOT, DEADSESSION, EXPIRED, STALE_CLIENTID: the caller makes a new session and asks again.
                    10052, 10053, 10078, 10011, 10022 => error.SessionLost,
                    else => error.NfsError,
                };
            }
        }
        pub fn skipSequence(rep: *Reply) !void {
            _ = try rep.r.fixed(16); // session
            _ = try rep.r.fixed(20); // sequenceid, slotid, highest, target highest, status flags
        }
    };

    /// Takes the client's mutex for one call. A caller that queued while another call's timeout ran out gets that
    /// timeout too, at once: the server is not answering, and a second wait in line would tell nobody anything new.
    /// A caller that arrives after the death tries a new session.
    fn enter(c: *Client) !void {
        const seen = c.deaths.load(.acquire);
        c.mutex.lockUncancelable(c.io);
        if (c.dead and c.died_of_timeout and c.deaths.load(.acquire) != seen) {
            c.mutex.unlock(c.io);
            return error.Timeout;
        }
    }

    /// A read that failed. The socket's receive timeout comes back from the threaded Io as an unexpected EAGAIN, so it is recognised by the clock: a read that failed after the timeout had run is error.Timeout, which no call retries, because the server is there and not answering and a second wait would only double the first. Anything else is the connection gone, retried once on a new session. Either way this connection is finished.
    fn readFailed(c: *Client, e: anyerror, since: Io.Clock.Timestamp) anyerror {
        c.dead = true;
        const waited = since.durationTo(Io.Clock.Timestamp.now(c.io, .awake)).raw.toMilliseconds();
        var timed_out = c.opts.timeout_ms > 0 and waited + 100 >= @as(i64, c.opts.timeout_ms);
        if (c.reader.err) |under| if (under == error.ConnectionTimedOut) {
            timed_out = true;
        };
        c.died_of_timeout = timed_out;
        _ = c.deaths.fetchAdd(1, .release);
        return if (timed_out) error.Timeout else switch (e) {
            error.OutOfMemory => e,
            else => error.ConnectionLost,
        };
    }

    /// One record off the connection, its RPC header checked. With several in flight they come back in the server's order; `xid` says whose.
    pub fn receive(c: *Client, gpa: std.mem.Allocator) !Reply {
        const rd = &c.reader.interface;
        const since = Io.Clock.Timestamp.now(c.io, .awake);
        var mark_bytes: [4]u8 = undefined;
        rd.readSliceAll(&mark_bytes) catch |e| return c.readFailed(e, since);
        const mark = std.mem.readInt(u32, &mark_bytes, .big);
        // Either way the record is left unread on the socket, so the next read would start inside it: the connection
        // is finished, and the next call makes a new one.
        if (mark & 0x80000000 == 0) {
            c.dead = true;
            return error.Fragmented;
        }
        const len = mark & 0x7fffffff;
        const buf = gpa.alloc(u8, len) catch |err| {
            c.dead = true;
            return err;
        };
        errdefer gpa.free(buf);
        rd.readSliceAll(buf) catch |e| return c.readFailed(e, since);
        var rep: Reply = .{ .buf = buf, .r = .{ .data = buf }, .xid = 0, .status = 0, .count = 0 };
        rep.xid = try rep.r.word();
        if (try rep.r.word() != 1) return error.RpcRejected; // REPLY
        if (try rep.r.word() != 0) return error.RpcRejected; // MSG_ACCEPTED
        _ = try rep.r.word(); // verifier flavour
        _ = try rep.r.bytes(); // verifier body
        if (try rep.r.word() != 0) return error.RpcRejected; // SUCCESS
        rep.status = try rep.r.word();
        _ = try rep.r.bytes(); // tag
        rep.count = try rep.r.word();
        return rep;
    }

    // ----- attributes -----

    fn writeBitmap(w: *xdr.Writer, bits: []const u32) !void {
        var words: [2]u32 = .{ 0, 0 };
        for (bits) |b| words[b / 32] |= @as(u32, 1) << @intCast(b % 32);
        const n: u32 = if (words[1] != 0) 2 else 1;
        try w.word(n);
        for (words[0..n]) |wd| try w.word(wd);
    }

    /// A fattr4: the bitmap says which attributes follow, in number order.
    pub fn readAttrs(r: *xdr.Reader) !Attrs {
        const n = try r.word();
        var words: [4]u32 = .{ 0, 0, 0, 0 };
        for (0..n) |k| {
            const wd = try r.word();
            if (k < 4) words[k] = wd;
        }
        var a: Attrs = .{};
        var vals: xdr.Reader = .{ .data = try r.bytes() };
        var i: u32 = 0;
        while (i < @as(u32, @min(n, 4)) * 32) : (i += 1) {
            if (words[i / 32] & (@as(u32, 1) << @intCast(i % 32)) == 0) continue;
            switch (i) {
                Attr.supported_attrs => {
                    const m = try vals.word();
                    _ = try vals.fixed(m * 4);
                },
                Attr.kind => a.kind = @enumFromInt(try vals.word()),
                Attr.change => a.change = try vals.hyper(),
                Attr.size => a.size = try vals.hyper(),
                Attr.lease_time => a.lease_time = try vals.word(),
                Attr.rdattr_error => a.rdattr_error = try vals.word(),
                Attr.filehandle => a.fh = try Fh.from(try vals.bytes()),
                Attr.fileid => a.fileid = try vals.hyper(),
                Attr.mode => a.mode = try vals.word(),
                Attr.numlinks => a.numlinks = try vals.word(),
                Attr.time_access => a.atime_ms = try readTime(&vals),
                Attr.time_metadata => a.ctime_ms = try readTime(&vals),
                Attr.time_modify => a.mtime_ms = try readTime(&vals),
                else => return error.UnknownAttribute,
            }
        }
        return a;
    }

    fn readTime(r: *xdr.Reader) !i64 {
        const seconds: i64 = @bitCast(try r.hyper());
        const nanos: i64 = try r.word();
        return seconds * 1000 + @divTrunc(nanos, 1_000_000);
    }

    // ----- what a reading program asks -----

    /// The export's root handle.
    pub fn root(c: *Client) !Fh {
        return c.lookup(null, "");
    }

    /// PUTROOTFH or PUTFH base, a LOOKUP per path component, GETFH, in one compound.
    pub fn lookup(c: *Client, base: ?Fh, path: []const u8) !Fh {
        try c.enter();
        defer c.mutex.unlock(c.io);
        var attempt: u32 = 0;
        while (true) : (attempt += 1) {
            if (c.dead) try c.reopen(); // the last call timed out or lost the connection
            return c.lookupOnce(base, path) catch |err| switch (err) {
                error.SessionLost, error.ConnectionLost => if (attempt == 0) {
                    try c.reopen();
                    continue;
                } else err,
                else => err,
            };
        }
    }

    fn lookupOnce(c: *Client, base: ?Fh, path: []const u8) !Fh {
        var req = try c.begin(0);
        if (base) |b| {
            try req.op(.putfh);
            try req.w.bytes(b.slice());
        } else try req.op(.putrootfh);
        var parts: u32 = 0;
        var it = std.mem.splitScalar(u8, path, '/');
        while (it.next()) |part| if (part.len > 0) {
            try req.op(.lookup);
            try req.w.bytes(part);
            parts += 1;
        };
        try req.op(.getfh);
        try c.send(&req);
        var rep = try c.receive(c.gpa);
        defer c.gpa.free(rep.buf);
        try rep.next(c, .sequence);
        try rep.skipSequence();
        try rep.next(c, if (base != null) .putfh else .putrootfh);
        for (0..parts) |_| try rep.next(c, .lookup);
        try rep.next(c, .getfh);
        return Fh.from(try rep.r.bytes());
    }

    pub const all_attrs: []const u32 = &.{ Attr.kind, Attr.change, Attr.size, Attr.fileid, Attr.mode, Attr.numlinks, Attr.time_access, Attr.time_metadata, Attr.time_modify };

    /// GETATTR of fh for the given attribute numbers (all_attrs by default).
    pub fn getattr(c: *Client, fh: Fh, which: ?[]const u32) !Attrs {
        try c.enter();
        defer c.mutex.unlock(c.io);
        var attempt: u32 = 0;
        while (true) : (attempt += 1) {
            if (c.dead) try c.reopen(); // the last call timed out or lost the connection
            return c.getattrOnce(fh, which orelse all_attrs) catch |err| switch (err) {
                error.SessionLost, error.ConnectionLost => if (attempt == 0) {
                    try c.reopen();
                    continue;
                } else err,
                else => err,
            };
        }
    }

    fn getattrOnce(c: *Client, fh: Fh, which: []const u32) !Attrs {
        var req = try c.begin(0);
        try req.op(.putfh);
        try req.w.bytes(fh.slice());
        try req.op(.getattr);
        try writeBitmap(&req.w, which);
        try c.send(&req);
        var rep = try c.receive(c.gpa);
        defer c.gpa.free(rep.buf);
        try rep.next(c, .sequence);
        try rep.skipSequence();
        try rep.next(c, .putfh);
        try rep.next(c, .getattr);
        return readAttrs(&rep.r);
    }

    pub const dir_attrs: []const u32 = &.{ Attr.kind, Attr.size, Attr.rdattr_error, Attr.filehandle, Attr.fileid, Attr.time_modify };

    /// Every entry of one directory. As many READDIRs as it takes, each asking for a reply as large as the session allows.
    pub fn listDir(c: *Client, gpa: std.mem.Allocator, dir: Fh) ![]Entry {
        var out: [1][]Entry = undefined;
        try c.listMany(gpa, &.{dir}, &out);
        return out[0];
    }

    pub fn freeEntries(gpa: std.mem.Allocator, entries: []Entry) void {
        for (entries) |e| gpa.free(e.name);
        gpa.free(entries);
    }

    const ListJob = struct {
        c: *Client,
        gpa: std.mem.Allocator,
        dirs: []const Fh,
        lists: []std.ArrayList(Entry),
        errs: []?anyerror,
        pieces: std.ArrayList(ListPiece) = .empty,
        const ListPiece = struct { dir: usize, cookie: u64, verifier: [8]u8 };

        fn reset(j: *ListJob) !void {
            for (j.lists) |*l| {
                for (l.items) |e| j.gpa.free(e.name);
                l.clearRetainingCapacity();
            }
            @memset(j.errs, null);
            j.pieces.clearRetainingCapacity();
            for (j.dirs, 0..) |_, i| try j.pieces.append(j.gpa, .{ .dir = i, .cookie = 0, .verifier = @splat(0) });
        }
        fn count(j: *ListJob) usize {
            return j.pieces.items.len;
        }
        fn build(j: *ListJob, i: usize, req: *Request) !void {
            const p = j.pieces.items[i];
            const maxcount = j.c.replyRoom();
            try req.op(.putfh);
            try req.w.bytes(j.dirs[p.dir].slice());
            try req.op(.readdir);
            try req.w.hyper(p.cookie);
            try req.w.fixed(&p.verifier);
            try req.w.word(maxcount);
            try req.w.word(maxcount);
            try writeBitmap(&req.w, dir_attrs);
        }
        fn take(j: *ListJob, i: usize, rep: *Reply) !void {
            const p = j.pieces.items[i];
            const c = j.c;
            try rep.next(c, .sequence);
            try rep.skipSequence();
            try rep.next(c, .putfh);
            try rep.next(c, .readdir);
            var verifier: [8]u8 = undefined;
            @memcpy(&verifier, try rep.r.fixed(8));
            var last_cookie: u64 = p.cookie;
            var any = false;
            while (try rep.r.word() == 1) {
                any = true;
                last_cookie = try rep.r.hyper();
                const name = try rep.r.bytes();
                const attrs = try readAttrs(&rep.r);
                try j.lists[p.dir].append(j.gpa, .{ .name = try j.gpa.dupe(u8, name), .cookie = last_cookie, .attrs = attrs });
            }
            const eof = (try rep.r.word()) == 1;
            if (!eof and any) try j.pieces.append(j.gpa, .{ .dir = p.dir, .cookie = last_cookie, .verifier = verifier });
        }
        fn failed(j: *ListJob, i: usize, err: anyerror) void {
            j.errs[j.pieces.items[i].dir] = err;
        }
        /// Every READDIR is sent: a directory's next one is planned only from the reply before it.
        fn needless(j: *ListJob, i: usize) bool {
            _ = j;
            _ = i;
            return false;
        }
    };

    /// Lists several directories with every READDIR in flight at once, as many as there are slots. out[i] gets dirs[i]'s entries; a directory that could not be listed gets an empty list, and the first such error is returned after the rest are done. When the batch fails as a whole (no reply within timeout_ms, the connection or the session lost again on the new session), every directory has failed with that error. Whatever it returns, out is written, and the caller owns and frees every out[i].
    pub fn listMany(c: *Client, gpa: std.mem.Allocator, dirs: []const Fh, out: [][]Entry) !void {
        const errs = gpa.alloc(?anyerror, dirs.len) catch {
            for (out) |*o| o.* = &.{};
            return error.OutOfMemory;
        };
        defer gpa.free(errs);
        try c.listManyWithErrors(gpa, dirs, out, errs);
        for (errs) |e| if (e) |x| return x;
    }

    /// listMany with each directory's outcome in errs[i]: null when it was listed, else its error, with out[i] empty even when some of its entries had arrived, because a partial listing must not pass for the whole directory. A batch that fails as a whole (no reply within timeout_ms, the connection or the session lost again on the new session, a caller queued behind another call's timeout) is a failure of every directory in it: every errs[i] gets that error, every out[i] is empty, and the call returns normally, so a caller that reads only errs never takes an unlisted directory for an empty one. The one error returned is OutOfMemory, and out and errs are written the same way then, every errs[i] OutOfMemory. The caller owns and frees every out[i], whatever happens.
    pub fn listManyWithErrors(c: *Client, gpa: std.mem.Allocator, dirs: []const Fh, out: [][]Entry, errs: []?anyerror) error{OutOfMemory}!void {
        std.debug.assert(dirs.len == out.len and dirs.len == errs.len);
        c.listManyBatch(gpa, dirs, out, errs) catch |err| {
            // An empty slice owns no memory, so this cannot fail, and freeing it later is a no-op.
            for (out, errs) |*o, *e| {
                o.* = &.{};
                e.* = err;
            }
            if (err == error.OutOfMemory) return error.OutOfMemory;
        };
    }

    /// The batch behind listManyWithErrors. When it fails it has freed every entry it read, and out may hold slices it
    /// had already moved there and then freed: listManyWithErrors overwrites every out[i] then, and no other caller may
    /// read out after a failure.
    fn listManyBatch(c: *Client, gpa: std.mem.Allocator, dirs: []const Fh, out: [][]Entry, errs: []?anyerror) !void {
        try c.enter();
        defer c.mutex.unlock(c.io);
        var job: ListJob = .{ .c = c, .gpa = gpa, .dirs = dirs, .lists = try gpa.alloc(std.ArrayList(Entry), dirs.len), .errs = errs };
        defer gpa.free(job.lists);
        defer job.pieces.deinit(gpa);
        @memset(job.lists, .empty);
        @memset(errs, null);
        errdefer for (job.lists) |*l| {
            for (l.items) |e| gpa.free(e.name);
            l.deinit(gpa);
        };
        try c.runBatch(gpa, ListJob, &job);
        var made: usize = 0;
        errdefer for (out[0..made]) |o| freeEntries(gpa, o);
        for (job.lists, errs, 0..) |*l, e, i| {
            if (e != null) { // entries from an earlier READDIR, or from the start of the reply that failed, are not the directory
                for (l.items) |x| gpa.free(x.name);
                l.clearAndFree(gpa);
            }
            out[i] = try l.toOwnedSlice(gpa);
            made += 1;
        }
    }

    /// What a whole-file read knows of one file so far. The size the caller passed is a hint: it plans the first READs
    /// and sizes the buffer, and nothing else. The file is the bytes from 0 to the end a READ reports, and it is done
    /// when every one of them has arrived. Replies land in any order and may be short, past the end, or beyond the hint
    /// (RFC 8881 §18.22), so nothing here assumes a READ returned what it asked for. It touches no network: ReadJob
    /// feeds it replies, and so do the tests.
    const FileRead = struct {
        /// The allocation; only the ranges in `covered` hold bytes of the file.
        buf: []u8 = &.{},
        /// The ranges that have arrived, sorted and merged.
        covered: std.ArrayList(Range) = .empty,
        /// The lowest end any READ reported eof at. A READ wholly past the end reports eof at its own offset, which is
        /// higher, so the lowest is the file's end, and a reply that comes later never moves it out.
        eof: ?u64 = null,
        /// The end of the furthest READ asked for. A reply that reaches it without eof means the file is longer than planned.
        frontier: u64 = 0,

        const Range = struct { start: u64, end: u64 };
        /// A READ to send: `count` bytes at `offset`.
        const Want = struct { offset: u64, count: u32 };

        /// Records that a READ of `count` bytes at `offset` is going out.
        fn ask(f: *FileRead, offset: u64, count: u32) Want {
            f.frontier = @max(f.frontier, offset + count);
            return .{ .offset = offset, .count = count };
        }

        /// One READ reply: `data` from `offset`, for a READ that asked for `asked` bytes, and its eof flag. Returns the
        /// READ still to send, if any: the rest of a short read, or the next `step` bytes of a file that turned out
        /// longer than planned. `hint` sizes the buffer when the first bytes land, so a file whose hint was right is
        /// copied into place once and never moved.
        fn land(f: *FileRead, gpa: std.mem.Allocator, hint: u64, offset: u64, asked: u32, reply: []const u8, reply_eof: bool, step: u32) !?Want {
            if (f.eof) |e| if (offset >= e) return null; // wholly past the end: it can neither add bytes nor move the end
            // More than was asked breaks §18.22, and may be another READ's bytes: only what was asked is kept, the rest
            // is asked for like any byte not yet seen, and an eof that came with it is not believed.
            const data = reply[0..@min(reply.len, asked)];
            const eof = reply_eof and data.len == reply.len;
            const end = offset + data.len;
            if (eof) f.eof = @min(end, f.eof orelse end);
            const limit = f.eof orelse std.math.maxInt(u64);
            const keep = @min(end, limit);
            if (keep > offset) {
                try f.reserve(gpa, hint, keep);
                @memcpy(f.buf[@intCast(offset)..@intCast(keep)], data[0..@intCast(keep - offset)]);
                try f.cover(gpa, offset, keep);
            }
            if (eof or end >= limit) return null;
            // Neither bytes nor eof: the same READ would get the same answer, so the file fails rather than loops, as
            // the Linux client fails a short read that made no progress.
            if (data.len == 0) return error.IncompleteRead;
            if (data.len < asked) return f.ask(end, @intCast(@min(offset + asked, limit) - end));
            if (end >= f.frontier) return f.ask(end, step);
            return null;
        }

        /// Makes the buffer hold at least `end` bytes: the hint's worth when the first bytes land, then doubling, so a
        /// file whose hint was right is copied into place once, and one that grew well past its hint is not copied
        /// again for every READ. The hint's worth is never more than an end a READ has already reported, and is skipped
        /// when this machine cannot address it or the allocator will not give it: a stale hint far above the file's
        /// size must not fail the file, or on 32-bit ARM, where a hint of 4 GiB does not fit in usize, the whole batch.
        fn reserve(f: *FileRead, gpa: std.mem.Allocator, hint: u64, end: u64) !void {
            if (end <= f.buf.len) return;
            if (f.buf.len == 0) {
                const planned = @max(end, @min(hint, f.eof orelse hint));
                if (std.math.cast(usize, planned)) |n| {
                    if (gpa.alloc(u8, n)) |b| {
                        f.buf = b;
                        return;
                    } else |_| {}
                }
            }
            const want = @max(end, @min(2 * @as(u64, f.buf.len), std.math.maxInt(usize)));
            f.buf = try gpa.realloc(f.buf, std.math.cast(usize, want) orelse return error.OutOfMemory);
        }

        /// Adds [start, end) to the ranges that have arrived, merged with every range it overlaps or touches.
        fn cover(f: *FileRead, gpa: std.mem.Allocator, start: u64, end: u64) !void {
            const have = f.covered.items;
            var i: usize = 0;
            while (i < have.len and have[i].end < start) : (i += 1) {}
            var merged: Range = .{ .start = start, .end = end };
            var k = i;
            while (k < have.len and have[k].start <= end) : (k += 1) {
                merged.start = @min(merged.start, have[k].start);
                merged.end = @max(merged.end, have[k].end);
            }
            try f.covered.replaceRange(gpa, i, k - i, &.{merged});
        }

        /// A READ has reported the end, and every byte before it has arrived.
        fn done(f: *const FileRead) bool {
            const e = f.eof orelse return false;
            const first = if (f.covered.items.len > 0) f.covered.items[0] else return e == 0;
            return e == 0 or (first.start == 0 and first.end >= e);
        }

        /// The file's bytes, exactly [0, eof), handed over: the caller frees them with that length, as tender_free does.
        fn finish(f: *FileRead, gpa: std.mem.Allocator) ![]u8 {
            std.debug.assert(f.done());
            const n = std.math.cast(usize, f.eof.?) orelse return error.OutOfMemory;
            if (n == 0) {
                gpa.free(f.buf);
                f.buf = &.{};
                return gpa.alloc(u8, 0);
            }
            const bytes = try gpa.realloc(f.buf, n);
            f.buf = &.{};
            return bytes;
        }

        fn deinit(f: *FileRead, gpa: std.mem.Allocator) void {
            gpa.free(f.buf);
            f.covered.deinit(gpa);
            f.* = .{};
        }
    };

    const ReadJob = struct {
        c: *Client,
        gpa: std.mem.Allocator,
        dir: Fh,
        names: []const []const u8,
        known: []?u64,
        files: []FileRead,
        errs: []?anyerror,
        pieces: std.ArrayList(ReadPiece) = .empty,
        /// One READ, and whether its compound also asks GETATTR for the size: the reply is decoded by what was sent.
        const ReadPiece = struct { file: usize, offset: u64, count: u32, size: bool };

        fn add(j: *ReadJob, file: usize, want: FileRead.Want, size: bool) !void {
            try j.pieces.append(j.gpa, .{ .file = file, .offset = want.offset, .count = want.count, .size = size });
        }

        /// READs of `step` bytes from `from` up to `total`, all for the next round.
        fn plan(j: *ReadJob, file: usize, from: u64, total: u64, step: u32) !void {
            var off = from;
            while (off < total) : (off += step) try j.add(file, j.files[file].ask(off, step), false);
        }

        /// Every READ of a file whose size is known goes out at once. The last asks for a whole step whatever the hint
        /// says is left, so a file that grew by less than what that step had to spare is still read in that round; one
        /// whose hint is a multiple of the step, or that grew by more, is read on a step per round trip. A file of
        /// unknown size gets one READ, with GETATTR of the size, and the rest once that answers. A rerun after a lost
        /// session starts here again.
        fn reset(j: *ReadJob) !void {
            for (j.files) |*f| f.deinit(j.gpa);
            @memset(j.errs, null);
            j.pieces.clearRetainingCapacity();
            const step = j.c.readCount();
            for (j.known, 0..) |size, i| {
                try j.add(i, j.files[i].ask(0, step), size == null);
                if (size) |total| try j.plan(i, step, total, step);
            }
        }
        fn count(j: *ReadJob) usize {
            return j.pieces.items.len;
        }
        /// A READ not worth sending: its file has failed, or a READ has already reported an end at or before its
        /// offset, so its reply could neither add a byte nor move the end. A hint far above the file's size plans a
        /// READ per step up to the hint; these are the ones runBatch skips once the first round has found the end.
        fn needless(j: *ReadJob, i: usize) bool {
            const p = j.pieces.items[i];
            if (j.errs[p.file] != null) return true;
            const end = j.files[p.file].eof orelse return false;
            return p.offset >= end;
        }
        fn build(j: *ReadJob, i: usize, req: *Request) !void {
            const p = j.pieces.items[i];
            try req.op(.putfh);
            try req.w.bytes(j.dir.slice());
            try req.op(.lookup);
            try req.w.bytes(j.names[p.file]);
            if (p.size) {
                try req.op(.getattr);
                try writeBitmap(&req.w, &.{Attr.size});
            }
            try req.op(.read);
            try req.w.fixed(&anonymous);
            try req.w.hyper(p.offset);
            try req.w.word(p.count);
        }
        fn take(j: *ReadJob, i: usize, rep: *Reply) !void {
            const p = j.pieces.items[i];
            const c = j.c;
            try rep.next(c, .sequence);
            try rep.skipSequence();
            try rep.next(c, .putfh);
            try rep.next(c, .lookup);
            var size: ?u64 = null;
            if (p.size) {
                try rep.next(c, .getattr);
                size = (try readAttrs(&rep.r)).size;
            }
            try rep.next(c, .read);
            const eof = (try rep.r.word()) != 0;
            const data = try rep.r.bytes();
            if (j.errs[p.file] != null) return; // another READ of this file failed, and the file is that error
            const step = c.readCount();
            if (size) |total| {
                j.known[p.file] = total;
                // The rest of the file by the size the server gave, all in the next round, unless this READ already
                // reached the end. Planned before the landing, so a full first READ is not taken for a file that grew.
                if (!eof) try j.plan(p.file, p.offset + p.count, total, step);
            }
            const more = try j.files[p.file].land(j.gpa, j.known[p.file] orelse 0, p.offset, p.count, data, eof, step);
            if (more) |want| try j.add(p.file, want, false);
        }
        fn failed(j: *ReadJob, i: usize, err: anyerror) void {
            j.errs[j.pieces.items[i].file] = err;
        }

        /// Each file's outcome into out[i]: its bytes from 0 to the end the server reported, or its error. A file whose
        /// READs ended without covering it is IncompleteRead, never a buffer with bytes nobody read. On failure nothing
        /// in out is the caller's.
        fn results(j: *ReadJob, out: []ReadResult) !void {
            var given: usize = 0;
            errdefer for (out[0..given]) |o| if (o.bytes) |b| j.gpa.free(b);
            for (out, j.files, j.errs) |*o, *f, e| {
                o.* = if (e) |err| .{ .err = err } else if (!f.done()) .{ .err = error.IncompleteRead } else .{ .bytes = try f.finish(j.gpa) };
                given += 1;
            }
        }
    };

    /// Reads several files of one directory with every READ in flight at once: PUTFH, LOOKUP, (GETATTR size), READ per
    /// `chunk` bytes, or per what the granted reply carries when that is less. sizes[i] is a hint, null when unknown:
    /// it plans the READs that go out together, and nothing more. out[i].bytes is the file as the server holds it, from
    /// 0 to the end a READ reports, whatever the hint said: shorter when the file shrank, read on until a READ says eof
    /// when it grew, a short READ asked again from where it stopped. Or null with out[i].err set.
    pub fn readMany(c: *Client, gpa: std.mem.Allocator, dir: Fh, names: []const []const u8, sizes: []const ?u64, out: []ReadResult) !void {
        std.debug.assert(names.len == sizes.len and names.len == out.len);
        try c.enter();
        defer c.mutex.unlock(c.io);
        const known = try gpa.dupe(?u64, sizes);
        defer gpa.free(known);
        const files = try gpa.alloc(FileRead, names.len);
        defer gpa.free(files);
        @memset(files, .{});
        defer for (files) |*f| f.deinit(gpa);
        const errs = try gpa.alloc(?anyerror, names.len);
        defer gpa.free(errs);
        var job: ReadJob = .{ .c = c, .gpa = gpa, .dir = dir, .names = names, .known = known, .files = files, .errs = errs };
        defer job.pieces.deinit(gpa);
        try c.runBatch(gpa, ReadJob, &job);
        try job.results(out);
    }

    /// One file of dir, whole, in memory, to the end the server reports. size is a hint and may be null.
    pub fn readFile(c: *Client, gpa: std.mem.Allocator, dir: Fh, name: []const u8, size: ?u64) ![]u8 {
        var out: [1]ReadResult = undefined;
        try c.readMany(gpa, dir, &.{name}, &.{size}, &out);
        if (out[0].err) |e| return e;
        return out[0].bytes.?;
    }

    /// A file by its path below the root: the directory is looked up first.
    pub fn readPath(c: *Client, gpa: std.mem.Allocator, path: []const u8) ![]u8 {
        const dir_path = std.fs.path.dirname(path) orelse "";
        const dir = try c.lookup(null, dir_path);
        return c.readFile(gpa, dir, std.fs.path.basename(path), null);
    }

    /// Up to `len` bytes of fh at offset, in one READ, and whether that reached the end. One READ asks for no more than
    /// `chunk` and what the granted reply carries, and a server may return fewer bytes still (RFC 8881 §18.22): fewer
    /// than asked without eof means ask again from offset plus what came back.
    pub fn readRange(c: *Client, gpa: std.mem.Allocator, fh: Fh, offset: u64, len: u32, eof: ?*bool) ![]u8 {
        try c.enter();
        defer c.mutex.unlock(c.io);
        var attempt: u32 = 0;
        while (true) : (attempt += 1) {
            if (c.dead) try c.reopen(); // the last call timed out or lost the connection
            return c.readRangeOnce(gpa, fh, offset, len, eof) catch |err| switch (err) {
                error.SessionLost, error.ConnectionLost => if (attempt == 0) {
                    try c.reopen();
                    continue;
                } else err,
                else => err,
            };
        }
    }

    fn readRangeOnce(c: *Client, gpa: std.mem.Allocator, fh: Fh, offset: u64, len: u32, eof: ?*bool) ![]u8 {
        var req = try c.begin(0);
        try req.op(.putfh);
        try req.w.bytes(fh.slice());
        try req.op(.read);
        try req.w.fixed(&anonymous);
        try req.w.hyper(offset);
        try req.w.word(@min(len, c.readCount()));
        try c.send(&req);
        var rep = try c.receive(c.gpa);
        defer c.gpa.free(rep.buf);
        try rep.next(c, .sequence);
        try rep.skipSequence();
        try rep.next(c, .putfh);
        try rep.next(c, .read);
        const at_end = (try rep.r.word()) == 1;
        if (eof) |e| e.* = at_end;
        return gpa.dupe(u8, try rep.r.bytes());
    }

    /// The batch engine: fill the slots with compounds, drain the replies in whatever order they come, repeat until every piece is done. A lost session is made again once and the whole job rerun.
    fn runBatch(c: *Client, gpa: std.mem.Allocator, comptime Job: type, job: *Job) !void {
        // The compounds of this round: whose reply is which piece. A piece the job finds needless is not sent, so the
        // pieces sent are not the pieces planned, and each xid keeps its piece's index.
        const Sent = struct { xid: u32, piece: usize };
        var sent: std.ArrayList(Sent) = .empty;
        defer sent.deinit(gpa);
        var attempt: u32 = 0;
        retry: while (true) : (attempt += 1) {
            if (c.dead) try c.reopen();
            try job.reset();
            var next: usize = 0;
            var in_flight: u32 = 0;
            var done: usize = 0;
            var lost = false;
            while (done < job.count()) {
                sent.clearRetainingCapacity(); // every round drains fully, so no reply of an earlier one is to come
                while (next < job.count() and in_flight < c.slots) : (next += 1) {
                    if (job.needless(next)) {
                        done += 1;
                        continue;
                    }
                    var req = try c.begin(in_flight); // slots 0..in_flight-1 are free this round: every round drains fully
                    try job.build(next, &req);
                    try sent.append(gpa, .{ .xid = req.xid, .piece = next });
                    c.send(&req) catch |err| {
                        if (attempt > 0) return err;
                        try c.reopen();
                        continue :retry;
                    };
                    in_flight += 1;
                }
                while (in_flight > 0) : (in_flight -= 1) {
                    var rep = c.receive(gpa) catch |err| {
                        if (attempt > 0 or err == error.OutOfMemory or err == error.Timeout) return err;
                        try c.reopen();
                        continue :retry;
                    };
                    defer gpa.free(rep.buf);
                    const i = for (sent.items) |x| {
                        if (x.xid == rep.xid) break x.piece;
                    } else return error.UnexpectedOp;
                    job.take(i, &rep) catch |err| switch (err) {
                        error.SessionLost => lost = true,
                        error.OutOfMemory => return err,
                        else => job.failed(i, err),
                    };
                    done += 1;
                }
                if (lost) {
                    if (attempt > 0) return error.SessionLost;
                    try c.reopen();
                    continue :retry;
                }
            }
            return;
        }
    }
};

/// `nfs://host[:port]/path`, the way glance and vitrine name a file or directory on a server.
pub const Url = struct { host: []const u8, port: u16, path: []const u8 };

pub fn parseUrl(arg: []const u8, default_port: u16) ?Url {
    const prefix = "nfs://";
    if (!std.mem.startsWith(u8, arg, prefix)) return null;
    const rest = arg[prefix.len..];
    const slash = std.mem.indexOfScalar(u8, rest, '/') orelse rest.len;
    var host = rest[0..slash];
    var port: u16 = default_port;
    if (host.len > 0 and host[0] == '[') { // [v6]:port
        const close = std.mem.indexOfScalar(u8, host, ']') orelse return null;
        if (close + 1 < host.len and host[close + 1] == ':') port = std.fmt.parseInt(u16, host[close + 2 ..], 10) catch return null;
        host = host[1..close];
    } else if (std.mem.lastIndexOfScalar(u8, host, ':')) |colon| {
        port = std.fmt.parseInt(u16, host[colon + 1 ..], 10) catch return null;
        host = host[0..colon];
    }
    if (host.len == 0) return null;
    return .{ .host = host, .port = port, .path = if (slash < rest.len) rest[slash + 1 ..] else "" };
}

test "nfs urls" {
    const u = parseUrl("nfs://192.168.88.22:20490/2013-01 Lisbon/IMG_0001.JPG", 2049).?;
    try std.testing.expectEqualStrings("192.168.88.22", u.host);
    try std.testing.expectEqual(@as(u16, 20490), u.port);
    try std.testing.expectEqualStrings("2013-01 Lisbon/IMG_0001.JPG", u.path);
    const v = parseUrl("nfs://nas/", 2049).?;
    try std.testing.expectEqual(@as(u16, 2049), v.port);
    try std.testing.expectEqualStrings("", v.path);
    try std.testing.expect(parseUrl("nfs://nas", 2049) != null);
    try std.testing.expect(parseUrl("/Volumes/x", 2049) == null);
    try std.testing.expect(parseUrl("nfs://:1/", 2049) == null);
}

test "a fattr4 with type, size and mtime decodes in attribute order" {
    var w: xdr.Writer = .{ .gpa = std.testing.allocator };
    defer w.deinit();
    try w.word(2); // two bitmap words
    try w.word((1 << Attr.kind) | (1 << Attr.size));
    try w.word(1 << (Attr.time_modify - 32));
    var vals: xdr.Writer = .{ .gpa = std.testing.allocator };
    defer vals.deinit();
    try vals.word(1); // NF4REG
    try vals.hyper(2_842_857);
    try vals.hyper(1_700_000_000); // seconds
    try vals.word(250_000_000); // nanos
    try w.bytes(vals.list.items);
    var r: xdr.Reader = .{ .data = w.list.items };
    const a = try Client.readAttrs(&r);
    try std.testing.expectEqual(Kind.reg, a.kind);
    try std.testing.expectEqual(@as(u64, 2_842_857), a.size);
    try std.testing.expectEqual(@as(i64, 1_700_000_000_250), a.mtime_ms);
}

/// A client with one slot on a socket whose other end the test holds: what the test writes to `peer` are the server's
/// replies, written before the requests they answer. The listener is gone, so a new session the client tries is refused.
const TestClient = struct {
    c: *Client,
    peer: Io.net.Stream,

    fn init(io: Io, gpa: std.mem.Allocator) !TestClient {
        const any = try Io.net.IpAddress.parseIp4("127.0.0.1", 0);
        var server = try any.listen(io, .{});
        defer server.deinit(io);
        const c = try gpa.create(Client);
        errdefer gpa.destroy(c);
        c.* = .{ .io = io, .gpa = gpa, .opts = .{ .timeout_ms = 0, .slots = 1 }, .addr = server.socket.address, .host = &.{}, .xid = 100, .seqids = try gpa.alloc(u32, 1), .slots = 1, .max_response = 64 * 1024 };
        errdefer gpa.free(c.seqids);
        @memset(c.seqids, 0);
        c.stream = try c.addr.connect(io, .{ .mode = .stream, .protocol = .tcp });
        errdefer c.stream.close(io);
        c.stream_open = true;
        c.reader = c.stream.reader(io, &c.rbuf);
        c.writer = c.stream.writer(io, &c.wbuf);
        return .{ .c = c, .peer = try server.accept(io) };
    }

    fn deinit(t: *TestClient) void {
        const io = t.c.io;
        if (t.c.stream_open) t.c.stream.close(io);
        t.peer.close(io);
        t.c.gpa.free(t.c.seqids);
        t.c.gpa.destroy(t.c);
    }

    fn reply(t: *TestClient, bytes: []const u8) !void {
        var buf: [256]u8 = undefined;
        var pw = t.peer.writer(t.c.io, &buf);
        try pw.interface.writeAll(bytes);
        try pw.interface.flush();
    }

    /// The reply to the READDIR of xid: the named entries without attributes and whether that was the end, or, with a
    /// status, the READDIR failing with it.
    fn readdirReply(w: *xdr.Writer, xid: u32, status: u32, names: []const []const u8, eof: bool) !void {
        const start = w.list.items.len;
        try w.word(0); // record mark, patched below
        try w.word(xid);
        try w.word(1); // REPLY
        try w.word(0); // MSG_ACCEPTED
        try w.word(0); // verifier: AUTH_NONE, empty
        try w.bytes("");
        try w.word(0); // SUCCESS
        try w.word(status);
        try w.bytes(""); // tag
        try w.word(3);
        try w.word(@intFromEnum(Op.sequence));
        try w.word(0);
        try w.fixed(&@as([36]u8, @splat(0))); // session, sequenceid, slotid, highest, target highest, status flags
        try w.word(@intFromEnum(Op.putfh));
        try w.word(0);
        try w.word(@intFromEnum(Op.readdir));
        try w.word(status);
        if (status == 0) {
            try w.fixed(&@as([8]u8, @splat(0))); // cookie verifier
            for (names, 1..) |name, cookie| {
                try w.word(1);
                try w.hyper(cookie);
                try w.bytes(name);
                try w.word(0); // no attributes
                try w.bytes("");
            }
            try w.word(0);
            try w.word(@intFromBool(eof));
        }
        w.patch(start, 0x80000000 | @as(u32, @intCast(w.list.items.len - start - 4)));
    }
};

/// The reply to a READ of xid (PUTFH, LOOKUP, READ): `data` and the eof flag.
fn readReply(w: *xdr.Writer, xid: u32, data: []const u8, eof: bool) !void {
    var res: xdr.Writer = .{ .gpa = w.gpa };
    defer res.deinit();
    try res.word(@intFromEnum(Op.sequence));
    try res.word(0);
    try res.fixed(&@as([36]u8, @splat(0)));
    for ([_]Op{ .putfh, .lookup }) |op| {
        try res.word(@intFromEnum(op));
        try res.word(0);
    }
    try res.word(@intFromEnum(Op.read));
    try res.word(0);
    try res.word(@intFromBool(eof));
    try res.bytes(data);
    try compoundReply(w, xid, 0, 4, res.list.items);
}

test "readMany sends no READ past an end a reply has reported, and takes each reply for the READ it answers" {
    const gpa = std.testing.allocator;
    var t = try TestClient.init(std.testing.io, gpa);
    defer t.deinit();
    t.c.opts.timeout_ms = 2000; // a READ that should have been skipped gets no reply: fail, do not hang
    t.c.setTimeout(t.c.opts.timeout_ms);
    // One slot and READs of 60 KiB (a 64 KiB grant). "a" is 10 bytes with a hint of 200 KiB: four READs planned, and
    // the first reports the end, so the other three are not sent. "b" is the next READ sent, xid 102, though it is
    // the fifth piece planned.
    var w: xdr.Writer = .{ .gpa = gpa };
    defer w.deinit();
    try readReply(&w, 101, "0123456789", true);
    try readReply(&w, 102, "bcd", true);
    try t.reply(w.list.items);
    var out: [2]ReadResult = undefined;
    try t.c.readMany(gpa, try Fh.from("d"), &.{ "a", "b" }, &.{ 200 * 1024, 3 }, &out);
    try expectResult(out[0], "0123456789");
    try expectResult(out[1], "bcd");
    try std.testing.expectEqual(@as(u32, 102), t.c.xid);
}

test "a batch that breaks fails every directory, and keeps nothing of one it had half listed" {
    const gpa = std.testing.allocator;
    var t = try TestClient.init(std.testing.io, gpa);
    defer t.deinit();
    // Two directories through one slot. The first READDIR (xid 101) gets one entry of the first directory and no eof,
    // so it needs a second READDIR; the reply to the next one (xid 102) is a record the client cannot read, and the
    // new session it then tries is refused.
    var w: xdr.Writer = .{ .gpa = gpa };
    defer w.deinit();
    try TestClient.readdirReply(&w, 101, 0, &.{"half"}, false);
    try w.word(16); // a record mark without the last-fragment bit: error.Fragmented
    try t.reply(w.list.items);

    const dirs = [_]Fh{ try Fh.from("a"), try Fh.from("b") };
    var out: [2][]Entry = undefined;
    var errs: [2]?anyerror = undefined;
    try t.c.listManyWithErrors(gpa, &dirs, &out, &errs);
    for (out, errs) |o, e| {
        try std.testing.expectEqual(@as(usize, 0), o.len);
        try std.testing.expectEqual(@as(?anyerror, error.ConnectionRefused), e);
        Client.freeEntries(gpa, o);
    }
    try std.testing.expect(t.c.dead);

    // The next call finds the connection given up and cannot make a session either; listMany returns that error with
    // out written all the same.
    out = undefined;
    try std.testing.expectError(error.ConnectionRefused, t.c.listMany(gpa, &dirs, &out));
    for (out) |o| try std.testing.expectEqual(@as(usize, 0), o.len);
}

test "a directory that fails after some of its entries arrived is empty, and the rest of the batch is listed" {
    const gpa = std.testing.allocator;
    var t = try TestClient.init(std.testing.io, gpa);
    defer t.deinit();
    // The first directory's first READDIR (xid 101) gets one entry and no eof; the second directory is listed whole
    // (xid 102); the first directory's second READDIR (xid 103) fails with NFS4ERR_BAD_COOKIE.
    var w: xdr.Writer = .{ .gpa = gpa };
    defer w.deinit();
    try TestClient.readdirReply(&w, 101, 0, &.{"half"}, false);
    try TestClient.readdirReply(&w, 102, 0, &.{"whole"}, true);
    try TestClient.readdirReply(&w, 103, 10003, &.{}, false);
    try t.reply(w.list.items);

    const dirs = [_]Fh{ try Fh.from("a"), try Fh.from("b") };
    var out: [2][]Entry = undefined;
    var errs: [2]?anyerror = undefined;
    try t.c.listManyWithErrors(gpa, &dirs, &out, &errs);
    defer for (out) |o| Client.freeEntries(gpa, o);
    try std.testing.expectEqual(@as(?anyerror, error.NfsError), errs[0]);
    try std.testing.expectEqual(@as(usize, 0), out[0].len);
    try std.testing.expectEqual(@as(?anyerror, null), errs[1]);
    try std.testing.expectEqual(@as(usize, 1), out[1].len);
    try std.testing.expectEqualStrings("whole", out[1][0].name);
    try std.testing.expect(!t.c.dead);
}

test "a drawn identity is the owner and 16 hex digits, the owner cut so that the whole fits in 128 bytes" {
    var buf: [opaque_limit + 1]u8 = undefined;
    try std.testing.expectEqualStrings("vitrine/00000000deadbeef", formatIdentity(&buf, "vitrine", 0xdeadbeef));
    try std.testing.expectEqualStrings("/ffffffffffffffff", formatIdentity(&buf, "", std.math.maxInt(u64)));
    const long: [2000]u8 = @splat('x');
    const id = formatIdentity(&buf, &long, 1);
    try std.testing.expectEqual(@as(usize, identity_limit), id.len);
    try std.testing.expectStringStartsWith(id, "xxxxxxxx");
    try std.testing.expectStringEndsWith(id, "x/0000000000000001");
    // The longest owner kept whole: 111 bytes and the 17 of the suffix are barge 0ef82fa's 128.
    try std.testing.expectEqual(@as(usize, 128), formatIdentity(&buf, long[0..111], 1).len);
    try std.testing.expectEqual(@as(usize, 128), formatIdentity(&buf, long[0..112], 1).len);
}

test "identities drawn one after another differ, with a random source and without" {
    try std.testing.expect(try identitySuffix(std.testing.io, 0) != try identitySuffix(std.testing.io, 0));
    // Io.failing has no entropy and no clock, so only the count of draws can tell these two apart.
    try std.testing.expect(try identitySuffix(Io.failing, 0) != try identitySuffix(Io.failing, 0));
}

test "an automatic identity is the owner, the host id and the slot, the owner cut the same at every slot" {
    var buf: [opaque_limit + 1]u8 = undefined;
    try std.testing.expectEqualStrings("vitrine/00000000deadbeef/0", formatAutoIdentity(&buf, autoOwner("vitrine"), 0xdeadbeef, 0));
    try std.testing.expectEqualStrings("vitrine/ffffffffffffffff/1023", formatAutoIdentity(&buf, autoOwner("vitrine"), std.math.maxInt(u64), 1023));
    const long: [2000]u8 = @splat('x');
    // 106 bytes of owner, whatever the slot: owners alike that far lock the same files, so they get different slots.
    try std.testing.expectEqual(@as(usize, 106), autoOwner(&long).len);
    try std.testing.expectEqual(@as(usize, identity_limit), formatAutoIdentity(&buf, autoOwner(&long), 1, 1023).len);
    try std.testing.expectEqual(@as(usize, identity_limit - 3), formatAutoIdentity(&buf, autoOwner(&long), 1, 0).len);
    try std.testing.expectEqualStrings(autoOwner(&long), autoOwner(long[0..106]));
    try std.testing.expectStringEndsWith(formatAutoIdentity(&buf, autoOwner(&long), 1, 1000), "x/0000000000000001/1000");
}

test "a lock file is named after the owner, in hex when the owner is not a plain file name" {
    var buf: [lock_name_max]u8 = undefined;
    try std.testing.expectEqualStrings("vitrine-0.3.lock", lockName(&buf, "vitrine-0", 3));
    try std.testing.expectEqualStrings("6120622f.0.lock", lockName(&buf, "a b/", 0));
    try std.testing.expectEqualStrings(".7.lock", lockName(&buf, "", 7));
    const long: [2000]u8 = @splat(0xff);
    try std.testing.expectEqual(@as(usize, 222), lockName(&buf, autoOwner(&long), 1023).len);
}

/// The path of `sub` below a test's tmp dir, relative to the working directory as the tmp dir is.
fn tmpPath(buf: []u8, tmp: *const std.testing.TmpDir, sub: []const u8) []const u8 {
    return std.fmt.bufPrint(buf, ".zig-cache/tmp/{s}/{s}", .{ &tmp.sub_path, sub }) catch unreachable;
}

fn releaseChosen(io: Io, chosen: Chosen) void {
    if (chosen.lock) |f| {
        f.unlock(io);
        f.close(io);
    }
}

test "two clients in one process take slots 0 and 1, and the next after slot 0 is given up takes 0 again" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [256]u8 = undefined;
    const dir = tmpPath(&path_buf, &tmp, "locks");
    var scratch: [Io.Dir.max_path_bytes]u8 = undefined;
    var b0: [opaque_limit + 1]u8 = undefined;
    var b1: [opaque_limit + 1]u8 = undefined;
    var b2: [opaque_limit + 1]u8 = undefined;

    const first = try chooseIdentity(io, &b0, &scratch, "pool", .auto, dir);
    try std.testing.expectEqual(@as(?anyerror, null), first.fallback);
    try std.testing.expectEqual(@as(u16, 0), first.slot);
    const second = try chooseIdentity(io, &b1, &scratch, "pool", .auto, dir);
    defer releaseChosen(io, second);
    try std.testing.expectEqual(@as(?anyerror, null), second.fallback);
    try std.testing.expectEqual(@as(u16, 1), second.slot);
    // One host, two slots: the identities differ only in the slot.
    try std.testing.expectStringEndsWith(first.identity, "/0");
    try std.testing.expectStringEndsWith(second.identity, "/1");
    try std.testing.expectEqualStrings(first.identity[0 .. first.identity.len - 1], second.identity[0 .. second.identity.len - 1]);
    // Another owner has slots of its own.
    const other = try chooseIdentity(io, &b2, &scratch, "other", .auto, dir);
    try std.testing.expectEqual(@as(u16, 0), other.slot);
    releaseChosen(io, other);

    releaseChosen(io, first);
    const again = try chooseIdentity(io, &b2, &scratch, "pool", .auto, dir);
    defer releaseChosen(io, again);
    try std.testing.expectEqual(@as(u16, 0), again.slot);
    try std.testing.expectEqualStrings(first.identity, again.identity);

    // The directory was made for this user alone.
    var made = try Io.Dir.cwd().openDir(io, dir, .{});
    defer made.close(io);
    try std.testing.expectEqual(@as(std.posix.mode_t, 0o700), (try made.stat(io)).permissions.toMode() & 0o777);
}

test "the host id is written once, read back after, and a second writer takes the first's" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const id = try hostId(io, tmp.dir);
    var buf: [64]u8 = undefined;
    var text: [17]u8 = undefined;
    try std.testing.expectEqualStrings(try std.fmt.bufPrint(&text, "{x:0>16}\n", .{id}), try tmp.dir.readFile(io, "host-id", &buf));
    try std.testing.expectEqual(id, try hostId(io, tmp.dir));
    // A process that lost the race to write it gets the one that is there, and leaves no file of its own behind.
    try std.testing.expectEqual(id, try publishHostId(io, tmp.dir, id +% 1));
    var it = tmp.dir.iterate();
    var names: usize = 0;
    while (try it.next(io)) |entry| : (names += 1) try std.testing.expectEqualStrings("host-id", entry.name);
    try std.testing.expectEqual(@as(usize, 1), names);

    // One that is not 16 hex digits is refused, not replaced.
    try tmp.dir.writeFile(io, .{ .sub_path = "host-id", .data = "00000000000_0001\n" });
    try std.testing.expectError(error.MalformedHostId, hostId(io, tmp.dir));
    try tmp.dir.writeFile(io, .{ .sub_path = "host-id", .data = "  00000000000000aB\n" });
    try std.testing.expectEqual(@as(u64, 0xab), try hostId(io, tmp.dir));
}

test "an automatic identity that cannot be had is drawn, and says why" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [256]u8 = undefined;
    var scratch: [Io.Dir.max_path_bytes]u8 = undefined;
    var buf: [opaque_limit + 1]u8 = undefined;

    // Below a file: no directory can be made there, whoever runs the test.
    try tmp.dir.writeFile(io, .{ .sub_path = "file", .data = "" });
    var chosen = try chooseIdentity(io, &buf, &scratch, "tv", .auto, tmpPath(&path_buf, &tmp, "file/locks"));
    try std.testing.expectEqual(@as(?anyerror, error.NotDir), chosen.fallback);
    try std.testing.expect(chosen.lock == null);
    try std.testing.expectEqualStrings("Options.lock_dir", chosen.dir.?.from);
    try std.testing.expectEqual(@as(usize, "tv/".len + 16), chosen.identity.len);
    try std.testing.expectStringStartsWith(chosen.identity, "tv/");

    // A directory others may write to.
    try tmp.dir.createDir(io, "shared", .default_dir);
    try tmp.dir.setFilePermissions(io, "shared", .fromMode(0o777), .{});
    chosen = try chooseIdentity(io, &buf, &scratch, "tv", .auto, tmpPath(&path_buf, &tmp, "shared"));
    try std.testing.expectEqual(@as(?anyerror, error.WritableByOthers), chosen.fallback);

    // A directory this user may not write to; root may, so it is not checked as root.
    if (userId() != 0) {
        try tmp.dir.createDir(io, "ro", .fromMode(0o500));
        defer tmp.dir.setFilePermissions(io, "ro", .fromMode(0o700), .{}) catch {};
        chosen = try chooseIdentity(io, &buf, &scratch, "tv", .auto, tmpPath(&path_buf, &tmp, "ro"));
        try std.testing.expectEqual(@as(?anyerror, error.AccessDenied), chosen.fallback);
        try std.testing.expect(chosen.lock == null);
    }

    // Asked for, the other two kinds need no directory at all.
    chosen = try chooseIdentity(io, &buf, &scratch, "tv", .drawn, null);
    try std.testing.expectEqual(@as(?anyerror, null), chosen.fallback);
    try std.testing.expectEqual(@as(usize, "tv/".len + 16), chosen.identity.len);
    chosen = try chooseIdentity(io, &buf, &scratch, "tv", .{ .fixed = "living-room" }, null);
    try std.testing.expectEqualStrings("living-room", chosen.identity);
}

/// One record: an RPC reply to the COMPOUND of xid, whose `count` results are `results`, already encoded, with the
/// compound's status. The handshake reads its replies in order and does not look at their xids.
fn compoundReply(w: *xdr.Writer, xid: u32, status: u32, count: u32, results: []const u8) !void {
    const start = w.list.items.len;
    try w.word(0); // record mark, patched below
    try w.word(xid);
    try w.word(1); // REPLY
    try w.word(0); // MSG_ACCEPTED
    try w.word(0); // verifier: AUTH_NONE, empty
    try w.bytes("");
    try w.word(0); // SUCCESS
    try w.word(status);
    try w.bytes(""); // tag
    try w.word(count);
    try w.list.appendSlice(w.gpa, results);
    w.patch(start, 0x80000000 | @as(u32, @intCast(w.list.items.len - start - 4)));
}

/// The server side of a handshake test: answers with `replies`, then records the first operation of every compound the
/// client sent (the one after SEQUENCE, for a compound that starts with it) and the clientid of a DESTROY_CLIENTID,
/// until the client closes the connection.
const HandshakeServer = struct {
    server: Io.net.Server,
    replies: []const u8,
    ops: [8]u32 = undefined,
    n: usize = 0,
    destroyed: u64 = 0,

    fn run(h: *HandshakeServer) void {
        h.serve() catch {};
    }

    fn serve(h: *HandshakeServer) !void {
        const io = std.testing.io;
        var peer = try h.server.accept(io);
        defer peer.close(io);
        var wbuf: [256]u8 = undefined;
        var pw = peer.writer(io, &wbuf);
        try pw.interface.writeAll(h.replies);
        try pw.interface.flush();
        var rbuf: [4096]u8 = undefined;
        var pr = peer.reader(io, &rbuf);
        var record: [4096]u8 = undefined;
        while (h.n < h.ops.len) {
            var mark: [4]u8 = undefined;
            pr.interface.readSliceAll(&mark) catch return;
            const len = std.mem.readInt(u32, &mark, .big) & 0x7fffffff;
            try pr.interface.readSliceAll(record[0..len]);
            var r: xdr.Reader = .{ .data = record[0..len] };
            for (0..6) |_| _ = try r.word(); // xid, CALL, RPC version, program, version, procedure
            _ = try r.word(); // credential
            _ = try r.bytes();
            _ = try r.word(); // verifier
            _ = try r.bytes();
            _ = try r.bytes(); // tag
            _ = try r.word(); // minor version
            _ = try r.word(); // operation count
            var op = try r.word();
            if (op == @intFromEnum(Op.sequence)) {
                _ = try r.fixed(32); // session, sequenceid, slotid, highest slotid, cachethis
                op = try r.word();
            }
            if (op == @intFromEnum(Op.destroy_clientid)) h.destroyed = try r.hyper();
            h.ops[h.n] = op;
            h.n += 1;
        }
    }
};

/// A client that has not connected yet, pointed at `addr`, and one try at its handshake against a HandshakeServer that
/// answers with `replies`. Returns what the handshake came to, with `ops` holding what the client sent.
fn handshake(replies: []const u8, ops: *std.ArrayList(u32), destroyed: *u64) !void {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    const any = try Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var h: HandshakeServer = .{ .server = try any.listen(io, .{}), .replies = replies };
    defer h.server.deinit(io);
    var seqids: [1]u32 = .{0};
    var c: Client = .{ .io = io, .gpa = gpa, .opts = .{ .timeout_ms = 2000, .slots = 1 }, .addr = h.server.socket.address, .host = @constCast("127.0.0.1"), .xid = 1, .seqids = &seqids };
    const t = try std.Thread.spawn(.{}, HandshakeServer.run, .{&h});
    const result = c.open();
    if (result) |_| {
        c.stream.close(io);
    } else |_| {}
    t.join();
    try ops.appendSlice(gpa, h.ops[0..h.n]);
    destroyed.* = h.destroyed;
    return result;
}

test "a handshake refused after EXCHANGE_ID gives the client record back" {
    const gpa = std.testing.allocator;
    var w: xdr.Writer = .{ .gpa = gpa };
    defer w.deinit();
    var res: xdr.Writer = .{ .gpa = gpa };
    defer res.deinit();
    try res.word(@intFromEnum(Op.exchange_id));
    try res.word(0);
    try res.hyper(0x1122334455667788); // clientid
    try res.word(1); // sequenceid
    try compoundReply(&w, 0, 0, 1, res.list.items);
    res.list.clearRetainingCapacity();
    try res.word(@intFromEnum(Op.create_session));
    try res.word(10006); // SERVERFAULT
    try compoundReply(&w, 0, 10006, 1, res.list.items);
    res.list.clearRetainingCapacity();
    try res.word(@intFromEnum(Op.destroy_clientid));
    try res.word(0);
    try compoundReply(&w, 0, 0, 1, res.list.items);

    var ops: std.ArrayList(u32) = .empty;
    defer ops.deinit(gpa);
    var destroyed: u64 = 0;
    try std.testing.expectError(error.NfsError, handshake(w.list.items, &ops, &destroyed));
    try std.testing.expectEqualSlices(u32, &.{ @intFromEnum(Op.exchange_id), @intFromEnum(Op.create_session), @intFromEnum(Op.destroy_clientid) }, ops.items);
    try std.testing.expectEqual(@as(u64, 0x1122334455667788), destroyed);
}

test "a handshake refused after CREATE_SESSION gives the session and the client record back" {
    const gpa = std.testing.allocator;
    var w: xdr.Writer = .{ .gpa = gpa };
    defer w.deinit();
    var res: xdr.Writer = .{ .gpa = gpa };
    defer res.deinit();
    try res.word(@intFromEnum(Op.exchange_id));
    try res.word(0);
    try res.hyper(0x1122334455667788);
    try res.word(1);
    try compoundReply(&w, 0, 0, 1, res.list.items);
    res.list.clearRetainingCapacity();
    try res.word(@intFromEnum(Op.create_session));
    try res.word(0);
    try res.fixed(&@as([16]u8, @splat(7))); // session
    for ([_]u32{ 1, 0, 0, 1 << 20, 1 << 20, 4096, 8, 1 }) |v| try res.word(v); // sequence, flags, headerpad, sizes, maxops, slots
    try compoundReply(&w, 0, 0, 1, res.list.items);
    res.list.clearRetainingCapacity();
    try res.word(@intFromEnum(Op.sequence));
    try res.word(0);
    try res.fixed(&@as([36]u8, @splat(0)));
    try res.word(@intFromEnum(Op.putrootfh));
    try res.word(0);
    try res.word(@intFromEnum(Op.getattr));
    try res.word(13); // ACCESS
    try compoundReply(&w, 0, 13, 3, res.list.items);
    for ([_]Op{ .destroy_session, .destroy_clientid }) |op| {
        res.list.clearRetainingCapacity();
        try res.word(@intFromEnum(op));
        try res.word(0);
        try compoundReply(&w, 0, 0, 1, res.list.items);
    }

    var ops: std.ArrayList(u32) = .empty;
    defer ops.deinit(gpa);
    var destroyed: u64 = 0;
    try std.testing.expectError(error.AccessDenied, handshake(w.list.items, &ops, &destroyed));
    try std.testing.expectEqualSlices(u32, &.{
        @intFromEnum(Op.exchange_id),     @intFromEnum(Op.create_session),   @intFromEnum(Op.putrootfh),
        @intFromEnum(Op.destroy_session), @intFromEnum(Op.destroy_clientid),
    }, ops.items);
    try std.testing.expectEqual(@as(u64, 0x1122334455667788), destroyed);
}

test "READDIR and READ ask for something sane whatever reply size the server grants" {
    var seqids: [1]u32 = .{0};
    var c: Client = .{ .io = undefined, .gpa = std.testing.allocator, .opts = .{}, .addr = undefined, .host = &.{}, .xid = 0, .seqids = &seqids };
    for ([_]u32{ 0, 1, 4096, 4097, 8192, 8193, (1 << 20) + 4096 }) |grant| {
        c.max_response = grant;
        const room = c.replyRoom();
        try std.testing.expect(room >= 1 and room <= @max(1, grant));
        var job: Client.ListJob = .{ .c = &c, .gpa = c.gpa, .dirs = &.{.{}}, .lists = &.{}, .errs = &.{} };
        defer job.pieces.deinit(c.gpa);
        try job.pieces.append(c.gpa, .{ .dir = 0, .cookie = 0, .verifier = @splat(0) });
        var req = try c.begin(0);
        defer req.deinit();
        try job.build(0, &req); // a grant of 4096 or less used to underflow here, a panic in a safe build
        var r: xdr.Reader = .{ .data = req.w.list.items[req.w.list.items.len - 5 * 4 ..] }; // then a bitmap of two words
        try std.testing.expectEqual(room, try r.word()); // dircount
        try std.testing.expectEqual(room, try r.word()); // maxcount
    }
}

test "status names" {
    try std.testing.expectEqualStrings("noent", statusName(2));
    try std.testing.expectEqualStrings("no_grace", statusName(10033));
}

/// A client with no connection yet, for the tests of the connect. 192.0.2.1 is TEST-NET-1 (RFC 5737), which no host
/// has, so a SYN to it is dropped on the way, as it is for a NAS that has gone; a machine with no route at all fails
/// the connect at once instead, so these tests check how long a connect takes, not how it fails.
fn testClient(timeout_ms: u32) !*Client {
    const c = try std.testing.allocator.create(Client);
    c.* = .{
        .io = std.testing.io,
        .gpa = std.testing.allocator,
        .opts = .{ .timeout_ms = timeout_ms },
        .addr = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 2049 } },
        .host = @constCast("192.0.2.1"),
        .xid = 1,
    };
    return c;
}

fn msSince(t0: Io.Clock.Timestamp) i64 {
    return t0.durationTo(Io.Clock.Timestamp.now(std.testing.io, .awake)).raw.toMilliseconds();
}

test "a connect to a host that drops packets gives up at timeout_ms" {
    const c = try testClient(300);
    defer std.testing.allocator.destroy(c);
    const t0 = Io.Clock.Timestamp.now(std.testing.io, .awake);
    const result = c.dial();
    const waited = msSince(t0);
    if (result) |s| {
        s.close(std.testing.io);
    } else |err| if (err == error.Timeout) {
        try std.testing.expect(waited >= 290);
        try std.testing.expect(c.died_of_timeout);
        try std.testing.expectEqual(@as(u32, 1), c.deaths.load(.acquire));
    }
    try std.testing.expect(waited < 1000); // the OS alone would wait 75 s on macOS
}

test "callers queued behind a reconnect that ran out of time fail with it at once" {
    const c = try testClient(300);
    defer std.testing.allocator.destroy(c);
    c.dead = true; // the connection died, so the next call reconnects
    const n = 4;
    var errs: [n]?anyerror = @splat(null);
    var threads: [n]std.Thread = undefined;
    const Caller = struct {
        fn call(cl: *Client, out: *?anyerror) void {
            _ = cl.root() catch |err| {
                out.* = err;
            };
        }
    };
    // Every caller queues on the mutex before the first of them reconnects.
    c.mutex.lockUncancelable(std.testing.io);
    for (&threads, &errs) |*t, *e| t.* = try std.Thread.spawn(.{}, Caller.call, .{ c, e });
    try Io.sleep(std.testing.io, .fromMilliseconds(50), .awake);
    const t0 = Io.Clock.Timestamp.now(std.testing.io, .awake);
    c.mutex.unlock(std.testing.io);
    for (threads) |t| t.join();
    const waited = msSince(t0);
    var timeouts: usize = 0;
    for (errs) |e| {
        try std.testing.expect(e != null);
        if (e.? == error.Timeout) timeouts += 1;
    }
    // One reconnect's wait for all four, not four in turn (1200 ms).
    try std.testing.expect(timeouts == 0 or timeouts == n);
    try std.testing.expect(waited < 700);
}

// ----- whole-file reads without a server -----

test "a READ asks for chunk, or what the granted reply carries when that is less" {
    var c: Client = undefined;
    c.opts = .{ .chunk = 1 << 20 };
    c.max_response = (1 << 20) + 4096; // barge's grant
    try std.testing.expectEqual(@as(u32, 1 << 20), c.readCount());
    c.opts.chunk = 2 << 20;
    try std.testing.expectEqual(@as(u32, 1 << 20), c.readCount());
    c.max_response = 64 * 1024;
    try std.testing.expectEqual(@as(u32, 60 * 1024), c.readCount());
    c.max_response = 4096; // too small for the header room: half, never 0 and never an underflow
    try std.testing.expectEqual(@as(u32, 2048), c.readCount());
    c.opts.chunk = 0;
    try std.testing.expectEqual(@as(u32, 1), c.readCount());
}

test "ranges that arrive out of order merge into one" {
    const gpa = std.testing.allocator;
    var f: Client.FileRead = .{};
    defer f.deinit(gpa);
    try f.cover(gpa, 8, 12);
    try f.cover(gpa, 0, 2);
    try f.cover(gpa, 14, 16);
    try std.testing.expectEqual(@as(usize, 3), f.covered.items.len);
    try f.cover(gpa, 3, 9); // overlaps one, leaves a hole at 2
    try std.testing.expectEqual(@as(usize, 3), f.covered.items.len);
    try f.cover(gpa, 2, 3); // touches both neighbours
    try f.cover(gpa, 12, 14);
    try std.testing.expectEqual(@as(usize, 1), f.covered.items.len);
    try std.testing.expectEqual(Client.FileRead.Range{ .start = 0, .end = 16 }, f.covered.items[0]);
}

/// Lands one reply for a READ of `asked` bytes at `offset` of `file`, as a server that returns up to `cap` bytes would.
fn landFrom(f: *Client.FileRead, file: []const u8, hint: u64, offset: u64, asked: u32, cap: u32, step: u32) !?Client.FileRead.Want {
    const from: usize = @intCast(@min(offset, file.len));
    const n = @min(asked, cap, file.len - from);
    return f.land(std.testing.allocator, hint, offset, asked, file[from..][0..n], from + n >= file.len, step);
}

fn expectFile(f: *Client.FileRead, want: []const u8) !void {
    try std.testing.expect(f.done());
    const got = try f.finish(std.testing.allocator);
    defer std.testing.allocator.free(got);
    try std.testing.expectEqualStrings(want, got);
}

test "full READs give the file, in order or not" {
    const gpa = std.testing.allocator;
    const file = "0123456789";
    for ([_][3]u64{ .{ 0, 4, 8 }, .{ 8, 4, 0 }, .{ 4, 8, 0 } }) |order| {
        var f: Client.FileRead = .{};
        defer f.deinit(gpa);
        for ([_]u64{ 0, 4, 8 }) |off| _ = f.ask(off, 4);
        for (order) |off| try std.testing.expectEqual(@as(?Client.FileRead.Want, null), try landFrom(&f, file, 10, off, 4, 4, 4));
        try expectFile(&f, file);
    }
}

test "a short READ is asked again from where it stopped" {
    const gpa = std.testing.allocator;
    var f: Client.FileRead = .{};
    defer f.deinit(gpa);
    _ = f.ask(0, 8);
    const more = (try landFrom(&f, "01234567", 8, 0, 8, 3, 8)).?;
    try std.testing.expectEqual(Client.FileRead.Want{ .offset = 3, .count = 5 }, more);
    try std.testing.expect(!f.done());
    const again = (try landFrom(&f, "01234567", 8, 3, 5, 3, 8)).?;
    try std.testing.expectEqual(Client.FileRead.Want{ .offset = 6, .count = 2 }, again);
    try std.testing.expectEqual(@as(?Client.FileRead.Want, null), try landFrom(&f, "01234567", 8, 6, 2, 3, 8));
    try expectFile(&f, "01234567");
}

test "a file that shrank ends where a READ says, and a READ past that end does not move it" {
    const gpa = std.testing.allocator;
    const file = "012345"; // the hint said 12
    for ([_][3]u64{ .{ 8, 4, 0 }, .{ 0, 4, 8 }, .{ 4, 0, 8 } }) |order| {
        var f: Client.FileRead = .{};
        defer f.deinit(gpa);
        for ([_]u64{ 0, 4, 8 }) |off| _ = f.ask(off, 4);
        for (order) |off| try std.testing.expectEqual(@as(?Client.FileRead.Want, null), try landFrom(&f, file, 12, off, 4, 4, 4));
        try std.testing.expectEqual(@as(?u64, 6), f.eof);
        try expectFile(&f, file);
    }
}

test "a file that grew past its hint is read on until a READ says eof" {
    const gpa = std.testing.allocator;
    const file = "0123456789abcdefghij";
    var f: Client.FileRead = .{};
    defer f.deinit(gpa);
    var want: ?Client.FileRead.Want = f.ask(0, 4); // the hint said 4
    var reads: usize = 0;
    while (want) |w| : (reads += 1) want = try landFrom(&f, file, 4, w.offset, w.count, 4, 4);
    try std.testing.expectEqual(@as(usize, 5), reads); // the fifth ends at the end and says so
    try expectFile(&f, file);
}

test "bytes past a reported end are dropped, and a gap leaves the file unfinished" {
    const gpa = std.testing.allocator;
    var f: Client.FileRead = .{};
    defer f.deinit(gpa);
    for ([_]u64{ 0, 4, 8 }) |off| _ = f.ask(off, 4);
    try std.testing.expectEqual(@as(?Client.FileRead.Want, null), try f.land(gpa, 12, 4, 4, "45", true, 4)); // eof at 6
    try std.testing.expectEqual(@as(?Client.FileRead.Want, null), try f.land(gpa, 12, 8, 4, "89ab", false, 4)); // past it: ignored
    try std.testing.expect(!f.done()); // 0 to 4 has not come
    try std.testing.expectEqual(@as(?Client.FileRead.Want, null), try f.land(gpa, 12, 0, 4, "0123XYZ", false, 4)); // more than asked: kept as asked
    try expectFile(&f, "012345");
}

test "a reply longer than its READ is kept as far as asked, and its eof is not believed" {
    const gpa = std.testing.allocator;
    var f: Client.FileRead = .{};
    defer f.deinit(gpa);
    _ = f.ask(0, 4);
    const more = (try f.land(gpa, 4, 0, 4, "012345", true, 4)).?;
    try std.testing.expectEqual(Client.FileRead.Want{ .offset = 4, .count = 4 }, more);
    try std.testing.expectEqual(@as(?Client.FileRead.Want, null), try f.land(gpa, 4, 4, 4, "45", true, 4));
    try expectFile(&f, "012345");
}

test "an empty file, and a READ that returns nothing short of the end" {
    const gpa = std.testing.allocator;
    var f: Client.FileRead = .{};
    defer f.deinit(gpa);
    _ = f.ask(0, 4);
    try std.testing.expectEqual(@as(?Client.FileRead.Want, null), try f.land(gpa, 0, 0, 4, "", true, 4));
    try expectFile(&f, "");
    var g: Client.FileRead = .{};
    defer g.deinit(gpa);
    _ = g.ask(0, 4);
    try std.testing.expectError(error.IncompleteRead, g.land(gpa, 0, 0, 4, "", false, 4));
}

/// A server for ReadJob without a socket: it decodes the compounds ReadJob builds and answers them from `files`.
const FakeServer = struct {
    files: []const struct { []const u8, []const u8 },
    /// The most bytes one READ returns, below what was asked: a server's own limit.
    cap: u32 = std.math.maxInt(u32),
    /// Report eof only to a READ that returns nothing, as some servers do for a READ that ends exactly at the end.
    lazy_eof: bool = false,
    /// The client's slots: the most READs in one round, as runBatch sends them.
    slots: usize = std.math.maxInt(usize),
    reads: usize = 0,
    getattrs: usize = 0,
    largest_ask: u32 = 0,

    fn answer(s: *FakeServer, gpa: std.mem.Allocator, request: []const u8) ![]u8 {
        var r: xdr.Reader = .{ .data = request };
        var w: xdr.Writer = .{ .gpa = gpa };
        errdefer w.deinit();
        try w.word(@intFromEnum(Op.sequence));
        try w.word(0);
        try w.fixed(&@as([36]u8, @splat(0))); // session, sequenceid, slotid, highest, target highest, status flags
        try std.testing.expectEqual(@intFromEnum(Op.putfh), try r.word());
        _ = try r.bytes();
        try w.word(@intFromEnum(Op.putfh));
        try w.word(0);
        try std.testing.expectEqual(@intFromEnum(Op.lookup), try r.word());
        const name = try r.bytes();
        try w.word(@intFromEnum(Op.lookup));
        const file = for (s.files) |f| {
            if (std.mem.eql(u8, f[0], name)) break f[1];
        } else {
            try w.word(2); // NOENT
            return w.list.toOwnedSlice(gpa);
        };
        try w.word(0);
        var op = try r.word();
        if (op == @intFromEnum(Op.getattr)) {
            s.getattrs += 1;
            for (0..try r.word()) |_| _ = try r.word();
            try w.word(op);
            try w.word(0);
            try w.word(1);
            try w.word(1 << Attr.size);
            var size: [8]u8 = undefined;
            std.mem.writeInt(u64, &size, file.len, .big);
            try w.bytes(&size);
            op = try r.word();
        }
        try std.testing.expectEqual(@intFromEnum(Op.read), op);
        _ = try r.fixed(16); // stateid
        const offset = try r.hyper();
        const asked = try r.word();
        s.reads += 1;
        s.largest_ask = @max(s.largest_ask, asked);
        const from: usize = @intCast(@min(offset, file.len));
        const n = @min(asked, s.cap, file.len - from);
        const eof = if (s.lazy_eof) n == 0 else from + n >= file.len;
        try w.word(op);
        try w.word(0);
        try w.word(@intFromBool(eof));
        try w.bytes(file[from..][0..n]);
        return w.list.toOwnedSlice(gpa);
    }
};

/// readMany against a FakeServer, a round at a time as runBatch sends them, at most `slots` READs to a round and none
/// that runBatch would skip, each round's replies taken last first. With `lost_after`, the batch stops after that many
/// rounds and is run again from the start, as after a lost session. Returns the rounds of the last run.
fn readFake(s: *FakeServer, names: []const []const u8, sizes: []const ?u64, chunk: u32, grant: u32, out: []ReadResult, lost_after: ?usize) !usize {
    const gpa = std.testing.allocator;
    const c = try gpa.create(Client);
    defer gpa.destroy(c);
    c.* = .{ .io = undefined, .gpa = gpa, .opts = .{ .chunk = chunk }, .addr = undefined, .host = &.{}, .xid = 0, .max_response = grant };
    const known = try gpa.dupe(?u64, sizes);
    defer gpa.free(known);
    const files = try gpa.alloc(Client.FileRead, names.len);
    defer gpa.free(files);
    @memset(files, .{});
    defer for (files) |*f| f.deinit(gpa);
    const errs = try gpa.alloc(?anyerror, names.len);
    defer gpa.free(errs);
    var job: Client.ReadJob = .{ .c = c, .gpa = gpa, .dir = .{}, .names = names, .known = known, .files = files, .errs = errs };
    defer job.pieces.deinit(gpa);
    var rounds: usize = 0;
    var runs: usize = if (lost_after != null) 2 else 1;
    while (runs > 0) : (runs -= 1) {
        try job.reset();
        rounds = 0;
        var next: usize = 0;
        while (next < job.count()) : (rounds += 1) {
            if (runs == 2 and rounds == lost_after.?) break;
            const Sent = struct { piece: usize, reply: []u8 };
            var sent: std.ArrayList(Sent) = .empty;
            defer {
                for (sent.items) |x| gpa.free(x.reply);
                sent.deinit(gpa);
            }
            while (next < job.count() and sent.items.len < s.slots) : (next += 1) {
                if (job.needless(next)) continue;
                var req: Client.Request = .{ .w = .{ .gpa = gpa }, .xid = 0, .slot = null, .count_at = 0 };
                defer req.deinit();
                try job.build(next, &req);
                try sent.ensureUnusedCapacity(gpa, 1);
                sent.appendAssumeCapacity(.{ .piece = next, .reply = try s.answer(gpa, req.w.list.items) });
            }
            if (sent.items.len == 0) break;
            var k = sent.items.len;
            while (k > 0) {
                k -= 1;
                const x = sent.items[k];
                var rep: Client.Reply = .{ .buf = x.reply, .r = .{ .data = x.reply }, .xid = 0, .status = 0, .count = 0 };
                job.take(x.piece, &rep) catch |err| switch (err) {
                    error.OutOfMemory => return err,
                    else => job.failed(x.piece, err),
                };
            }
        }
    }
    try job.results(out);
    return rounds;
}

fn expectResult(r: ReadResult, want: []const u8) !void {
    defer if (r.bytes) |b| std.testing.allocator.free(b);
    if (r.err) |e| return e;
    try std.testing.expectEqualStrings(want, r.bytes.?);
}

const photo = "0123456789abcdefghijklmnopqrstuvwxyz"; // 36 bytes, nine READs of 4

test "readMany with right sizes sends every READ in one round and takes the replies in any order" {
    var s: FakeServer = .{ .files = &.{ .{ "a", photo }, .{ "empty", "" }, .{ "b", photo[0..10] } } };
    var out: [3]ReadResult = undefined;
    const rounds = try readFake(&s, &.{ "a", "empty", "b" }, &.{ 36, 0, 10 }, 4, 1 << 20, &out, null);
    try expectResult(out[0], photo);
    try expectResult(out[1], "");
    try expectResult(out[2], photo[0..10]);
    try std.testing.expectEqual(@as(usize, 1), rounds);
    try std.testing.expectEqual(@as(usize, 9 + 1 + 3), s.reads);
    try std.testing.expectEqual(@as(usize, 0), s.getattrs);
}

test "readMany with stale sizes reads a shrunk file to its end and a grown one until eof" {
    var s: FakeServer = .{ .files = &.{ .{ "shrank", photo[0..6] }, .{ "grew", photo }, .{ "was-empty", photo[0..5] } } };
    var out: [3]ReadResult = undefined;
    _ = try readFake(&s, &.{ "shrank", "grew", "was-empty" }, &.{ 36, 10, 0 }, 4, 1 << 20, &out, null);
    try expectResult(out[0], photo[0..6]);
    try expectResult(out[1], photo);
    try expectResult(out[2], photo[0..5]);
}

test "readMany with unknown sizes asks GETATTR once per file, then reads the rest together" {
    var s: FakeServer = .{ .files = &.{ .{ "a", photo }, .{ "empty", "" }, .{ "small", "abc" } } };
    var out: [3]ReadResult = undefined;
    const rounds = try readFake(&s, &.{ "a", "empty", "small" }, &.{ null, null, null }, 4, 1 << 20, &out, null);
    try expectResult(out[0], photo);
    try expectResult(out[1], "");
    try expectResult(out[2], "abc");
    try std.testing.expectEqual(@as(usize, 2), rounds);
    try std.testing.expectEqual(@as(usize, 3), s.getattrs);
    try std.testing.expectEqual(@as(usize, 9 + 1 + 1), s.reads);
}

test "readMany against a server that caps every READ asks again from where each stopped" {
    for ([_]?u64{ 36, null, 3 }) |hint| {
        var s: FakeServer = .{ .files = &.{.{ "a", photo }}, .cap = 3 };
        var out: [1]ReadResult = undefined;
        _ = try readFake(&s, &.{"a"}, &.{hint}, 8, 1 << 20, &out, null);
        try expectResult(out[0], photo);
    }
}

test "readMany asks no READ for more than the granted reply carries, and plans its pieces by that" {
    const big: [20000]u8 = @splat('x');
    var s: FakeServer = .{ .files = &.{.{ "big", &big }} };
    var out: [1]ReadResult = undefined;
    const rounds = try readFake(&s, &.{"big"}, &.{20000}, 1 << 20, 3 * 4096, &out, null);
    try expectResult(out[0], &big);
    try std.testing.expectEqual(@as(u32, 8192), s.largest_ask);
    try std.testing.expectEqual(@as(usize, 3), s.reads);
    try std.testing.expectEqual(@as(usize, 1), rounds);
}

test "readMany against a server that says eof only past the end" {
    var s: FakeServer = .{ .files = &.{ .{ "a", photo }, .{ "b", photo[0..10] } }, .lazy_eof = true };
    var out: [2]ReadResult = undefined;
    _ = try readFake(&s, &.{ "a", "b" }, &.{ 36, null }, 4, 1 << 20, &out, null);
    try expectResult(out[0], photo);
    try expectResult(out[1], photo[0..10]);
}

test "readMany run again after a lost session starts each file over" {
    var s: FakeServer = .{ .files = &.{ .{ "grew", photo }, .{ "a", photo[0..12] } }, .cap = 3 };
    var out: [2]ReadResult = undefined;
    _ = try readFake(&s, &.{ "grew", "a" }, &.{ 4, 12 }, 4, 1 << 20, &out, 2);
    try expectResult(out[0], photo);
    try expectResult(out[1], photo[0..12]);
}

test "a size hint far above the file costs one round of READs past the end, and no buffer of its size" {
    // A 36-byte file whose hint says 64 times that: 576 READs of 4 planned. Eight slots: the second round finds the
    // end, and every READ after it is skipped rather than sent to come back empty.
    var s: FakeServer = .{ .files = &.{.{ "a", photo }}, .slots = 8 };
    var out: [1]ReadResult = undefined;
    const rounds = try readFake(&s, &.{"a"}, &.{64 * photo.len}, 4, 1 << 20, &out, null);
    try expectResult(out[0], photo);
    try std.testing.expectEqual(@as(usize, 2), rounds);
    try std.testing.expectEqual(@as(usize, 16), s.reads);
    // A hint no allocator gives, as one of 4 GiB or more is on 32-bit ARM: the buffer is sized by the bytes instead.
    const gpa = std.testing.allocator;
    var f: Client.FileRead = .{};
    defer f.deinit(gpa);
    for ([_]u64{ 0, 4, 8 }) |off| _ = f.ask(off, 4);
    for ([_]u64{ 0, 4, 8 }) |off| _ = try landFrom(&f, "0123456789", std.math.maxInt(u64), off, 4, 4, 4);
    try std.testing.expect(f.buf.len < 64);
    try expectFile(&f, "0123456789");
}

test "readMany fails a missing file alone, and a file whose READs make no progress" {
    var s: FakeServer = .{ .files = &.{.{ "a", photo }} };
    var out: [2]ReadResult = undefined;
    _ = try readFake(&s, &.{ "a", "gone" }, &.{ 36, 5 }, 4, 1 << 20, &out, null);
    try expectResult(out[0], photo);
    try std.testing.expectEqual(@as(?anyerror, error.NotFound), out[1].err);
    try std.testing.expectEqual(@as(?[]u8, null), out[1].bytes);
    var stuck: FakeServer = .{ .files = &.{.{ "a", photo }}, .cap = 0 };
    var out2: [1]ReadResult = undefined;
    _ = try readFake(&stuck, &.{"a"}, &.{36}, 4, 1 << 20, &out2, null);
    try std.testing.expectEqual(@as(?anyerror, error.IncompleteRead), out2[0].err);
}
