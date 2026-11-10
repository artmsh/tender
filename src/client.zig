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

pub const Options = struct {
    /// A name for the client: the tag on every compound, sent as it is, which the server shows in its log. It is not the
    /// client's identity to the server: EXCHANGE_ID sends the owner plus a suffix drawn for each Client (`identity`), so
    /// clients that share a name, in one process, in several, or on several machines, do not end each other's sessions.
    owner: []const u8 = "tender",
    auth: Auth = .none,
    /// 1 for NFSv4.1, 2 for NFSv4.2. Nothing this client sends differs between them.
    minor: u32 = 2,
    /// Slots asked for; the server may grant fewer.
    slots: u32 = 64,
    /// Bytes per READ, and the reply size asked for: chunk plus 4 KiB of headers.
    chunk: u32 = 1 << 20,
    /// A TCP connect or a reply that does not come within this many milliseconds fails with Timeout and gives up the
    /// connection; 0 waits forever for a reply, and as long as the OS allows for a connect. The connect is bounded by
    /// running it as a concurrent task of the Io, so with an Io that cannot run one it too waits as long as the OS allows.
    timeout_ms: u32 = 10_000,
    /// Send RECLAIM_COMPLETE after CREATE_SESSION. A client that never OPENs or LOCKs does not owe one (§18.51), and some servers write a record to disk when they get it.
    /// Every Client has an identity of its own, so a server that keeps such a record per client (barge#6) keeps one for every
    /// connection ever made, none of which will come back to reclaim anything: leave this off unless the server demands it.
    reclaim_complete: bool = false,
    /// Print one line per session event to stderr.
    log: bool = false,
};

/// How many identities this process has drawn without a random source, so that two Clients made in one clock tick
/// still differ. u32: 32-bit ARM has no 64-bit atomics, and two draws only need different counts, so wrapping is fine.
var fallback_draws: std.atomic.Value(u32) = .init(0);

/// 64 bits for a Client's identity that no other Client, in this process or elsewhere, should draw. They come from the
/// operating system through the Io (arc4random, getrandom or /dev/urandom, with or without libc, Linux armv7 included);
/// where it has none to give, such as an Io without entropy, from both clocks, a count of draws and `salt`, mixed.
fn identitySuffix(io: Io, salt: usize) u64 {
    var suffix: u64 = undefined;
    io.randomSecure(std.mem.asBytes(&suffix)) catch {
        const parts: [4]u64 = .{
            @bitCast(@as(i64, @truncate(Io.Clock.Timestamp.now(io, .real).raw.toNanoseconds()))),
            @bitCast(@as(i64, @truncate(Io.Clock.Timestamp.now(io, .awake).raw.toNanoseconds()))),
            fallback_draws.fetchAdd(1, .monotonic),
            salt,
        };
        suffix = std.hash.Wyhash.hash(0, std.mem.asBytes(&parts));
    };
    return suffix;
}

/// A co_ownerid: `<owner>/<suffix in 16 hex digits>`, the owner cut short where the whole would pass opaque_limit.
/// The cut may split a UTF-8 sequence; co_ownerid is opaque, and the tag keeps the owner whole.
fn formatIdentity(buf: *[opaque_limit]u8, owner: []const u8, suffix: u64) []u8 {
    const tail = "/".len + 16;
    const name = owner[0..@min(owner.len, opaque_limit - tail)];
    return std.fmt.bufPrint(buf, "{s}/{x:0>16}", .{ name, suffix }) catch unreachable;
}

pub const Error = error{
    ShortReply,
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
    /// The EXCHANGE_ID co_ownerid, `<owner>/<16 hex digits>`, drawn once in connect and kept for the life of the Client.
    /// The verifier changes with every open, so a reopen is this client restarting and replaces its own dead session
    /// (RFC 8881 §18.35.4 case 5); no other client, in this process or another, has the same identity to end it with.
    identity_buf: [opaque_limit]u8 = undefined,
    identity_len: u16 = 0,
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

    /// Connect and make a session: EXCHANGE_ID, CREATE_SESSION, and a GETATTR of the root for lease_time. A session lost
    /// during this handshake is not tried again: no other client has this one's identity, so only the server can have
    /// dropped it, and a caller is better told so than made to wait a second handshake.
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
        c.identity_len = @intCast(formatIdentity(&c.identity_buf, c.owner, identitySuffix(io, @intFromPtr(c))).len);
        c.seqids = try gpa.alloc(u32, opts.slots);
        errdefer gpa.free(c.seqids);
        try c.open();
        return c;
    }

    /// The co_ownerid this Client sends in EXCHANGE_ID, `<owner>/<16 hex digits>`.
    pub fn identity(c: *const Client) []const u8 {
        return c.identity_buf[0..c.identity_len];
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

    /// The TCP connect, given up after timeout_ms with error.Timeout. A host that drops packets would otherwise hold
    /// the caller for the OS's own connect timeout, 75 s on macOS, and the socket's receive timeout is no help because
    /// it is set after the connect. Zig 0.17's threaded Io panics on a connect with a timeout option, so the connect
    /// runs as a task of its own while this thread waits for it until the deadline, then cancels it: the Io interrupts
    /// the connect with a signal and closes the socket. A connect that ran out of time counts as a death by timeout,
    /// so that callers queued on the mutex behind a reopen fail at once instead of each waiting out its own connect.
    /// With 0, or an Io that cannot run a task concurrently, the connect waits as long as the OS allows.
    fn dial(c: *Client) !Io.net.Stream {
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
            if (e == error.Timeout) {
                c.log("no connection to {s}:{d} in {d} ms", .{ c.host, c.addr.getPort(), c.opts.timeout_ms });
                c.died_of_timeout = true;
                _ = c.deaths.fetchAdd(1, .release);
            }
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

    /// DESTROY_SESSION, DESTROY_CLIENTID, close: leave no lease for the server to wait out. Frees the client.
    pub fn close(c: *Client) void {
        c.stop.store(true, .release);
        c.mutex.lockUncancelable(c.io);
        if (!c.dead) c.goodbye();
        if (c.stream_open) c.stream.close(c.io);
        c.stream_open = false;
        c.dead = true;
        c.mutex.unlock(c.io);
        if (c.keep_alive) |t| t.join();
        c.gpa.free(c.seqids);
        c.gpa.free(c.host);
        c.gpa.free(c.owner);
        c.gpa.destroy(c);
    }

    fn goodbye(c: *Client) void {
        var req = c.begin(null) catch return;
        req.op(.destroy_session) catch return;
        req.w.fixed(&c.session) catch return;
        c.send(&req) catch return;
        var rep = c.receive(c.gpa) catch return;
        c.gpa.free(rep.buf);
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
        if (mark & 0x80000000 == 0) return error.Fragmented;
        const len = mark & 0x7fffffff;
        const buf = try gpa.alloc(u8, len);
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
            const maxcount = j.c.max_response - header_room;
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

    /// The batch behind listManyWithErrors. When it fails it has freed every entry it read and written nothing to out.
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

    const ReadJob = struct {
        c: *Client,
        gpa: std.mem.Allocator,
        dir: Fh,
        names: []const []const u8,
        known: []?u64,
        bufs: []?[]u8,
        errs: []?anyerror,
        pieces: std.ArrayList(ReadPiece) = .empty,
        const ReadPiece = struct { file: usize, offset: u64 };

        fn reset(j: *ReadJob) !void {
            for (j.bufs) |*b| if (b.*) |x| {
                j.gpa.free(x);
                b.* = null;
            };
            @memset(j.errs, null);
            j.pieces.clearRetainingCapacity();
            for (j.names, 0..) |_, i| {
                const total = j.known[i] orelse j.c.opts.chunk;
                var off: u64 = 0;
                while (off < total or (off == 0 and total == 0)) : (off += j.c.opts.chunk) {
                    try j.pieces.append(j.gpa, .{ .file = i, .offset = off });
                    if (total == 0) break;
                }
            }
        }
        fn count(j: *ReadJob) usize {
            return j.pieces.items.len;
        }
        fn build(j: *ReadJob, i: usize, req: *Request) !void {
            const p = j.pieces.items[i];
            try req.op(.putfh);
            try req.w.bytes(j.dir.slice());
            try req.op(.lookup);
            try req.w.bytes(j.names[p.file]);
            if (j.known[p.file] == null) {
                try req.op(.getattr);
                try writeBitmap(&req.w, &.{Attr.size});
            }
            try req.op(.read);
            try req.w.fixed(&anonymous);
            try req.w.hyper(p.offset);
            try req.w.word(j.c.opts.chunk);
        }
        fn take(j: *ReadJob, i: usize, rep: *Reply) !void {
            const p = j.pieces.items[i];
            const c = j.c;
            const f = p.file;
            try rep.next(c, .sequence);
            try rep.skipSequence();
            try rep.next(c, .putfh);
            try rep.next(c, .lookup);
            if (j.known[f] == null) {
                try rep.next(c, .getattr);
                const a = try readAttrs(&rep.r);
                j.known[f] = a.size;
                var off: u64 = c.opts.chunk;
                while (off < a.size) : (off += c.opts.chunk) try j.pieces.append(j.gpa, .{ .file = f, .offset = off });
            }
            try rep.next(c, .read);
            _ = try rep.r.word(); // eof
            const data = try rep.r.bytes();
            const total = j.known[f].?;
            if (j.bufs[f] == null) j.bufs[f] = try j.gpa.alloc(u8, std.math.cast(usize, total) orelse return error.OutOfMemory);
            if (p.offset + data.len > total) return error.ShortReply;
            @memcpy(j.bufs[f].?[@intCast(p.offset)..][0..data.len], data);
        }
        fn failed(j: *ReadJob, i: usize, err: anyerror) void {
            j.errs[j.pieces.items[i].file] = err;
        }
    };

    /// Reads several files of one directory with every READ in flight at once: PUTFH, LOOKUP, (GETATTR size), READ per megabyte. sizes[i] may be null when unknown. out[i].bytes is the file, or null with out[i].err set.
    pub fn readMany(c: *Client, gpa: std.mem.Allocator, dir: Fh, names: []const []const u8, sizes: []const ?u64, out: []ReadResult) !void {
        std.debug.assert(names.len == sizes.len and names.len == out.len);
        try c.enter();
        defer c.mutex.unlock(c.io);
        var job: ReadJob = .{ .c = c, .gpa = gpa, .dir = dir, .names = names, .known = try gpa.dupe(?u64, sizes), .bufs = try gpa.alloc(?[]u8, names.len), .errs = try gpa.alloc(?anyerror, names.len) };
        defer gpa.free(job.known);
        defer gpa.free(job.bufs);
        defer gpa.free(job.errs);
        defer job.pieces.deinit(gpa);
        @memset(job.bufs, null);
        errdefer for (job.bufs) |b| if (b) |x| gpa.free(x);
        try c.runBatch(gpa, ReadJob, &job);
        for (out, 0..) |*o, i| {
            if (job.errs[i]) |e| {
                if (job.bufs[i]) |b| gpa.free(b);
                o.* = .{ .err = e };
            } else o.* = .{ .bytes = job.bufs[i] orelse try gpa.alloc(u8, 0) };
        }
    }

    /// One file of dir, whole, in memory. size may be null.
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

    /// Up to `len` bytes of fh at offset, in one READ, and whether that reached the end.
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
        try req.w.word(@min(len, c.opts.chunk));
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
        var xids: std.ArrayList(u32) = .empty;
        defer xids.deinit(gpa);
        var attempt: u32 = 0;
        retry: while (true) : (attempt += 1) {
            if (c.dead) try c.reopen();
            try job.reset();
            xids.clearRetainingCapacity();
            var next: usize = 0;
            var in_flight: u32 = 0;
            var done: usize = 0;
            var lost = false;
            while (done < job.count()) {
                while (next < job.count() and in_flight < c.slots) : (next += 1) {
                    var req = try c.begin(in_flight); // slots 0..in_flight-1 are free this round: every round drains fully
                    try job.build(next, &req);
                    try xids.append(gpa, req.xid);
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
                    const i = for (xids.items, 0..) |x, k| {
                        if (x == rep.xid) break k;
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

test "an identity is the owner and 16 hex digits, cut to NFS4_OPAQUE_LIMIT" {
    var buf: [opaque_limit]u8 = undefined;
    try std.testing.expectEqualStrings("vitrine/00000000deadbeef", formatIdentity(&buf, "vitrine", 0xdeadbeef));
    try std.testing.expectEqualStrings("/ffffffffffffffff", formatIdentity(&buf, "", std.math.maxInt(u64)));
    const long: [2000]u8 = @splat('x');
    const id = formatIdentity(&buf, &long, 1);
    try std.testing.expectEqual(@as(usize, opaque_limit), id.len);
    try std.testing.expectStringStartsWith(id, "xxxxxxxx");
    try std.testing.expectStringEndsWith(id, "x/0000000000000001");
}

test "identities drawn one after another differ, with a random source and without" {
    try std.testing.expect(identitySuffix(std.testing.io, 0) != identitySuffix(std.testing.io, 0));
    // Io.failing has no entropy and no clock, so only the count of draws can tell these two apart.
    try std.testing.expect(identitySuffix(Io.failing, 0) != identitySuffix(Io.failing, 0));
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
