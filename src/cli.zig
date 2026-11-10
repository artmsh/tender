//! tender ls|stat|cat|walk nfs://host[:port]/path [--owner NAME] [--identity ID|drawn|auto] [--timeout MS] [--sys] [--port N] [-v]
const std = @import("std");
const tender = @import("tender");

const usage =
    \\usage: tender <command> nfs://host[:port]/path [options]
    \\  ls      list the directory: kind, size, mtime, name
    \\  stat    the attributes of one file or directory
    \\  cat     write the file to stdout
    \\  walk    list every directory below the path, all of a level at once, and print counts
    \\options: --port N (2049)  --owner NAME (tender)  --timeout MS (10000)  --sys (AUTH_SYS)  --print (walk: every path)
    \\         --identity ID (a fixed EXCHANGE_ID identity; `drawn` for one drawn per run; default `auto`:
    \\           NAME/<host id>/<slot>, its lock directory $TENDER_LOCK_DIR, $XDG_RUNTIME_DIR/tender, $TMPDIR/tender-<uid>
    \\           or /tmp/tender-<uid>)
    \\         -v (session log, the identity among it)
    \\
;

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 3) {
        std.debug.print("{s}", .{usage});
        std.process.exit(2);
    }
    const command = args[1];
    const url_arg = args[2];
    var opts: tender.Options = .{};
    var default_port: u16 = 2049;
    var print_paths = false;
    var hostname_buf: [std.posix.HOST_NAME_MAX]u8 = undefined;
    var k: usize = 3;
    while (k < args.len) : (k += 1) {
        const a = args[k];
        if (std.mem.eql(u8, a, "-v")) {
            opts.log = true;
        } else if (std.mem.eql(u8, a, "--sys")) {
            opts.auth = tender.Auth.current(&hostname_buf);
        } else if (std.mem.eql(u8, a, "--print")) {
            print_paths = true;
        } else if (k + 1 < args.len and std.mem.eql(u8, a, "--owner")) {
            k += 1;
            opts.owner = args[k];
        } else if (k + 1 < args.len and std.mem.eql(u8, a, "--identity")) {
            k += 1;
            opts.identity = if (std.mem.eql(u8, args[k], "drawn"))
                .drawn
            else if (std.mem.eql(u8, args[k], "auto"))
                .auto
            else
                .{ .fixed = args[k] };
        } else if (k + 1 < args.len and std.mem.eql(u8, a, "--timeout")) {
            k += 1;
            opts.timeout_ms = try std.fmt.parseInt(u32, args[k], 10);
        } else if (k + 1 < args.len and std.mem.eql(u8, a, "--port")) {
            k += 1;
            default_port = try std.fmt.parseInt(u16, args[k], 10);
        } else {
            std.debug.print("unknown option {s}\n{s}", .{ a, usage });
            std.process.exit(2);
        }
    }
    const url = tender.parseUrl(url_arg, default_port) orelse {
        std.debug.print("not an nfs:// url: {s}\n", .{url_arg});
        std.process.exit(2);
    };
    // Turned away before connect, so that a mistyped command leaves no client behind on the server.
    for ([_][]const u8{ "ls", "stat", "cat", "walk" }) |known| {
        if (std.mem.eql(u8, command, known)) break;
    } else {
        std.debug.print("unknown command {s}\n{s}", .{ command, usage });
        std.process.exit(2);
    }

    const t0 = std.Io.Clock.Timestamp.now(io, .awake);
    const c = tender.Client.connect(io, gpa, url.host, url.port, opts) catch |err| {
        std.debug.print("tender: cannot make a session with {s}:{d}: {s}\n", .{ url.host, url.port, @errorName(err) });
        std.process.exit(1);
    };
    defer c.close();
    const t1 = std.Io.Clock.Timestamp.now(io, .awake);
    run(io, gpa, c, command, url, print_paths, t0, t1) catch |err| {
        if (c.last_status != 0) {
            std.debug.print("tender: {s} {s}: {s} (NFS4ERR {d} {s})\n", .{ command, url_arg, @errorName(err), c.last_status, tender.statusName(c.last_status) });
        } else std.debug.print("tender: {s} {s}: {s}\n", .{ command, url_arg, @errorName(err) });
        // exit skips the deferred close. A run that left without DESTROY_CLIENTID would hold its client record until
        // the next run took its slot or the lease ran out, and barge has only so many; with a drawn identity, until
        // the lease ran out.
        c.close();
        std.process.exit(1);
    };
}

fn run(io: std.Io, gpa: std.mem.Allocator, c: *tender.Client, command: []const u8, url: tender.Url, print_paths: bool, t0: std.Io.Clock.Timestamp, t1: std.Io.Clock.Timestamp) !void {

    var out_buf: [64 * 1024]u8 = undefined;
    var out = std.Io.File.stdout().writer(io, &out_buf);
    const w = &out.interface;
    defer w.flush() catch {};

    if (std.mem.eql(u8, command, "ls")) {
        const dir = try c.lookup(null, url.path);
        const entries = try c.listDir(gpa, dir);
        defer tender.Client.freeEntries(gpa, entries);
        std.mem.sort(tender.Entry, entries, {}, struct {
            fn lt(_: void, a: tender.Entry, b: tender.Entry) bool {
                return std.mem.lessThan(u8, a.name, b.name);
            }
        }.lt);
        for (entries) |e| {
            try w.print("{s:<5} {d:>12} {d} {s}{s}\n", .{ kindName(e.attrs.kind), e.attrs.size, e.attrs.mtime_ms, e.name, if (e.attrs.rdattr_error != 0) " (rdattr_error)" else "" });
        }
        const t2 = std.Io.Clock.Timestamp.now(io, .awake);
        std.debug.print("{d} entries; session {d} ms, listing {d} ms; {d} slots, {d}-byte replies\n", .{ entries.len, ms(t0, t1), ms(t1, t2), c.slots, c.max_response });
    } else if (std.mem.eql(u8, command, "stat")) {
        const fh = try c.lookup(null, url.path);
        const a = try c.getattr(fh, null);
        try w.print("kind {s}\nsize {d}\nmtime_ms {d}\nctime_ms {d}\natime_ms {d}\nfileid {d}\nmode {o}\nnumlinks {d}\nchange {d}\nfh {x}\n", .{ kindName(a.kind), a.size, a.mtime_ms, a.ctime_ms, a.atime_ms, a.fileid, a.mode, a.numlinks, a.change, fh.slice() });
    } else if (std.mem.eql(u8, command, "cat")) {
        const bytes = try c.readPath(gpa, url.path);
        defer gpa.free(bytes);
        try w.writeAll(bytes);
        try w.flush();
        const t2 = std.Io.Clock.Timestamp.now(io, .awake);
        std.debug.print("{d} bytes in {d} ms\n", .{ bytes.len, ms(t1, t2) });
    } else if (std.mem.eql(u8, command, "walk")) {
        const start = try c.lookup(null, url.path);
        var level: std.ArrayList(Named) = .empty;
        defer level.deinit(gpa);
        try level.append(gpa, .{ .path = try gpa.dupe(u8, url.path), .fh = start });
        var files: usize = 0;
        var dirs: usize = 0;
        var unread: usize = 0;
        var bytes: u64 = 0;
        var compounds: usize = 0;
        while (level.items.len > 0) {
            const fhs = try gpa.alloc(tender.Fh, level.items.len);
            defer gpa.free(fhs);
            for (level.items, 0..) |n, i| fhs[i] = n.fh;
            const lists = try gpa.alloc([]tender.Entry, level.items.len);
            defer gpa.free(lists);
            const errs = try gpa.alloc(?anyerror, level.items.len);
            defer gpa.free(errs);
            // Every list is written, empty for a directory that failed, also when the whole batch did (a stalled
            // server fails every directory of the level), so each failure is one unread directory.
            try c.listManyWithErrors(gpa, fhs, lists, errs);
            compounds += level.items.len;
            var next: std.ArrayList(Named) = .empty;
            for (level.items, lists, errs) |n, entries, err| {
                defer tender.Client.freeEntries(gpa, entries);
                if (err != null) unread += 1;
                for (entries) |e| {
                    if (e.attrs.rdattr_error != 0) continue;
                    if (std.mem.startsWith(u8, e.name, ".")) continue;
                    switch (e.attrs.kind) {
                        .dir => {
                            dirs += 1;
                            try next.append(gpa, .{ .path = try join(gpa, n.path, e.name), .fh = e.attrs.fh });
                        },
                        .reg => {
                            files += 1;
                            bytes += e.attrs.size;
                            if (print_paths) try w.print("{s}/{s}\t{d}\t{d}\n", .{ n.path, e.name, e.attrs.size, e.attrs.mtime_ms });
                        },
                        else => {},
                    }
                }
                gpa.free(n.path);
            }
            level.deinit(gpa);
            level = next;
        }
        const t2 = std.Io.Clock.Timestamp.now(io, .awake);
        std.debug.print("{d} files, {d} directories, {d:.1} MB, {d} unread; {d} READDIR compounds in {d} ms ({d} ms to make the session); {d} slots, {d}-byte replies\n", .{ files, dirs, @as(f64, @floatFromInt(bytes)) / 1e6, unread, compounds, ms(t1, t2), ms(t0, t1), c.slots, c.max_response });
    } else {
        std.debug.print("unknown command {s}\n{s}", .{ command, usage });
        std.process.exit(2);
    }
}

const Named = struct { path: []u8, fh: tender.Fh };

fn join(gpa: std.mem.Allocator, a: []const u8, b: []const u8) ![]u8 {
    if (a.len == 0) return gpa.dupe(u8, b);
    return std.fmt.allocPrint(gpa, "{s}/{s}", .{ a, b });
}

fn ms(from: std.Io.Clock.Timestamp, to: std.Io.Clock.Timestamp) i64 {
    return from.durationTo(to).raw.toMilliseconds();
}

/// The RFC name of a file type, or "unknown" for 0 (none sent) and numbers no RFC names.
fn kindName(k: tender.Kind) []const u8 {
    return std.enums.tagName(tender.Kind, k) orelse "unknown";
}
