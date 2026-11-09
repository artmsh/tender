//! How glance (macOS image viewer, macos-image-viewer-zig tutorial Part 6) sits on tender: the surface
//! its inline client had, over tender.Client. Built and run against barge 0ef82fa on 2026-11-09:
//! session, a 2.8 MB original read in 5 ms, READDIR of 50 entries in 3 ms, a prefetch batch of four
//! in 32 ms, zero OPENs on the server. Drop this in place of the inline Xdr/Op/Nfs block and add
//!     .tender = .{ .path = "../tender" }   to build.zig.zon, and
//!     exe.root_module.addImport("tender", b.dependency("tender", .{ .target = target, .optimize = optimize }).module("tender"));
//! to build.zig. cine can start from the same shape.

// ---------- NFSv4.2 straight to the server, through the tender package ----------
const tender = @import("tender");

/// The same surface Part 6's inline client had, over tender.Client.
const Nfs = struct {
    client: *tender.Client,
    gpa: std.mem.Allocator,

    const port_default: u16 = 20490;
    const Fh = tender.Fh;
    const Entry = struct { name: []const u8, size: u64 };

    fn connect(io: Io, gpa: std.mem.Allocator, host: []const u8, port: u16) !*Nfs {
        const n = try gpa.create(Nfs);
        errdefer gpa.destroy(n);
        n.* = .{ .client = try tender.Client.connect(io, gpa, host, port, .{ .owner = "glance", .timeout_ms = 0, .log = true }), .gpa = gpa };
        return n;
    }
    /// A thread entry point in Part 6; tender runs its own lease thread, so this just starts it.
    fn keepAlive(n: *Nfs) void {
        n.client.startKeepAlive() catch {};
    }
    fn goodbye(n: *Nfs) void {
        n.client.close();
    }
    fn lookupDir(n: *Nfs, path: []const u8) !Fh {
        return n.client.lookup(null, path);
    }
    /// Regular files only; the caller filters by name.
    fn listDir(n: *Nfs, gpa: std.mem.Allocator, dir: Fh) ![]Entry {
        const all = try n.client.listDir(gpa, dir);
        defer gpa.free(all);
        var entries: std.ArrayList(Entry) = .empty;
        for (all) |e| {
            if (e.attrs.kind == .reg and e.attrs.rdattr_error == 0) {
                try entries.append(gpa, .{ .name = e.name, .size = e.attrs.size });
            } else gpa.free(e.name);
        }
        return entries.toOwnedSlice(gpa);
    }
    fn readMany(n: *Nfs, gpa: std.mem.Allocator, dir: Fh, names: []const []const u8, sizes: []const ?u64, out: []FileBytes) !void {
        const t0 = Io.Clock.Timestamp.now(n.client.io, .awake);
        const results = try gpa.alloc(tender.ReadResult, names.len);
        defer gpa.free(results);
        try n.client.readMany(gpa, dir, names, sizes, results);
        const t1 = Io.Clock.Timestamp.now(n.client.io, .awake);
        for (names, results, 0..) |name, r, i| {
            if (r.err) |err| std.debug.print("nfs: {s}: {s}\n", .{ name, @errorName(err) });
            const z = try gpa.allocSentinel(u8, name.len, 0);
            @memcpy(z, name);
            out[i] = .{ .name = z, .path = try gpa.dupe(u8, name), .bytes = r.bytes orelse &.{}, .read_ms = elapsedMs(t0, t1) };
        }
    }
    fn readOne(n: *Nfs, gpa: std.mem.Allocator, dir: Fh, name: []const u8, size: ?u64) !FileBytes {
        var out: [1]FileBytes = undefined;
        try n.readMany(gpa, dir, &.{name}, &.{size}, &out);
        if (out[0].bytes.len == 0 and (size orelse 1) != 0) {
            gpa.free(out[0].name);
            gpa.free(out[0].path);
            return error.ReadFailed;
        }
        return out[0];
    }
};

