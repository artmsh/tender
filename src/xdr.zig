//! XDR, RFC 4506: every value is big-endian, every item is padded to four bytes.
const std = @import("std");

pub const Writer = struct {
    gpa: std.mem.Allocator,
    list: std.ArrayList(u8) = .empty,

    pub fn word(w: *Writer, v: u32) !void {
        try w.list.appendSlice(w.gpa, &std.mem.toBytes(std.mem.nativeToBig(u32, v)));
    }
    pub fn hyper(w: *Writer, v: u64) !void {
        try w.list.appendSlice(w.gpa, &std.mem.toBytes(std.mem.nativeToBig(u64, v)));
    }
    /// Variable-length opaque: a length word, the bytes, zero padding to a word boundary.
    pub fn bytes(w: *Writer, b: []const u8) !void {
        try w.word(@intCast(b.len));
        try w.fixed(b);
    }
    /// Fixed-length opaque: the bytes, padded, no length.
    pub fn fixed(w: *Writer, b: []const u8) !void {
        try w.list.appendSlice(w.gpa, b);
        try w.list.appendNTimes(w.gpa, 0, pad(b.len));
    }
    pub fn patch(w: *Writer, at: usize, v: u32) void {
        std.mem.writeInt(u32, w.list.items[at..][0..4], v, .big);
    }
    pub fn deinit(w: *Writer) void {
        w.list.deinit(w.gpa);
    }
};

pub const Reader = struct {
    data: []const u8,
    pos: usize = 0,

    pub fn word(r: *Reader) !u32 {
        if (r.pos + 4 > r.data.len) return error.ShortReply;
        const v = std.mem.readInt(u32, r.data[r.pos..][0..4], .big);
        r.pos += 4;
        return v;
    }
    pub fn hyper(r: *Reader) !u64 {
        if (r.pos + 8 > r.data.len) return error.ShortReply;
        const v = std.mem.readInt(u64, r.data[r.pos..][0..8], .big);
        r.pos += 8;
        return v;
    }
    pub fn fixed(r: *Reader, n: usize) ![]const u8 {
        const padded = n + pad(n);
        if (r.pos + padded > r.data.len) return error.ShortReply;
        const b = r.data[r.pos..][0..n];
        r.pos += padded;
        return b;
    }
    pub fn bytes(r: *Reader) ![]const u8 {
        return r.fixed(try r.word());
    }
    pub fn remaining(r: *const Reader) usize {
        return r.data.len - r.pos;
    }
};

pub fn pad(n: usize) usize {
    return (4 - n % 4) % 4;
}

test "words, hypers and opaques round-trip with padding" {
    var w: Writer = .{ .gpa = std.testing.allocator };
    defer w.deinit();
    try w.word(7);
    try w.hyper(0x0102030405060708);
    try w.bytes("abcde");
    try w.fixed("xyz");
    try std.testing.expectEqual(@as(usize, 4 + 8 + 4 + 8 + 4), w.list.items.len);
    var r: Reader = .{ .data = w.list.items };
    try std.testing.expectEqual(@as(u32, 7), try r.word());
    try std.testing.expectEqual(@as(u64, 0x0102030405060708), try r.hyper());
    try std.testing.expectEqualStrings("abcde", try r.bytes());
    try std.testing.expectEqualStrings("xyz", try r.fixed(3));
    try std.testing.expectEqual(@as(usize, 0), r.remaining());
    try std.testing.expectError(error.ShortReply, r.word());
}

test "patch rewrites a word in place" {
    var w: Writer = .{ .gpa = std.testing.allocator };
    defer w.deinit();
    try w.word(0);
    try w.word(1);
    w.patch(0, 0x80000004);
    try std.testing.expectEqual(@as(u8, 0x80), w.list.items[0]);
    try std.testing.expectEqual(@as(u8, 0x04), w.list.items[3]);
}
