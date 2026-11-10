//! tender: an NFSv4.1/4.2 client for programs that only read.
//!
//!     const tender = @import("tender");
//!     var c = try tender.Client.connect(io, gpa, "192.168.88.22", 20490, .{ .owner = "glance" });
//!     defer c.close();
//!     const dir = try c.lookup(null, "2013-01 Lisbon");
//!     const entries = try c.listDir(gpa, dir);
//!     defer tender.Client.freeEntries(gpa, entries);
//!     const bytes = try c.readFile(gpa, dir, entries[0].name, entries[0].size());
//!
//! One TCP connection, one session, every slot in flight for listMany and
//! readMany. READ carries the anonymous stateid, so there is no OPEN and
//! nothing for a server to reclaim. The same code is exported with a C ABI
//! as libtender for babashka.ffi and other FFI users; see capi.zig.
const client = @import("client.zig");

pub const xdr = @import("xdr.zig");
/// Every NFSv4.1/4.2 number, from keel; Op, Attr and Kind below are its Op, Attr and Ftype.
pub const nfs4 = @import("keel").nfs4;
pub const Client = client.Client;
pub const Fh = client.Fh;
pub const Op = client.Op;
pub const Attr = client.Attr;
pub const Attrs = client.Attrs;
pub const Kind = client.Kind;
pub const Entry = client.Entry;
pub const ReadResult = client.ReadResult;
pub const Auth = client.Auth;
pub const Options = client.Options;
pub const Identity = client.Identity;
pub const Error = client.Error;
pub const Url = client.Url;
pub const parseUrl = client.parseUrl;
pub const statusName = client.statusName;
pub const fh_size = client.fh_size;
pub const version = "0.1.0";

test {
    @import("std").testing.refAllDecls(@This());
    _ = xdr;
    _ = client;
}
