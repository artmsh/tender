const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    // ReleaseSafe unless -Doptimize says otherwise: a Debug build aborts on the socket timeout, which the threaded Io treats as a bug (EAGAIN).
    const optimize = b.option(std.builtin.OptimizeMode, "optimize", "Prioritize performance, safety, or binary size (default safe)") orelse .safe;

    // keel: the NFSv4 numbers (operations, statuses, attributes, file types), shared with barge.
    const keel = b.dependency("keel", .{ .target = target, .optimize = optimize }).module("keel");
    const keel_import: []const std.Build.Module.Import = &.{.{ .name = "keel", .module = keel }};

    // The module Zig programs import: `const tender = @import("tender");`
    const mod = b.addModule("tender", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = keel_import,
    });

    // libtender: the C ABI, for babashka.ffi and other FFI users. Links libc for c_allocator and AUTH_SYS.
    const lib = b.addLibrary(.{
        .name = "tender",
        .linkage = .dynamic,
        .version = .{ .major = 0, .minor = 1, .patch = 0 },
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/capi.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = keel_import,
        }),
    });
    b.installArtifact(lib);
    b.installFile("include/tender.h", "include/tender.h");

    // The CLI: tender ls|stat|cat|walk nfs://host:port/path
    const exe = b.addExecutable(.{
        .name = "tender",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/cli.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{.{ .name = "tender", .module = mod }},
        }),
    });
    b.installArtifact(exe);
    const run = b.addRunArtifact(exe);
    run.addPassthruArgs();
    b.step("run", "Run the tender CLI").dependOn(&run.step);

    // zig build test: the unit tests of the module and of the C ABI.
    const tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = keel_import,
    }) });
    const capi_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("src/capi.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = keel_import,
    }) });
    const test_step = b.step("test", "Run the unit tests");
    test_step.dependOn(&b.addRunArtifact(tests).step);
    test_step.dependOn(&b.addRunArtifact(capi_tests).step);
}
