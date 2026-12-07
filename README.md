# tender

An NFSv4.1/4.2 client for programs that only read, in Zig 0.17, with a C ABI
for everything else. A tender is the small boat that serves a barge; this one
was grown from the clients written for glance
(Zig) and vitrine
(Babashka) against [barge](https://github.com/artmsh/barge), and it talks to any
NFSv4.1 server.

What it does: one TCP connection, one session, and every slot of that session
in flight at once when there is more than one thing to ask. It lists
directories with READDIR carrying attributes, so a whole tree is known without
a single GETATTR per file, and it reads files with READ carrying the anonymous
stateid, so there is no OPEN, no CLOSE, no lock and nothing for a server to
reclaim after a restart. It never writes.

What it does not do: OPEN, locks, delegations, the back channel, pNFS, writes,
or anything an NFSv4.2 server adds for writers. It sends `minorversion 2` by
default because nothing it sends differs from 4.1; set `.minor = 1` from Zig
for a server that only speaks 4.1 (the C ABI always sends 2).

Why each behaviour is the way it is, and what is known not to work yet, is in
[docs/features.md](docs/features.md).

## From Zig

`build.zig.zon`:

```zig
.tender = .{ .path = "../tender" },   // or .url + .hash once it is published
```

`build.zig`:

```zig
const tender = b.dependency("tender", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("tender", tender.module("tender"));
```

Then:

```zig
const tender = @import("tender");

var c = try tender.Client.connect(io, gpa, "192.168.88.22", 20490, .{ .owner = "glance" });
defer c.close();                       // DESTROY_SESSION, DESTROY_CLIENTID, close
try c.startKeepAlive();                // a SEQUENCE every half lease, for a client that sits idle

const dir = try c.lookup(null, "2013-01 Lisbon");         // PUTROOTFH, LOOKUP…, GETFH
const entries = try c.listDir(gpa, dir);                  // READDIR with kind, size, mtime, fileid, handle
defer tender.Client.freeEntries(gpa, entries);

const bytes = try c.readFile(gpa, dir, entries[0].name, entries[0].size());   // every megabyte in flight at once
defer gpa.free(bytes);                                    // the size is a hint: bytes is the file as the server holds it

// Several files or several directories at once: one batch, all slots busy.
var out: [4]tender.ReadResult = undefined;
try c.readMany(gpa, dir, &names, &sizes, &out);
var lists: [16][]tender.Entry = undefined;
var errs: [16]?anyerror = undefined;
try c.listManyWithErrors(gpa, &dir_handles, &lists, &errs);   // errs[i] null, or why lists[i] is empty
```

`listMany` and `listManyWithErrors` always write every list and the caller frees
them all. A directory that could not be listed gets an empty list and its error,
and a batch that fails as a whole (no reply within `timeout_ms`, the connection
or the session lost again on the new session, a caller queued behind a timeout)
fails every directory in it the same way, so a walk can count each one as unread;
`listMany` returns the first such error, `listManyWithErrors` only `OutOfMemory`.

`Options`: `owner` (the compound tag the server logs, and the first part of the
EXCHANGE_ID identity, so clients may share an owner), `identity` (`.auto` by
default, `.drawn`, or `.fixed` with a string, below), `lock_dir` (where an
automatic identity keeps its host id and slot locks, when the environment
should not decide, or cannot be read because the program does not link libc),
`auth` (`.none` or `.sys`; `Auth.current()` fills uid, gid and host name), `minor`,
`slots` (64), `chunk` (1 MiB per READ, less when the server grants a smaller
reply; the reply size asked for is `chunk + 4096`), `timeout_ms` (10 s; a TCP
connect or a reply that does not come in time fails the call and the
connection, like a soft mount; 0 waits forever for a reply and as long as the
OS allows for a connect, as does an `Io` that cannot run a concurrent task),
`reclaim_complete` (off; a client that never OPENs does not owe one, and barge
writes a client record to disk when it gets one), `log`.

Errors: `NotFound`, `AccessDenied`, `NotDirectory`, `StaleHandle` for the
statuses a reader meets; `NfsError` for the rest, with the number in
`client.last_status` and its name from `statusName`; `ShortReply`,
`UnexpectedOp`, `UnknownAttribute`, `RpcRejected` and `Fragmented` for a reply
tender could not read, which sets no status; `IncompleteRead` for READs that
stopped short of a file's end without saying so (a READ with neither bytes nor
eof), which sets none either; `BadHandle` for a handle longer than 128 bytes. A
lost session is made again once and the call rerun; if that fails too the error
is `SessionLost`.
Calls on one client take turns on its mutex. A batch call keeps every slot
busy on its own, so a walk or a `readMany` gains nothing from a second client;
independent calls that arrive together run one after another, which is what
several connections are for (below). A caller that queued while another call's
timeout ran out, a reply's or a reconnect's, gets that timeout at once rather
than waiting its own. `ConnectionLost` is a dropped socket, retried once on a
new session; `Timeout` is a reply or a TCP connect that did not come in
`timeout_ms`, which is not retried, because the server is there and not
answering, or not there at all, and a second wait would only double the first.
After either, the next call makes a new session by itself. A host that is not a
numeric IPv4 or IPv6 address fails with `ParseFailed`: there is no name lookup.

`examples/glance-adapter.zig` is glance Part 6 on tender: the sixty lines that
replaced its five hundred, built and run inside glance against barge. It is a
fragment of glance's `main.zig` (it uses glance's `std`, `Io` and `FileBytes`),
so this repository does not build it. cine can start from the same shape.

A process that wants several connections, so that calls do not queue on one
client's mutex, opens several clients, under one owner or several. EXCHANGE_ID's
`co_ownerid` is a client's identity to the server (RFC 8881 §18.35): two live
clients with one identity end each other's sessions with `NFS4ERR_BADSESSION`,
and a client that ends without `close` (killed, crashed) leaves its record on
the server until the lease runs out, unless the next EXCHANGE_ID with that
identity takes it over; barge before `c3bdaf4` keeps 8 records. The default
identity is automatic, `<owner>/<host id>/<slot>`, so that it is both unique
among live clients and the same after a restart. The host id is 16 hex digits
written once to `host-id` in a lock directory, so that machines whose host
names collide, such as two TVs, still differ; the slot is the lowest n whose
lock file `<owner>.<n>.lock` there the client can lock with `flock`, and it
holds that lock until `close`, across reconnects. Clients of one owner on one
machine therefore get slots 0, 1, 2 and so on, and since the operating system
drops the locks of a process that dies, its next run takes the same slots back
in the same order and replaces its own records instead of adding to them. The
lock directory is `lock_dir`, else `$TENDER_LOCK_DIR`, else
`$XDG_RUNTIME_DIR/tender`, else `$TMPDIR/tender-<uid>`, else
`/tmp/tender-<uid>`, made with mode 0700: a runtime directory, because the
identity only has to outlive a process within one boot and records from before
a reboot expire with their lease. The first of these that is set is used, and
if it cannot be (missing permissions, a file in the way, a directory others
may write to, no locks on that file system, no libc to read the environment
with, all 1,024 slots taken), the client draws `<owner>/<16 random hex
digits>` instead and `log` says why. `.drawn` asks for that from the start;
`.fixed` sends a string as it is, for a client that names itself and keeps
that name to one live client. `identity()` returns what was sent, and `-v`
prints it.

## From C, Babashka, and anything with an FFI

`zig build` makes `zig-out/lib/libtender.dylib` (or `.so`) and installs
`include/tender.h`. The same calls, flat:

```c
tender_client *c = tender_connect("192.168.88.22", 20490, "cine", 10000, 1, 0);
tender_fh root; tender_root(c, &root);
tender_entry *entries; uint32_t n;
tender_listdir(c, &root, &entries, &n);
uint8_t *bytes; uint64_t len;
tender_read(c, &root, tender_entry_name(entries, 0), tender_entry_size(entries, 0), &bytes, &len);
tender_free(bytes, len); tender_free_entries(entries, n); tender_close(c);
```

`tender_connect` makes the automatic identity, with the lock directory from the
environment; `tender_connect_as` takes a fixed one after the owner (NULL makes
the automatic one), and `tender_identity` returns the one sent.
`tender_listmany` sets a code per directory, and when the
batch fails as a whole it puts that code in every one, so the codes alone say
which directories were listed.

`bb/tender.clj` is the Babashka namespace over that, in the shape of vitrine's
own `vitrine.nfs`. vitrine Part 3 keeps its own binding of the same functions,
with a pool of connections and an `IOException` for an unreachable server, so
the two are alike but not interchangeable:

```clojure
(require '[tender :as nfs])
(def c (nfs/connect "nfs://192.168.88.22:20490/" {:owner "vitrine" :timeout 10000}))   ; (:identity c) "vitrine/<host id>/0"
(nfs/list-dir c (nfs/root c))       ; [{:name :type :size :mtime :fileid :fh :error} …]
(nfs/read-file c "2013-01 Lisbon/IMG_0001.JPG")   ; bytes, or nil when there is no such file
(nfs/walk c)                        ; every file below the root, a level at a time, dot names skipped;
                                    ; (:unread (meta …)) the directories that could not be listed, as [path message]
(nfs/close! c)
```

It finds the library at `zig-out/lib/` of this repo or `~/projects/tender`,
or wherever `TENDER_LIB` points. `bb ls`, `bb cat` and `bb walk` take an
`nfs://` URL.

## The CLI

```
tender ls   nfs://host:port/path        kind, size, mtime and name of every entry
tender stat nfs://host:port/path        the attributes of one file or directory
tender cat  nfs://host:port/path > out  the file
tender walk nfs://host:port/path        every directory below the path, all of a level at once, and counts
```

With `--owner NAME`, `--identity ID` for a fixed identity (`--identity drawn`
for a drawn one), `--timeout MS`,
`--port N` for a URL without one, `--sys` for AUTH_SYS, `--print` to list every
path on `walk`, and `-v` for one line per session event, among them the identity
and a connect that ran out of time. `walk` counts each directory it could not
list as unread and still exits 0.

`zig build` builds ReleaseSafe unless told otherwise. A Debug build of the
library aborts the process when a reply times out: Zig 0.17's threaded Io
treats the `EAGAIN` from a socket receive timeout as a programmer bug and
panics, where a release build returns `error.Unexpected`, which tender reads
as its timeout.

## Tests

`zig build test` runs the unit tests: XDR, bitmaps and attribute decoding, URLs
and identities, among them the slots two clients in one process take, the host
id written once and read back, and the fallback from a lock directory that
cannot be used; the failure paths a loopback socket with replies written in
advance can stand in for (a batch that breaks, a half-listed directory, the C
codes of a failed batch, a handshake refused after EXCHANGE_ID, READs skipped
past a reported end); whole-file reads against a fake server that caps,
shortens and reorders its replies; and a connect to 192.0.2.1 (TEST-NET-1) that
must give up at `timeout_ms`, which sends one SYN from each of the two test
runners. `scripts/smoke.sh` (also `bb smoke`) starts a local barge on a fixture
tree and checks the CLI and the Babashka namespace against the files on disk:
entry and file counts, byte-identical reads, a missing file, a `list-dirs` with
barge stopped by `kill -STOP` that must fail every directory with -6, and that
the server saw no OPEN; its exit trap continues barge before killing it. It
expects barge and a fixture at the paths in the script or in `BARGE` and
`FIXTURE`.

## Numbers

On the fixture served by barge on the same Mac: a walk of 401 directories and
20,003 files is 402 READDIR compounds in about 80 ms over loopback, 64 in
flight, one reply of up to 1 MiB per directory. On the NAS over Wi-Fi, cold,
the same walk takes 1.8 s, where the kernel mount (`vers=4.1`) sends 918
compounds one after the other and takes 11.0 s; the measurements are in
vitrine Part 3.

## Servers

[barge](https://github.com/artmsh/barge) (`~/projects/barge`) is the reference implementation of the server side,
and the server tender is tested against: `scripts/smoke.sh` runs a local barge, and the NAS serves barge on
2049. Its `src/nfs/attributes.zig` encodes the fattr4 that `readAttrs` decodes, and its log (one line per operation)
shows what each compound asked for and got. Both take the NFSv4 numbers (operations, statuses, attributes,
file types) from [keel](https://github.com/artmsh/keel), generated from the RFCs' XDR. That fixed three status names
tender had wrong: 10008 is DELAY, 10036 BADXDR and 10037 LOCKS_HELD. XDR and ONC RPC are still a copy on
each side; barge's [docs/shared-core.md](https://github.com/artmsh/barge/blob/main/docs/shared-core.md) lays
out moving them too.

## Protocol references

RFC 8881 (NFSv4.1): sessions and slots §2.10.6, COMPOUND §16.2, READDIR
§18.23, READ §18.22 and the anonymous stateid §8.2.3, EXCHANGE_ID §18.35,
CREATE_SESSION §18.36, SEQUENCE §18.46. RFC 7862 (NFSv4.2) §1.2 on why a
4.2 client may use nothing 4.2 added. RFC 5531 (ONC RPC) §11 record marking
and Appendix A for AUTH_SYS. RFC 4506 (XDR) §4.10 padding.

## License

Apache-2.0, see [LICENSE](LICENSE).
