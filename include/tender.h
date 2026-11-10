/* tender: an NFSv4.1/4.2 client for programs that only read. C ABI of libtender.
 *
 * Every function that can fail returns 0 on success or a negative code:
 *   -1 NFS error, the status is in tender_last_status(); also a reply that could not be decoded, or READs that stopped
 *      short of the file's end without saying so, which set no status
 *   -2 not found (NFS4ERR_NOENT)
 *   -3 connection lost (the next call makes a new session)
 *   -4 out of memory, or a bad argument
 *   -5 the session was lost and could not be made again
 *   -6 no connection or no reply within timeout_ms; the connection is given up and the next call makes a new session
 * A client may be called from several threads; its calls take turns on its mutex.
 */
#ifndef TENDER_H
#define TENDER_H
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct tender_client tender_client;

typedef struct {
    uint8_t bytes[128];
    uint32_t len;
} tender_fh;

/* kind: 1 regular file, 2 directory, 5 symlink; the NFSv4 nfs_ftype4 values. */
typedef struct {
    const char *name;   /* NUL-terminated UTF-8 */
    uint32_t name_len;
    uint32_t kind;
    uint64_t size;
    int64_t mtime_ms;   /* milliseconds since the epoch */
    uint64_t fileid;
    uint32_t error;     /* rdattr_error: nonzero when the server could not describe the entry */
    tender_fh fh;
} tender_entry;

/* owner may be NULL ("tender"); it is the tag on every compound, which the server logs, and the first part of the
 * EXCHANGE_ID identity. The identity is automatic: owner/<host id>/<slot>, where the host id is 16 hex digits kept in
 * the lock directory and the slot is the lowest n whose lock file (owner.n.lock) this tender_client could lock, held
 * until tender_close. Clients that share an owner on one machine get different slots, so they do not end each other's
 * sessions, and the locks of a process that dies go with it, so its next run takes the same slots back and replaces
 * the records it left on the server instead of leaving them until the lease runs out. The lock directory is
 * $TENDER_LOCK_DIR, else $XDG_RUNTIME_DIR/tender, else $TMPDIR/tender-<uid>, else /tmp/tender-<uid>, made with mode
 * 0700; where the first of these that is set cannot be used, the identity is drawn per client instead
 * (owner/<16 random hex digits>), which a restart cannot take back.
 * timeout_ms bounds the TCP connect and every reply; 0 waits forever, and a connect as long as the OS allows.
 * keep_alive != 0 starts a thread that renews the lease.
 * auth_sys != 0 sends AUTH_SYS with this process's uid and gid; 0 sends AUTH_NONE. */
tender_client *tender_connect(const char *host, uint16_t port, const char *owner, uint32_t timeout_ms, int keep_alive, int auth_sys);
/* tender_connect with a fixed EXCHANGE_ID identity (up to 1024 bytes), sent as it is; NULL makes the automatic one,
 * as tender_connect does. For a client that names itself, such as one TV that keeps a name of its own. Two live
 * clients with one fixed identity end each other's sessions, so it must name one client. */
tender_client *tender_connect_as(const char *host, uint16_t port, const char *owner, const char *identity, uint32_t timeout_ms, int keep_alive, int auth_sys);
/* The identity the client sends, valid until tender_close: owner/<host id>/<slot>, owner/<16 hex digits> when it had
 * to be drawn, or the fixed one. */
const char *tender_identity(tender_client *c);
/* Why the last tender_connect in this process returned NULL: an error name such as "ConnectionRefused",
 * "Timeout" (no connection or no answer within timeout_ms), "ConnectionLost" (closed during the handshake) or "ParseFailed"
 * (a host that is not a numeric IPv4 or IPv6 address: there is no name lookup); "" when none has failed.
 * One value per process, so concurrent failed connects overwrite each other. */
const char *tender_connect_error(void);
void tender_close(tender_client *c);

int tender_root(tender_client *c, tender_fh *out);
int tender_lookup(tender_client *c, const tender_fh *base /* NULL = root */, const char *path, tender_fh *out);
int tender_stat(tender_client *c, const tender_fh *fh, tender_entry *out); /* name is "" */

int tender_listdir(tender_client *c, const tender_fh *dir, tender_entry **out, uint32_t *count);
/* Lists several directories with every READDIR in flight at once. out[i]/counts[i] get dirs[i]'s entries and codes[i] 0;
 * a directory that could not be listed gets NULL, 0 and its code in codes[i]. Returns 0, or the first non-zero code.
 * When the call fails as a whole, every codes[i] gets that one code and every out[i] is NULL, so the codes alone say
 * which directories were listed: -6 no connection or no reply within timeout_ms, also for a caller queued behind such
 * a call; -3 the connection lost again on the new session, or no new connection at all (refused); -5 the session lost
 * again on the new one; -1 the new session refused (barge: NFS4ERR_RESOURCE once its client records are taken) or a
 * reply tender could not match to a request; -4 no memory. Free each out[i] with tender_free_entries. */
int tender_listmany(tender_client *c, const tender_fh *dirs, uint32_t n, tender_entry **out, uint32_t *counts, int *codes);
void tender_free_entries(tender_entry *entries, uint32_t count);
/* Accessors for FFI users that would rather not lay out tender_entry themselves. */
const char *tender_entry_name(const tender_entry *entries, uint32_t i);
uint32_t tender_entry_kind(const tender_entry *entries, uint32_t i);
uint64_t tender_entry_size(const tender_entry *entries, uint32_t i);
int64_t tender_entry_mtime_ms(const tender_entry *entries, uint32_t i);
uint64_t tender_entry_fileid(const tender_entry *entries, uint32_t i);
uint32_t tender_entry_error(const tender_entry *entries, uint32_t i);
void tender_entry_fh(const tender_entry *entries, uint32_t i, tender_fh *out);

/* size_hint < 0 when unknown. Either way it only plans the READs: *len is the file's length as the server reports it
 * when read, shorter or longer than the hint. The bytes are freed with tender_free(out, len). */
int tender_read(tender_client *c, const tender_fh *dir, const char *name, int64_t size_hint, uint8_t **out, uint64_t *len);
int tender_read_path(tender_client *c, const char *path, uint8_t **out, uint64_t *len);
/* Up to len bytes at offset in one READ. Fewer without *eof (one READ carries at most 1 MiB and what the server's
 * reply size allows, and a server may return less): ask again from offset + *out_len. */
int tender_read_range(tender_client *c, const tender_fh *fh, uint64_t offset, uint32_t len, uint8_t **out, uint64_t *out_len, int *eof);
void tender_free(uint8_t *p, uint64_t len);

uint32_t tender_last_status(tender_client *c);
const char *tender_status_name(uint32_t status);
uint32_t tender_slots(tender_client *c);
uint32_t tender_max_response(tender_client *c);
uint32_t tender_lease(tender_client *c);
const char *tender_version(void);

#ifdef __cplusplus
}
#endif
#endif
