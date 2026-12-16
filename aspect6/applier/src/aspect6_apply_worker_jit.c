#include <stddef.h>
#include <stdint.h>

#include "a7c2_guard_abi.h"
#include "aspect6_applier_abi.h"
#include "sha256.h"
#include "usr_mount.h"

#define SYS_renameat   38
#define SYS_statfs     43
#define SYS_fchmod     52
#define SYS_newfstatat 79
#define SYS_getpid     172
#define SYS_geteuid    175

#define EPERM          1
#define EEXIST         17
#define ENOSPC         28

struct k_stat {
    uint64_t st_dev;
    uint64_t st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    uint64_t __pad1;
    int64_t  st_size;
    int32_t  st_blksize;
    int32_t  __pad2;
    int64_t  st_blocks;
    int64_t  st_atime_sec;
    uint64_t st_atime_nsec;
    int64_t  st_mtime_sec;
    uint64_t st_mtime_nsec;
    int64_t  st_ctime_sec;
    uint64_t st_ctime_nsec;
    uint32_t __unused4[2];
};

struct k_statfs {
    int64_t  f_type;
    int64_t  f_bsize;
    uint64_t f_blocks;
    uint64_t f_bfree;
    uint64_t f_bavail;
    uint64_t f_files;
    uint64_t f_ffree;
    int32_t  f_fsid[2];
    int64_t  f_namelen;
    int64_t  f_frsize;
    int64_t  f_flags;
    int64_t  f_spare[4];
};

static inline int64_t sys_renameat(int olddfd, const char *oldp, int newdfd, const char *newp) {
    return sc6(SYS_renameat, olddfd, (int64_t)oldp, newdfd, (int64_t)newp, 0, 0);
}

static inline int64_t sys_statfs(const char *path, struct k_statfs *buf) {
    return sc6(SYS_statfs, (int64_t)path, (int64_t)buf, 0, 0, 0, 0);
}

static inline int64_t sys_fchmod(int fd, int mode) {
    return sc6(SYS_fchmod, fd, mode, 0, 0, 0, 0);
}

static inline int64_t sys_newfstatat(int dfd, const char *path, struct k_stat *st, int flag) {
    return sc6(SYS_newfstatat, dfd, (int64_t)path, (int64_t)st, flag, 0, 0);
}

static inline int64_t sys_getpid(void) {
    return sc6(SYS_getpid, 0, 0, 0, 0, 0, 0);
}

static inline int64_t sys_geteuid(void) {
    return sc6(SYS_geteuid, 0, 0, 0, 0, 0, 0);
}

static A6WorkerRequestV2 g_req;
static A6WorkerResult  g_res;
static int64_t         g_preload_rc;
static int64_t         g_jbusy_rc;
static int64_t         g_req_read_rc;
static size_t          g_req_read_len;
static uint8_t         g_io_buf[32768];
static uint8_t         g_verify_buf[256];
static char            g_target_path[264];
static uint8_t         g_needs_write[A6_MAX_FILES];

static int is_zero_sha256(const uint8_t h[32]) {
    uint8_t acc = 0;
    for (size_t i = 0; i < 32; i++) acc |= h[i];
    return acc == 0;
}

static int64_t pread_exact(int fd, void *dst, size_t n, uint64_t off) {
    uint8_t *p = (uint8_t *)dst;
    size_t done = 0;
    while (done < n) {
        int64_t r = sys_pread64(fd, p + done, n - done, off + done);
        if (r == -EINTR) continue;
        if (r < 0) return r;
        if (r == 0) return -EIO;
        done += (size_t)r;
    }
    return 0;
}

static int64_t pwrite_exact(int fd, const void *src, size_t n, uint64_t off) {
    const uint8_t *p = (const uint8_t *)src;
    size_t done = 0;
    while (done < n) {
        int64_t w = sys_pwrite64(fd, p + done, n - done, off + done);
        if (w == -EINTR) continue;
        if (w <= 0) return w < 0 ? w : -EIO;
        done += (size_t)w;
    }
    return 0;
}

static int64_t write_exact_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    while (done < n) {
        int64_t w = sys_write(fd, p + done, n - done);
        if (w == -EINTR) continue;
        if (w <= 0) return w < 0 ? w : -EIO;
        done += (size_t)w;
    }
    return 0;
}

static int64_t copy_fd_range(int src_fd, uint64_t src_off, int dst_fd, uint64_t dst_off, size_t n) {
    size_t done = 0;
    while (done < n) {
        size_t chunk = n - done;
        if (chunk > sizeof(g_io_buf)) chunk = sizeof(g_io_buf);
        int64_t rc = pread_exact(src_fd, g_io_buf, chunk, src_off + done);
        if (rc < 0) return rc;
        rc = pwrite_exact(dst_fd, g_io_buf, chunk, dst_off + done);
        if (rc < 0) return rc;
        done += chunk;
    }
    return 0;
}

static int64_t read_file_up_to(const char *path, void *dst, size_t cap, size_t *out_len) {
    *out_len = 0;
    int64_t fd = sys_openat(AT_FDCWD, path, O_RDONLY, 0);
    if (fd < 0) return fd;
    uint8_t *p = (uint8_t *)dst;
    size_t total = 0;
    while (total < cap) {
        int64_t r = sys_read((int)fd, p + total, cap - total);
        if (r == -EINTR) continue;
        if (r < 0) {
            (void)sys_close((int)fd);
            return r;
        }
        if (r == 0) break;
        total += (size_t)r;
    }
    if (total == cap) {
        uint8_t extra;
        int64_t r;
        do {
            r = sys_read((int)fd, &extra, 1);
        } while (r == -EINTR);
        if (r != 0) {
            (void)sys_close((int)fd);
            return r < 0 ? r : -EFBIG;
        }
    }
    (void)sys_close((int)fd);
    *out_len = total;
    return 0;
}

static int64_t hash_file_sha256_u64(const char *path, uint64_t *out_size, uint8_t out_hash[32]) {
    if (out_size) *out_size = 0;
    memset(out_hash, 0, 32);
    int64_t fd = sys_openat(AT_FDCWD, path, O_RDONLY, 0);
    if (fd < 0) return fd;
    Sha256Ctx ctx;
    sha256_init(&ctx);
    uint64_t total = 0;
    for (;;) {
        int64_t r = sys_read((int)fd, g_io_buf, sizeof(g_io_buf));
        if (r == -EINTR) continue;
        if (r < 0) {
            (void)sys_close((int)fd);
            return r;
        }
        if (r == 0) break;
        sha256_update(&ctx, g_io_buf, (size_t)r);
        total += (uint64_t)r;
    }
    (void)sys_close((int)fd);
    sha256_final(&ctx, out_hash);
    if (out_size) *out_size = total;
    return 0;
}

static int64_t verify_fd_sha256_and_payload_crc(int fd, uint32_t hdr_size, uint32_t expected_sz,
                                                 const uint8_t expected_sha[32], uint32_t expected_crc) {
    int64_t actual_sz = sys_lseek(fd, 0, SEEK_END);
    if (actual_sz < 0) return actual_sz;
    if ((uint64_t)actual_sz != (uint64_t)expected_sz || expected_sz < hdr_size) return -EILSEQ;

    Sha256Ctx ctx;
    sha256_init(&ctx);
    uint32_t crc = 0;
    uint32_t pos = 0;
    while (pos < expected_sz) {
        size_t chunk = expected_sz - pos;
        if (chunk > sizeof(g_io_buf)) chunk = sizeof(g_io_buf);
        int64_t rc = pread_exact(fd, g_io_buf, chunk, pos);
        if (rc < 0) return rc;
        sha256_update(&ctx, g_io_buf, chunk);
        if (pos + chunk > hdr_size) {
            size_t start = (pos < hdr_size) ? (hdr_size - pos) : 0u;
            crc = crc32_update(crc, g_io_buf + start, chunk - start);
        }
        pos += (uint32_t)chunk;
    }
    uint8_t digest[32];
    sha256_final(&ctx, digest);
    if (!mem_eq(digest, expected_sha, 32) || crc != expected_crc) return -EILSEQ;
    return 0;
}

static int64_t read_cstr_padded(int fd, uint64_t off, uint16_t slen, char *dst, size_t cap) {
    if (slen == 0 || (size_t)slen + 1 > cap) return -EINVAL;
    int64_t rc = pread_exact(fd, dst, slen + 1u, off);
    if (rc < 0) return rc;
    if (dst[slen] != '\0') return -EILSEQ;
    for (uint16_t i = 0; i < slen; i++) {
        if (dst[i] == '\0') return -EILSEQ;
    }
    return 0;
}

static int validate_guard_state_payload(const uint8_t raw[64]) {
    const GuardState *st = (const GuardState *)raw;
    if (!mem_eq(st->magic, GUARD_STATE_MAGIC, 8)) return 0;
    if (st->version != GUARD_ABI_VERSION || st->boot_pending > 1u) return 0;
    return crc32_update(0, raw, offsetof(GuardState, crc32)) == st->crc32;
}

/* Mirror the phase envelope enforced by aspect_tx_boot(). */
static int validate_v2_guard_state_payload(const uint8_t raw[68]) {
    const AspectGuardState *st = (const AspectGuardState *)raw;
    if (!mem_eq(st->magic, A6_TX_STATE_MAGIC, 8) || st->version != A6_TX_VERSION ||
        crc32_update(0, raw, offsetof(AspectGuardState, crc32)) != st->crc32 ||
        st->rollback_attempts > A6_TX_RETRIES || is_zero_sha256(st->generation)) return 0;
    switch (st->phase) {
    case TX_ROLLED_BACK:
        return st->mode == GUARD_MODE_ROLLED_BACK && st->boot_pending == 0u;
    case TX_HOLD:
        return st->mode == GUARD_MODE_RECOVERY_REQUIRED && st->boot_pending == 1u;
    case TX_QUEUED:
    case TX_COMMITTED:
        return st->mode == GUARD_MODE_FLASH_DELTA && st->boot_pending == 0u;
    case TX_APPLYING:
    case TX_READY:
    case TX_TRIAL:
    case TX_RECOVERING:
        return st->mode == GUARD_MODE_FLASH_DELTA && st->boot_pending == 1u;
    default:
        return 0;
    }
}

/* Check the original wire bytes before expanding the v1 tail by four bytes. */
static int validate_request(void) {
    uint8_t *wire = (uint8_t *)&g_req;
    if (g_req_read_len == sizeof(A6WorkerRequest)) {
        if (!mem_eq(g_req.magic, A6_REQ_MAGIC, 8) || g_req.version != A6_ABI_VERSION)
            return -EINVAL;
    } else if (g_req_read_len == sizeof(A6WorkerRequestV2)) {
        if (!mem_eq(g_req.magic, A6_REQ_V2_MAGIC, 8) || g_req.version != A6_ABI_VERSION_V2)
            return -EINVAL;
    } else {
        return -EILSEQ;
    }

    size_t payload = g_req_read_len - sizeof(uint32_t);
    uint32_t crc;
    memcpy(&crc, wire + payload, sizeof(crc));
    if (crc32_update(0, wire, payload) != crc) return -EILSEQ;
    if (g_req.version == A6_ABI_VERSION) {
        size_t start = offsetof(A6WorkerRequest, ard_size);
        memmove(wire + offsetof(A6WorkerRequestV2, ard_size), wire + start, g_req_read_len - start);
    }
    return 0;
}

static int64_t check_usr_is_ro(void) {
    UsrMount mount;
    int64_t rc = usr_mount_read(&mount);
    if (rc < 0) return rc;
    if (!(mount.flags & MS_RDONLY)) return -EPERM;
    struct k_statfs fs;
    rc = sys_statfs(A6_PATH_USR_BIN, &fs);
    if (rc < 0) return rc;
    return (fs.f_flags & 1) ? 0 : -EPERM;
}

static int64_t query_mount_free_bytes(const char *mnt, uint64_t *out_free) {
    struct k_statfs sfs;
    memset(&sfs, 0, sizeof(sfs));
    int64_t rc = sys_statfs(mnt, &sfs);
    if (rc < 0) {
        *out_free = 0;
        return rc;
    }
    uint64_t blks = sfs.f_bavail ? sfs.f_bavail : sfs.f_bfree;
    uint64_t bsize = (sfs.f_bsize > 0) ? (uint64_t)sfs.f_bsize : 4096ULL;
    *out_free = bsize * blks;
    return 0;
}

static int64_t sync_directory(const char *path) {
    int64_t fd = sys_openat(AT_FDCWD, path, O_RDONLY, 0);
    if (fd < 0) return fd;
    int64_t rc = sys_fsync((int)fd);
    (void)sys_close((int)fd);
    return rc;
}

static int64_t ensure_guard_dirs(void) {
    int64_t rc = sys_mkdirat(AT_FDCWD, A6_PATH_GUARD_DIR, 0755);
    if (rc < 0 && rc != -EEXIST) return rc;
    rc = sys_mkdirat(AT_FDCWD, A6_PATH_ROLLBACK_DIR, 0755);
    if (rc < 0 && rc != -EEXIST) return rc;
    return sync_directory(A6_PATH_SETTING_MNT);
}

static int64_t install_ard_atomic(const char *src_path, const char *tmp_path, const char *dst_path,
                                  const char *parent_dir, uint32_t expected_sz, const uint8_t expected_sha[32],
                                  uint8_t *out_sha) {
    (void)sys_unlinkat(AT_FDCWD, tmp_path, 0);
    int64_t sfd = sys_openat(AT_FDCWD, src_path, O_RDONLY, 0);
    if (sfd < 0) return sfd;
    int64_t dfd = sys_openat(AT_FDCWD, tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (dfd < 0) {
        (void)sys_close((int)sfd);
        return dfd;
    }
    int64_t rc = 0;
    uint32_t copied = 0;
    for (;;) {
        int64_t r = sys_read((int)sfd, g_io_buf, sizeof(g_io_buf));
        if (r == -EINTR) continue;
        if (r < 0) { rc = r; break; }
        if (r == 0) break;
        if ((uint64_t)r > expected_sz - copied) { rc = -EFBIG; break; }
        copied += (uint32_t)r;
        rc = write_exact_all((int)dfd, g_io_buf, (size_t)r);
        if (rc < 0) break;
    }
    (void)sys_close((int)sfd);
    if (rc == 0) rc = sys_fchmod((int)dfd, 0644);
    if (rc == 0) rc = sys_fsync((int)dfd);
    (void)sys_close((int)dfd);
    if (rc < 0) {
        (void)sys_unlinkat(AT_FDCWD, tmp_path, 0);
        return rc;
    }
    uint64_t v_sz = 0;
    uint8_t v_sha[32];
    rc = hash_file_sha256_u64(tmp_path, &v_sz, v_sha);
    if (rc < 0 || v_sz != expected_sz || !mem_eq(v_sha, expected_sha, 32)) {
        (void)sys_unlinkat(AT_FDCWD, tmp_path, 0);
        return rc < 0 ? rc : -EILSEQ;
    }
    rc = sys_renameat(AT_FDCWD, tmp_path, AT_FDCWD, dst_path);
    if (rc < 0) {
        (void)sys_unlinkat(AT_FDCWD, tmp_path, 0);
        return rc;
    }
    rc = sync_directory(parent_dir);
    if (rc < 0) return rc;
    rc = hash_file_sha256_u64(dst_path, &v_sz, v_sha);
    if (rc < 0) return rc;
    if (v_sz != expected_sz || !mem_eq(v_sha, expected_sha, 32)) return -EILSEQ;
    if (out_sha) memcpy(out_sha, v_sha, 32);
    return 0;
}

static int64_t write_state_verified_atomic(const uint8_t *state_bytes) {
    size_t size = g_req.version == A6_ABI_VERSION_V2 ? sizeof(AspectGuardState) : sizeof(GuardState);
    (void)sys_unlinkat(AT_FDCWD, A6_PATH_GUARD_STATE_TMP, 0);
    int64_t fd = sys_openat(AT_FDCWD, A6_PATH_GUARD_STATE_TMP, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return fd;
    int64_t rc = write_exact_all((int)fd, state_bytes, size);
    if (rc == 0) rc = sys_fchmod((int)fd, 0644);
    if (rc == 0) rc = sys_fsync((int)fd);
    (void)sys_close((int)fd);
    if (rc < 0) {
        (void)sys_unlinkat(AT_FDCWD, A6_PATH_GUARD_STATE_TMP, 0);
        return rc;
    }
    rc = sys_renameat(AT_FDCWD, A6_PATH_GUARD_STATE_TMP, AT_FDCWD, A6_PATH_GUARD_STATE);
    if (rc < 0) {
        (void)sys_unlinkat(AT_FDCWD, A6_PATH_GUARD_STATE_TMP, 0);
        return rc;
    }
    rc = sync_directory(A6_PATH_GUARD_DIR);
    if (rc < 0) return rc;
    sys_sync();
    size_t got = 0;
    rc = read_file_up_to(A6_PATH_GUARD_STATE, g_verify_buf, sizeof(g_verify_buf), &got);
    if (rc < 0 || got != size || !mem_eq(g_verify_buf, state_bytes, size)) {
        return rc < 0 ? rc : -EIO;
    }
    return 0;
}

static void read_wbi_mode(uint8_t out_mode[8]) {
    memset(out_mode, 0, 8);
    uint8_t tmp[16];
    size_t n = 0;
    int64_t rc = read_file_up_to(A6_PATH_WBI_MODE, tmp, sizeof(tmp), &n);
    if (rc < 0) {
        out_mode[0] = '-';
        return;
    }
    while (n > 0 && (tmp[n - 1] == '\n' || tmp[n - 1] == '\r' || tmp[n - 1] == ' ')) n--;
    if (n > 8) n = 8;
    for (size_t i = 0; i < n; i++) out_mode[i] = tmp[i];
}

static void perform_wbi_drop_observed(void) {
    read_wbi_mode(g_res.wbi_mode_before);
    if (!(g_req.flags & A6_REQ_FLAG_WBI_DROP)) {
        read_wbi_mode(g_res.wbi_mode_after);
        return;
    }
    static const char one = '1';
    static const char zero = '0';
    int64_t fd_d = sys_openat(AT_FDCWD, A6_PATH_WBI_DROP, O_WRONLY, 0);
    if (fd_d < 0) {
        g_res.wbi_drop_errno = (int32_t)fd_d;
    } else {
        int64_t w = sys_write((int)fd_d, &one, 1);
        int64_t cd = sys_close((int)fd_d);
        g_res.wbi_drop_errno = (w != 1) ? (w < 0 ? (int32_t)w : -EIO) : (cd < 0 ? (int32_t)cd : 0);
    }

    int64_t fd_m = sys_openat(AT_FDCWD, A6_PATH_WBI_MODE, O_WRONLY, 0);
    if (fd_m < 0) {
        g_res.wbi_mode_errno = (int32_t)fd_m;
    } else {
        int64_t w = sys_write((int)fd_m, &zero, 1);
        int64_t cm = sys_close((int)fd_m);
        g_res.wbi_mode_errno = (w != 1) ? (w < 0 ? (int32_t)w : -EIO) : (cm < 0 ? (int32_t)cm : 0);
    }

    read_wbi_mode(g_res.wbi_mode_after);
    if (g_res.wbi_drop_errno == 0 && g_res.wbi_mode_errno == 0) {
        if (g_res.wbi_mode_after[0] == '0' && g_res.wbi_mode_after[1] == '\0') {
            g_res.flags |= A6_RES_FLAG_WBI_DROPPED;
        } else {
            g_res.wbi_mode_errno = -EIO;
        }
    }
}

static int64_t validate_afd_structure(int fd, uint32_t expected_sz, const uint8_t expected_sha[32],
                                      AfdHeader *hdr_out) {
    int64_t rc = pread_exact(fd, hdr_out, sizeof(*hdr_out), 0);
    if (rc < 0) return rc;
    if (!mem_eq(hdr_out->magic, A6_AFD_MAGIC, 8) || hdr_out->version != A6_ABI_VERSION ||
        hdr_out->file_count == 0 || hdr_out->file_count > A6_MAX_FILES ||
        hdr_out->total_bytes < sizeof(*hdr_out) || hdr_out->total_bytes > A6_AFD_MAX_BYTES ||
        hdr_out->total_bytes != expected_sz) {
        return -EILSEQ;
    }
    rc = verify_fd_sha256_and_payload_crc(fd, (uint32_t)sizeof(*hdr_out),
                                          expected_sz, expected_sha, hdr_out->payload_crc32);
    if (rc < 0) return rc;

    uint64_t pos = sizeof(*hdr_out);
    for (uint32_t i = 0; i < hdr_out->file_count; i++) {
        AfdFileHeader fhdr;
        if (pos + sizeof(fhdr) > hdr_out->total_bytes) return -EILSEQ;
        rc = pread_exact(fd, &fhdr, sizeof(fhdr), pos);
        if (rc < 0) return rc;
        pos += sizeof(fhdr);
        uint32_t p_pad = align4((uint32_t)fhdr.path_len + 1u);
        if (pos + p_pad > hdr_out->total_bytes) return -EILSEQ;
        rc = read_cstr_padded(fd, pos, fhdr.path_len, g_target_path, sizeof(g_target_path));
        if (rc < 0) return rc;
        if (!path_is_safe_target(g_target_path)) return -EINVAL;
        pos += p_pad;
        for (uint32_t c = 0; c < fhdr.chunk_count; c++) {
            AfdChunkHeader ch;
            if (pos + sizeof(ch) > hdr_out->total_bytes) return -EILSEQ;
            rc = pread_exact(fd, &ch, sizeof(ch), pos);
            if (rc < 0) return rc;
            pos += sizeof(ch);
            if (ch.reserved != 0 || !a6_chunk_fits(pos, ch.length, hdr_out->total_bytes) ||
                ch.length > fhdr.target_after_size || ch.offset > fhdr.target_after_size - ch.length) {
                return -EFBIG;
            }
            pos += align4(ch.length);
        }
    }
    return (pos == hdr_out->total_bytes) ? 0 : -EILSEQ;
}

static int64_t skip_afd_chunks(int fd, uint64_t *pos, uint16_t chunk_count) {
    for (uint32_t c = 0; c < chunk_count; c++) {
        AfdChunkHeader ch;
        int64_t rc = pread_exact(fd, &ch, sizeof(ch), *pos);
        if (rc < 0) return rc;
        *pos += sizeof(ch) + align4(ch.length);
    }
    return 0;
}

static int64_t skip_ard_chunks(int fd, uint64_t *pos, uint16_t count) {
    for (uint32_t i = 0; i < count; i++) {
        ArdChunkHeader chunk;
        int64_t rc = pread_exact(fd, &chunk, sizeof(chunk), *pos);
        if (rc < 0) return rc;
        *pos += sizeof(chunk) + align4(chunk.length);
    }
    return 0;
}

/* Collect the same endpoint digests and byte counts as aspect_transaction.describe.
 * A matching state alone cannot bind two independently supplied ARD files. */
typedef struct {
    uint8_t digest[32];
    uint32_t payload;
    uint64_t bytes;
} EndpointSet;

static int v2_generation_matches(const EndpointSet *before, const EndpointSet *after) {
    if (after->bytes < before->bytes || after->bytes - before->bytes > UINT32_MAX) return 0;
    const uint32_t fields[] = {
        A6_TX_FILES, g_req.afd_size, g_req.ard_size, after->payload, before->payload,
        (uint32_t)(after->bytes - before->bytes), 0u,
    };
    static const uint8_t domain[] = "Aspect6-offline-transaction-v2";
    Sha256Ctx ctx;
    uint8_t digest[32];
    sha256_init(&ctx);
    sha256_update(&ctx, domain, sizeof(domain));
    sha256_update(&ctx, (const uint8_t *)fields, sizeof(fields));
    sha256_update(&ctx, before->digest, 32);
    sha256_update(&ctx, after->digest, 32);
    sha256_update(&ctx, g_req.afd_sha256, 32);
    sha256_update(&ctx, g_req.ard_sha256, 32);
    sha256_final(&ctx, digest);
    const AspectGuardState *st = (const AspectGuardState *)g_req.armed_state_payload;
    return mem_eq(st->generation, digest, 32);
}

static int64_t validate_ard_structure(int fd, uint32_t expected_sz, const uint8_t expected_sha[32],
                                      ArdHeader *hdr, EndpointSet *endpoints) {
    int v2 = g_req.version == A6_ABI_VERSION_V2;
    int64_t rc = pread_exact(fd, hdr, sizeof(*hdr), 0);
    if (rc < 0) return rc;
    if (!mem_eq(hdr->magic, ARD_FILE_MAGIC, 8) || hdr->version != GUARD_ABI_VERSION ||
        hdr->file_count == 0 || hdr->file_count > ARD_MAX_FILES ||
        hdr->total_bytes != expected_sz || expected_sz > A6_ARD_MAX_BYTES) return -EILSEQ;
    if (v2 && (hdr->file_count != A6_TX_FILES || hdr->flags ||
               hdr->reserved[0] || hdr->reserved[1])) return -EILSEQ;
    rc = verify_fd_sha256_and_payload_crc(fd, sizeof(*hdr), expected_sz, expected_sha, hdr->payload_crc32);
    if (rc < 0) return rc;
    Sha256Ctx ctx;
    if (endpoints) {
        static const uint8_t domain[] = "Aspect6-endpoints-v2";
        endpoints->bytes = endpoints->payload = 0;
        sha256_init(&ctx);
        sha256_update(&ctx, domain, sizeof(domain));
    }
    uint64_t pos = sizeof(*hdr);
    for (uint32_t i = 0; i < hdr->file_count; i++) {
        ArdFileHeader file;
        if (pos + sizeof(file) > expected_sz) return -EILSEQ;
        rc = pread_exact(fd, &file, sizeof(file), pos);
        if (rc < 0) return rc;
        pos += sizeof(file);
        uint32_t padded = align4((uint32_t)file.path_len + 1u);
        if (file.path_len == 0 || file.path_len > GUARD_MAX_PATH || pos + padded > expected_sz) return -EILSEQ;
        rc = read_cstr_padded(fd, pos, file.path_len, g_target_path, sizeof(g_target_path));
        if (rc < 0 || !path_is_safe_target(g_target_path)) return rc < 0 ? rc : -EINVAL;
        if (v2) {
            if (!file.orig_size) return -EILSEQ;
            if (str_starts_with(g_target_path, "/usr/lib/") || str_starts_with(g_target_path, "/usr/share/app/")) {
                if (file.entry_flags != ARD_ENTRY_ON_USR) return -EILSEQ;
            } else if ((!mem_eq(g_target_path, "/cp/cpapp-b.bin", sizeof("/cp/cpapp-b.bin")) &&
                        !mem_eq(g_target_path, "/system/av-cam.bin", sizeof("/system/av-cam.bin"))) ||
                       file.entry_flags != ARD_ENTRY_REQUIRES_REBOOT) {
                return -EINVAL;
            }
        }
        if (endpoints) {
            if (file.orig_size > UINT64_MAX - endpoints->bytes) return -EFBIG;
            endpoints->bytes += file.orig_size;
            const uint8_t *wire = (const uint8_t *)&file;
            sha256_update(&ctx, wire, sizeof(file.path_len));
            sha256_update(&ctx, (const uint8_t *)g_target_path, file.path_len);
            size_t flags = offsetof(ArdFileHeader, entry_flags);
            sha256_update(&ctx, wire + flags, sizeof(file) - flags);
        }
        pos += padded;
        uint64_t previous_end = 0;
        for (uint32_t j = 0; j < file.chunk_count; j++) {
            ArdChunkHeader chunk;
            if (pos + sizeof(chunk) > expected_sz) return -EILSEQ;
            rc = pread_exact(fd, &chunk, sizeof(chunk), pos);
            if (rc < 0) return rc;
            pos += sizeof(chunk);
            if (chunk.reserved != 0 || !a6_chunk_fits(pos, chunk.length, expected_sz) ||
                chunk.offset > file.orig_size ||
                chunk.length > file.orig_size - chunk.offset) return -EFBIG;
            if (v2 && chunk.offset < previous_end) return -EILSEQ;
            previous_end = chunk.offset + chunk.length;
            if (endpoints) endpoints->payload += chunk.length;
            pos += align4(chunk.length);
        }
    }
    if (endpoints) sha256_final(&ctx, endpoints->digest);
    return pos == expected_sz ? 0 : -EILSEQ;
}

/* Stream-verify that applying forward ARD1 entry fw to target_path yields fw->orig_sha256. */
static int64_t simulate_ard_entry_sha256(int fwfd, uint64_t chunks_pos, const ArdFileHeader *fw,
                                         const char *target_path, uint64_t disk_size) {
    int64_t opened = sys_openat(AT_FDCWD, target_path, O_RDONLY, 0);
    if (opened < 0) return opened;
    int tfd = (int)opened;

    Sha256Ctx ctx;
    sha256_init(&ctx);
    uint64_t cur = 0;
    uint64_t pos = chunks_pos;
    int64_t rc = 0;

    for (uint32_t c = 0; c < fw->chunk_count; c++) {
        ArdChunkHeader ch;
        rc = pread_exact(fwfd, &ch, sizeof(ch), pos);
        if (rc < 0) goto out;
        pos += sizeof(ch);
        if (ch.offset < cur || ch.offset > fw->orig_size || ch.length > fw->orig_size - ch.offset) {
            rc = -EILSEQ;
            goto out;
        }
        if (ch.offset > cur) {
            if (ch.offset > disk_size) {
                rc = -EILSEQ;
                goto out;
            }
            uint64_t gap = ch.offset - cur;
            while (gap > 0) {
                size_t slice = (gap > sizeof(g_io_buf)) ? sizeof(g_io_buf) : (size_t)gap;
                rc = pread_exact(tfd, g_io_buf, slice, cur);
                if (rc < 0) goto out;
                sha256_update(&ctx, g_io_buf, slice);
                cur += slice;
                gap -= slice;
            }
        }
        uint64_t rem_chunk = ch.length;
        uint64_t cpos = pos;
        while (rem_chunk > 0) {
            size_t slice = (rem_chunk > sizeof(g_io_buf)) ? sizeof(g_io_buf) : (size_t)rem_chunk;
            rc = pread_exact(fwfd, g_io_buf, slice, cpos);
            if (rc < 0) goto out;
            sha256_update(&ctx, g_io_buf, slice);
            cpos += slice;
            rem_chunk -= slice;
        }
        pos += align4(ch.length);
        cur += ch.length;
    }

    if (cur < fw->orig_size) {
        if (fw->orig_size > disk_size) {
            rc = -EILSEQ;
            goto out;
        }
        uint64_t rem = fw->orig_size - cur;
        while (rem > 0) {
            size_t slice = (rem > sizeof(g_io_buf)) ? sizeof(g_io_buf) : (size_t)rem;
            rc = pread_exact(tfd, g_io_buf, slice, cur);
            if (rc < 0) goto out;
            sha256_update(&ctx, g_io_buf, slice);
            cur += slice;
            rem -= slice;
        }
    }

    uint8_t sim_sha[32];
    sha256_final(&ctx, sim_sha);
    rc = mem_eq(sim_sha, fw->orig_sha256, 32) ? 0 : -EILSEQ;

out:
    (void)sys_close(tfd);
    return rc;
}

/* Pair the rollback baselines and forward targets before touching any target file. */
static int64_t verify_ard_pairs_and_baselines(int rbfd, int fwfd, uint32_t count, int allow_upgrade) {
    memset(g_needs_write, 0, sizeof(g_needs_write));
    uint64_t rbpos = sizeof(ArdHeader), fwpos = sizeof(ArdHeader);
    uint64_t seen[A6_MAX_FILES];
    char previous[256];
    for (uint32_t i = 0; i < count; i++) {
        ArdFileHeader rb, fw;
        seen[i] = rbpos;
        int64_t rc = pread_exact(rbfd, &rb, sizeof(rb), rbpos);
        if (rc == 0) rc = pread_exact(fwfd, &fw, sizeof(fw), fwpos);
        if (rc < 0) return rc;
        rbpos += sizeof(rb);
        fwpos += sizeof(fw);
        if ((g_req.version == A6_ABI_VERSION_V2 && rb.orig_size > fw.orig_size) ||
            rb.path_len != fw.path_len || rb.entry_flags != fw.entry_flags ||
            (rb.entry_flags & ~(ARD_ENTRY_ON_USR | ARD_ENTRY_REQUIRES_REBOOT))) return -EILSEQ;
        rc = read_cstr_padded(rbfd, rbpos, rb.path_len, g_target_path, sizeof(g_target_path));
        if (rc == 0) rc = read_cstr_padded(fwfd, fwpos, fw.path_len, (char *)g_verify_buf, sizeof(g_verify_buf));
        if (rc < 0 || !mem_eq(g_target_path, g_verify_buf, (size_t)rb.path_len + 1u)) return rc < 0 ? rc : -EILSEQ;
        if (!(str_starts_with(g_target_path, "/usr/") || str_starts_with(g_target_path, "/cp/") ||
              str_starts_with(g_target_path, "/system/"))) return -EINVAL;
        if (!!str_starts_with(g_target_path, "/usr/") != !!(rb.entry_flags & ARD_ENTRY_ON_USR)) return -EILSEQ;
        if ((str_starts_with(g_target_path, "/cp/") || str_starts_with(g_target_path, "/system/")) &&
            !(rb.entry_flags & ARD_ENTRY_REQUIRES_REBOOT)) return -EILSEQ;
        for (uint32_t j = 0; j < i; j++) {
            ArdFileHeader prior;
            rc = pread_exact(rbfd, &prior, sizeof(prior), seen[j]);
            if (rc < 0) return rc;
            if (prior.path_len != rb.path_len) continue;
            rc = read_cstr_padded(rbfd, seen[j] + sizeof(prior), prior.path_len, previous, sizeof(previous));
            if (rc < 0) return rc;
            if (mem_eq(previous, g_target_path, (size_t)rb.path_len + 1u)) return -EILSEQ;
        }
        rbpos += align4((uint32_t)rb.path_len + 1u);
        fwpos += align4((uint32_t)fw.path_len + 1u);

        int is_pre_linux = !(fw.entry_flags & ARD_ENTRY_ON_USR);
        uint64_t size = 0;
        uint8_t sha[32];
        rc = hash_file_sha256_u64(g_target_path, &size, sha);
        if (rc == 0 && size == rb.orig_size && mem_eq(sha, rb.orig_sha256, 32)) {
            if (is_pre_linux) g_needs_write[i] = 1u;
        } else if (rc == 0 && allow_upgrade) {
            if (size == fw.orig_size && mem_eq(sha, fw.orig_sha256, 32)) {
                if (is_pre_linux || g_req.version == A6_ABI_VERSION_V2) g_res.files_already_applied++;
            } else if (g_req.version == A6_ABI_VERSION_V2) {
                /* Only v1 can upgrade an intermediate, non-endpoint preimage. */
                g_res.failed_file_index = (int32_t)i;
                return -EILSEQ;
            } else {
                rc = simulate_ard_entry_sha256(fwfd, fwpos, &fw, g_target_path, size);
                if (rc < 0) {
                    g_res.failed_file_index = (int32_t)i;
                    return rc;
                }
                if (is_pre_linux) g_needs_write[i] = 1u;
            }
        } else {
            g_res.failed_file_index = (int32_t)i;
            return rc < 0 ? rc : -EILSEQ;
        }
        g_res.files_verified++;
        rc = skip_ard_chunks(rbfd, &rbpos, rb.chunk_count);
        if (rc == 0) rc = skip_ard_chunks(fwfd, &fwpos, fw.chunk_count);
        if (rc < 0) return rc;
    }
    return 0;
}

/* Verify that every target on disk either matches Gate 1 rb.orig_sha256 or simulates cleanly to it. */
static int64_t verify_rollback_ard_targets(int rbfd, uint32_t count) {
    memset(g_needs_write, 0, sizeof(g_needs_write));
    uint64_t rbpos = sizeof(ArdHeader);
    uint64_t seen[A6_MAX_FILES];
    char previous[256];
    for (uint32_t i = 0; i < count; i++) {
        ArdFileHeader rb;
        seen[i] = rbpos;
        int64_t rc = pread_exact(rbfd, &rb, sizeof(rb), rbpos);
        if (rc < 0) return rc;
        rbpos += sizeof(rb);
        if (rb.entry_flags & ~(ARD_ENTRY_ON_USR | ARD_ENTRY_REQUIRES_REBOOT)) return -EILSEQ;
        rc = read_cstr_padded(rbfd, rbpos, rb.path_len, g_target_path, sizeof(g_target_path));
        if (rc < 0) return rc;
        if (!(str_starts_with(g_target_path, "/usr/") || str_starts_with(g_target_path, "/cp/") ||
              str_starts_with(g_target_path, "/system/"))) return -EINVAL;
        if (!!str_starts_with(g_target_path, "/usr/") != !!(rb.entry_flags & ARD_ENTRY_ON_USR)) return -EILSEQ;
        if ((str_starts_with(g_target_path, "/cp/") || str_starts_with(g_target_path, "/system/")) &&
            !(rb.entry_flags & ARD_ENTRY_REQUIRES_REBOOT)) return -EILSEQ;
        for (uint32_t j = 0; j < i; j++) {
            ArdFileHeader prior;
            rc = pread_exact(rbfd, &prior, sizeof(prior), seen[j]);
            if (rc < 0) return rc;
            if (prior.path_len != rb.path_len) continue;
            rc = read_cstr_padded(rbfd, seen[j] + sizeof(prior), prior.path_len, previous, sizeof(previous));
            if (rc < 0) return rc;
            if (mem_eq(previous, g_target_path, (size_t)rb.path_len + 1u)) return -EILSEQ;
        }
        rbpos += align4((uint32_t)rb.path_len + 1u);

        int is_pre_linux = !(rb.entry_flags & ARD_ENTRY_ON_USR);
        uint64_t size = 0;
        uint8_t sha[32];
        rc = hash_file_sha256_u64(g_target_path, &size, sha);
        if (rc == 0 && size == rb.orig_size && mem_eq(sha, rb.orig_sha256, 32)) {
            if (is_pre_linux || g_req.version == A6_ABI_VERSION_V2) g_res.files_already_applied++;
        } else if (rc == 0) {
            rc = simulate_ard_entry_sha256(rbfd, rbpos, &rb, g_target_path, size);
            if (rc < 0) {
                g_res.failed_file_index = (int32_t)i;
                return rc;
            }
            if (is_pre_linux) g_needs_write[i] = 1u;
        } else {
            g_res.failed_file_index = (int32_t)i;
            return rc;
        }
        g_res.files_verified++;
        rc = skip_ard_chunks(rbfd, &rbpos, rb.chunk_count);
        if (rc < 0) return rc;
    }
    return 0;
}

/* Write Pre-Linux-only (/cp, /system) entries from forward ARD1 while leaving /usr ro. */
static int64_t apply_pre_linux_ard_entries(int fwfd, uint32_t count) {
    uint64_t pos = sizeof(ArdHeader);
    for (uint32_t i = 0; i < count; i++) {
        ArdFileHeader fw;
        int64_t rc = pread_exact(fwfd, &fw, sizeof(fw), pos);
        if (rc < 0) { g_res.failed_file_index = (int32_t)i; return rc; }
        pos += sizeof(fw);
        rc = read_cstr_padded(fwfd, pos, fw.path_len, g_target_path, sizeof(g_target_path));
        if (rc < 0) { g_res.failed_file_index = (int32_t)i; return rc; }
        pos += align4((uint32_t)fw.path_len + 1u);

        if (!g_needs_write[i]) {
            rc = skip_ard_chunks(fwfd, &pos, fw.chunk_count);
            if (rc < 0) { g_res.failed_file_index = (int32_t)i; return rc; }
            continue;
        }
        if ((fw.entry_flags & ARD_ENTRY_ON_USR) || str_starts_with(g_target_path, "/usr/")) {
            g_res.failed_file_index = (int32_t)i;
            return -EINVAL;
        }

        int64_t opened = sys_openat(AT_FDCWD, g_target_path, O_RDWR, 0);
        if (opened < 0) { g_res.failed_file_index = (int32_t)i; return opened; }
        int tfd = (int)opened;

        for (uint32_t c = 0; c < fw.chunk_count; c++) {
            ArdChunkHeader ch;
            rc = pread_exact(fwfd, &ch, sizeof(ch), pos);
            if (rc < 0) { (void)sys_close(tfd); g_res.failed_file_index = (int32_t)i; return rc; }
            pos += sizeof(ch);
            if (ch.length > 0) {
                rc = copy_fd_range(fwfd, pos, tfd, ch.offset, ch.length);
                if (rc < 0) { (void)sys_close(tfd); g_res.failed_file_index = (int32_t)i; return rc; }
            }
            pos += align4(ch.length);
        }
        rc = sys_ftruncate(tfd, fw.orig_size);
        if (rc == 0) rc = sys_fsync(tfd);
        (void)sys_close(tfd);
        if (rc < 0) { g_res.failed_file_index = (int32_t)i; return rc; }

        uint64_t post_sz = 0;
        uint8_t post_sha[32];
        rc = hash_file_sha256_u64(g_target_path, &post_sz, post_sha);
        if (rc < 0 || post_sz != fw.orig_size || !mem_eq(post_sha, fw.orig_sha256, 32)) {
            g_res.failed_file_index = (int32_t)i;
            return (rc < 0) ? rc : -EILSEQ;
        }
        g_res.files_applied++;
    }
    return 0;
}

static int64_t check_v2_state(void) {
    const AspectGuardState *requested = (const AspectGuardState *)g_req.armed_state_payload;
    if (!validate_v2_guard_state_payload(g_req.armed_state_payload)) return -EILSEQ;

    AspectGuardState existing;
    size_t size = 0;
    int64_t rc = read_file_up_to(A6_PATH_GUARD_STATE, &existing, sizeof(existing), &size);
    if (rc == -ENOENT) {
        if (!a6_v2_state_allows_request(NULL, g_req.op, g_req.flags)) return -ENOENT;
        /* With no state the boot guard passes through only on a clean baseline. */
        struct k_stat st;
        rc = sys_newfstatat(AT_FDCWD, A6_PATH_SETTING_FWD_ARD, &st, 0);
        if (rc == -ENOENT) rc = sys_newfstatat(AT_FDCWD, A6_PATH_ROLLBACK_ARD, &st, 0);
        if (rc == -ENOENT) return 0;
        return rc < 0 ? rc : -EBUSY;
    }
    if (rc < 0) return rc;
    if (size != sizeof(existing) || !validate_v2_guard_state_payload((const uint8_t *)&existing) ||
        !mem_eq(existing.generation, requested->generation, sizeof(existing.generation))) return -EILSEQ;
    return a6_v2_state_allows_request(&existing, g_req.op, g_req.flags) ? 0 : -EBUSY;
}

static int valid_ard_request(int rollback) {
    if (!g_req.ard_size || g_req.ard_size > A6_ARD_MAX_BYTES) return 0;
    if (rollback) {
        if (g_req.afd_size || !is_zero_sha256(g_req.afd_sha256)) return 0;
    } else if (!g_req.afd_size || g_req.afd_size > A6_ARD_MAX_BYTES) {
        return 0;
    }
    if (g_req.op == A6_OP_PRECHECK) return 1;
    if (!(g_req.flags & A6_REQ_FLAG_WBI_DROP)) return 0;
    if (g_req.version == A6_ABI_VERSION_V2) {
        /* check_v2_state already validated CRC, mode, pending bit and generation. */
        const AspectGuardState *st = (const AspectGuardState *)g_req.armed_state_payload;
        return st->phase == (rollback ? TX_RECOVERING : TX_QUEUED) &&
               st->rollback_attempts == 0u && (rollback || st->last_errno == 0);
    }
    const GuardState *st = (const GuardState *)g_req.armed_state_payload;
    uint32_t flags = GUARD_FLAG_WBI_DROP | (rollback ? 0u : GUARD_FLAG_PENDING_FORWARD);
    return validate_guard_state_payload(g_req.armed_state_payload) &&
           st->mode == GUARD_MODE_FLASH_DELTA && st->boot_pending == (uint32_t)rollback &&
           st->flags == flags && st->rollback_attempts == 0u && st->health_delay_sec == 25u &&
           st->last_event == EVENT_ARMED_FLASH && st->last_errno == 0;
}

static int file_contains_pin32(const char *path, const uint8_t pin[32]) {
    size_t got = 0;
    if (read_file_up_to(path, g_io_buf, sizeof(g_io_buf), &got) != 0 || got < 32u) return 0;
    for (size_t i = 0; i + 32u <= got; i++) {
        if (mem_eq(g_io_buf + i, pin, 32u)) return 1;
    }
    return 0;
}

static int64_t verify_ards(int *fwfd, int *rbfd, int rollback) {
    g_res.step_failed = 4;
    if (!valid_ard_request(rollback)) return -EINVAL;
    if (g_req.version == A6_ABI_VERSION_V2) {
        const AspectGuardState *req_st = (const AspectGuardState *)g_req.armed_state_payload;
        if (!file_contains_pin32(A6_PATH_BOOTIN, req_st->generation) ||
            !file_contains_pin32(A6_PATH_BOOTIN, g_req.ard_sha256) ||
            (!rollback && !file_contains_pin32(A6_PATH_BOOTIN, g_req.afd_sha256))) {
            return -EILSEQ;
        }
        if (rollback) {
            uint64_t cur_rb_sz = 0;
            uint8_t cur_rb_sha[32];
            int64_t cur_rc = hash_file_sha256_u64(A6_PATH_ROLLBACK_ARD, &cur_rb_sz, cur_rb_sha);
            if (cur_rc == 0) {
                if (cur_rb_sz != g_req.ard_size || !mem_eq(cur_rb_sha, g_req.ard_sha256, 32u)) {
                    return -EILSEQ;
                }
            } else if (cur_rc != -ENOENT) {
                return cur_rc;
            }
        }
    }
    ArdHeader fwd, rb;
    EndpointSet before, after;
    int check_pair = !rollback && g_req.version == A6_ABI_VERSION_V2;
    if (!rollback) {
        *fwfd = (int)sys_openat(AT_FDCWD, A6_PATH_FWD_ARD, O_RDONLY, 0);
        if (*fwfd < 0) return *fwfd;
        int64_t rc = validate_ard_structure(*fwfd, g_req.afd_size, g_req.afd_sha256, &fwd,
                                            check_pair ? &after : NULL);
        if (rc < 0) return rc;
    }
    *rbfd = (int)sys_openat(AT_FDCWD, A6_PATH_ARD, O_RDONLY, 0);
    if (*rbfd < 0) return *rbfd;
    int64_t rc = validate_ard_structure(*rbfd, g_req.ard_size, g_req.ard_sha256, &rb,
                                        check_pair ? &before : NULL);
    if (rc < 0) return rc;
    if (!rollback && fwd.file_count != rb.file_count) return -EILSEQ;
    if (check_pair && !v2_generation_matches(&before, &after)) return -EILSEQ;
    g_res.files_total = rb.file_count;
    g_res.step_failed = 5;
    if (rollback) return verify_rollback_ard_targets(*rbfd, rb.file_count);
    int allow = (g_req.flags & A6_REQ_FLAG_ALLOW_ALREADY_APPLIED) != 0u;
    return verify_ard_pairs_and_baselines(*rbfd, *fwfd, rb.file_count, allow);
}

static int64_t install_ards(int rollback) {
    int64_t rc = ensure_guard_dirs();
    if (rc < 0) return rc;
    rc = install_ard_atomic(A6_PATH_ARD, A6_PATH_ROLLBACK_ARD_TMP, A6_PATH_ROLLBACK_ARD,
                            A6_PATH_ROLLBACK_DIR, g_req.ard_size, g_req.ard_sha256,
                            g_res.rollback_ard_sha256);
    if (rc < 0) return rc;
    g_res.flags |= A6_RES_FLAG_ROLLBACK_ARD_INSTALLED;

    if (!rollback) {
        rc = install_ard_atomic(A6_PATH_FWD_ARD, A6_PATH_SETTING_FWD_ARD_TMP, A6_PATH_SETTING_FWD_ARD,
                                A6_PATH_GUARD_DIR, g_req.afd_size, g_req.afd_sha256, NULL);
        if (rc == 0) g_res.flags |= A6_RES_FLAG_FORWARD_ARD_INSTALLED;
        return rc;
    }

    /* Only v1 latches rollback before removing the forward archive. */
    if (g_req.version == A6_ABI_VERSION) {
        rc = write_state_verified_atomic(g_req.armed_state_payload);
        if (rc < 0) return rc;
        g_res.flags |= A6_RES_FLAG_STATE_ARMED;
    }
    rc = sys_unlinkat(AT_FDCWD, A6_PATH_SETTING_FWD_ARD, 0);
    if (rc == 0) return sync_directory(A6_PATH_GUARD_DIR);
    return rc == -ENOENT ? 0 : rc;
}

static int64_t stage_v1_pre_linux(int fd, int rollback) {
    for (uint32_t i = 0; i < g_res.files_total; i++) {
        if (!g_needs_write[i]) continue;
        if (!rollback) {
            GuardState inflight;
            memcpy(&inflight, g_req.armed_state_payload, sizeof(inflight));
            inflight.boot_pending = 1u;
            inflight.flags = GUARD_FLAG_WBI_DROP;
            inflight.last_event = EVENT_NONE;
            inflight.crc32 = crc32_update(0, (const uint8_t *)&inflight, offsetof(GuardState, crc32));
            int64_t rc = write_state_verified_atomic((const uint8_t *)&inflight);
            if (rc < 0) return rc;
            g_res.flags |= A6_RES_FLAG_STATE_ARMED;
        }
        int64_t rc = apply_pre_linux_ard_entries(fd, g_res.files_total);
        if (rc == 0) sys_sync();
        return rc;
    }
    return 0;
}

static int64_t run_ard_request(int *fwfd, int *rbfd) {
    int rollback = g_req.op == A6_OP_STAGE_ROLLBACK;
    int64_t rc = verify_ards(fwfd, rbfd, rollback);
    if (rc < 0) return rc;
    g_res.flags |= A6_RES_FLAG_ALL_FILES_VERIFIED;
    if (g_req.op != A6_OP_PRECHECK) {
        g_res.step_failed = 6;
        rc = install_ards(rollback);
        if (rc < 0) return rc;
        /* The v2 shim alone owns every target write, including /cp and /system. */
        if (g_req.version == A6_ABI_VERSION) {
            rc = stage_v1_pre_linux(rollback ? *rbfd : *fwfd, rollback);
            if (rc < 0) return rc;
        }
        g_res.step_failed = 7;
        perform_wbi_drop_observed();
        int missing = (g_req.flags & A6_REQ_FLAG_ALLOW_MISSING_WBI) &&
                      g_res.wbi_drop_errno == -ENOENT && g_res.wbi_mode_errno == -ENOENT;
        if (!(g_res.flags & A6_RES_FLAG_WBI_DROPPED) && !missing) {
            if (g_res.wbi_drop_errno) return g_res.wbi_drop_errno;
            return g_res.wbi_mode_errno ? g_res.wbi_mode_errno : -EIO;
        }
    }

    g_res.step_failed = 8;
    rc = check_usr_is_ro();
    if (rc < 0) return rc;
    g_res.flags |= A6_RES_FLAG_USR_RO_FINAL;
    if (g_req.op != A6_OP_PRECHECK) {
        rc = write_state_verified_atomic(g_req.armed_state_payload);
        if (rc < 0) return rc;
        g_res.flags |= A6_RES_FLAG_STATE_ARMED;
    }
    g_res.step_failed = 0;
    return 0;
}

static void __attribute__((noreturn)) run_a6_child(void) {
    int afd_fd = -1;
    int ard_fd = -1;
    int preserve_rollback = 0;
    UsrMount usr_original;
    memset(&usr_original, 0, sizeof(usr_original));

    g_res.child_pid = (int32_t)sys_getpid();
    g_res.failed_file_index = -1;

    /* Step 1: Self-unlink, EUID, clean system guards, request integrity */
    if (g_preload_rc != -ENOENT || g_jbusy_rc != -ENOENT) {
        g_res.status_rc = -EPERM;
        g_res.step_failed = 1;
        goto cleanup_and_finish;
    }
    int v2 = g_req.version == A6_ABI_VERSION_V2;
    if (!v2 && g_req_read_len > sizeof(A6WorkerRequest)) g_req_read_rc = -EFBIG;
    if (g_req_read_rc < 0 || g_req_read_len != (v2 ? sizeof(A6WorkerRequestV2) : sizeof(A6WorkerRequest))) {
        g_res.status_rc = (g_req_read_rc < 0) ? (int32_t)g_req_read_rc : -EILSEQ;
        g_res.step_failed = 1;
        goto cleanup_and_finish;
    }
    memcpy(g_res.nonce, g_req.nonce, A6_NONCE_SIZE);
    g_res.op = g_req.op;
    if (g_res.unlink_rc != 0) {
        g_res.status_rc = (int32_t)g_res.unlink_rc;
        g_res.step_failed = 1;
        goto cleanup_and_finish;
    }
    if (g_res.euid != 0) {
        g_res.status_rc = -EPERM;
        g_res.step_failed = 1;
        goto cleanup_and_finish;
    }
    int request_rc = validate_request();
    if (request_rc < 0 || (g_req.op != A6_OP_PRECHECK && g_req.op != A6_OP_APPLY_DELTA &&
                           g_req.op != A6_OP_STAGE_EARLY_BOOT && g_req.op != A6_OP_STAGE_ROLLBACK)) {
        g_res.status_rc = request_rc < 0 ? request_rc : -EILSEQ;
        g_res.step_failed = 1;
        goto cleanup_and_finish;
    }

    /* Legacy AFD has no on-device proof that the supplied rollback reverses its writes. */
    if (g_req.op == A6_OP_APPLY_DELTA) {
        g_res.status_rc = -EPERM;
        g_res.step_failed = 1;
        goto cleanup_and_finish;
    }
    const GuardState *requested = (const GuardState *)g_req.armed_state_payload;
    if ((!v2 && (requested->max_rollback_retry > 2u || requested->reserved[0] != 0u ||
                 requested->reserved[1] != 0u || requested->reserved[2] != 0u)) ||
        (g_req.flags & ~(A6_REQ_FLAG_WBI_DROP | A6_REQ_FLAG_ALLOW_ALREADY_APPLIED |
                         A6_REQ_FLAG_ALLOW_MISSING_WBI))) {
        g_res.status_rc = -EINVAL;
        g_res.step_failed = 1;
        goto cleanup_and_finish;
    }

    /* Step 2: Check /usr is initially ro and /usr + /setting free space >= 256 KiB */
    int64_t rc = usr_mount_read(&usr_original);
    if (rc == 0) rc = check_usr_is_ro();
    if (rc < 0) {
        g_res.status_rc = (int32_t)rc;
        g_res.step_failed = 2;
        goto cleanup_and_finish;
    }
    g_res.flags |= A6_RES_FLAG_USR_RO_INITIAL;
    uint64_t usr_free = 0, set_free = 0;
    rc = query_mount_free_bytes(A6_PATH_USR_MNT, &usr_free);
    g_res.usr_free_bytes = usr_free;
    if (rc < 0 || usr_free < A6_MIN_USR_FREE_BYTES) {
        g_res.status_rc = (rc < 0) ? (int32_t)rc : -ENOSPC;
        g_res.step_failed = 2;
        goto cleanup_and_finish;
    }
    rc = query_mount_free_bytes(A6_PATH_SETTING_MNT, &set_free);
    g_res.setting_free_bytes = set_free;
    uint64_t min_setting = g_req.op == A6_OP_STAGE_EARLY_BOOT ? A6_STAGE_MIN_SETTING_FREE_BYTES : A6_MIN_SETTING_FREE_BYTES;
    if (rc < 0 || set_free < min_setting) {
        g_res.status_rc = (rc < 0) ? (int32_t)rc : -ENOSPC;
        g_res.step_failed = 2;
        goto cleanup_and_finish;
    }

    /* Step 3: Verify M3 bootin_shim.elf & bootin.real.elf are active and match pinned hashes */
    if (is_zero_sha256(g_req.expected_shim_sha256) || is_zero_sha256(g_req.expected_stock_bootin_sha256)) {
        g_res.status_rc = -EINVAL;
        g_res.step_failed = 3;
        goto cleanup_and_finish;
    }
    uint64_t tmp_sz = 0;
    rc = hash_file_sha256_u64(A6_PATH_BOOTIN, &tmp_sz, g_res.bootin_sha256);
    if (rc < 0 || !mem_eq(g_res.bootin_sha256, g_req.expected_shim_sha256, 32)) {
        g_res.status_rc = (rc < 0) ? (int32_t)rc : -EILSEQ;
        g_res.step_failed = 3;
        goto cleanup_and_finish;
    }
    rc = hash_file_sha256_u64(A6_PATH_BOOTIN_REAL, &tmp_sz, g_res.bootin_real_sha256);
    if (rc < 0 || !mem_eq(g_res.bootin_real_sha256, g_req.expected_stock_bootin_sha256, 32)) {
        g_res.status_rc = (rc < 0) ? (int32_t)rc : -EILSEQ;
        g_res.step_failed = 3;
        goto cleanup_and_finish;
    }
    /* Step 3b: Validate the state envelope before opening any archive. */
    if (v2) {
        rc = check_v2_state();
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 3;
            goto cleanup_and_finish;
        }
    } else {
        uint8_t existing_st_buf[64];
        size_t existing_st_len = 0;
        int64_t gs_rc = read_file_up_to(
            PATH_GUARD_STATE, existing_st_buf, sizeof(existing_st_buf), &existing_st_len
        );
        if (gs_rc == -ENOENT && (g_req.op == A6_OP_STAGE_EARLY_BOOT || g_req.op == A6_OP_STAGE_ROLLBACK)) {
            g_res.status_rc = -ENOENT;
            g_res.step_failed = 3;
            goto cleanup_and_finish;
        }
        if (gs_rc != -ENOENT) {
            if (gs_rc < 0 || existing_st_len != sizeof(GuardState) ||
                !validate_guard_state_payload(existing_st_buf)) {
                g_res.status_rc = (gs_rc < 0) ? (int32_t)gs_rc : -EILSEQ;
                g_res.step_failed = 3;
                goto cleanup_and_finish;
            }
            const GuardState *cur_st = (const GuardState *)existing_st_buf;
            if (!a6_state_allows_request(cur_st, g_req.op, g_req.flags)) {
                g_res.status_rc = -EBUSY;
                g_res.step_failed = 3;
                goto cleanup_and_finish;
            }
            preserve_rollback = cur_st->mode == GUARD_MODE_FLASH_DELTA &&
                                (g_req.op == A6_OP_STAGE_EARLY_BOOT ||
                                 (cur_st->flags & GUARD_FLAG_PENDING_FORWARD));
        }
    }
    g_res.flags |= A6_RES_FLAG_M3_GUARD_VERIFIED;

    if (preserve_rollback) {
        uint8_t old_sha[32];
        uint64_t old_size = 0;
        rc = hash_file_sha256_u64(A6_PATH_ROLLBACK_ARD, &old_size, old_sha);
        if (rc != -ENOENT && (rc < 0 || old_size != g_req.ard_size ||
                               !mem_eq(old_sha, g_req.ard_sha256, 32))) {
            g_res.status_rc = rc < 0 ? (int32_t)rc : -EBUSY;
            g_res.step_failed = 6;
            goto cleanup_and_finish;
        }
    }

    if (v2 || g_req.op != A6_OP_PRECHECK) {
        g_res.status_rc = (int32_t)run_ard_request(&afd_fd, &ard_fd);
        goto cleanup_and_finish;
    }

    /* Step 4: Validate staged AFD1, ARD1, and armed GuardState payload */
    if (g_req.afd_size == 0 || g_req.afd_size > A6_AFD_MAX_BYTES ||
        g_req.ard_size == 0 || g_req.ard_size > A6_ARD_MAX_BYTES ||
        !validate_guard_state_payload(g_req.armed_state_payload)) {
        g_res.status_rc = -EILSEQ;
        g_res.step_failed = 4;
        goto cleanup_and_finish;
    }
    const GuardState *armed_st = (const GuardState *)g_req.armed_state_payload;
    if (armed_st->mode != GUARD_MODE_FLASH_DELTA || armed_st->boot_pending != 1u ||
        !(armed_st->flags & GUARD_FLAG_WBI_DROP)) {
        g_res.status_rc = -EINVAL;
        g_res.step_failed = 4;
        goto cleanup_and_finish;
    }
    int64_t fd_res = sys_openat(AT_FDCWD, A6_PATH_AFD, O_RDONLY, 0);
    if (fd_res < 0) {
        g_res.status_rc = (int32_t)fd_res;
        g_res.step_failed = 4;
        goto cleanup_and_finish;
    }
    afd_fd = (int)fd_res;
    AfdHeader afd_hdr;
    rc = validate_afd_structure(afd_fd, g_req.afd_size, g_req.afd_sha256, &afd_hdr);
    if (rc < 0) {
        g_res.status_rc = (int32_t)rc;
        g_res.step_failed = 4;
        goto cleanup_and_finish;
    }
    g_res.files_total = afd_hdr.file_count;

    fd_res = sys_openat(AT_FDCWD, A6_PATH_ARD, O_RDONLY, 0);
    if (fd_res < 0) {
        g_res.status_rc = (int32_t)fd_res;
        g_res.step_failed = 4;
        goto cleanup_and_finish;
    }
    ard_fd = (int)fd_res;
    ArdHeader ard_hdr;
    rc = validate_ard_structure(ard_fd, g_req.ard_size, g_req.ard_sha256, &ard_hdr, NULL);
    if (rc == 0 && ard_hdr.file_count != afd_hdr.file_count) rc = -EILSEQ;
    (void)sys_close(ard_fd);
    ard_fd = -1;
    if (rc < 0) {
        g_res.status_rc = (int32_t)rc;
        g_res.step_failed = 4;
        goto cleanup_and_finish;
    }

    /* Step 5: Stream-hash ALL targets on disk BEFORE any writes */
    uint64_t pos = sizeof(afd_hdr);
    for (uint32_t i = 0; i < afd_hdr.file_count; i++) {
        AfdFileHeader fhdr;
        rc = pread_exact(afd_fd, &fhdr, sizeof(fhdr), pos);
        if (rc < 0) { g_res.status_rc = (int32_t)rc; g_res.step_failed = 5; goto cleanup_and_finish; }
        pos += sizeof(fhdr);
        rc = read_cstr_padded(afd_fd, pos, fhdr.path_len, g_target_path, sizeof(g_target_path));
        if (rc < 0) { g_res.status_rc = (int32_t)rc; g_res.step_failed = 5; goto cleanup_and_finish; }
        pos += align4((uint32_t)fhdr.path_len + 1u);

        uint64_t cur_sz = 0;
        uint8_t cur_sha[32];
        rc = hash_file_sha256_u64(g_target_path, &cur_sz, cur_sha);
        if (rc < 0 || cur_sz != fhdr.expected_before_size ||
            !mem_eq(cur_sha, fhdr.expected_before_sha256, 32)) {
            if (rc < 0 || !(g_req.flags & A6_REQ_FLAG_ALLOW_ALREADY_APPLIED) ||
                cur_sz != fhdr.target_after_size || !mem_eq(cur_sha, fhdr.expected_after_sha256, 32)) {
                g_res.failed_file_index = (int32_t)i;
                g_res.status_rc = rc < 0 ? (int32_t)rc : -EILSEQ;
                g_res.step_failed = 5;
                goto cleanup_and_finish;
            }
            g_res.files_already_applied++;
        }
        rc = skip_afd_chunks(afd_fd, &pos, fhdr.chunk_count);
        if (rc < 0) { g_res.status_rc = (int32_t)rc; g_res.step_failed = 5; goto cleanup_and_finish; }
    }

    rc = check_usr_is_ro();
    if (rc < 0) {
        g_res.status_rc = (int32_t)rc;
        g_res.step_failed = 8;
        goto cleanup_and_finish;
    }
    g_res.flags |= A6_RES_FLAG_USR_RO_FINAL;
    g_res.status_rc = 0;
    g_res.step_failed = 0;

cleanup_and_finish:
    if (afd_fd >= 0) (void)sys_close(afd_fd);
    if (ard_fd >= 0) (void)sys_close(ard_fd);
    /* A failed directory fsync can follow a successful state rename. Preserve both archives. */
    if (g_res.status_rc != 0 && (g_res.flags & A6_RES_FLAG_STATE_ARMED) &&
        !(g_res.flags & A6_RES_FLAG_WBI_DROPPED)) {
        perform_wbi_drop_observed();
    }
    (void)sys_unlinkat(AT_FDCWD, A6_PATH_AFD, 0);
    (void)sys_unlinkat(AT_FDCWD, A6_PATH_FWD_ARD, 0);
    (void)sys_unlinkat(AT_FDCWD, A6_PATH_ARD, 0);

    uint64_t final_usr_free = 0, final_set_free = 0;
    g_res.usr_free_bytes = (query_mount_free_bytes(A6_PATH_USR_MNT, &final_usr_free) == 0) ? final_usr_free : 0;
    g_res.setting_free_bytes = (query_mount_free_bytes(A6_PATH_SETTING_MNT, &final_set_free) == 0) ? final_set_free : 0;
    g_res.crc32 = crc32_update(0, (const uint8_t *)&g_res, offsetof(A6WorkerResult, crc32));

    int64_t rfd = sys_openat(AT_FDCWD, A6_PATH_RES_TMP, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (rfd >= 0) {
        int64_t wrc = write_exact_all((int)rfd, &g_res, sizeof(g_res));
        if (wrc == 0) (void)sys_fsync((int)rfd);
        (void)sys_close((int)rfd);
        if (wrc == 0) (void)sys_renameat(AT_FDCWD, A6_PATH_RES_TMP, AT_FDCWD, A6_PATH_RES);
    }
    sys_exit_group(0);
}

static void __attribute__((noinline)) a6_after_unlink(int64_t unlink_rc) {
    struct k_stat st;
    memset(&g_res, 0, sizeof(g_res));
    memcpy(g_res.magic, A6_RES_MAGIC, 8);
    g_res.version = A6_ABI_VERSION;
    g_res.unlink_rc = unlink_rc;
    g_res.parent_pid = (int32_t)sys_getpid();
    g_res.child_pid = -1;
    g_res.euid = (uint32_t)sys_geteuid();

    memset(&st, 0, sizeof(st));
    g_preload_rc = sys_newfstatat(AT_FDCWD, A6_PATH_PRELOAD, &st, 0);
    if (g_preload_rc == -ENOENT) g_res.flags |= A6_RES_FLAG_PRELOAD_ABSENT;

    memset(&st, 0, sizeof(st));
    g_jbusy_rc = sys_newfstatat(AT_FDCWD, A6_PATH_JBUSY, &st, 0);
    if (g_jbusy_rc == -ENOENT) g_res.flags |= A6_RES_FLAG_JBUSY_ABSENT;

    memset(&g_req, 0, sizeof(g_req));
    g_req_read_len = 0;
    g_req_read_rc = read_file_up_to(A6_PATH_REQ, &g_req, sizeof(g_req), &g_req_read_len);
    if (g_req.version == A6_ABI_VERSION_V2) g_res.version = A6_ABI_VERSION_V2;

    (void)sys_unlinkat(AT_FDCWD, A6_PATH_RES_TMP, 0);
    (void)sys_unlinkat(AT_FDCWD, A6_PATH_RES, 0);

    if (sys_clone_fork() == 0) {
        run_a6_child();
    }
}

__attribute__((visibility("default"))) void _init(void) {
    /* MANDATORY SAFETY: First syscall self-unlinks /tmp/jiritsu/libJit.so */
    int64_t unlink_rc = sys_unlinkat(AT_FDCWD, A6_PATH_SELF, 0);
    a6_after_unlink(unlink_rc);
}
