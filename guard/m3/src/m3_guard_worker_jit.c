#include <stddef.h>
#include <stdint.h>

#include "a7c2_guard_abi.h"
#include "m3_installer_abi.h"
#include "sha256.h"
#include "usr_mount.h"

/* Additional AArch64 Linux syscall numbers */
#define SYS_linkat     37
#define SYS_renameat   38
#define SYS_statfs     43
#define SYS_fchmod     52
#define SYS_newfstatat 79
#define SYS_getpid     172
#define SYS_geteuid    175

/* Additional POSIX errno constants */
#define EPERM          1
#define EEXIST         17
#define EXDEV          18
#define ENOSPC         28
#define ENOSYS         38
#define EOPNOTSUPP     95

/* AArch64 asm-generic/stat.h layout (128 bytes) */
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

/* AArch64 asm-generic/statfs.h layout (120 bytes) */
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

_Static_assert(sizeof(struct k_stat) == 128, "k_stat size mismatch");
_Static_assert(offsetof(struct k_stat, st_mode) == 16, "k_stat st_mode offset mismatch");
_Static_assert(offsetof(struct k_stat, st_size) == 48, "k_stat st_size offset mismatch");
_Static_assert(sizeof(struct k_statfs) == 120, "k_statfs size mismatch");
_Static_assert(offsetof(struct k_statfs, f_bsize) == 8, "k_statfs f_bsize offset mismatch");
_Static_assert(offsetof(struct k_statfs, f_bfree) == 24, "k_statfs f_bfree offset mismatch");
_Static_assert(offsetof(struct k_statfs, f_bavail) == 32, "k_statfs f_bavail offset mismatch");

static inline int64_t sys_linkat(int olddfd, const char *oldp, int newdfd, const char *newp, int flags) {
    return sc6(SYS_linkat, olddfd, (int64_t)oldp, newdfd, (int64_t)newp, flags, 0);
}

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

/* Static .bss state */
static M3WorkerRequestV2 g_req;
static M3WorkerResult  g_res;
static int64_t         g_preload_rc;
static int64_t         g_jbusy_rc;
static int64_t         g_req_read_rc;
static size_t          g_req_read_len;
static uint8_t         g_io_buf[32768];
static uint8_t         g_verify_buf[256];

static int is_zero_sha256(const uint8_t h[32]) {
    uint8_t acc = 0;
    for (size_t i = 0; i < 32; i++) {
        acc |= h[i];
    }
    return acc == 0;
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
            *out_len = total;
            return r < 0 ? r : -EFBIG;
        }
    }
    (void)sys_close((int)fd);
    *out_len = total;
    return 0;
}

static int64_t hash_file_sha256(const char *path, uint32_t *out_size, uint8_t out_hash[32]) {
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
    if (out_size) {
        *out_size = (total > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (uint32_t)total;
    }
    return 0;
}

static int validate_guard_state_payload(const uint8_t raw[64]) {
    const GuardState *st = (const GuardState *)raw;
    if (!mem_eq(st->magic, GUARD_STATE_MAGIC, 8)) return 0;
    if (st->version != GUARD_ABI_VERSION) return 0;
    uint32_t calc = crc32_update(0, raw, offsetof(GuardState, crc32));
    return calc == st->crc32;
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
    if (g_req_read_len == sizeof(M3WorkerRequest)) {
        if (!mem_eq(g_req.magic, M3_REQ_MAGIC, 8) || g_req.version != M3_ABI_VERSION)
            return -EILSEQ;
    } else if (g_req_read_len == sizeof(M3WorkerRequestV2)) {
        if (!mem_eq(g_req.magic, M3_REQ_V2_MAGIC, 8) || g_req.version != M3_ABI_VERSION_V2)
            return -EILSEQ;
    } else {
        return -EINVAL;
    }

    size_t payload = g_req_read_len - sizeof(uint32_t);
    uint32_t crc;
    memcpy(&crc, wire + payload, sizeof(crc));
    if (crc32_update(0, wire, payload) != crc) return -EILSEQ;
    if (g_req.version == M3_ABI_VERSION) {
        size_t start = offsetof(M3WorkerRequest, ard_size);
        memmove(wire + offsetof(M3WorkerRequestV2, ard_size), wire + start, g_req_read_len - start);
    }
    return 0;
}

static int64_t check_usr_is_ro(void) {
    UsrMount mount;
    int64_t rc = usr_mount_read(&mount);
    if (rc < 0) return rc;
    if (!(mount.flags & MS_RDONLY)) return -EPERM;

    /* Refuse a writable child mount even if the /usr mount itself is ro. */
    struct k_statfs fs;
    rc = sys_statfs(M3_PATH_BOOTIN_DIR, &fs);
    if (rc < 0) return rc;
    return (fs.f_flags & 1) ? 0 : -EPERM; /* Linux ST_RDONLY */
}

static void read_wbi_mode(uint8_t out_mode[8]) {
    memset(out_mode, 0, 8);
    uint8_t tmp[16];
    size_t n = 0;
    int64_t rc = read_file_up_to(M3_PATH_WBI_MODE, tmp, sizeof(tmp), &n);
    if (rc < 0) {
        out_mode[0] = '-';
        return;
    }
    while (n > 0 && (tmp[n - 1] == '\n' || tmp[n - 1] == '\r' || tmp[n - 1] == ' ')) {
        n--;
    }
    if (n > 8) n = 8;
    for (size_t i = 0; i < n; i++) {
        out_mode[i] = tmp[i];
    }
}

static int64_t perform_wbi_drop(void) {
    static const char one = '1';
    static const char zero = '0';

    int64_t fd = sys_openat(AT_FDCWD, M3_PATH_WBI_DROP, O_WRONLY, 0);
    if (fd < 0) return fd;
    int64_t w = sys_write((int)fd, &one, 1);
    int64_t crc = sys_close((int)fd);
    if (w != 1) return (w < 0) ? w : -EIO;
    if (crc < 0) return crc;

    fd = sys_openat(AT_FDCWD, M3_PATH_WBI_MODE, O_WRONLY, 0);
    if (fd < 0) return fd;
    w = sys_write((int)fd, &zero, 1);
    crc = sys_close((int)fd);
    if (w != 1) return (w < 0) ? w : -EIO;
    if (crc < 0) return crc;

    uint8_t mode_after[8];
    read_wbi_mode(mode_after);
    if (mode_after[0] != '0' || mode_after[1] != '\0') {
        return -EIO;
    }

    g_res.flags |= M3_RES_FLAG_WBI_DROPPED;
    return 0;
}

static int64_t unlink_if_exists(const char *path) {
    int64_t rc = sys_unlinkat(AT_FDCWD, path, 0);
    if (rc == 0 || rc == -ENOENT) {
        return 0;
    }
    return rc;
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

static int64_t copy_file_verified_to_tmp(const char *src_path, const char *dst_tmp_path,
                                         int mode, uint32_t expected_size_opt,
                                         const uint8_t expected_sha256[32]) {
    (void)sys_unlinkat(AT_FDCWD, dst_tmp_path, 0);

    int64_t sfd = sys_openat(AT_FDCWD, src_path, O_RDONLY, 0);
    if (sfd < 0) return sfd;

    int64_t dfd = sys_openat(AT_FDCWD, dst_tmp_path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (dfd < 0) {
        (void)sys_close((int)sfd);
        return dfd;
    }

    int64_t rc = 0;
    uint64_t copied = 0;
    for (;;) {
        int64_t r = sys_read((int)sfd, g_io_buf, sizeof(g_io_buf));
        if (r == -EINTR) continue;
        if (r < 0) {
            rc = r;
            break;
        }
        if (r == 0) break;
        if (expected_size_opt && copied + (uint64_t)r > expected_size_opt) {
            rc = -EFBIG;
            break;
        }
        rc = write_exact_all((int)dfd, g_io_buf, (size_t)r);
        if (rc < 0) break;
        copied += (uint64_t)r;
    }
    (void)sys_close((int)sfd);

    if (rc == 0) {
        rc = sys_fchmod((int)dfd, mode);
    }
    if (rc == 0) {
        rc = sys_fsync((int)dfd);
    }
    (void)sys_close((int)dfd);

    if (rc < 0) {
        (void)sys_unlinkat(AT_FDCWD, dst_tmp_path, 0);
        return rc;
    }
    if (copied == 0) {
        (void)sys_unlinkat(AT_FDCWD, dst_tmp_path, 0);
        return -EINVAL;
    }

    uint32_t verify_sz = 0;
    uint8_t verify_sha[32];
    rc = hash_file_sha256(dst_tmp_path, &verify_sz, verify_sha);
    if (rc < 0) {
        (void)sys_unlinkat(AT_FDCWD, dst_tmp_path, 0);
        return rc;
    }
    if ((expected_size_opt != 0 && verify_sz != expected_size_opt) ||
        !mem_eq(verify_sha, expected_sha256, 32)) {
        (void)sys_unlinkat(AT_FDCWD, dst_tmp_path, 0);
        return -EILSEQ;
    }
    return 0;
}

static int64_t sync_directory(const char *path) {
    int64_t fd = sys_openat(AT_FDCWD, path, O_RDONLY, 0);
    if (fd < 0) return fd;
    int64_t rc = sys_fsync((int)fd);
    (void)sys_close((int)fd);
    return rc;
}

static int64_t ensure_file_mode(const char *path, uint32_t target_mode) {
    struct k_stat st;
    memset(&st, 0, sizeof(st));
    int64_t rc = sys_newfstatat(AT_FDCWD, path, &st, 0);
    if (rc < 0) return rc;
    if ((st.st_mode & 07777u) == target_mode) return 0;

    int64_t fd = sys_openat(AT_FDCWD, path, O_RDONLY, 0);
    if (fd < 0) return fd;
    rc = sys_fchmod((int)fd, (int)target_mode);
    (void)sys_close((int)fd);
    return rc;
}

static int64_t link_or_copy_verified_to_tmp(const char *src_path, const char *dst_tmp_path,
                                            int mode, uint32_t expected_size_opt,
                                            const uint8_t expected_sha256[32]) {
    (void)sys_unlinkat(AT_FDCWD, dst_tmp_path, 0);

    int64_t rc = sys_linkat(AT_FDCWD, src_path, AT_FDCWD, dst_tmp_path, 0);
    if (rc == 0) {
        rc = ensure_file_mode(dst_tmp_path, (uint32_t)mode);
        if (rc == 0) {
            uint32_t verify_sz = 0;
            uint8_t verify_sha[32];
            rc = hash_file_sha256(dst_tmp_path, &verify_sz, verify_sha);
            if (rc == 0 && (verify_sz == 0 ||
                            (expected_size_opt != 0 && verify_sz != expected_size_opt) ||
                            !mem_eq(verify_sha, expected_sha256, 32))) {
                rc = -EILSEQ;
            }
        }
        if (rc < 0) {
            (void)sys_unlinkat(AT_FDCWD, dst_tmp_path, 0);
        }
        return rc;
    }

    if (rc != -EXDEV && rc != -EPERM && rc != -ENOSYS && rc != -EOPNOTSUPP) {
        return rc;
    }

    return copy_file_verified_to_tmp(src_path, dst_tmp_path, mode, expected_size_opt, expected_sha256);
}

static int64_t restore_stock_bootin(uint32_t stock_size) {
    struct k_stat st_real;
    struct k_stat st_bootin;
    memset(&st_real, 0, sizeof(st_real));
    memset(&st_bootin, 0, sizeof(st_bootin));

    int64_t rc_real = sys_newfstatat(AT_FDCWD, M3_PATH_BOOTIN_REAL, &st_real, 0);
    if (rc_real < 0) return rc_real;

    int64_t rc_bootin = sys_newfstatat(AT_FDCWD, M3_PATH_BOOTIN, &st_bootin, 0);
    if (rc_bootin < 0 && rc_bootin != -ENOENT) return rc_bootin;

    if (rc_bootin == 0 &&
        st_real.st_dev == st_bootin.st_dev &&
        st_real.st_ino == st_bootin.st_ino) {
        int64_t rc = ensure_file_mode(M3_PATH_BOOTIN, 0555u);
        if (rc < 0) return rc;
        uint32_t verify_sz = 0;
        uint8_t verify_sha[32];
        rc = hash_file_sha256(M3_PATH_BOOTIN, &verify_sz, verify_sha);
        if (rc < 0) return rc;
        if (verify_sz == 0 ||
            (stock_size != 0 && verify_sz != stock_size) ||
            !mem_eq(verify_sha, g_req.expected_stock_bootin_sha256, 32)) {
            return -EILSEQ;
        }
        return sync_directory(M3_PATH_BOOTIN_DIR);
    }

    int64_t rc = link_or_copy_verified_to_tmp(M3_PATH_BOOTIN_REAL, M3_PATH_BOOTIN_NEW,
                                              0555, stock_size, g_req.expected_stock_bootin_sha256);
    if (rc < 0) return rc;
    rc = sys_renameat(AT_FDCWD, M3_PATH_BOOTIN_NEW, AT_FDCWD, M3_PATH_BOOTIN);
    if (rc < 0) {
        (void)sys_unlinkat(AT_FDCWD, M3_PATH_BOOTIN_NEW, 0);
        return rc;
    }
    return sync_directory(M3_PATH_BOOTIN_DIR);
}

static int64_t write_state_verified_atomic(const uint8_t *state_bytes, size_t size) {
    (void)sys_unlinkat(AT_FDCWD, M3_PATH_GUARD_STATE_TMP, 0);
    int64_t fd = sys_openat(AT_FDCWD, M3_PATH_GUARD_STATE_TMP, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return fd;

    int64_t rc = write_exact_all((int)fd, state_bytes, size);
    if (rc == 0) {
        rc = sys_fchmod((int)fd, 0644);
    }
    if (rc == 0) {
        rc = sys_fsync((int)fd);
    }
    (void)sys_close((int)fd);
    if (rc < 0) {
        (void)sys_unlinkat(AT_FDCWD, M3_PATH_GUARD_STATE_TMP, 0);
        return rc;
    }

    size_t got = 0;
    rc = read_file_up_to(M3_PATH_GUARD_STATE_TMP, g_verify_buf, sizeof(g_verify_buf), &got);
    if (rc < 0 || got != size || !mem_eq(g_verify_buf, state_bytes, size)) {
        (void)sys_unlinkat(AT_FDCWD, M3_PATH_GUARD_STATE_TMP, 0);
        return rc < 0 ? rc : -EIO;
    }

    rc = sys_renameat(AT_FDCWD, M3_PATH_GUARD_STATE_TMP, AT_FDCWD, M3_PATH_GUARD_STATE);
    if (rc < 0) {
        (void)sys_unlinkat(AT_FDCWD, M3_PATH_GUARD_STATE_TMP, 0);
        return rc;
    }

    rc = sync_directory(M3_PATH_GUARD_DIR);
    if (rc < 0) return rc;

    got = 0;
    rc = read_file_up_to(M3_PATH_GUARD_STATE, g_verify_buf, sizeof(g_verify_buf), &got);
    if (rc < 0 || got != size || !mem_eq(g_verify_buf, state_bytes, size)) {
        return rc < 0 ? rc : -EIO;
    }
    return 0;
}

static int64_t ensure_guard_dirs(void) {
    int64_t rc = sys_mkdirat(AT_FDCWD, M3_PATH_GUARD_DIR, 0755);
    if (rc < 0 && rc != -EEXIST) return rc;
    rc = sys_mkdirat(AT_FDCWD, M3_PATH_ROLLBACK_DIR, 0755);
    if (rc < 0 && rc != -EEXIST) return rc;
    return sync_directory(M3_PATH_SETTING_MNT);
}

static int file_contains_pin32(const char *path, const uint8_t pin[32]) {
    size_t got = 0;
    if (read_file_up_to(path, g_io_buf, sizeof(g_io_buf), &got) != 0 || got < 32u) return 0;
    for (size_t i = 0; i + 32u <= got; i++) {
        if (mem_eq(g_io_buf + i, pin, 32u)) return 1;
    }
    return 0;
}

static int64_t verify_guard_is_inactive(size_t *previous_size) {
    int v2 = g_req.version == M3_ABI_VERSION_V2;
    if (v2) {
        struct k_stat st;
        int64_t fwd = sys_newfstatat(AT_FDCWD, PATH_FORWARD_ARD, &st, 0);
        if (fwd != -ENOENT) return fwd < 0 ? fwd : -EBUSY;
    }
    size_t got = 0;
    int64_t rc = read_file_up_to(M3_PATH_GUARD_STATE, g_verify_buf, sizeof(g_verify_buf), &got);
    if (previous_size) *previous_size = got;
    if (rc == -ENOENT) {
        static const char *const markers[] = {
            M3_PATH_GUARD_STATE_TMP, M3_PATH_RESCUE_ONCE, M3_PATH_SEN_ARMED,
            M3_PATH_DRILL_TARGET, M3_PATH_DRILL_TARGET_TMP,
            M3_PATH_ROLLBACK_ARD, M3_PATH_ROLLBACK_ARD_TMP,
            PATH_FORWARD_ARD, PATH_FORWARD_ARD ".tmp",
        };
        for (size_t i = 0; i < sizeof(markers) / sizeof(markers[0]); i++) {
            int64_t fd = sys_openat(AT_FDCWD, markers[i], O_RDONLY, 0);
            if (fd == -ENOENT) continue;
            if (fd < 0) return fd;
            (void)sys_close((int)fd);
            return -EBUSY;
        }
        return 0;
    }
    if (rc < 0) return rc;
    if (v2 && got == sizeof(AspectGuardState)) {
        const AspectGuardState *existing = (const AspectGuardState *)g_verify_buf;
        if (!validate_v2_guard_state_payload(g_verify_buf)) return -EILSEQ;
        if (existing->phase != TX_ROLLED_BACK) return -EBUSY;
        if (g_req.op == M3_OP_UNINSTALL_GUARD &&
            !file_contains_pin32(M3_PATH_BOOTIN, existing->generation)) {
            return -EILSEQ;
        }
        return 0;
    }
    if (v2 && g_req.op != M3_OP_INSTALL_GUARD) return -EILSEQ;
    if (got != sizeof(GuardState) || !validate_guard_state_payload(g_verify_buf)) return -EILSEQ;

    const GuardState *existing = (const GuardState *)g_verify_buf;
    if (existing->boot_pending || (existing->flags & GUARD_FLAG_PENDING_FORWARD) ||
        (existing->mode == GUARD_MODE_ROLLED_BACK &&
         (existing->last_event == EVENT_ROLLBACK_FAILED ||
          existing->last_event == EVENT_FASTBOOT_DOUBLE_CRASH ||
          existing->last_event == EVENT_FASTBOOT_RETRY_EXCEEDED ||
          existing->last_event == EVENT_FASTBOOT_RESCUE_TRIGGER)) ||
        (existing->mode != GUARD_MODE_DISABLED && existing->mode != GUARD_MODE_ROLLED_BACK)) {
        return -EBUSY;
    }
    return 0;
}

static int valid_install_state(void) {
    if (g_req.version == M3_ABI_VERSION_V2) {
        const AspectGuardState *st = (const AspectGuardState *)g_req.state_payload;
        return validate_v2_guard_state_payload(g_req.state_payload) &&
               st->phase == TX_ROLLED_BACK && st->rollback_attempts == 0u;
    }
    const GuardState *st = (const GuardState *)g_req.state_payload;
    return validate_guard_state_payload(g_req.state_payload) &&
           st->mode == GUARD_MODE_DISABLED && st->boot_pending == 0u;
}

static void refresh_final_state_into_result(void) {
    uint64_t usr_free = 0;
    uint64_t set_free = 0;
    (void)query_mount_free_bytes(M3_PATH_USR_MNT, &usr_free);
    (void)query_mount_free_bytes(M3_PATH_SETTING_MNT, &set_free);
    g_res.usr_free_bytes = usr_free;
    g_res.setting_free_bytes = set_free;

    g_res.flags &= ~(M3_RES_FLAG_USR_RO_VERIFIED |
                     M3_RES_FLAG_BOOTIN_REAL_PRESENT |
                     M3_RES_FLAG_GUARD_STATE_PRESENT |
                     M3_RES_FLAG_DRILL_TARGET_PRESENT);

    if (check_usr_is_ro() == 0) {
        g_res.flags |= M3_RES_FLAG_USR_RO_VERIFIED;
    }

    uint32_t b_sz = 0;
    uint8_t b_sha[32];
    if (hash_file_sha256(M3_PATH_BOOTIN, &b_sz, b_sha) == 0) {
        g_res.bootin_size = b_sz;
        memcpy(g_res.bootin_sha256, b_sha, 32);
    } else {
        g_res.bootin_size = 0;
        memset(g_res.bootin_sha256, 0, 32);
    }

    uint32_t br_sz = 0;
    uint8_t br_sha[32];
    if (hash_file_sha256(M3_PATH_BOOTIN_REAL, &br_sz, br_sha) == 0) {
        g_res.bootin_real_size = br_sz;
        memcpy(g_res.bootin_real_sha256, br_sha, 32);
        g_res.flags |= M3_RES_FLAG_BOOTIN_REAL_PRESENT;
    } else {
        g_res.bootin_real_size = 0;
        memset(g_res.bootin_real_sha256, 0, 32);
    }

    size_t st_len = 0;
    if (read_file_up_to(M3_PATH_GUARD_STATE, g_verify_buf, sizeof(g_verify_buf), &st_len) == 0 &&
        (g_res.version == M3_ABI_VERSION_V2 ||
         (st_len == sizeof(GuardState) && validate_guard_state_payload(g_verify_buf)))) {
        g_res.flags |= M3_RES_FLAG_GUARD_STATE_PRESENT;
    }

    uint32_t dt_sz = 0;
    uint8_t dt_sha[32];
    if (hash_file_sha256(M3_PATH_DRILL_TARGET, &dt_sz, dt_sha) == 0) {
        memcpy(g_res.drill_target_sha256, dt_sha, 32);
        g_res.flags |= M3_RES_FLAG_DRILL_TARGET_PRESENT;
    } else {
        memset(g_res.drill_target_sha256, 0, 32);
    }

    read_wbi_mode(g_res.wbi_mode_after);
}

static void __attribute__((noreturn)) run_m3_child(void) {
    g_res.child_pid = (int32_t)sys_getpid();
    read_wbi_mode(g_res.wbi_mode_before);

    UsrMount usr_original;
    memset(&usr_original, 0, sizeof(usr_original));
    int usr_rw = 0;
    int install_replaced = 0;
    int real_created_this_run = 0;
    uint8_t previous_state[sizeof(AspectGuardState)];
    size_t previous_size = 0;
    int v2 = g_req.version == M3_ABI_VERSION_V2;
    int guard_dirs_touched = 0;
    int drill_mutated = 0;
    uint8_t drill_prev_state[64];
    memset(drill_prev_state, 0, sizeof(drill_prev_state));
    int64_t rc = 0;

    /* Copy op and nonce early if request had enough bytes, even before CRC check */
    if (g_req_read_len >= offsetof(M3WorkerRequest, nonce) + M3_NONCE_SIZE) {
        g_res.op = g_req.op;
        memcpy(g_res.nonce, g_req.nonce, M3_NONCE_SIZE);
    }

    /* Step 1: Safety prechecks (self-unlink, preload absent, jbusy absent, root euid) */
    if (g_res.unlink_rc != 0) {
        g_res.status_rc = (int32_t)g_res.unlink_rc;
        g_res.step_failed = 1;
        goto cleanup_and_finish;
    }
    if (g_preload_rc != -ENOENT) {
        g_res.status_rc = (g_preload_rc < 0) ? (int32_t)g_preload_rc : -EEXIST;
        g_res.step_failed = 1;
        goto cleanup_and_finish;
    }
    if (g_jbusy_rc != -ENOENT) {
        g_res.status_rc = (g_jbusy_rc < 0) ? (int32_t)g_jbusy_rc : -EEXIST;
        g_res.step_failed = 1;
        goto cleanup_and_finish;
    }
    if (g_res.euid != 0) {
        g_res.status_rc = -EPERM;
        g_res.step_failed = 1;
        goto cleanup_and_finish;
    }

    /* Step 2: Validate M3WorkerRequest magic, version, size, and IEEE CRC-32 */
    if (g_req_read_rc < 0) {
        g_res.status_rc = (int32_t)g_req_read_rc;
        g_res.step_failed = 2;
        goto cleanup_and_finish;
    }
    rc = validate_request();
    if (rc < 0) {
        g_res.status_rc = (int32_t)rc;
        g_res.step_failed = 2;
        goto cleanup_and_finish;
    }
    if (v2 && g_req.op == M3_OP_ARM_HARMLESS_DRILL) {
        g_res.status_rc = -EOPNOTSUPP;
        g_res.step_failed = 2;
        goto cleanup_and_finish;
    }
    if (v2 && (g_req.flags & ~M3_REQ_FLAG_WBI_DROP)) {
        g_res.status_rc = -EINVAL;
        g_res.step_failed = 2;
        goto cleanup_and_finish;
    }

    /* Step 3: Query statfs("/usr") and statfs("/setting") */
    {
        uint64_t usr_free = 0;
        uint64_t set_free = 0;
        rc = query_mount_free_bytes(M3_PATH_USR_MNT, &usr_free);
        g_res.usr_free_bytes = usr_free;
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 3;
            goto cleanup_and_finish;
        }
        rc = query_mount_free_bytes(M3_PATH_SETTING_MNT, &set_free);
        g_res.setting_free_bytes = set_free;
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 3;
            goto cleanup_and_finish;
        }
    }

    if (g_req.op == M3_OP_STATUS_VERIFY) {
        /* Step 4: Verify /usr is mounted read-only */
        rc = check_usr_is_ro();
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 4;
            goto cleanup_and_finish;
        }
        /* Step 5: Verify /usr/bin/bootin.elf is readable */
        uint32_t b_sz = 0;
        uint8_t b_sha[32];
        rc = hash_file_sha256(M3_PATH_BOOTIN, &b_sz, b_sha);
        if (rc < 0 || b_sz == 0) {
            g_res.status_rc = (rc < 0) ? (int32_t)rc : -EIO;
            g_res.step_failed = 5;
            goto cleanup_and_finish;
        }
        g_res.status_rc = 0;
        g_res.step_failed = 0;
        goto cleanup_and_finish;
    }

    if (g_req.op == M3_OP_INSTALL_GUARD) {
        /* Step 10: Check free space budget & GuardState payload validity */
        if (g_res.usr_free_bytes < M3_MIN_USR_FREE_BYTES ||
            g_res.setting_free_bytes < M3_MIN_SETTING_FREE_BYTES) {
            g_res.status_rc = -ENOSPC;
            g_res.step_failed = 10;
            goto cleanup_and_finish;
        }
        if (is_zero_sha256(g_req.expected_stock_bootin_sha256) ||
            is_zero_sha256(g_req.expected_shim_sha256) || !valid_install_state()) {
            g_res.status_rc = -EILSEQ;
            g_res.step_failed = 10;
            goto cleanup_and_finish;
        }

        /* Step 11: Verify staged /tmp/jiritsu/a7c2_m3.shim SHA-256 */
        uint32_t shim_sz = 0;
        uint8_t shim_sha[32];
        rc = hash_file_sha256(M3_PATH_SHIM, &shim_sz, shim_sha);
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 11;
            goto cleanup_and_finish;
        }
        if (shim_sz == 0 || (v2 && shim_sz > 32768u) ||
            !mem_eq(shim_sha, g_req.expected_shim_sha256, 32) ||
            (v2 && !file_contains_pin32(M3_PATH_SHIM,
                                        ((const AspectGuardState *)g_req.state_payload)->generation))) {
            g_res.status_rc = -EILSEQ;
            g_res.step_failed = 11;
            goto cleanup_and_finish;
        }

        /* Step 12: Check existing /usr/bin/bootin.real.elf vs stock /usr/bin/bootin.elf */
        int real_existed = 0;
        uint32_t cur_sz = 0;
        uint8_t cur_sha[32];
        rc = hash_file_sha256(M3_PATH_BOOTIN, &cur_sz, cur_sha);
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 12;
            goto cleanup_and_finish;
        }
        if (cur_sz == 0) {
            g_res.status_rc = -EILSEQ;
            g_res.step_failed = 12;
            goto cleanup_and_finish;
        }
        int bootin_is_stock = mem_eq(cur_sha, g_req.expected_stock_bootin_sha256, 32);

        uint32_t real_sz = 0;
        uint8_t real_sha[32];
        int64_t real_rc = hash_file_sha256(M3_PATH_BOOTIN_REAL, &real_sz, real_sha);
        if (real_rc == -ENOENT) {
            if (!bootin_is_stock) {
                g_res.status_rc = -EILSEQ;
                g_res.step_failed = 12;
                goto cleanup_and_finish;
            }
            real_existed = 0;
        } else if (real_rc == 0) {
            if (real_sz == 0 || !mem_eq(real_sha, g_req.expected_stock_bootin_sha256, 32)) {
                g_res.status_rc = -EILSEQ;
                g_res.step_failed = 12;
                goto cleanup_and_finish;
            }
            /* If bootin.elf is currently stock, re-hardlink it to bootin.real.elf so an
             * orphan non-hardlinked bootin.real.elf cannot trigger -EBUSY on PID 505. */
            real_existed = bootin_is_stock ? 0 : 1;
        } else {
            g_res.status_rc = (int32_t)real_rc;
            g_res.step_failed = 12;
            goto cleanup_and_finish;
        }

        rc = verify_guard_is_inactive(&previous_size);
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 18;
            goto cleanup_and_finish;
        }
        /* Reuse the exact bytes that passed admission, including a legacy envelope. */
        if (v2 && previous_size) memcpy(previous_state, g_verify_buf, previous_size);

        /* Step 13: Remount /usr rw */
        rc = check_usr_is_ro();
        if (rc == 0) rc = usr_mount_read(&usr_original);
        if (rc == 0 && !(usr_original.flags & MS_RDONLY)) rc = -EPERM;
        if (rc == 0) {
            rc = sys_mount(NULL, M3_PATH_USR_MNT, NULL, MS_REMOUNT | (usr_original.flags & ~MS_RDONLY), NULL);
        }
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 13;
            goto cleanup_and_finish;
        }
        usr_rw = 1;

        /* Step 14: If bootin.real.elf was absent (or bootin.elf is stock), hardlink
         * bootin.elf -> bootin.real.elf.tmp -> rename so any live PID 505 inode stays linked */
        if (!real_existed) {
            (void)unlink_if_exists(M3_PATH_BOOTIN_REAL_TMP);
            rc = link_or_copy_verified_to_tmp(M3_PATH_BOOTIN, M3_PATH_BOOTIN_REAL_TMP,
                                              0555, 0, g_req.expected_stock_bootin_sha256);
            if (rc < 0) {
                g_res.status_rc = (int32_t)rc;
                g_res.step_failed = 14;
                goto cleanup_and_finish;
            }
            rc = sys_renameat(AT_FDCWD, M3_PATH_BOOTIN_REAL_TMP, AT_FDCWD, M3_PATH_BOOTIN_REAL);
            (void)unlink_if_exists(M3_PATH_BOOTIN_REAL_TMP);
            if (rc == 0) rc = sync_directory(M3_PATH_BOOTIN_DIR);
            if (rc < 0) {
                g_res.status_rc = (int32_t)rc;
                g_res.step_failed = 14;
                goto cleanup_and_finish;
            }
            real_created_this_run = 1;
        }

        /* Step 15: Copy /tmp/jiritsu/a7c2_m3.shim -> /usr/bin/bootin.elf.new -> verify -> atomic rename */
        rc = copy_file_verified_to_tmp(M3_PATH_SHIM, M3_PATH_BOOTIN_NEW,
                                       0555, shim_sz, g_req.expected_shim_sha256);
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 15;
            goto cleanup_and_finish;
        }
        /* Step 18: Persist the inactive state before switching the executable. */
        rc = ensure_guard_dirs();
        guard_dirs_touched = (rc == 0 || !previous_size);
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 18;
            goto cleanup_and_finish;
        }
        rc = write_state_verified_atomic(g_req.state_payload, v2 ? sizeof(AspectGuardState) : sizeof(GuardState));
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 18;
            goto cleanup_and_finish;
        }
        sys_sync();

        rc = sys_renameat(AT_FDCWD, M3_PATH_BOOTIN_NEW, AT_FDCWD, M3_PATH_BOOTIN);
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 15;
            goto cleanup_and_finish;
        }

        install_replaced = 1;
        rc = sync_directory(M3_PATH_BOOTIN_DIR);
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 15;
            goto cleanup_and_finish;
        }

        /* Step 16: Sync, restore /usr and verify the original mount options. */
        (void)sys_unlinkat(AT_FDCWD, M3_PATH_SHIM, 0);
        sys_sync();
        rc = usr_mount_restore(&usr_original);
        if (rc == 0) rc = check_usr_is_ro();
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 16;
            goto cleanup_and_finish;
        }
        usr_rw = 0;

        /* Step 17: Re-hash /usr/bin/bootin.elf and /usr/bin/bootin.real.elf after ro remount */
        uint32_t post_b_sz = 0;
        uint8_t post_b_sha[32];
        rc = hash_file_sha256(M3_PATH_BOOTIN, &post_b_sz, post_b_sha);
        if (rc < 0 || post_b_sz != shim_sz || !mem_eq(post_b_sha, g_req.expected_shim_sha256, 32)) {
            g_res.status_rc = (rc < 0) ? (int32_t)rc : -EIO;
            g_res.step_failed = 17;
            goto cleanup_and_finish;
        }
        uint32_t post_br_sz = 0;
        uint8_t post_br_sha[32];
        rc = hash_file_sha256(M3_PATH_BOOTIN_REAL, &post_br_sz, post_br_sha);
        if (rc < 0 || post_br_sz == 0 || !mem_eq(post_br_sha, g_req.expected_stock_bootin_sha256, 32)) {
            g_res.status_rc = (rc < 0) ? (int32_t)rc : -EIO;
            g_res.step_failed = 17;
            goto cleanup_and_finish;
        }

        /* Step 19: Optional WBI2 drop (checked before reporting success) */
        if (g_req.flags & M3_REQ_FLAG_WBI_DROP) {
            rc = perform_wbi_drop();
            if (rc < 0) {
                g_res.status_rc = (int32_t)rc;
                g_res.step_failed = 19;
                goto cleanup_and_finish;
            }
        }

        g_res.status_rc = 0;
        g_res.step_failed = 0;
        goto cleanup_and_finish;
    }

    if (g_req.op == M3_OP_ARM_HARMLESS_DRILL) {
        /* Step 20: Verify /setting free space >= 256 KiB, /usr is ro, bootin == shim,
         * bootin.real == stock, and existing GuardState is inactive (3-way symmetry). */
        if (g_res.setting_free_bytes < M3_MIN_SETTING_FREE_BYTES) {
            g_res.status_rc = -ENOSPC;
            g_res.step_failed = 20;
            goto cleanup_and_finish;
        }
        rc = check_usr_is_ro();
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 20;
            goto cleanup_and_finish;
        }
        if (is_zero_sha256(g_req.expected_stock_bootin_sha256) ||
            is_zero_sha256(g_req.expected_shim_sha256) ||
            !validate_guard_state_payload(g_req.state_payload) ||
            ((const GuardState *)g_req.state_payload)->mode != GUARD_MODE_FLASH_DELTA ||
            ((const GuardState *)g_req.state_payload)->boot_pending != 1u) {
            g_res.status_rc = -EILSEQ;
            g_res.step_failed = 20;
            goto cleanup_and_finish;
        }
        uint32_t b_sz = 0;
        uint8_t b_sha[32];
        rc = hash_file_sha256(M3_PATH_BOOTIN, &b_sz, b_sha);
        if (rc < 0 || b_sz == 0 || !mem_eq(b_sha, g_req.expected_shim_sha256, 32)) {
            g_res.status_rc = (rc < 0) ? (int32_t)rc : -EILSEQ;
            g_res.step_failed = 20;
            goto cleanup_and_finish;
        }
        uint32_t br_sz = 0;
        uint8_t br_sha[32];
        rc = hash_file_sha256(M3_PATH_BOOTIN_REAL, &br_sz, br_sha);
        if (rc < 0 || br_sz == 0 || !mem_eq(br_sha, g_req.expected_stock_bootin_sha256, 32)) {
            g_res.status_rc = (rc < 0) ? (int32_t)rc : -EILSEQ;
            g_res.step_failed = 20;
            goto cleanup_and_finish;
        }
        rc = verify_guard_is_inactive(NULL);
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 20;
            goto cleanup_and_finish;
        }
        {
            size_t prev_len = 0;
            int64_t prev_rc = read_file_up_to(
                M3_PATH_GUARD_STATE, drill_prev_state, sizeof(drill_prev_state), &prev_len
            );
            if (prev_rc == -ENOENT) {
                GuardState def_st;
                memset(&def_st, 0, sizeof(def_st));
                memcpy(def_st.magic, GUARD_STATE_MAGIC, 8);
                def_st.version = GUARD_ABI_VERSION;
                def_st.mode = GUARD_MODE_DISABLED;
                def_st.boot_pending = 0u;
                def_st.rollback_attempts = 0u;
                def_st.max_rollback_retry = 2u;
                def_st.flags = GUARD_FLAG_WBI_DROP;
                def_st.health_delay_sec = 25u;
                def_st.crc32 = crc32_update(
                    0, (const uint8_t *)&def_st, offsetof(GuardState, crc32)
                );
                memcpy(drill_prev_state, &def_st, sizeof(drill_prev_state));
            } else if (prev_rc < 0 || prev_len != sizeof(GuardState) ||
                       !validate_guard_state_payload(drill_prev_state)) {
                g_res.status_rc = (prev_rc < 0) ? (int32_t)prev_rc : -EILSEQ;
                g_res.step_failed = 20;
                goto cleanup_and_finish;
            }
        }

        /* Step 21: Verify staged /tmp/jiritsu/a7c2_m3.ard & /tmp/jiritsu/a7c2_m3.drill */
        if (g_req.ard_size == 0 || g_req.drill_mut_size == 0 ||
            is_zero_sha256(g_req.ard_sha256) || is_zero_sha256(g_req.drill_mut_sha256)) {
            g_res.status_rc = -EINVAL;
            g_res.step_failed = 21;
            goto cleanup_and_finish;
        }
        uint32_t ard_sz = 0;
        uint8_t ard_sha[32];
        rc = hash_file_sha256(M3_PATH_ARD, &ard_sz, ard_sha);
        if (rc < 0 || ard_sz != g_req.ard_size || !mem_eq(ard_sha, g_req.ard_sha256, 32)) {
            g_res.status_rc = (rc < 0) ? (int32_t)rc : -EILSEQ;
            g_res.step_failed = 21;
            goto cleanup_and_finish;
        }
        uint32_t drill_sz = 0;
        uint8_t drill_sha[32];
        rc = hash_file_sha256(M3_PATH_DRILL, &drill_sz, drill_sha);
        if (rc < 0 || drill_sz != g_req.drill_mut_size || !mem_eq(drill_sha, g_req.drill_mut_sha256, 32)) {
            g_res.status_rc = (rc < 0) ? (int32_t)rc : -EILSEQ;
            g_res.step_failed = 21;
            goto cleanup_and_finish;
        }

        /* Step 22: Install rollback.ard1 atomically in /setting/a7c2_guard/rollback/ */
        drill_mutated = 1;
        rc = ensure_guard_dirs();
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 22;
            goto cleanup_and_finish;
        }
        rc = copy_file_verified_to_tmp(M3_PATH_ARD, M3_PATH_ROLLBACK_ARD_TMP,
                                       0644, g_req.ard_size, g_req.ard_sha256);
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 22;
            goto cleanup_and_finish;
        }
        rc = sys_renameat(AT_FDCWD, M3_PATH_ROLLBACK_ARD_TMP, AT_FDCWD, M3_PATH_ROLLBACK_ARD);
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 22;
            goto cleanup_and_finish;
        }
        (void)sys_unlinkat(AT_FDCWD, M3_PATH_ARD, 0);

        /* Step 23: Install mutated drill_target.bin atomically in /setting/a7c2_guard/ */
        rc = copy_file_verified_to_tmp(M3_PATH_DRILL, M3_PATH_DRILL_TARGET_TMP,
                                       0644, g_req.drill_mut_size, g_req.drill_mut_sha256);
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 23;
            goto cleanup_and_finish;
        }
        rc = sys_renameat(AT_FDCWD, M3_PATH_DRILL_TARGET_TMP, AT_FDCWD, M3_PATH_DRILL_TARGET);
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 23;
            goto cleanup_and_finish;
        }
        (void)sys_unlinkat(AT_FDCWD, M3_PATH_DRILL, 0);

        /* Step 24: Write armed GuardState to /setting/a7c2_guard/state */
        rc = write_state_verified_atomic(g_req.state_payload, sizeof(GuardState));
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 24;
            goto cleanup_and_finish;
        }
        sys_sync();

        /* Step 25: Optional WBI2 drop (checked) */
        if (g_req.flags & M3_REQ_FLAG_WBI_DROP) {
            rc = perform_wbi_drop();
            if (rc < 0) {
                g_res.status_rc = (int32_t)rc;
                g_res.step_failed = 25;
                goto cleanup_and_finish;
            }
        }

        g_res.status_rc = 0;
        g_res.step_failed = 0;
        goto cleanup_and_finish;
    }

    if (g_req.op == M3_OP_UNINSTALL_GUARD) {
        /* Step 26: Refuse uninstall unless GuardState is absent or cleanly inactive
         * (boot_pending == 0 && mode in {DISABLED, ROLLED_BACK}); also verify bootin.real.elf
         * and (in v2) cryptographically authenticate the installed /usr/bin/bootin.elf. */
        if (is_zero_sha256(g_req.expected_stock_bootin_sha256)) {
            g_res.status_rc = -EILSEQ;
            g_res.step_failed = 26;
            goto cleanup_and_finish;
        }
        if (v2) {
            if (is_zero_sha256(g_req.expected_shim_sha256)) {
                g_res.status_rc = -EILSEQ;
                g_res.step_failed = 26;
                goto cleanup_and_finish;
            }
            uint32_t cur_b_sz = 0;
            uint8_t cur_b_sha[32];
            rc = hash_file_sha256(M3_PATH_BOOTIN, &cur_b_sz, cur_b_sha);
            if (rc < 0 || cur_b_sz == 0 || cur_b_sz > 32768u ||
                (!mem_eq(cur_b_sha, g_req.expected_shim_sha256, 32) &&
                 !mem_eq(cur_b_sha, g_req.expected_stock_bootin_sha256, 32))) {
                g_res.status_rc = (rc < 0) ? (int32_t)rc : -EILSEQ;
                g_res.step_failed = 26;
                goto cleanup_and_finish;
            }
        }
        rc = verify_guard_is_inactive(NULL);
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 26;
            goto cleanup_and_finish;
        }
        uint32_t br_sz = 0;
        uint8_t br_sha[32];
        rc = hash_file_sha256(M3_PATH_BOOTIN_REAL, &br_sz, br_sha);
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 26;
            goto cleanup_and_finish;
        }
        if (br_sz == 0 || !mem_eq(br_sha, g_req.expected_stock_bootin_sha256, 32)) {
            g_res.status_rc = -EILSEQ;
            g_res.step_failed = 26;
            goto cleanup_and_finish;
        }

        /* Step 27: Remount /usr rw, atomically move bootin.real.elf -> bootin.elf (or unlink if shared inode), remount ro */
        rc = check_usr_is_ro();
        if (rc == 0) rc = usr_mount_read(&usr_original);
        if (rc == 0 && !(usr_original.flags & MS_RDONLY)) rc = -EPERM;
        if (rc == 0) {
            rc = sys_mount(NULL, M3_PATH_USR_MNT, NULL, MS_REMOUNT | (usr_original.flags & ~MS_RDONLY), NULL);
        }
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 27;
            goto cleanup_and_finish;
        }
        usr_rw = 1;

        {
            struct k_stat st_real;
            struct k_stat st_bootin;
            memset(&st_real, 0, sizeof(st_real));
            memset(&st_bootin, 0, sizeof(st_bootin));

            rc = sys_newfstatat(AT_FDCWD, M3_PATH_BOOTIN_REAL, &st_real, 0);
            if (rc < 0) {
                g_res.status_rc = (int32_t)rc;
                g_res.step_failed = 27;
                goto cleanup_and_finish;
            }
            if ((st_real.st_mode & 07777u) != 0555u) {
                rc = ensure_file_mode(M3_PATH_BOOTIN_REAL, 0555u);
                if (rc < 0) {
                    g_res.status_rc = (int32_t)rc;
                    g_res.step_failed = 27;
                    goto cleanup_and_finish;
                }
            }

            int64_t rc_bootin = sys_newfstatat(AT_FDCWD, M3_PATH_BOOTIN, &st_bootin, 0);
            if (rc_bootin < 0 && rc_bootin != -ENOENT) {
                g_res.status_rc = (int32_t)rc_bootin;
                g_res.step_failed = 27;
                goto cleanup_and_finish;
            }

            if (rc_bootin == 0 &&
                st_bootin.st_dev == st_real.st_dev &&
                st_bootin.st_ino == st_real.st_ino) {
                rc = sys_unlinkat(AT_FDCWD, M3_PATH_BOOTIN_REAL, 0);
            } else {
                rc = sys_renameat(AT_FDCWD, M3_PATH_BOOTIN_REAL, AT_FDCWD, M3_PATH_BOOTIN);
            }
            if (rc < 0) {
                g_res.status_rc = (int32_t)rc;
                g_res.step_failed = 27;
                goto cleanup_and_finish;
            }

            rc = sync_directory(M3_PATH_BOOTIN_DIR);
            if (rc < 0) {
                g_res.status_rc = (int32_t)rc;
                g_res.step_failed = 27;
                goto cleanup_and_finish;
            }

            struct k_stat st_gone;
            memset(&st_gone, 0, sizeof(st_gone));
            rc = sys_newfstatat(AT_FDCWD, M3_PATH_BOOTIN_REAL, &st_gone, 0);
            if (rc != -ENOENT) {
                g_res.status_rc = (rc < 0) ? (int32_t)rc : -EEXIST;
                g_res.step_failed = 27;
                goto cleanup_and_finish;
            }
        }
        sys_sync();

        rc = usr_mount_restore(&usr_original);
        if (rc == 0) rc = check_usr_is_ro();
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 27;
            goto cleanup_and_finish;
        }
        usr_rw = 0;

        uint32_t post_b_sz = 0;
        uint8_t post_b_sha[32];
        rc = hash_file_sha256(M3_PATH_BOOTIN, &post_b_sz, post_b_sha);
        if (rc < 0 || post_b_sz != br_sz || !mem_eq(post_b_sha, g_req.expected_stock_bootin_sha256, 32)) {
            g_res.status_rc = (rc < 0) ? (int32_t)rc : -EIO;
            g_res.step_failed = 27;
            goto cleanup_and_finish;
        }

        /* Step 28: Clean up /setting/a7c2_guard artifacts (and /setting/sen/smode if sen_armed present) */
        {
            struct k_stat st_sen;
            memset(&st_sen, 0, sizeof(st_sen));
            int64_t sen_rc = sys_newfstatat(AT_FDCWD, M3_PATH_SEN_ARMED, &st_sen, 0);
            if (sen_rc < 0 && sen_rc != -ENOENT) {
                g_res.status_rc = (int32_t)sen_rc;
                g_res.step_failed = 28;
                goto cleanup_and_finish;
            }
            if (sen_rc == 0) {
                /* Unlink /setting/sen/smode strictly BEFORE M3_PATH_SEN_ARMED so power loss
                 * can never clear the sen_armed marker while leaving "UU" behind. */
                rc = unlink_if_exists(PATH_SEN_SMODE);
                if (rc < 0) {
                    g_res.status_rc = (int32_t)rc;
                    g_res.step_failed = 28;
                    goto cleanup_and_finish;
                }
                (void)sys_unlinkat(AT_FDCWD, PATH_SEN_DIR, AT_REMOVEDIR);
            }

            static const char *const cleanup_paths[10] = {
                M3_PATH_GUARD_STATE_TMP,
                M3_PATH_GUARD_STATE,
                M3_PATH_RESCUE_ONCE,
                M3_PATH_SEN_ARMED,
                M3_PATH_DRILL_TARGET_TMP,
                M3_PATH_DRILL_TARGET,
                M3_PATH_ROLLBACK_ARD_TMP,
                M3_PATH_ROLLBACK_ARD,
                PATH_FORWARD_ARD,
                PATH_FORWARD_ARD ".tmp",
            };
            for (size_t i = 0; i < 10; i++) {
                rc = unlink_if_exists(cleanup_paths[i]);
                if (rc < 0) {
                    g_res.status_rc = (int32_t)rc;
                    g_res.step_failed = 28;
                    goto cleanup_and_finish;
                }
            }
            (void)sys_unlinkat(AT_FDCWD, M3_PATH_ROLLBACK_DIR, AT_REMOVEDIR);
            (void)sys_unlinkat(AT_FDCWD, M3_PATH_GUARD_DIR, AT_REMOVEDIR);
            (void)sync_directory(M3_PATH_SETTING_MNT);
            sys_sync();
        }

        /* Step 29: Optional WBI2 drop (checked) */
        if (g_req.flags & M3_REQ_FLAG_WBI_DROP) {
            rc = perform_wbi_drop();
            if (rc < 0) {
                g_res.status_rc = (int32_t)rc;
                g_res.step_failed = 29;
                goto cleanup_and_finish;
            }
        }

        g_res.status_rc = 0;
        g_res.step_failed = 0;
        goto cleanup_and_finish;
    }

    /* Unknown operation */
    g_res.status_rc = -EINVAL;
    g_res.step_failed = 30;

cleanup_and_finish:
    if (install_replaced && g_res.status_rc != 0) {
        if (!usr_rw) {
            int64_t rw_rc = sys_mount(NULL, M3_PATH_USR_MNT, NULL,
                                      MS_REMOUNT | (usr_original.flags & ~MS_RDONLY), NULL);
            if (rw_rc >= 0) {
                usr_rw = 1;
            }
        }
        if (usr_rw) {
            int64_t stock_rc;
            if (real_created_this_run) {
                stock_rc = sys_renameat(AT_FDCWD, M3_PATH_BOOTIN_REAL, AT_FDCWD, M3_PATH_BOOTIN);
                if (stock_rc == 0) {
                    stock_rc = sync_directory(M3_PATH_BOOTIN_DIR);
                }
            } else {
                stock_rc = restore_stock_bootin(0);
            }
            if (stock_rc < 0) {
                g_res.status_rc = (int32_t)stock_rc;
                g_res.step_failed = 31;
            } else if (v2) {
                install_replaced = 0;
            }
        }
        if ((g_req.flags & M3_REQ_FLAG_WBI_DROP) && !(g_res.flags & M3_RES_FLAG_WBI_DROPPED)) {
            (void)perform_wbi_drop();
        }
    }

    if (usr_rw) {
        if (real_created_this_run && !install_replaced) {
            (void)sys_unlinkat(AT_FDCWD, M3_PATH_BOOTIN_REAL, 0);
        }
        (void)sys_unlinkat(AT_FDCWD, M3_PATH_BOOTIN_REAL_TMP, 0);
        (void)sys_unlinkat(AT_FDCWD, M3_PATH_BOOTIN_NEW, 0);
        sys_sync();
        int64_t mount_rc = usr_mount_restore(&usr_original);
        if (mount_rc < 0 && g_res.step_failed != 31 && g_res.status_rc == 0) {
            g_res.status_rc = (int32_t)mount_rc;
            g_res.step_failed = g_req.op == M3_OP_INSTALL_GUARD ? 16 : 27;
        }
    }

    /* Never remove the v2 envelope if the executable switch could still be active. */
    if (v2 && guard_dirs_touched && previous_size && !install_replaced) {
        rc = write_state_verified_atomic(previous_state, previous_size);
        if (rc < 0) {
            g_res.status_rc = (int32_t)rc;
            g_res.step_failed = 31;
        }
    }

    /* Clean up any newly created /setting/a7c2_guard artifacts if install rolled back */
    if (g_req.op == M3_OP_INSTALL_GUARD && g_res.status_rc != 0 &&
        guard_dirs_touched && !previous_size && (!v2 || !install_replaced)) {
        (void)unlink_if_exists(M3_PATH_GUARD_STATE_TMP);
        (void)unlink_if_exists(M3_PATH_GUARD_STATE);
        (void)sys_unlinkat(AT_FDCWD, M3_PATH_ROLLBACK_DIR, AT_REMOVEDIR);
        (void)sys_unlinkat(AT_FDCWD, M3_PATH_GUARD_DIR, AT_REMOVEDIR);
        (void)sync_directory(M3_PATH_SETTING_MNT);
        sys_sync();
    }

    /* Atomically revert GuardState to pre-op inactive baseline & remove drill artifacts
     * if arm-drill failed in Steps 22..25 (including Step 25 WBI drop failure). */
    if (g_req.op == M3_OP_ARM_HARMLESS_DRILL && g_res.status_rc != 0 && drill_mutated) {
        (void)unlink_if_exists(M3_PATH_DRILL_TARGET_TMP);
        (void)unlink_if_exists(M3_PATH_DRILL_TARGET);
        (void)unlink_if_exists(M3_PATH_ROLLBACK_ARD_TMP);
        (void)unlink_if_exists(M3_PATH_ROLLBACK_ARD);
        (void)unlink_if_exists(M3_PATH_GUARD_STATE_TMP);
        if (validate_guard_state_payload(drill_prev_state)) {
            (void)write_state_verified_atomic(drill_prev_state, sizeof(GuardState));
        }
        (void)sync_directory(M3_PATH_SETTING_MNT);
        sys_sync();
    }

    /* Clean up any staged payload files in /tmp/jiritsu */
    (void)sys_unlinkat(AT_FDCWD, M3_PATH_SHIM, 0);
    (void)sys_unlinkat(AT_FDCWD, M3_PATH_ARD, 0);
    (void)sys_unlinkat(AT_FDCWD, M3_PATH_DRILL, 0);

    refresh_final_state_into_result();
    g_res.crc32 = crc32_update(0, (const uint8_t *)&g_res, offsetof(M3WorkerResult, crc32));

    int64_t rfd = sys_openat(AT_FDCWD, M3_PATH_RES_TMP, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (rfd >= 0) {
        int64_t wrc = write_exact_all((int)rfd, &g_res, sizeof(g_res));
        if (wrc == 0) {
            (void)sys_fsync((int)rfd);
        }
        (void)sys_close((int)rfd);
        if (wrc == 0) {
            (void)sys_renameat(AT_FDCWD, M3_PATH_RES_TMP, AT_FDCWD, M3_PATH_RES);
        }
    }

    sys_exit_group(0);
}

static void __attribute__((noinline)) m3_after_unlink(int64_t unlink_rc) {
    struct k_stat st;

    memset(&g_res, 0, sizeof(g_res));
    memcpy(g_res.magic, M3_RES_MAGIC, 8);
    g_res.version = M3_ABI_VERSION;
    g_res.unlink_rc = unlink_rc;
    g_res.parent_pid = (int32_t)sys_getpid();
    g_res.child_pid = -1;
    g_res.euid = (uint32_t)sys_geteuid();

    memset(&st, 0, sizeof(st));
    g_preload_rc = sys_newfstatat(AT_FDCWD, M3_PATH_PRELOAD, &st, 0);
    if (g_preload_rc == -ENOENT) {
        g_res.flags |= M3_RES_FLAG_PRELOAD_ABSENT;
    }

    memset(&st, 0, sizeof(st));
    g_jbusy_rc = sys_newfstatat(AT_FDCWD, M3_PATH_JBUSY, &st, 0);
    if (g_jbusy_rc == -ENOENT) {
        g_res.flags |= M3_RES_FLAG_JBUSY_ABSENT;
    }

    memset(&g_req, 0, sizeof(g_req));
    g_req_read_len = 0;
    g_req_read_rc = read_file_up_to(M3_PATH_REQ, &g_req, sizeof(g_req), &g_req_read_len);
    if (g_req.version == M3_ABI_VERSION_V2) g_res.version = M3_ABI_VERSION_V2;

    /* Remove stale result files before spawning detached child */
    (void)sys_unlinkat(AT_FDCWD, M3_PATH_RES_TMP, 0);
    (void)sys_unlinkat(AT_FDCWD, M3_PATH_RES, 0);

    int64_t child = sys_clone_fork();
    if (child == 0) {
        run_m3_child();
    }
    /* Parent returns immediately to dlopen()/dlclose() without blocking USB daemon */
}

__attribute__((visibility("default"))) void _init(void) {
    /* MANDATORY SAFETY: First syscall self-unlinks /tmp/jiritsu/libJit.so */
    int64_t unlink_rc = sys_unlinkat(AT_FDCWD, M3_PATH_SELF, 0);
    m3_after_unlink(unlink_rc);
}
