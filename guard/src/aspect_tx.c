#include <stddef.h>
#include <stdint.h>

#include "a7c2_guard_abi.h"
#ifdef A6_TX_PINNED_HEADER
#include A6_TX_PINNED_HEADER
#else
#include "aspect_tx_pinned.h"
#endif
#include "usr_mount.h"
#include "sha256.h"

_Static_assert(sizeof(tx_endpoints) / sizeof(tx_endpoints[0]) == A6_TX_FILES,
               "tx_endpoints must contain exactly 73 endpoints");

#ifndef A6_TX_WATCHDOG_INIT_DELAY
#define A6_TX_WATCHDOG_INIT_DELAY 5u
#endif

#ifndef A6_TX_WATCHDOG_POLLS
#define A6_TX_WATCHDOG_POLLS 40u
#endif

#define TX_STATE_VALID    0
#define TX_STATE_ABSENT   1
#define TX_STATE_INVALID (-1)

typedef struct ArdEntrySpan {
    uint64_t chunk_pos;
    uint32_t entry_flags;
    uint16_t chunk_count;
    uint16_t reserved;
} ArdEntrySpan;

typedef struct ChunkCursor {
    int fd;
    uint64_t data_pos;
    uint64_t meta_pos;
    uint16_t remaining;
    int has_chunk;
    ArdChunkHeader cur;
} ChunkCursor;

static uint8_t io_buf[4096];
static uint8_t disk_buf[4096];
static uint8_t fwd_buf[4096];
static uint8_t rev_buf[4096];
static char path_buf[264];
static ArdEntrySpan fwd_spans[A6_TX_FILES];
static ArdEntrySpan rev_spans[A6_TX_FILES];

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

static int64_t copy_fd_range(int src_fd, uint64_t src_off,
                             int dst_fd, uint64_t dst_off, size_t n) {
    size_t done = 0;
    while (done < n) {
        size_t chunk = n - done;
        if (chunk > sizeof(io_buf)) chunk = sizeof(io_buf);
        int64_t rc = pread_exact(src_fd, io_buf, chunk, src_off + done);
        if (rc < 0) return rc;
        rc = pwrite_exact(dst_fd, io_buf, chunk, dst_off + done);
        if (rc < 0) return rc;
        done += chunk;
    }
    return 0;
}

static int64_t compute_fd_sha256(int fd, uint64_t *out_size, uint8_t out_hash[32]) {
    int64_t sz = sys_lseek(fd, 0, SEEK_END);
    if (sz < 0) return sz;
    Sha256Ctx ctx;
    sha256_init(&ctx);
    uint64_t total = (uint64_t)sz;
    uint64_t done = 0;
    while (done < total) {
        size_t chunk = (size_t)((total - done) > sizeof(io_buf) ? sizeof(io_buf) : (total - done));
        int64_t rc = pread_exact(fd, io_buf, chunk, done);
        if (rc < 0) return rc;
        sha256_update(&ctx, io_buf, chunk);
        done += chunk;
    }
    sha256_final(&ctx, out_hash);
    if (out_size) *out_size = total;
    return 0;
}

static int64_t crc32_fd_range(int fd, uint64_t off, size_t n, uint32_t *out_crc) {
    uint32_t crc = 0;
    size_t done = 0;
    while (done < n) {
        size_t chunk = n - done;
        if (chunk > sizeof(io_buf)) chunk = sizeof(io_buf);
        int64_t rc = pread_exact(fd, io_buf, chunk, off + done);
        if (rc < 0) return rc;
        crc = crc32_update(crc, io_buf, chunk);
        done += chunk;
    }
    *out_crc = crc;
    return 0;
}

static int64_t read_cstr_padded(int fd, uint64_t off, uint16_t slen, char *dst, size_t cap) {
    if (slen == 0 || (size_t)slen + 1u > cap) return -EINVAL;
    int64_t rc = pread_exact(fd, dst, (size_t)slen + 1u, off);
    if (rc < 0) return rc;
    if (dst[slen] != '\0') return -EILSEQ;
    for (uint16_t i = 0; i < slen; i++) {
        if (dst[i] == '\0') return -EILSEQ;
    }
    return 0;
}

static int expected_v2_envelope(uint32_t phase, uint32_t *mode_out, uint32_t *pending_out) {
    switch (phase) {
    case TX_QUEUED:
        *mode_out = GUARD_MODE_FLASH_DELTA;
        *pending_out = 0u;
        return 0;
    case TX_APPLYING:
    case TX_READY:
    case TX_TRIAL:
    case TX_RECOVERING:
        *mode_out = GUARD_MODE_FLASH_DELTA;
        *pending_out = 1u;
        return 0;
    case TX_ROLLED_BACK:
        *mode_out = GUARD_MODE_ROLLED_BACK;
        *pending_out = 0u;
        return 0;
    case TX_HOLD:
        *mode_out = GUARD_MODE_RECOVERY_REQUIRED;
        *pending_out = 1u;
        return 0;
    case TX_COMMITTED:
        *mode_out = GUARD_MODE_FLASH_DELTA;
        *pending_out = 0u;
        return 0;
    default:
        return -1;
    }
}

static uint32_t v2_state_crc(const AspectGuardState *st) {
    return crc32_update(0, (const uint8_t *)st, offsetof(AspectGuardState, crc32));
}

static int load_v2_state(AspectGuardState *st) {
    int64_t fd = sys_openat(AT_FDCWD, PATH_GUARD_STATE, O_RDONLY, 0);
    if (fd == -ENOENT) return TX_STATE_ABSENT;
    if (fd < 0) return TX_STATE_INVALID;
    int64_t sz = sys_lseek((int)fd, 0, SEEK_END);
    if (sz != (int64_t)sizeof(AspectGuardState)) {
        (void)sys_close((int)fd);
        return TX_STATE_INVALID;
    }
    int64_t rc = pread_exact((int)fd, st, sizeof(*st), 0);
    (void)sys_close((int)fd);
    if (rc < 0) return TX_STATE_INVALID;
    if (!mem_eq(st->magic, A6_TX_STATE_MAGIC, 8)) return TX_STATE_INVALID;
    if (st->version != A6_TX_VERSION) return TX_STATE_INVALID;
    if (v2_state_crc(st) != st->crc32) return TX_STATE_INVALID;
    if (!mem_eq(st->generation, tx_generation, 32)) return TX_STATE_INVALID;
    uint32_t exp_mode = 0u;
    uint32_t exp_pending = 0u;
    if (expected_v2_envelope(st->phase, &exp_mode, &exp_pending) != 0) return TX_STATE_INVALID;
    if (st->mode != exp_mode || st->boot_pending != exp_pending) return TX_STATE_INVALID;
    if (st->rollback_attempts > A6_TX_RETRIES) return TX_STATE_INVALID;
    return TX_STATE_VALID;
}

static int64_t persist_v2_state(AspectGuardState *st, uint32_t phase) {
    uint32_t mode = 0u;
    uint32_t pending = 0u;
    if (expected_v2_envelope(phase, &mode, &pending) != 0) return -EINVAL;
    if (st->rollback_attempts > A6_TX_RETRIES) return -EINVAL;
    memmove(st->magic, A6_TX_STATE_MAGIC, 8);
    st->version = A6_TX_VERSION;
    st->phase = phase;
    st->mode = mode;
    st->boot_pending = pending;
    memmove(st->generation, tx_generation, 32);
    st->crc32 = v2_state_crc(st);

    (void)sys_mkdirat(AT_FDCWD, PATH_GUARD_DIR, 0755);
    int64_t fd = sys_openat(AT_FDCWD, PATH_GUARD_STATE_TMP, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return fd;
    int64_t rc = pwrite_exact((int)fd, st, sizeof(*st), 0);
    if (rc == 0) rc = sys_fsync((int)fd);
    int64_t close_rc = sys_close((int)fd);
    if (rc == 0) rc = close_rc;
    if (rc == 0) {
        rc = sc6(38, AT_FDCWD, (int64_t)PATH_GUARD_STATE_TMP,
                 AT_FDCWD, (int64_t)PATH_GUARD_STATE, 0, 0);
    }
    if (rc < 0) {
        (void)sys_unlinkat(AT_FDCWD, PATH_GUARD_STATE_TMP, 0);
        return rc;
    }
    fd = sys_openat(AT_FDCWD, PATH_GUARD_DIR, O_RDONLY, 0);
    if (fd < 0) return fd;
    rc = sys_fsync((int)fd);
    close_rc = sys_close((int)fd);
    if (rc == 0) rc = close_rc;
    if (rc < 0) return rc;
    sys_sync();
    AspectGuardState check;
    if (load_v2_state(&check) != TX_STATE_VALID || !mem_eq(&check, st, sizeof(check))) {
        return -EIO;
    }
    return 0;
}

static void arm_senser_uu_mode(void) {
    static const char uu[2] = {'U', 'U'};
    static const char one = '1';

    (void)sys_mkdirat(AT_FDCWD, PATH_SEN_DIR, 0770);
    int64_t fd = sys_openat(AT_FDCWD, PATH_SEN_SMODE, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        (void)sys_write((int)fd, uu, 2);
        (void)sys_fsync((int)fd);
        (void)sys_close((int)fd);
    }

    (void)sys_mkdirat(AT_FDCWD, PATH_GUARD_DIR, 0755);
    int64_t afd = sys_openat(AT_FDCWD, PATH_SEN_ARMED, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (afd >= 0) {
        (void)sys_write((int)afd, &one, 1);
        (void)sys_fsync((int)afd);
        (void)sys_close((int)afd);
    }
    sys_sync();
}

static void disarm_stale_senser_uu_mode(void) {
    int64_t fd = sys_openat(AT_FDCWD, PATH_SEN_ARMED, O_RDONLY, 0);
    if (fd < 0) {
        return; /* Normal boots: zero flash writes */
    }
    (void)sys_close((int)fd);
    (void)sys_unlinkat(AT_FDCWD, PATH_SEN_ARMED, 0);
    (void)sys_unlinkat(AT_FDCWD, PATH_SEN_SMODE, 0);
    (void)sys_unlinkat(AT_FDCWD, PATH_SEN_DIR, AT_REMOVEDIR);
    sys_sync();
}

static void __attribute__((noreturn)) exec_real_bootin(char **argv, char **envp) {
    disarm_stale_senser_uu_mode();
    (void)sys_execve(PATH_BOOTIN_REAL, argv, envp);
    sys_exit_group(127);
}

static void __attribute__((noreturn)) enter_software_fastboot(char **envp) {
    arm_senser_uu_mode();
    int64_t pid = sys_clone_fork();
    if (pid == 0) {
        char *sen_argv[2] = {(char *)PATH_SEN_ELF, NULL};
        (void)sys_execve(PATH_SEN_ELF, sen_argv, envp);
        sys_exit_group(126);
    }
    char *bootin_argv[3] = {(char *)"bootin.elf", (char *)"dmode=1", NULL};
    (void)sys_execve(PATH_BOOTIN_REAL, bootin_argv, envp);
    sys_exit_group(127);
}

static void perform_wbi_drop(void) {
    static const char one = '1';
    static const char zero = '0';
    int64_t fd = sys_openat(AT_FDCWD, PATH_WBI_DROP, O_WRONLY, 0);
    if (fd >= 0) {
        int64_t w = sys_write((int)fd, &one, 1);
        (void)sys_close((int)fd);
        if (w == 1) {
            fd = sys_openat(AT_FDCWD, PATH_WBI_MODE, O_WRONLY, 0);
            if (fd >= 0) {
                (void)sys_write((int)fd, &zero, 1);
                (void)sys_close((int)fd);
            }
        }
    }
}

static int file_exists_ro(const char *path) {
    int64_t fd = sys_openat(AT_FDCWD, path, O_RDONLY, 0);
    if (fd < 0) return 0;
    (void)sys_close((int)fd);
    return 1;
}

static int target_matches_endpoint(const TxEndpoint *ep, int check_after) {
    uint64_t exp_size = check_after ? ep->after_size : ep->before_size;
    const uint8_t *exp_hash = check_after ? ep->after_sha256 : ep->before_sha256;
    int64_t fd = sys_openat(AT_FDCWD, ep->target, O_RDONLY, 0);
    if (fd < 0) return 0;
    uint64_t cur_sz = 0;
    uint8_t hash[32];
    int64_t rc = compute_fd_sha256((int)fd, &cur_sz, hash);
    (void)sys_close((int)fd);
    if (rc < 0 || cur_sz != exp_size || !mem_eq(hash, exp_hash, 32)) {
        return 0;
    }
    return 1;
}

static int all_targets_match(int check_after) {
    for (uint32_t i = 0; i < A6_TX_FILES; i++) {
        if (!target_matches_endpoint(&tx_endpoints[i], check_after)) {
            return 0;
        }
    }
    return 1;
}

static int64_t verify_ard_fd(int fd, int is_forward, ArdEntrySpan spans[A6_TX_FILES]) {
    uint64_t exp_bytes = is_forward ? (uint64_t)TX_FORWARD_BYTES : (uint64_t)TX_ROLLBACK_BYTES;
    const uint8_t *exp_ard_sha = is_forward ? tx_forward_sha256 : tx_rollback_sha256;

    uint64_t actual_sz = 0;
    uint8_t ard_hash[32];
    int64_t rc = compute_fd_sha256(fd, &actual_sz, ard_hash);
    if (rc < 0) return rc;
    if (actual_sz != exp_bytes || actual_sz < sizeof(ArdHeader) || actual_sz > (4u * 1024u * 1024u)) {
        return -EILSEQ;
    }
    if (!mem_eq(ard_hash, exp_ard_sha, 32)) {
        return -EILSEQ;
    }

    ArdHeader hdr;
    rc = pread_exact(fd, &hdr, sizeof(hdr), 0);
    if (rc < 0) return rc;
    if (!mem_eq(hdr.magic, ARD_FILE_MAGIC, 8) || hdr.version != GUARD_ABI_VERSION ||
        hdr.flags != 0u || hdr.reserved[0] != 0u || hdr.reserved[1] != 0u ||
        hdr.file_count != A6_TX_FILES || hdr.total_bytes != (uint32_t)exp_bytes) {
        return -EILSEQ;
    }

    uint32_t calc_crc = 0;
    rc = crc32_fd_range(fd, sizeof(hdr), hdr.total_bytes - (uint32_t)sizeof(hdr), &calc_crc);
    if (rc < 0) return rc;
    if (calc_crc != hdr.payload_crc32) return -EILSEQ;

    uint64_t pos = sizeof(hdr);
    for (uint32_t i = 0; i < A6_TX_FILES; i++) {
        const TxEndpoint *ep = &tx_endpoints[i];
        ArdFileHeader fhdr;
        if (pos + sizeof(fhdr) > hdr.total_bytes) return -EILSEQ;
        rc = pread_exact(fd, &fhdr, sizeof(fhdr), pos);
        if (rc < 0) return rc;
        pos += sizeof(fhdr);

        uint32_t p_padded = align4((uint32_t)fhdr.path_len + 1u);
        if (fhdr.path_len > GUARD_MAX_PATH || pos + p_padded > hdr.total_bytes) {
            return -EILSEQ;
        }
        rc = read_cstr_padded(fd, pos, fhdr.path_len, path_buf, sizeof(path_buf));
        if (rc < 0) return rc;
        if (!path_is_safe_target(path_buf)) return -EINVAL;
        size_t expected_len = str_len(ep->target);
        if (expected_len != fhdr.path_len || !mem_eq(path_buf, ep->target, expected_len + 1u)) {
            return -EILSEQ;
        }

        uint64_t exp_size = is_forward ? ep->after_size : ep->before_size;
        const uint8_t *exp_sha = is_forward ? ep->after_sha256 : ep->before_sha256;
        if (fhdr.entry_flags != ep->flags || fhdr.orig_size != exp_size ||
            !mem_eq(fhdr.orig_sha256, exp_sha, 32)) {
            return -EILSEQ;
        }
        pos += p_padded;

        spans[i].chunk_pos = pos;
        spans[i].chunk_count = fhdr.chunk_count;
        spans[i].entry_flags = fhdr.entry_flags;
        spans[i].reserved = 0u;

        uint64_t prev_end = 0;
        for (uint32_t c = 0; c < fhdr.chunk_count; c++) {
            ArdChunkHeader ch;
            if (pos + sizeof(ch) > hdr.total_bytes) return -EILSEQ;
            rc = pread_exact(fd, &ch, sizeof(ch), pos);
            if (rc < 0) return rc;
            pos += sizeof(ch);
            if (ch.reserved != 0u || ch.length == 0u || ch.offset < prev_end ||
                ch.offset > fhdr.orig_size || ch.length > fhdr.orig_size - ch.offset ||
                ch.length > 16u * 1024u * 1024u) {
                return -EILSEQ;
            }
            uint32_t d_padded = align4(ch.length);
            if (pos + d_padded > hdr.total_bytes) return -EILSEQ;
            prev_end = ch.offset + (uint64_t)ch.length;
            pos += d_padded;
        }
    }
    if (pos != hdr.total_bytes) return -EILSEQ;
    return 0;
}

static int64_t cursor_next(ChunkCursor *cur) {
    if (cur->remaining == 0u) {
        cur->has_chunk = 0;
        return 0;
    }
    int64_t rc = pread_exact(cur->fd, &cur->cur, sizeof(ArdChunkHeader), cur->meta_pos);
    if (rc < 0) return rc;
    cur->data_pos = cur->meta_pos + sizeof(ArdChunkHeader);
    cur->meta_pos = cur->data_pos + align4(cur->cur.length);
    cur->remaining--;
    cur->has_chunk = 1;
    return 0;
}

static int64_t cursor_init(ChunkCursor *cur, int fd, uint64_t chunk_pos, uint16_t count) {
    cur->fd = fd;
    cur->data_pos = 0;
    cur->meta_pos = chunk_pos;
    cur->remaining = count;
    cur->has_chunk = 0;
    return cursor_next(cur);
}

static int64_t cursor_apply_block(ChunkCursor *cur, uint8_t *buf, uint64_t block_off, size_t block_len) {
    uint64_t block_end = block_off + (uint64_t)block_len;
    while (cur->has_chunk && cur->cur.offset < block_end) {
        uint64_t cstart = cur->cur.offset;
        uint64_t cend = cstart + (uint64_t)cur->cur.length;
        if (cend <= block_off) {
            int64_t rc = cursor_next(cur);
            if (rc < 0) return rc;
            continue;
        }
        uint64_t ov_start = cstart > block_off ? cstart : block_off;
        uint64_t ov_end = cend < block_end ? cend : block_end;
        size_t len = (size_t)(ov_end - ov_start);
        uint64_t src_off = cur->data_pos + (ov_start - cstart);
        size_t dst_off = (size_t)(ov_start - block_off);
        int64_t rc = pread_exact(cur->fd, buf + dst_off, len, src_off);
        if (rc < 0) return rc;
        if (ov_end >= cend) {
            rc = cursor_next(cur);
            if (rc < 0) return rc;
        } else {
            break;
        }
    }
    return 0;
}

static int64_t verify_ard_pair_streaming(
    int fwd_fd, int rev_fd,
    const ArdEntrySpan fspans[A6_TX_FILES],
    const ArdEntrySpan rspans[A6_TX_FILES],
    int *needs_reboot_out
) {
    *needs_reboot_out = 0;
    for (uint32_t i = 0; i < A6_TX_FILES; i++) {
        const TxEndpoint *ep = &tx_endpoints[i];
        if (ep->before_size == 0u || ep->after_size < ep->before_size) {
            return -EINVAL;
        }
        int64_t tfd = sys_openat(AT_FDCWD, ep->target, O_RDONLY, 0);
        if (tfd < 0) return tfd;
        int64_t disk_sz = sys_lseek((int)tfd, 0, SEEK_END);
        if (disk_sz < 0) {
            (void)sys_close((int)tfd);
            return disk_sz;
        }
        if ((uint64_t)disk_sz != ep->before_size) {
            (void)sys_close((int)tfd);
            return -EILSEQ;
        }

        ChunkCursor fcur;
        ChunkCursor rcur;
        int64_t rc = cursor_init(&fcur, fwd_fd, fspans[i].chunk_pos, fspans[i].chunk_count);
        if (rc == 0) rc = cursor_init(&rcur, rev_fd, rspans[i].chunk_pos, rspans[i].chunk_count);
        if (rc < 0) {
            (void)sys_close((int)tfd);
            return rc;
        }

        Sha256Ctx disk_ctx;
        Sha256Ctx fwd_ctx;
        Sha256Ctx rev_ctx;
        sha256_init(&disk_ctx);
        sha256_init(&fwd_ctx);
        sha256_init(&rev_ctx);

        uint64_t off = 0;
        while (off < ep->after_size) {
            size_t step = (size_t)((ep->after_size - off) > sizeof(disk_buf) ? sizeof(disk_buf) : (ep->after_size - off));
            size_t disk_len = 0;
            if (off < ep->before_size) {
                uint64_t rem = ep->before_size - off;
                disk_len = (size_t)(rem > step ? step : rem);
            }
            if (disk_len > 0u) {
                rc = pread_exact((int)tfd, disk_buf, disk_len, off);
                if (rc < 0) {
                    (void)sys_close((int)tfd);
                    return rc;
                }
                sha256_update(&disk_ctx, disk_buf, disk_len);
                memcpy(fwd_buf, disk_buf, disk_len);
            }
            if (disk_len < step) {
                memset(fwd_buf + disk_len, 0, step - disk_len);
            }
            rc = cursor_apply_block(&fcur, fwd_buf, off, step);
            if (rc < 0) {
                (void)sys_close((int)tfd);
                return rc;
            }
            sha256_update(&fwd_ctx, fwd_buf, step);

            if (disk_len > 0u) {
                memcpy(rev_buf, fwd_buf, disk_len);
                rc = cursor_apply_block(&rcur, rev_buf, off, disk_len);
                if (rc < 0) {
                    (void)sys_close((int)tfd);
                    return rc;
                }
                sha256_update(&rev_ctx, rev_buf, disk_len);
            }
            off += step;
        }
        (void)sys_close((int)tfd);

        if (fcur.has_chunk || rcur.has_chunk) return -EILSEQ;
        uint8_t dhash[32];
        uint8_t fhash[32];
        uint8_t rhash[32];
        sha256_final(&disk_ctx, dhash);
        sha256_final(&fwd_ctx, fhash);
        sha256_final(&rev_ctx, rhash);
        if (!mem_eq(dhash, ep->before_sha256, 32) ||
            !mem_eq(fhash, ep->after_sha256, 32) ||
            !mem_eq(rhash, ep->before_sha256, 32)) {
            return -EILSEQ;
        }
        if (ep->flags & ARD_ENTRY_REQUIRES_REBOOT) {
            *needs_reboot_out = 1;
        }
    }
    return 0;
}

static int64_t apply_verified_ard_fd(
    int fd, int is_forward,
    const ArdEntrySpan spans[A6_TX_FILES],
    int *needs_reboot_out
) {
    *needs_reboot_out = 0;

    UsrMount usr_original;
    int64_t rc = usr_mount_read(&usr_original);
    if (rc < 0) return rc;
    int was_ro = (usr_original.flags & MS_RDONLY) != 0;
    if (is_forward && !was_ro) return -EIO;
    int usr_rw = !was_ro;

    uint8_t hash_buf[32];
    for (uint32_t i = 0; i < A6_TX_FILES; i++) {
        const TxEndpoint *ep = &tx_endpoints[i];
        uint64_t target_size = is_forward ? ep->after_size : ep->before_size;
        const uint8_t *target_sha = is_forward ? ep->after_sha256 : ep->before_sha256;

        if (target_matches_endpoint(ep, is_forward)) {
            continue;
        }

        int is_usr = (spans[i].entry_flags & ARD_ENTRY_ON_USR) || str_starts_with(ep->target, "/usr/");
        if (is_usr && !usr_rw) {
            rc = sys_mount(NULL, PATH_USR_MNT, NULL, MS_REMOUNT | (usr_original.flags & ~MS_RDONLY), NULL);
            if (rc < 0) goto cleanup;
            usr_rw = 1;
        }

        int64_t tfd = sys_openat(AT_FDCWD, ep->target, O_RDWR | O_CREAT, 0644);
        if (tfd < 0) {
            rc = tfd;
            goto cleanup;
        }

        uint64_t pos = spans[i].chunk_pos;
        for (uint16_t c = 0; c < spans[i].chunk_count; c++) {
            ArdChunkHeader ch;
            rc = pread_exact(fd, &ch, sizeof(ch), pos);
            if (rc < 0) {
                (void)sys_close((int)tfd);
                goto cleanup;
            }
            pos += sizeof(ch);
            if (ch.length > 0u) {
                rc = copy_fd_range(fd, pos, (int)tfd, ch.offset, ch.length);
                if (rc < 0) {
                    (void)sys_close((int)tfd);
                    goto cleanup;
                }
            }
            pos += align4(ch.length);
        }

        rc = sys_ftruncate((int)tfd, target_size);
        if (rc < 0) {
            (void)sys_close((int)tfd);
            goto cleanup;
        }
        rc = sys_fsync((int)tfd);
        if (rc < 0) {
            (void)sys_close((int)tfd);
            goto cleanup;
        }

        uint64_t final_sz = 0;
        rc = compute_fd_sha256((int)tfd, &final_sz, hash_buf);
        (void)sys_close((int)tfd);
        if (rc < 0) goto cleanup;
        if (final_sz != target_size || !mem_eq(hash_buf, target_sha, 32)) {
            rc = -EIO;
            goto cleanup;
        }

        if (spans[i].entry_flags & ARD_ENTRY_REQUIRES_REBOOT) {
            *needs_reboot_out = 1;
        }
    }
    rc = 0;

cleanup:
    if (was_ro) {
        if (usr_rw || rc == 0) {
            int64_t mount_rc = usr_rw ? usr_mount_restore(&usr_original) : usr_mount_verify(&usr_original);
            if (mount_rc < 0) rc = mount_rc;
        }
    } else {
        UsrMount ro_target = usr_original;
        ro_target.flags |= MS_RDONLY;
        int64_t mount_rc = sys_mount(NULL, PATH_USR_MNT, NULL, MS_REMOUNT | ro_target.flags, NULL);
        if (mount_rc == -EBUSY) {
            (void)sys_nanosleep(1);
            mount_rc = sys_mount(NULL, PATH_USR_MNT, NULL, MS_REMOUNT | ro_target.flags, NULL);
        }
        if (mount_rc == 0) {
            UsrMount after_mnt;
            mount_rc = usr_mount_read(&after_mnt);
            if (mount_rc == 0 && !(after_mnt.flags & MS_RDONLY)) {
                mount_rc = -EIO;
            }
        }
        if (mount_rc < 0) rc = mount_rc;
    }
    return rc;
}

typedef struct KernelFileStat {
    uint64_t device;
    uint64_t inode;
    uint8_t remaining[112];
} KernelFileStat;
_Static_assert(sizeof(KernelFileStat) == 128, "Linux AArch64 stat size");

static int64_t file_stat(int fd, KernelFileStat *st) {
    return sc6(SYS_fstat, fd, (int64_t)st, 0, 0, 0, 0);
}

static int proc_pid_has_healthy_im_elf(int task_fd, const KernelFileStat *im) {
    int64_t exe = sys_openat(task_fd, "exe", O_RDONLY, 0);
    if (exe < 0) return 0;
    KernelFileStat st;
    int64_t rc = file_stat((int)exe, &st);
    (void)sys_close((int)exe);
    if (rc < 0 || st.device != im->device || st.inode != im->inode) return 0;

    int64_t fd = sys_openat(task_fd, "status", O_RDONLY, 0);
    if (fd < 0) return 0;
    char sbuf[512];
    int64_t nr;
    do {
        nr = sys_read((int)fd, sbuf, sizeof(sbuf) - 1);
    } while (nr == -EINTR);
    (void)sys_close((int)fd);
    if (nr <= 0) return 0;
    int alive = 0;
    for (int64_t i = 0; i < nr; ) {
        if (i + 7 < nr && mem_eq(sbuf + i, "State:\t", 7)) {
            char stc = sbuf[i + 7];
            alive = (stc == 'R' || stc == 'S');
            break;
        }
        while (i < nr && sbuf[i] != '\n') i++;
        if (i < nr) i++;
    }
    if (!alive) return 0;

    fd = sys_openat(task_fd, "maps", O_RDONLY, 0);
    if (fd < 0) return 0;
    uint8_t mbuf[512];
    size_t keep = 0;
    int found = 0;
    for (;;) {
        int64_t r = sys_read((int)fd, mbuf + keep, sizeof(mbuf) - keep);
        if (r == -EINTR) continue;
        if (r <= 0) break;
        size_t tot = keep + (size_t)r;
        if (mem_contains(mbuf, tot, " /usr/lib/appFw.so\n")) {
            found = 1;
            break;
        }
        keep = tot > 32 ? 32 : tot;
        if (keep > 0) memmove(mbuf, mbuf + tot - keep, keep);
    }
    (void)sys_close((int)fd);
    return found;
}

static uint64_t sampled_im_pid(void) {
    int64_t im_fd = sys_openat(AT_FDCWD, "/usr/bin/im.elf", O_RDONLY, 0);
    if (im_fd < 0) return 0;
    KernelFileStat im;
    if (file_stat((int)im_fd, &im) < 0) {
        (void)sys_close((int)im_fd);
        return 0;
    }

    int64_t pfd = sys_openat(AT_FDCWD, "/proc", O_RDONLY, 0);
    if (pfd < 0) {
        (void)sys_close((int)im_fd);
        return 0;
    }

    uint8_t dbuf[512];
    uint64_t found_pid = 0;
    for (;;) {
        int64_t nread = sys_getdents64((int)pfd, dbuf, sizeof(dbuf));
        if (nread == -EINTR) continue;
        if (nread <= 0) break;
        size_t pos = 0;
        while (pos + 20 <= (size_t)nread) {
            uint16_t reclen = (uint16_t)dbuf[pos + 16] | ((uint16_t)dbuf[pos + 17] << 8);
            if (reclen < 20 || pos + reclen > (size_t)nread) break;
            const char *name = (const char *)(dbuf + pos + 19);
            size_t max_name = (size_t)reclen - 19;
            size_t nlen = 0;
            uint64_t pid = 0;
            int is_pid = (max_name > 1 && name[0] >= '1' && name[0] <= '9');
            while (is_pid && nlen < max_name && name[nlen] != '\0') {
                if (name[nlen] < '0' || name[nlen] > '9' || nlen >= 10) {
                    is_pid = 0;
                    break;
                }
                pid = pid * 10u + (unsigned)(name[nlen] - '0');
                nlen++;
            }
            if (is_pid && nlen > 0 && nlen < max_name) {
                int64_t task_fd = sys_openat((int)pfd, name, O_RDONLY, 0);
                if (task_fd >= 0) {
                    if (proc_pid_has_healthy_im_elf((int)task_fd, &im)) found_pid = pid;
                    (void)sys_close((int)task_fd);
                    if (found_pid) break;
                }
            }
            pos += reclen;
        }
        if (found_pid) break;
    }
    (void)sys_close((int)pfd);
    (void)sys_close((int)im_fd);
    return found_pid;
}

static void __attribute__((noreturn)) enter_hold(AspectGuardState *st, int32_t err, char **envp) {
    st->last_errno = err;
    (void)persist_v2_state(st, TX_HOLD);
    sys_sync();
    enter_software_fastboot(envp);
}

static int verify_usr_is_ro(void) {
    UsrMount m;
    if (usr_mount_read(&m) < 0) return -EIO;
    return (m.flags & MS_RDONLY) ? 0 : -EIO;
}

static void __attribute__((noreturn)) run_recovering(
    AspectGuardState *st, int32_t reason_err, int force_reboot,
    char **argv, char **envp
) {
    if (st->rollback_attempts >= A6_TX_RETRIES) {
        enter_hold(st, reason_err, envp);
    }

    st->rollback_attempts++;
    st->last_errno = reason_err;
    if (persist_v2_state(st, TX_RECOVERING) < 0) {
        enter_hold(st, -EIO, envp);
    }

    int rb_reboot = 0;
    int64_t rc = 0;
    int64_t rev_fd = sys_openat(AT_FDCWD, PATH_ROLLBACK_ARD, O_RDONLY, 0);
    if (rev_fd < 0) {
        rc = rev_fd;
    } else {
        rc = verify_ard_fd((int)rev_fd, 0, rev_spans);
        if (rc == 0) {
            rc = apply_verified_ard_fd((int)rev_fd, 0, rev_spans, &rb_reboot);
        }
        (void)sys_close((int)rev_fd);
    }

    if (rc == 0 && !all_targets_match(0)) {
        rc = -EIO;
    }
    if (rc == 0 && verify_usr_is_ro() < 0) {
        rc = -EIO;
    }

    if (rc < 0) {
        st->last_errno = (int32_t)rc;
        if (st->rollback_attempts < A6_TX_RETRIES) {
            if (persist_v2_state(st, TX_RECOVERING) < 0) {
                enter_hold(st, (int32_t)rc, envp);
            }
            sys_sync();
            sys_reboot_restart();
        }
        enter_hold(st, (int32_t)rc, envp);
    }

    (void)sys_unlinkat(AT_FDCWD, PATH_FORWARD_ARD, 0);
    perform_wbi_drop();
    st->rollback_attempts = 0u;
    st->last_errno = reason_err;
    if (persist_v2_state(st, TX_ROLLED_BACK) < 0) {
        enter_hold(st, -EIO, envp);
    }
    sys_sync();
    if (rb_reboot || force_reboot) {
        sys_reboot_restart();
    }
    exec_real_bootin(argv, envp);
}

static void spawn_v2_health_watchdog(char **argv, char **envp) {
    int64_t pid = sys_clone_fork();
    if (pid != 0) {
        return; /* Parent executes bootin.real.elf immediately. */
    }
    int healthy = 0;
    uint64_t previous_pid = 0;
    for (uint32_t i = 0; i < A6_TX_WATCHDOG_POLLS; i++) {
        int64_t delay = (i == 0u) ? (int64_t)A6_TX_WATCHDOG_INIT_DELAY : 1;
        if (sys_nanosleep(delay) < 0) {
            previous_pid = 0;
            continue;
        }
        uint64_t current_pid = sampled_im_pid();
        if (current_pid && current_pid == previous_pid) {
            healthy = 1;
            break;
        }
        previous_pid = current_pid;
    }

    AspectGuardState st;
    if (load_v2_state(&st) != TX_STATE_VALID || st.phase != TX_TRIAL || st.boot_pending != 1u) {
        sys_exit_group(0);
    }
    if (healthy) {
        st.rollback_attempts = 0u;
        st.last_errno = 0;
        (void)persist_v2_state(&st, TX_COMMITTED);
        sys_exit_group(0);
    }
    run_recovering(&st, -ETIMEDOUT, 1, argv, envp);
}

int aspect_tx_boot(char **argv, char **envp) {
    AspectGuardState st;
    int state_rc = load_v2_state(&st);

    if (state_rc != TX_STATE_VALID) {
        int clean_before = all_targets_match(0);
        int fwd_exists = file_exists_ro(PATH_FORWARD_ARD);
        int rev_exists = file_exists_ro(PATH_ROLLBACK_ARD);
        if (state_rc == TX_STATE_ABSENT && clean_before && !fwd_exists && !rev_exists) {
            exec_real_bootin(argv, envp);
        }
        AspectGuardState rec;
        memset(&rec, 0, sizeof(rec));
        memcpy(rec.magic, A6_TX_STATE_MAGIC, 8);
        rec.version = A6_TX_VERSION;
        memmove(rec.generation, tx_generation, 32);
        run_recovering(&rec, -EILSEQ, 0, argv, envp);
    }

    if (st.phase == TX_HOLD) {
        enter_software_fastboot(envp);
    }

    if (st.phase == TX_ROLLED_BACK || st.phase == TX_COMMITTED) {
        exec_real_bootin(argv, envp);
    }

    if (st.phase == TX_QUEUED) {
        int64_t fwd_fd = sys_openat(AT_FDCWD, PATH_FORWARD_ARD, O_RDONLY, 0);
        int64_t rev_fd = sys_openat(AT_FDCWD, PATH_ROLLBACK_ARD, O_RDONLY, 0);
        int64_t rc = 0;
        int pair_reboot = 0;
        if (fwd_fd < 0) {
            rc = fwd_fd;
        } else if (rev_fd < 0) {
            rc = rev_fd;
        } else {
            rc = verify_ard_fd((int)fwd_fd, 1, fwd_spans);
            if (rc == 0) rc = verify_ard_fd((int)rev_fd, 0, rev_spans);
            if (rc == 0) {
                rc = verify_ard_pair_streaming((int)fwd_fd, (int)rev_fd,
                                               fwd_spans, rev_spans, &pair_reboot);
            }
        }
        if (rc < 0) {
            if (fwd_fd >= 0) (void)sys_close((int)fwd_fd);
            if (rev_fd >= 0) (void)sys_close((int)rev_fd);
            if (all_targets_match(0)) {
                (void)sys_unlinkat(AT_FDCWD, PATH_FORWARD_ARD, 0);
                st.rollback_attempts = 0u;
                st.last_errno = (int32_t)rc;
                if (persist_v2_state(&st, TX_ROLLED_BACK) < 0) {
                    enter_hold(&st, (int32_t)rc, envp);
                }
                exec_real_bootin(argv, envp);
            }
            run_recovering(&st, (int32_t)rc, 0, argv, envp);
        }

        /* Preflight passed: latch TX_APPLYING before any target flash write. */
        st.rollback_attempts = 0u;
        st.last_errno = 0;
        if (persist_v2_state(&st, TX_APPLYING) < 0) {
            (void)sys_close((int)fwd_fd);
            (void)sys_close((int)rev_fd);
            exec_real_bootin(argv, envp);
        }

        int apply_reboot = 0;
        rc = apply_verified_ard_fd((int)fwd_fd, 1, fwd_spans, &apply_reboot);
        (void)sys_close((int)fwd_fd);
        (void)sys_close((int)rev_fd);
        int needs_reboot = pair_reboot || apply_reboot;
        if (rc < 0) {
            run_recovering(&st, (int32_t)rc, needs_reboot, argv, envp);
        }

        (void)sys_unlinkat(AT_FDCWD, PATH_FORWARD_ARD, 0);
        perform_wbi_drop();
        st.rollback_attempts = 0u;
        st.last_errno = 0;
        if (persist_v2_state(&st, TX_READY) < 0) {
            run_recovering(&st, -EIO, needs_reboot, argv, envp);
        }
        sys_sync();
        if (needs_reboot) {
            sys_reboot_restart();
        }
        st.phase = TX_READY;
        st.boot_pending = 1u;
    }

    if (st.phase == TX_READY) {
        if (!all_targets_match(1)) {
            run_recovering(&st, -EILSEQ, 0, argv, envp);
        }
        st.rollback_attempts = 0u;
        st.last_errno = 0;
        if (persist_v2_state(&st, TX_TRIAL) < 0) {
            run_recovering(&st, -EIO, 0, argv, envp);
        }
        spawn_v2_health_watchdog(argv, envp);
        exec_real_bootin(argv, envp);
    }

    /* TX_APPLYING, TX_TRIAL, or TX_RECOVERING across cold boot -> bounded recovery. */
    run_recovering(&st, st.last_errno ? st.last_errno : -EIO, 0, argv, envp);
}

int shim_main(int argc, char **argv, char **envp) {
    (void)argc;
    return aspect_tx_boot(argv, envp);
}
