#include <stddef.h>
#include <stdint.h>

#include "a7c2_guard_abi.h"
#include "usr_mount.h"
#include "sha256.h"

static uint8_t io_buf[4096];
static char path_buf_a[264];
static char path_buf_b[304];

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
    if (slen == 0 || (size_t)slen + 1 > cap) return -EINVAL;
    int64_t rc = pread_exact(fd, dst, slen + 1u, off);
    if (rc < 0) return rc;
    if (dst[slen] != '\0') return -EILSEQ;
    for (uint16_t i = 0; i < slen; i++) {
        if (dst[i] == '\0') return -EILSEQ;
    }
    return 0;
}

static uint32_t state_crc(const GuardState *st) {
    return crc32_update(0, (const uint8_t *)st, offsetof(GuardState, crc32));
}

static int load_guard_state(GuardState *st) {
    int64_t fd = sys_openat(AT_FDCWD, PATH_GUARD_STATE, O_RDONLY, 0);
    if (fd < 0) return -1;
    int64_t sz = sys_lseek(fd, 0, SEEK_END);
    if (sz != (int64_t)sizeof(GuardState)) {
        sys_close((int)fd);
        return -1;
    }
    int64_t rc = pread_exact((int)fd, st, sizeof(GuardState), 0);
    sys_close((int)fd);
    if (rc < 0) return -1;
    if (!mem_eq(st->magic, GUARD_STATE_MAGIC, 8)) return -1;
    if (st->version != GUARD_ABI_VERSION) return -1;
    if (state_crc(st) != st->crc32) return -1;
    return 0;
}

static int64_t persist_guard_state(GuardState *st) {
    memmove(st->magic, GUARD_STATE_MAGIC, 8);
    st->version = GUARD_ABI_VERSION;
    st->crc32 = state_crc(st);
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
    GuardState check;
    if (load_guard_state(&check) != 0 || !mem_eq(&check, st, sizeof(check))) return -EIO;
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

static int64_t apply_ard1(const char *ard_path, int *needs_reboot_out) {
    *needs_reboot_out = 0;
    int64_t fd = sys_openat(AT_FDCWD, ard_path, O_RDONLY, 0);
    if (fd < 0) return fd;

    UsrMount usr_original;
    int usr_rw = 0;
    int64_t rc = usr_mount_read(&usr_original);
    if (rc < 0) {
        (void)sys_close((int)fd);
        return rc;
    }
    if (!(usr_original.flags & MS_RDONLY)) {
        (void)sys_close((int)fd);
        return -EIO;
    }

    int64_t file_sz = sys_lseek((int)fd, 0, SEEK_END);
    if (file_sz < (int64_t)sizeof(ArdHeader) || file_sz > (int64_t)(4u * 1024u * 1024u)) {
        rc = -EINVAL;
        goto cleanup;
    }

    ArdHeader hdr;
    rc = pread_exact((int)fd, &hdr, sizeof(hdr), 0);
    if (rc < 0) goto cleanup;

    if (!mem_eq(hdr.magic, ARD_FILE_MAGIC, 8) || hdr.version != GUARD_ABI_VERSION ||
        hdr.file_count == 0 || hdr.file_count > ARD_MAX_FILES ||
        hdr.total_bytes != (uint32_t)file_sz) {
        rc = -EILSEQ;
        goto cleanup;
    }

    /* Pass 1: Verify CRC-32 over entire payload [32 .. total_bytes) */
    uint32_t calc_crc = 0;
    rc = crc32_fd_range((int)fd, sizeof(hdr), hdr.total_bytes - (uint32_t)sizeof(hdr), &calc_crc);
    if (rc < 0) goto cleanup;
    if (calc_crc != hdr.payload_crc32) {
        rc = -EILSEQ;
        goto cleanup;
    }

    /* Pass 1b: Validate all file/chunk framing and target path safety before touching flash */
    uint64_t pos = sizeof(hdr);
    for (uint32_t i = 0; i < hdr.file_count; i++) {
        ArdFileHeader fhdr;
        if (pos + sizeof(fhdr) > hdr.total_bytes) { rc = -EILSEQ; goto cleanup; }
        rc = pread_exact((int)fd, &fhdr, sizeof(fhdr), pos);
        if (rc < 0) goto cleanup;
        pos += sizeof(fhdr);

        uint32_t p_padded = align4((uint32_t)fhdr.path_len + 1u);
        if (fhdr.path_len > GUARD_MAX_PATH || pos + p_padded > hdr.total_bytes) {
            rc = -EILSEQ;
            goto cleanup;
        }
        rc = read_cstr_padded((int)fd, pos, fhdr.path_len, path_buf_a, sizeof(path_buf_a));
        if (rc < 0) goto cleanup;
        if (!path_is_safe_target(path_buf_a)) { rc = -EINVAL; goto cleanup; }
        pos += p_padded;

        for (uint32_t c = 0; c < fhdr.chunk_count; c++) {
            ArdChunkHeader ch;
            if (pos + sizeof(ch) > hdr.total_bytes) { rc = -EILSEQ; goto cleanup; }
            rc = pread_exact((int)fd, &ch, sizeof(ch), pos);
            if (rc < 0) goto cleanup;
            pos += sizeof(ch);
            if (ch.length > 16u * 1024u * 1024u || ch.offset > fhdr.orig_size ||
                ch.length > fhdr.orig_size - ch.offset) {
                rc = -EFBIG;
                goto cleanup;
            }
            uint32_t d_padded = align4(ch.length);
            if (pos + d_padded > hdr.total_bytes) { rc = -EILSEQ; goto cleanup; }
            pos += d_padded;
        }
    }
    if (pos != hdr.total_bytes) { rc = -EILSEQ; goto cleanup; }

    /* Pass 2: Idempotent SHA-256 check, delta write + ftruncate + post-restore SHA-256 verify */
    pos = sizeof(hdr);
    uint8_t hash_buf[32];
    for (uint32_t i = 0; i < hdr.file_count; i++) {
        ArdFileHeader fhdr;
        rc = pread_exact((int)fd, &fhdr, sizeof(fhdr), pos);
        if (rc < 0) goto cleanup;
        pos += sizeof(fhdr);

        uint32_t p_padded = align4((uint32_t)fhdr.path_len + 1u);
        rc = read_cstr_padded((int)fd, pos, fhdr.path_len, path_buf_a, sizeof(path_buf_a));
        if (rc < 0) goto cleanup;
        pos += p_padded;

        int already_restored = 0;
        int64_t rfd = sys_openat(AT_FDCWD, path_buf_a, O_RDONLY, 0);
        if (rfd >= 0) {
            uint64_t cur_sz = 0;
            if (compute_fd_sha256((int)rfd, &cur_sz, hash_buf) == 0 &&
                cur_sz == fhdr.orig_size && mem_eq(hash_buf, fhdr.orig_sha256, 32)) {
                already_restored = 1;
            }
            (void)sys_close((int)rfd);
        }

        if (already_restored) {
            for (uint32_t c = 0; c < fhdr.chunk_count; c++) {
                ArdChunkHeader ch;
                rc = pread_exact((int)fd, &ch, sizeof(ch), pos);
                if (rc < 0) goto cleanup;
                pos += sizeof(ch) + align4(ch.length);
            }
            continue;
        }

        int is_usr = (fhdr.entry_flags & ARD_ENTRY_ON_USR) || str_starts_with(path_buf_a, "/usr/");
        if (is_usr && !usr_rw) {
            rc = sys_mount(NULL, PATH_USR_MNT, NULL, MS_REMOUNT | (usr_original.flags & ~MS_RDONLY), NULL);
            if (rc < 0) goto cleanup;
            usr_rw = 1;
        }

        int64_t tfd = sys_openat(AT_FDCWD, path_buf_a, O_RDWR | O_CREAT, 0644);
        if (tfd < 0) { rc = tfd; goto cleanup; }

        for (uint32_t c = 0; c < fhdr.chunk_count; c++) {
            ArdChunkHeader ch;
            rc = pread_exact((int)fd, &ch, sizeof(ch), pos);
            if (rc < 0) { (void)sys_close((int)tfd); goto cleanup; }
            pos += sizeof(ch);
            if (ch.length > 0) {
                rc = copy_fd_range((int)fd, pos, (int)tfd, ch.offset, ch.length);
                if (rc < 0) { (void)sys_close((int)tfd); goto cleanup; }
            }
            pos += align4(ch.length);
        }

        rc = sys_ftruncate((int)tfd, fhdr.orig_size);
        if (rc < 0) { (void)sys_close((int)tfd); goto cleanup; }
        rc = sys_fsync((int)tfd);
        if (rc < 0) { (void)sys_close((int)tfd); goto cleanup; }

        uint64_t final_sz = 0;
        rc = compute_fd_sha256((int)tfd, &final_sz, hash_buf);
        (void)sys_close((int)tfd);
        if (rc < 0) goto cleanup;
        if (final_sz != fhdr.orig_size || !mem_eq(hash_buf, fhdr.orig_sha256, 32)) {
            rc = -EIO;
            goto cleanup;
        }

        if (fhdr.entry_flags & ARD_ENTRY_REQUIRES_REBOOT) {
            *needs_reboot_out = 1;
        }
    }
    rc = 0;

cleanup:
    if (usr_rw || rc == 0) {
        int64_t mount_rc = usr_rw ? usr_mount_restore(&usr_original) : usr_mount_verify(&usr_original);
        if (mount_rc < 0) rc = mount_rc;
    }
    (void)sys_close((int)fd);
    return rc;
}

static int64_t build_sd_src_path(const char *rel) {
    if (!rel || rel[0] == '/' || path_has_dotdot(rel)) return -EINVAL;
    size_t p_len = str_len(PATH_SD_MOD_PREFIX);
    size_t r_len = str_len(rel);
    if (p_len + r_len + 1 > sizeof(path_buf_b)) return -EINVAL;
    memcpy(path_buf_b, PATH_SD_MOD_PREFIX, p_len);
    memcpy(path_buf_b + p_len, rel, r_len + 1u);
    return 0;
}

static int64_t apply_bmf1(const char *bmf_path) {
    (void)sys_mkdirat(AT_FDCWD, PATH_SD_MNT, 0755);
    int64_t mrc = sys_mount(PATH_DEV_SD_EXT2, PATH_SD_MNT, "ext2", MS_RDONLY, NULL);
    if (mrc < 0) {
        mrc = sys_mount(PATH_DEV_SD_VFAT, PATH_SD_MNT, "vfat", MS_RDONLY, NULL);
        if (mrc < 0) return -ENODEV;
    }

    int64_t bfd = sys_openat(AT_FDCWD, bmf_path, O_RDONLY, 0);
    if (bfd < 0) {
        (void)sys_umount2(PATH_SD_MNT, 0);
        return bfd;
    }

    int64_t rc = 0;
    uint32_t bound_count = 0;
    int64_t file_sz = sys_lseek((int)bfd, 0, SEEK_END);
    if (file_sz < (int64_t)sizeof(BmfHeader) || file_sz > (int64_t)(1024u * 1024u)) {
        rc = -EINVAL;
        goto fail_unmount_sd;
    }

    BmfHeader hdr;
    rc = pread_exact((int)bfd, &hdr, sizeof(hdr), 0);
    if (rc < 0) goto fail_unmount_sd;
    if (!mem_eq(hdr.magic, BMF_FILE_MAGIC, 8) || hdr.version != GUARD_ABI_VERSION ||
        hdr.entry_count == 0 || hdr.entry_count > BMF_MAX_ENTRIES ||
        hdr.total_bytes != (uint32_t)file_sz) {
        rc = -EILSEQ;
        goto fail_unmount_sd;
    }

    uint32_t calc_crc = 0;
    rc = crc32_fd_range((int)bfd, sizeof(hdr), hdr.total_bytes - (uint32_t)sizeof(hdr), &calc_crc);
    if (rc < 0) goto fail_unmount_sd;
    if (calc_crc != hdr.payload_crc32) {
        rc = -EILSEQ;
        goto fail_unmount_sd;
    }

    /* Pass 2: Validate every SD file's safety & full SHA-256 BEFORE binding anything */
    uint64_t pos = sizeof(hdr);
    uint8_t hash_buf[32];
    for (uint32_t i = 0; i < hdr.entry_count; i++) {
        BmfEntryHeader ent;
        if (pos + sizeof(ent) > hdr.total_bytes) { rc = -EILSEQ; goto fail_unmount_sd; }
        rc = pread_exact((int)bfd, &ent, sizeof(ent), pos);
        if (rc < 0) goto fail_unmount_sd;
        pos += sizeof(ent);

        uint32_t sd_pad = align4((uint32_t)ent.sd_path_len + 1u);
        uint32_t tg_pad = align4((uint32_t)ent.tgt_path_len + 1u);
        if (ent.sd_path_len > GUARD_MAX_PATH || ent.tgt_path_len > GUARD_MAX_PATH ||
            pos + sd_pad + tg_pad > hdr.total_bytes) {
            rc = -EILSEQ;
            goto fail_unmount_sd;
        }
        rc = read_cstr_padded((int)bfd, pos, ent.sd_path_len, path_buf_a, sizeof(path_buf_a));
        if (rc < 0) goto fail_unmount_sd;
        rc = build_sd_src_path(path_buf_a);
        if (rc < 0) goto fail_unmount_sd;
        pos += sd_pad;

        rc = read_cstr_padded((int)bfd, pos, ent.tgt_path_len, path_buf_a, sizeof(path_buf_a));
        if (rc < 0) goto fail_unmount_sd;
        if (!path_is_safe_target(path_buf_a)) { rc = -EINVAL; goto fail_unmount_sd; }
        pos += tg_pad;

        int64_t sfd = sys_openat(AT_FDCWD, path_buf_b, O_RDONLY, 0);
        if (sfd < 0) { rc = sfd; goto fail_unmount_sd; }
        rc = compute_fd_sha256((int)sfd, NULL, hash_buf);
        (void)sys_close((int)sfd);
        if (rc < 0) goto fail_unmount_sd;
        if (!mem_eq(hash_buf, ent.expected_sha256, 32)) { rc = -EIO; goto fail_unmount_sd; }
    }
    if (pos != hdr.total_bytes) { rc = -EILSEQ; goto fail_unmount_sd; }

    /* Pass 3: Execute MS_BIND mounts */
    pos = sizeof(hdr);
    for (uint32_t i = 0; i < hdr.entry_count; i++) {
        BmfEntryHeader ent;
        rc = pread_exact((int)bfd, &ent, sizeof(ent), pos);
        if (rc < 0) goto fail_unbind;
        pos += sizeof(ent);

        uint32_t sd_pad = align4((uint32_t)ent.sd_path_len + 1u);
        uint32_t tg_pad = align4((uint32_t)ent.tgt_path_len + 1u);
        rc = read_cstr_padded((int)bfd, pos, ent.sd_path_len, path_buf_a, sizeof(path_buf_a));
        if (rc < 0) goto fail_unbind;
        (void)build_sd_src_path(path_buf_a);
        pos += sd_pad;

        rc = read_cstr_padded((int)bfd, pos, ent.tgt_path_len, path_buf_a, sizeof(path_buf_a));
        if (rc < 0) goto fail_unbind;
        pos += tg_pad;

        rc = sys_mount(path_buf_b, path_buf_a, NULL, MS_BIND, NULL);
        if (rc < 0) goto fail_unbind;
        bound_count++;
    }

    (void)sys_close((int)bfd);
    return 0;

fail_unbind:
    pos = sizeof(hdr);
    for (uint32_t i = 0; i < bound_count; i++) {
        BmfEntryHeader ent;
        if (pread_exact((int)bfd, &ent, sizeof(ent), pos) < 0) break;
        pos += sizeof(ent) + align4((uint32_t)ent.sd_path_len + 1u);
        if (read_cstr_padded((int)bfd, pos, ent.tgt_path_len, path_buf_a, sizeof(path_buf_a)) == 0) {
            (void)sys_umount2(path_buf_a, 0);
        }
        pos += align4((uint32_t)ent.tgt_path_len + 1u);
    }

fail_unmount_sd:
    (void)sys_close((int)bfd);
    (void)sys_umount2(PATH_SD_MNT, 0);
    return rc;
}

/* Linux AArch64 asm-generic stat: st_dev and st_ino are the first two u64s. */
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
    /* The executable, process state and mapped pathname belong to the same proc directory.
     * im.elf may rename its thread, so comm is not an identity check. */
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
    if (im_fd < 0) {
        return 0;
    }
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

static void spawn_health_watchdog(uint32_t delay_sec) {
    int64_t pid = sys_clone_fork();
    if (pid != 0) {
        return; /* parent continues immediately; child error is non-fatal */
    }
    int healthy = 0;
    int short_window = delay_sec > 0u && delay_sec < 5u;
    uint32_t polls = short_window ? 3u : 40u;
    uint64_t previous_pid = 0;
    for (uint32_t i = 0; i < polls; i++) {
        int64_t delay = i == 0u ? (short_window ? delay_sec : 5u) : 1u;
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

    GuardState st;
    if (load_guard_state(&st) != 0 || st.boot_pending != 1u) {
        sys_exit_group(0);
    }

    if (healthy) {
        st.boot_pending = 0u;
        st.rollback_attempts = 0u;
        st.last_event = EVENT_HEALTH_OK;
        st.last_errno = 0;
        persist_guard_state(&st);
        sys_exit_group(0);
    }

    if (st.mode == GUARD_MODE_SD_BIND) {
        st.boot_pending = 0u;
        st.mode = GUARD_MODE_ROLLED_BACK;
        st.last_event = EVENT_SD_BIND_SKIPPED;
        st.last_errno = -ETIMEDOUT;
        persist_guard_state(&st);
        sys_sync();
        sys_reboot_restart();
    }

    if (st.mode == GUARD_MODE_FLASH_DELTA) {
        st.rollback_attempts++;
        (void)persist_guard_state(&st);
        int rb_reboot = 0;
        int64_t rc = apply_ard1(PATH_ROLLBACK_ARD, &rb_reboot);
        if (rc == 0) {
            st.boot_pending = 0u;
            st.rollback_attempts = 0u;
            st.mode = GUARD_MODE_ROLLED_BACK;
            st.flags &= ~GUARD_FLAG_PENDING_FORWARD;
            st.last_event = EVENT_ROLLED_BACK;
            st.last_errno = -ETIMEDOUT;
            (void)persist_guard_state(&st);
            if (st.flags & GUARD_FLAG_WBI_DROP) {
                perform_wbi_drop();
            }
        } else {
            st.boot_pending = 1u;
            st.last_event = EVENT_ROLLBACK_FAILED;
            st.last_errno = (int32_t)rc;
            (void)persist_guard_state(&st);
        }
        sys_sync();
        sys_reboot_restart();
    }

    sys_exit_group(0);
}

int shim_main(int argc, char **argv, char **envp) {
    (void)argc;
    GuardState st;
    int32_t forward_error = 0;

    /* 1. Manual rescue trigger check (consumed atomically before starting anything) */
    int64_t rfd = sys_openat(AT_FDCWD, PATH_RESCUE_ONCE, O_RDONLY, 0);
    if (rfd >= 0) {
        (void)sys_close((int)rfd);
        (void)sys_unlinkat(AT_FDCWD, PATH_RESCUE_ONCE, 0);
        sys_sync();
        /* A manual rescue supplies no new evidence about a previous rollback. */
        if (load_guard_state(&st) == 0 && st.mode != GUARD_MODE_RECOVERY_REQUIRED &&
            st.mode != GUARD_MODE_ROLLED_BACK) {
            st.boot_count++;
            if (st.mode == GUARD_MODE_FLASH_DELTA && st.boot_pending == 1u) {
                /* Preserve pending flash rollback across manual one-shot rescue */
                st.boot_pending = 1u;
            } else if (st.mode == GUARD_MODE_FLASH_DELTA &&
                       (st.flags & GUARD_FLAG_PENDING_FORWARD)) {
                /* Nothing has been written; cancel the queued forward apply. */
                st.flags &= ~GUARD_FLAG_PENDING_FORWARD;
                st.mode = GUARD_MODE_DISABLED;
                st.boot_pending = 0u;
                st.rollback_attempts = 0u;
            } else {
                if (st.mode == GUARD_MODE_RESCUE_FORCE) {
                    st.mode = GUARD_MODE_DISABLED;
                }
                st.boot_pending = 0u;
                st.rollback_attempts = 0u;
            }
            st.last_event = EVENT_FASTBOOT_RESCUE_TRIGGER;
            st.last_errno = 0;
            persist_guard_state(&st);
        }
        enter_software_fastboot(envp);
    }

    /* 2. Fail-Open if guard state missing or corrupt */
    if (load_guard_state(&st) != 0) {
        exec_real_bootin(argv, envp);
    }

    st.boot_count++;

    /* 3. Transparent zero-flash pass-through when guard inactive */
    if (st.mode == GUARD_MODE_DISABLED || st.mode == GUARD_MODE_ROLLED_BACK ||
        st.mode == GUARD_MODE_RECOVERY_REQUIRED) {
        exec_real_bootin(argv, envp);
    }

    if (st.mode == GUARD_MODE_RESCUE_FORCE) {
        st.mode = GUARD_MODE_DISABLED;
        st.boot_pending = 0u;
        st.rollback_attempts = 0u;
        st.last_event = EVENT_FASTBOOT_RESCUE_TRIGGER;
        st.last_errno = 0;
        persist_guard_state(&st);
        enter_software_fastboot(envp);
    }

    /* 4. Double crash escalation -> One-shot Layer 3 Software Fastboot (never latches boot_pending=2) */
    if (st.boot_pending >= 2u) {
        st.mode = GUARD_MODE_RECOVERY_REQUIRED;
        st.boot_pending = 0u;
        st.last_event = EVENT_FASTBOOT_DOUBLE_CRASH;
        persist_guard_state(&st);
        enter_software_fastboot(envp);
    }

    /* 5. Single crash recovery (boot_pending == 1) */
    if (st.boot_pending == 1u) {
        if (st.mode == GUARD_MODE_SD_BIND) {
            st.boot_pending = 0u;
            st.mode = GUARD_MODE_ROLLED_BACK;
            st.last_event = EVENT_SD_BIND_SKIPPED;
            st.last_errno = 0;
            persist_guard_state(&st);
            exec_real_bootin(argv, envp);
        }

        if (st.mode == GUARD_MODE_FLASH_DELTA) {
flash_rollback:
            ;
            uint32_t max_retry = st.max_rollback_retry ? st.max_rollback_retry : 2u;
            if (st.rollback_attempts >= max_retry) {
                st.mode = GUARD_MODE_RECOVERY_REQUIRED;
                st.boot_pending = 0u;
                st.last_event = EVENT_FASTBOOT_RETRY_EXCEEDED;
                persist_guard_state(&st);
                enter_software_fastboot(envp);
            }

            st.rollback_attempts++;
            if (persist_guard_state(&st) < 0) enter_software_fastboot(envp);

            int needs_reboot = 0;
            int64_t rc = apply_ard1(PATH_ROLLBACK_ARD, &needs_reboot);
            if (rc < 0) {
                st.last_errno = (int32_t)rc;
                st.last_event = EVENT_ROLLBACK_FAILED;
                if (st.rollback_attempts < max_retry) {
                    /* Preserve remaining retry budget and fail open cleanly */
                    st.boot_pending = 1u;
                    persist_guard_state(&st);
                    exec_real_bootin(argv, envp);
                }
                /* Exhausted retries: one-shot Layer 3 USB rescue (next cold boot passes through) */
                st.mode = GUARD_MODE_RECOVERY_REQUIRED;
                st.boot_pending = 0u;
                persist_guard_state(&st);
                enter_software_fastboot(envp);
            }

            st.boot_pending = 0u;
            st.rollback_attempts = 0u;
            st.mode = GUARD_MODE_ROLLED_BACK;
            st.flags &= ~GUARD_FLAG_PENDING_FORWARD;
            st.last_event = EVENT_ROLLED_BACK;
            st.last_errno = forward_error;
            if (persist_guard_state(&st) < 0) enter_software_fastboot(envp);

            if (st.flags & GUARD_FLAG_WBI_DROP) {
                perform_wbi_drop();
            }
            if ((st.flags & GUARD_FLAG_REBOOT_ON_ROLLBACK) || needs_reboot) {
                sys_sync();
                sys_reboot_restart();
            }
            exec_real_bootin(argv, envp);
        }

        exec_real_bootin(argv, envp);
    }

    /* 6. Normal armed boot (boot_pending == 0) */
    if (st.mode == GUARD_MODE_SD_BIND) {
        int64_t sd_rc = apply_bmf1(PATH_SD_BIND_BMF);
        if (sd_rc < 0) {
            /* Clean Fail-Open with ZERO flash writes when SD is absent or invalid */
            exec_real_bootin(argv, envp);
        }
        st.boot_pending = 1u;
        st.rollback_attempts = 0u;
        st.last_event = EVENT_ARMED_SD_BIND;
        st.last_errno = 0;
        persist_guard_state(&st);
        if (!(st.flags & GUARD_FLAG_SKIP_HEALTH_CHILD)) {
            spawn_health_watchdog(st.health_delay_sec);
        }
        exec_real_bootin(argv, envp);
    }

    if (st.mode == GUARD_MODE_FLASH_DELTA) {
        if (st.flags & GUARD_FLAG_PENDING_FORWARD) {
            /* A failed or unverifiable latch must never precede a target write. */
            st.flags &= ~GUARD_FLAG_PENDING_FORWARD;
            st.boot_pending = 1u;
            st.rollback_attempts = 0u;
            if (persist_guard_state(&st) < 0) exec_real_bootin(argv, envp);

            int needs_reboot = 0;
            int64_t rc = apply_ard1(PATH_FORWARD_ARD, &needs_reboot);
            (void)sys_unlinkat(AT_FDCWD, PATH_FORWARD_ARD, 0);
            sys_sync();
            if (rc < 0) {
                forward_error = (int32_t)rc;
                goto flash_rollback;
            }
            if (st.flags & GUARD_FLAG_WBI_DROP) perform_wbi_drop();
            if (needs_reboot) {
                st.boot_pending = 0u;
                st.rollback_attempts = 0u;
                st.last_event = EVENT_ARMED_FLASH;
                st.last_errno = 0;
                if (persist_guard_state(&st) < 0) enter_software_fastboot(envp);
                sys_sync();
                sys_reboot_restart();
            }
        }
        st.boot_pending = 1u;
        st.rollback_attempts = 0u;
        st.last_event = EVENT_ARMED_FLASH;
        st.last_errno = 0;
        persist_guard_state(&st);
        if (!(st.flags & GUARD_FLAG_SKIP_HEALTH_CHILD)) {
            spawn_health_watchdog(st.health_delay_sec);
        }
        exec_real_bootin(argv, envp);
    }

    exec_real_bootin(argv, envp);
}
