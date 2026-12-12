#include <stddef.h>
#include <stdint.h>

#include "gate1_probe_abi.h"
#include "sha256.h"
#include "syscalls.h"

/* Additional AArch64 Linux syscall numbers not present in guard/src/syscalls.h */
#define SYS_renameat   38
#define SYS_statfs     43
#define SYS_newfstatat 79
#define SYS_getpid     172
#define SYS_geteuid    175

#define O_DIRECTORY    040000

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
_Static_assert(offsetof(struct k_statfs, f_blocks) == 16, "k_statfs f_blocks offset mismatch");
_Static_assert(offsetof(struct k_statfs, f_bfree) == 24, "k_statfs f_bfree offset mismatch");
_Static_assert(offsetof(struct k_statfs, f_bavail) == 32, "k_statfs f_bavail offset mismatch");

static inline int64_t sys_renameat(int olddfd, const char *oldp, int newdfd, const char *newp) {
    return sc6(SYS_renameat, olddfd, (int64_t)oldp, newdfd, (int64_t)newp, 0, 0);
}

static inline int64_t sys_statfs(const char *path, struct k_statfs *buf) {
    return sc6(SYS_statfs, (int64_t)path, (int64_t)buf, 0, 0, 0, 0);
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

/* Static .bss state (zero heap allocation, zero file bytes) */
#define PAYLOAD_CAP 262144u

static Gate1ReportHeader g_hdr;
static int64_t g_preload_rc;
static int64_t g_jbusy_rc;
static uint8_t g_payload[PAYLOAD_CAP];
static uint32_t g_payload_len;
static uint8_t g_hash_buf[32768];
static uint8_t g_scratch[8192];
static uint8_t g_dent_buf[4096];
static uint8_t g_sb_buf[2048];

typedef struct TlvCursor {
    uint32_t header_off;
    uint16_t type;
    uint16_t flags;
    int      valid;
} TlvCursor;

static int tlv_begin(TlvCursor *c, uint16_t type) {
    c->type = type;
    c->flags = GATE1_TLV_FLAG_OK;
    if (g_payload_len + sizeof(Gate1Tlv) > PAYLOAD_CAP) {
        c->header_off = 0;
        c->valid = 0;
        return 0;
    }
    c->header_off = g_payload_len;
    c->valid = 1;
    g_payload_len += (uint32_t)sizeof(Gate1Tlv);
    return 1;
}

static void tlv_append_bytes(TlvCursor *c, const void *src, size_t n) {
    if (!c->valid || n == 0) return;
    uint32_t avail = PAYLOAD_CAP - g_payload_len;
    if (n > avail) {
        n = avail;
        c->flags |= GATE1_TLV_FLAG_TRUNCATED;
    }
    if (n > 0) {
        memcpy(g_payload + g_payload_len, src, n);
        g_payload_len += (uint32_t)n;
    }
}

static void tlv_append_char(TlvCursor *c, char ch) {
    tlv_append_bytes(c, &ch, 1);
}

static void tlv_append_str(TlvCursor *c, const char *s) {
    if (!s) return;
    tlv_append_bytes(c, s, str_len(s));
}

static void tlv_append_u64(TlvCursor *c, uint64_t v) {
    char buf[24];
    size_t n = 0;
    do {
        buf[n++] = (char)('0' + (int)(v % 10u));
        v /= 10u;
    } while (v != 0u);
    while (n > 0) {
        tlv_append_char(c, buf[--n]);
    }
}

static void tlv_append_i64(TlvCursor *c, int64_t v) {
    if (v < 0) {
        tlv_append_char(c, '-');
        uint64_t uv = (uint64_t)(-(v + 1)) + 1u;
        tlv_append_u64(c, uv);
    } else {
        tlv_append_u64(c, (uint64_t)v);
    }
}

static void tlv_append_hex(TlvCursor *c, const uint8_t *buf, size_t n) {
    static const char hex_digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        char pair[2];
        pair[0] = hex_digits[(buf[i] >> 4) & 0x0f];
        pair[1] = hex_digits[buf[i] & 0x0f];
        tlv_append_bytes(c, pair, 2);
    }
}

static void tlv_append_u64_hex(TlvCursor *c, uint64_t v) {
    static const char hex_digits[] = "0123456789abcdef";
    char buf[16];
    size_t n = 0;
    do {
        buf[n++] = hex_digits[v & 0x0f];
        v >>= 4;
    } while (v != 0u);
    while (n > 0) {
        tlv_append_char(c, buf[--n]);
    }
}

static void tlv_end(TlvCursor *c) {
    if (!c->valid) return;
    Gate1Tlv hdr;
    hdr.type = c->type;
    hdr.flags = c->flags;
    hdr.length = g_payload_len - (c->header_off + (uint32_t)sizeof(Gate1Tlv));
    memcpy(g_payload + c->header_off, &hdr, sizeof(hdr));
}

static int str_contains(const char *hay, size_t hay_len, const char *needle) {
    size_t nlen = str_len(needle);
    if (nlen == 0) return 1;
    if (hay_len < nlen) return 0;
    for (size_t i = 0; i <= hay_len - nlen; i++) {
        if (mem_eq(hay + i, needle, nlen)) return 1;
    }
    return 0;
}

static int is_ascii_digits(const char *s) {
    if (!s || !s[0]) return 0;
    for (size_t i = 0; s[i]; i++) {
        if (s[i] < '0' || s[i] > '9') return 0;
    }
    return 1;
}

static int64_t read_entire_small_file(const char *path, uint8_t *dst, size_t cap, size_t *out_len) {
    *out_len = 0;
    int64_t fd = sys_openat(AT_FDCWD, path, O_RDONLY, 0);
    if (fd < 0) return fd;
    size_t total = 0;
    while (total < cap) {
        int64_t r = sys_read((int)fd, dst + total, cap - total);
        if (r == -EINTR) continue;
        if (r < 0) {
            (void)sys_close((int)fd);
            return r;
        }
        if (r == 0) break;
        total += (size_t)r;
    }
    (void)sys_close((int)fd);
    *out_len = total;
    return 0;
}

static void emit_file_tlv(uint16_t type, const char *path, int replace_nul) {
    TlvCursor c;
    if (!tlv_begin(&c, type)) return;

    int64_t fd = sys_openat(AT_FDCWD, path, O_RDONLY, 0);
    if (fd < 0) {
        c.flags |= GATE1_TLV_FLAG_ERROR;
        tlv_append_str(&c, "ERR:");
        tlv_append_i64(&c, fd);
        tlv_append_char(&c, '\n');
        tlv_end(&c);
        return;
    }

    for (;;) {
        int64_t r = sys_read((int)fd, g_scratch, sizeof(g_scratch));
        if (r == -EINTR) continue;
        if (r < 0) {
            c.flags |= GATE1_TLV_FLAG_ERROR;
            tlv_append_str(&c, "\nERR:");
            tlv_append_i64(&c, r);
            tlv_append_char(&c, '\n');
            break;
        }
        if (r == 0) break;
        if (replace_nul) {
            for (int64_t i = 0; i < r; i++) {
                if (g_scratch[i] == '\0') g_scratch[i] = ' ';
            }
        }
        tlv_append_bytes(&c, g_scratch, (size_t)r);
    }

    (void)sys_close((int)fd);
    tlv_end(&c);
}

static void emit_maps_filtered(void) {
    static const char needles[][12] = {
        "appFw.so",
        "libJiritsu",
        "libmpr",
        "libsencore",
        "libJit",
    };

    TlvCursor c;
    if (!tlv_begin(&c, GATE1_TLV_PROC_SELF_MAPS_FILTERED)) return;

    int64_t fd = sys_openat(AT_FDCWD, "/proc/self/maps", O_RDONLY, 0);
    if (fd < 0) {
        c.flags |= GATE1_TLV_FLAG_ERROR;
        tlv_append_str(&c, "ERR:");
        tlv_append_i64(&c, fd);
        tlv_append_char(&c, '\n');
        tlv_end(&c);
        return;
    }

    char line_buf[1024];
    size_t line_len = 0;
    int line_clipped = 0;

    for (;;) {
        int64_t r = sys_read((int)fd, g_scratch, sizeof(g_scratch));
        if (r == -EINTR) continue;
        if (r < 0) {
            c.flags |= GATE1_TLV_FLAG_ERROR;
            tlv_append_str(&c, "ERR:");
            tlv_append_i64(&c, r);
            tlv_append_char(&c, '\n');
            break;
        }
        if (r == 0) break;

        for (int64_t i = 0; i < r; i++) {
            char ch = (char)g_scratch[i];
            if (ch == '\n') {
                for (size_t k = 0; k < sizeof(needles) / sizeof(needles[0]); k++) {
                    if (str_contains(line_buf, line_len, needles[k])) {
                        tlv_append_bytes(&c, line_buf, line_len);
                        tlv_append_char(&c, '\n');
                        break;
                    }
                }
                line_len = 0;
                line_clipped = 0;
            } else if (!line_clipped) {
                if (line_len < sizeof(line_buf)) {
                    line_buf[line_len++] = ch;
                } else {
                    line_clipped = 1;
                }
            }
        }
    }

    if (line_len > 0) {
        for (size_t k = 0; k < sizeof(needles) / sizeof(needles[0]); k++) {
            if (str_contains(line_buf, line_len, needles[k])) {
                tlv_append_bytes(&c, line_buf, line_len);
                tlv_append_char(&c, '\n');
                break;
            }
        }
    }

    (void)sys_close((int)fd);
    tlv_end(&c);
}

static void append_trimmed_content(TlvCursor *c, const char *path) {
    size_t n = 0;
    int64_t rc = read_entire_small_file(path, g_scratch, sizeof(g_scratch), &n);
    if (rc < 0) {
        tlv_append_str(c, "ERR:");
        tlv_append_i64(c, rc);
        return;
    }
    while (n > 0 && (g_scratch[n - 1] == '\n' || g_scratch[n - 1] == '\r')) {
        n--;
    }
    for (size_t i = 0; i < n; i++) {
        uint8_t b = g_scratch[i];
        if (b == '\0') g_scratch[i] = ' ';
    }
    tlv_append_bytes(c, g_scratch, n);
}

static void emit_sys_power_wbi(void) {
    static const char paths[][28] = {
        "/sys/power/image_mode",
        "/sys/power/image_dev",
        "/sys/power/image_mem",
    };
    static const char keys[][16] = {
        "image_mode=",
        "image_dev=",
        "image_mem=",
    };

    TlvCursor c;
    if (!tlv_begin(&c, GATE1_TLV_SYS_POWER_WBI)) return;

    for (size_t i = 0; i < 3; i++) {
        tlv_append_str(&c, keys[i]);
        append_trimmed_content(&c, paths[i]);
        tlv_append_char(&c, '\n');
    }

    tlv_end(&c);
}

static void append_dir_listing(TlvCursor *c, const char *dir_path, const char *entry_prefix,
                               const char *filter_a, const char *filter_b) {
    int64_t fd = sys_openat(AT_FDCWD, dir_path, O_RDONLY | O_DIRECTORY, 0);
    tlv_append_str(c, "[DIR ");
    tlv_append_str(c, dir_path);
    tlv_append_str(c, " rc=");
    tlv_append_i64(c, fd < 0 ? fd : 0);
    tlv_append_str(c, "]\n");
    if (fd < 0) return;

    for (;;) {
        int64_t nread = sys_getdents64((int)fd, g_dent_buf, sizeof(g_dent_buf));
        if (nread == -EINTR) continue;
        if (nread <= 0) break;

        size_t pos = 0;
        while (pos + 19 <= (size_t)nread) {
            uint16_t reclen = 0;
            memcpy(&reclen, g_dent_buf + pos + 16, 2);
            if (reclen < 19 || pos + reclen > (size_t)nread) break;
            uint8_t dtype = g_dent_buf[pos + 18];
            const char *name = (const char *)(g_dent_buf + pos + 19);
            size_t max_name = reclen - 19;
            size_t nlen = 0;
            while (nlen < max_name && name[nlen] != '\0') nlen++;
            if (nlen > 0 && nlen < max_name) {
                int is_dot = (nlen == 1 && name[0] == '.') ||
                             (nlen == 2 && name[0] == '.' && name[1] == '.');
                if (!is_dot) {
                    int match = 1;
                    if (filter_a || filter_b) {
                        match = (filter_a && str_starts_with(name, filter_a)) ||
                                (filter_b && str_starts_with(name, filter_b));
                    }
                    if (match) {
                        if (entry_prefix) tlv_append_str(c, entry_prefix);
                        tlv_append_bytes(c, name, nlen);
                        tlv_append_str(c, "\ttype=");
                        tlv_append_u64(c, (uint64_t)dtype);
                        tlv_append_char(c, '\n');
                    }
                }
            }
            pos += reclen;
        }
    }
    (void)sys_close((int)fd);
}

static void emit_proc_udm_info(void) {
    TlvCursor c;
    if (!tlv_begin(&c, GATE1_TLV_PROC_UDM_INFO)) return;

    append_dir_listing(&c, "/proc/udm", NULL, NULL, NULL);

    size_t n = 0;
    int64_t rc = read_entire_small_file("/proc/udm/upm_bootmode", g_scratch, sizeof(g_scratch), &n);
    tlv_append_str(&c, "[FILE /proc/udm/upm_bootmode rc=");
    tlv_append_i64(&c, rc);
    tlv_append_str(&c, "]\n");
    if (rc == 0) {
        while (n > 0 && (g_scratch[n - 1] == '\n' || g_scratch[n - 1] == '\r')) n--;
        tlv_append_bytes(&c, g_scratch, n);
        tlv_append_char(&c, '\n');
    }

    tlv_end(&c);
}

static void emit_dev_and_sys_list(void) {
    static const char bin_paths[][32] = {
        "/usr/bin/bootin.elf",
        "/usr/bin/bootin.real.elf",
        "/usr/bin/sen.elf",
        "/usr/bin/gpioctrl.elf",
        "/usr/bin/up.sh",
    };

    TlvCursor c;
    if (!tlv_begin(&c, GATE1_TLV_DEV_AND_SYS_LIST)) return;

    append_dir_listing(&c, "/dev", "/dev/", "mmc", "nflash");
    append_dir_listing(&c, "/dev/input", "/dev/input/", NULL, NULL);
    append_dir_listing(&c, "/sys/class/leds", "/sys/class/leds/", NULL, NULL);

    tlv_append_str(&c, "[STAT]\n");
    struct k_stat st;
    for (size_t i = 0; i < sizeof(bin_paths) / sizeof(bin_paths[0]); i++) {
        memset(&st, 0, sizeof(st));
        int64_t rc = sys_newfstatat(AT_FDCWD, bin_paths[i], &st, 0);
        tlv_append_str(&c, bin_paths[i]);
        tlv_append_str(&c, "\trc=");
        tlv_append_i64(&c, rc);
        tlv_append_str(&c, "\tsize=");
        tlv_append_i64(&c, rc == 0 ? st.st_size : 0);
        tlv_append_str(&c, "\tmode=0x");
        tlv_append_u64_hex(&c, rc == 0 ? (uint64_t)st.st_mode : 0u);
        tlv_append_char(&c, '\n');
    }

    tlv_end(&c);
}

static void emit_setting_tree(void) {
    static const char dirs[][24] = {
        "/setting",
        "/setting/mode",
        "/setting/sen",
        "/setting/a7c2_guard",
    };

    TlvCursor c;
    if (!tlv_begin(&c, GATE1_TLV_SETTING_TREE)) return;

    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        append_dir_listing(&c, dirs[i], NULL, NULL, NULL);
    }

    size_t n = 0;
    int64_t rc = read_entire_small_file("/setting/mode/dmode", g_scratch, 256u, &n);
    tlv_append_str(&c, "[FILE /setting/mode/dmode rc=");
    tlv_append_i64(&c, rc);
    tlv_append_str(&c, " len=");
    tlv_append_u64(&c, (uint64_t)n);
    tlv_append_str(&c, "]\n");
    if (rc == 0) {
        tlv_append_str(&c, "dmode_hex=");
        tlv_append_hex(&c, g_scratch, n);
        tlv_append_str(&c, "\ndmode_ascii=");
        for (size_t i = 0; i < n; i++) {
            uint8_t b = g_scratch[i];
            if (b >= 0x20 && b <= 0x7e) {
                tlv_append_char(&c, (char)b);
            } else if (b != '\n' && b != '\r') {
                tlv_append_char(&c, '.');
            }
        }
        tlv_append_char(&c, '\n');
    }

    tlv_end(&c);
}

static void emit_statfs_entries(void) {
    static const char paths[][16] = {
        "/",
        "/usr",
        "/cp",
        "/system",
        "/setting",
        "/tmp",
        "/tmp/jiritsu",
    };

    TlvCursor c;
    if (!tlv_begin(&c, GATE1_TLV_STATFS_ENTRIES)) return;

    struct k_statfs sfs;
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        memset(&sfs, 0, sizeof(sfs));
        int64_t rc = sys_statfs(paths[i], &sfs);
        tlv_append_str(&c, paths[i]);
        tlv_append_char(&c, '\t');
        tlv_append_i64(&c, rc);
        tlv_append_char(&c, '\t');
        tlv_append_u64(&c, rc == 0 ? (uint64_t)sfs.f_bsize : 0u);
        tlv_append_char(&c, '\t');
        tlv_append_u64(&c, rc == 0 ? sfs.f_blocks : 0u);
        tlv_append_char(&c, '\t');
        tlv_append_u64(&c, rc == 0 ? sfs.f_bfree : 0u);
        tlv_append_char(&c, '\t');
        tlv_append_u64(&c, rc == 0 ? sfs.f_bavail : 0u);
        tlv_append_char(&c, '\n');
    }

    tlv_end(&c);
}

static void emit_block_superblock_probes(void) {
    static const char devs[][16] = {
        "/dev/mmca1",
        "/dev/mmca2",
    };

    TlvCursor c;
    if (!tlv_begin(&c, GATE1_TLV_BLOCK_SUPERBLOCK_PROBES)) return;

    for (size_t i = 0; i < sizeof(devs) / sizeof(devs[0]); i++) {
        int64_t open_rc = 0;
        size_t total_read = 0;
        const char *fs_guess = "UNKNOWN";

        int64_t fd = sys_openat(AT_FDCWD, devs[i], O_RDONLY, 0);
        if (fd < 0) {
            open_rc = fd;
        } else {
            memset(g_sb_buf, 0, sizeof(g_sb_buf));
            while (total_read < sizeof(g_sb_buf)) {
                int64_t r = sys_read((int)fd, g_sb_buf + total_read, sizeof(g_sb_buf) - total_read);
                if (r == -EINTR) continue;
                if (r < 0) {
                    if (total_read == 0) open_rc = r;
                    break;
                }
                if (r == 0) break;
                total_read += (size_t)r;
            }
            (void)sys_close((int)fd);

            if (total_read >= 11u && mem_eq(g_sb_buf + 3, "EXFAT   ", 8)) {
                fs_guess = "EXFAT";
            } else if (total_read >= 87u && mem_eq(g_sb_buf + 82, "FAT32", 5)) {
                fs_guess = "FAT32";
            } else if (total_read >= 57u && mem_eq(g_sb_buf + 54, "FAT", 3)) {
                fs_guess = "FAT";
            } else if (total_read >= 1082u && g_sb_buf[1080] == 0x53u && g_sb_buf[1081] == 0xefu) {
                fs_guess = "EXT2";
            }
        }

        tlv_append_str(&c, devs[i]);
        tlv_append_char(&c, '\t');
        tlv_append_i64(&c, open_rc);
        tlv_append_char(&c, '\t');
        tlv_append_u64(&c, (uint64_t)total_read);
        tlv_append_char(&c, '\t');
        tlv_append_str(&c, fs_guess);
        tlv_append_char(&c, '\t');
        if (total_read > 0) {
            size_t hlen = total_read < 16u ? total_read : 16u;
            tlv_append_hex(&c, g_sb_buf, hlen);
        } else {
            tlv_append_char(&c, '-');
        }
        tlv_append_char(&c, '\t');
        if (total_read >= 1082u) {
            tlv_append_hex(&c, g_sb_buf + 1080, 2);
        } else {
            tlv_append_char(&c, '-');
        }
        tlv_append_char(&c, '\n');
    }

    tlv_end(&c);
}

static void emit_file_sha256_entries(void) {
    static const char targets[][48] = {
        "/usr/bin/bootin.elf",
        "/usr/lib/appFw.so",
        "/usr/lib/libmpr.so",
        "/system/av-cam.bin",
        "/cp/cpapp-b.bin",
        "/usr/share/app/image_00_32_IPSX.uxc",
    };

    TlvCursor c;
    if (!tlv_begin(&c, GATE1_TLV_FILE_SHA256_ENTRIES)) return;

    int all_ok = 1;
    Sha256Ctx ctx;
    uint8_t digest[32];

    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
        int64_t fd = sys_openat(AT_FDCWD, targets[i], O_RDONLY, 0);
        int64_t rc = 0;
        uint64_t total_size = 0;
        if (fd < 0) {
            rc = fd;
            all_ok = 0;
        } else {
            sha256_init(&ctx);
            for (;;) {
                int64_t r = sys_read((int)fd, g_hash_buf, sizeof(g_hash_buf));
                if (r == -EINTR) continue;
                if (r < 0) {
                    rc = r;
                    all_ok = 0;
                    break;
                }
                if (r == 0) break;
                sha256_update(&ctx, g_hash_buf, (size_t)r);
                total_size += (uint64_t)r;
            }
            (void)sys_close((int)fd);
            if (rc == 0) {
                sha256_final(&ctx, digest);
            }
        }

        tlv_append_str(&c, targets[i]);
        tlv_append_char(&c, '\t');
        tlv_append_i64(&c, rc);
        tlv_append_char(&c, '\t');
        tlv_append_u64(&c, rc == 0 ? total_size : 0u);
        tlv_append_char(&c, '\t');
        if (rc == 0) {
            tlv_append_hex(&c, digest, 32);
        } else {
            tlv_append_char(&c, '-');
        }
        tlv_append_char(&c, '\n');
    }

    if (all_ok) {
        g_hdr.flags |= GATE1_FLAG_ALL_HASHES_OK;
    }

    tlv_end(&c);
}

static size_t build_proc_path(char *out, size_t cap, const char *pid, const char *leaf) {
    size_t pos = 0;
    const char *pfx = "/proc/";
    while (*pfx && pos + 1 < cap) out[pos++] = *pfx++;
    while (*pid && pos + 1 < cap) out[pos++] = *pid++;
    if (pos + 1 < cap) out[pos++] = '/';
    while (*leaf && pos + 1 < cap) out[pos++] = *leaf++;
    out[pos] = '\0';
    return pos;
}

static void extract_threads_field(const char *status_buf, size_t len, char *out, size_t out_cap) {
    size_t i = 0;
    out[0] = '?';
    out[1] = '\0';
    while (i < len) {
        if ((i == 0 || status_buf[i - 1] == '\n') &&
            i + 8 <= len && mem_eq(status_buf + i, "Threads:", 8)) {
            size_t j = i + 8;
            while (j < len && (status_buf[j] == ' ' || status_buf[j] == '\t')) j++;
            size_t k = 0;
            while (j < len && status_buf[j] != '\n' && status_buf[j] != '\r' && k + 1 < out_cap) {
                out[k++] = status_buf[j++];
            }
            if (k > 0) out[k] = '\0';
            return;
        }
        i++;
    }
}

static void emit_proc_key_pids(void) {
    static const char matchers[][8] = {
        "im.elf",
        "sen.elf",
        "bootin",
        "getty",
    };

    TlvCursor c;
    if (!tlv_begin(&c, GATE1_TLV_PROC_KEY_PIDS)) return;

    int64_t pfd = sys_openat(AT_FDCWD, "/proc", O_RDONLY | O_DIRECTORY, 0);
    if (pfd < 0) {
        c.flags |= GATE1_TLV_FLAG_ERROR;
        tlv_append_str(&c, "ERR:");
        tlv_append_i64(&c, pfd);
        tlv_append_char(&c, '\n');
        tlv_end(&c);
        return;
    }

    char pid_str[24];
    char pbuf[64];
    char cmdline_buf[512];
    char threads_buf[24];

    for (;;) {
        int64_t nread = sys_getdents64((int)pfd, g_dent_buf, sizeof(g_dent_buf));
        if (nread == -EINTR) continue;
        if (nread <= 0) break;

        size_t pos = 0;
        while (pos + 19 <= (size_t)nread) {
            uint16_t reclen = 0;
            memcpy(&reclen, g_dent_buf + pos + 16, 2);
            if (reclen < 19 || pos + reclen > (size_t)nread) break;

            const char *name = (const char *)(g_dent_buf + pos + 19);
            size_t max_name = reclen - 19;
            size_t nlen = 0;
            while (nlen < max_name && name[nlen] != '\0') nlen++;
            if (nlen > 0 && nlen < max_name && nlen < sizeof(pid_str)) {
                memcpy(pid_str, name, nlen);
                pid_str[nlen] = '\0';
                if (is_ascii_digits(pid_str)) {
                    build_proc_path(pbuf, sizeof(pbuf), pid_str, "cmdline");
                    size_t clen = 0;
                    if (read_entire_small_file(pbuf, (uint8_t *)cmdline_buf, sizeof(cmdline_buf) - 1, &clen) == 0 && clen > 0) {
                        for (size_t k = 0; k < clen; k++) {
                            if (cmdline_buf[k] == '\0') cmdline_buf[k] = ' ';
                        }
                        while (clen > 0 && (cmdline_buf[clen - 1] == ' ' || cmdline_buf[clen - 1] == '\n')) {
                            clen--;
                        }
                        cmdline_buf[clen] = '\0';

                        int matched = 0;
                        for (size_t m = 0; m < sizeof(matchers) / sizeof(matchers[0]); m++) {
                            if (str_contains(cmdline_buf, clen, matchers[m])) {
                                matched = 1;
                                break;
                            }
                        }
                        if (matched) {
                            build_proc_path(pbuf, sizeof(pbuf), pid_str, "status");
                            size_t slen = 0;
                            if (read_entire_small_file(pbuf, g_scratch, sizeof(g_scratch), &slen) == 0) {
                                extract_threads_field((const char *)g_scratch, slen, threads_buf, sizeof(threads_buf));
                            } else {
                                threads_buf[0] = '?';
                                threads_buf[1] = '\0';
                            }
                            tlv_append_str(&c, pid_str);
                            tlv_append_char(&c, '\t');
                            tlv_append_str(&c, threads_buf);
                            tlv_append_char(&c, '\t');
                            tlv_append_bytes(&c, cmdline_buf, clen);
                            tlv_append_char(&c, '\n');
                        }
                    }
                }
            }
            pos += reclen;
        }
    }

    (void)sys_close((int)pfd);
    tlv_end(&c);
}

static void emit_precheck_errnos(void) {
    TlvCursor c;
    if (!tlv_begin(&c, GATE1_TLV_PRECHECK_ERRNOS)) return;
    tlv_append_str(&c, "etc_ld_so_preload_rc=");
    tlv_append_i64(&c, g_preload_rc);
    tlv_append_str(&c, "\ntmp_jbusy_rc=");
    tlv_append_i64(&c, g_jbusy_rc);
    tlv_append_char(&c, '\n');
    tlv_end(&c);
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

static void __attribute__((noreturn)) run_probe_child(void) {
    g_hdr.child_pid = (int32_t)sys_getpid();
    g_payload_len = 0;

    emit_file_tlv(GATE1_TLV_PROC_SELF_STATUS, "/proc/self/status", 0);
    emit_file_tlv(GATE1_TLV_PROC_VERSION, "/proc/version", 0);
    emit_file_tlv(GATE1_TLV_PROC_MOUNTS, "/proc/mounts", 0);
    emit_file_tlv(GATE1_TLV_PROC_MODULES, "/proc/modules", 0);
    emit_file_tlv(GATE1_TLV_PROC_PARTITIONS, "/proc/partitions", 0);
    emit_file_tlv(GATE1_TLV_PROC_FILESYSTEMS, "/proc/filesystems", 0);
    emit_file_tlv(GATE1_TLV_PROC_UPTIME, "/proc/uptime", 0);
    emit_file_tlv(GATE1_TLV_PROC_SELF_CMDLINE, "/proc/self/cmdline", 1);
    emit_maps_filtered();
    emit_sys_power_wbi();
    emit_proc_udm_info();
    emit_dev_and_sys_list();
    emit_setting_tree();
    emit_statfs_entries();
    emit_block_superblock_probes();
    emit_file_sha256_entries();
    emit_proc_key_pids();
    emit_precheck_errnos();

    g_hdr.payload_size = g_payload_len;
    g_hdr.payload_crc32 = crc32_update(0, g_payload, g_payload_len);

    int64_t fd = sys_openat(AT_FDCWD, GATE1_PATH_REPORT_TMP, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        int64_t rc = write_exact_all((int)fd, &g_hdr, sizeof(g_hdr));
        if (rc == 0) {
            rc = write_exact_all((int)fd, g_payload, g_payload_len);
        }
        if (rc == 0) {
            (void)sys_fsync((int)fd);
        }
        (void)sys_close((int)fd);
        if (rc == 0) {
            (void)sys_renameat(AT_FDCWD, GATE1_PATH_REPORT_TMP, AT_FDCWD, GATE1_PATH_REPORT);
        }
    }

    sys_exit_group(0);
}

static void __attribute__((noinline)) gate1_after_unlink(int64_t unlink_rc) {
    struct k_stat st;

    memset(&g_hdr, 0, sizeof(g_hdr));
    memcpy(g_hdr.magic, GATE1_REPORT_MAGIC, 8);
    g_hdr.version = GATE1_ABI_VERSION;
    g_hdr.header_size = GATE1_HEADER_SIZE;
    g_hdr.unlink_rc = unlink_rc;
    g_hdr.parent_pid = (int32_t)sys_getpid();
    g_hdr.child_pid = -1;
    g_hdr.euid = (uint32_t)sys_geteuid();

    memset(&st, 0, sizeof(st));
    g_preload_rc = sys_newfstatat(AT_FDCWD, GATE1_PATH_PRELOAD, &st, 0);
    if (g_preload_rc == -ENOENT) {
        g_hdr.flags |= GATE1_FLAG_PRELOAD_ABSENT;
    }

    memset(&st, 0, sizeof(st));
    g_jbusy_rc = sys_newfstatat(AT_FDCWD, GATE1_PATH_JBUSY, &st, 0);
    if (g_jbusy_rc == -ENOENT) {
        g_hdr.flags |= GATE1_FLAG_JBUSY_ABSENT;
    }

    int64_t nfd = sys_openat(AT_FDCWD, GATE1_PATH_NONCE, O_RDONLY, 0);
    if (nfd >= 0) {
        size_t got = 0;
        while (got < GATE1_NONCE_SIZE) {
            int64_t r = sys_read((int)nfd, g_hdr.nonce + got, GATE1_NONCE_SIZE - got);
            if (r == -EINTR) continue;
            if (r <= 0) break;
            got += (size_t)r;
        }
        (void)sys_close((int)nfd);
        if (got == GATE1_NONCE_SIZE) {
            g_hdr.flags |= GATE1_FLAG_NONCE_OK;
        }
    }

    /* Remove stale report files before cloning so host polling never reads an old report */
    (void)sys_unlinkat(AT_FDCWD, GATE1_PATH_REPORT_TMP, 0);
    (void)sys_unlinkat(AT_FDCWD, GATE1_PATH_REPORT, 0);

    int64_t child = sys_clone_fork();
    if (child == 0) {
        run_probe_child();
    }
    /* Parent returns immediately to dlopen()/dlclose() without blocking USB daemon */
}

__attribute__((visibility("default"))) void _init(void) {
    /* MANDATORY SAFETY: First syscall self-unlinks /tmp/jiritsu/libJit.so */
    int64_t unlink_rc = sys_unlinkat(AT_FDCWD, GATE1_PATH_SELF, 0);
    gate1_after_unlink(unlink_rc);
}
