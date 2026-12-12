#ifndef A7C2_SYSCALLS_H
#define A7C2_SYSCALLS_H

#include <stddef.h>
#include <stdint.h>

/* Linux asm-generic/unistd.h syscall numbers for AArch64 */
#define SYS_mkdirat      34
#define SYS_unlinkat     35
#define SYS_umount2      39
#define SYS_mount        40
#define SYS_ftruncate    46
#define SYS_openat       56
#define SYS_close        57
#define SYS_getdents64   61
#define SYS_lseek        62
#define SYS_read         63
#define SYS_write        64
#define SYS_pread64      67
#define SYS_pwrite64     68
#define SYS_fstat        80
#define SYS_sync         81
#define SYS_fsync        82
#define SYS_exit_group   94
#define SYS_nanosleep    101
#define SYS_reboot       142
#define SYS_clone        220
#define SYS_execve       221

#define AT_FDCWD         (-100)
#define AT_REMOVEDIR     0x200
#define O_RDONLY         0
#define O_WRONLY         1
#define O_RDWR           2
#define O_CREAT          0x40
#define O_TRUNC          0x200

#define SEEK_SET         0
#define SEEK_END         2

#define MS_RDONLY        1UL
#define MS_REMOUNT       32UL
#define MS_BIND          4096UL

#define SIGCHLD          17UL

#define LINUX_REBOOT_MAGIC1      0xfee1deadU
#define LINUX_REBOOT_MAGIC2      0x28121969U
#define LINUX_REBOOT_CMD_RESTART 0x01234567U

#define EINTR            4
#define ENOENT           2
#define EIO              5
#define ENODEV           19
#define EINVAL           22
#define EFBIG            27
#define ENOTEMPTY        39
#define EILSEQ           84
#define ETIMEDOUT        110

typedef struct KernelTimespec {
    int64_t tv_sec;
    int64_t tv_nsec;
} KernelTimespec;

static inline int64_t sc6(int64_t nr, int64_t a0, int64_t a1, int64_t a2,
                          int64_t a3, int64_t a4, int64_t a5) {
    register int64_t x0 __asm__("x0") = a0;
    register int64_t x1 __asm__("x1") = a1;
    register int64_t x2 __asm__("x2") = a2;
    register int64_t x3 __asm__("x3") = a3;
    register int64_t x4 __asm__("x4") = a4;
    register int64_t x5 __asm__("x5") = a5;
    register int64_t x8 __asm__("x8") = nr;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory", "cc");
    return x0;
}

static inline int64_t sys_openat(int dirfd, const char *path, int flags, int mode) {
    return sc6(SYS_openat, dirfd, (int64_t)path, flags, mode, 0, 0);
}

static inline int64_t sys_close(int fd) {
    return sc6(SYS_close, fd, 0, 0, 0, 0, 0);
}

static inline int64_t sys_read(int fd, void *buf, size_t n) {
    return sc6(SYS_read, fd, (int64_t)buf, (int64_t)n, 0, 0, 0);
}

static inline int64_t sys_getdents64(int fd, void *dirp, size_t count) {
    return sc6(SYS_getdents64, fd, (int64_t)dirp, (int64_t)count, 0, 0, 0);
}

static inline int64_t sys_write(int fd, const void *buf, size_t n) {
    return sc6(SYS_write, fd, (int64_t)buf, (int64_t)n, 0, 0, 0);
}

static inline int64_t sys_pread64(int fd, void *buf, size_t n, uint64_t off) {
    return sc6(SYS_pread64, fd, (int64_t)buf, (int64_t)n, (int64_t)off, 0, 0);
}

static inline int64_t sys_pwrite64(int fd, const void *buf, size_t n, uint64_t off) {
    return sc6(SYS_pwrite64, fd, (int64_t)buf, (int64_t)n, (int64_t)off, 0, 0);
}

static inline int64_t sys_lseek(int fd, int64_t offset, int whence) {
    return sc6(SYS_lseek, fd, offset, whence, 0, 0, 0);
}

static inline int64_t sys_ftruncate(int fd, uint64_t length) {
    return sc6(SYS_ftruncate, fd, (int64_t)length, 0, 0, 0, 0);
}

static inline int64_t sys_fsync(int fd) {
    return sc6(SYS_fsync, fd, 0, 0, 0, 0, 0);
}

static inline void sys_sync(void) {
    (void)sc6(SYS_sync, 0, 0, 0, 0, 0, 0);
}

static inline int64_t sys_mkdirat(int dirfd, const char *path, int mode) {
    return sc6(SYS_mkdirat, dirfd, (int64_t)path, mode, 0, 0, 0);
}

static inline int64_t sys_unlinkat(int dirfd, const char *path, int flags) {
    return sc6(SYS_unlinkat, dirfd, (int64_t)path, flags, 0, 0, 0);
}

static inline int64_t sys_mount(const char *src, const char *tgt, const char *fstype,
                                unsigned long flags, const void *data) {
    return sc6(SYS_mount, (int64_t)src, (int64_t)tgt, (int64_t)fstype,
               (int64_t)flags, (int64_t)data, 0);
}

static inline int64_t sys_umount2(const char *tgt, int flags) {
    return sc6(SYS_umount2, (int64_t)tgt, flags, 0, 0, 0, 0);
}

static inline int64_t sys_nanosleep(int64_t sec) {
    KernelTimespec req = {sec, 0};
    return sc6(SYS_nanosleep, (int64_t)&req, 0, 0, 0, 0, 0);
}

static inline int64_t sys_clone_fork(void) {
    return sc6(SYS_clone, (int64_t)SIGCHLD, 0, 0, 0, 0, 0);
}

static inline int64_t sys_execve(const char *path, char *const argv[], char *const envp[]) {
    return sc6(SYS_execve, (int64_t)path, (int64_t)argv, (int64_t)envp, 0, 0, 0);
}

static inline void __attribute__((noreturn)) sys_reboot_restart(void) {
    (void)sc6(SYS_reboot, (int64_t)(uint64_t)LINUX_REBOOT_MAGIC1,
              (int64_t)(uint64_t)LINUX_REBOOT_MAGIC2,
              (int64_t)(uint64_t)LINUX_REBOOT_CMD_RESTART, 0, 0, 0);
    for (;;) {
        (void)sc6(SYS_exit_group, 1, 0, 0, 0, 0, 0);
    }
}

static inline void __attribute__((noreturn)) sys_exit_group(int code) {
    for (;;) {
        (void)sc6(SYS_exit_group, code, 0, 0, 0, 0, 0);
    }
}

/* Freestanding memory/string helpers (including compiler-emitted symbols) */
__attribute__((used))
void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    uint8_t v = (uint8_t)c;
    for (size_t i = 0; i < n; i++) {
        d[i] = v;
    }
    return dst;
}

__attribute__((used))
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) {
        d[i] = s[i];
    }
    return dst;
}

__attribute__((used))
void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) {
        for (size_t i = 0; i < n; i++) d[i] = s[i];
    } else if (d > s) {
        for (size_t i = n; i > 0; i--) d[i - 1] = s[i - 1];
    }
    return dst;
}

__attribute__((used))
int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *x = (const uint8_t *)a;
    const uint8_t *y = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        if (x[i] != y[i]) return (int)x[i] - (int)y[i];
    }
    return 0;
}

static inline int mem_eq(const void *a, const void *b, size_t n) {
    return memcmp(a, b, n) == 0;
}

static inline size_t str_len(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static inline int str_starts_with(const char *s, const char *prefix) {
    while (*prefix) {
        if (*s++ != *prefix++) return 0;
    }
    return 1;
}

static inline int mem_contains(const uint8_t *hay, size_t hay_len, const char *needle) {
    size_t nlen = str_len(needle);
    if (nlen == 0) return 1;
    if (hay_len < nlen) return 0;
    for (size_t i = 0; i <= hay_len - nlen; i++) {
        if (memcmp(hay + i, needle, nlen) == 0) return 1;
    }
    return 0;
}

static inline int path_has_dotdot(const char *p) {
    for (size_t i = 0; p[i]; i++) {
        if (p[i] == '.' && p[i + 1] == '.') {
            if ((i == 0 || p[i - 1] == '/') && (p[i + 2] == '\0' || p[i + 2] == '/')) {
                return 1;
            }
        }
    }
    return 0;
}

static inline int path_is_safe_target(const char *p) {
    if (!p || p[0] != '/' || path_has_dotdot(p)) {
        return 0;
    }
    return str_starts_with(p, "/usr/") ||
           str_starts_with(p, "/system/") ||
           str_starts_with(p, "/cp/") ||
           str_starts_with(p, "/setting/");
}

static inline uint32_t align4(uint32_t v) {
    return (v + 3u) & ~3u;
}

/* IEEE CRC-32 (polynomial 0xEDB88320, bitwise for minimal binary footprint) */
static inline uint32_t crc32_update(uint32_t crc, const uint8_t *buf, size_t n) {
    uint32_t c = ~crc;
    for (size_t i = 0; i < n; i++) {
        c ^= buf[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = -(c & 1u);
            c = (c >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~c;
}

#endif
