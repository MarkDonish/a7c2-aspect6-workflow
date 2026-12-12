#ifndef A7C2_USR_MOUNT_H
#define A7C2_USR_MOUNT_H

#include "syscalls.h"

#define EBUSY 16

typedef struct UsrMount {
    unsigned long flags;
    char record[512];
} UsrMount;

/* Filesystem-specific options stay with the superblock (NULL remount data).
 * Reapply Linux mount flags explicitly, then compare the complete proc record. */
static unsigned long usr_mount_flags(const char *options) {
    static const struct {
        char name[12];
        unsigned long flag;
    } names[] = {
        {"ro", MS_RDONLY}, {"nosuid", 2UL}, {"nodev", 4UL}, {"noexec", 8UL},
        {"sync", 16UL}, {"mand", 64UL}, {"dirsync", 128UL},
        {"noatime", 1024UL}, {"nodiratime", 2048UL},
        {"relatime", 1UL << 21}, {"iversion", 1UL << 23},
        {"strictatime", 1UL << 24}, {"lazytime", 1UL << 25},
    };
    unsigned long flags = 0;
    while (*options && *options != ' ') {
        const char *end = options;
        while (*end && *end != ',' && *end != ' ') end++;
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            size_t n = (size_t)(end - options);
            if (str_len(names[i].name) == n && mem_eq(options, names[i].name, n)) {
                flags |= names[i].flag;
                break;
            }
        }
        options = *end == ',' ? end + 1 : end;
    }
    return flags;
}

static int64_t usr_mount_read(UsrMount *mount) {
    int64_t fd = sys_openat(AT_FDCWD, "/proc/mounts", O_RDONLY, 0);
    if (fd < 0) return fd;

    char chunk[256], line[sizeof(mount->record)];
    size_t used = 0;
    int overflow = 0;
    int64_t rc = -ENOENT;
    for (;;) {
        int64_t n = sys_read((int)fd, chunk, sizeof(chunk));
        if (n == -EINTR) continue;
        if (n <= 0) {
            if (n < 0) rc = n;
            break;
        }
        for (int64_t i = 0; i < n; i++) {
            if (chunk[i] != '\n') {
                if (used < sizeof(line) - 1) line[used++] = chunk[i];
                else overflow = 1;
                continue;
            }
            line[used] = '\0';
            const char *target = line;
            while (*target && *target != ' ') target++;
            if (*target && str_starts_with(target + 1, "/usr ")) {
                if (overflow || rc == 0) {
                    rc = -EINVAL;
                    goto done;
                }
                const char *options = target + sizeof(" /usr ") - 1;
                while (*options && *options != ' ') options++;
                if (!str_starts_with(options, " ro,") && !str_starts_with(options, " ro ") &&
                    !str_starts_with(options, " rw,") && !str_starts_with(options, " rw ")) {
                    rc = -EINVAL;
                    goto done;
                }
                mount->flags = usr_mount_flags(options + 1);
                memcpy(mount->record, line, used + 1);
                rc = 0;
            }
            used = 0;
            overflow = 0;
        }
    }
done:
    (void)sys_close((int)fd);
    return rc;
}

static int64_t usr_mount_verify(const UsrMount *original) {
    UsrMount current;
    int64_t rc = usr_mount_read(&current);
    if (rc < 0) return rc;
    size_t n = str_len(original->record);
    if (!(current.flags & MS_RDONLY) || current.flags != original->flags ||
        n != str_len(current.record) || !mem_eq(original->record, current.record, n)) {
        return -EIO;
    }
    return 0;
}

static inline int64_t usr_mount_restore(const UsrMount *original) {
    int64_t rc = sys_mount(NULL, "/usr", NULL, MS_REMOUNT | original->flags, NULL);
    if (rc == -EBUSY) {
        /* A short-lived writer may close before the bounded cleanup retry. */
        (void)sys_nanosleep(1);
        rc = sys_mount(NULL, "/usr", NULL, MS_REMOUNT | original->flags, NULL);
    }
    return rc < 0 ? rc : usr_mount_verify(original);
}

#endif
