/* Test-only adapter for the Sony kernel's loop/FUSE drivers. The guest has no
 * virtio-blk driver. A QEMU NUMA RAM bank maps the same private regular file
 * across cold boots. This exposes four bounded slices as loop backing files.
 * No path or physical address is accepted from an argument. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fuse.h>
#include <linux/loop.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define MIB (1024UL * 1024UL)
#define DISK_BYTES (1024UL * MIB)
#define MAX_IO (128U * 1024U)
static const struct slice { const char *name; size_t start, size; } slices[] = {
    {"usr", 0, 768*MIB}, {"cp", 768*MIB, 32*MIB},
    {"system", 800*MIB, 32*MIB}, {"setting", 832*MIB, 16*MIB},
};
static _Alignas(8) unsigned char request[sizeof(struct fuse_in_header) + MAX_IO + 4096];
static unsigned char read_buffer[MAX_IO];
static unsigned char *disk;
static int fuse_fd;

static void fatal(const char *why) { perror(why); exit(1); }

static void reply(uint64_t unique, int error, const void *buf, size_t n) {
    struct fuse_out_header out = {.len = sizeof(out) + n, .error = -error, .unique = unique};
    struct iovec v[] = {{&out, sizeof(out)}, {(void *)buf, n}};
    if (writev(fuse_fd, v, n ? 2 : 1) != (ssize_t)out.len) fatal("FUSE reply");
}

static struct fuse_attr attributes(uint64_t ino) {
    struct fuse_attr a = {.ino = ino, .nlink = 1, .blksize = 4096};
    if (ino == FUSE_ROOT_ID) {
        a.mode = S_IFDIR | 0700;
        a.nlink = 2;
    } else {
        a.mode = S_IFREG | 0600;
        a.size = slices[ino - 2].size;
        a.blocks = a.size / 512;
    }
    return a;
}

static void dispatch(const struct fuse_in_header *in, size_t length) {
    const void *arg = in + 1;
    uint64_t ino = in->nodeid, id = in->unique;
    if (in->opcode == FUSE_INIT) {
        struct fuse_init_out r = {.major = 7, .minor = 26, .max_write = MAX_IO};
        reply(id, 0, &r, sizeof(r));
    } else if (in->opcode == FUSE_FORGET || in->opcode == FUSE_BATCH_FORGET) {
        return;
    } else if (in->opcode == FUSE_LOOKUP && ino == FUSE_ROOT_ID) {
        for (unsigned i = 0; i < sizeof(slices)/sizeof(slices[0]); i++) {
            if (length == strlen(slices[i].name) + 1 && !memcmp(arg, slices[i].name, length)) {
                struct fuse_entry_out r = {.nodeid = i + 2, .attr = attributes(i + 2)};
                reply(id, 0, &r, sizeof(r));
                return;
            }
        }
        reply(id, ENOENT, NULL, 0);
    } else if (ino < 1 || ino > 5) {
        reply(id, ESTALE, NULL, 0);
    } else if (in->opcode == FUSE_GETATTR) {
        struct fuse_attr_out r = {.attr = attributes(ino)};
        reply(id, 0, &r, sizeof(r));
    } else if (in->opcode == FUSE_OPEN && ino >= 2) {
        struct fuse_open_out r = {.fh = ino, .open_flags = FOPEN_DIRECT_IO};
        reply(id, 0, &r, sizeof(r));
    } else if ((in->opcode == FUSE_READ || in->opcode == FUSE_WRITE) && ino >= 2) {
        const struct slice *s = &slices[ino - 2];
        const struct fuse_read_in *r = arg;
        const struct fuse_write_in *w = arg;
        int write_op = in->opcode == FUSE_WRITE;
        if (length < (write_op ? sizeof(*w) : sizeof(*r))) goto invalid;
        uint64_t off = write_op ? w->offset : r->offset;
        unsigned n = write_op ? w->size : r->size;
        if (n > MAX_IO || off > s->size || n > s->size - off) goto invalid;
        unsigned char *at = disk + s->start + off;
        if (!write_op) {
            memcpy(read_buffer, at, n);
            reply(id, 0, read_buffer, n);
        } else {
            if (length - sizeof(*w) != n) goto invalid;
            memcpy(at, w + 1, n);
            struct fuse_write_out done = {.size = n};
            reply(id, 0, &done, sizeof(done));
        }
    } else if (in->opcode == FUSE_FLUSH || in->opcode == FUSE_FSYNC ||
               in->opcode == FUSE_RELEASE || in->opcode == FUSE_ACCESS) {
        reply(id, 0, NULL, 0);
    } else {
        reply(id, ENOSYS, NULL, 0);
    }
    return;
invalid:
    reply(id, EINVAL, NULL, 0);
}

static void serve(void) {
    for (;;) {
        ssize_t n = read(fuse_fd, request, sizeof(request));
        if (n < 0 && errno == EINTR) continue;
        if (n < (ssize_t)sizeof(struct fuse_in_header)) fatal("FUSE read");
        struct fuse_in_header *h = (struct fuse_in_header *)request;
        if (h->len != (uint32_t)n) fatal("FUSE framing");
        dispatch(h, (size_t)n - sizeof(*h));
    }
}

int main(void) {
    /* Guest /dev/mem only. Check kernel model first, even for manual invocation. */
    char model[80] = {0};
    int dt = open("/proc/device-tree/compatible", O_RDONLY);
    if (dt < 0 || read(dt, model, sizeof(model) - 1) <= 0 ||
        strcmp(model, "linux,dummy-virt")) return 2;
    close(dt);
    if (mknod("/dev/fixture-mem", S_IFCHR | 0600, makedev(1, 1)) ||
        mknod("/dev/fuse", S_IFCHR | 0600, makedev(10, 229))) fatal("test device");
    int fd = open("/dev/fixture-mem", O_RDWR | O_SYNC);
    if (fd < 0) fatal("guest fixture memory");
    disk = mmap(NULL, DISK_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0x600000000ULL);
    if (disk == MAP_FAILED) fatal("guest fixture bank");
    close(fd);
    /* This cookie is random per test disk and outside all filesystem slices. */
    unsigned char cookie[16];
    fd = open("/extra/fixture-id", O_RDONLY);
    if (fd < 0 || read(fd, cookie, sizeof(cookie)) != (ssize_t)sizeof(cookie) ||
        memcmp(disk + DISK_BYTES - sizeof(cookie), cookie, sizeof(cookie))) {
        fputs("Wrong QEMU fixture bank\n", stderr);
        return 2;
    }
    close(fd);
    if (mkdir("/fixture", 0700)) fatal("fixture mountpoint");
    fuse_fd = open("/dev/fuse", O_RDWR);
    if (fuse_fd < 0) fatal("FUSE open");
    char opts[100];
    snprintf(opts, sizeof(opts), "fd=%d,rootmode=40000,user_id=0,group_id=0", fuse_fd);
    if (mount("fixture", "/fixture", "fuse", MS_NOSUID | MS_NODEV, opts)) fatal("FUSE mount");
    pid_t child = fork();
    if (child < 0) fatal("fork");
    if (child == 0) { serve(); return 1; }
    close(fuse_fd);
    for (unsigned i = 0; i < sizeof(slices)/sizeof(slices[0]); i++) {
        char loop[32], raw[32];
        snprintf(loop, sizeof(loop), "/dev/fixture%u", i);
        snprintf(raw, sizeof(raw), "/fixture/%s", slices[i].name);
        if (mknod(loop, S_IFBLK | 0600, makedev(7, i))) fatal("guest loop node");
        int img = open(raw, O_RDWR), dev = open(loop, O_RDWR);
        if (img < 0 || dev < 0 || ioctl(dev, LOOP_SET_FD, img)) fatal("guest loop attach");
        close(img);
        close(dev);
    }
    return 0;
}
