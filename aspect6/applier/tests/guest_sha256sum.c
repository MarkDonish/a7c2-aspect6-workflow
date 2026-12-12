/* Read-only whole-file evidence from the emulated guest. */
#include <stdio.h>
#include "sha256.h"

int main(int argc, char **argv) {
    if (argc != 2) return 1;
    FILE *file = fopen(argv[1], "rb");
    if (!file) return 1;
    Sha256Ctx ctx;
    unsigned char block[8192], digest[32];
    size_t n;
    sha256_init(&ctx);
    while ((n = fread(block, 1, sizeof(block), file)) != 0)
        sha256_update(&ctx, block, n);
    int failed = ferror(file);
    if (fclose(file) != 0 || failed) return 1;
    sha256_final(&ctx, digest);
    for (size_t i = 0; i < sizeof(digest); ++i)
        printf("%02x", (unsigned)digest[i]);
    printf("  %s\n", argv[1]);
    return 0;
}
