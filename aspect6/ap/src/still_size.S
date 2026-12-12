.arch armv8-a+fp
.text
.balign 4

/* Hook 35 (0x02d46dbc): recognize the 18 added sizes in either orientation. */
.global aspect_native_still_size
.type aspect_native_still_size,%function
aspect_native_still_size:
    cbz x0, .Lnative
    ldr w8, [x0]
    cbnz w8, .Lnative
    ldr w8, [x0, #0xb84]
    cbz w8, .Lnative
    ldr w9, [x0, #0xb88]
    cbz w9, .Lnative
    cmp w8, w9
    csel w14, w8, w9, hs
    csel w9, w9, w8, hs
    mov w8, w14
    adr x10, aspect_main_dimensions
    mov x11, #18
1:
    ldrh w12, [x10], #2
    ldrh w13, [x10], #2
    cmp w8, w12
    ccmp w9, w13, #0, eq
    b.eq .Lvalid
    subs x11, x11, #1
    b.ne 1b
.Lnative:
    stp x29, x30, [sp, #-16]!
    b native_still_size_body
.Lvalid:
    mov w0, #1
    ret
.size aspect_native_still_size, .-aspect_native_still_size

.balign 2
.global aspect_main_dimensions
.type aspect_main_dimensions,%object
aspect_main_dimensions:
.include "dimensions.inc"
.size aspect_main_dimensions, .-aspect_main_dimensions
