/* Sony A7C II (ILCE-7CM2 2.01) libmpr.so Aspect6 Cave Hooks
 *
 * Placed in RX code cave at 0x2e4540 (within [0x2e4540, 0x2e5000)).
 *
 * Hook A (hook_a_jpeg_exif_sof0):
 *   Patched at 0x26e898 (entry of libjpeg vtable +0x18 header builder).
 *   Replaces: sub sp, sp, #0xc00 (ff0330d1) -> resumes at 0x26e89c.
 *   Syncs EXIF 0xA002/0xA003 source dimensions from actual JPEG SOF0 header
 *   into libstill's reserved scratch exif_src_area at x0 + 0x10b4 (0xBC bytes),
 *   and redirects add_if_t->exif_src_area_ptr ([x1, #0]) to x0 + 0x10b4.
 *
 * Hook B (hook_b_playback_jpeg_layout):
 *   Patched at 0x26d6d4 (inside libjpeg::get(still::get_if_t*, mpr::StillImage)).
 *   Replaces: mov w0, #2 (40008052) -> resumes at 0x26d6d8.
 *   When b_mainPixelValid != 0 and b_aspectValid == 0, checks (w, h) and rotated
 *   (h, w) against all 18 custom aspect dimension pairs; on match, marks
 *   b_aspectValid = 1 ([meta, #0xc]) and aspect = 0 ([meta, #0x10]).
 */

.text
.balign 16
.global hook_a_jpeg_exif_sof0
.type hook_a_jpeg_exif_sof0,%function
hook_a_jpeg_exif_sof0:
    sub sp, sp, #96
    stp x2, x3, [sp]
    stp x4, x5, [sp, #16]
    stp x6, x7, [sp, #32]
    stp x8, x9, [sp, #48]
    str x10, [sp, #64]
    mrs x10, nzcv
    str x10, [sp, #72]

    cbz x0, .La_done
    add x2, x0, #8
    cmp x1, x2
    b.ne .La_done
    ldr x2, [x1]
    cbz x2, .La_done
    ldr x3, [x1, #0x158]
    cbz x3, .La_done
    ldr w4, [x1, #0x150]
    cmp w4, #21
    b.lo .La_done
    mov w5, #0x800
    cmp w4, w5
    csel w4, w4, w5, lo

    /* Stage 1: Locate SOI (FF D8) or DQT (FF DB) in first 256 bytes */
    mov x5, #0
.La_find_start:
    add x7, x5, #2
    cmp x7, x4
    b.hi .La_done
    ldrb w6, [x3, x5]
    cmp w6, #0xff
    b.ne .La_find_next
    add x7, x3, x5
    ldrb w6, [x7, #1]
    cmp w6, #0xdb
    b.eq .La_marker_walk
    cmp w6, #0xd8
    b.eq .La_soi_found
.La_find_next:
    add x5, x5, #1
    cmp x5, #0x100
    b.lo .La_find_start
    b .La_done

.La_soi_found:
    add x5, x5, #2

.La_marker_walk:
    add x7, x5, #2
    cmp x7, x4
    b.hi .La_done
    add x10, x3, x5
    ldrb w6, [x10]
    cmp w6, #0xff
    b.ne .La_done
    ldrb w6, [x10, #1]
    cmp w6, #0xff
    b.eq .La_skip_fill
    cbz w6, .La_done
    cmp w6, #1
    b.eq .La_skip_tem
    sub w7, w6, #0xd0
    cmp w7, #8
    b.ls .La_done  /* RST0..RST7 and a second SOI are outside the header profile. */
    add x7, x5, #4
    cmp x7, x4
    b.hi .La_done
    cmp w6, #0xc0
    b.eq .La_validate_sof0
    cmp w6, #0xda
    b.eq .La_done
    cmp w6, #0xd9
    b.eq .La_done
    ldrb w6, [x10, #2]
    ldrb w7, [x10, #3]
    orr w6, w7, w6, lsl #8
    cmp w6, #2
    b.lo .La_done
    add x5, x5, x6
    add x5, x5, #2
    b .La_marker_walk

.La_skip_fill:
    add x5, x5, #1
    b .La_marker_walk

.La_skip_tem:
    add x5, x5, #2
    b .La_marker_walk

.La_validate_sof0:
    ldrb w6, [x10, #2]
    ldrb w7, [x10, #3]
    orr w6, w7, w6, lsl #8
    cmp w6, #17
    b.ne .La_done
    add x7, x5, x6
    add x7, x7, #2
    cmp x7, x4
    b.hi .La_done
    ldrb w6, [x10, #4]
    cmp w6, #8
    b.ne .La_done
    ldrb w6, [x10, #9]
    cmp w6, #3
    b.ne .La_done
    ldrb w8, [x10, #5]
    ldrb w6, [x10, #6]
    orr w8, w6, w8, lsl #8
    cbz w8, .La_done
    ldrb w9, [x10, #7]
    ldrb w6, [x10, #8]
    orr w9, w6, w9, lsl #8
    cbz w9, .La_done

    /* Equal dimensions (e.g. stock 3:2) leave every byte and pointer untouched */
    ldp w6, w7, [x2, #0x5c]
    cmp w6, w9
    b.ne .La_copy_exif
    cmp w7, w8
    b.eq .La_done

.La_copy_exif:
    /* Copy 0xBC bytes (47 words of 4 bytes) from exif_src (x2) to dst = x0 + 0x10b4 */
    mov w10, #0x10b4
    add x10, x0, x10
    mov x6, #0
.La_copy_loop:
    ldr w7, [x2, x6]
    str w7, [x10, x6]
    add x6, x6, #4
    cmp x6, #0xbc
    b.lo .La_copy_loop

    /* Store width (w9) at +0x5c and height (w8) at +0x60, redirect [x1, #0] = dst */
    stp w9, w8, [x10, #0x5c]
    str x10, [x1]

.La_done:
    ldr x10, [sp, #72]
    msr nzcv, x10
    ldp x2, x3, [sp]
    ldp x4, x5, [sp, #16]
    ldp x6, x7, [sp, #32]
    ldp x8, x9, [sp, #48]
    ldr x10, [sp, #64]
    add sp, sp, #96
    sub sp, sp, #0xc00
    b native_jpeg_header_resume
.size hook_a_jpeg_exif_sof0, .-hook_a_jpeg_exif_sof0

.balign 16
.global hook_b_playback_jpeg_layout
.type hook_b_playback_jpeg_layout,%function
hook_b_playback_jpeg_layout:
    cbz x19, .Lb_original
    ldr x8, [x19, #8]
    cbz x8, .Lb_original
    ldrb w9, [x8]
    cbz w9, .Lb_original
    ldrb w9, [x8, #0xc]
    cbnz w9, .Lb_original
    ldp w9, w10, [x8, #4]
    adr x11, aspect6_size_pairs
    mov w12, #18
.Lb_next_pair:
    ldp w13, w14, [x11], #8
    cmp w9, w13
    ccmp w10, w14, #0, eq
    b.eq .Lb_matched
    cmp w9, w14
    ccmp w10, w13, #0, eq
    b.eq .Lb_matched
    subs w12, w12, #1
    b.ne .Lb_next_pair
    b .Lb_original

.Lb_matched:
    mov w9, #1
    strb w9, [x8, #0xc]
    str wzr, [x8, #0x10]

.Lb_original:
    mov w0, #2
    b native_jpeg_layout_resume
.size hook_b_playback_jpeg_layout, .-hook_b_playback_jpeg_layout

.balign 8
.global aspect6_size_pairs
aspect6_size_pairs:
    .word 2720, 2336
    .word 2928, 2336
    .word 3504, 1240
    .word 3504, 1296
    .word 3504, 1488
    .word 3504, 1504
    .word 3584, 3072
    .word 3840, 3072
    .word 4608, 1624
    .word 4608, 1704
    .word 4608, 1960
    .word 4608, 1976
    .word 5456, 4672
    .word 5840, 4672
    .word 7008, 2472
    .word 7008, 2584
    .word 7008, 2984
    .word 7008, 3000
.size aspect6_size_pairs, .-aspect6_size_pairs
