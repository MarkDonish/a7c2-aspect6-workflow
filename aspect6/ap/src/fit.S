.arch armv8-a+fp
.text
.balign 4

/* Hooks 32..34 (0x030512d4, 0x03051308, 0x03051344): x0=args, x1=result, x19=seq */
.global aspect_review_layout_hook
.type aspect_review_layout_hook,%function
aspect_review_layout_hook:
    mov x2, x19
    b aspect_review_layout
.size aspect_review_layout_hook, .-aspect_review_layout_hook

/* Hook 38 (0x0304268c): decoded JPEG width, height and kind in the gallery frame. */
.global aspect_album_scale_hook
.type aspect_album_scale_hook,%function
aspect_album_scale_hook:
    ldr w4, [x29, #0xa28]
    ldr w5, [x29, #0xa2c]
    ldr w6, [x29, #0xa5c]
    b aspect_album_scale
.size aspect_album_scale_hook, .-aspect_album_scale_hook

/* Hook 39 (0x030423bc): final scale of the album's compact layout. */
.global aspect_album_final_scale_hook
.type aspect_album_final_scale_hook,%function
aspect_album_final_scale_hook:
    ldr x6, [x29, #0xa28]   /* JPEG width and height as two 32-bit words */
    ldr w7, [x29, #0xa5c]   /* still image kind */
    b aspect_album_final_scale
.size aspect_album_final_scale_hook, .-aspect_album_final_scale_hook

/* Hook 40 (0x03041ff4): choose the proportional layout when the JPEG is custom. */
.global aspect_album_backdrop_gate_hook
.type aspect_album_backdrop_gate_hook,%function
aspect_album_backdrop_gate_hook:
    ldr x4, [x29, #0xa28]
    ldr w5, [x29, #0xa5c]
    b aspect_album_backdrop_gate
.size aspect_album_backdrop_gate_hook, .-aspect_album_backdrop_gate_hook

/* Hook 42 (0x03041638): album VGA cache carries its source descriptor at sequence + 0x1110. */
.global aspect_album_vga_scale_hook
.type aspect_album_vga_scale_hook,%function
aspect_album_vga_scale_hook:
    str x30, [sp, #-16]!
    sub x2, x27, #1, lsl #12
    sub x2, x2, #0x110
    bl aspect_album_vga_scale
    cbz x0, 1f
    /* Update the four fields the native tail publishes for a fitted layout 0. */
    ldrh w22, [x0]
    ldrh w26, [x0, #2]
    ldrh w21, [x0, #4]
    ldrh w25, [x0, #6]
1:
    ldr x30, [sp], #16
    ret
.size aspect_album_vga_scale_hook, .-aspect_album_vga_scale_hook

/* Hook 43 (0x03041cac): x0=jdec_req, x1=status, x23=frame, x19=seq */
.global aspect_album_jdec_hook
.type aspect_album_jdec_hook,%function
aspect_album_jdec_hook:
    mov x2, x23
    ldr x3, [x29, #0xa28]   /* low 32 = jpeg_w, high 32 = jpeg_h */
    ldr w4, [x29, #0xa5c]   /* still image kind */
    ldr w5, [x19, #0x38]    /* decode_mode */
    b aspect_album_jdec
.size aspect_album_jdec_hook, .-aspect_album_jdec_hook

/* Hooks 44..46 (0x033d1840, 0x033d18ac, 0x033d1914): x0=args, x1=result, x24=frame */
.global aspect_playback_layout_hook
.type aspect_playback_layout_hook,%function
aspect_playback_layout_hook:
    mov x2, x24
    b aspect_playback_layout
.size aspect_playback_layout_hook, .-aspect_playback_layout_hook
