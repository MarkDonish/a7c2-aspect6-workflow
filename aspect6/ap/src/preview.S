.arch armv8-a+fp
.text
.balign 4

.macro SAVE_VOLATILE base
    stp x0, x1, [sp, #\base]
    stp x2, x3, [sp, #(\base + 16)]
    stp x4, x5, [sp, #(\base + 32)]
    stp x6, x7, [sp, #(\base + 48)]
    stp x8, x9, [sp, #(\base + 64)]
    stp x10, x11, [sp, #(\base + 80)]
    stp x12, x13, [sp, #(\base + 96)]
    stp x14, x15, [sp, #(\base + 112)]
    stp x16, x17, [sp, #(\base + 128)]
    str x18, [sp, #(\base + 144)]
    mrs x9, nzcv
    str x9, [sp, #(\base + 152)]
.endm

.macro RESTORE_VOLATILE base
    ldr x9, [sp, #(\base + 152)]
    msr nzcv, x9
    ldp x0, x1, [sp, #\base]
    ldp x2, x3, [sp, #(\base + 16)]
    ldp x4, x5, [sp, #(\base + 32)]
    ldp x6, x7, [sp, #(\base + 48)]
    ldp x8, x9, [sp, #(\base + 64)]
    ldp x10, x11, [sp, #(\base + 80)]
    ldp x12, x13, [sp, #(\base + 96)]
    ldp x14, x15, [sp, #(\base + 112)]
    ldp x16, x17, [sp, #(\base + 128)]
    ldr x18, [sp, #(\base + 144)]
.endm

.macro REQUIRE_SCREEN_LAYOUT count
    cbz x0, 9f
    cbz x2, 9f
    cbz x5, 9f
    cmp w3, #\count
    b.ne 9f
.endm

.macro NATIVE_SCREEN_CREATE
9:
    RESTORE_VOLATILE 16
    ldp x29, x30, [sp], #192
    br x8
.endm

/* Hooks 16 & 17 (0x01d2b6b4, 0x01dbc368): wrap native_guide_producer (0x023e6f5c) */
.global aspect_preview_producer_wrapper
.type aspect_preview_producer_wrapper,%function
aspect_preview_producer_wrapper:
    stp x29, x30, [sp, #-208]!
    mov x29, sp
    stp x19, x20, [sp, #16]
    str x21, [sp, #32]
    SAVE_VOLATILE 48
    mov x19, x1
    mov x21, x3
    mov x0, x1
    mov x1, x3
    bl aspect_preview_producer_begin
    mov x20, x0
    RESTORE_VOLATILE 48
    tbz x20, #32, 1f
    bl native_guide_producer_body
.global aspect_preview_producer_custom_return
aspect_preview_producer_custom_return:
    b 2f
1:
    bl native_guide_producer
2:
    SAVE_VOLATILE 48
    mov x0, x19
    mov x1, x20
    mov x2, x21
    bl aspect_preview_producer_finish
    RESTORE_VOLATILE 48
    ldr x21, [sp, #32]
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #208
    ret
.size aspect_preview_producer_wrapper, .-aspect_preview_producer_wrapper

/* Hook 20 (0x023e728c): bypass guide-display OFF=1 only during active custom producer call */
.global aspect_preview_still_display_gate
.type aspect_preview_still_display_gate,%function
aspect_preview_still_display_gate:
    cbz w0, 3f
    stp x16, x17, [sp, #-16]!
    sub w16, w0, #1
    cbnz w16, 2f
    ldr x16, [x29, #8]
    adr x17, aspect_preview_producer_custom_return
    eor x16, x16, x17
    cbnz x16, 2f
    ldr x16, [x29, #0x18]
    tbz x16, #32, 2f
    ldp x16, x17, [sp], #16
3:
    b native_still_display_allow
2:
    ldp x16, x17, [sp], #16
    b native_still_display_deny
.size aspect_preview_still_display_gate, .-aspect_preview_still_display_gate

/* Hooks 12 & 13 (0x01d2b4e4, 0x01dbc1bc): create_screen wrappers */
.global aspect_preview_bind_first
.type aspect_preview_bind_first,%function
aspect_preview_bind_first:
    stp x29, x30, [sp, #-192]!
    mov x29, sp
    SAVE_VOLATILE 16
    REQUIRE_SCREEN_LAYOUT 565
    str x5, [sp, #176]
    ldrb w16, [x5, #4]
    strb w16, [sp, #184]
    mov x1, x2
    mov w2, w3
    mov x3, x5
    mov w4, #0
    bl aspect_preview_prepare_create
    RESTORE_VOLATILE 16
    blr x8
    SAVE_VOLATILE 16
    ldr x16, [sp, #176]
    ldrb w17, [sp, #184]
    strb w17, [x16, #4]
    mov x0, x19
    ldr w1, [x19, #0x260]
    bl aspect_preview_register_first
    RESTORE_VOLATILE 16
    ldp x29, x30, [sp], #192
    ret
    NATIVE_SCREEN_CREATE
.size aspect_preview_bind_first, .-aspect_preview_bind_first

.global aspect_preview_bind_second
.type aspect_preview_bind_second,%function
aspect_preview_bind_second:
    stp x29, x30, [sp, #-192]!
    mov x29, sp
    SAVE_VOLATILE 16
    REQUIRE_SCREEN_LAYOUT 383
    str x5, [sp, #176]
    ldrb w16, [x5, #3]
    strb w16, [sp, #184]
    mov x1, x2
    mov w2, w3
    mov x3, x5
    mov w4, #1
    bl aspect_preview_prepare_create
    RESTORE_VOLATILE 16
    blr x8
    SAVE_VOLATILE 16
    ldr x16, [sp, #176]
    ldrb w17, [sp, #184]
    strb w17, [x16, #3]
    mov x0, x19
    ldr w1, [x19, #0x1a8]
    bl aspect_preview_register_second
    RESTORE_VOLATILE 16
    ldp x29, x30, [sp], #192
    ret
    NATIVE_SCREEN_CREATE
.size aspect_preview_bind_second, .-aspect_preview_bind_second

/* Hook 22 (0x017d0f5c): revoke guide slot before native widget cleanup */
.global aspect_preview_guide_destructor
.type aspect_preview_guide_destructor,%function
aspect_preview_guide_destructor:
    stp x29, x30, [sp, #-176]!
    SAVE_VOLATILE 16
    add x0, x0, #0x1d8
    bl aspect_preview_unbind
    RESTORE_VOLATILE 16
    ldp x29, x30, [sp], #176
    stp x29, x30, [sp, #-32]!
    b native_guide_destructor_body
.size aspect_preview_guide_destructor, .-aspect_preview_guide_destructor

/* Hook 21 (0x017d0ee8): custom aspect guide geometry in viewfinder / LCD */
.global aspect_preview_guide_update
.type aspect_preview_guide_update,%function
aspect_preview_guide_update:
    stp x29, x30, [sp, #-64]!
    mov x29, sp
    stp x19, x20, [sp, #16]
    str x21, [sp, #32]
    mov x19, x0
    bl aspect_preview_guide_read
    cbz w0, 3f
    cmn w0, #1
    b.eq 4f
    mov w21, w0
    ldr x0, [x19, #0x208]
    ldr x1, [x19, #0x210]
    stp x0, x1, [sp, #48]
    ldr x2, [x19]
    mov x0, x19
    ldr x2, [x2, #0x30]
    mov w1, #2
    blr x2
    ldrb w0, [x19, #0x21d]
    cbz w0, 1f
    mov x0, x19
    add x1, sp, #48
    bl native_guide_portrait
1:
    ldr w20, [x19, #0x224]
    mov w0, #15
    str w0, [x19, #0x224]
    sub w0, w21, #4
    adr x1, aspect_preview_ratios
    ldr d0, [x1, w0, uxtw #3]
    /* Express the selected crop relative to the 3:2 image in this YUV box.
     * native_guide_fit divides by the source-output scale, so cancel it here.
     */
    fmov d1, #1.5
    fdiv d0, d0, d1
    ldrb w0, [x19, #0x21d]
    cbz w0, 2f
    fmov d1, #1.0
    fdiv d0, d1, d0
2:
    ldp w0, w1, [sp, #56]
    scvtf d1, w0
    scvtf d2, w1
    fdiv d1, d1, d2
    fmul d0, d0, d1
    ldr w0, [x19, #0x218]
    cmp w0, #3
    b.hi 6f
    adr x1, aspect_preview_source_scales
    ldr d1, [x1, w0, uxtw #3]
    fmul d0, d0, d1
    mov x0, x19
    add x1, sp, #48
    bl native_guide_fit
    str w20, [x19, #0x224]
5:
    ldr x21, [sp, #32]
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #64
    ret
3:
    mov x0, x19
    ldr x21, [sp, #32]
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #64
    stp x29, x30, [sp, #-32]!
    b native_guide_update_body
4:
    ldr x2, [x19]
    mov x0, x19
    ldr x2, [x2, #0x30]
    mov w1, #3
    blr x2
    b 5b
6:
    str w20, [x19, #0x224]
    b 4b
.balign 8
aspect_preview_ratios:
    .double 2.8333333333333333333, 2.7083333333333333333, 1.25, 1.1666666666666666667, 2.3333333333333333333, 2.35
aspect_preview_source_scales:
    .double 1.0, 1.125, 1.3333333333333333333, 1.0
.size aspect_preview_guide_update, .-aspect_preview_guide_update

/* Hooks 18 & 19 (0x020e69cc, 0x020f6324): master capability gates for Families 0 & 1 */
.macro CAPABILITY_WRAPPER name, family, target
.global \name
.type \name,%function
\name:
    stp x29, x30, [sp, #-176]!
    mov x29, sp
    SAVE_VOLATILE 16
    mov w2, #\family
    bl aspect_preview_custom_capability
    cbz w0, 1f
    RESTORE_VOLATILE 16
    mov w0, #1
    ldp x29, x30, [sp], #176
    ret
1:
    RESTORE_VOLATILE 16
    ldp x29, x30, [sp], #176
    stp x29, x30, [sp, #-32]!
    b \target
.size \name, .-\name
.endm

CAPABILITY_WRAPPER aspect_preview_capability_first, 0, native_capability_first_body
CAPABILITY_WRAPPER aspect_preview_capability_second, 1, native_capability_second_body

/* Hooks 14 & 15 (0x01ca4bc0, 0x01ca4ad8): rotation rebuilds with A7C II layers 0x260 / 0x1a8 */
.macro ROTATION_BIND name, family, row, count, layer, register
.global \name
.type \name,%function
\name:
    stp x29, x30, [sp, #-192]!
    mov x29, sp
    SAVE_VOLATILE 16
    REQUIRE_SCREEN_LAYOUT \count
    str x5, [sp, #176]
    ldrb w16, [x5, #\row]
    strb w16, [sp, #184]
    mov x1, x2
    mov w2, w3
    mov x3, x5
    mov w4, #\family
    bl aspect_preview_prepare_create
    RESTORE_VOLATILE 16
    blr x8
    SAVE_VOLATILE 16
    ldr x16, [sp, #176]
    ldrb w17, [sp, #184]
    strb w17, [x16, #\row]
    mov x0, x19
    ldr w1, [x19, #\layer]
    bl \register
    RESTORE_VOLATILE 16
    ldp x29, x30, [sp], #192
    ret
    NATIVE_SCREEN_CREATE
.size \name, .-\name
.endm

ROTATION_BIND aspect_preview_rotation_first, 0, 4, 565, 0x260, aspect_preview_register_first
ROTATION_BIND aspect_preview_rotation_second, 1, 3, 383, 0x1a8, aspect_preview_register_second
