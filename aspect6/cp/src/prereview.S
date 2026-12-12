.syntax unified
.arch armv7-r
.thumb

/* Hook 14 (0x0049774a -> LR=0x0049774f, task in r4) and
 * Hook 15 (0x004981a6 -> LR=0x004981ab, task in r10).
 * Both replaced BL 0x004b0a78 (Thumb entry 0x004b0a79).
 */
.section .text.aspect_prereview_formatter,"ax",%progbits
.balign 4
.global aspect_prereview_formatter
.type aspect_prereview_formatter,%function
.thumb_func
aspect_prereview_formatter:
    push {r0-r3, r12, lr}
    mov r1, r10
    ldr r2, [sp, #20]
    ldr r3, =0x0049774f
    cmp r2, r3
    it eq
    moveq r1, r4
    add r0, sp, #24
    bl aspect_prereview_arguments
    pop {r0-r3, r12, lr}
    b.w native_prereview_format
.size aspect_prereview_formatter, .-aspect_prereview_formatter
