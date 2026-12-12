.syntax unified
.thumb

/* Thumb->ARM interworking veneers for ARM native routines in cpapp-b.bin */
.macro ARM_VENEER name, target
.section .text.\name,"ax",%progbits
.balign 4
.global \name
.type \name,%function
.thumb_func
\name:
    bx pc
    nop
.arm
    ldr pc, 1f
1:  .word \target
.thumb
.size \name, .-\name
.endm

ARM_VENEER aspect_call_memcpy, 0x0061e60c
ARM_VENEER aspect_call_heif_memcpy, 0x0061e84c
ARM_VENEER aspect_call_bzero, 0x0061ed00

/* Hook 5 (0x0048da90, Main +0x6088) & Hook 6 (0x0048cf2e, SCN +0x60ec) */
.section .text.aspect_jpeg_copy_hook,"ax",%progbits
.global aspect_jpeg_copy_hook
.type aspect_jpeg_copy_hook,%function
.thumb_func
aspect_jpeg_copy_hook:
    mov r3, r4
    b aspect_jpeg_request_copy
.size aspect_jpeg_copy_hook, .-aspect_jpeg_copy_hook

/* Hook 7 (0x00488570): Stage_ThmResize zero-fill wrapper */
.section .text.aspect_thumbnail_clear_hook,"ax",%progbits
.global aspect_thumbnail_clear_hook
.type aspect_thumbnail_clear_hook,%function
.thumb_func
aspect_thumbnail_clear_hook:
    mov r2, r4
    b aspect_thumbnail_request_clear
.size aspect_thumbnail_clear_hook, .-aspect_thumbnail_clear_hook

/* Hook 13 (0x0047964c): replaces movs r2, #0; str r2, [r0] with sb (r9)=pool */
.section .text.aspect_pool_reset_hook,"ax",%progbits
.global aspect_pool_reset_hook
.type aspect_pool_reset_hook,%function
.thumb_func
aspect_pool_reset_hook:
    push {r0-r3, r12, lr}
    mrs r0, apsr
    push {r0, r4}
    mov r0, r9
    bl aspect_pool_reset
    pop {r0, r4}
    msr apsr_nzcvqg, r0
    pop {r0-r3, r12, lr}
    movs r2, #0
    str r2, [r0]
    bx lr
.size aspect_pool_reset_hook, .-aspect_pool_reset_hook

/* Hook 10 (0x00497abe): HEIF union copy (0x23c bytes, r4=task) */
.section .text.aspect_heif_packet_hook,"ax",%progbits
.global aspect_heif_packet_hook
.type aspect_heif_packet_hook,%function
.thumb_func
aspect_heif_packet_hook:
    mov r3, r4
    b aspect_heif_packet_copy
.size aspect_heif_packet_hook, .-aspect_heif_packet_hook

/* Hook 8 (0x004979e8, +0x5a88) & Hook 9 (0x00497a32, +0x5a90) -> Thumb 0x004a82f5 */
.macro NOTIFY name, format_offset
.section .text.\name,"ax",%progbits
.global \name
.type \name,%function
.thumb_func
\name:
    push {r0-r3, r12, lr}
    ldr r12, [sp, #24]
    sub sp, #8
    str r12, [sp]
    ldr r12, =0x004a82f5
    blx r12
    add sp, #8
    ldr r0, [sp]
    mov r1, r4
    movw r2, #\format_offset
    ldr r2, [r4, r2]
    bl aspect_notify_dimensions
    pop {r0-r3, r12, pc}
.ltorg
.size \name, .-\name
.endm

NOTIFY aspect_notify_primary_hook, 0x5a88
NOTIFY aspect_notify_secondary_hook, 0x5a90

/* Hook 11 (0x00497c2c): Stage_Notify task retirement; replays movw r5, #0x5b24 */
.section .text.aspect_notify_release_hook,"ax",%progbits
.global aspect_notify_release_hook
.type aspect_notify_release_hook,%function
.thumb_func
aspect_notify_release_hook:
    push {r0-r3, r12, lr}
    mov r0, r4
    bl aspect_task_clear
    pop {r0-r3, r12, lr}
    movw r5, #0x5b24
    bx lr
.size aspect_notify_release_hook, .-aspect_notify_release_hook
