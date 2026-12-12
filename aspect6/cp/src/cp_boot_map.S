.syntax unified
.arch armv7-a
.arm
.section .boot_wrapper,"ax",%progbits
.balign 4
.global cp_boot_map_wrapper
.type cp_boot_map_wrapper,%function
/* Wraps ARM native_runtime_map (0x0061a81c) at 0x00610b44.
 * Preserves stock RW- (0xc) on PARAM/STACK/TMON/RAM/A7L6/.bss.
 * When BOOT [0x00108000..0x00128000) is mapped RW-, zeroes .bss
 * [0x0011d000..0x0011d400), cleans D-cache lines across [0x0011b000..0x0011d400),
 * remaps ONLY [0x0011b000..0x0011d000) as R-X (0xf, arg5=0), and invalidates
 * unified TLB, I-cache, and branch predictor (IS).
 */
cp_boot_map_wrapper:
    push    {r4-r8, lr}
    sub     sp, sp, #16
    add     ip, sp, #40
    ldm     ip, {r4, r5, r6}
    mov     r7, #1
    movw    ip, #0x3d44
    movt    ip, #0x1a9
    cmp     r0, ip
    cmpeq   r1, #0x108000
    cmpeq   r3, #0x108000
    cmpeq   r2, #0x20000
    cmpeq   r4, #0xc
    cmneq   r6, #1
    moveq   r7, #0
    moveq   r8, r0
    stm     sp, {r4, r5, r6}
    bl      native_runtime_map
    orrs    ip, r0, r7
    bne     3f

    mov     r7, #0x108000
    add     r0, r7, #0x15000
    mov     r1, #0x400
    bl      native_bzero_arm

    add     r0, r7, #0x13000
    add     r1, r7, #0x15400
2:
    mcr     p15, #0, r0, c7, c10, #1
    add     r0, r0, #32
    cmp     r0, r1
    blo     2b

    mov     r0, r8
    add     r1, r7, #0x13000
    mov     r2, #0x2000
    mov     r3, r1
    mov     r4, #0xf
    mov     r5, #0
    stm     sp, {r4, r5, r6}
    bl      native_runtime_map

    mcr     p15, #0, r5, c8, c3, #0
    mcr     p15, #0, r5, c7, c1, #0
    mcr     p15, #0, r5, c7, c1, #6
    dsb     sy
    isb     sy
3:
    add     sp, sp, #16
    pop     {r4-r8, pc}
.size cp_boot_map_wrapper, .-cp_boot_map_wrapper
