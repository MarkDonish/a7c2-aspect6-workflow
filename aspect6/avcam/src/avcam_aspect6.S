/* Sony A7C II (ILCE-7CM2 2.01) av-cam.bin Aspect6 .text Hooks (v6)
 *
 * Strictly placed inside .text RX segment [0x000c40, 0x309200):
 * ZERO bytes modified in [0x000000, 0x000c40) (LIRO header + liro.ko import table 0x1ec..0x884)
 * and ZERO bytes modified in [0x309200, 0xd286e0) (.rodata/.data).
 *
 * Verified regions:
 *   .r_w4   : 0x000d50..0x000d80 (48 B / 12 insns)  — hook_w4_scn + w5_finish
 *   .r_w5_c : 0x000eec..0x000f00 (20 B / 5 insns)   — w5_part_c
 *   .r_w5_d : 0x000fac..0x000fc0 (20 B / 5 insns)   — w5_part_d
 *   .r_w5_a : 0x0010a4..0x0010dc (56 B / 14 insns)  — hook_w5_thm entry
 *   .r_w5_b : 0x001294..0x0012c0 (44 B / 11 insns)  — w5_part_b
 *   .r_slot : 0x1f4570..0x1f4698 (296 B / 74 insns) — set_both_slots + native_set_slot_dims
 *                                                      + hook_w1_main_ctor + hook_w2_sub_ctor
 *
 * 4 call sites (4 B BL each):
 *   - Window 1: 0x1f38a8 (1d000094) -> bl hook_w1_main_ctor
 *   - Window 2: 0x1f38cc (14000094) -> bl hook_w2_sub_ctor
 *   - Window 4: 0x205e68 (b0080094) -> bl hook_w4_scn
 *   - Window 5: 0x206000 (52080094) -> bl hook_w5_thm (0x206004..0x20605c untouched)
 */

.section .r_w4, "ax", %progbits
.global hook_w4_scn
.type hook_w4_scn,%function
hook_w4_scn:
    cmp  w0, #2
    b.ne .Lw4_fallback
    cbz  x27, .Lw4_fallback
    ldrh w6, [x27, #4]
    cbz  w6, .Lw4_fallback
    ldrh w7, [x27, #6]
    cbz  w7, .Lw4_fallback
    b    w5_finish
.Lw4_fallback:
    b    native_get_scn_size
.size hook_w4_scn, .-hook_w4_scn

w5_finish:
    strh w6, [x1]
    strh w7, [x1, #2]
    ret

.section .r_w5_a, "ax", %progbits
.global hook_w5_thm
.type hook_w5_thm,%function
hook_w5_thm:
    /* On entry from 0x206000: w0 = [x20, #0x80] (stl_aspect), x1 = sp + 0x18.
     * Pure leaf: preserves x19..x28, x29, x30 and tail-branches to native_get_thm_size
     * whenever stl_aspect != 2 or src_geom_12B (x23) has zero dims. */
    cmp  w0, #2
    b.ne .Lw5_fallback
    cbz  x23, .Lw5_fallback
    ldrh w2, [x23, #4]
    cbz  w2, .Lw5_fallback
    ldrh w3, [x23, #6]
    cbz  w3, .Lw5_fallback
    mov  w4, #120
    mov  w5, #160
    mul  w6, w2, w4
    mul  w7, w3, w5
    cmp  w6, w7
    b    w5_part_b
.Lw5_fallback:
    b    native_get_thm_size
.size hook_w5_thm, .-hook_w5_thm

.section .r_w5_b, "ax", %progbits
w5_part_b:
    csel w8, w7, w6, hs
    csel w9, w2, w3, hs
    csel w10, w4, w5, hs
    mov  w11, #2
    mov  w12, #4
    csel w11, w11, w12, hs
    add  w8, w8, w9, lsr #1
    udiv w8, w8, w9
    neg  w12, w11
    and  w8, w8, w12
    b    w5_part_c

.section .r_w5_c, "ax", %progbits
w5_part_c:
    cmp  w8, w11
    csel w8, w8, w11, hs
    cmp  w8, w10
    csel w8, w8, w10, ls
    b    w5_part_d

.section .r_w5_d, "ax", %progbits
w5_part_d:
    cmp  w6, w7
    csel w6, w5, w8, hs
    csel w7, w8, w4, hs
    b    w5_finish

.section .r_slot, "ax", %progbits
.global set_both_slots
.type set_both_slots,%function
set_both_slots:
    /* Sole external entry at 0x1f4570 (called from 0x20246c): (x0=still_info, w1=W, w2=H). */
    stp  x29, x30, [sp, #-16]!
    mov  w3, w2
    mov  w2, w1
    mov  w1, #1
    bl   native_set_slot_dims
    mov  w1, #0x10
    ldp  x29, x30, [sp], #16
    b    native_set_slot_dims
.size set_both_slots, .-set_both_slots

.global native_set_slot_dims
.type native_set_slot_dims,%function
native_set_slot_dims:
    /* Leaf equivalent of stock 0x1f45b0 + inlined 0x1f2f2c: preserves x0, w2, w3 and all callee-saved regs. */
    add  x8, x0, #0xa4
    add  x9, x0, #0x204
    cmp  w1, #0x10
    csel x11, x9, x8, eq
    ccmp w1, #1, #4, ne
    b.ne .Lslot_ret
    ldr  w8, [x11]
    mov  w9, #1
    mov  w10, #0x16
    cmp  w8, #4
    lsl  w8, w9, w8
    and  w8, w8, w10
    ccmp w8, #0, #4, ls
    b.eq .Lslot_ret
    str  w2, [x11, #0x10]
    stp  w3, w2, [x11, #0x1c]
    stp  w3, wzr, [x11, #0x2c]
    stp  wzr, w2, [x11, #0x3c]
    stp  w3, w2, [x11, #0x4c]
    stp  w3, w2, [x11, #0x5c]
    stp  w3, w2, [x11, #0x6c]
    stp  w3, wzr, [x11, #0x7c]
    stp  wzr, w2, [x11, #0x8c]
    cmp  w1, #0x10
    str  w3, [x11, #0x9c]
    b.ne .Lslot_ret
    ldr  w8, [x11, #0x14]
    mov  w9, #0xb69c
    mov  w10, #0xb758
    add  w9, w8, w9
    add  w8, w8, w10
    str  w9, [x11, #0x14]
    str  w8, [x11, #0x54]
.Lslot_ret:
    ret
.size native_set_slot_dims, .-native_set_slot_dims

.global hook_w1_main_ctor
.type hook_w1_main_ctor,%function
hook_w1_main_ctor:
    stp  x29, x30, [sp, #-32]!
    bl   native_format_ctor
    mov  w1, #1
    add  x8, x19, #0xa4
    add  x9, x20, #0x1b6
    b    .Lw12_common
.size hook_w1_main_ctor, .-hook_w1_main_ctor

.global hook_w2_sub_ctor
.type hook_w2_sub_ctor,%function
hook_w2_sub_ctor:
    stp  x29, x30, [sp, #-32]!
    bl   native_format_ctor
    mov  w1, #0x10
    add  x8, x19, #0x204
    add  x9, x20, #0x1c2

.Lw12_common:
    str  x0, [sp, #16]
    ldr  w10, [x20]
    cmp  w10, #2
    b.ne .Lw12_done
    ldr  w10, [x8]
    cmp  w10, #1
    b.ne .Lw12_done
    ldrh w2, [x9]
    ldrh w3, [x9, #2]
    cbz  w2, .Lw12_done
    cbz  w3, .Lw12_done
    ldr  w10, [x8, #0x20]
    ldr  w11, [x8, #0x2c]
    cmp  w2, w10
    ccmp w3, w11, #0, eq
    b.eq .Lw12_done
    mov  x0, x19
    bl   native_set_slot_dims

.Lw12_done:
    ldr  x0, [sp, #16]
    ldp  x29, x30, [sp], #32
    ret
.size hook_w2_sub_ctor, .-hook_w2_sub_ctor
