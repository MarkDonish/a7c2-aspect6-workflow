.arch armv8-a+fp
.text
.p2align 2

/* Hook 06 (0x01b58430): replay displaced sub sp, sp, #0x830 and branch to 0x01b58434 */
.global aspect_ap_list_original
.type aspect_ap_list_original,%function
aspect_ap_list_original:
    sub sp, sp, #0x830
    b native_list_body
.size aspect_ap_list_original, .-aspect_ap_list_original

/* Hook 07 (0x01b648c8): map menu aliases 5632..5637 to 126 (3:2) before sub w0, w0, #126 */
.global aspect_ap_size_alias
.type aspect_ap_size_alias,%function
aspect_ap_size_alias:
    mov w1, #5632
    sub w1, w0, w1
    cmp w1, #5
    b.hi 1f
    mov w0, #126
1:
    sub w0, w0, #126
    b native_size_alias_body
.size aspect_ap_size_alias, .-aspect_ap_size_alias

/* Hook 08 (0x01b5cb6c): publish custom menu alias and translate to 126 for native apply */
.global aspect_ap_option_apply
.type aspect_ap_option_apply,%function
aspect_ap_option_apply:
    stp x29, x30, [sp, #-32]!
    mov x29, sp
    str x19, [sp, #16]
    mov x19, x0
    mov w0, w1
    bl aspect_ap_before_apply
    mov w1, w0
    mov x0, x19
    ldr x19, [sp, #16]
    ldp x29, x30, [sp], #32
    stp x29, x30, [sp, #-32]!
    b native_option_apply_body
.size aspect_ap_option_apply, .-aspect_ap_option_apply

/* Hook 09 (0x02866074): clamp PRM_052B memory [x0] from 4..9 -> 0 while preserving GPRs & NZCV */
.global aspect_ap_native_domain
.type aspect_ap_native_domain,%function
aspect_ap_native_domain:
    stp x9, x10, [sp, #-16]!
    mrs x10, nzcv
    ldr w9, [x0]
    sub w9, w9, #4
    cmp w9, #5
    b.hi 1f
    str wzr, [x0]
1:
    msr nzcv, x10
    ldp x9, x10, [sp], #16
    ret
.size aspect_ap_native_domain, .-aspect_ap_native_domain

/* Hook 10 (0x03547288): replace `ldr w1, [x19, #8]`.
 * Freeze effective custom ID in unused frame slot [x29, #0x74] while keeping
 * returned w1 in native 0..3 domain for switch/table validation.
 */
.global aspect_ap_serializer_hook
.type aspect_ap_serializer_hook,%function
aspect_ap_serializer_hook:
    sub sp, sp, #160
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x9, [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x30, [sp, #144]
    ldr w0, [x19, #8]
    str x0, [sp, #8]
    bl aspect_ap_effective
    str w0, [x29, #0x74]
    ldp x0, x1, [sp, #0]
    ldp x2, x3, [sp, #16]
    ldp x4, x5, [sp, #32]
    ldp x6, x7, [sp, #48]
    ldp x8, x9, [sp, #64]
    ldp x10, x11, [sp, #80]
    ldp x12, x13, [sp, #96]
    ldp x14, x15, [sp, #112]
    ldp x16, x17, [sp, #128]
    ldp x18, x30, [sp, #144]
    add sp, sp, #160
    ret
.size aspect_ap_serializer_hook, .-aspect_ap_serializer_hook

/* Hook 11 (0x03548828): x1 points to the payload that is traced and then sent. */
.global aspect_ap_serializer_trace
.type aspect_ap_serializer_trace,%function
aspect_ap_serializer_trace:
    stp x9, x10, [sp, #-32]!
    mrs x10, nzcv
    ldr w9, [x29, #0x74]
    sub w9, w9, #4
    cmp w9, #5
    b.hi 1f
    add w9, w9, #5
    strb w9, [x1]
1:
    msr nzcv, x10
    ldp x9, x10, [sp], #32
    b native_still_format_trace
.size aspect_ap_serializer_trace, .-aspect_ap_serializer_trace

/* Hook 01 (0x0167919c): x20 holds manager across native_option_register */
.global aspect_ap_option_register
.type aspect_ap_option_register,%function
aspect_ap_option_register:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl native_option_register
    mov x0, x20
    bl aspect_register_options
    ldp x29, x30, [sp], #16
    ret
.size aspect_ap_option_register, .-aspect_ap_option_register

/* Hook 02 (0x016792a8): x20 holds parent manager across native_option_parent_register */
.global aspect_ap_option_parent_register
.type aspect_ap_option_parent_register,%function
aspect_ap_option_parent_register:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl native_option_parent_register
    mov x0, x20
    bl aspect_register_parents
    ldp x29, x30, [sp], #16
    ret
.size aspect_ap_option_parent_register, .-aspect_ap_option_parent_register

/* Hook 03 (0x0167dbd8): x19 holds fwd alias manager */
.global aspect_ap_option_alias_fwd_register
.type aspect_ap_option_alias_fwd_register,%function
aspect_ap_option_alias_fwd_register:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl native_option_alias_fwd_register
    mov x0, x19
    bl aspect_register_aliases_fwd
    ldp x29, x30, [sp], #16
    ret
.size aspect_ap_option_alias_fwd_register, .-aspect_ap_option_alias_fwd_register

/* Hook 04 (0x0167dc18): x19 holds rev alias manager */
.global aspect_ap_option_alias_rev_register
.type aspect_ap_option_alias_rev_register,%function
aspect_ap_option_alias_rev_register:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl native_option_alias_rev_register
    mov x0, x19
    bl aspect_register_aliases_rev
    ldp x29, x30, [sp], #16
    ret
.size aspect_ap_option_alias_rev_register, .-aspect_ap_option_alias_rev_register

/* Hook 36 (0x0167db58): x19 holds primary fwd alias map ([0x5b79f98]) manager */
.global aspect_ap_option_alias_pri_fwd_register
.type aspect_ap_option_alias_pri_fwd_register,%function
aspect_ap_option_alias_pri_fwd_register:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl native_option_alias_pri_fwd_register
    mov x0, x19
    bl aspect_register_aliases_pri_fwd
    ldp x29, x30, [sp], #16
    ret
.size aspect_ap_option_alias_pri_fwd_register, .-aspect_ap_option_alias_pri_fwd_register

/* Hook 37 (0x0167db98): x19 holds primary rev alias map ([0x5b76620]) manager */
.global aspect_ap_option_alias_pri_rev_register
.type aspect_ap_option_alias_pri_rev_register,%function
aspect_ap_option_alias_pri_rev_register:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl native_option_alias_pri_rev_register
    mov x0, x19
    bl aspect_register_aliases_pri_rev
    ldp x29, x30, [sp], #16
    ret
.size aspect_ap_option_alias_pri_rev_register, .-aspect_ap_option_alias_pri_rev_register

/* Hook 05 (0x01b6b3d4): allow aliases 5632..5637 directly; forward others to native body */
.global aspect_ap_option_gate
.type aspect_ap_option_gate,%function
aspect_ap_option_gate:
    mov w16, #5632
    sub w16, w0, w16
    cmp w16, #5
    b.ls 1f
    stp x29, x30, [sp, #-32]!
    b native_option_gate_body
1:
    mov w0, #1
    ret
.size aspect_ap_option_gate, .-aspect_ap_option_gate
