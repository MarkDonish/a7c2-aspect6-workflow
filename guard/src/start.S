.section .text.startup,"ax",%progbits
.global _start
.type _start, %function
_start:
    /* On AArch64 Linux entry: sp -> [argc, argv[0], ..., NULL, envp[0], ..., NULL] */
    ldr x0, [sp]                /* argc */
    add x1, sp, #8              /* argv */
    add x2, x1, x0, lsl #3      /* &argv[argc] */
    add x2, x2, #8              /* envp = &argv[argc + 1] */

    /* Align stack down to 16-byte ABI boundary and clear frame link */
    mov x29, #0
    mov x30, #0
    mov x9, sp
    and x9, x9, #-16
    mov sp, x9

    bl shim_main

    /* Fallback exit if shim_main ever returns */
    mov x8, #94                 /* SYS_exit_group */
    svc #0
1:
    b 1b
.size _start, . - _start
