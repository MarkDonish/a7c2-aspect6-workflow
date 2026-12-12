SECTIONS {
    .text 0x0011b800 : {
        *(.text*)
        *(.rodata*)
    }
    ASSERT(. <= 0x0011ce00, "CP payload overflows [0x0011b800, 0x0011ce00)")

    .bss 0x0011d000 (NOLOAD) : {
        *(.bss*)
        *(COMMON)
    }
    ASSERT(. <= 0x0011d400, "CP bss overflows [0x0011d000, 0x0011d400)")

    .boot_wrapper 0x00c2f3e0 : {
        *(.boot_wrapper)
    }
    ASSERT(. <= 0x00c2f490, "CP boot_wrapper overflows [0x00c2f3e0, 0x00c2f490)")

    /DISCARD/ : {
        *(.ARM.exidx*)
        *(.ARM.extab*)
        *(.eh_frame*)
        *(.comment*)
        *(.note*)
    }
}
native_prereview_format = 0x004b0a78;
native_runtime_map = 0x0061a81c;
native_bzero_arm = 0x0061ed00;
