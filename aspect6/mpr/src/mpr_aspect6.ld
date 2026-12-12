ENTRY(hook_a_jpeg_exif_sof0)
SECTIONS {
    . = 0x2e4540;
    .text 0x2e4540 : {
        *(.text*)
        *(.rodata*)
    }
    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment*)
        *(.note*)
    }
}
native_jpeg_header_resume = 0x26e89c;
native_jpeg_layout_resume = 0x26d6d8;
