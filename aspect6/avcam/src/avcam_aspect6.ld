ENTRY(set_both_slots)
SECTIONS {
    .r_w4 0xffffffc001000d50 : {
        *(.r_w4*)
    }
    .r_w5_c 0xffffffc001000eec : {
        *(.r_w5_c*)
    }
    .r_w5_d 0xffffffc001000fac : {
        *(.r_w5_d*)
    }
    .r_w5_a 0xffffffc0010010a4 : {
        *(.r_w5_a*)
    }
    .r_w5_b 0xffffffc001001294 : {
        *(.r_w5_b*)
    }
    .r_slot 0xffffffc0011f4570 : {
        *(.r_slot*)
    }
    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment*)
        *(.note*)
    }
}
native_format_ctor   = 0xffffffc0011f391c;
native_get_scn_size  = 0xffffffc001208128;
native_get_thm_size  = 0xffffffc001208148;
