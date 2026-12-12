/* Linker script for A7C II (ILCE-7CM2 2.01) Aspect6 unified AP payload.
 * PHDR[6] (RX, file 0x5f58000 -> VA 0x051a8000): relocated 8-PHDR at +0..0x1ff, .text at +0x200
 * PHDR[7] (RW, file 0x5f60000 -> VA 0x051b0000): option table at 0x051b0000, .bss at 0x051b1000
 */
SECTIONS {
    .text 0x051a8200 : {
        *(.text*)
        *(.rodata*)
    }
    ASSERT(. <= 0x051b0000, "Aspect6 AP .text+.rodata exceeds 32256 B RX segment")

    .bss 0x051b1000 (NOLOAD) : {
        *(.bss*)
        *(COMMON)
    }
    ASSERT(. <= 0x051b2000, "Aspect6 AP .bss exceeds 4096 B RW reservation")

    /DISCARD/ : { *(.eh_frame*) *(.comment*) *(.note*) }
}

aspect_option_table = 0x051b0000;
native_option_table = 0x05993618;

/* Leaf 33 callbacks */
native_aspect_get = 0x01be1110;
native_aspect_set = 0x01bf3e64;
native_aspect_commit = 0x01c2462c;

/* POSIX PLT stubs */
native_rename = 0x0165d0b0;
native_open = 0x0165d3c0;
native_read = 0x0165d4b0;
native_write = 0x0165e550;
native_close = 0x0165f430;
native_fsync = 0x0165f5c0;

/* Preview & guide */
native_guide_producer = 0x023e6f5c;
native_guide_producer_body = 0x023e717c;
native_guide_update_body = 0x017d0eec;
native_guide_destructor_body = 0x017d0f60;
native_guide_fit = 0x017d0c98;
native_guide_portrait = 0x017d0724;
native_still_display_allow = 0x023e7290;
native_still_display_deny = 0x023e6f78;
native_capability_first_body = 0x020e69d0;
native_capability_second_body = 0x020f6328;

/* Sprite / Widget PLT stubs (selection + Fn38 + Fn76) */
native_selection_widget_position = 0x0165f2a0;
native_selection_rect_position = 0x0165e500;
native_selection_rect_size = 0x0165f6c0;
native_selection_rect_color = 0x0165dc50;
native_selection_widget_mode = 0x01660490;
native_fn_widget_position = native_selection_widget_position;
native_fn_rect_position = native_selection_rect_position;
native_fn_rect_size = native_selection_rect_size;
native_fn_rect_color = native_selection_rect_color;
native_fn_widget_mode = native_selection_widget_mode;

/* Model locks & getters */
native_model_lock = 0x02e06cc0;
native_model_unlock = 0x02e068cc;
native_yuv_x = 0x0287e910;
native_yuv_y = 0x0287e938;
native_yuv_w = 0x0287e960;
native_yuv_h = 0x0287e988;
native_output = 0x0287ffb8;
native_panel_aspect = 0x0288d798;
native_mode = 0x0285f040;
native_still_aspect = 0x02866064;
native_orientation = 0x0289db00;
native_display_mapping = 0x02861c74;

/* Menu / serializer / registration */
native_list_body = 0x01b58434;
native_size_alias_body = 0x01b648cc;
native_option_apply_body = 0x01b5cb70;
native_option_gate_body = 0x01b6b3d8;
native_still_format_trace = 0x036825d0;
native_option_register = 0x01c22738;
native_option_parent_register = 0x01c23088;
native_option_alias_pri_fwd_register = 0x01c23c90;
native_option_alias_pri_rev_register = 0x01c23e84;
native_option_alias_fwd_register = 0x01c2414c;
native_option_alias_rev_register = 0x01c24340;

/* AutoReview / Playback */
native_review_layout = 0x034c5f18;
native_still_size_body = 0x02d46dc0;
native_album_scale = 0x03040638;
native_album_final_scale = 0x0303f4cc;
native_album_backdrop_gate = 0x02d486c0;
native_hw_jdec = 0x034c7f18;
native_album_scale_yuv = 0x034c7f58;
native_album_fill = 0x030417b8;
native_display_config = 0x034c5174;
native_vga_layout_table = 0x05ba4de8;

/* Shared aliases for menu hooks & Leaf 33 */
aspect_ap_effective = aspect_preview_effective;
aspect_ap_menu_get = aspect_preview_menu_get;
aspect_ap_menu_set = aspect_preview_menu_set;
aspect_ap_before_apply = aspect_preview_before_apply;
aspect_ap_menu_commit = aspect_preview_menu_commit;
