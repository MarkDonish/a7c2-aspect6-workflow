/* Fn-menu (Fn38 and Fn76) preview mask geometry for A7C II (ILCE-7CM2 2.01). */
#include "display_geometry.h"

extern uint32_t aspect_ap_completed_selection_read(void);
extern void native_model_lock(void);
extern void native_model_unlock(void);
extern const volatile uint32_t *native_yuv_x(void);
extern const volatile uint32_t *native_yuv_y(void);
extern const volatile uint32_t *native_yuv_w(void);
extern const volatile uint32_t *native_yuv_h(void);
extern const volatile uint32_t *native_output(void);
extern const volatile uint32_t *native_panel_aspect(void);
extern const volatile uint32_t *native_mode(void);
extern const volatile uint32_t *native_still_aspect(void);
extern const volatile uint32_t *native_orientation(void);
extern const volatile uint32_t *native_display_mapping(void);

#define U32(p, o) (*(const uint32_t *)((const uint8_t *)(p) + (o)))
#define PTR(p, o) (*(uint8_t *const *)((const uint8_t *)(p) + (o)))

static uint8_t *geometry(const uint8_t *p, mask *out, uint32_t fn38)
{
    if (!p || !out || U32(p, 8u) > 2u) return 0;

    const uint8_t *view = PTR(p, fn38 ? 0x40u : 0x68u);
    const uint8_t *table = PTR(p, fn38 ? 0x48u : 0x70u);
    if (!view || !table || U32(view, 0x3e90u) != (fn38 ? 38u : 76u) ||
        U32(table, 96u) != 0u) {
        return 0;
    }
    if (fn38) {
        if (U32(table, 0u) != 1u || U32(table, 48u) != 0x6au || U32(table, 64u) != 0x6bu) {
            return 0;
        }
    } else if (U32(table, 0u) != 0x6au || U32(table, 16u) != 0x6bu) {
        return 0;
    }

    uint8_t *widget = PTR(view, 0x3ec8u + 6u * 8u);
    const uint8_t *param = PTR(table, 104u);
    if (!widget || !param || param != widget + 0x1d8u ||
        (param[0x2c] && U32(param, 0x3cu) != UINT32_MAX)) {
        return 0;
    }
    const uint8_t *sprite = widget + 0x248u;
    if (!PTR(sprite, 0xd0u) || U32(sprite, 0xd8u) != 0x00090009u ||
        PTR(sprite, 0x78u) || U32(sprite, 0x80u) != UINT32_MAX) {
        return 0;
    }

    *out = (mask){0};
    uint32_t token = aspect_ap_completed_selection_read();
    uint32_t id = token & 15u;
    if (!(token & 16u) || id < 4u || id > 9u) return widget;

    native_model_lock();
    rect box = {(int32_t)*native_yuv_x(), (int32_t)*native_yuv_y(),
                (int32_t)*native_yuv_w(), (int32_t)*native_yuv_h()};
    uint32_t route = *native_output();
    uint32_t format = *native_panel_aspect();
    uint32_t mode = *native_mode();
    uint32_t native = *native_still_aspect();
    uint32_t direction = *native_orientation();
    uint32_t mapping = *native_display_mapping();
    native_model_unlock();

    if (token != aspect_ap_completed_selection_read() || mode != 2u || native != 0u ||
        direction != U32(p, 8u) || direction != U32(p, fn38 ? 0x11f0u : 0x1248u) ||
        route != U32(p, fn38 ? 0x0e28u : 0x0f68u)) {
        return widget;
    }

    if (route > 1u || (route == 1u && (format < 1u || format > 3u)) ||
        U32(param, 0x20u) != (direction ? 480u : 640u) ||
        U32(param, 0x24u) != (direction ? 640u : 480u)) {
        return widget;
    }

    aspect_display_mask(out, box, id, native, direction, mapping);
    return widget;
}

uint8_t *aspect_fn38_ui_geometry(const uint8_t *p, mask *out)
{
    return geometry(p, out, 1u);
}

uint8_t *aspect_fn76_ui_geometry(const uint8_t *p, mask *out)
{
    return geometry(p, out, 0u);
}
