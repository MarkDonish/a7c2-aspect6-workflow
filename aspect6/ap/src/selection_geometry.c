/* Selection preview mask bars for A7C II (ILCE-7CM2 2.01) Leaf 33.
 * Follows the highlighted aspect menu option (presenter+0x6e40) using the
 * presenter's completed model snapshot (+0xe68) and maps into UI orientation.
 */
#include "display_geometry.h"

#define U32(p, o) (*(const uint32_t *)((const uint8_t *)(p) + (o)))
#define PTR(p, o) (*(uint8_t *const *)((const uint8_t *)(p) + (o)))

void aspect_display_mask(mask *out, rect box, uint32_t id, uint32_t native,
                         uint32_t direction, uint32_t mapping)
{
    *out = (mask){0};
    int32_t x = box.x, y = box.y, w = box.w, h = box.h;
    if (id < 4u || id > 9u || native > 3u || x < 0 || y < 0 ||
        w <= 0 || h <= 0 || x > 640 || y > 480 || w > 640 - x || h > 480 - y) {
        return;
    }

    static const uint8_t num[6] = {17, 65, 5, 7, 7, 47};
    static const uint8_t den[6] = {6, 24, 4, 6, 3, 20};
    static const uint8_t base_num[4] = {3, 4, 16, 1};
    static const uint8_t base_den[4] = {2, 3, 9, 1};
    uint32_t n = (uint32_t)num[id - 4u] * base_den[native];
    uint32_t d = (uint32_t)den[id - 4u] * base_num[native];
    /* box is the active source image in UI coordinates. Apply the capture
     * crop fraction to that box, even when the output stretches its pixels.
     */
    if (n < d) {
        int32_t t = (int32_t)(((uint32_t)w * (d - n) + d) / (2u * d));
        if (!t || 2 * t >= w) return;
        out->bars[0] = (rect){x, y, t, h};
        out->bars[1] = (rect){x + w - t, y, t, h};
    } else {
        int32_t t = (int32_t)(((uint32_t)h * (n - d) + n) / (2u * n));
        if (!t || 2 * t >= h) return;
        out->bars[0] = (rect){x, y, w, t};
        out->bars[1] = (rect){x, y + h - t, w, t};
    }

    if (direction) {
        for (uint32_t i = 0; i < 2u; ++i) {
            rect r = out->bars[i];
            if ((direction == 1u) != (mapping == 4u)) {
                out->bars[i] = (rect){480 - r.y - r.h, r.x, r.h, r.w};
            } else {
                out->bars[i] = (rect){r.y, 640 - r.x - r.w, r.h, r.w};
            }
        }
    }
}

uint8_t *aspect_selection_geometry(const uint8_t *presenter, mask *out)
{
    if (!presenter || !out) return 0;
    if (U32(presenter, 0x54f0u) != 33u) return 0;
    uint32_t id = U32(presenter, 0x6e40u) - 5632u + 4u;

    const uint8_t *view = PTR(presenter, 0x80u);
    const uint8_t *table = PTR(presenter, 0x88u);
    if (!view || !table || U32(view, 0x3e90u) != 98u ||
        U32(table, 0u) != 0x3au || U32(table, 64u) != 0u) {
        return 0;
    }
    uint8_t *widget = PTR(view, 0x3ec8u + 4u * 8u);
    const uint8_t *param = PTR(table, 72u);
    const uint8_t *grid = PTR(table, 8u);
    if (!widget || !param || !grid || param != widget + 0x1d8u ||
        (param[0x2c] && U32(param, 0x3cu) != UINT32_MAX)) {
        return 0;
    }
    const uint8_t *sprite = widget + 0x248u;
    if (!PTR(sprite, 0xd0u) || U32(sprite, 0xd8u) != 0x00090009u ||
        PTR(sprite, 0x78u) || U32(sprite, 0x80u) != UINT32_MAX) {
        return 0;
    }

    const uint8_t *model = presenter + 0xe68u;
    uint32_t direction = U32(presenter, 8u);
    uint32_t mapping = U32(model, 0x38e0u);
    *out = (mask){0};
    if (direction > 2u || U32(model, 0x2840u) != direction ||
        U32(param, 0x20u) != (direction ? 480u : 640u) ||
        U32(param, 0x24u) != (direction ? 640u : 480u)) {
        return widget;
    }

    uint32_t route = U32(model, 0x1e8u), format = U32(model, 0x208u);
    if (route > 1u || (route == 1u && (format < 1u || format > 3u))) return widget;
    rect box = {(int32_t)U32(model, 0x128u), (int32_t)U32(model, 0x148u),
                (int32_t)U32(model, 0x168u), (int32_t)U32(model, 0x188u)};
    aspect_display_mask(out, box, id, U32(model, 0xe0u), direction, mapping);
    return widget;
}
