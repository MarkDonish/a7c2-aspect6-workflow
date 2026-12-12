/* Widget-arena capacity guards for selection (98 rows, mask row 4),
 * Fn38 (38 rows, mask row 6), and Fn76 (76 rows, mask row 6) on A7C II 2.01.
 */
#include <stdint.h>
#include <stddef.h>

extern const uint16_t aspect_native_alloc_units[0x9e][2];

#define U32(p, o) (*(const uint32_t *)((const uint8_t *)(p) + (o)))

static void prepare_mask_row(const uint8_t *view, const uint8_t *layout,
                             uint32_t count, uint8_t *flags,
                             uint32_t expected_count, uint32_t row)
{
    if (!view || !layout || !flags || count != expected_count || U32(layout, row * 52u) != 0u) {
        return;
    }
    flags[row] = 1u;
    uint32_t capacity = U32(view, 0x3ea0u), total = 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t type = U32(layout, i * 52u);
        if (type >= sizeof(aspect_native_alloc_units) / sizeof(aspect_native_alloc_units[0])) {
            return;
        }
        uint32_t alternate = (i != row) && (flags[i] != 0u);
        uint32_t n = (uint32_t)aspect_native_alloc_units[type][alternate] * 128u;
        if (!n || n >= capacity - total) return;
        total += n;
    }
    flags[row] = 0u;
}

void aspect_selection_prepare(const uint8_t *view, const uint8_t *layout,
                              uint32_t count, uint8_t *flags)
{
    if (count != 98u || !layout || U32(layout, 0u) != 0x3au) return;
    prepare_mask_row(view, layout, count, flags, 98u, 4u);
}

void aspect_fn38_prepare(const uint8_t *view, const uint8_t *layout,
                         uint32_t count, uint8_t *flags)
{
    if (count != 38u || !layout || U32(layout, 0u) != 1u || U32(layout, 3u * 52u) != 0x6au ||
        U32(layout, 4u * 52u) != 0x6bu) {
        return;
    }
    prepare_mask_row(view, layout, count, flags, 38u, 6u);
}

void aspect_fn76_prepare(const uint8_t *view, const uint8_t *layout,
                         uint32_t count, uint8_t *flags)
{
    if (count != 76u || !layout || U32(layout, 0u) != 0x6au || U32(layout, 1u * 52u) != 0x6bu) {
        return;
    }
    prepare_mask_row(view, layout, count, flags, 76u, 6u);
}
