/* Recording preview guide ownership, capability override, and capacity check
 * for Sony A7C II (ILCE-7CM2 2.01).
 */
#include <stdint.h>
#include <stddef.h>
#include "native_widget_allocation.h"

extern uint32_t aspect_ap_completed_selection_read(void);
extern void aspect_preview_initialize(void);

typedef struct {
    uintptr_t param;
    uint32_t generation;
    uint32_t reserved;
    uint64_t memo;
} aspect_preview_owner;

aspect_preview_owner aspect_preview_owners[12];

#define LOAD(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define STORE(p, value) __atomic_store_n((p), (value), __ATOMIC_RELEASE)
#define HIDE UINT32_MAX

static uint32_t advance_pass(aspect_preview_owner *slot)
{
    uint32_t old = LOAD(&slot->generation);
    if (old >= 0x7ffffffeu) return 0;
    uint32_t next = old + 1u;
    return __atomic_compare_exchange_n(&slot->generation, &old, next, 1,
                                       __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) ? next : 0u;
}

static uint32_t advance_owner(aspect_preview_owner *slot)
{
    uint32_t old = LOAD(&slot->generation);
    for (;;) {
        if (old >= 0x7ffffffeu) return 0;
        uint32_t next = old + 1u;
        if (__atomic_compare_exchange_n(&slot->generation, &old, next, 0,
                                          __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            return next;
        }
    }
}

void aspect_preview_bind(unsigned index, uintptr_t param)
{
    if (index >= 12u) return;
    aspect_preview_owner *slot = &aspect_preview_owners[index];
    STORE(&slot->param, 0);
    STORE(&slot->memo, 0);
    if (!advance_owner(slot)) return;
    STORE(&slot->param, param);
}

void aspect_preview_unbind(uintptr_t param)
{
    if (!param) return;
    for (unsigned i = 0; i < 12; ++i) {
        aspect_preview_owner *slot = &aspect_preview_owners[i];
        if (LOAD(&slot->param) != param) continue;
        STORE(&slot->param, 0);
        STORE(&slot->memo, 0);
        (void)advance_owner(slot);
    }
}

/* A7C II presenter tables: family 0 @ +0x258 (row 4), family 1 @ +0x1a0 (row 3) */
static void register_owner(const uint8_t *presenter, uint32_t layer, unsigned family)
{
    if (!presenter || layer > 5u) return;
    uintptr_t param = 0;
    const uint8_t *view = *(const uint8_t *const *)(presenter + (family ? 0x198u : 0x250u));
    const uint8_t *table = *(const uint8_t *const *)(presenter + (family ? 0x1a0u : 0x258u));
    unsigned row = family ? 3u : 4u;
    if (view && table && *(const uint32_t *)(table + row * 16u) == 0x3du) {
        uintptr_t widget = *(const uintptr_t *)(view + 0x3ec8u + row * 8u);
        uintptr_t candidate = *(const uintptr_t *)(table + row * 16u + 8u);
        if (widget && candidate == widget + 0x1d8u) param = candidate;
    }
    if (param) aspect_preview_initialize();
    aspect_preview_bind(family * 6u + layer, param);
}

void aspect_preview_register_first(const uint8_t *presenter, uint32_t layer)
{
    register_owner(presenter, layer, 0u);
}

void aspect_preview_register_second(const uint8_t *presenter, uint32_t layer)
{
    register_owner(presenter, layer, 1u);
}

static aspect_preview_owner *find(uintptr_t param)
{
    if (!param) return 0;
    for (unsigned i = 0; i < 12; ++i) {
        if (LOAD(&aspect_preview_owners[i].param) == param) {
            return &aspect_preview_owners[i];
        }
    }
    return 0;
}

/* A7C II model offsets inside guide_producer: mode @ +0x22c8, aspect @ +0x22a0 */
uint64_t aspect_preview_producer_begin(const uint8_t *param, const uint8_t *model)
{
    if (!param || !model) return 0;
    aspect_preview_owner *slot = find((uintptr_t)param);
    if (!slot) return 0;
    STORE(&slot->memo, 0);
    uint32_t generation = advance_pass(slot);
    if (!generation) return 0;
    uint32_t token = aspect_ap_completed_selection_read();
    uint32_t id = token & 15u;
    uint32_t custom = (token & 16u) && id >= 4u && id <= 9u &&
        *(const uint32_t *)(model + 0x22c8u) == 2u &&
        *(const uint32_t *)(model + 0x22a0u) == 0u &&
        (*(const uint32_t *)(model + 0x2370u) != 0u ||
         *(const uint32_t *)(model + 0x2390u) != 1u);
    if (LOAD(&slot->param) != (uintptr_t)param || LOAD(&slot->generation) != generation) {
        return 0;
    }
    return ((uint64_t)generation << 33) | ((uint64_t)custom << 32) | token;
}

/* The camera's stock marker lookup can clear +0x44 even when the still
 * display predicate is allowed. The custom mask uses the YUV snapshot that
 * the same producer has already received, independently of marker settings.
 */
static void publish_custom_guide(uint8_t *param, const uint8_t *model)
{
    uint32_t route = *(const uint32_t *)(model + 0x23b0u);
    uint32_t format = *(const uint32_t *)(model + 0x23d0u);
    uint32_t x = *(const uint32_t *)(model + 0x22f0u);
    uint32_t y = *(const uint32_t *)(model + 0x2310u);
    uint32_t w = *(const uint32_t *)(model + 0x2330u);
    uint32_t h = *(const uint32_t *)(model + 0x2350u);
    if (route > 1u || (route == 1u && (format < 1u || format > 3u)) ||
        x >= 640u || y >= 480u || !w || !h || w > 640u - x || h > 480u - y) {
        param[0x44] = 0;
        return;
    }
    static const uint8_t source_index[3] = {0, 2, 1};
    uint32_t *rect = (uint32_t *)(param + 0x30u);
    rect[0] = x;
    rect[1] = y;
    rect[2] = w;
    rect[3] = h;
    rect[4] = route == 0u ? 3u : source_index[format - 1u];
    param[0x45] = 0;
    param[0x46] = *(const uint32_t *)(model + 0x2478u) == 4u;
    param[0x44] = 1;
}

void aspect_preview_producer_finish(uint8_t *param, uint64_t cookie, const uint8_t *model)
{
    if (!cookie) return;
    aspect_preview_owner *slot = find((uintptr_t)param);
    if (!slot || LOAD(&slot->generation) != (uint32_t)(cookie >> 33) ||
        LOAD(&slot->param) != (uintptr_t)param) {
        return;
    }
    if ((cookie >> 32) & 1u) {
        if ((uint32_t)cookie != aspect_ap_completed_selection_read()) return;
        publish_custom_guide(param, model);
    }
    STORE(&slot->memo, cookie);
}

uint32_t aspect_preview_guide_read(const uint8_t *widget)
{
    if (!widget) return 0;
    uintptr_t param = (uintptr_t)(widget + 0x1d8u);
    aspect_preview_owner *slot = find(param);
    if (!slot) return 0;
    uint32_t generation = LOAD(&slot->generation);
    uint64_t memo = LOAD(&slot->memo);
    uint32_t token = aspect_ap_completed_selection_read();
    if (!memo || (memo >> 33) != generation || (uint32_t)memo != token ||
        LOAD(&slot->generation) != generation || LOAD(&slot->param) != param) {
        return HIDE;
    }
    if (!((memo >> 32) & 1u)) return 0;
    uint32_t id = token & 15u;
    if (!(token & 16u) || id < 4u || id > 9u || !widget[0x204] || !widget[0x21c] ||
        *(const uint32_t *)(widget + 0x218u) > 3u ||
        *(const int32_t *)(widget + 0x210u) <= 0 ||
        *(const int32_t *)(widget + 0x214u) <= 0) {
        return HIDE;
    }
    return id;
}

/* A7C II presenter -> model bases: family 0 +0x1640, family 1 +0x14d8 */
uint32_t aspect_preview_custom_capability(const uint8_t *presenter,
                                         uint32_t row, uint32_t family)
{
    if (!presenter || family > 1u || row != (family ? 3u : 4u)) return 0;
    uint32_t token = aspect_ap_completed_selection_read();
    uint32_t id = token & 15u;
    if (!(token & 16u) || id < 4u || id > 9u) return 0;
    const uint8_t *model = presenter + (family ? 0x14d8u : 0x1640u);
    return *(const uint32_t *)(model + 0x22c8u) == 2u &&
           *(const uint32_t *)(model + 0x22a0u) == 0u;
}

/* A7C II widget counts: family 0 = 565 rows (0x235), family 1 = 383 rows (0x17f) */
void aspect_preview_prepare_create(const uint8_t *view, const uint8_t *layout,
                                   uint32_t count, uint8_t *flags, uint32_t family)
{
    if (!view || !layout || !flags || family > 1u ||
        count != (family ? 383u : 565u)) {
        return;
    }
    uint32_t row = family ? 3u : 4u;
    if (*(const uint32_t *)(layout + row * 0x34u) != 0x3du) return;
    flags[row] = 1u;
    uint32_t capacity = *(const uint32_t *)(view + 0x3ea0u), total = 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t type = *(const uint32_t *)(layout + i * 0x34u);
        if (type >= sizeof(aspect_native_alloc_units) / sizeof(aspect_native_alloc_units[0])) return;
        uint32_t alternate = (i != row) && (flags[i] != 0u);
        uint32_t bytes = (uint32_t)aspect_native_alloc_units[type][alternate] * 128u;
        if (!bytes || bytes >= capacity - total) return;
        total += bytes;
    }
    flags[row] = 0u;
}
