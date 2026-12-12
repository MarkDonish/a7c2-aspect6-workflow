/* Sony A7C II (ILCE-7CM2 2.01) CP per-capture sidecar latch & crop adapters.
 * Never passes custom IDs to native RAW/AF/dimension machinery.
 */
#include <stdint.h>
#include "crop_core.h"

#define A7C2_GFW_CONFIG       0x0165a720u
#define A7C2_GFW_ASPECT_OFF   0xe0u
#define A7C2_GFW_MANAGER_REQ  0x0171f4d8u
#define A7C2_GFW_SNAPSHOT     0x0171f500u
#define A7C2_GFW_COPY_LEN     0xd64u

#define A7C2_POOL_ADDR        0x0110ec44u
#define A7C2_POOL_COUNT_ADDR  0x0110ec48u
#define A7C2_POOL_BASE_ADDR   0x0110ec54u
#define A7C2_POOL_MAX         490u
#define A7C2_POOL_STRIDE      0x67b8u

#define A7C2_TASK_ASPECT_OFF  0x24u
#define A7C2_TASK_FLAGS_OFF   0x3cu
#define A7C2_TASK_MAIN_FMT    0x5a88u
#define A7C2_TASK_SUB_FMT     0x5a90u
#define A7C2_TASK_REQ_ID      0x5c04u
#define A7C2_TASK_HEIF_UNION  0x5c58u
#define A7C2_HEIF_COPY_LEN    0x23cu
#define A7C2_TASK_JPEG_MAIN   0x6088u
#define A7C2_TASK_JPEG_SCN    0x60ecu

extern volatile uint32_t aspect_selected_custom;

/* Thumb->ARM veneers in cp_crop_wrappers.S for ARM-mode native callees */
extern void *aspect_call_memcpy(void *dst, const void *src, uint32_t len);
extern void *aspect_call_heif_memcpy(void *dst, const void *src, uint32_t len);
extern void *aspect_call_bzero(void *dst, uint32_t len);

static uint8_t task_ids[A7C2_POOL_MAX];
static uint32_t frozen_id, frozen_request;

static void barrier(void) { __asm__ volatile ("dmb ish" ::: "memory"); }
static uint32_t read32(uintptr_t p) { return *(const volatile uint32_t *)p; }

static uint32_t task_index(uintptr_t task)
{
    uintptr_t base = read32(A7C2_POOL_BASE_ADDR);
    uint32_t count = read32(A7C2_POOL_COUNT_ADDR);
    if (!base || !count || count > A7C2_POOL_MAX || task < base) return A7C2_POOL_MAX;
    uint32_t offset = (uint32_t)(task - base);
    uint32_t index = aspect_divide(offset, A7C2_POOL_STRIDE);
    if (index >= count || index * A7C2_POOL_STRIDE != offset) return A7C2_POOL_MAX;
    return index;
}

void aspect_pool_reset(uintptr_t pool)
{
    if (pool == A7C2_POOL_ADDR) {
        aspect_call_bzero(task_ids, sizeof(task_ids));
        barrier();
    }
}

uint32_t aspect_task_id(uintptr_t task)
{
    uint32_t index = task_index(task);
    if (index >= A7C2_POOL_MAX) return 0;
    barrier();
    uint32_t id = task_ids[index];
    return (id >= 4u && id <= 9u) ? id : 0;
}

void aspect_task_clear(uintptr_t task)
{
    uint32_t index = task_index(task);
    if (index < A7C2_POOL_MAX) {
        task_ids[index] = 0;
        barrier();
    }
}

/* Hook 2 (0x00b0e0b6): wraps ARM native_memcpy (0x0061e60c), len 0xd64. */
void *aspect_freeze_copy(void *destination, const void *source, uint32_t length)
{
    uint32_t id = 0;
    if ((uintptr_t)destination == A7C2_GFW_SNAPSHOT &&
        (uintptr_t)source == A7C2_GFW_CONFIG &&
        length == A7C2_GFW_COPY_LEN &&
        read32((uintptr_t)source + A7C2_GFW_ASPECT_OFF) == 2u) {
        id = aspect_selected_custom;
    }
    frozen_id = (id >= 4u && id <= 9u) ? id : 0;
    frozen_request = read32(A7C2_GFW_MANAGER_REQ);
    barrier();
    return aspect_call_memcpy(destination, source, length);
}

/* Hook 3 (0x00b0c468): wraps Thumb native_capture_copy (0x004714ad). */
void aspect_capture_copy(void *destination, const void *source)
{
    ((void (*)(void *, const void *))0x004714adu)(destination, source);
    uintptr_t task = (uintptr_t)destination - 0x20u;
    aspect_task_clear(task);
    barrier();
    uint32_t id = frozen_id;
    if ((uintptr_t)source != A7C2_GFW_SNAPSHOT ||
        read32(task + A7C2_TASK_ASPECT_OFF) != 2u ||
        read32(task + A7C2_TASK_REQ_ID) != frozen_request ||
        id < 4u || id > 9u) {
        return;
    }
    uint32_t index = task_index(task);
    if (index < A7C2_POOL_MAX) {
        task_ids[index] = (uint8_t)id;
        barrier();
    }
}

/* Hook 4 (0x00b0c99e): wraps ARM native_memcpy (0x0061e60c), len 0x1e8.
 * Propagates source capture task's frozen custom aspect to cloned task.
 */
void *aspect_capture_clone_copy(void *destination, const void *source, uint32_t length)
{
    void *result = aspect_call_memcpy(destination, source, length);
    if (length != 0x1e8u) return result;

    uintptr_t dst_task = (uintptr_t)destination - 0x20u;
    uint32_t index = task_index(dst_task);
    if (index < A7C2_POOL_MAX) {
        uint32_t id = aspect_task_id((uintptr_t)source - 0x20u);
        if (read32((uintptr_t)destination + 4u) != 2u) id = 0;
        task_ids[index] = (uint8_t)id;
        barrier();
    }
    return result;
}

/* Hook 5 (0x0048da90, +0x6088 Main) & Hook 6 (0x0048cf2e, +0x60ec SCN). */
void *aspect_jpeg_request_copy(void *destination, const void *source, uint32_t length,
                               uintptr_t task)
{
    void *result = aspect_call_memcpy(destination, source, length);
    uint32_t id = aspect_task_id(task);
    uintptr_t offset = (uintptr_t)source - task;
    if (length == sizeof(aspect_geometry) && id &&
        (offset == A7C2_TASK_JPEG_MAIN || offset == A7C2_TASK_JPEG_SCN) &&
        (read32(task + A7C2_TASK_MAIN_FMT) == 1u || read32(task + A7C2_TASK_SUB_FMT) == 1u)) {
        aspect_crop_geometry(
            (const aspect_geometry *)source,
            id | (offset == A7C2_TASK_JPEG_SCN ? ASPECT_GEOMETRY_AUX : 0u),
            0,
            (aspect_geometry *)destination
        );
    }
    return result;
}

/* Hook 7 (0x00488570): wraps ARM native_bzero (0x0061ed00) on 160x120 thumbnail PINs. */
void *aspect_thumbnail_request_clear(void *destination, uint32_t length, uintptr_t task)
{
    void *result = aspect_call_bzero(destination, length);
    uint32_t id = aspect_task_id(task);
    if (!id || length != 0x20u || (read32(task + A7C2_TASK_FLAGS_OFF) & 4u) ||
        (read32(task + A7C2_TASK_MAIN_FMT) != 1u && read32(task + A7C2_TASK_SUB_FMT) != 1u)) {
        return result;
    }
    uint16_t *input = (uint16_t *)((uint8_t *)destination - 0xbcu);
    uint16_t *output = (uint16_t *)((uint8_t *)destination - 0x34u);
    aspect_geometry geo = {input[0], input[1], input[4], input[5], input[2], input[3]};
    if (!aspect_crop_geometry(&geo, id | ASPECT_GEOMETRY_AUX, 0, &geo)) return result;

    uint32_t w = output[4], h = output[5], fw = w, fh = h;
    if (w * geo.height <= h * geo.width) {
        fh = aspect_divide(w * geo.height, geo.width);
    } else {
        fw = aspect_divide(h * geo.width, geo.height);
    }
    fw &= ~3u;
    fh &= ~1u;
    if (!fw || !fh) return result;

    input[2] = geo.x;
    input[3] = geo.y;
    input[4] = input[8] = geo.width;
    input[5] = input[9] = geo.height;
    output[6] = (uint16_t)((w - fw) / 2u);
    output[7] = (uint16_t)((h - fh) / 2u);
    output[8] = (uint16_t)fw;
    output[9] = (uint16_t)fh;
    return result;
}

/* Hook 8 (0x004979e8, +0x5a88) & Hook 9 (0x00497a32, +0x5a90). */
uint32_t aspect_notify_dimensions(uint16_t *wh, uintptr_t task, uint32_t format)
{
    if (!wh || (format != 1u && format != 4u)) return 0;
    uint32_t id = aspect_task_id(task);
    if (!id) return 0;
    aspect_geometry source = {(uint16_t)((wh[0] + 127u) & ~127u), wh[1], wh[0], wh[1], 0, 0};
    aspect_geometry crop;
    if (!aspect_crop_geometry(&source, id, 0, &crop)) return 0;
    wh[0] = crop.width;
    wh[1] = crop.height;
    return 1;
}

/* Hook 10 (0x00497abe): wraps ARM native_heif_memcpy (0x0061e84c), len 0x23c. */
void *aspect_heif_packet_copy(void *destination, const void *source, uint32_t length,
                              uintptr_t task)
{
    void *result = aspect_call_heif_memcpy(destination, source, length);
    if (length != A7C2_HEIF_COPY_LEN || (uintptr_t)source != task + A7C2_TASK_HEIF_UNION ||
        (read32(task + A7C2_TASK_MAIN_FMT) != 4u && read32(task + A7C2_TASK_SUB_FMT) != 4u)) {
        return result;
    }
    uint32_t id = aspect_task_id(task);
    if (id) {
        aspect_geometry *geo = (aspect_geometry *)((uint8_t *)destination + 0xccu);
        aspect_crop_geometry(geo, id, 0, geo);
        geo = (aspect_geometry *)((uint8_t *)destination + 0xecu);
        aspect_crop_geometry(geo, id | ASPECT_GEOMETRY_AUX, 0, geo);
        geo = (aspect_geometry *)((uint8_t *)destination + 0x10cu);
        aspect_crop_geometry(geo, id | ASPECT_GEOMETRY_AUX, 0, geo);
    }
    return result;
}
