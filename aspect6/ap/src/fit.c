/* AutoReview & Playback display box layout and album decode/scale for A7C II (ILCE-7CM2 2.01). */
#include <stdint.h>

extern void native_review_layout(const void *, void *);
extern uint32_t native_album_scale(void *, void *, uint32_t, void *);
extern uint32_t native_album_final_scale(void *, void *, uint32_t, uint32_t, void *, void *);
extern uint32_t native_album_backdrop_gate(uint32_t, uint32_t, uint32_t, uint32_t);
extern void native_hw_jdec(void *, uint32_t *);
extern void native_album_scale_yuv(void *, uint32_t *);
extern uint32_t native_album_fill(const void *, const void *, void *);
extern const uint8_t *native_display_config(void);
extern const uint8_t *const native_vga_layout_table;
extern const uint16_t aspect_main_dimensions[18][2];

typedef struct {
    uint16_t x, y, width, height;
} picture_area;

typedef struct {
    uint16_t canvas_width, canvas_height;
    picture_area valid, target;
} album_geometry;

static uint16_t halfword(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t is_near_3_2(uint32_t w, uint32_t h, uint32_t tol)
{
    uint32_t lhs = 2u * w;
    uint32_t rhs = 3u * h;
    uint32_t diff = lhs >= rhs ? lhs - rhs : rhs - lhs;
    return diff <= tol;
}

static void fit_review_box(const uint64_t *args, void *result, uint32_t w, uint32_t h,
                           uint32_t sel_off, uint32_t expand_envelope)
{
    const uint8_t *selectors = (const uint8_t *)(uintptr_t)args[5];
    const uint8_t *geom_tbl = (const uint8_t *)(uintptr_t)args[4];
    uint32_t sel_idx = selectors[sel_off];
    if (sel_idx == 0u) {
        native_review_layout(args, result);
        return;
    }

    const uint8_t *entry = geom_tbl + 12u * sel_idx;
    uint32_t x0 = halfword(entry + 8u);
    uint32_t y0 = halfword(entry + 10u);
    uint32_t bw0 = halfword(entry + 12u);
    uint32_t bh0 = halfword(entry + 14u);
    if (!bw0 || !bh0) {
        native_review_layout(args, result);
        return;
    }

    uint32_t ex0 = x0, ey0 = y0, ex1 = x0 + bw0, ey1 = y0 + bh0;
    if (expand_envelope) {
        for (uint32_t k = 1u; k <= 2u; ++k) {
            uint32_t idx = selectors[sel_off + k];
            if (!idx) continue;
            const uint8_t *e = geom_tbl + 12u * idx;
            uint32_t cx = halfword(e + 8u);
            uint32_t cy = halfword(e + 10u);
            uint32_t cw = halfword(e + 12u);
            uint32_t ch = halfword(e + 14u);
            if (!cw || !ch || cx + cw > 640u || cy + ch > 480u) continue;
            if (cx < ex0) ex0 = cx;
            if (cy < ey0) ey0 = cy;
            if (cx + cw > ex1) ex1 = cx + cw;
            if (cy + ch > ey1) ey1 = cy + ch;
        }
    }

    uint32_t ew = ex1 - ex0;
    uint32_t eh = ey1 - ey0;
    uint64_t par_num = 3ull * (uint64_t)bh0;
    uint64_t par_den = 2ull * (uint64_t)bw0;
    uint64_t lhs = (uint64_t)ew * par_num * (uint64_t)h;
    uint64_t rhs = (uint64_t)eh * par_den * (uint64_t)w;
    uint32_t nw, nh;
    if (lhs <= rhs) {
        nw = ew & ~3u;
        uint64_t denom = par_den * (uint64_t)w;
        nh = (uint32_t)(((uint64_t)nw * par_num * (uint64_t)h + denom) / (denom * 2ull)) * 2u;
        if (nh > eh) nh = eh & ~1u;
    } else {
        nh = eh & ~1u;
        uint64_t denom = par_num * (uint64_t)h;
        nw = (uint32_t)(((uint64_t)nh * par_den * (uint64_t)w + denom * 2ull) / (denom * 4ull)) * 4u;
        if (nw > ew) nw = ew & ~3u;
    }
    if (!nw || !nh) {
        native_review_layout(args, result);
        return;
    }
    uint32_t nx = ex0 + (ew - nw) / 2u;
    uint32_t ny = ey0 + (eh - nh) / 2u;

    /* byte +4 = 0 selects explicit destination fitting without changing native body */
    uint16_t geometry[8] = {0, 0, 0, 0, (uint16_t)nx, (uint16_t)ny, (uint16_t)nw, (uint16_t)nh};
    uint64_t choices[40];
    for (unsigned i = 0; i < 40u; ++i) ((volatile uint64_t *)choices)[i] = 0u;
    uint64_t local[6];
    for (unsigned i = 0; i < 6u; ++i) local[i] = args[i];
    local[4] = (uintptr_t)geometry;
    local[5] = (uintptr_t)choices;
    native_review_layout(local, result);
}

void aspect_review_layout(const uint64_t *args, void *result, const uint8_t *seq)
{
    if (!args || !result || !seq) {
        native_review_layout(args, result);
        return;
    }

    const uint8_t *pin = seq + 0x13cu;
    uint32_t w = halfword(pin + 0x36u);
    uint32_t h = halfword(pin + 0x38u);
    const uint32_t *words = (const uint32_t *)args;
    if (pin[0x1eu] != 1u || !w || !h || is_near_3_2(w, h, 12u) ||
        words[0] != 2u || words[1] != 0u || words[2] != 7u ||
        !args[4] || !args[5]) {
        native_review_layout(args, result);
        return;
    }

    uint32_t device = words[3];
    uint32_t sel_off;
    if (device == 1u) {
        sel_off = 0x5cu;
    } else if (device == 2u) {
        sel_off = 0x6au;
    } else if (device == 4u) {
        sel_off = 0x78u;
    } else {
        native_review_layout(args, result);
        return;
    }

    fit_review_box(args, result, w, h, sel_off, 1u);
}

void aspect_playback_layout(const uint64_t *args, void *result, const uint8_t *frame)
{
    if (!args || !result || !frame) {
        native_review_layout(args, result);
        return;
    }

    const uint32_t *words = (const uint32_t *)args;
    if (words[0] != 1u || words[1] != 0u ||
        (words[2] >= 4u && words[2] <= 6u) ||
        !args[4] || !args[5]) {
        native_review_layout(args, result);
        return;
    }

    uint32_t device = words[3];
    uint32_t col;
    if (device == 1u) {
        col = 0x04u;
    } else if (device == 2u) {
        col = 0x12u;
    } else if (device == 4u) {
        col = 0x20u;
    } else {
        native_review_layout(args, result);
        return;
    }

    const album_geometry *fg = (const album_geometry *)(frame + 0x30u);
    uint32_t vw = fg->valid.width;
    uint32_t vh = fg->valid.height;
    if (!vw || !vh || fg->target.x != 0u || fg->target.y != 0u ||
        fg->target.width != vw || fg->target.height != vh) {
        native_review_layout(args, result);
        return;
    }

    if (words[6] == 90u || words[6] == 270u) {
        uint32_t t = vw;
        vw = vh;
        vh = t;
    }
    if (is_near_3_2(vw, vh, (vw >> 6) + 16u)) {
        native_review_layout(args, result);
        return;
    }

    uint32_t row = (words[4] == 2u) ? 5u : 4u;
    fit_review_box(args, result, vw, vh, row * 0x2cu + col, row == 4u ? 1u : 0u);
}

static uint32_t custom_album_size(uint32_t width, uint32_t height)
{
    if (width < height) {
        uint32_t t = width;
        width = height;
        height = t;
    }
    for (unsigned i = 0; i < 18u; ++i) {
        if (width == aspect_main_dimensions[i][0] && height == aspect_main_dimensions[i][1]) return 1;
    }
    /* JPEG SCN output from the native 1616 x 1080 source. */
    return (width == 1616u && (height == 568u || height == 600u || height == 696u || height == 688u)) ||
           (height == 1080u && (width == 1344u || width == 1264u));
}

static album_geometry *use_album_picture_area(void *source, uint32_t width, uint32_t height,
                                               uint32_t kind, album_geometry *saved)
{
    if (kind != 1u || !source || !custom_album_size(width, height)) return 0;
    album_geometry *geometry = (album_geometry *)((uint8_t *)source + 0x30u);
    picture_area valid = geometry->valid, target = geometry->target;
    if (!target.width || !target.height ||
        (uint32_t)valid.x + valid.width > geometry->canvas_width ||
        (uint32_t)valid.y + valid.height > geometry->canvas_height ||
        (uint32_t)target.x + target.width > valid.width ||
        (uint32_t)target.y + target.height > valid.height ||
        (target.width == valid.width && target.height == valid.height)) {
        return 0;
    }

    /* A decode or an earlier scale placed the pixels in the target, relative
     * to the valid origin. Retain the canvas and address those pixels directly. */
    saved->valid = valid;
    saved->target = target;
    geometry->valid = (picture_area){(uint16_t)(valid.x + target.x), (uint16_t)(valid.y + target.y),
                                     target.width, target.height};
    geometry->target = (picture_area){0, 0, target.width, target.height};
    return geometry;
}

static void restore_album_picture_area(album_geometry *geometry, const album_geometry *saved)
{
    if (geometry) {
        geometry->valid = saved->valid;
        geometry->target = saved->target;
    }
}

uint32_t aspect_album_scale(void *sequence, void *source, uint32_t rotation, void *dest,
                            uint32_t width, uint32_t height, uint32_t kind)
{
    album_geometry saved;
    album_geometry *geometry = use_album_picture_area(source, width, height, kind, &saved);
    uint32_t result = native_album_scale(sequence, source, rotation, dest);
    restore_album_picture_area(geometry, &saved);
    return result;
}

uint32_t aspect_album_final_scale(void *sequence, void *source, uint32_t mode, uint32_t rotation,
                                  void *dest, void *status, uint64_t dimensions, uint32_t kind)
{
    album_geometry saved;
    album_geometry *geometry = use_album_picture_area(
        source, (uint32_t)dimensions, (uint32_t)(dimensions >> 32), kind, &saved
    );
    uint32_t result = native_album_final_scale(sequence, source, mode, rotation, dest, status);
    restore_album_picture_area(geometry, &saved);
    return result;
}

uint32_t aspect_album_backdrop_gate(uint32_t content, uint32_t enabled, uint32_t output,
                                   uint32_t layout, uint64_t dimensions, uint32_t kind)
{
    /* The fixed backdrop has only stock fit tables. Its native fallback
     * fits the actual JPEG dimensions without changing the read or decode. */
    if (kind == 1u && custom_album_size((uint32_t)dimensions, (uint32_t)(dimensions >> 32))) {
        return 0;
    }
    return native_album_backdrop_gate(content, enabled, output, layout);
}

static uint32_t full_vga_canvas(const album_geometry *geometry)
{
    return geometry->canvas_width == 640u && geometry->canvas_height == 480u &&
           !geometry->valid.x && !geometry->valid.y &&
           geometry->valid.width == 640u && geometry->valid.height == 480u;
}

static uint32_t separate_yuv_buffers(const uint8_t *request)
{
    uint64_t source = *(const uint64_t *)(request + 0x20u);
    uint64_t dest = *(const uint64_t *)(request + 0x78u);
    uint32_t source_length = *(const uint32_t *)(request + 0x28u);
    uint32_t dest_length = *(const uint32_t *)(request + 0x80u);
    if (!source || !dest || !source_length || !dest_length) return 0;

    /* Both buffers are mapped by offset into the same backing device. */
    return source < dest ? dest - source >= source_length : source - dest >= dest_length;
}

static uint32_t area_fits(picture_area area, uint32_t width, uint32_t height)
{
    return area.width && area.height &&
           (uint32_t)area.x + area.width <= width &&
           (uint32_t)area.y + area.height <= height;
}

static void vga_entry_wh(const uint8_t *vga_tbl, uint8_t idx, uint32_t *w_out, uint32_t *h_out)
{
    const uint8_t *entry = vga_tbl + 4u + 12u * (uint32_t)idx;
    *w_out = ((uint32_t)halfword(entry + 8u) + 3u) & ~3u;
    *h_out = (uint32_t)halfword(entry + 10u);
}

/* Fit active picture into the full active display VGA canvas while preserving
 * physical aspect ratio via the display config's native 3:2 box (PAR = 3*bh0 / 2*bw0):
 *   - 3:2 Back LCD (0x04c65d68): bw0=640, bh0=480 -> PAR = 9:8
 *   - 4:3 EVF      (0x04c65f28): bw0=640, bh0=428, bh1=480 -> PAR ~= 1:1, full 640x480
 */
static picture_area fit_vga_par_box(const uint8_t *cfg, const uint8_t *vga_tbl, picture_area picture)
{
    if (!cfg || !vga_tbl) return (picture_area){0, 0, 0, 0};

    uint32_t bw0, bh0, bw1, bh1, bw2, bh2;
    vga_entry_wh(vga_tbl, cfg[0xb4u], &bw0, &bh0);
    vga_entry_wh(vga_tbl, cfg[0xb6u], &bw1, &bh1);
    vga_entry_wh(vga_tbl, cfg[0xb5u], &bw2, &bh2);
    if (!bw0 || !bh0 || bw0 > 640u || bh0 > 480u) return (picture_area){0, 0, 0, 0};

    uint32_t max_w = bw0, max_h = bh0;
    if (bw1 <= 640u && bw1 > max_w) max_w = bw1;
    if (bw2 <= 640u && bw2 > max_w) max_w = bw2;
    if (bh1 <= 480u && bh1 > max_h) max_h = bh1;
    if (bh2 <= 480u && bh2 > max_h) max_h = bh2;

    uint64_t par_num = 3ull * (uint64_t)bh0;
    uint64_t par_den = 2ull * (uint64_t)bw0;
    uint64_t lhs = (uint64_t)max_w * par_num * (uint64_t)picture.height;
    uint64_t rhs = (uint64_t)max_h * par_den * (uint64_t)picture.width;
    uint32_t w, h;
    if (lhs <= rhs) {
        w = max_w & ~3u;
        uint64_t denom = par_den * (uint64_t)picture.width;
        h = (uint32_t)(((uint64_t)w * par_num * (uint64_t)picture.height + denom) / (denom * 2ull)) * 2u;
        if (h > max_h) h = max_h & ~1u;
    } else {
        h = max_h & ~1u;
        uint64_t denom = par_num * (uint64_t)picture.height;
        w = (uint32_t)(((uint64_t)h * par_den * (uint64_t)picture.width + denom * 2ull) / (denom * 4ull)) * 4u;
        if (w > max_w) w = max_w & ~3u;
    }
    if (!w || !h) return (picture_area){0, 0, 0, 0};
    return (picture_area){(uint16_t)((640u - w) / 2u), (uint16_t)((480u - h) / 2u),
                          (uint16_t)w, (uint16_t)h};
}

const picture_area *aspect_album_vga_scale(uint8_t *request, uint32_t *status, const uint8_t *sequence)
{
    const album_geometry *frame = (const album_geometry *)(sequence + 0x1140u);
    album_geometry *src = (album_geometry *)(request + 0x30u);
    album_geometry *dst = (album_geometry *)(request + 0x88u);
    uint32_t layout = *(const uint32_t *)(sequence + 0x116cu);
    uint32_t width = *(const uint32_t *)(sequence + 0x3cu);
    uint32_t height = *(const uint32_t *)(sequence + 0x40u);
    picture_area picture = frame->target;
    if ((layout != 0u && layout != 2u) ||
        *(const uint32_t *)(sequence + 0xbacu) != 1u ||
        !custom_album_size(width, height) || !full_vga_canvas(dst) ||
        !area_fits(picture, frame->valid.width, frame->valid.height) ||
        !separate_yuv_buffers(request)) {
        goto original;
    }

    picture_area target;
    if (layout == 2u) {
        if (!full_vga_canvas(frame) || !full_vga_canvas(src) ||
            (picture.width == 640u && picture.height == 480u)) goto original;
        target = picture;
    } else {
        /* Layout 0 uses a stock destination box but can carry a larger source canvas. */
        if (frame->valid.x || frame->valid.y || src->valid.x || src->valid.y ||
            frame->canvas_width != src->canvas_width || frame->canvas_height != src->canvas_height ||
            frame->valid.width != src->valid.width || frame->valid.height != src->valid.height ||
            !area_fits(src->valid, src->canvas_width, src->canvas_height) ||
            !area_fits(dst->target, 640u, 480u)) goto original;
        target = fit_vga_par_box(native_display_config(), native_vga_layout_table, picture);
        if (!target.width || !target.height) goto original;
    }

    uint64_t clear[11];
    const uint64_t *buffer = (const uint64_t *)(request + 0x58u);
    for (unsigned i = 0; i < 11u; ++i) clear[i] = buffer[i];
    if (!native_album_fill(sequence, clear, clear)) goto original;

    picture_area saved_valid = src->valid, saved_src = src->target, saved_dst = dst->target;
    src->valid = picture;
    src->target = (picture_area){0, 0, picture.width, picture.height};
    dst->target = target;
    native_album_scale_yuv(request, status);
    if (!*status) return layout == 0u ? &dst->target : 0;

    /* The caller publishes the cache even on a scale error. Retry with the stock request. */
    src->valid = saved_valid;
    src->target = saved_src;
    dst->target = saved_dst;
original:
    native_album_scale_yuv(request, status);
    return 0;
}

void aspect_album_jdec(uint8_t *jdec_req, uint32_t *status, uint8_t *frame,
                       uint64_t dimensions, uint32_t kind, uint32_t decode_mode)
{
    uint32_t jw = (uint32_t)dimensions;
    uint32_t jh = (uint32_t)(dimensions >> 32);
    if (jdec_req && frame && kind == 1u && decode_mode == 0u && custom_album_size(jw, jh)) {
        album_geometry *rg = (album_geometry *)(jdec_req + 0x60u);
        album_geometry *fg = (album_geometry *)(frame + 0x30u);
        if (rg->canvas_width >= 1920u && rg->canvas_height >= 1080u &&
            fg->canvas_width == rg->canvas_width && fg->canvas_height == rg->canvas_height) {
            uint32_t max_w = rg->canvas_width & ~15u;
            uint32_t max_h = rg->canvas_height & ~7u;
            if (rg->canvas_height == 1088u) {
                max_h = 1080u;
            } else if (rg->canvas_height == 2176u) {
                max_h = 2160u;
            } else if (rg->canvas_height == 4352u) {
                max_h = 4320u;
            }

            uint32_t dec_w, dec_h;
            if ((uint64_t)max_w * (uint64_t)jh <= (uint64_t)max_h * (uint64_t)jw) {
                dec_w = max_w;
                dec_h = (uint32_t)((((uint64_t)dec_w * (uint64_t)jh + (uint64_t)jw * 4ull) /
                                    ((uint64_t)jw * 8ull)) *
                                   8ull);
                if (dec_h < 8u) dec_h = 8u;
                if (dec_h > max_h) dec_h = max_h;
            } else {
                dec_h = max_h;
                dec_w = (uint32_t)((((uint64_t)dec_h * (uint64_t)jw + (uint64_t)jh * 8ull) /
                                    ((uint64_t)jh * 16ull)) *
                                   16ull);
                if (dec_w < 16u) dec_w = 16u;
                if (dec_w > max_w) dec_w = max_w;
            }

            picture_area area = {0, 0, (uint16_t)dec_w, (uint16_t)dec_h};
            rg->valid = area;
            rg->target = area;
            fg->valid = area;
            fg->target = area;
        }
    }
    native_hw_jdec(jdec_req, status);
}
