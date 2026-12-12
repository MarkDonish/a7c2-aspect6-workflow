#ifndef ASPECT6_DISPLAY_GEOMETRY_H
#define ASPECT6_DISPLAY_GEOMETRY_H

#include <stdint.h>

typedef struct {
    int32_t x, y, w, h;
} rect;

typedef struct {
    rect bars[2];
} mask;

void aspect_display_mask(mask *out, rect box, uint32_t id, uint32_t native,
                         uint32_t direction, uint32_t mapping);

#endif
