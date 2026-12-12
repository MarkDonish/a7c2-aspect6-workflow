/* CP aspect selector (ILCE-7CM2 2.01):
 * Preserves stock wires 0..4 (incl. 4=17:9), maps custom wires 5..10 to
 * private IDs 4..9 in aspect_selected_custom, and returns native 2 (CP 3:2).
 */
#include <stdint.h>

volatile uint32_t aspect_selected_custom;

uint32_t aspect_cp_select(uint32_t cp_aspect)
{
    if (cp_aspect >= 5u && cp_aspect <= 10u) {
        aspect_selected_custom = cp_aspect - 1u;
        return 2u;
    }
    aspect_selected_custom = 0;
    return cp_aspect;
}
