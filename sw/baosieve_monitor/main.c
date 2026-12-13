#include "bio.h"

#include <stdint.h>

#define CS_OUT_N       (1u << 8)
#define TAMPER_LATCH   (1u << 12)
#define INVARIANT_FAIL (1u << 13)

void main(void) {
    set_gpio_mask(INVARIANT_FAIL);
    set_output_pins(INVARIANT_FAIL);
    write_gpio_pins(0);

    // x21 reads pad inputs, not the gpio_out register. This monitor therefore
    // observes pins 8/12 through board-level pad feedback when provided.
    for (;;) {
        uint32_t pins = read_gpio_pins();
        if ((pins & TAMPER_LATCH) && !(pins & CS_OUT_N)) {
            set_gpio_pins(INVARIANT_FAIL);
            for (;;) { }
        }
    }
}
