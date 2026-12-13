#include "bio.h"

#include <stdint.h>

#define CS_IN_N  (1u << 0)
#define SCK_IN  (1u << 1)
#define MOSI_IN (1u << 2)
#define MAX_FRAME_BYTES 32u

#define TAG_DATA       (0u << 30)
#define TAG_FRAME_END  (1u << 30)
#define TAG_FRAME_ABORT (2u << 30)
#define TAG_FRAME_OVERFLOW (3u << 30)

void main(void) {
    const uint32_t pins = CS_IN_N | SCK_IN | MOSI_IN;
    set_gpio_mask(pins);
    set_input_pins(pins);

    uint32_t prev = read_gpio_pins();
    uint32_t active = 0;
    uint32_t byte = 0;
    uint32_t bit_count = 0;
    uint32_t byte_count = 0;
    uint32_t overflowed = 0;

    for (;;) {
        uint32_t now = read_gpio_pins();
        uint32_t cs_high = (now & CS_IN_N) != 0;
        uint32_t prev_cs_high = (prev & CS_IN_N) != 0;
        uint32_t sck_high = (now & SCK_IN) != 0;
        uint32_t prev_sck_high = (prev & SCK_IN) != 0;

        if (prev_cs_high && !cs_high) {
            active = 1;
            byte = 0;
            bit_count = 0;
            byte_count = 0;
            overflowed = 0;
        }

        if (active && !overflowed && !cs_high && !prev_sck_high && sck_high) {
            byte = (byte << 1) | ((now & MOSI_IN) != 0);
            if (++bit_count == 8) {
                if (byte_count < MAX_FRAME_BYTES) {
                    push_fifo0(TAG_DATA | byte);
                    ++byte_count;
                } else {
                    push_fifo0(TAG_FRAME_OVERFLOW | (byte_count + 1));
                    overflowed = 1;
                }
                byte = 0;
                bit_count = 0;
            }
        }

        if (active && !prev_cs_high && cs_high) {
            if (bit_count == 0) {
                if (!overflowed) push_fifo0(TAG_FRAME_END | byte_count);
            } else if (!overflowed) {
                push_fifo0(TAG_FRAME_ABORT | bit_count);
            }
            active = 0;
        }

        prev = now;
    }
}
