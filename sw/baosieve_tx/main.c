#include "bio.h"

#include <stdint.h>

#define CS_OUT_N (1u << 8)
#define SCK_OUT  (1u << 9)
#define MOSI_OUT (1u << 10)
#define ALLOW_PULSE (1u << 11)
#define TAMPER_LATCH (1u << 12)
#define OUT_MASK (CS_OUT_N | SCK_OUT | MOSI_OUT | ALLOW_PULSE | TAMPER_LATCH)

#define TAG_MASK       (3u << 30)
#define TAG_DATA       (0u << 30)
#define TAG_FRAME_END  (1u << 30)
#define TAG_FRAME_ABORT (2u << 30)

static void write_outputs(uint32_t value) {
    write_gpio_pins(value);
}

void main(void) {
    set_gpio_mask(OUT_MASK);
    set_output_pins(OUT_MASK);

    uint32_t outputs = CS_OUT_N; // CS idle high; SCK/MOSI and flags low.
    write_outputs(outputs);
    wait_quantum();

    for (;;) {
        // Core 1 is the sole producer on FIFO1 after it has buffered and
        // approved a complete FIFO0 frame. Never consume the receiver's FIFO0.
        uint32_t word = pop_fifo1();
        // A FIFO1 word can arrive immediately after a previous byte's last
        // low phase. Give the fetched word its own core quantum before using
        // it, especially when the FIFO read had stalled on empty.
        wait_quantum();
        uint32_t tag = word & TAG_MASK;

        if (tag == TAG_DATA) {
            if (outputs & CS_OUT_N) {
                outputs &= ~CS_OUT_N;
                write_outputs(outputs);
                wait_quantum(); // CS setup before the first SCK edge.
            }
            uint32_t data = word & 0xFFu;
            for (int i = 7; i >= 0; --i) {
                if ((data >> i) & 1u) outputs |= MOSI_OUT;
                else outputs &= ~MOSI_OUT;
                write_outputs(outputs);
                wait_quantum(); // MOSI setup while SCK is low.
                wait_quantum();

                outputs |= SCK_OUT;
                write_outputs(outputs);
                wait_quantum(); // SCK high phase.

                outputs &= ~SCK_OUT;
                write_outputs(outputs);
                wait_quantum(); // SCK low/hold before next bit or FIFO pop.
            }
            // The next FIFO1 word may already be queued by Core 1. Keep a
            // distinct low quantum at the byte boundary before consuming it.
            wait_quantum();
        } else if (tag == TAG_FRAME_END || tag == TAG_FRAME_ABORT) {
            outputs &= ~SCK_OUT;
            write_outputs(outputs);
            wait_quantum(); // Keep SCK low before deasserting CS.
            outputs |= CS_OUT_N;
            outputs &= ~MOSI_OUT;
            write_outputs(outputs);
            if (tag == TAG_FRAME_END) {
                outputs |= ALLOW_PULSE;
                write_outputs(outputs);
                wait_quantum();
                outputs &= ~ALLOW_PULSE;
                write_outputs(outputs);
            }
        } else {
            // FIFO1 carries policy CMD_DENY_LATCH words (tag 3). Force the
            // clock-select inactive before latching tamper; never shift data.
            outputs |= CS_OUT_N | TAMPER_LATCH;
            outputs &= ~(SCK_OUT | MOSI_OUT | ALLOW_PULSE);
            write_outputs(outputs);
        }
    }
}
