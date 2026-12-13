#include "bio.h"

#include <stdint.h>

#define CS_OUT_N (1u << 8)
#define SCK_OUT  (1u << 9)
#define MOSI_OUT (1u << 10)
#define ALLOW_PULSE (1u << 11)
#define TAMPER_LATCH (1u << 12)
#define OUT_MASK (CS_OUT_N | SCK_OUT | MOSI_OUT | ALLOW_PULSE | TAMPER_LATCH)
#define TAG_MASK (3u << 30)

static void write_outputs(uint32_t value) {
    write_gpio_pins(value);
}

void main(void) {
    set_gpio_mask(OUT_MASK);
    set_output_pins(OUT_MASK);
    uint32_t outputs = CS_OUT_N;
    write_outputs(outputs);
    wait_quantum();

    for (;;) {
        uint32_t word = pop_fifo1();
        wait_quantum();
        uint32_t tag = word & TAG_MASK;
        if (tag == 0) {
            if (outputs & CS_OUT_N) {
                outputs &= ~CS_OUT_N;
                write_outputs(outputs);
                wait_quantum();
            }
            uint32_t data = word & 0xFFu;
            for (int i = 7; i >= 0; --i) {
                if ((data >> i) & 1u) outputs |= MOSI_OUT;
                else outputs &= ~MOSI_OUT;
                write_outputs(outputs);
                wait_quantum();
                wait_quantum();
                outputs |= SCK_OUT;
                write_outputs(outputs);
                wait_quantum();
                outputs &= ~SCK_OUT;
                write_outputs(outputs);
                wait_quantum();
            }
            wait_quantum();
        } else if (tag == (1u << 30) || tag == (2u << 30)) {
            outputs &= ~SCK_OUT;
            write_outputs(outputs);
            wait_quantum();
            outputs |= CS_OUT_N;
            outputs &= ~MOSI_OUT;
            write_outputs(outputs);
            if (tag == (1u << 30)) {
                outputs |= ALLOW_PULSE;
                write_outputs(outputs);
                wait_quantum();
                outputs &= ~ALLOW_PULSE;
                write_outputs(outputs);
            }
        } else {
            // Deliberate fault injection: simultaneous tamper and active CS.
            outputs |= TAMPER_LATCH;
            outputs &= ~(CS_OUT_N | SCK_OUT | MOSI_OUT | ALLOW_PULSE);
            write_outputs(outputs);
        }
    }
}
