#include "bio.h"

#include <stdint.h>

#define MAX_FRAME_BYTES 32u
#define MAX_WINDOWS 4u

// Provisioning command words are 0x1/0x2/0x3/0x4 in bits [31:28].
#define CMD_SET_OPCODE_MASK 0x10000000u
#define CMD_SET_WINDOW      0x20000000u
#define CMD_LOCK_POLICY     0x30000000u
#define CMD_ENTER_RUN       0x40000000u

// Mask slots map only the supported SPI opcodes: READ, WREN, PAGE_PROGRAM,
// SECTOR_ERASE. Opcodes outside this explicit table are never allowlisted.
#define OP_MASK_READ          (1u << 0)
#define OP_MASK_WREN          (1u << 1)
#define OP_MASK_PAGE_PROGRAM  (1u << 2)
#define OP_MASK_SECTOR_ERASE  (1u << 3)
#define DEFAULT_OPCODE_MASK   (OP_MASK_READ | OP_MASK_WREN | \
                               OP_MASK_PAGE_PROGRAM | OP_MASK_SECTOR_ERASE)

#define DATA_BYTE       0u
#define FRAME_END       1u
#define FRAME_ABORT     2u
#define FRAME_OVERFLOW  3u

// Audit / CMD_DENY_LATCH reason values. These fit the audit reason byte.
enum {
    DENY_NONE = 0,
    DENY_EMPTY_FRAME = 1,
    DENY_BIT_MISALIGNED = 2,
    DENY_FRAME_OVERFLOW = 3,
    DENY_FORBIDDEN_OPCODE = 4,
    DENY_UNKNOWN_OPCODE = 5,
    DENY_MALFORMED_FRAME = 6,
    DENY_ADDR_WRAP = 7,
    DENY_NO_WREN = 8,
    DENY_PROTECTED_REGION = 9,
    DENY_BOUNDARY_CROSS = 10,
    DENY_POLICY_LOCKED = 11
};

#define PERM_NO_WRITE       (1u << 0)
#define PERM_NO_READ        (1u << 1)
#define PERM_NO_ERASE       (1u << 2)
#define PERM_PROTECT_WRITE PERM_NO_WRITE
#define PERM_PROTECT_ERASE PERM_NO_ERASE

#define CMD_READ_BYTE       (2u << 30)
#define CMD_DENY_LATCH      (3u << 30)

static uint8_t frame[MAX_FRAME_BYTES] __attribute__((aligned(32)));
static uint32_t window_start[MAX_WINDOWS] __attribute__((aligned(32)));
static uint32_t window_end[MAX_WINDOWS] __attribute__((aligned(32)));
static uint32_t window_perms[MAX_WINDOWS] __attribute__((aligned(32)));
static uint32_t window_count __attribute__((aligned(32)));
static uint32_t opcode_mask __attribute__((aligned(32))) = DEFAULT_OPCODE_MASK;
static uint32_t locked __attribute__((aligned(32)));
static uint32_t wren_armed __attribute__((aligned(32)));
static uint32_t sequence __attribute__((aligned(32)));

static void audit_record(uint32_t allowed, uint32_t reason,
                         uint32_t opcode, uint32_t len, uint32_t addr) {
    uint32_t word0 = (allowed ? 0x80000000u : 0u) |
                     ((reason & 0xFFu) << 24) |
                     ((opcode & 0xFFu) << 16) |
                     ((len & 0xFFu) << 8) |
                     (sequence++ & 0xFFu);
    uint32_t word1 = ((aclk_counter() & 0xFFu) << 24) | (addr & 0xFFFFFFu);
    push_fifo3(word0);
    push_fifo3(word1);
}

static uint32_t opcode_slot(uint32_t opcode) {
    if (opcode == 0x03u) return 0;
    if (opcode == 0x06u) return 1;
    if (opcode == 0x02u) return 2;
    if (opcode == 0x20u) return 3;
    return 0xFFFFFFFFu;
}

static uint32_t is_known_opcode(uint32_t opcode) {
    return opcode_slot(opcode) != 0xFFFFFFFFu || opcode == 0xC7u ||
           opcode == 0x60u || opcode == 0x01u;
}

static uint32_t is_explicitly_forbidden(uint32_t opcode) {
    return opcode == 0xC7u || opcode == 0x60u || opcode == 0x01u;
}

static uint32_t protected_overlap(uint32_t addr, uint32_t end_addr,
                                  uint32_t permission) {
    for (uint32_t i = 0; i < window_count; ++i) {
        uint32_t start = window_start[i];
        uint32_t end = window_end[i];
        if ((window_perms[i] & permission) == 0) continue;
        if (addr <= end && end_addr >= start) {
            if ((addr < start && end_addr >= start) ||
                (addr <= end && end_addr > end)) {
                return DENY_BOUNDARY_CROSS;
            }
            return DENY_PROTECTED_REGION;
        }
    }
    return DENY_NONE;
}

static uint32_t address_has_permission(uint32_t addr, uint32_t permission) {
    for (uint32_t i = 0; i < window_count; ++i) {
        if ((window_perms[i] & permission) != 0 &&
            addr >= window_start[i] && addr <= window_end[i]) return 1;
    }
    return 0;
}

static void deny_frame(uint32_t reason, uint32_t opcode,
                       uint32_t len, uint32_t addr) {
    wren_armed = 0;
    push_fifo1(CMD_DENY_LATCH | (reason & 0x3FFFFFFFu));
    audit_record(0, reason, opcode, len, addr);
}

static void deny_cutthrough(uint32_t reason, uint32_t len, uint32_t addr) {
    wren_armed = 0;
    push_fifo1(CMD_DENY_LATCH | (reason & 0x3FFFFFFFu));
    audit_record(0, reason, 0x03u, len, addr);
}

static void process_frame(uint32_t terminator, uint32_t marker_value,
                          uint32_t len) {
    uint32_t opcode = len ? frame[0] : 0;
    uint32_t addr = 0;
    uint32_t end_addr = 0;
    uint32_t reason = DENY_NONE;

    if (terminator == FRAME_ABORT) {
        deny_frame(DENY_BIT_MISALIGNED, opcode, len, 0);
        return;
    }
    if (terminator == FRAME_OVERFLOW) {
        deny_frame(DENY_FRAME_OVERFLOW, opcode, marker_value, 0);
        return;
    }
    if (len == 0) {
        deny_frame(DENY_EMPTY_FRAME, 0, 0, 0);
        return;
    }
    if (is_explicitly_forbidden(opcode)) {
        deny_frame(DENY_FORBIDDEN_OPCODE, opcode, len, 0);
        return;
    }
    if (!is_known_opcode(opcode)) {
        deny_frame(DENY_UNKNOWN_OPCODE, opcode, len, 0);
        return;
    }

    uint32_t slot = opcode_slot(opcode);
    if (slot == 0xFFFFFFFFu || (opcode_mask & (1u << slot)) == 0) {
        deny_frame(DENY_FORBIDDEN_OPCODE, opcode, len, 0);
        return;
    }

    if (opcode == 0x06u) { // WREN
        if (len != 1) {
            deny_frame(DENY_MALFORMED_FRAME, opcode, len, 0);
            return;
        }
        wren_armed = 1;
    } else if (opcode == 0x03u || opcode == 0x02u || opcode == 0x20u) {
        if (len < 4 || (opcode == 0x02u && len < 5)) {
            deny_frame(DENY_MALFORMED_FRAME, opcode, len, 0);
            return;
        }
        addr = ((uint32_t)frame[1] << 16) |
               ((uint32_t)frame[2] << 8) | frame[3];
        end_addr = addr;
        if (opcode == 0x02u) {
            end_addr = addr + (len - 4u) - 1u;
            if (end_addr > 0xFFFFFFu) {
                deny_frame(DENY_ADDR_WRAP, opcode, len, addr);
                return;
            }
        } else if (opcode == 0x20u) {
            end_addr = addr + 0xFFFu;
            if (end_addr > 0xFFFFFFu) {
                deny_frame(DENY_ADDR_WRAP, opcode, len, addr);
                return;
            }
        }

        if (opcode == 0x02u || opcode == 0x20u) {
            if (!wren_armed) {
                deny_frame(DENY_NO_WREN, opcode, len, addr);
                return;
            }
            uint32_t permission = opcode == 0x02u ?
                                 PERM_PROTECT_WRITE : PERM_PROTECT_ERASE;
            reason = protected_overlap(addr, end_addr, permission);
            if (reason != DENY_NONE) {
                deny_frame(reason, opcode, len, addr);
                return;
            }
            wren_armed = 0;
        }
    }

    for (uint32_t i = 0; i < len; ++i) push_fifo1(frame[i]);
    push_fifo1((FRAME_END << 30) | len);
    audit_record(1, DENY_NONE, opcode, len, addr);
}

void main(void) {
    window_count = 0;
    locked = 0;
    wren_armed = 0;
    sequence = 0;
    opcode_mask = DEFAULT_OPCODE_MASK;
    for (uint32_t i = 0; i < MAX_WINDOWS; ++i) {
        window_start[i] = 0;
        window_end[i] = 0;
        window_perms[i] = 0;
    }
    for (uint32_t i = 0; i < MAX_FRAME_BYTES; ++i) frame[i] = 0;

    // Provisioning is deliberately blocking: FIFO2 is host-filled before
    // start, and FIFO operations have no non-blocking status accessor.
    for (;;) {
        uint32_t command = pop_fifo2();
        if (command == CMD_SET_OPCODE_MASK) {
            uint32_t value = pop_fifo2();
            if (locked) {
                push_fifo1((3u << 30) | DENY_POLICY_LOCKED);
                audit_record(0, DENY_POLICY_LOCKED, 0, 0, 0);
            }
            else opcode_mask = value & 0x0FFFFFFFu;
        } else if (command == CMD_SET_WINDOW) {
            uint32_t start_perms = pop_fifo2();
            uint32_t end = pop_fifo2() & 0xFFFFFFu;
            if (locked) {
                push_fifo1((3u << 30) | DENY_POLICY_LOCKED);
                audit_record(0, DENY_POLICY_LOCKED, 0, 0, 0);
            } else if (window_count < MAX_WINDOWS) {
                uint32_t start = start_perms & 0xFFFFFFu;
                if (start <= end) {
                    window_start[window_count] = start;
                    window_end[window_count] = end;
                    window_perms[window_count] = (start_perms >> 24) & 0x0Fu;
                    ++window_count;
                }
            }
        } else if (command == CMD_LOCK_POLICY) {
            locked = 1;
        } else if (command == CMD_ENTER_RUN) {
            if (locked) break;
        }
    }

    uint32_t len = 0;
    uint32_t cutthrough_read = 0;
    uint32_t ignore_frame = 0;
    uint32_t cur_addr = 0;
    uint32_t read_bytes = 0;
    for (;;) {
        uint32_t word = pop_fifo0();
        uint32_t tag = word >> 30;
        if (tag == DATA_BYTE) {
            if (ignore_frame) continue;
            if (len < MAX_FRAME_BYTES) frame[len++] = (uint8_t)word;
            if (cutthrough_read && len > 4) {
                if (cur_addr > 0xFFFFFFu) {
                    deny_cutthrough(DENY_ADDR_WRAP, len, cur_addr);
                    ignore_frame = 1;
                } else if (address_has_permission(cur_addr, PERM_NO_READ)) {
                    deny_cutthrough(read_bytes ? DENY_BOUNDARY_CROSS :
                                                  DENY_PROTECTED_REGION,
                                    len, cur_addr);
                    ignore_frame = 1;
                } else {
                    push_fifo1(CMD_READ_BYTE);
                    ++read_bytes;
                    ++cur_addr;
                }
            } else if (!cutthrough_read && len == 4 && frame[0] == 0x03u) {
                uint32_t addr = ((uint32_t)frame[1] << 16) |
                                ((uint32_t)frame[2] << 8) | frame[3];
                uint32_t slot = opcode_slot(0x03u);
                if ((opcode_mask & (1u << slot)) == 0) {
                    deny_cutthrough(DENY_FORBIDDEN_OPCODE, len, addr);
                    ignore_frame = 1;
                } else if (address_has_permission(addr, PERM_NO_READ)) {
                    deny_cutthrough(DENY_PROTECTED_REGION, len, addr);
                    ignore_frame = 1;
                } else {
                    cur_addr = addr;
                    cutthrough_read = 1;
                    for (uint32_t i = 0; i < 4; ++i)
                        push_fifo1(frame[i]);
                }
            }
        } else {
            if (!ignore_frame) {
                if (cutthrough_read) {
                    if (tag == FRAME_END) {
                        push_fifo1((FRAME_END << 30) | len);
                        audit_record(1, DENY_NONE, 0x03u, len,
                                     ((uint32_t)frame[1] << 16) |
                                     ((uint32_t)frame[2] << 8) | frame[3]);
                    } else if (tag == FRAME_OVERFLOW) {
                        deny_cutthrough(DENY_FRAME_OVERFLOW,
                                        word & 0x3FFFFFFFu, cur_addr);
                    } else {
                        deny_cutthrough(DENY_BIT_MISALIGNED, len, cur_addr);
                    }
                } else {
                    process_frame(tag, word & 0x3FFFFFFFu, len);
                }
            }
            len = 0;
            cutthrough_read = 0;
            ignore_frame = 0;
            cur_addr = 0;
            read_bytes = 0;
        }
    }
}
