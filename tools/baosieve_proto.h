/*
 * BaoSieve's 32-bit FIFO and audit wire protocol.
 *
 * FIFO0 is produced by the SPI receiver and consumed by policy. FIFO1 is
 * produced by policy and consumed by the transmitter. Tags occupy bits 31:30;
 * the low 30 bits carry a byte/count/reason as described below. Provisioning
 * command values are full-word commands (their high nibble is the command).
 *
 * FIFO3 audit records are two words. Word 0 is:
 *   allow[31] | reason[30:24] | opcode[23:16] | length[15:8] | sequence[7:0]
 * Word 1 is:
 *   x31_low8[31:24] | address[23:0]
 * The timestamp deliberately contains only a modulo-256 cycle value.
 */
#ifndef BAOSIEVE_PROTO_H
#define BAOSIEVE_PROTO_H

#include <stdint.h>

#define BAOSIEVE_TAG_SHIFT             30u
#define BAOSIEVE_TAG_MASK              (3u << BAOSIEVE_TAG_SHIFT)
#define BAOSIEVE_TAG_PAYLOAD_MASK      0x3fffffffu

/* FIFO0: Core 0 RX -> Core 1 policy. */
#define BAOSIEVE_FIFO0_DATA_BYTE       (0u << BAOSIEVE_TAG_SHIFT)
#define BAOSIEVE_FIFO0_FRAME_END       (1u << BAOSIEVE_TAG_SHIFT)
#define BAOSIEVE_FIFO0_FRAME_ABORT     (2u << BAOSIEVE_TAG_SHIFT)
#define BAOSIEVE_FIFO0_FRAME_OVERFLOW  (3u << BAOSIEVE_TAG_SHIFT)
#define BAOSIEVE_MAX_FRAME_BYTES       32u

/* FIFO1: Core 1 policy -> Core 2 TX. */
#define BAOSIEVE_FIFO1_DATA_BYTE       (0u << BAOSIEVE_TAG_SHIFT)
#define BAOSIEVE_FIFO1_FRAME_END       (1u << BAOSIEVE_TAG_SHIFT)
#define BAOSIEVE_FIFO1_CMD_READ_BYTE   (2u << BAOSIEVE_TAG_SHIFT)
#define BAOSIEVE_FIFO1_CMD_DENY_LATCH  (3u << BAOSIEVE_TAG_SHIFT)

/* FIFO2 provisioning command words. SET_WINDOW consumes two payload words. */
#define BAOSIEVE_SET_OPCODE_MASK       0x10000000u
#define BAOSIEVE_SET_WINDOW            0x20000000u
#define BAOSIEVE_LOCK_POLICY           0x30000000u
#define BAOSIEVE_ENTER_RUN             0x40000000u
#define BAOSIEVE_MAX_WINDOWS           4u

/* SET_WINDOW permissions, stored in bits 31:24 of its start word. */
#define BAOSIEVE_PERM_NO_WRITE         0x01u
#define BAOSIEVE_PERM_NO_READ          0x02u
#define BAOSIEVE_PERM_NO_ERASE         0x04u

/* Supported and explicitly recognized SPI opcodes. */
#define BAOSIEVE_SPI_READ              0x03u
#define BAOSIEVE_SPI_WREN              0x06u
#define BAOSIEVE_SPI_PAGE_PROGRAM      0x02u
#define BAOSIEVE_SPI_SECTOR_ERASE      0x20u
#define BAOSIEVE_SPI_CHIP_ERASE        0xc7u
#define BAOSIEVE_SPI_CHIP_ERASE_ALT    0x60u
#define BAOSIEVE_SPI_WRITE_STATUS      0x01u

/* SET_OPCODE_MASK bit positions, in slot order used by Core 1 policy. */
#define BAOSIEVE_OPCODE_MASK_READ          (1u << 0)
#define BAOSIEVE_OPCODE_MASK_WREN          (1u << 1)
#define BAOSIEVE_OPCODE_MASK_PAGE_PROGRAM  (1u << 2)
#define BAOSIEVE_OPCODE_MASK_SECTOR_ERASE  (1u << 3)

/* Audit/deny reason IDs. Zero is reserved for an allowed audit record. */
enum baosieve_deny_reason {
    BAOSIEVE_REASON_NONE = 0,
    BAOSIEVE_DENY_EMPTY_FRAME = 1,
    BAOSIEVE_DENY_BIT_MISALIGNED = 2,
    BAOSIEVE_DENY_FRAME_OVERFLOW = 3,
    BAOSIEVE_DENY_FORBIDDEN_OPCODE = 4,
    BAOSIEVE_DENY_UNKNOWN_OPCODE = 5,
    BAOSIEVE_DENY_MALFORMED_FRAME = 6,
    BAOSIEVE_DENY_ADDR_WRAP = 7,
    BAOSIEVE_DENY_NO_WREN = 8,
    BAOSIEVE_DENY_PROTECTED_REGION = 9,
    BAOSIEVE_DENY_BOUNDARY_CROSS = 10,
    BAOSIEVE_DENY_POLICY_LOCKED = 11
};

#define BAOSIEVE_AUDIT_ALLOWED_MASK    0x80000000u
#define BAOSIEVE_AUDIT_REASON_MASK     0x7f000000u
#define BAOSIEVE_AUDIT_OPCODE_MASK     0x00ff0000u
#define BAOSIEVE_AUDIT_LENGTH_MASK     0x0000ff00u
#define BAOSIEVE_AUDIT_SEQUENCE_MASK   0x000000ffu
#define BAOSIEVE_AUDIT_X31_MASK        0xff000000u
#define BAOSIEVE_AUDIT_ADDRESS_MASK    0x00ffffffu

typedef struct baosieve_audit_record {
    uint8_t allowed;
    uint8_t reason;
    uint8_t opcode;
    uint8_t length;
    uint8_t sequence;
    uint8_t x31_low8;
    uint32_t address;
} baosieve_audit_record;

static inline baosieve_audit_record
baosieve_audit_decode(uint32_t word0, uint32_t word1)
{
    baosieve_audit_record record;
    record.allowed = (uint8_t)((word0 & BAOSIEVE_AUDIT_ALLOWED_MASK) != 0u);
    record.reason = (uint8_t)((word0 & BAOSIEVE_AUDIT_REASON_MASK) >> 24);
    record.opcode = (uint8_t)((word0 & BAOSIEVE_AUDIT_OPCODE_MASK) >> 16);
    record.length = (uint8_t)((word0 & BAOSIEVE_AUDIT_LENGTH_MASK) >> 8);
    record.sequence = (uint8_t)(word0 & BAOSIEVE_AUDIT_SEQUENCE_MASK);
    record.x31_low8 = (uint8_t)((word1 & BAOSIEVE_AUDIT_X31_MASK) >> 24);
    record.address = word1 & BAOSIEVE_AUDIT_ADDRESS_MASK;
    return record;
}

static inline uint32_t baosieve_fifo_tag(uint32_t word)
{
    return (word & BAOSIEVE_TAG_MASK) >> BAOSIEVE_TAG_SHIFT;
}

static inline uint32_t baosieve_fifo_payload(uint32_t word)
{
    return word & BAOSIEVE_TAG_PAYLOAD_MASK;
}

#endif /* BAOSIEVE_PROTO_H */
