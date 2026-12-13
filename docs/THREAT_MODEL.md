# BaoSieve Threat Model

## Assets and security goal

The protected asset is the boot flash address range `0x000000..0x03FFFF`. The policy core buffers each complete SPI frame before deciding whether any of its bytes may reach the output transmitter. A denied frame emits a deny command to TX, keeps output CS inactive, latches tamper, and creates a denial audit record.

## Adversary model

The adversary may control SPI input pins `CS_IN_n`, `SCK_IN`, and `MOSI_IN` and may submit arbitrary complete or partial frames, malformed addresses, forbidden/unknown opcodes, excess bytes, or transaction sequences such as writes without WREN. The adversary may attempt to modify policy configuration after lock. Test #14 models a compromised TX core that asserts tamper while pulling output CS low; Core 3 is expected to flag that invariant violation when pad feedback is enabled in the simulator.

The provisioning host and the initial BIO firmware load are trusted assumptions. This spike does not defend against a compromised policy core, host, BIO instruction memory loader, physical clock/power fault injection, or arbitrary RTL/hardware modification.

## Policy lock

Provisioning arrives on FIFO2 before run mode. `LOCK_POLICY` sets the policy core's `locked` state; later `SET_OPCODE_MASK` or `SET_WINDOW` commands before `ENTER_RUN` are ignored and logged as `DENY_POLICY_LOCKED`. The lock is immutable for the active policy-core execution. It is volatile BIO state: resetting/restarting or reloading the core reinitializes policy state, so this implementation does not claim persistent or tamper-proof lock across reset.

## Fail-closed denial reasons

| Code | Name | Condition |
|---:|---|---|
| 1 | `DENY_EMPTY_FRAME` | No data bytes before frame end |
| 2 | `DENY_BIT_MISALIGNED` | CS rises with a partial byte |
| 3 | `DENY_FRAME_OVERFLOW` | Frame exceeds 32 bytes |
| 4 | `DENY_FORBIDDEN_OPCODE` | Explicitly forbidden or masked-off opcode |
| 5 | `DENY_UNKNOWN_OPCODE` | Opcode not in the recognized command set |
| 6 | `DENY_MALFORMED_FRAME` | Address or command length is too short/invalid |
| 7 | `DENY_ADDR_WRAP` | Address range exceeds 24-bit flash space |
| 8 | `DENY_NO_WREN` | Page program or sector erase has no armed WREN |
| 9 | `DENY_PROTECTED_REGION` | Write/erase overlaps protected bytes |
| 10 | `DENY_BOUNDARY_CROSS` | Write/erase crosses a protected-window boundary |
| 11 | `DENY_POLICY_LOCKED` | Policy update attempted after lock |

An allowed frame is forwarded only after its complete frame terminator has arrived and the policy checks pass. Denied write/erase and denied transactions clear WREN state.

## Non-goals and limits

- No cryptographic authentication, anti-replay scheme, or audit-record integrity protection.
- No proof of Xous MMU single-owner peripheral isolation or Xous integration.
- No physical Dabao IOX routing, electrical timing, voltage, signal-integrity, or board-level fault coverage.
- No analog glitch, metastability, power/clock fault, side-channel, or invasive fault model.
- No complete SPI flash command set or vendor-specific flash semantics.
- The simulator's `gpio_loopback` command is test instrumentation, not a physical pad implementation.
- The Core 3 monitor is a compact invariant check; it is not a redundant safety island against compromise of the simulator or the RTL itself.
