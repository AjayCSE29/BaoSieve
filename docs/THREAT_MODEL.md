# BaoSieve Threat Model

## Assets and security goal

The protected asset is the boot flash address range `0x000000..0x03FFFF`. The policy core buffers each complete SPI frame before deciding whether any of its bytes may reach the output transmitter. A denied frame emits a deny command to TX, keeps output CS inactive, latches tamper, and creates a denial audit record.

## Adversary model

The adversary may control SPI input pins `CS_IN_n`, `SCK_IN`, and `MOSI_IN` and may submit arbitrary complete or partial frames, malformed addresses, forbidden/unknown opcodes, excess bytes, or transaction sequences such as writes without WREN. The adversary may attempt to modify policy configuration after lock. Test #14 models a compromised TX core that asserts tamper while pulling output CS low; Core 3 is expected to flag that invariant violation when pad feedback is enabled in the simulator.

The provisioning host and the initial BIO firmware load are trusted assumptions. This spike does not defend against a compromised policy core, host, BIO instruction memory loader, physical clock/power fault injection, or arbitrary RTL/hardware modification.

## Policy lock

In the four-core pipeline, provisioning arrives on FIFO2 before run mode. `LOCK_POLICY` sets the policy core's `locked` state; later `SET_OPCODE_MASK` or `SET_WINDOW` commands before `ENTER_RUN` are ignored and logged as `DENY_POLICY_LOCKED`. The lock is immutable for the active policy-core execution. It is volatile BIO state: resetting/restarting or reloading the core reinitializes policy state, so this implementation does not claim persistent or tamper-proof lock across reset. The physical FIFO0 adapter consumes the same provisioning words from FIFO0.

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

In the four-core pipeline, an allowed frame is forwarded only after its complete frame terminator has arrived and the policy checks pass. Denied write/erase and denied transactions clear WREN state. The physical FIFO0 adapter exercises the same decisions but does not forward SPI bytes to an egress core.

## Physical Dabao A0 verification scope

The policy engine was also executed on physical Baochip-1x silicon in a Dabao A0 running stock signed Xous `v0.10.1-43-g8964027ff`. The 1,504-byte `sw/baosieve_policy_dabao/main.c` adapter keeps the policy and audit decisions while adapting transport to the stock `dabao-console` BIO allocation: one core and one shared FIFO0 exposed through `bio tx` and `bio rx`. It accepts tagged frames from the host, then returns its two audit words through FIFO0. After each audit reply it waits 70,000,000 `aclk_counter()` ticks (about 200 ms at the configured 350 MHz) so the host can drain the shared queue before the core resumes reading.

The six physical cases passed: post-lock window tamper, READ, WREN plus allowed page program, WREN plus protected sector erase, chip erase, and WREN plus 24-bit wrapping page program. These generated nine audit records because WREN itself has a record. The timestamp byte is the actual `aclk_counter() & 0xff`, so records preserve only the low eight cycle bits. The image was uploaded through stock `bio-loader` into PDDB app-key storage and removed afterward with `bio clear`; no developer mode, `boot1`, or eFuse changes were used. The captured sanitized output is `evidence/dabao-live.log`.

This physical run validates execution of the policy engine and its FIFO0 audit transport on silicon. It does **not** validate physical SPI pin capture/replay, the four-core FIFO0–FIFO3 pipeline, Xous MMU single-owner isolation, or Dabao IOX signal routing. Those four-core behaviors are covered by the pinned `bio-sim` Verilator suite against unmodified `bio_bdma` ASIC RTL; the simulator does not model the Xous MMU or physical board routing.

## Non-goals and limits

- No cryptographic authentication, anti-replay scheme, or audit-record integrity protection.
- No proof of Xous MMU single-owner peripheral isolation or Xous integration.
- No physical Dabao IOX routing, SPI electrical timing, voltage, signal-integrity, or board-level fault coverage from this FIFO0 policy test.
- No analog glitch, metastability, power/clock fault, side-channel, or invasive fault model.
- No complete SPI flash command set or vendor-specific flash semantics.
- The simulator's `gpio_loopback` command is test instrumentation, not a physical pad implementation.
- The Core 3 monitor is a compact invariant check; it is not a redundant safety island against compromise of the simulator or the RTL itself.
