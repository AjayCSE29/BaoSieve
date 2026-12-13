# BaoSieve Threat Model

## Assets and security goal

The protected asset is the boot flash address range `0x000000..0x03FFFF`. Writes, erases, and other non-READ commands are buffered as complete SPI frames before any byte reaches the output transmitter. READ (`0x03`) uses the hybrid exception: policy decides after the four-byte opcode/address header, then streams the header and checked read-byte commands while CS is active. A denied store-forward frame keeps output CS inactive; a denied cut-through READ aborts the already active downstream transaction, clamps MISO, latches tamper, and creates a denial audit record.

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
| 9 | `DENY_PROTECTED_REGION` | Write/erase overlaps protected bytes, or READ starts inside a `NO_READ` window |
| 10 | `DENY_BOUNDARY_CROSS` | Write/erase crosses a protected-window boundary, or a cut-through READ reaches a `NO_READ` boundary |
| 11 | `DENY_POLICY_LOCKED` | Policy update attempted after lock |

In the four-core pipeline, `0x03` READ is decided as soon as its opcode and three address bytes are buffered. A start address inside a `NO_READ` window is denied before any output begins. Otherwise the header is forwarded immediately; each subsequent requested byte is checked for 24-bit wrap and `NO_READ` protection before a `CMD_READ_BYTE` reaches TX. If a later byte crosses into a forbidden window, policy aborts mid-stream with `DENY_BOUNDARY_CROSS`, deasserts downstream CS through the deny command, clamps MISO, and latches tamper. This means data from earlier permitted addresses in the same READ can already have returned before a later boundary violation is discovered.

Writes and erases remain complete-frame store-and-forward. In particular, page program, sector erase, chip erase, malformed frames, and unknown commands cannot begin output before policy accepts the whole frame; denied writes/erases therefore leak no output bytes. Denied transactions clear WREN state. The 4-byte READ decision introduces deterministic header processing/forwarding latency before MISO return begins. A real SPI flash interface must provide that time as dummy cycles (for example Fast Read `0x0B`) or as an agreed turnaround window; the current ordinary `0x03` simulation uses two upstream dummy bytes. The physical FIFO0 adapter tests policy transport only and does not implement the four-core GPIO/MISO path.

## Physical Dabao A0 verification scope

The policy engine was also executed on physical Baochip-1x silicon in a Dabao A0 running stock signed Xous `v0.10.1-43-g8964027ff`. The 1,504-byte `sw/baosieve_policy_dabao/main.c` adapter keeps the policy and audit decisions while adapting transport to the stock `dabao-console` BIO allocation: one core and one shared FIFO0 exposed through `bio tx` and `bio rx`. It accepts tagged frames from the host, then returns its two audit words through FIFO0. After each audit reply it waits 70,000,000 `aclk_counter()` ticks (about 200 ms at the configured 350 MHz) so the host can drain the shared queue before the core resumes reading.

The six physical cases passed: post-lock window tamper, READ, WREN plus allowed page program, WREN plus protected sector erase, chip erase, and WREN plus 24-bit wrapping page program. These generated nine audit records because WREN itself has a record. The timestamp byte is the actual `aclk_counter() & 0xff`, so records preserve only the low eight cycle bits. The image was uploaded through stock `bio-loader` into PDDB app-key storage and removed afterward with `bio clear`; no developer mode, `boot1`, or eFuse changes were used. The captured sanitized output is `evidence/dabao-live.log`.

This physical run validates execution of the policy rules supported by that single-core target and its FIFO0 audit transport on silicon. It predates the hybrid cut-through READ extension and does **not** validate live MISO return, physical SPI pin capture/replay, the four-core FIFO0–FIFO3 pipeline, Xous MMU single-owner isolation, or Dabao IOX signal routing. Those four-core behaviors, including cut-through and mid-stream abort, are covered by the pinned `bio-sim` Verilator suite against unmodified `bio_bdma` ASIC RTL; the simulator does not model the Xous MMU or physical board routing.

## Non-goals and limits

- No cryptographic authentication, anti-replay scheme, or audit-record integrity protection.
- No proof of Xous MMU single-owner peripheral isolation or Xous integration.
- No physical Dabao IOX routing, SPI electrical timing, voltage, signal-integrity, or board-level fault coverage from this FIFO0 policy test.
- No analog glitch, metastability, power/clock fault, side-channel, or invasive fault model.
- No complete SPI flash command set or vendor-specific flash semantics.
- The simulator's `gpio_loopback` command is test instrumentation, not a physical pad implementation.
- The Core 3 monitor is a compact invariant check; it is not a redundant safety island against compromise of the simulator or the RTL itself.
