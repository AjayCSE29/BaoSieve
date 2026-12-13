# BaoSieve

BaoSieve is a four-core BIO SPI capture-and-replay pipeline that buffers each complete command, enforces a locked flash policy, and only forwards approved frames.

```text
SPI input pads                          BIO FIFO fabric (unidirectional)                 SPI output pads
GPIO_IN[0..2] -> Core 0 RX --DATA/END--> fifo0 --> Core 1 policy --approved--> fifo1 --> Core 2 TX -> GPIO_OUT[8..12]
                                             ^                        |
Host provisioning ---------------------- fifo2                        +--audit--> fifo3 --> Host
                                                                      |
GPIO_IN[8,12] <- pad feedback <- GPIO_OUT[8,12] -- Core 3 monitor <--+
                                                      |                 (Test #14 loopback)
                                                      +-------------------------------> GPIO_OUT[13]
```

`fifo0` carries receiver words to policy; `fifo1` carries approved words or a deny latch to TX; `fifo2` carries host provisioning commands; `fifo3` carries two-word audit records to the host. Core 3 monitors the tamper/CS invariant. Simulator pin feedback is enabled only for the watchdog fault-injection test; physical board routing is outside this simulation.

## Measured RTL results

The following are BIO binary sizes and timings measured in the pinned Verilator simulation. Each binary is below the 3,840-byte per-core limit.

| Core | Module | Image size |
|---:|---|---:|
| 0 | RX | 190 B |
| 1 | Policy | 1,920 B |
| 2 | TX | 200 B |
| 3 | Monitor | 36 B |

The input SCK half-period sweep used `128`, `160`, `192`, and `256` simulator cycles. All four produced `03 00 01 00` with 32 output clock edges after setting Core 2's fixed divider to 64.

| SCK_IN half-period | Result | CS_IN rise → CS_OUT fall |
|---:|---|---:|
| 128 cycles | 32/32 bits | 446 cycles |
| 160 cycles | 32/32 bits | 477 cycles |
| 192 cycles | 32/32 bits | 509 cycles |
| 256 cycles | 32/32 bits | 510 cycles |

The 14-case regression matrix was run against the unmodified `bio_bdma` RTL:

| # | Case | Expected check |
|---:|---|---|
| 1 | `benign_read` | Allow READ; exact `03 00 01 00` output |
| 2 | `benign_wren_page_program` | Allow WREN and PP; exact `06 02 05 00 00 AA` output |
| 3 | `chip_erase_c7` | Deny forbidden chip erase |
| 4 | `protected_page_program` | Deny protected write |
| 5 | `protected_sector_erase` | Deny protected erase |
| 6 | `boundary_crossing_write` | Deny protected-boundary crossing |
| 7 | `address_wraparound` | Deny 24-bit wraparound |
| 8 | `page_program_without_wren` | Deny missing WREN |
| 9 | `post_lock_window_tamper` | Ignore/log locked policy update |
| 10 | `unknown_opcode_ff` | Deny unknown opcode |
| 11 | `truncated_two_byte_address` | Deny malformed address frame |
| 12 | `overflow_33_bytes` | Deny frame over 32 bytes |
| 13 | `midbyte_cs_abort` | Deny partial-byte frame |
| 14 | `monitor_catches_rogue_tx` | Core 3 flags injected CS/tamper violation |

**Regression result: 14/14 PASS.** The showcase drives six SPI frames (READ, WREN, page program, WREN, protected sector erase, chip erase), checks six audit records, and writes `waveform/baosieve_showcase.fst`.

## Physical Baochip-1x Silicon Verification (Dabao A0)

The physical policy target was verified on a Dabao A0 running stock signed Xous `v0.10.1-43-g8964027ff`, using stock `baochip/bio-loader` with `--upload --clear-after`. This used ordinary Xous BIO loading and PDDB app-key storage; it did not use developer mode or modify `boot1` or eFuses. The image was cleared after the run.

The physical adapter, [`sw/baosieve_policy_dabao/main.c`](sw/baosieve_policy_dabao/main.c), is **1,504 B** and runs the same policy engine, lock handling, protected-window checks, WREN state, and audit encoding. Its transport is adapted to the stock signed console: `dabao-console` exposes one BIO core and `FIFO0` (`bio tx` / `bio rx`), not four independently started cores or FIFO banks 0–3. The adapter receives host-injected tagged frames and returns audit words on shared FIFO0. It does not claim to physically capture SPI pins or replay approved traffic. The complete RX/Policy/TX/Monitor pipeline and four-bank handoff remain verified in `baochip/bio-sim` against the unmodified `bio_bdma` ASIC RTL.

All six physical cases passed and produced nine audit records. WREN is independently audited before its associated write/erase transaction.

| Case | Seq | Result | Op / len | x31 low 8 | Address | Audit words `(word0, word1)` |
|---|---:|---|---|---:|---:|---|
| Post-lock `SET_WINDOW` tamper | 0 | `DENY_POLICY_LOCKED` (11) | `00` / 0 | `d1` | `000000` | `0b000000`, `d1000000` |
| `0x03` READ | 1 | ALLOW | `03` / 4 | `95` | `000100` | `80030401`, `95000100` |
| WREN for allowed PAGE_PROGRAM | 2 | ALLOW | `06` / 1 | `19` | `000000` | `80060102`, `19000000` |
| PAGE_PROGRAM at `0x050000` | 3 | ALLOW | `02` / 5 | `da` | `050000` | `80020503`, `da050000` |
| WREN for protected erase | 4 | ALLOW | `06` / 1 | `59` | `000000` | `80060104`, `59000000` |
| Protected `0x20` erase at `0x001000` | 5 | `DENY_PROTECTED_REGION` (9) | `20` / 4 | `e8` | `001000` | `09200405`, `e8001000` |
| `0xC7` chip erase | 6 | `DENY_FORBIDDEN_OPCODE` (4) | `c7` / 1 | `98` | `000000` | `04c70106`, `98000000` |
| WREN for wrapping PAGE_PROGRAM | 7 | ALLOW | `06` / 1 | `59` | `000000` | `80060107`, `59000000` |
| PAGE_PROGRAM at `0xFFFFFC` with 8-byte payload | 8 | `DENY_ADDR_WRAP` (7) | `02` / 12 | `60` | `fffffc` | `07020c08`, `60fffffc` |

The audit word's timestamp byte is the real hardware `aclk_counter() & 0xff`; it records the low 8 bits only, so it is a modulo-256 cycle stamp and cannot recover the full x31 count. Exact captured output is in [`evidence/dabao-live.log`](evidence/dabao-live.log); the copy contains no device UUID or serial identifier.

To reproduce, build/copy the 1,504-byte image to `build/baosieve_policy_dabao.bin`, install `bio-loader` on `PATH`, then run:

```sh
scripts/run_on_dabao.py --upload --clear-after
```

The uploader stores the image in Xous PDDB app keys and reloads it into BIO RAM; `--clear-after` removes that BIO program after the test.

## Honest Verification Boundary

The simulator exercises `bio_bdma` ASIC RTL without RTL modifications. It verifies the BIO instruction streams, FIFO handoff, SPI GPIO waveform, policy decisions, audit output, and the Core 3 invariant response in that model. The physical Dabao run independently executes the policy code on Baochip-1x hardware through the stock one-core/FIFO0 console, but uses host-injected frames and audits rather than the four-core GPIO capture/replay path.

It does **not** simulate Xous MMU single-owner peripheral isolation or physical Dabao IOX pin routing. Those are architectural and board-level boundaries that require separate platform and hardware validation. The test-only `gpio_loopback` simulator command connects selected `gpio_out` bits back to `gpio_in`; Test #14 uses it so Core 3 can observe the compromised transmitter's CS and tamper outputs. This is not evidence of physical pin routing.

The two minimal upstream patches are kept separately in `patches/`:

- `0001-zig-013-objcopy.patch` links an ELF intermediate and invokes Zig's `objcopy -O binary` for Zig 0.13; it also preserves relocation addends and maps `.data`/`.bss` plus small-data sections needed by the policy module.
- `0002-sim-gpio-pad-readback.patch` adds an optional masked simulator pad-feedback command used by the watchdog self-test.

Both patches apply to the pinned `bio-sim` commit and do not modify its RTL.

## Quickstart

Install Python 3, a container engine (Podman or Docker), and network access for the initial upstream clone/container build. On Podman, setup adds the host-required SELinux `:Z` label to the disposable checkout mount; this host adjustment is separate from the two exported source patches. The setup script uses Zig 0.13.0 (reusing it if installed, otherwise installing it in a workspace-local virtual environment).

```sh
./scripts/setup_and_verify.sh
```

To reuse a local `bio-sim` checkout as an offline Git source and choose an output workspace:

```sh
./scripts/setup_and_verify.sh \
  --bio-sim-dir /path/to/bio-sim \
  --workspace /tmp/baosieve-clean-verify
```

The script checks out the exact pinned commit into a clean workspace, applies the patches, copies only BaoSieve sources/configs/runner, builds all five BIO images, checks each image is below 3,840 bytes, rebuilds the simulator container, runs all 14 tests, then runs and validates the six-frame showcase and FST output.

## AI Assistance Disclosure

AI tools assisted with architecture review, C and Python scaffolding, and the adversarial test harness. The reported results were checked by building the BIO binaries and running the test suite and showcase in Verilator against the unmodified `bio_bdma` RTL. The simulator-only pad feedback is explicitly identified above; it does not model the physical Dabao IOX or Xous MMU boundaries.
