# BaoSieve

BaoSieve is a four-core BIO SPI policy pipeline that decides READs after a four-byte header with live MISO return, while holding every write and erase until the complete frame passes policy.

```text
GPIO_IN[0..2] -> Core 0 RX -> fifo0 -> Core 1 policy -> fifo1 -> Core 2 TX -> GPIO_OUT[8..14]
                                  ^          |                    ^                 |
Host provisioning ----------- fifo2          +-> fifo3 -> Host    |                 +-> MISO_HOST[14]
                                             |                    |
MISO_FLASH GPIO_IN[3] --------------------------------------------->+
GPIO_OUT[8,12] -- simulator pad feedback --> Core 3 monitor --> GPIO_OUT[13]
```

`fifo0` carries received words to policy; `fifo1` carries approved write/erase frames, cut-through READ headers/read-byte commands, or a deny latch; `fifo2` carries provisioning; `fifo3` carries two-word audits. The Core 1 policy performs a cut-through decision for `0x03` after the opcode and three address bytes. It streams the header to Core 2 while input CS remains low, checks each returned address for wrap and `NO_READ` protection, and sends flash MISO from `gpio_in[3]` to host MISO on `gpio_out[14]`. A later forbidden address aborts the live read. Writes, erases, and other commands remain full-frame store-and-forward, so denied writes/erases emit no downstream bytes. Core 3 monitors the tamper/CS invariant. Simulator pad feedback is enabled for the watchdog fault-injection test; it is not a physical routing model.

## Measured RTL results

BIO image sizes and timing were measured in pinned Verilator simulation; every core image is below 3,840 bytes.

| Core | Module | Image size |
|---:|---|---:|
| 0 | RX | 190 B |
| 1 | Policy | 2,816 B |
| 2 | TX | 290 B |
| 3 | Monitor | 36 B |
| Test-only | Faulty TX | 196 B |
| Physical FIFO0 adapter | Dabao A0 policy | 1,504 B |

The input SCK half-period sweep used `128`, `160`, `192`, and `256` simulator cycles. Every run reconstructed `03 00 01 00` with 32 SCK output edges after setting Core 2's fixed divider to 64.

| SCK_IN half-period | Result | CS_IN rise → CS_OUT fall |
|---:|---|---:|
| 128 cycles | 32/32 bits | 446 cycles |
| 160 cycles | 32/32 bits | 477 cycles |
| 192 cycles | 32/32 bits | 509 cycles |
| 256 cycles | 32/32 bits | 510 cycles |

All 16 regression cases run against unmodified `bio_bdma` RTL:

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
| 12 | `overflow_33_bytes` | Armed PAGE_PROGRAM overflow; no output CS edges |
| 13 | `midbyte_cs_abort` | Deny partial-byte frame |
| 14 | `monitor_catches_rogue_tx` | Core 3 flags injected CS/tamper violation |
| 15 | `cutthrough_read_miso` | READ starts before input CS rises; exact A5 5A return |
| 16 | `cutthrough_read_midstream_abort` | Return allowed byte, abort at `NO_READ` boundary |

**Regression result: 16/16 PASS.** Test #15 proves cut-through ordering: `CS_OUT_n` falls at cycle **33,106**, before `CS_IN_n` rises at **49,865**. Test #16 raises downstream `CS_OUT_n` at **49,368** on the protected boundary, before input CS rises at **49,865**; byte `5A` was already returned from the preceding allowed address, then MISO clamps and tamper latches.

The showcase contains six audited commands: cut-through READ `03 00 01 00 00 00` returning `A5 5A`, allowed WREN and PAGE_PROGRAM, armed protected erase, and chip erase. The two denied transactions have zero downstream CS edges. It writes `waveform/baosieve_showcase.fst`.

**SPI timing trade-off:** deciding after four READ bytes avoids waiting for `FRAME_END`, but deterministic header-policy and forwarding latency delays when returned MISO bytes shift back. A physical flash design must budget that interval with dummy cycles, as in Fast Read `0x0B`, or an agreed turnaround window. Writes and erases retain full-frame buffering and zero-leakage denial behavior.

## Physical Baochip-1x Silicon Verification (Dabao A0)

The physical policy target was verified on a Dabao A0 running stock signed Xous `v0.10.1-43-g8964027ff`, using stock `baochip/bio-loader` with `--upload --clear-after`. This used ordinary Xous BIO loading and PDDB app-key storage; it did not use developer mode or modify `boot1` or eFuses. The image was cleared after the run.

The physical adapter, [`sw/baosieve_policy_dabao/main.c`](sw/baosieve_policy_dabao/main.c), is **1,504 B** and exercises the policy rules, lock handling, protected-window checks, WREN state, and audit encoding supported by that earlier single-core target. It predates the hybrid cut-through READ extension and does not implement live MISO streaming. Its transport is adapted to the stock signed console: `dabao-console` exposes one BIO core and `FIFO0` (`bio tx` / `bio rx`), not four independently started cores or FIFO banks 0–3. The adapter receives host-injected tagged frames and returns audit words on shared FIFO0. It does not claim to physically capture SPI pins or replay approved traffic. The complete hybrid RX/Policy/TX/Monitor pipeline and four-bank handoff remain verified in `baochip/bio-sim` against the unmodified `bio_bdma` ASIC RTL.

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

The script checks out the exact pinned commit into a clean workspace, applies the patches, copies only BaoSieve sources/configs/runner, builds all five BIO images, checks each image is below 3,840 bytes, rebuilds the simulator container, runs all 16 tests (including exact MOSI reconstruction on both benign tests), then validates the showcase audits, cut-through MISO return, CS behavior, and FST output.

## AI Assistance Disclosure

AI tools assisted with architecture review, C and Python scaffolding, and the adversarial test harness. The reported results were checked by building the BIO binaries and running the test suite and showcase in Verilator against the unmodified `bio_bdma` RTL. The simulator-only pad feedback is explicitly identified above; it does not model the physical Dabao IOX or Xous MMU boundaries.
