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

## Honest Verification Boundary

The simulator exercises `bio_bdma` ASIC RTL without RTL modifications. It verifies the BIO instruction streams, FIFO handoff, SPI GPIO waveform, policy decisions, audit output, and the Core 3 invariant response in that model.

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
