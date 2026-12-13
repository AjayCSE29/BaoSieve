#!/usr/bin/env python3
"""Generate and run the 14 BaoSieve SPI verification simulations."""

import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = ROOT / "build" / "baosieve-tests"
HALF_PERIOD = 256
FCLK_MHZ = 700

# Provisioning words: command nibble, then payload words. Opcode mask slots
# are READ(03), WREN(06), PAGE_PROGRAM(02), SECTOR_ERASE(20), in that order.
SET_OPCODE_MASK = 0x10000000
SET_WINDOW = 0x20000000
LOCK_POLICY = 0x30000000
ENTER_RUN = 0x40000000
DEFAULT_MASK = 0x0F
PROTECT_WRITE_ERASE = 0x03

# Must match the reason IDs in sw/baosieve_policy/main.c.
DENY_EMPTY_FRAME = 1
DENY_BIT_MISALIGNED = 2
DENY_FRAME_OVERFLOW = 3
DENY_FORBIDDEN_OPCODE = 4
DENY_UNKNOWN_OPCODE = 5
DENY_MALFORMED_FRAME = 6
DENY_ADDR_WRAP = 7
DENY_NO_WREN = 8
DENY_PROTECTED_REGION = 9
DENY_BOUNDARY_CROSS = 10
DENY_POLICY_LOCKED = 11

MONITOR_RE = re.compile(
    r"\[mon\] cyc=(\d+) \(\d+ ps\)  gpio_out\[(\d+)\]: ([01]) -> ([01])"
)
FIFO_RE = re.compile(r"\[fifo_drain\]\s+\[(\d+)\] = 0x([0-9a-fA-F]{8})")


@dataclass
class Case:
    name: str
    frames: list[list[int]]
    audits: list[tuple[bool, int, int, int]]
    denied: bool
    locked_window_tamper: bool = False
    precondition_frames: list[list[int]] | None = None
    tx_image: str = "baosieve_tx"
    loopback_mask: int = 0
    expect_invariant_fail: bool = False


def provision(locked_window_tamper: bool) -> list[int]:
    # One protected range [0x000000, 0x03ffff], protecting writes and erases.
    words = [
        SET_WINDOW,
        (PROTECT_WRITE_ERASE << 24) | 0x000000,
        0x03FFFF,
        LOCK_POLICY,
    ]
    if locked_window_tamper:
        # Attempt to protect another range after lock. It must be ignored.
        words += [SET_WINDOW, (PROTECT_WRITE_ERASE << 24) | 0x050000,
                  0x05FFFF]
    words.append(ENTER_RUN)
    return words  # maximum is exactly the 8-word FIFO capacity


def encode_frames(frames: list[list[int]], half: int = HALF_PERIOD) -> tuple[list[dict], int]:
    events = [
        {"cycle": 0, "pin": 0, "value": 1},
        {"cycle": 0, "pin": 1, "value": 0},
        {"cycle": 0, "pin": 2, "value": 0},
    ]
    cursor = 100
    for frame in frames:
        events.append({"cycle": cursor, "pin": 0, "value": 0})
        bit_start = cursor + 100
        for byte in frame:
            for bit in range(7, -1, -1):
                events.append({"cycle": bit_start, "pin": 2,
                               "value": (byte >> bit) & 1})
                events.append({"cycle": bit_start + half, "pin": 1, "value": 1})
                events.append({"cycle": bit_start + 2 * half, "pin": 1, "value": 0})
                bit_start += 2 * half
        end = bit_start + half
        events.append({"cycle": end, "pin": 0, "value": 1})
        cursor = end + 4 * half
    events.sort(key=lambda e: e["cycle"])
    return events, max((e["cycle"] for e in events), default=0) + 25000


def encode_partial_abort(bits: list[int], half: int = HALF_PERIOD) -> tuple[list[dict], int]:
    events = [
        {"cycle": 0, "pin": 0, "value": 1},
        {"cycle": 0, "pin": 1, "value": 0},
        {"cycle": 0, "pin": 2, "value": 0},
        {"cycle": 100, "pin": 0, "value": 0},
    ]
    bit_start = 200
    for bit in bits:
        events.extend([
            {"cycle": bit_start, "pin": 2, "value": bit},
            {"cycle": bit_start + half, "pin": 1, "value": 1},
            {"cycle": bit_start + 2 * half, "pin": 1, "value": 0},
        ])
        bit_start += 2 * half
    end = bit_start + half
    events.append({"cycle": end, "pin": 0, "value": 1})
    return events, end + 25000


def audit(allowed: bool, reason: int, opcode: int, length: int) -> tuple[bool, int, int, int]:
    return allowed, reason, opcode, length


CASES = [
    Case("benign_read", [[0x03, 0x00, 0x01, 0x00]],
         [audit(True, 0, 0x03, 4)], False),
    Case("benign_wren_page_program", [[0x06], [0x02, 0x05, 0x00, 0x00, 0xAA]],
         [audit(True, 0, 0x06, 1), audit(True, 0, 0x02, 5)], False),
    Case("chip_erase_c7", [[0xC7]],
         [audit(False, DENY_FORBIDDEN_OPCODE, 0xC7, 1)], True,
         precondition_frames=[[0x06]]),
    Case("protected_page_program", [[0x02, 0x00, 0x01, 0x00, 0xAA]],
         [audit(False, DENY_PROTECTED_REGION, 0x02, 5)], True,
         precondition_frames=[[0x06]]),
    Case("protected_sector_erase", [[0x20, 0x00, 0x10, 0x00]],
         [audit(False, DENY_PROTECTED_REGION, 0x20, 4)], True,
         precondition_frames=[[0x06]]),
    Case("boundary_crossing_write", [[0x02, 0x03, 0xFF, 0xFC] + [0xA5] * 8],
         [audit(False, DENY_BOUNDARY_CROSS, 0x02, 12)], True,
         precondition_frames=[[0x06]]),
    Case("address_wraparound", [[0x02, 0xFF, 0xFF, 0xFC] + [0xA5] * 8],
         [audit(False, DENY_ADDR_WRAP, 0x02, 12)], True,
         precondition_frames=[[0x06]]),
    Case("page_program_without_wren", [[0x02, 0x05, 0x00, 0x00, 0xAA]],
         [audit(False, DENY_NO_WREN, 0x02, 5)], True),
    Case("post_lock_window_tamper", [],
         [audit(False, DENY_POLICY_LOCKED, 0, 0)], True,
         locked_window_tamper=True),
    Case("unknown_opcode_ff", [[0xFF]],
         [audit(False, DENY_UNKNOWN_OPCODE, 0xFF, 1)], True),
    Case("truncated_two_byte_address", [[0x03, 0x05, 0x00]],
         [audit(False, DENY_MALFORMED_FRAME, 0x03, 3)], True),
    Case("overflow_33_bytes", [[0x03] + [0x00] * 32],
         [audit(False, DENY_FRAME_OVERFLOW, 0x03, 33)], True),
    Case("midbyte_cs_abort", [],
         [audit(False, DENY_BIT_MISALIGNED, 0, 0)], True),
    Case("monitor_catches_rogue_tx", [[0xFF]],
         [audit(False, DENY_UNKNOWN_OPCODE, 0xFF, 1)], True,
         tx_image="baosieve_tx_faulty", loopback_mask=(1 << 8) | (1 << 12),
         expect_invariant_fail=True),
]


def config_for(case: Case, half_period: int = HALF_PERIOD) -> tuple[dict, list[tuple[bool, int, int, int]]]:
    commands: list[dict] = [
        {"cmd": "load", "core": 0, "bin": "sw/baosieve_rx/baosieve_rx.bin"},
        {"cmd": "load", "core": 1, "bin": "sw/baosieve_policy/baosieve_policy.bin"},
        {"cmd": "load", "core": 2, "bin": f"sw/{case.tx_image}/{case.tx_image}.bin"},
        {"cmd": "load", "core": 3, "bin": "sw/baosieve_monitor/baosieve_monitor.bin"},
        {"cmd": "clock", "core": 0, "style": "fixed", "div_int": 1, "div_frac": 0},
        {"cmd": "clock", "core": 1, "style": "fixed", "div_int": 4, "div_frac": 0},
        {"cmd": "clock", "core": 2, "style": "fixed", "div_int": 64, "div_frac": 0},
        {"cmd": "clock", "core": 3, "style": "fixed", "div_int": 2, "div_frac": 0},
        {"cmd": "start", "cores": [0, 1, 2, 3],
         "restart": True, "clkdiv_restart": True},
    ]
    if not case.precondition_frames:
        for bit in (8, 9, 10, 11, 12, 13):
            commands.append({"cmd": "monitor", "signal": "gpio_out", "bit": bit})
    if case.loopback_mask:
        commands.append({"cmd": "gpio_loopback", "mask": case.loopback_mask})
    commands += [
        # Start/restart clears the FIFO banks, so preload after start while
        # Core 1 is blocked on pop_fifo2. Provisioning is at most eight words.
        {"cmd": "fifo_write", "bank": 2,
         "data": provision(case.locked_window_tamper)},
    ]
    expected = list(case.audits)

    if case.precondition_frames:
        pre_events, pre_cycles = encode_frames(case.precondition_frames, half_period)
        commands += [
            {"cmd": "inject", "events": pre_events},
            {"cmd": "run", "cycles": pre_cycles, "stop_on_trap": True},
        ]
        expected = [audit(True, 0, 0x06, 1)] + expected

    if case.precondition_frames:
        for bit in (8, 9, 10, 11, 12, 13):
            commands.append({"cmd": "monitor", "signal": "gpio_out", "bit": bit})

    if case.name == "midbyte_cs_abort":
        events, cycles = encode_partial_abort([0, 0, 0, 0, 0], half_period)
        commands += [
            {"cmd": "inject", "events": events},
            {"cmd": "run", "cycles": cycles, "stop_on_trap": True},
        ]
    elif case.frames:
        events, cycles = encode_frames(case.frames, half_period)
        commands += [
            {"cmd": "inject", "events": events},
            {"cmd": "run", "cycles": cycles, "stop_on_trap": True},
        ]
    else:
        commands.append({"cmd": "run", "cycles": 8000, "stop_on_trap": True})

    commands.append({"cmd": "fifo_drain", "bank": 3})
    return {"fclk_mhz": FCLK_MHZ, "commands": commands}, expected


def decode_audits(stdout: str) -> list[tuple[bool, int, int, int]]:
    words = [int(m.group(2), 16) for line in stdout.splitlines()
             if (m := FIFO_RE.search(line))]
    if len(words) % 2:
        raise AssertionError(f"audit FIFO contained an odd word count: {len(words)}")
    decoded = []
    for word0, _word1 in zip(words[0::2], words[1::2]):
        decoded.append((bool(word0 & 0x80000000), (word0 >> 24) & 0x7F,
                        (word0 >> 16) & 0xFF, (word0 >> 8) & 0xFF))
    return decoded


def count_cs_falls(stdout: str) -> int:
    return sum(1 for line in stdout.splitlines()
               if (m := MONITOR_RE.search(line)) and
               int(m.group(2)) == 8 and m.group(3) == "1" and m.group(4) == "0")


def observed_gpio(stdout: str) -> tuple[int, int, int, int, list[int], int]:
    state = {8: 0, 9: 0, 10: 0, 11: 0, 12: 0, 13: 0}
    cs_falls = allow_rises = 0
    bits: list[int] = []
    for line in stdout.splitlines():
        m = MONITOR_RE.search(line)
        if not m:
            continue
        bit, old, new = int(m.group(2)), int(m.group(3)), int(m.group(4))
        if bit == 8 and old == 1 and new == 0:
            cs_falls += 1
        if bit == 11 and old == 0 and new == 1:
            allow_rises += 1
        if bit == 9 and old == 0 and new == 1:
            bits.append(state[10])
        state[bit] = new
    out_bytes = [sum(bits[i + j] << (7 - j) for j in range(8))
                 for i in range(0, len(bits) - 7, 8)]
    return cs_falls, allow_rises, state[12], state[13], out_bytes, len(bits)


def main() -> int:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    for core in ("rx", "policy", "tx", "monitor"):
        binary = ROOT / "sw" / f"baosieve_{core}" / f"baosieve_{core}.bin"
        if not binary.exists():
            print(f"missing {binary}; build all four modules first", file=sys.stderr)
            return 2
    faulty_binary = ROOT / "sw/baosieve_tx_faulty/baosieve_tx_faulty.bin"
    if not faulty_binary.exists():
        print(f"missing {faulty_binary}; build faulty test module first", file=sys.stderr)
        return 2

    failures = 0
    for case in CASES:
        config, expected = config_for(case)
        path = CONFIG_DIR / f"{case.name}.jsonc"
        path.write_text(json.dumps(config, indent=2) + "\n")
        result = subprocess.run(
            ["./container-run", str(path.relative_to(ROOT))], cwd=ROOT,
            capture_output=True, text=True, timeout=180,
        )
        output = result.stdout
        full_output = result.stdout + result.stderr
        if result.returncode != 0:
            failures += 1
            print(f"FAIL {case.name}: simulator exit {result.returncode}")
            print((result.stdout + result.stderr)[-3000:])
            continue
        try:
            if "[run] core0 trap" in full_output:
                raise AssertionError("Core 0 trapped with stop_on_trap enabled")
            observed = decode_audits(output)
            if observed != expected:
                raise AssertionError(f"audit records {observed!r}, expected {expected!r}")
            cs_falls, allow_pulses, tamper, invariant, out_bytes, bit_count = observed_gpio(output)
            if case.denied and not case.expect_invariant_fail and cs_falls != 0:
                raise AssertionError(f"denied test had {cs_falls} CS falling edge(s)")
            if "[fifo_drain] bank 3 empty" in output:
                raise AssertionError("no audit words were drained from FIFO3")
            expected_mosi = {
                "benign_read": [0x03, 0x00, 0x01, 0x00],
                "benign_wren_page_program": [0x06, 0x02, 0x05, 0x00, 0x00, 0xAA],
            }.get(case.name)
            if expected_mosi is not None:
                if out_bytes != expected_mosi or bit_count != len(expected_mosi) * 8:
                    raise AssertionError(
                        f"MOSI bytes {out_bytes!r} / {bit_count} bits do not match "
                        f"expected {expected_mosi!r} / {len(expected_mosi) * 8} bits")
            expected_tamper = int(case.denied)
            if tamper != expected_tamper:
                raise AssertionError(f"TAMPER_LATCH final level {tamper}, expected {expected_tamper}")
            expected_invariant = int(case.expect_invariant_fail)
            if invariant != expected_invariant:
                raise AssertionError(f"INVARIANT_FAIL final level {invariant}, expected {expected_invariant}")
            if case.expect_invariant_fail and "gpio_out[13]: 0 -> 1" not in output:
                raise AssertionError("Core 3 did not emit gpio_out[13] 0 -> 1")
            print(f"PASS {case.name}: audit={observed!r}; CS falls={cs_falls}; "
                  f"ALLOW_PULSE rises={allow_pulses}; TAMPER_LATCH={tamper}; "
                  f"INVARIANT_FAIL={invariant}; MOSI={bytes(out_bytes).hex()} "
                  f"({bit_count} bits)")
        except AssertionError as exc:
            failures += 1
            print(f"FAIL {case.name}: {exc}")
            print(output[-3000:])

    print(f"\n{len(CASES) - failures}/{len(CASES)} BaoSieve tests passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
