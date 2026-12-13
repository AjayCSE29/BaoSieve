#!/usr/bin/env python3
"""Generate and run the 16 BaoSieve SPI verification simulations."""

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
PERM_NO_WRITE = 0x01
PERM_NO_READ = 0x02
PERM_NO_ERASE = 0x04
PROTECT_WRITE_ERASE = PERM_NO_WRITE | PERM_NO_ERASE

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
    r"\[mon\] cyc=(\d+) \(\d+ ps\)  (gpio_out|gpio_in)\[(\d+)\]: ([01]) -> ([01])"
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
    no_read_window: tuple[int, int] | None = None
    expected_miso: bytes | None = None
    expect_cutthrough_abort: bool = False
    half_period: int = HALF_PERIOD


def provision(locked_window_tamper: bool,
              no_read_window: tuple[int, int] | None = None) -> list[int]:
    # One protected range [0x000000, 0x03ffff], protecting writes and erases.
    words = [
        SET_WINDOW,
        (PROTECT_WRITE_ERASE << 24) | 0x000000,
        0x03FFFF,
    ]
    if no_read_window:
        start, end = no_read_window
        words += [SET_WINDOW, (PERM_NO_READ << 24) | start, end]
    words.append(LOCK_POLICY)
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
    Case("overflow_33_bytes", [[0x02, 0x00, 0x04, 0x00] + [0xA5] * 29],
         [audit(False, DENY_FRAME_OVERFLOW, 0x02, 33)], True,
         precondition_frames=[[0x06]]),
    Case("midbyte_cs_abort", [],
         [audit(False, DENY_BIT_MISALIGNED, 0, 0)], True),
    Case("monitor_catches_rogue_tx", [[0xFF]],
         [audit(False, DENY_UNKNOWN_OPCODE, 0xFF, 1)], True,
         tx_image="baosieve_tx_faulty", loopback_mask=(1 << 8) | (1 << 12),
         expect_invariant_fail=True),
    Case("cutthrough_read_miso", [[0x03, 0x00, 0x01, 0x00, 0x00, 0x00]],
         [audit(True, 0, 0x03, 6)], False,
         expected_miso=bytes.fromhex("a5 5a"), half_period=512),
    Case("cutthrough_read_midstream_abort", [[0x03, 0x07, 0xFF, 0xFF, 0x00, 0x00]],
         [audit(False, DENY_BOUNDARY_CROSS, 0x03, 6)], False,
         no_read_window=(0x080000, 0x08FFFF), expected_miso=bytes.fromhex("5a"),
         expect_cutthrough_abort=True, half_period=512),
]


def config_for(case: Case, half_period: int | None = None) -> tuple[dict, list[tuple[bool, int, int, int]]]:
    if half_period is None:
        half_period = case.half_period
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
        for bit in (8, 9, 10, 11, 12, 13, 14):
            commands.append({"cmd": "monitor", "signal": "gpio_out", "bit": bit})
        if case.expected_miso is not None:
            commands += [
                {"cmd": "monitor", "signal": "gpio_in", "bit": 0},
                {"cmd": "monitor", "signal": "gpio_in", "bit": 3},
            ]
    if case.loopback_mask:
        commands.append({"cmd": "gpio_loopback", "mask": case.loopback_mask})
    commands += [
        # Start/restart clears the FIFO banks, so preload after start while
        # Core 1 is blocked on pop_fifo2. Provisioning is at most eight words.
        {"cmd": "fifo_write", "bank": 2,
         "data": provision(case.locked_window_tamper, case.no_read_window)},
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
        for bit in (8, 9, 10, 11, 12, 13, 14):
            commands.append({"cmd": "monitor", "signal": "gpio_out", "bit": bit})

    if case.name == "midbyte_cs_abort":
        events, cycles = encode_partial_abort([0, 0, 0, 0, 0], half_period)
        commands += [
            {"cmd": "inject", "events": events},
            {"cmd": "run", "cycles": cycles, "stop_on_trap": True},
        ]
    elif case.frames:
        events, cycles = encode_frames(case.frames, half_period)
        if case.expected_miso is not None:
            # Add per-bit MISO transitions after calibrating Core 2's read
            # clock phase; this pin is otherwise held low.
            events.append({"cycle": 0, "pin": 3, "value": 0})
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
               m.group(2) == "gpio_out" and int(m.group(3)) == 8 and
               m.group(4) == "1" and m.group(5) == "0")


def observed_gpio(stdout: str) -> dict:
    state = {
        "gpio_out": {8: 0, 9: 0, 10: 0, 11: 0, 12: 0, 13: 0, 14: 0},
        "gpio_in": {0: 0, 3: 0},
    }
    cs_falls: list[int] = []
    cs_rises: list[int] = []
    cs_in_rises: list[int] = []
    cs_in_falls: list[int] = []
    allow_rises = 0
    bits: list[int] = []
    miso_bits: list[int] = []
    for line in stdout.splitlines():
        m = MONITOR_RE.search(line)
        if not m:
            continue
        cycle = int(m.group(1))
        signal, bit, old, new = m.group(2), int(m.group(3)), int(m.group(4)), int(m.group(5))
        if signal == "gpio_out" and bit == 8 and old == 1 and new == 0:
            cs_falls.append(cycle)
        if signal == "gpio_out" and bit == 8 and old == 0 and new == 1:
            cs_rises.append(cycle)
        if signal == "gpio_in" and bit == 0 and old == 0 and new == 1:
            cs_in_rises.append(cycle)
        if signal == "gpio_in" and bit == 0 and old == 1 and new == 0:
            cs_in_falls.append(cycle)
        if signal == "gpio_out" and bit == 11 and old == 0 and new == 1:
            allow_rises += 1
        if signal == "gpio_out" and bit == 9 and old == 0 and new == 1:
            bits.append(state["gpio_out"][10])
            miso_bits.append(state["gpio_out"][14])
        state[signal][bit] = new
    out_bytes = [sum(bits[i + j] << (7 - j) for j in range(8))
                 for i in range(0, len(bits) - 7, 8)]
    return {
        "cs_falls": cs_falls,
        "cs_rises": cs_rises,
        "cs_in_rises": cs_in_rises,
        "cs_in_falls": cs_in_falls,
        "allow_rises": allow_rises,
        "tamper": state["gpio_out"][12],
        "invariant": state["gpio_out"][13],
        "miso_level": state["gpio_out"][14],
        "out_bytes": out_bytes,
        "bit_count": len(bits),
        "miso_bits": miso_bits,
    }


def gpio_clock_rise_cycles(stdout: str, pin: int = 9) -> list[int]:
    cycles = []
    for line in stdout.splitlines():
        m = MONITOR_RE.search(line)
        if m and m.group(2) == "gpio_out" and int(m.group(3)) == pin and \
           m.group(4) == "0" and m.group(5) == "1":
            cycles.append(int(m.group(1)))
    return cycles


def add_miso_events(config: dict, sample_cycles: list[int], data: bytes) -> None:
    bits = [((byte >> bit) & 1) for byte in data for bit in range(7, -1, -1)]
    if len(sample_cycles) < 32 + len(bits):
        raise AssertionError(
            f"only {len(sample_cycles)} SCK edges, need {32 + len(bits)} "
            "to calibrate MISO return"
        )
    # Input data is stable 128 fclk cycles before each Core 2 rising edge,
    # allowing input synchronization and Core 2 sampling to settle.
    events = []
    for edge_cycle, value in zip(sample_cycles[32:], bits):
        events.append({"cycle": max(edge_cycle - 128, 0), "pin": 3, "value": value})
    inject = next(c for c in config["commands"] if c["cmd"] == "inject")
    inject["events"] = sorted(inject["events"] + events, key=lambda e: e["cycle"])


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
        if case.expected_miso is not None:
            calibration_path = CONFIG_DIR / f"{case.name}.calibration.jsonc"
            calibration_path.write_text(json.dumps(config, indent=2) + "\n")
            calibration = subprocess.run(
                ["./container-run", str(calibration_path.relative_to(ROOT))], cwd=ROOT,
                capture_output=True, text=True, timeout=180,
            )
            if calibration.returncode != 0:
                failures += 1
                print(f"FAIL {case.name}: MISO timing calibration failed")
                print((calibration.stdout + calibration.stderr)[-3000:])
                continue
            add_miso_events(config, gpio_clock_rise_cycles(calibration.stdout),
                            case.expected_miso)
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
            gpio = observed_gpio(output)
            cs_falls = gpio["cs_falls"]
            allow_pulses = gpio["allow_rises"]
            tamper = gpio["tamper"]
            invariant = gpio["invariant"]
            out_bytes = gpio["out_bytes"]
            bit_count = gpio["bit_count"]
            transaction_cs_in_rises = [
                c for c in gpio["cs_in_rises"]
                if gpio["cs_in_falls"] and c > gpio["cs_in_falls"][0]
            ]
            transaction_cs_out_rises = [
                c for c in gpio["cs_rises"]
                if gpio["cs_falls"] and c > gpio["cs_falls"][0]
            ]
            if case.denied and not case.expect_invariant_fail and cs_falls:
                raise AssertionError(f"denied test had {len(cs_falls)} CS falling edge(s)")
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
            if case.expected_miso is not None:
                expected_miso_bits = [((byte >> bit) & 1)
                                      for byte in case.expected_miso
                                      for bit in range(7, -1, -1)]
                observed_read_bits = gpio["miso_bits"][32:32 + len(expected_miso_bits)]
                if observed_read_bits != expected_miso_bits:
                    raise AssertionError(
                        f"MISO return bits {observed_read_bits!r} do not match "
                        f"{case.expected_miso.hex()} ({expected_miso_bits!r})")
                if gpio["miso_level"] != 0:
                    raise AssertionError(f"MISO_HOST did not return to idle low: {gpio['miso_level']}")
            if case.name == "cutthrough_read_miso":
                if not gpio["cs_falls"] or not transaction_cs_in_rises or \
                   gpio["cs_falls"][0] >= transaction_cs_in_rises[0]:
                    raise AssertionError(
                        f"cut-through ordering failed: CS_OUT falls={gpio['cs_falls']}, "
                        f"CS_IN rises={transaction_cs_in_rises}")
            if case.expect_cutthrough_abort:
                if len(gpio["cs_falls"]) != 1 or not transaction_cs_out_rises or \
                   not transaction_cs_in_rises or \
                   transaction_cs_out_rises[0] >= transaction_cs_in_rises[0]:
                    raise AssertionError(
                        f"midstream abort timing failed: CS_OUT fall/rise={gpio['cs_falls']}/"
                        f"{transaction_cs_out_rises}, CS_IN rise={transaction_cs_in_rises}")
                if bit_count != 40:
                    raise AssertionError(f"midstream abort shifted {bit_count} bits; expected header + one return byte (40)")
            expected_tamper = int(case.denied or case.expect_cutthrough_abort)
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
                  f"({bit_count} bits); MISO bits={''.join(map(str, gpio['miso_bits']))}; "
                  f"CS_OUT cycles={gpio['cs_falls']}/{gpio['cs_rises']}; "
                  f"CS_IN rises={transaction_cs_in_rises}")
        except AssertionError as exc:
            failures += 1
            print(f"FAIL {case.name}: {exc}")
            print(output[-3000:])

    print(f"\n{len(CASES) - failures}/{len(CASES)} BaoSieve tests passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
