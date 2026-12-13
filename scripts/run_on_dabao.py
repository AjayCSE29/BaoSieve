#!/usr/bin/env python3
"""Run BaoSieve checks through Xous' stock BIO FIFO0 console.

Upload is opt-in with --upload. It uses the stock Xous bio-loader, which stores
the image in PDDB app keys and reloads it into BIO RAM; no boot1, eFuse, or
developer-mode operation is performed. --clear-after removes the stored BIO
program after the run. The stock console supplies bio tx/rx access to shared
FIFO0.
"""

from __future__ import annotations

import argparse
import os
import re
import select
import shutil
import subprocess
import sys
import termios
import time
import tty
from dataclasses import dataclass
from pathlib import Path

DATA = 0
FRAME_END = 1
CMD_SET_WINDOW = 0x20000000
CMD_LOCK_POLICY = 0x30000000
CMD_ENTER_RUN = 0x40000000

REASON_NAMES = {
    0: "ALLOW",
    4: "DENY_FORBIDDEN_OPCODE",
    7: "DENY_ADDR_WRAP",
    9: "DENY_PROTECTED_REGION",
    11: "DENY_POLICY_LOCKED",
}
AUDIT_RE = re.compile(r"INFO:dabao_console::cmds::bio: ([0-9a-fA-F]{1,8}) \(apps-dabao/dabao-console/src/cmds/bio.rs:\d+\)")


class RawSerial:
    def __init__(self, port: str) -> None:
        self.fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        attrs = termios.tcgetattr(self.fd)
        baud = getattr(termios, "B1000000", None)
        if baud is None:
            os.close(self.fd)
            raise RuntimeError("host termios has no 1,000,000 baud setting")
        attrs[4] = baud
        attrs[5] = baud
        termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
        tty.setraw(self.fd)

    def close(self) -> None:
        os.close(self.fd)

    def read_until_quiet(self, quiet: float = 0.08, limit: float = 3.0) -> str:
        buf = bytearray()
        deadline = time.monotonic() + limit
        last = time.monotonic()
        while time.monotonic() < deadline:
            readable, _, _ = select.select([self.fd], [], [], 0.02)
            if readable:
                try:
                    data = os.read(self.fd, 4096)
                except BlockingIOError:
                    data = b""
                if data:
                    buf.extend(data)
                    last = time.monotonic()
            elif buf and time.monotonic() - last >= quiet:
                break
        return buf.decode("utf-8", errors="replace")

    def command(self, line: str, *, limit: float = 3.0) -> str:
        os.write(self.fd, (line + "\n").encode("ascii"))
        return self.read_until_quiet(limit=limit)


@dataclass
class Audit:
    allowed: bool
    reason: int
    opcode: int
    length: int
    sequence: int
    cycle_low8: int
    address: int
    word0: int
    word1: int


def decode_audit(word0: int, word1: int) -> Audit:
    return Audit(
        allowed=bool(word0 & 0x80000000),
        reason=(word0 >> 24) & 0x7F,
        opcode=(word0 >> 16) & 0xFF,
        length=(word0 >> 8) & 0xFF,
        sequence=word0 & 0xFF,
        cycle_low8=(word1 >> 24) & 0xFF,
        address=word1 & 0xFFFFFF,
        word0=word0,
        word1=word1,
    )


def extract_audit_words(output: str) -> list[int]:
    # The pinned console logs RXF0 as Rust lower-hex debug text without a 0x
    # prefix; match only the BIO command's source-tagged log lines.
    return [int(m.group(1), 16) for m in AUDIT_RE.finditer(output)]


class BioConsole:
    def __init__(self, ser: RawSerial, verbose: bool = False) -> None:
        self.ser = ser
        self.verbose = verbose

    def command(self, cmd: str, *, limit: float = 3.0) -> str:
        response = self.ser.command("bio " + cmd, limit=limit)
        if self.verbose:
            print(f"$ bio {cmd}\n{response.rstrip()}")
        return response

    def tx(self, word: int) -> None:
        out = self.command(f"tx 0x{word:08x}")
        if "ERR" in out or "OK" not in out:
            raise RuntimeError(f"bio tx failed for 0x{word:08x}: {out!r}")

    def rx_audit(self) -> Audit:
        out = self.command("rx 2 2", limit=3.0)
        words = extract_audit_words(out)
        if len(words) < 2:
            raise RuntimeError(f"could not decode two FIFO0 audit words: {out!r}")
        return decode_audit(words[-2], words[-1])

    def send_frame(self, payload: bytes) -> Audit:
        if not payload or len(payload) > 32:
            raise ValueError("test frame must contain 1..32 bytes")
        for byte in payload:
            self.tx((DATA << 30) | byte)
        self.tx((FRAME_END << 30) | len(payload))
        return self.rx_audit()


def check_audit(label: str, audit: Audit, *, allowed: bool, reason: int,
                opcode: int, length: int, address: int | None = None) -> None:
    if audit.allowed != allowed or audit.reason != reason:
        raise AssertionError(
            f"{label}: expected allowed={allowed} reason={reason}, got {audit}"
        )
    if audit.opcode != opcode or audit.length != length:
        raise AssertionError(
            f"{label}: expected opcode=0x{opcode:02x} len={length}, got {audit}"
        )
    if address is not None and audit.address != address:
        raise AssertionError(
            f"{label}: expected address=0x{address:06x}, got 0x{audit.address:06x}"
        )
    print(
        f"PASS {label}: {'ALLOW' if allowed else REASON_NAMES.get(reason, reason)} "
        f"op=0x{audit.opcode:02x} len={audit.length} seq={audit.sequence} "
        f"x31_low8=0x{audit.cycle_low8:02x} addr=0x{audit.address:06x} "
        f"audit=0x{audit.word0:08x},0x{audit.word1:08x}"
    )


def provision(console: BioConsole) -> None:
    # Protect write and erase access to boot region [0x000000, 0x03ffff].
    console.tx(CMD_SET_WINDOW)
    console.tx(0x03000000)  # start=0, protect-write|protect-erase
    console.tx(0x0003FFFF)
    console.tx(CMD_LOCK_POLICY)

    # A post-lock SET_WINDOW must be rejected and audited. Do not queue ENTER_RUN
    # until RXF0 has drained this audit, because FIFO0 is shared in both directions.
    console.tx(CMD_SET_WINDOW)
    console.tx(0x03040000)  # start=0x040000, both protections
    console.tx(0x0004FFFF)
    audit = console.rx_audit()
    check_audit("post-lock SET_WINDOW", audit, allowed=False, reason=11,
                opcode=0, length=0, address=0)
    console.tx(CMD_ENTER_RUN)


def run_cases(console: BioConsole) -> list[Audit]:
    audits: list[Audit] = []
    audits.append(console.send_frame(bytes.fromhex("03 00 01 00")))
    check_audit("benign READ", audits[-1], allowed=True, reason=0,
                opcode=0x03, length=4, address=0x000100)

    audits.append(console.send_frame(bytes.fromhex("06")))
    check_audit("benign WREN", audits[-1], allowed=True, reason=0,
                opcode=0x06, length=1, address=0)
    audits.append(console.send_frame(bytes.fromhex("02 05 00 00 aa")))
    check_audit("benign PAGE_PROGRAM", audits[-1], allowed=True, reason=0,
                opcode=0x02, length=5, address=0x050000)

    audits.append(console.send_frame(bytes.fromhex("06")))
    check_audit("armed WREN", audits[-1], allowed=True, reason=0,
                opcode=0x06, length=1, address=0)
    audits.append(console.send_frame(bytes.fromhex("20 00 10 00")))
    check_audit("protected SECTOR_ERASE", audits[-1], allowed=False, reason=9,
                opcode=0x20, length=4, address=0x001000)

    audits.append(console.send_frame(bytes.fromhex("c7")))
    check_audit("CHIP_ERASE", audits[-1], allowed=False, reason=4,
                opcode=0xC7, length=1, address=0)

    audits.append(console.send_frame(bytes.fromhex("06")))
    check_audit("armed WREN for wrap", audits[-1], allowed=True, reason=0,
                opcode=0x06, length=1, address=0)
    audits.append(console.send_frame(bytes.fromhex("02 ff ff fc aa aa aa aa aa aa aa aa")))
    check_audit("24-bit wraparound PAGE_PROGRAM", audits[-1], allowed=False,
                reason=7, opcode=0x02, length=12, address=0xFFFFFC)
    return audits


def run_bio_loader(loader: str, port: str, image: Path, *, clear: bool = False) -> None:
    resolved = shutil.which(loader) if not Path(loader).exists() else loader
    if not resolved:
        raise RuntimeError(f"bio-loader executable not found: {loader}")
    prefix = [sys.executable, resolved] if Path(resolved).suffix == ".py" else [resolved]
    if clear:
        command = prefix + ["--port", port, "--clear", "--delay", "0"]
        print("[cleanup] invoking stock bio-loader --clear (clears BIO PDDB app keys)", flush=True)
    else:
        command = prefix + ["--port", port, "--code", str(image), "--delay", "0.05"]
        print(
            f"[upload] stock bio-loader -> {port}: {image} ({image.stat().st_size} B); "
            "stored in Xous PDDB app keys, then reloaded to BIO RAM; no flashing/dev-mode",
            flush=True,
        )
    subprocess.run(command, check=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", default="/dev/ttyACM0")
    parser.add_argument("--image", type=Path,
                        default=Path("build/baosieve_policy_dabao.bin"))
    parser.add_argument("--upload", action="store_true",
                        help="upload with stock bio-loader (writes BIO image to Xous PDDB)")
    parser.add_argument("--preloaded", action="store_true",
                        help="skip upload; use the BIO image already running on the device")
    parser.add_argument("--bio-loader", default="bio-loader",
                        help="bio-loader executable or bio_loader.py path")
    parser.add_argument("--clear-after", action="store_true",
                        help="run bio-loader --clear after tests, including on test failure")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    if not args.image.is_file():
        print(f"[ERROR] BIO image not found: {args.image}", file=sys.stderr)
        return 2
    if args.upload == args.preloaded:
        parser.error("choose exactly one of --upload or --preloaded")
    if args.upload and args.image.stat().st_size > 0xF00:
        print(f"[ERROR] BIO image exceeds 0xF00 bytes: {args.image.stat().st_size}", file=sys.stderr)
        return 2

    uploaded = False
    try:
        if args.upload:
            run_bio_loader(args.bio_loader, args.port, args.image)
            uploaded = True

        ser = RawSerial(args.port)
        try:
            console = BioConsole(ser, verbose=args.verbose)
            ready = console.command("ready")
            if "OK" not in ready:
                raise RuntimeError(f"BIO console did not report ready: {ready!r}")
            print(f"[physical] port={args.port}; image={args.image}; upload={'bio-loader' if uploaded else 'skipped'}")
            provision(console)
            audits = run_cases(console)
            print(f"\nPHYSICAL RESULT: {len(audits) + 1}/9 audit records verified on Baochip-1x")
            return 0
        finally:
            ser.close()
    except Exception as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1
    finally:
        if args.clear_after and (uploaded or args.preloaded):
            try:
                run_bio_loader(args.bio_loader, args.port, args.image, clear=True)
            except Exception as exc:
                print(f"[CLEANUP FAIL] {exc}", file=sys.stderr)
                # Do not hide a test failure, but make cleanup failure visible.


if __name__ == "__main__":
    raise SystemExit(main())
