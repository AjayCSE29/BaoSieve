#!/usr/bin/env bash
set -euo pipefail

PINNED_COMMIT=7e9c9615e1c900c7ddae1c4645a87078b217abc3
UPSTREAM=https://github.com/baochip/bio-sim.git
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKSPACE="$ROOT/build/verified-bio-sim"
BIO_SIM_DIR=""

usage() {
  cat <<'EOF'
Usage: ./scripts/setup_and_verify.sh [--workspace DIR] [--bio-sim-dir DIR]

  --workspace DIR    Empty directory that receives a bio-sim/ checkout.
                     Default: <BaoSieve>/build/verified-bio-sim
  --bio-sim-dir DIR  Clone from this local Git checkout/mirror instead of GitHub.
EOF
}
while (($#)); do
  case "$1" in
    --workspace) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; WORKSPACE="$2"; shift 2 ;;
    --bio-sim-dir) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; BIO_SIM_DIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

for tool in git python3; do
  command -v "$tool" >/dev/null || { echo "missing required command: $tool" >&2; exit 1; }
done
if ! command -v podman >/dev/null && ! command -v docker >/dev/null; then
  echo "need Podman or Docker to rebuild and run the Verilator simulator" >&2
  exit 1
fi

if [[ -e "$WORKSPACE" ]] && [[ -n "$(find "$WORKSPACE" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ]]; then
  echo "workspace must be absent or empty: $WORKSPACE" >&2
  exit 1
fi
mkdir -p "$WORKSPACE"
WORKSPACE="$(cd "$WORKSPACE" && pwd)"
SIM_DIR="$WORKSPACE/bio-sim"

if [[ -n "$BIO_SIM_DIR" ]]; then
  git -C "$BIO_SIM_DIR" rev-parse --git-dir >/dev/null 2>&1 || {
    echo "not a Git checkout or mirror: $BIO_SIM_DIR" >&2; exit 1;
  }
  echo "Cloning local bio-sim source: $BIO_SIM_DIR"
  git clone --no-checkout "$BIO_SIM_DIR" "$SIM_DIR"
else
  echo "Cloning upstream bio-sim: $UPSTREAM"
  git clone --no-checkout "$UPSTREAM" "$SIM_DIR"
fi
git -C "$SIM_DIR" checkout --detach "$PINNED_COMMIT"
actual="$(git -C "$SIM_DIR" rev-parse HEAD)"
[[ "$actual" == "$PINNED_COMMIT" ]] || { echo "wrong bio-sim commit: $actual" >&2; exit 1; }

for patch in "$ROOT/patches/0001-zig-013-objcopy.patch" "$ROOT/patches/0002-sim-gpio-pad-readback.patch"; do
  git -C "$SIM_DIR" apply --check "$patch"
  git -C "$SIM_DIR" apply "$patch"
done

# On SELinux hosts, Podman needs a private label on the mounted workspace.
# This is a disposable-checkout runtime adjustment, not an upstream source patch.
engine="${CONTAINER_ENGINE:-}"
if [[ -z "$engine" ]] && command -v podman >/dev/null; then engine=podman; fi
if [[ "$engine" == podman ]]; then
  python3 - "$SIM_DIR/container-run" <<'PYMOUNT'
from pathlib import Path
import sys
p=Path(sys.argv[1]); text=p.read_text()
old='RUNFLAGS=( --rm -v "$PWD:/work" )'
new='RUNFLAGS=( --rm -v "$PWD:/work:Z" )'
if old in text:
    p.write_text(text.replace(old,new,1))
elif new not in text:
    raise SystemExit("cannot add Podman SELinux label to pinned container-run mount")
PYMOUNT
fi

modules=(baosieve_rx baosieve_policy baosieve_tx baosieve_monitor baosieve_tx_faulty)
for module in "${modules[@]}"; do
  mkdir -p "$SIM_DIR/sw/$module"
  install -m 0644 "$ROOT/sw/$module/main.c" "$SIM_DIR/sw/$module/main.c"
done
mkdir -p "$SIM_DIR/scripts"
install -m 0644 "$ROOT/configs/baosieve_showcase.jsonc" "$SIM_DIR/configs/baosieve_showcase.jsonc"
install -m 0644 "$ROOT/scripts/run_baosieve_tests.py" "$SIM_DIR/scripts/run_baosieve_tests.py"

# Prefer an installed Zig 0.13.0. Otherwise create an isolated tool venv; the
# package is pinned so builds do not silently pick up a newer Zig frontend.
ZIG=()
if [[ "$(python3 -m ziglang version 2>/dev/null || true)" == "0.13.0" ]]; then
  ZIG=(python3 -m ziglang)
elif command -v zig >/dev/null && [[ "$(zig version 2>/dev/null || true)" == "0.13.0" ]]; then
  ZIG=(zig)
else
  VENV="$WORKSPACE/.tools/zig-venv"
  python3 -m venv "$VENV"
  "$VENV/bin/python" -m pip install --disable-pip-version-check 'ziglang==0.13.0'
  ZIG=("$VENV/bin/python" -m ziglang)
fi
printf 'Using Zig %s
' "$("${ZIG[@]}" version)"

for module in "${modules[@]}"; do
  echo "Building $module"
  (cd "$SIM_DIR/sw" && "${ZIG[@]}" build "-Dmodule=$module" -Demit-listing=false)
  image="$SIM_DIR/sw/$module/$module.bin"
  [[ -f "$image" ]] || { echo "missing BIO image: $image" >&2; exit 1; }
  size="$(wc -c < "$image")"
  if (( size >= 3840 )); then
    echo "$module image exceeds 3,840 B: $size B" >&2
    exit 1
  fi
  printf 'SIZE %-20s %4s B (< 3,840 B)
' "$module" "$size"
done

# Rebuild the simulator from the patched harness, then all runs reuse this image.
(cd "$SIM_DIR" && ./container-run --rebuild configs/smoke.jsonc)
TEST_LOG="$WORKSPACE/baosieve-tests.log"
(cd "$SIM_DIR" && python3 scripts/run_baosieve_tests.py) | tee "$TEST_LOG"
grep -q '^16/16 BaoSieve tests passed$' "$TEST_LOG" || {
  echo "the 16-case regression summary was missing or incomplete" >&2
  exit 1
}

SHOWCASE_LOG="$WORKSPACE/baosieve-showcase.log"
if ! (cd "$SIM_DIR" && ./container-run configs/baosieve_showcase.jsonc) >"$SHOWCASE_LOG" 2>&1; then
  cat "$SHOWCASE_LOG" >&2
  echo "showcase simulator failed" >&2
  exit 1
fi
python3 - "$SIM_DIR" "$SHOWCASE_LOG" <<'PYVALIDATE'
from pathlib import Path
import re, sys
sim=Path(sys.argv[1]); output=Path(sys.argv[2]).read_text()
words=[int(x,16) for x in re.findall(r'\[fifo_drain\]\s+\[\d+\] = 0x([0-9a-fA-F]{8})',output)]
if len(words)!=12:
    raise SystemExit(f"showcase expected 12 FIFO3 words (six records), got {len(words)}")
records=[]
for i in range(0,len(words),2):
    w=words[i]
    records.append((bool(w&0x80000000),(w>>24)&0x7f,(w>>16)&0xff,(w>>8)&0xff))
expected=[(True,0,0x03,6),(True,0,0x06,1),(True,0,0x02,5),
          (True,0,0x06,1),(False,9,0x20,4),(False,4,0xc7,1)]
if records!=expected:
    raise SystemExit(f"showcase audits mismatch: {records!r}")
levels=[int(x) for x in re.findall(r'\[fifo_drain\] bank 3 level=(\d+), reading',output)]
if levels != [6,6]:
    raise SystemExit(f"expected two six-word FIFO3 drains, got {levels!r}")
mon=re.compile(r'\[mon\] cyc=(\d+).*gpio_out\[(\d+)\]: ([01]) -> ([01])')
changes=[]
for line in output.splitlines():
    m=mon.search(line)
    if m: changes.append(tuple(map(int,m.groups())))
state={8:0,9:0,10:0,11:0,12:0,13:0,14:0};miso=[];cs_falls=[];allow_pulses=0
for cycle,pin,old,new in changes:
    if pin==8 and old==1 and new==0: cs_falls.append(cycle)
    if pin==9 and old==0 and new==1: miso.append(state[14])
    if pin==11 and old==0 and new==1: allow_pulses+=1
    state[pin]=new
read_bits=miso[31:47]
if read_bits != [((byte >> bit) & 1) for byte in bytes.fromhex('a55a') for bit in range(7,-1,-1)]:
    raise SystemExit(f"showcase MISO mismatch: {read_bits!r}")
if len(cs_falls)!=4 or allow_pulses!=4 or state[12]!=1 or state[13]!=0:
    raise SystemExit(f"showcase pins mismatch: CS falls={cs_falls}, ALLOW={allow_pulses}, tamper={state[12]}, invariant={state[13]}")
cs_in_rises=[int(x) for x in re.findall(r'\[mon\] cyc=(\d+).*gpio_in\[0\]: 0 -> 1',output)]
if len(cs_in_rises)<2 or cs_falls[0]>=cs_in_rises[1]:
    raise SystemExit(f"READ was not cut through before input CS rose: CS_OUT={cs_falls}, CS_IN={cs_in_rises}")
fst=sim/'waveform/baosieve_showcase.fst'
if not fst.is_file() or fst.stat().st_size==0:
    raise SystemExit(f"showcase FST missing or empty: {fst}")
print(f"PASS showcase: 6 audits, cut-through MISO A55A, four approved CS starts, denied transactions produced no CS starts, two FIFO3 drains, FST {fst} ({fst.stat().st_size} B)")
PYVALIDATE

echo "PASS: clean BaoSieve verification workspace: $SIM_DIR"
