#!/usr/bin/env bash
# Interleaved loop-bench (#6738, #6739): incremental off vs on, same file, same
# shard, same box state, alternating samples, so both modes see the same load.
# A one-line test-body edit (with a per-run nonce) in $FILE, then (a)
# scripts/dev/t on that file and (b) cargo check --lib. Separate target dirs
# per mode under $TARGET_ROOT. Fails fast on any sample that exits non-zero or
# rebuilt nothing. Output: a TSV ($OUT) with per-sample seconds, loadavg and
# the cgroup's memory.peak.
#
#   FILE=backend/src/api/handlers/alpine.rs N=5 TARGET_ROOT=/target \
#     OUT=.loop-bench.tsv scripts/perf/loop-bench-interleaved.sh
#
# Linux only (/proc/loadavg, /sys/fs/cgroup/memory.peak). The EXIT trap
# restores $FILE; a SIGKILL skips it, so the script refuses a dirty $FILE.
#
# Numbers in docs/development/build-performance.md come from this script in
# one akbuild slot on greyhorn with nothing else running (decision record
# rev. 2). It needs cargo-nextest on PATH.
set -uo pipefail
FILE=${FILE:-backend/src/api/handlers/alpine.rs}
N=${N:-5}
TARGET_ROOT=${TARGET_ROOT:-target/loop-bench}
OUT=${OUT:-.loop-bench.tsv}
export SQLX_OFFLINE=true
# No sccache for either mode: it cached the off-mode samples across runs
# (identical edits hit the shared cache), and contributors' machines
# mostly do not have it. Every edit also carries a per-run nonce.
export RUSTC_WRAPPER=
NONCE=$(date +%s)
F=$FILE
cd "$(git rev-parse --show-toplevel)" || exit 2
orig=$(mktemp)
cp "$F" "$orig"
trap 'cp "$orig" "$F"; touch "$F"; rm -f "$orig"' EXIT
git diff --quiet -- "$F" || { echo "loop-bench: $F has local changes; refusing to edit it" >&2; exit 2; }
line=$(awk '/^[[:space:]]*#\[(tokio::)?test/{a=1;next} a && /^[[:space:]]*(pub )?(async )?fn [a-z0-9_]+\(.*\{[[:space:]]*$/{print NR; exit}' "$F")
[ -n "$line" ] || { echo "loop-bench: no single-line test fn header in $F" >&2; exit 2; }
edit() { awk -v at="$line" -v n="$1" -v nonce="$NONCE" '{print} NR==at{printf "        let _loop_bench = (%d, %s);\n", n, nonce}' "$orig" > "$F"; }
now() { python3 -c 'import time; print(f"{time.time():.3f}")'; }
out=$OUT; echo -e "mode\tcmd\tsample\tseconds\trc\tloadavg_before\tpeak_bytes_job" > "$out"
run() { # <mode on|off> <cmd label> <sample>
  local mode=$1 lbl=$2 k=$3 inc t0 t1 rc load
  [ "$mode" = on ] && inc=1 || inc=0
  load=$(cut -d' ' -f1-3 /proc/loadavg)
  t0=$(now)
  local log=$OUT.$mode-$lbl-$k.log
  if [ "$lbl" = devt ]; then
    CARGO_TARGET_DIR=$TARGET_ROOT/$mode CARGO_INCREMENTAL=$inc scripts/dev/t "$F" >"$log" 2>&1; rc=$?
  else
    CARGO_TARGET_DIR=$TARGET_ROOT/$mode CARGO_INCREMENTAL=$inc \
      cargo check -p artifact-keeper-backend --lib >"$log" 2>&1; rc=$?
  fi
  t1=$(now)
  echo -e "$mode\t$lbl\t$k\t$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.1f", b-a}')\t$rc\t$load\t$(cat /sys/fs/cgroup/memory.peak)" | tee -a "$out"
  if [ "$rc" != 0 ]; then
    echo "FAIL-FAST: $mode $lbl sample $k exited $rc; last lines of $log:"; tail -20 "$log"; exit 1
  fi
  # The edit must have produced a rebuild: a sample that compiled nothing is
  # not a measurement.
  if ! grep -qE "Compiling artifact-keeper-backend|Checking artifact-keeper-backend" "$log"; then
    echo "FAIL-FAST: $mode $lbl sample $k rebuilt nothing"; tail -20 "$log"; exit 1
  fi
}
# Cold: an untouched tree, empty target dirs (dependencies built from scratch).
edit 0; run off devt cold; run on devt cold
for k in $(seq 1 "$N"); do
  edit "$k"
  run off devt "$k"
  run on devt "$k"
done
edit 100
for k in $(seq 1 "$N"); do
  edit $((100 + k))
  run off check "$k"
  run on check "$k"
done
du -sh "$TARGET_ROOT/off" "$TARGET_ROOT/on"
