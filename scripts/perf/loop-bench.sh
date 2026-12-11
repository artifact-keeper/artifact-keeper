#!/usr/bin/env bash
# loop-bench: how long a one-line test-body edit takes to re-test (#6739).
#
# The local edit-build-test loop is what #6736 is about, and estimates of it
# ranged from 1.5 to 25 min. This measures it: it edits one line inside a
# test function in FILE, runs COMMAND, and records the wall time, RUNS times
# after one untimed warm-up run (which pays for the cold build). Each edit is
# different (`let _loop_bench = <n>;`), so every run recompiles the crate the
# way a real edit does. FILE is restored on exit, however the script ends.
#
#   scripts/perf/loop-bench.sh [--runs N] [--pin] [--label L] [--out F] \
#       --file backend/src/services/fd_limit.rs -- scripts/dev/t backend/src/services/fd_limit.rs
#
#   --runs N    timed runs after the warm-up (default 5; compare medians)
#   --pin       run COMMAND in a transient systemd scope with 4 CPUs and a
#               16 GiB memory limit, CARGO_BUILD_JOBS=4: a hosted runner's
#               shape. Without it the box's full size is used. Run both.
#   --label L   a name for the result (default: the command)
#   --out F     append one JSON line with every run to F
#
# It measures the best case: a one-line edit inside a #[cfg(test)] body.
# Label published numbers "test-body edit, median of N". Compare medians over
# at least 5 runs. For memory, read the scope's cgroup memory.peak, not VmHWM
# (a sccache wrapper hides child rustc RSS); this script does not print it.
set -euo pipefail

runs=5
pin=false
label=""
out=""
file=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --runs) runs="$2"; shift 2 ;;
    --pin) pin=true; shift ;;
    --label) label="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    --file) file="$2"; shift 2 ;;
    --) shift; break ;;
    *) echo "loop-bench: unknown argument $1 (the command goes after --)" >&2; exit 2 ;;
  esac
done
if [[ -z "$file" || $# -eq 0 || ! "$runs" =~ ^[1-9][0-9]*$ ]]; then
  sed -n '2,24p' "$0" >&2
  exit 2
fi
[[ -f "$file" ]] || { echo "loop-bench: no such file: $file" >&2; exit 2; }
label="${label:-$*}"

# The line after the first test function's opening line: `#[test]` or
# `#[tokio::test..]`, then the `fn` line that ends with `{`.
anchor="$(awk '
  /^[[:space:]]*#\[(tokio::)?test/ { armed = 1; next }
  armed && /^[[:space:]]*(pub )?(async )?fn [a-z0-9_]+\(.*\{[[:space:]]*$/ { print NR; exit }
' "$file")"
[[ -n "$anchor" ]] || { echo "loop-bench: no single-line test fn header found in $file" >&2; exit 2; }

backup="$(mktemp)"
cp -p "$file" "$backup"
# Restore the content and give it a fresh mtime, so cargo rebuilds from the
# original source instead of trusting the last edited build.
restore() { cp "$backup" "$file"; touch "$file"; rm -f "$backup"; }
trap restore EXIT

edit() { # <n>
  cp -p "$backup" "$file"
  awk -v at="$anchor" -v n="$1" '{ print } NR == at { printf "        let _loop_bench = %d;\n", n }' \
    "$backup" > "$file"
}

run_cmd() {
  if [[ "$pin" == true ]]; then
    CARGO_BUILD_JOBS=4 systemd-run --user --scope --quiet -p AllowedCPUs=0-3 -p MemoryMax=16G \
      -p MemorySwapMax=0 --setenv=CARGO_BUILD_JOBS=4 -- "$@"
  else
    "$@"
  fi
}

# Sub-second wall clock on Linux and macOS alike (`date +%N` is GNU only).
now() { python3 -c 'import time; print(f"{time.time():.3f}")'; }

echo "loop-bench: ${label}: warm-up (untimed)" >&2
edit 0
run_cmd "$@" >/dev/null 2>&1 || { echo "loop-bench: the warm-up run failed; run the command by hand first" >&2; exit 1; }

times=()
for ((i = 1; i <= runs; i++)); do
  edit "$i"
  start="$(now)"
  status=0
  run_cmd "$@" >/dev/null 2>&1 || status=$?
  t="$(awk -v a="$start" -v b="$(now)" 'BEGIN { printf "%.1f", b - a }')"
  echo "loop-bench: ${label}: run ${i}/${runs}: ${t} s (exit ${status})" >&2
  [[ "$status" == 0 ]] || { echo "loop-bench: run ${i} failed" >&2; exit 1; }
  times+=("$t")
done

median="$(printf '%s\n' "${times[@]}" | sort -n | awk '{ a[NR] = $1 } END { print (NR % 2) ? a[(NR + 1) / 2] : (a[NR / 2] + a[NR / 2 + 1]) / 2 }')"
sorted="$(printf '%s\n' "${times[@]}" | sort -n)"
echo "loop-bench: ${label}: median ${median} s over ${runs} runs, min $(head -1 <<<"$sorted") s, max $(tail -1 <<<"$sorted") s (pinned: ${pin})"
if [[ -n "$out" ]]; then
  python3 -c 'import json, sys
print(json.dumps({"label": sys.argv[1], "pinned": sys.argv[2] == "true", "file": sys.argv[3],
                  "median_s": float(sys.argv[4]), "runs_s": [float(x) for x in sys.argv[5:]],
                  "host": __import__("socket").gethostname()}))' \
    "$label" "$pin" "$file" "$median" "${times[@]}" >> "$out"
fi
