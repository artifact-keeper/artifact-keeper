#!/usr/bin/env bash
# Self-test for the build-time measurement (#6739): build-metrics-report.py
# (the nightly p50/p90 report and its 1.10x / 1.25x regression gate) and
# leg-metrics.py (the per-leg JSON every Rust CI leg uploads).
#
# The silent failures: a gate that never fires (a ratio computed the wrong
# way round, a class that never matches), fork runs mixed into same-repo
# numbers, a re-run's multi-hour span counted as a wall time, and a metrics
# step that turns a green leg red. Synthetic runs, no network; ~1s.
# shellcheck disable=SC2015 # `ok` and `ko` never fail
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPORT="$HERE/build-metrics-report.py"
LEG="$HERE/leg-metrics.py"

pass=0
fail=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
ok() { echo "  ok   $1"; pass=$((pass + 1)); }
ko() { echo "  FAIL $1"; fail=$((fail + 1)); }

# runs.json: <file> <router build seconds> -- 6 main pushes, 6 same-repo PRs,
# 6 fork PRs, and one re-run (attempt 2) whose span is 300 minutes.
mkruns() {
  python3 - "$1" "$2" <<'PY'
import json, sys
from datetime import datetime, timedelta
out, router = sys.argv[1], float(sys.argv[2])
t0 = datetime(2026, 12, 1, 0, 0, 0)
iso = lambda d: d.strftime("%Y-%m-%dT%H:%M:%SZ")
def job(name, start, build, test, extra=()):
    s = t0 + timedelta(seconds=start)
    steps, t = [], s
    for sname, d in (("Build instrumented test binaries", build), ("Run unit tests", test), *extra):
        steps.append({"name": sname, "conclusion": "success", "started_at": iso(t),
                      "completed_at": iso(t + timedelta(seconds=d))})
        t += timedelta(seconds=d)
    return {"name": name, "conclusion": "success", "started_at": iso(s), "completed_at": iso(t), "steps": steps}
def run(i, event, head, attempt=1, conclusion="success"):
    jobs = [job("🧪 Unit Tests (router)", 0, router, 100),
            job("🧪 Unit Tests (handlers-1)", 0, 400, 200),
            {"name": "🦀 Check Rust", "conclusion": "success", "started_at": iso(t0),
             "completed_at": iso(t0 + timedelta(seconds=800)),
             "steps": [{"name": "Run Clippy", "conclusion": "success", "started_at": iso(t0),
                        "completed_at": iso(t0 + timedelta(seconds=600))},
                       {"name": "Check profiling feature", "conclusion": "success",
                        "started_at": iso(t0 + timedelta(seconds=600)),
                        "completed_at": iso(t0 + timedelta(seconds=740))}]}]
    if attempt > 1:
        jobs.append(job("🧪 Unit Tests (handlers-2)", 18000, 400, 100))
    return {"id": i, "event": event, "head_branch": "main" if event == "push" else "x",
            "run_attempt": attempt, "conclusion": conclusion, "repository": {"full_name": "o/r"},
            "head_repository": {"full_name": head}, "jobs": jobs}
runs = [run(i, "push", "o/r") for i in range(6)]
runs += [run(10 + i, "pull_request", "o/r") for i in range(6)]
runs += [run(20 + i, "pull_request", "someone/r") for i in range(6)]
runs.append(run(30, "pull_request", "o/r", attempt=2))
# A failed run: its steps count, its span is not a wall time.
runs.append(run(31, "pull_request", "o/r", conclusion="failure"))
# A cancelled run: left out entirely.
runs.append(run(32, "pull_request", "o/r", conclusion="cancelled"))
# A docs-only run: no unit leg built, so no wall time and not counted.
runs.append({"id": 33, "event": "pull_request", "head_branch": "x", "run_attempt": 1,
             "conclusion": "success", "repository": {"full_name": "o/r"},
             "head_repository": {"full_name": "o/r"},
             "jobs": [{"name": "🔍 Docs-Only Gate", "conclusion": "success",
                       "started_at": iso(t0), "completed_at": iso(t0 + timedelta(seconds=30)),
                       "steps": []}]})
json.dump({"runs": runs}, open(out, "w"))
PY
}

echo "build-metrics-report.py self-test"
mkruns "$tmp/base.json" 1000
python3 "$REPORT" --runs-file "$tmp/base.json" --write-baseline "$tmp/baseline.json" >"$tmp/out"
python3 - "$tmp/baseline.json" >"$tmp/facts" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))["classes"]
print("classes", " ".join(sorted(c)))
print("pr.n", c["pr"]["n"], "pr.wall.n", c["pr"]["metrics"]["wall"]["n"], "pr.wall.p90", c["pr"]["metrics"]["wall"]["p90"])
print("pr.conclusions", json.dumps(c["pr"]["conclusions"], sort_keys=True), "pr.router.build.n", c["pr"]["metrics"]["router.build"]["n"])
print("main.router.build", c["main"]["metrics"]["router.build"]["p50"])
print("main.clippy", c["main"]["metrics"]["check-rust.clippy"]["p50"])
print("main.last_rust_job", json.dumps(c["main"]["last_rust_job"]))
PY
grep -qx "classes main pr pr-fork" "$tmp/facts" && ok "main, same-repo PRs and fork PRs are separate classes" \
  || { ko "classes"; cat "$tmp/facts"; }
grep -q "^pr.n 8 pr.wall.n 6 pr.wall.p90 18.3$" "$tmp/facts" && ok "a re-run's or a failed run's span is not a wall time; a docs-only run is not counted" \
  || { ko "re-run wall"; cat "$tmp/facts"; }
grep -qx 'pr.conclusions {"failure": 1, "success": 7} pr.router.build.n 8' "$tmp/facts" && ok "failed runs' steps count; cancelled runs are left out" || { ko "conclusions"; cat "$tmp/facts"; }
grep -qx "main.router.build 1000.0" "$tmp/facts" && ok "a leg's build step is measured" || { ko "build step"; cat "$tmp/facts"; }
grep -qx "main.clippy 740.0" "$tmp/facts" && ok "the pre-#6737 profiling step counts as clippy" || { ko "clippy"; cat "$tmp/facts"; }
grep -qx 'main.last_rust_job {"router": 6}' "$tmp/facts" && ok "the job that finished last is named" || { ko "critical"; cat "$tmp/facts"; }

check() { # <label> <router build> <want exit> <want text or ->
  mkruns "$tmp/now.json" "$2"
  rc=0
  python3 "$REPORT" --runs-file "$tmp/now.json" --baseline "$tmp/baseline.json" --enforce >"$tmp/out" 2>&1 || rc=$?
  if [ "$rc" = "$3" ] && { [ "$4" = - ] || grep -qF -- "$4" "$tmp/out"; }; then ok "$1"; else ko "$1: exit $rc"; cat "$tmp/out"; fi
}
check "unchanged times pass" 1000 0 "within 1.1x of the baseline"
check "1.15x warns but passes" 1150 0 "::warning title=Build time regression (main router.build)::p50 1150.0 vs baseline 1000.0: 1.15x"
check "1.30x fails" 1300 1 "::error title=Build time regression (main router.build)"
check "faster never fails" 500 0 -

# Too few samples on either side: reported, never judged.
python3 "$REPORT" --runs-file "$tmp/base.json" --baseline "$tmp/baseline.json" --min-samples 50 >"$tmp/out"
grep -q "Against the baseline" "$tmp/out" && { ko "min-samples: judged with 6 runs"; cat "$tmp/out"; } || ok "fewer than --min-samples runs are not judged"

echo "leg-metrics.py self-test"
m="$tmp/leg.jsonl"
rc=0; python3 "$LEG" time "$m" test -- sh -c 'exit 3' || rc=$?
[ "$rc" = 3 ] && grep -q '"name": "test", "wall_s": [0-9]*, "status": 3' "$m" \
  && ok "time records the step and passes its exit status through" || { ko "time: rc=$rc"; cat "$m"; }
echo '{"name": "build", "wall_s": 400, "status": 0, "capped": true, "memory_peak": 15032385536, "memory_swap_peak": 2147483648, "throttled": 7}' >>"$m"
mkdir -p "$tmp/cg"; echo 16106127360 >"$tmp/cg/memory.peak"; echo 0 >"$tmp/cg/memory.swap.peak"
echo '{"pull_request": {"head": {"repo": {"full_name": "someone/r"}}}}' >"$tmp/event.json"
LEG_METRICS_CGROUP="$tmp/cg" GITHUB_EVENT_PATH="$tmp/event.json" GITHUB_REPOSITORY=o/r GITHUB_EVENT_NAME=pull_request \
  python3 "$LEG" emit "$m" router "$tmp/leg.json" >"$tmp/out"
python3 - "$tmp/leg.json" <<'PY' && ok "emit: leg, fork flag, job cgroup peaks and every step" || { ko "emit"; cat "$tmp/leg.json"; }
import json, sys
d = json.load(open(sys.argv[1]))
assert d["leg"] == "router" and d["fork"] is True, d
assert d["job"] == {"memory_peak": 16106127360, "memory_swap_peak": 0}, d["job"]
assert [s["name"] for s in d["steps"]] == ["test", "build"], d["steps"]
assert d["steps"][1]["memory_swap_peak"] == 2147483648
PY
grep -qF "build 400 s (peak 14.00 GiB, swap 2.00 GiB)" "$tmp/out" && ok "emit prints a one-line summary" || { ko "summary"; cat "$tmp/out"; }
rc=0; python3 "$LEG" emit "$tmp/missing.jsonl" bins "$tmp/empty.json" >/dev/null 2>&1 || rc=$?
[ "$rc" = 0 ] && [ -s "$tmp/empty.json" ] && ok "emit with no metrics file still writes a document, exit 0" || ko "emit without a file: rc=$rc"

echo "build metrics self-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
