#!/usr/bin/env python3
"""Build and test time report for ci.yml runs: p50/p90 per leg (#6739).

Reads completed `CI` runs from the Actions API (via `gh api`), successful and
failed alike (dropping the failed ones would understate every p90: a run that
fails late is often a slow one); cancelled runs are left out, their timings
are partial. Step and job timings come from steps and jobs that succeeded;
`wall` from successful first attempts whose unit legs ran. Each run is
classified (main push, merge queue, same-repo pull request, fork pull
request; forks run on the same hosted runners but never restore a cache saved
by a PR, so they are reported apart), and reports per class:

  wall               first job start to last job end, minutes (first
                     attempts only)
  last_rust_job      which Rust job finished last, how often: the unit legs
                     and Check Rust only, so a slower integration or E2E
                     job is not seen here (it is in `wall`)
  <leg>.build        a unit leg's "Build instrumented test binaries" step, s
  <leg>.test         its "Run unit tests" step, s
  <leg>.job          the leg's whole job, s
  check-rust.clippy  Check Rust's "Run Clippy" step, s, plus the separate
                     "Check profiling feature" step that #6737 folded into
                     it, so runs before and after compare
  check-rust.job     Check Rust's whole job, s

With --baseline, each p50 is compared with the baseline's p50 for the same
class and metric: 1.10x or more is a warning, 1.25x or more a failure (exit
1 with --enforce). A metric with fewer than --min-samples runs on either side
is reported, never judged. Hosted runners vary 10-20% run to run, which is
why the thresholds sit where they do and why a single run never decides. A
p90 over fewer than 10 runs is marked unreliable.

    build-metrics-report.py [--days 7 | --runs-file runs.json]
                            [--baseline FILE] [--enforce]
                            [--json OUT] [--write-baseline OUT]

--runs-file reads pre-fetched data ({"runs": [run + "jobs": [...]]}) instead
of the API; the self-test (test-build-metrics.sh) uses it.
"""

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone

REPO_DEFAULT = "artifact-keeper/artifact-keeper"
WARN, FAIL = 1.10, 1.25
UNIT_PREFIX = "🧪 Unit Tests ("
STEP_BUILD = "Build instrumented test binaries"
STEP_TEST = "Run unit tests"
CHECK_RUST = "🦀 Check Rust"
STEP_CLIPPY = "Run Clippy"
STEP_PROFILING = "Check profiling feature"  # its own step before #6737


def ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


def secs(a, b):
    a, b = ts(a), ts(b)
    return (b - a).total_seconds() if a and b else None


def gh_json(path):
    # Retry with back-off: a long window is hundreds of requests, and the API
    # answers some of them with a 502 or a rate-limit 403/429.
    for attempt in range(5):
        out = subprocess.run(["gh", "api", "--paginate", path], capture_output=True, text=True)
        if out.returncode == 0:
            break
        time.sleep(min(60, 5 * 2 ** attempt))
    else:
        raise SystemExit(f"gh api {path}: {out.stderr.strip()}")
    # --paginate concatenates JSON documents; read them one by one.
    dec, docs, i, text = json.JSONDecoder(), [], 0, out.stdout
    while i < len(text):
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            break
        doc, i = dec.raw_decode(text, i)
        docs.append(doc)
    return docs


def fetch(repo, days):
    since = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")
    runs = []
    for page in gh_json(f"repos/{repo}/actions/workflows/ci.yml/runs"
                        f"?status=completed&per_page=100&created=%3E%3D{since}"):
        runs.extend(page.get("workflow_runs", []))
    for r in runs:
        r["jobs"] = [j for page in gh_json(f"repos/{repo}/actions/runs/{r['id']}/jobs?per_page=100")
                     for j in page.get("jobs", [])]
    return runs


def classify(run):
    ev = run.get("event")
    if ev == "push":
        return "main" if run.get("head_branch") == "main" else "push-other"
    if ev == "merge_group":
        return "merge-queue"
    if ev == "pull_request":
        head = (run.get("head_repository") or {}).get("full_name")
        base = (run.get("repository") or {}).get("full_name")
        return "pr-fork" if head and base and head != base else "pr"
    return ev or "unknown"


def measure(run):
    """{metric: value} for one run, plus 'last_rust_job' (the unit leg or Check
    Rust that ended last)."""
    m = {}
    if run.get("conclusion", "success") not in ("success", "failure"):
        return m
    jobs = [j for j in run.get("jobs", []) if j.get("started_at") and j.get("completed_at")
            and j.get("conclusion") in ("success", "failure")]
    if not jobs:
        return m
    # A re-run keeps the first attempt's passed jobs, so its span is not a
    # wall time; its per-job and per-step numbers still are.
    first_attempt = (run.get("run_attempt") or 1) == 1
    if first_attempt and run.get("conclusion", "success") == "success":
        start = min(ts(j["started_at"]) for j in jobs)
        end = max(ts(j["completed_at"]) for j in jobs)
        m["wall"] = round((end - start).total_seconds() / 60, 1)
    racers = {}
    for j in jobs:
        name = j["name"]
        if name.startswith(UNIT_PREFIX) and name.endswith(")"):
            leg = name[len(UNIT_PREFIX):-1]
        elif name == CHECK_RUST:
            leg = "check-rust"
        else:
            continue
        racers[leg] = ts(j["completed_at"])
        if j.get("conclusion") == "success":
            m[f"{leg}.job"] = secs(j["started_at"], j["completed_at"])
        for st in j.get("steps", []):
            d = secs(st.get("started_at"), st.get("completed_at"))
            if d is None or st.get("conclusion") != "success":
                continue
            if st["name"] == STEP_BUILD:
                m[f"{leg}.build"] = d
            elif st["name"] == STEP_TEST:
                m[f"{leg}.test"] = d
            elif st["name"] in (STEP_CLIPPY, STEP_PROFILING):
                m[f"{leg}.clippy"] = m.get(f"{leg}.clippy", 0) + d
    if racers and first_attempt:
        m["last_rust_job"] = max(racers, key=racers.get)
    if not any(k.endswith(".build") for k in m):
        # The unit legs did not run (docs-only, a skipped tree): its span is
        # not a build's wall time.
        m.pop("wall", None)
        m.pop("last_rust_job", None)
    return m


def pct(values, p):
    v = sorted(values)
    if not v:
        return None
    k = (len(v) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(v) - 1)
    return round(v[lo] + (v[hi] - v[lo]) * (k - lo), 1)


def summarise(runs):
    """{class: {"n": runs, "metrics": {metric: {n, p50, p90}}, "last_rust_job": {leg: n}}}"""
    out = {}
    for r in runs:
        cls = classify(r)
        m = measure(r)
        if not m:
            continue
        c = out.setdefault(cls, {"n": 0, "values": {}, "last_rust_job": {}, "conclusions": {}})
        c["n"] += 1
        con = r.get("conclusion", "success")
        c["conclusions"][con] = c["conclusions"].get(con, 0) + 1
        for k, v in m.items():
            if k == "last_rust_job":
                c["last_rust_job"][v] = c["last_rust_job"].get(v, 0) + 1
            elif v is not None:
                c["values"].setdefault(k, []).append(v)
    for c in out.values():
        vals = c.pop("values")
        c["metrics"] = {k: {"n": len(v), "p50": pct(v, 0.5), "p90": pct(v, 0.9)}
                        for k, v in sorted(vals.items())}
    return out


def compare(current, baseline, min_samples):
    """[(level, class, metric, now, base, ratio)] for every judged metric."""
    verdicts = []
    for cls, c in current.items():
        b = baseline.get(cls)
        if not b:
            continue
        for k, s in c["metrics"].items():
            bs = b["metrics"].get(k)
            if not bs or s["n"] < min_samples or bs["n"] < min_samples or not bs["p50"]:
                continue
            ratio = s["p50"] / bs["p50"]
            level = "fail" if ratio >= FAIL else "warn" if ratio >= WARN else "ok"
            verdicts.append((level, cls, k, s["p50"], bs["p50"], round(ratio, 2)))
    return verdicts


def markdown(summary, verdicts, title):
    lines = [f"## {title}", ""]
    for cls in sorted(summary):
        c = summary[cls]
        crit = ", ".join(f"{k} {v}" for k, v in sorted(c["last_rust_job"].items(),
                                                        key=lambda x: -x[1]))
        cons = ", ".join(f"{k} {v}" for k, v in sorted(c.get("conclusions", {}).items()))
        lines += [f"### {cls}: {c['n']} runs ({cons})", "", f"Rust job (unit leg or Check Rust) that finished last: {crit or 'n/a'}", "",
                  "| metric | n | p50 | p90 |", "|---|---|---|---|"]
        for k, s in c["metrics"].items():
            unit = " min" if k == "wall" else " s"
            p90 = f"{s['p90']}{unit}" + (" (n<10, unreliable)" if s["n"] < 10 else "")
            lines.append(f"| {k} | {s['n']} | {s['p50']}{unit} | {p90} |")
        lines.append("")
    flagged = [v for v in verdicts if v[0] != "ok"]
    if verdicts:
        lines += [f"### Against the baseline (warn at {WARN}x, fail at {FAIL}x of the p50)", ""]
        if not flagged:
            lines.append(f"All {len(verdicts)} judged metrics are within {WARN}x of the baseline.")
        else:
            lines += ["| | class | metric | p50 now | p50 baseline | ratio |", "|---|---|---|---|---|---|"]
            for lv, cls, k, now, base, ratio in flagged:
                lines.append(f"| {lv.upper()} | {cls} | {k} | {now} | {base} | {ratio}x |")
        lines.append("")
    return "\n".join(lines)


def main(argv):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", REPO_DEFAULT))
    p.add_argument("--days", type=int, default=7)
    p.add_argument("--runs-file")
    p.add_argument("--save-runs", help="write the fetched runs here (for --runs-file)")
    p.add_argument("--baseline")
    p.add_argument("--enforce", action="store_true", help="exit 1 on a 1.25x regression")
    p.add_argument("--min-samples", type=int, default=5)
    p.add_argument("--json", dest="json_out")
    p.add_argument("--write-baseline")
    p.add_argument("--note", action="append", default=[],
                   help="a caveat recorded in the written baseline (repeatable)")
    p.add_argument("--exclude-branch", action="append", default=[],
                   help="leave out runs of this head branch (repeatable)")
    p.add_argument("--title", default="Build and test times")
    args = p.parse_args(argv)

    if args.runs_file:
        with open(args.runs_file, encoding="utf-8") as fh:
            runs = json.load(fh)["runs"]
    else:
        runs = fetch(args.repo, args.days)
        if args.save_runs:
            with open(args.save_runs, "w", encoding="utf-8") as fh:
                json.dump({"runs": runs}, fh)
    runs = [r for r in runs if r.get("head_branch") not in args.exclude_branch]
    summary = summarise(runs)
    verdicts = []
    if args.baseline:
        with open(args.baseline, encoding="utf-8") as fh:
            verdicts = compare(summary, json.load(fh)["classes"], args.min_samples)
    print(markdown(summary, verdicts, args.title))
    doc = {"generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "runs": len(runs), "classes": summary,
           "verdicts": [dict(zip(("level", "class", "metric", "p50", "baseline_p50", "ratio"), v))
                        for v in verdicts]}
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=1)
    if args.write_baseline:
        with open(args.write_baseline, "w", encoding="utf-8") as fh:
            json.dump({"generated": doc["generated"], "runs": doc["runs"], "notes": args.note,
                       "classes": summary}, fh, indent=1)
            fh.write("\n")
    for lv, cls, k, now, base, ratio in verdicts:
        if lv != "ok":
            kind = "error" if lv == "fail" else "warning"
            print(f"::{kind} title=Build time regression ({cls} {k})::p50 {now} vs baseline "
                  f"{base}: {ratio}x (warn {WARN}x, fail {FAIL}x)", file=sys.stderr)
    if args.enforce and any(v[0] == "fail" for v in verdicts):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
