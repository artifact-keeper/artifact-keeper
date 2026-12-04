#!/usr/bin/env python3
"""Per-leg build and test metrics for CI (#6739).

Every Rust leg in ci.yml appends one JSON line per measured step to a file:
memory-cap.sh writes the capped compile steps (wall time, memory.peak,
memory.swap.peak of the step's own cgroup), and `time` wraps uncapped steps
such as the test run. `emit` then folds the lines into one JSON document per
leg, adds the job cgroup's memory.peak / memory.swap.peak and the run's
identity (event, fork or not), and prints a one-line summary. ci.yml uploads
it as a `build-metrics-<leg>` artifact; build-metrics-report.py and anyone
comparing runs read those.

memory.peak, not VmHWM: the sccache wrapper on the self-hosted pool hides
child rustc RSS from a process-tree sampler, a cgroup sees it all.

    leg-metrics.py time <file> <name> -- <command> [args...]
    leg-metrics.py emit <file> <leg> <out.json>

Neither ever fails a job on its own account: `time` exits with the
command's status, `emit` with 0.
"""

import json
import os
import subprocess
import sys
import time


def cmd_time(path, name, argv):
    start = time.monotonic()
    status = subprocess.call(argv)
    wall = round(time.monotonic() - start)
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"name": name, "wall_s": wall, "status": status}) + "\n")
    except OSError as e:
        print(f"leg-metrics: cannot record {name}: {e}", file=sys.stderr)
    return status


def job_cgroup():
    """(memory.peak, memory.swap.peak) of this job's cgroup, None if unreadable."""
    root = os.environ.get("LEG_METRICS_CGROUP")
    if not root:
        try:
            with open("/proc/self/cgroup", encoding="utf-8") as fh:
                rel = next((l.split("::", 1)[1].strip() for l in fh if l.startswith("0::")), None)
        except OSError:
            rel = None
        root = f"/sys/fs/cgroup{rel}" if rel else None
    out = []
    for f in ("memory.peak", "memory.swap.peak"):
        try:
            with open(os.path.join(root, f), encoding="utf-8") as fh:
                out.append(int(fh.read().strip()))
        except (OSError, ValueError, TypeError):
            out.append(None)
    return tuple(out)


def cmd_emit(path, leg, out):
    steps = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        steps.append(json.loads(line))
                    except ValueError:
                        print(f"leg-metrics: skipping a bad line: {line!r}", file=sys.stderr)
    except OSError:
        pass
    env = os.environ.get
    event = {}
    try:
        with open(env("GITHUB_EVENT_PATH", ""), encoding="utf-8") as fh:
            event = json.load(fh)
    except (OSError, ValueError):
        pass
    pr = event.get("pull_request") or {}
    head_repo = ((pr.get("head") or {}).get("repo") or {}).get("full_name")
    peak, swap = job_cgroup()
    doc = {
        "schema": 1,
        "leg": leg,
        "repository": env("GITHUB_REPOSITORY"),
        "run_id": env("GITHUB_RUN_ID"),
        "run_attempt": env("GITHUB_RUN_ATTEMPT"),
        "sha": env("GITHUB_SHA"),
        "event": env("GITHUB_EVENT_NAME"),
        "ref": env("GITHUB_REF"),
        "fork": bool(head_repo) and head_repo != env("GITHUB_REPOSITORY"),
        "runner": {"os": env("RUNNER_OS"), "arch": env("RUNNER_ARCH"),
                   "name": env("RUNNER_NAME"), "cpus": os.cpu_count()},
        "job": {"memory_peak": peak, "memory_swap_peak": swap},
        "steps": steps,
    }
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1)
        fh.write("\n")

    def gib(b):
        return "n/a" if b is None else f"{b / 1073741824:.2f} GiB"
    parts = [f"{s.get('name')} {s.get('wall_s')} s"
             + (f" (peak {gib(s['memory_peak'])}, swap {gib(s.get('memory_swap_peak'))})"
                if s.get("memory_peak") is not None else "")
             for s in steps]
    print(f"build metrics ({leg}): " + "; ".join(parts + [f"job peak {gib(peak)}, swap {gib(swap)}"]))
    return 0


def main(argv):
    if len(argv) >= 5 and argv[1] == "time" and argv[4] == "--" and len(argv) > 5:
        return cmd_time(argv[2], argv[3], argv[5:])
    if len(argv) == 5 and argv[1] == "emit":
        return cmd_emit(argv[2], argv[3], argv[4])
    print(__doc__.split("\n\n")[-2], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
