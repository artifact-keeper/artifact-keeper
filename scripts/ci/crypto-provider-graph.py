#!/usr/bin/env python3
"""Crypto provider dependency-graph parity gate (#6729, epic #6728).

WHY
---
Which TLS/crypto provider a process ends up using is decided as much by the
resolved dependency graph as by our own code: rustls picks a process default
from whichever provider features are compiled in, reqwest falls back to
aws-lc-rs when nothing is installed, and sqlx builds its own provider and
prefers ring whenever any ring feature is on. A routine dependency bump can
therefore add or drop a provider, or flip rustls's `prefer-post-quantum`, with
no change to a single line of Artifact Keeper code. The FIPS/PQC rollout
(A1..D in the decision record on #6728) is measured against this graph, so an
unreviewed change to it must fail CI instead of landing silently.

WHAT IT RECORDS
---------------
For every provider crate in PROVIDERS, over the whole workspace with normal
and dev edges on every target (`cargo tree --workspace -e normal,dev
--target all -i <crate>`):

  * whether it is in the graph at all, and how many versions of it resolve;
  * the crates that depend on it DIRECTLY (`--depth 1`), by NAME. Versions
    are left out so a routine patch bump is not a diff, and the transitive
    path up to a workspace member is left out so adding an unrelated crate
    that happens to use reqwest is not one either: a new crate that links a
    provider itself shows up here, and a new crate that switches one on
    through reqwest or rustls shows up in the feature sets below.

For every crate in FEATURE_CRATES, the enabled features that decide the
provider or the key-exchange groups (FEATURE_FILTER), e.g. rustls `ring`,
`aws_lc_rs`, `prefer-post-quantum`, `fips`.

USAGE
-----
    crypto-provider-graph.py check   [--baseline FILE]   compare, fail on diff
    crypto-provider-graph.py update  [--baseline FILE]   rewrite the baseline
    crypto-provider-graph.py print                       print the current graph
    crypto-provider-graph.py normalize-tree < cargo-tree-output   (tests)

The baseline (scripts/ci/crypto-provider-graph.baseline) IS the allowlist: a
PR that changes the graph on purpose runs `update` and commits the new
baseline, so the reviewed diff of that file is the record of what moved.
"""

import argparse
import difflib
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_BASELINE = os.path.join(REPO, "scripts", "ci", "crypto-provider-graph.baseline")

# The crypto backends the issue names, plus the FIPS module and the OpenSSL
# glue that native-tls uses on Linux.
PROVIDERS = [
    "ring",
    "aws-lc-rs",
    "aws-lc-sys",
    "aws-lc-fips-sys",
    "openssl-sys",
    "openssl",
    "native-tls",
]

# Crates whose enabled features choose a provider or the offered groups.
FEATURE_CRATES = [
    "rustls",
    "tokio-rustls",
    "hyper-rustls",
    "aws-lc-rs",
    "sqlx-core",
    "reqwest",
    "redis",
]
FEATURE_FILTER = re.compile(
    r"(tls|rustls|ring|aws|lc|fips|native|openssl|ssl|quantum|webpki|crypto|provider)",
    re.IGNORECASE,
)

TREE_ARGS = ["--workspace", "--locked", "--target", "all", "-e", "normal,dev"]

# `{p}` renders as `name vX.Y.Z` plus ` (path)` for a path dependency and
# ` (*)` for a subtree already printed.
PKG_LINE = re.compile(r"^(?P<name>[A-Za-z0-9_.-]+) v\S+")


class CargoError(RuntimeError):
    pass


def run_cargo(args):
    proc = subprocess.run(
        ["cargo", "tree", *TREE_ARGS, *args],
        cwd=REPO,
        capture_output=True,
        text=True,
    )
    return proc.returncode, proc.stdout, proc.stderr


def normalize_tree(text):
    """Crate names in a `cargo tree --prefix none -f '{p}'` listing, sorted
    and de-duplicated. Section labels such as `[dev-dependencies]` and blank
    lines are dropped."""
    names = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("["):
            continue
        m = PKG_LINE.match(line)
        if m:
            names.add(m.group("name"))
    return sorted(names)


AMBIGUOUS = re.compile(r"^\s+(?P<spec>[A-Za-z0-9_.-]+@\S+)\s*$", re.MULTILINE)
NOT_FOUND = re.compile(r"did not match any packages|nothing to print")


def versions_of(crate):
    """Package specs for `crate` in the graph: [] when absent, [crate] when
    one version resolves, one `crate@x.y.z` per version otherwise."""
    rc, out, err = run_cargo(["-i", crate, "--depth", "0", "--prefix", "none", "-f", "{p}"])
    if rc == 0:
        # A spec that matches nothing on the selected edges prints only a
        # "nothing to print" warning and still exits 0.
        return [crate] if normalize_tree(out) else []
    if NOT_FOUND.search(err):
        return []
    specs = AMBIGUOUS.findall(err)
    if "ambiguous" in err and specs:
        return sorted(set(specs))
    raise CargoError(f"cargo tree -i {crate} failed:\n{err}")


def inverse_dependents(spec):
    rc, out, err = run_cargo(["-i", spec, "--depth", "1", "--prefix", "none", "-f", "{p}"])
    if rc != 0:
        raise CargoError(f"cargo tree -i {spec} failed:\n{err}")
    return normalize_tree(out)


def enabled_features(spec):
    rc, out, err = run_cargo(["-i", spec, "--depth", "0", "--prefix", "none", "-f", "{f}"])
    if rc != 0:
        raise CargoError(f"cargo tree -i {spec} -f {{f}} failed:\n{err}")
    feats = set()
    for line in out.splitlines():
        for f in line.strip().split(","):
            f = f.strip()
            if f and FEATURE_FILTER.search(f):
                feats.add(f)
    return sorted(feats)


def render(providers, features):
    """The baseline text. `providers`: {crate: (n_versions, [dependents])};
    `features`: {crate: (n_versions, [features])}."""
    out = [
        "# Generated by scripts/ci/crypto-provider-graph.py update. Do not edit by hand.",
        "# Reviewed diffs of this file are the allowlist for crypto provider changes (#6729).",
        f"# cargo tree {' '.join(TREE_ARGS)} -i <crate> --depth 1",
        "",
    ]
    for crate in PROVIDERS:
        n, deps = providers[crate]
        if n == 0:
            out.append(f"[provider {crate}] absent")
        else:
            out.append(f"[provider {crate}] versions={n}")
            out.extend(f"  {d}" for d in deps if d != crate)
        out.append("")
    for crate in FEATURE_CRATES:
        n, feats = features[crate]
        if n == 0:
            out.append(f"[features {crate}] absent")
        else:
            out.append(f"[features {crate}] versions={n}")
            out.extend(f"  {f}" for f in feats)
        out.append("")
    return "\n".join(out).rstrip("\n") + "\n"


def collect():
    providers = {}
    for crate in PROVIDERS:
        specs = versions_of(crate)
        deps = set()
        for spec in specs:
            deps.update(inverse_dependents(spec))
        providers[crate] = (len(specs), sorted(deps))
    features = {}
    for crate in FEATURE_CRATES:
        specs = versions_of(crate)
        feats = set()
        for spec in specs:
            feats.update(enabled_features(spec))
        features[crate] = (len(specs), sorted(feats))
    return render(providers, features)


def cmd_check(baseline):
    current = collect()
    try:
        with open(baseline, encoding="utf-8") as fh:
            expected = fh.read()
    except FileNotFoundError:
        print(f"::error::baseline {baseline} is missing; run `{sys.argv[0]} update`")
        return 1
    if current == expected:
        print(f"crypto provider graph matches {os.path.relpath(baseline, REPO)}")
        return 0
    diff = difflib.unified_diff(
        expected.splitlines(keepends=True),
        current.splitlines(keepends=True),
        fromfile="baseline",
        tofile="current",
    )
    sys.stdout.writelines(diff)
    print(
        "::error title=Crypto provider graph changed::The resolved TLS/crypto provider graph "
        "differs from scripts/ci/crypto-provider-graph.baseline (diff above). If the change "
        "is intended, run `python3 scripts/ci/crypto-provider-graph.py update`, commit the "
        "baseline and explain the change in the PR (#6729)."
    )
    return 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("command", choices=["check", "update", "print", "normalize-tree"])
    parser.add_argument("--baseline", default=DEFAULT_BASELINE)
    args = parser.parse_args(argv)
    try:
        if args.command == "normalize-tree":
            print("\n".join(normalize_tree(sys.stdin.read())))
            return 0
        if args.command == "print":
            sys.stdout.write(collect())
            return 0
        if args.command == "update":
            text = collect()
            with open(args.baseline, "w", encoding="utf-8") as fh:
                fh.write(text)
            print(f"wrote {os.path.relpath(args.baseline, REPO)}")
            return 0
        return cmd_check(args.baseline)
    except CargoError as exc:
        print(f"::error::{exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
