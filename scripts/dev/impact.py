#!/usr/bin/env python3
"""Replay git history against a proposed crate layout (#6736, gate G1).

For each of the last N first-parent commits that touch the backend, this
asks: had the backend been split into the given crates, how much would that
commit have rebuilt? Two numbers per commit, in source bytes at --rev (a proxy
for compile time; no builds run):

  rebuild      the crates the commit touched plus everything that depends on
               them (cargo has no early cutoff: a private fn-body edit
               rebuilds every dependent).
  test build   the test harnesses that must rebuild: a crate's harness
               rebuilds when the crate, any crate it depends on, or any crate
               its tests depend on (dev-dependencies, transitively) changed.
               This is what the local loop and the unit legs pay for.

Gate G1 (decision record rev. 2): proceed past leaf crates only if the
median test-build closure is at most 50% AND at least 35% of commits are at
25% or less.

    scripts/dev/impact.py [--commits 300] [--layout NAME ...] [--json OUT]

Layouts (all path-anchored, no file moves):

  today         one crate.
  leaves        ak-core, ak-formats, ak-storage, ak-migrations, ak-proto under
                the rest of the backend: the cut this PR can make anyway.
  siblings-v1   leaves, ak-api-core, four service crates and six handler
                crates as siblings, an app crate on top. Tests as they are
                today: test_db_helpers builds a real AppState with every
                concrete service, so every test harness dev-depends on all
                service crates and on ak-api-core.
  siblings-v2   the same crates, with a DB-only testkit below the services
                and handler tests depending only on their own family's
                service crate (fakes for the rest).
  siblings-v3   v2 plus the seam prep of decision item 11: test_db_helpers
                is a dev-only testkit crate (on api-core), proxy_helpers.rs
                is a crate of its own used by the handler families,
                migrations are loaded by the tests at run time (not a
                compile-time dependency of any harness). The best case the
                record's plan could reach.

Result at origin/main ffe770a1, 300 and 400 commits (2026-12-03): G1 fails
in every sibling variant. Test-build medians 91.5% (v1), 91.5% (v2), 49.9%
(v3), with 10-21% of commits at 25% or less; the rebuild median falls to
38-43%, but the harnesses (dev-dependencies) do not follow. leaves: 91.4%.
So #6743 cuts no crates (scope vote): leaf crates are #6762, inversion and
siblings #6761, with siblings v3 as the bar to beat.

Files outside backend/ never rebuild anything; Cargo.lock, any Cargo.toml,
build.rs, .sqlx and the toolchain rebuild everything.
"""

import argparse
import collections
import json
import os
import re
import statistics
import subprocess
import sys

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
FULL = "<full>"

SEC = re.compile(r"^(scan|scanner|sbom|grype|image_scanner|incus_scanner|openscap|trivy|quarantine"
                 r"|vuln_db|finding_|open_findings|advisory_|dependency_track|cpe_|package_analysis"
                 r"|pypi_analysis|model_file_scanner|quality_check|metadata_checker|helm_lint"
                 r"|proxy_scan|policy_service|environment_sbom|spdx)")
PROXY = re.compile(r"^(proxy_|upstream_|age_gate|curation|conda_warm|npm_.*cache|egress_proxy|ssrf"
                   r"|aws_upstream|virtual_member|repo_metadata_revision|http_client|env_proxy_guard"
                   r"|cache_|source_registry)")
IDENT = re.compile(r"^(auth|ldap|oidc|permission|totp|audit|saml|token_|password_|service_account"
                   r"|iam_|ci_oidc|device_|guest_access|encryption|webhook_secret|signing)")
SVCS = ["svc-security", "svc-proxy", "svc-identity", "svc-ops"]
H_FAM = [
    (re.compile(r"^(pypi|conda)"), "h-python", "svc-proxy"),
    (re.compile(r"^oci_"), "h-oci", "svc-proxy"),
    (re.compile(r"^(npm|maven)"), "h-jsjvm", "svc-proxy"),
    (re.compile(r"^(debian|rpm|alpine)"), "h-linuxpkg", "svc-proxy"),
    (re.compile(r"^(admin|security|mcp|repositories)"), "h-admin", "svc-ops"),
]
HANDLERS = [f for _, f, _ in H_FAM] + ["h-misc"]
H_OWN_SVC = {f: s for _, f, s in H_FAM} | {"h-misc": "svc-ops"}
H_CORE = {"mod.rs", "proxy_helpers.rs", "test_db_helpers.rs", "error_helpers.rs",
          "cache_headers.rs", "publish_quota.rs"}
LEAVES = ["ak-core", "ak-formats", "ak-storage", "ak-migrations", "ak-proto"]


def git(*a):
    return subprocess.run(["git", "-C", REPO, *a], check=True, capture_output=True,
                          text=True).stdout


def full_trigger(p):
    return (p in ("Cargo.lock", "Cargo.toml", "rust-toolchain.toml") or p.endswith("Cargo.toml")
            or p == "backend/build.rs" or p.startswith(".sqlx/"))


def svc_crate(name):
    if SEC.match(name):
        return "svc-security"
    if PROXY.match(name):
        return "svc-proxy"
    if IDENT.match(name):
        return "svc-identity"
    return "svc-ops"


def fine_crate(p):
    """The finest layout: which crate a backend file belongs to, or None."""
    if full_trigger(p):
        return FULL
    if p.startswith("backend/migrations/"):
        return "ak-migrations"
    if p.startswith("backend/proto/"):
        return "ak-proto"
    if p.startswith("backend/tests/"):
        return "itests"
    if not p.startswith("backend/src/"):
        return None
    r = p[len("backend/src/"):]
    top = r.split("/")[0]
    if top.startswith("migration_") or top == "db.rs":
        return "ak-migrations"
    if top in ("error.rs", "config.rs", "util", "macros.rs", "telemetry.rs", "telemetry",
               "build_info.rs", "testing.rs", "testing", "crypto", "fips.rs"):
        return "ak-core"
    if top == "models":
        return "ak-core"
    if top == "storage":
        return "ak-storage"
    if top == "formats":
        return "ak-formats"
    if top == "services":
        name = r.split("/")[1]
        return "svc-ops" if name == "mod.rs" else svc_crate(name)
    if top == "wit":
        return "svc-ops"
    if r.startswith("api/handlers/"):
        h = r.split("/")[2]
        if h in H_CORE:
            return "api-core"
        for rx, fam, _ in H_FAM:
            if rx.match(h):
                return fam
        return "h-misc"
    if top == "api":
        if r in ("api/routes.rs", "api/openapi.rs", "api/serve.rs"):
            return "app"
        return "api-core"
    if top in ("main.rs", "bin", "windows_service.rs"):
        return "bin"
    return "app"   # lib.rs, grpc, cli, ci_test_surface


def layouts():
    """{name: (map file->crate, deps {crate: [normal deps]}, devdeps {crate: [dev deps]})}"""
    out = {}

    def today_map(p):
        c = fine_crate(p)
        if c in (None, FULL, "itests"):
            return c
        return "backend"
    out["today"] = (today_map, {"backend": [], "itests": ["backend"]}, {})

    def leaves_map(p):
        c = fine_crate(p)
        if c in (None, FULL, "itests") or c in LEAVES:
            return c
        return "backend"
    deps = {"ak-core": [], "ak-proto": [], "ak-formats": ["ak-core"], "ak-storage": ["ak-core"],
            "ak-migrations": ["ak-core"],
            "backend": LEAVES[:], "itests": ["backend"]}
    out["leaves"] = (leaves_map, deps, {})

    deps = {"ak-core": [], "ak-proto": [], "ak-formats": ["ak-core"], "ak-storage": ["ak-core"],
            "ak-migrations": ["ak-core"],
            "api-core": ["ak-core", "ak-storage", "ak-formats", "ak-proto"],
            **{s: ["ak-core", "ak-storage", "ak-formats", "api-core"] for s in SVCS},
            **{h: ["api-core"] for h in HANDLERS},
            "app": ["api-core", "ak-migrations"] + SVCS + HANDLERS,
            "bin": ["app"], "itests": ["app"]}
    # v1: every harness builds a real AppState with every concrete service.
    dev_v1 = {c: SVCS + ["api-core", "ak-migrations"] for c in SVCS + HANDLERS + ["api-core"]}
    out["siblings-v1"] = (fine_crate, deps, dev_v1)
    # v2: a DB-only testkit (ak-migrations + api-core types) for everyone, and
    # handler tests depend on their own family's service crate only.
    dev_v2 = {**{s: ["ak-migrations"] for s in SVCS},
              **{h: ["ak-migrations", H_OWN_SVC[h]] for h in HANDLERS},
              "api-core": ["ak-migrations"]}
    out["siblings-v2"] = (fine_crate, deps, dev_v2)

    def v3_map(p):
        if p == "backend/src/api/handlers/test_db_helpers.rs":
            return "testkit"
        if p == "backend/src/api/handlers/proxy_helpers.rs":
            return "proxy-glue"
        return fine_crate(p)
    deps3 = {**deps, "proxy-glue": ["api-core"], "testkit": ["api-core"],
             **{h: ["api-core", "proxy-glue"] for h in HANDLERS}}
    deps3["app"] = deps["app"] + ["proxy-glue"]
    dev_v3 = {**{s: ["testkit"] for s in SVCS},
              **{h: ["testkit", H_OWN_SVC[h]] for h in HANDLERS},
              "api-core": [], "proxy-glue": ["testkit"]}
    out["siblings-v3"] = (v3_map, deps3, dev_v3)
    return out


def transitive(c, deps, seen=None):
    seen = set() if seen is None else seen
    for d in deps.get(c, []):
        if d not in seen:
            seen.add(d)
            transitive(d, deps, seen)
    return seen


def weights(cmap, rev):
    TESTRX = re.compile(r"#\[(tokio::)?test\b")
    size, tests = collections.Counter(), collections.Counter()
    for line in git("ls-tree", "-r", "-l", rev, "backend/src", "backend/tests",
                    "backend/migrations", "backend/proto").splitlines():
        meta, path = line.split("\t", 1)
        c = cmap(path)
        if c in (None, FULL):
            continue
        size[c] += int(meta.split()[3])
        if path.endswith(".rs"):
            blob = subprocess.run(["git", "-C", REPO, "show", f"{rev}:{path}"],
                                  capture_output=True, text=True, errors="ignore").stdout
            tests[c] += len(TESTRX.findall(blob))
    return size, tests


def pct(vals, q):
    v = sorted(vals)
    k = (len(v) - 1) * q
    f = int(k)
    c = min(f + 1, len(v) - 1)
    return v[f] + (v[c] - v[f]) * (k - f)


def replay(name, cmap, deps, devdeps, commits, rev):
    size, tests = weights(cmap, rev)
    crates = [c for c in size]
    total = sum(size.values())
    # Each crate with tests has a harness; its cost is the crate's bytes.
    harness = {c: size[c] for c in crates if tests[c]}
    htotal = sum(harness.values())
    # What a crate's harness needs: itself, its deps, its dev-deps and theirs.
    needs = {}
    for c in harness:
        n = {c} | transitive(c, deps)
        for d in devdeps.get(c, []):
            n |= {d} | transitive(d, deps)
        needs[c] = n
    rows = []
    for sha, files in commits:
        touched, full = set(), False
        for f in files:
            c = cmap(f)
            if c == FULL:
                full = True
            elif c is not None:
                touched.add(c)
        if full:
            rb, tb = 100.0, 100.0
        else:
            dirty = set()
            for c in crates:
                if ({c} | transitive(c, deps)) & touched:
                    dirty.add(c)
            rb = 100.0 * sum(size[c] for c in dirty) / total
            tb = 100.0 * sum(harness[c] for c in harness if needs[c] & touched) / htotal
        rows.append((sha, rb, tb))
    reb = [r[1] for r in rows]
    tst = [r[2] for r in rows]
    res = {
        "layout": name, "commits": len(rows),
        "crates": {c: {"bytes": size[c], "tests": tests[c]} for c in sorted(crates)},
        "rebuild": {"median": round(pct(reb, .5), 1), "p25": round(pct(reb, .25), 1),
                    "share_le_25": round(100 * sum(v <= 25 for v in reb) / len(reb), 1),
                    "share_full": round(100 * sum(v >= 99.9 for v in reb) / len(reb), 1)},
        "test_build": {"median": round(pct(tst, .5), 1), "p25": round(pct(tst, .25), 1),
                       "share_le_25": round(100 * sum(v <= 25 for v in tst) / len(tst), 1),
                       "share_full": round(100 * sum(v >= 99.9 for v in tst) / len(tst), 1)},
    }
    tb = res["test_build"]
    res["g1"] = {"median_le_50": tb["median"] <= 50, "share_le_25_ge_35": tb["share_le_25"] >= 35}
    res["g1"]["pass"] = all(res["g1"].values())
    return res


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--commits", type=int, default=300)
    ap.add_argument("--rev", default="HEAD")
    ap.add_argument("--layout", action="append", choices=list(layouts()))
    ap.add_argument("--json")
    a = ap.parse_args(argv)
    log = git("log", "--first-parent", f"-{a.commits}", "--name-only", "--pretty=format:@%H",
              a.rev, "--", "backend/", "Cargo.toml", "Cargo.lock", ".sqlx", "rust-toolchain.toml")
    commits = []
    for blk in log.split("@")[1:]:
        lines = [x for x in blk.strip().splitlines() if x]
        commits.append((lines[0], lines[1:]))
    results = []
    for name, (cmap, deps, devdeps) in layouts().items():
        if a.layout and name not in a.layout:
            continue
        r = replay(name, cmap, deps, devdeps, commits, a.rev)
        results.append(r)
        rb, tb = r["rebuild"], r["test_build"]
        print(f"{name:12s} {r['commits']} commits  rebuild median {rb['median']:5.1f}% "
              f"(<=25%: {rb['share_le_25']:4.1f}% of commits, full: {rb['share_full']:4.1f}%)  "
              f"test build median {tb['median']:5.1f}% (<=25%: {tb['share_le_25']:4.1f}%, "
              f"full: {tb['share_full']:4.1f}%)  G1 {'PASS' if r['g1']['pass'] else 'fail'}")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump({"rev": git("rev-parse", a.rev).strip(), "results": results}, fh, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
