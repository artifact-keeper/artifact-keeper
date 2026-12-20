#!/usr/bin/env python3
"""Layering ratchet for backend/src: upward references can only go down (#6740).

The coarse crate split (#6741) puts backend/src's top-level modules into
layered crates, and a crate cannot use a crate above it. Today the lower
layers reference the upper ones in production code (services -> api most of
all), so no cut is mechanical. This counts those upward references per file,
compares them with scripts/ci/layering-baseline.json, and fails when any
file's count for any upward target grows, or a file without one gains one.
It also fails when a count falls below its entry (#6804): the change that
removes a reference lowers the entry with `write`, so a later change cannot
add it back up to the old number. Two pull requests that lower the same or
a neighbouring entry conflict on the baseline, or the merge queue's run of the second one
fails, and a rerun of `write` settles it.

Layers, lowest first (the coarse split's crates):

    core        config error util build_info telemetry macros crypto fips
                tls_provider
    migrations  db migration_compat migration_repair migration_safety
    domain      models services storage formats wit
    web         api grpc
    app         cli main bin windows_service testing ci_test_surface

A reference is a `crate::<module>` path in production code: test modules
(`#[cfg(test)] mod`, as scripts/ci/test-shards.py finds them, and the files
they live in), `#[cfg(test)]` items, comments and string literals do not
count. `use crate::{a::x, b::y}` counts once per group member. Not counted
(documented gaps): paths inside string literals that name Rust items (serde
`with = "crate::api::..."`), and `super::` paths that climb out of a
top-level module. A file under a top-level module that is in no layer fails
`check`: add it to LAYERS.

The baseline has two parts:

    files     {file: {target: count}}  what main has today
    pending   {"<pr>": {covers, added, expires, files}}  the exact per-file,
              per-target increases of open pull requests that predate the
              ratchet (#6743 decision), so they stay green without editing
              the baseline. A pending delta only ever applies to its own file
              and target, and it always counts: once a covered pull request
              merges, main itself carries the delta until `write` absorbs it
              into `files`, so dropping it on a date would turn main red for
              files nobody touched. `expires` is advisory: past it, and when a
              covered pull request has merged, `check` warns. `write` drops a
              pending delta once the main map has absorbed it; `pending` is
              otherwise frozen (no new, wider or longer entries).

    layering.py check            compare with the baseline (Check Rust,
                                 the pre-push hook, scripts/dev/t --check)
    layering.py report           upward references per layer pair
    layering.py raises <file>    compare the baseline with an older copy of
                                 it (the PR's base) and report raises
    layering.py write            rewrite `files` from the tree

`write` is never run to make an increase pass: move what the lower layer
needs down a layer, or pass it in (CLAUDE.md, "Layering ratchet"). It
refuses to write a count above what `check` allows (the baseline plus its
pending deltas), so on its own it only lowers entries, absorbs a merged
pending delta and drops entries the tree no longer has. Its uses: locking in
a removal (check fails until it runs), absorbing a merged pending delta
(check names the entry), and, with AK_LAYERING_ALLOW_RAISE=1, a rename or
split that does not raise the total.

Over-counting, which is conservative: `#[cfg(all(test, ..))]` and
`#![cfg(test)]` items are counted as production code.
"""

import datetime
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))

LAYERS = [
    # crypto, fips and tls_provider: added by open pull requests #5600, #5876
    # and #6755.
    ("core", ["config", "error", "util", "build_info", "telemetry", "macros", "crypto", "fips",
              "tls_provider"]),
    ("migrations", ["db", "migration_compat", "migration_repair", "migration_safety"]),
    ("domain", ["models", "services", "storage", "formats", "wit"]),
    ("web", ["api", "grpc"]),
    ("app", ["cli", "main", "bin", "windows_service", "testing", "ci_test_surface"]),
]
RANK = {m: i for i, (_name, mods) in enumerate(LAYERS) for m in mods}
LAYER = {m: name for name, mods in LAYERS for m in mods}
# Crate-root files: they declare the layers, they are not in one.
ROOTS = {"lib.rs"}


def load_shards():
    spec = importlib.util.spec_from_file_location(
        "test_shards", os.path.join(REPO, "scripts", "ci", "test-shards.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def top_module(rel):
    head = rel.split("/")[0]
    return head[:-3] if head.endswith(".rs") else head


def raw_start(text, i):
    """Whether the `r` at text[i] opens a raw string: `r"`, `r#"`, `br"`, not
    the tail of an identifier such as `for` or `ptr`."""
    def ident(k):
        return k >= 0 and (text[k].isalnum() or text[k] == "_")
    return not ident(i - 1) or (text[i - 1] == "b" and not ident(i - 2))


def strip(text):
    """Comments and string/char literals to blanks, keeping line numbers.

    A single linear pass (no regex): `//` and nested `/* */` comments, raw
    strings `r#"..."#` with any number of hashes, plain and byte strings with
    escapes, and char literals (`'a'`, `'\\n'`, `'\\u{..}'`) as opposed to
    lifetimes (`'a`), which are kept."""
    out = list(text)
    n = len(text)

    def blank(a, b):
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    i = 0
    while i < n:
        c = text[i]
        if c == "/" and text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif c == "/" and text.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif c == "r" and i + 1 < n and text[i + 1] in '#"' and raw_start(text, i):
            j = i + 1
            while j < n and text[j] == "#":
                j += 1
            if j < n and text[j] == '"':
                end = text.find('"' + "#" * (j - i - 1), j + 1)
                end = n if end < 0 else end + 1 + (j - i - 1)
                blank(i, end)
                i = end
            else:
                i += 1
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            blank(i, j + 1)
            i = j + 1
        elif c == "'":
            if i + 1 < n and text[i + 1] == "\\":
                j = text.find("'", i + 2)
                j = n if j < 0 else j
                blank(i, j + 1)
                i = j + 1
            elif i + 2 < n and text[i + 2] == "'":
                blank(i, i + 3)
                i += 3
            else:
                i += 1  # a lifetime
        else:
            i += 1
    return "".join(out)


OPEN, CLOSE = "([{", ")]}"
ITEM_START = re.compile(r"^(pub(\([^)]*\))?\s+)?(async\s+|unsafe\s+|const\s+|extern\s+\S+\s+)*"
                        r"(fn|impl|struct|enum|trait|mod|use|const|static|type|union|macro_rules!)\b")


def production_text(lines, mods):
    """`lines` (already stripped) with test modules and `#[cfg(test)]` items
    blanked. An item ends at its `;`, its balanced closing bracket, or a
    depth-0 `,` (a struct field, an enum variant, a match arm, an argument)."""
    out = list(lines)
    for m in mods:
        for n in range(m["start"], min(m["end"], len(out) - 1) + 1):
            out[n] = ""
    n = 0
    while n < len(out):
        stripped = out[n].strip()
        if not stripped.startswith("#[cfg(test)]"):
            n += 1
            continue
        rest = stripped[len("#[cfg(test)]"):].strip()
        out[n] = ""
        k = n if rest else n + 1
        if rest:
            out[n] = rest  # the item starts on the attribute's line
        # Skip further attributes to the item's first line. A declaration
        # (fn, impl, struct, ...) ends at `;` or its closing brace only: its
        # generics (`HashMap<K, V>`, `impl<A, B>`) hold depth-0 commas. A
        # field, variant, arm or argument also ends at a depth-0 `,`.
        first = k
        while first < len(out) and out[first].strip().startswith("#["):
            first += 1
        head = out[first].strip() if first < len(out) else ""
        decl = ITEM_START.match(head) is not None
        enders = ";" if decl else ";,"
        depth = 0
        while k < len(out):
            line = out[k]
            ended = False
            for c in line:
                if c in OPEN:
                    depth += 1
                elif c in CLOSE:
                    depth -= 1
                elif c in enders and depth <= 0:
                    ended = True
                    break
            out[k] = ""
            if ended or (depth <= 0 and line.rstrip().endswith("}")):
                break
            k += 1
        n = k + 1
    return "\n".join(out)


REF = re.compile(r"\bcrate::(\w+|\{)")


def group_heads(text, start):
    """Top-level first segments of the `{...}` group opening at text[start]."""
    depth, i, item, heads = 0, start, "", []
    while i < len(text):
        c = text[i]
        if c == "{":
            depth += 1
            if depth > 1:
                item += c
        elif c == "}":
            depth -= 1
            if depth == 0:
                heads.append(item)
                break
            item += c
        elif c == "," and depth == 1:
            heads.append(item)
            item = ""
        elif depth >= 1:
            item += c
        i += 1
    return [re.match(r"\s*(\w+)", h).group(1) for h in heads if re.match(r"\s*(\w+)", h)]


def references(text):
    """[(line number, target module)] for every crate:: reference."""
    refs = []
    for m in REF.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        if m.group(1) == "{":
            refs += [(line, h) for h in group_heads(text, m.start(1))]
        else:
            refs.append((line, m.group(1)))
    return refs


def scan(src):
    """({file: {target: [line, ...]}}, [files outside every layer])."""
    ts = load_shards()
    modules, _stray, per_file = ts.scan(src)
    test_files = {m["body_file"] for m in modules if m["body_file"]}
    found, unknown = {}, []
    for rel, (lines, mods) in sorted(per_file.items()):
        if rel in test_files or rel in ROOTS:
            continue
        here = top_module(rel)
        if here not in RANK:
            unknown.append(rel)
            continue
        text = production_text(strip("\n".join(lines)).split("\n"), mods)
        for line, target in references(text):
            if target in RANK and RANK[target] > RANK[here]:
                found.setdefault(rel, {}).setdefault(target, []).append(line)
    return found, unknown


def counts(found):
    return {f: {t: len(v) for t, v in sorted(d.items())} for f, d in sorted(found.items())}


def load_baseline(path):
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    doc.setdefault("files", {})
    doc.setdefault("pending", {})
    return doc


def today():
    env = os.environ.get("AK_LAYERING_TODAY")
    return datetime.date.fromisoformat(env) if env else datetime.date.today()


def pr_states(numbers, notes):
    """{number: 'OPEN' | 'CLOSED' | 'MERGED'} for the pull requests a pending
    entry covers, in one GraphQL request; {} when unknown (no gh, no token, not
    asked for, or an error). Callers treat unknown as "may have merged"."""
    if os.environ.get("AK_LAYERING_PR_STATES"):
        return {int(k): v for k, v in json.loads(os.environ["AK_LAYERING_PR_STATES"]).items()}
    # Network only where asked for (Check Rust sets it), never in a hook.
    if os.environ.get("AK_LAYERING_CHECK_PRS") != "1" or not numbers:
        return {}
    if not shutil.which("gh") or not (os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")):
        return {}
    owner, _, name = os.environ.get("GITHUB_REPOSITORY",
                                    "artifact-keeper/artifact-keeper").partition("/")
    fields = " ".join(f"p{int(n)}: pullRequest(number: {int(n)}) {{ state }}" for n in numbers)
    query = f'query {{ repository(owner: "{owner}", name: "{name}") {{ {fields} }} }}'
    try:
        out = subprocess.run(["gh", "api", "graphql", "-f", f"query={query}"],
                             capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        notes.append(f"::notice title=Layering ratchet::pull request states unknown: {e}")
        return {}
    if out.returncode != 0:
        first = (out.stderr.strip().splitlines() or ["gh failed"])[0]
        notes.append(f"::notice title=Layering ratchet::pull request states unknown: {first}")
        return {}
    repo = (json.loads(out.stdout).get("data") or {}).get("repository") or {}
    return {int(k[1:]): (v or {}).get("state") for k, v in repo.items() if v}


def allowance(doc, notes, now=None):
    """Baseline plus every pending delta, per file and target. A pending delta
    always counts (see the module docs); its state only produces warnings."""
    allow = {f: dict(d) for f, d in doc["files"].items()}
    covered = sorted({int(n) for pr, e in doc["pending"].items() for n in e.get("covers", [pr])})
    states = pr_states(covered, notes)
    for pr, entry in sorted(doc["pending"].items()):
        covers = [int(n) for n in entry.get("covers", [pr])]
        merged = [n for n in covers if states.get(n) == "MERGED"]
        expires = datetime.date.fromisoformat(entry["expires"])
        # Absorbing is only due once the tree carries the delta: a covered
        # PR can merge before (or without) the part an entry allows for.
        carried = now is None or any(
            now.get(f, {}).get(t, 0) > doc["files"].get(f, {}).get(t, 0)
            for f, d in entry["files"].items() for t in d)
        if merged and carried:
            notes.append(f"::warning title=Layering ratchet: absorb a merged pending delta::"
                         f"{', '.join(f'#{n}' for n in merged)} merged, so main now carries "
                         f"part of pending entry #{pr}. Run `python3 scripts/ci/layering.py "
                         f"write` in a pull request to absorb it into `files`. Do not delete "
                         f"the pending entry by hand.")
        elif expires < today():
            notes.append(f"::warning title=Layering ratchet: pending entry past its date::"
                         f"pending entry #{pr} passed {expires} (advisory; it still counts). "
                         f"Its pull requests should land or drop their upward references.")
        if states:
            print("layering: pending #{}: {}".format(
                pr, ", ".join(f"#{n} {states.get(n, 'unknown').lower()}" for n in covers)))
        for f, d in entry["files"].items():
            for t, c in d.items():
                allow.setdefault(f, {})[t] = allow.get(f, {}).get(t, 0) + c
    return allow


def cmd_check(src, baseline_path):
    found, unknown = scan(src)
    now = counts(found)
    doc = load_baseline(baseline_path)
    notes = []
    allow = allowance(doc, notes, now)
    pending_files = {f for e in doc["pending"].values() for f in e["files"]}
    problems = []
    for top in sorted({top_module(rel) for rel in unknown}):
        first = min(rel for rel in unknown if top_module(rel) == top)
        problems.append(f"::error file=backend/src/{first},title=Module outside every layer::"
                        f"top-level module `{top}` (backend/src/{first}) is in no layer of "
                        f"scripts/ci/layering.py, so its references are not checked. Add it to "
                        f"LAYERS.")
    for f, d in now.items():
        for t, c in d.items():
            b = allow.get(f, {}).get(t, 0)
            if c > b:
                here, there = LAYER[top_module(f)], LAYER[t]
                lines = ", ".join(str(n) for n in found[f][t])
                problems.append(
                    f"::error file=backend/src/{f},line={found[f][t][-1]},title=Upward reference "
                    f"({here} -> {there})::backend/src/{f} references crate::{t} {c} times in "
                    f"production code (lines {lines}); the baseline allows {b}. The {here} "
                    f"layer must not use the {there} layer (#6740). Move what it needs down a "
                    f"layer, or pass it in as an argument. Raising the baseline "
                    f"(layering.py write) is a reviewed exception, never the fix for an "
                    f"increase.")
    for f, d in doc["files"].items():
        if f in pending_files:
            continue
        for t, b in d.items():
            c = now.get(f, {}).get(t, 0)
            if c < b:
                problems.append(
                    f"::error file=backend/src/{f},title=Layering baseline not lowered::"
                    f"backend/src/{f} references crate::{t} {c} times in production code; "
                    f"the baseline still allows {b}. Lock the decrease in: run `python3 "
                    f"scripts/ci/layering.py write` and commit "
                    f"scripts/ci/layering-baseline.json.")
    for n in notes + problems:
        print(n)
    total = sum(sum(d.values()) for d in now.values())
    btotal = sum(sum(d.values()) for d in doc["files"].values())
    print(f"layering: {total} upward references in {len(now)} files (baseline {btotal}, "
          f"{len(doc['pending'])} pending entries)"
          + (f", {len(problems)} problem(s)" if problems else ""))
    return 1 if problems else 0


def cmd_raises(baseline_path, old_path):
    """Report every count the baseline raises relative to `old_path` (the PR's
    base), so a raise is visible to reviewers, not only in the JSON diff."""
    new = load_baseline(baseline_path)
    try:
        old = load_baseline(old_path)
    except (OSError, ValueError):
        print("layering: no base baseline to compare with")
        return 0
    rows = []
    for f, d in new["files"].items():
        for t, c in d.items():
            b = old["files"].get(f, {}).get(t, 0)
            if c > b:
                rows.append((f, t, b, c))
    for pr, entry in sorted(new["pending"].items()):
        before = old["pending"].get(pr)
        if before is None:
            rows.append(("(pending)", f"#{pr}", "absent", "new entry"))
            before = {"files": {}, "covers": [], "expires": ""}
        for f, d in entry["files"].items():
            for t, c in d.items():
                b = before["files"].get(f, {}).get(t, 0)
                if c > b:
                    rows.append((f, t, f"pending #{pr}: {b}", f"{c}"))
        if set(entry.get("covers", [])) - set(before.get("covers", [])) and before["covers"]:
            rows.append(("(pending)", f"#{pr} covers", str(before["covers"]),
                         str(entry.get("covers"))))
        if before["expires"] and entry["expires"] > before["expires"]:
            rows.append(("(pending)", f"#{pr} expires", before["expires"], entry["expires"]))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if not rows:
        print("layering: this change raises no baseline count")
        return 0
    def label(f, t):
        if f.startswith("("):
            return f"pending entry {t}"
        return f"backend/src/{f} -> crate::{t}"

    for f, t, b, c in rows:
        print(f"::warning file=scripts/ci/layering-baseline.json,title=Layering baseline "
              f"raised::{label(f, t)}: {b} -> {c}. A raise needs a reason in the pull "
              f"request and a code-owner review; `pending` is frozen apart from absorbing "
              f"merged deltas.")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("### Layering baseline raised\n\n| what | before | after |\n"
                     "|---|---|---|\n")
            for f, t, b, c in rows:
                fh.write(f"| {label(f, t)} | {b} | {c} |\n")
    return 0


def cmd_report(src):
    found, _unknown = scan(src)
    pairs = {}
    for f, d in counts(found).items():
        for t, c in d.items():
            key = (top_module(f), t)
            n, files = pairs.get(key, (0, 0))
            pairs[key] = (n + c, files + 1)
    for (a, b), (n, files) in sorted(pairs.items(), key=lambda x: -x[1][0]):
        print(f"{a:18s} ({LAYER[a]:10s}) -> {b:12s} ({LAYER[b]:5s})  {n:5d} refs  {files:4d} files")
    return 0


def cmd_write(src, baseline_path):
    found, _unknown = scan(src)
    now = counts(found)
    try:
        old = load_baseline(baseline_path)
    except (OSError, ValueError):
        old = {"files": {}, "pending": {}}
    allow = allowance(old, [])
    raised = [f"backend/src/{f} -> crate::{t}: {allow.get(f, {}).get(t, 0)} -> {c}"
              for f, d in now.items() for t, c in d.items() if c > allow.get(f, {}).get(t, 0)]
    if raised and os.environ.get("AK_LAYERING_ALLOW_RAISE") != "1":
        for r in raised:
            print(f"::error title=Layering baseline not written::{r}")
        print(f"layering: not written, {len(raised)} count(s) above what check allows. Move what "
              "the lower layer needs down a layer, or pass it in. A rename or split that does "
              "not raise the total sets AK_LAYERING_ALLOW_RAISE=1 and says why in the pull "
              "request.", file=sys.stderr)
        return 1
    pending = {}
    for pr, entry in old["pending"].items():
        kept = {}
        for f, d in entry["files"].items():
            for t, c in d.items():
                # Keep what the tree has not absorbed yet: all of it while the
                # count is at the old baseline, the remainder once it is part
                # way there, nothing once it is all there.
                rest = old["files"].get(f, {}).get(t, 0) + c - now.get(f, {}).get(t, 0)
                if rest > 0:
                    kept.setdefault(f, {})[t] = min(c, rest)
        if kept:
            pending[pr] = {**entry, "files": kept}
    with open(baseline_path, "w", encoding="utf-8") as fh:
        json.dump({"_comment": "Upward references per file in backend/src production code; "
                   "scripts/ci/layering.py check fails when one grows (#6740). `pending`: "
                   "open pull requests' exact increases, allowed until they expire.",
                   "files": now, "pending": pending}, fh, indent=1, sort_keys=True)
        fh.write("\n")
    print(f"layering: wrote {sum(sum(d.values()) for d in now.values())} references "
          f"in {len(now)} files, {len(pending)} pending entries, to "
          f"{os.path.relpath(baseline_path, REPO)}")
    return 0


def main(argv):
    src = os.environ.get("AK_LAYERING_SRC", os.path.join(REPO, "backend", "src"))
    baseline = os.environ.get("AK_LAYERING_BASELINE",
                              os.path.join(REPO, "scripts", "ci", "layering-baseline.json"))
    if len(argv) == 3 and argv[1] == "raises":
        return cmd_raises(baseline, argv[2])
    if len(argv) != 2 or argv[1] not in ("check", "report", "write"):
        print(__doc__, file=sys.stderr)
        return 2
    if argv[1] == "report":
        return cmd_report(src)
    if argv[1] == "write":
        return cmd_write(src, baseline)
    return cmd_check(src, baseline)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
