#!/usr/bin/env python3
"""Layering ratchet for backend/src: upward references can only go down (#6740).

The coarse crate split (#6741) puts backend/src's top-level modules into
layered crates, and a crate cannot use a crate above it. Today the lower
layers reference the upper ones in production code (services -> api most of
all), so no cut is mechanical. This counts those upward references per file,
compares them with scripts/ci/layering-baseline.json, and fails when any
file's count for any upward target grows, or a file without one gains one.
A count that falls is reported so the baseline can be tightened; it never
fails, so two pull requests that each remove a reference do not conflict.

Layers, lowest first (the coarse split's crates):

    core        config error util build_info telemetry macros
    migrations  db migration_compat migration_repair migration_safety
    domain      models services storage formats wit
    web         api grpc
    app         cli main bin windows_service testing ci_test_surface

A reference is a `crate::<module>` path in production code: test modules
(`#[cfg(test)] mod`, as scripts/ci/test-shards.py finds them, and the files
they live in), `#[cfg(test)]` items, comments and string literals do not
count. `use crate::{a::x, b::y}` counts once per group member.

    layering.py check            compare with the baseline (Check Rust)
    layering.py report           upward references per layer pair
    layering.py write            rewrite the baseline from the tree (after
                                 removing references, or, reviewed, adding)
"""

import importlib.util
import json
import os
import re
import sys

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))

LAYERS = [
    ("core", ["config", "error", "util", "build_info", "telemetry", "macros"]),
    ("migrations", ["db", "migration_compat", "migration_repair", "migration_safety"]),
    ("domain", ["models", "services", "storage", "formats", "wit"]),
    ("web", ["api", "grpc"]),
    ("app", ["cli", "main", "bin", "windows_service", "testing", "ci_test_surface"]),
]
RANK = {m: i for i, (_name, mods) in enumerate(LAYERS) for m in mods}
LAYER = {m: name for name, mods in LAYERS for m in mods}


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


def production_text(lines, mods):
    """`lines` with test modules and `#[cfg(test)]` items blanked."""
    out = list(lines)
    for m in mods:
        for n in range(m["start"], min(m["end"], len(out) - 1) + 1):
            out[n] = ""
    n = 0
    while n < len(out):
        if out[n].strip().startswith("#[cfg(test)]"):
            # Blank the attributed item: to its `;`, or to its balanced `}`.
            depth, k = 0, n
            while k < len(out):
                line = out[k]
                depth += line.count("{") - line.count("}")
                out[k] = ""
                if depth <= 0 and (line.rstrip().endswith(";") or line.rstrip().endswith("}")):
                    break
                k += 1
            n = k + 1
            continue
        n += 1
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
    """{file: {target: [line, ...]}} for upward references in production code."""
    ts = load_shards()
    modules, _stray, per_file = ts.scan(src)
    test_files = {m["body_file"] for m in modules if m["body_file"]}
    found = {}
    for rel, (lines, mods) in sorted(per_file.items()):
        if rel in test_files:
            continue
        here = top_module(rel)
        if here not in RANK:
            continue
        text = strip(production_text(lines, mods))
        for line, target in references(text):
            if target in RANK and RANK[target] > RANK[here]:
                found.setdefault(rel, {}).setdefault(target, []).append(line)
    return found


def counts(found):
    return {f: {t: len(v) for t, v in sorted(d.items())} for f, d in sorted(found.items())}


def cmd_check(src, baseline_path):
    found = scan(src)
    now = counts(found)
    with open(baseline_path, encoding="utf-8") as fh:
        base = json.load(fh)["files"]
    problems, lower = [], []
    for f, d in now.items():
        for t, c in d.items():
            b = base.get(f, {}).get(t, 0)
            if c > b:
                lines = ", ".join(str(n) for n in found[f][t])
                problems.append(
                    f"::error file=backend/src/{f},line={found[f][t][-1]},title=Upward reference "
                    f"({LAYER[top_module(f)]} -> {LAYER[t]})::backend/src/{f} references "
                    f"crate::{t} {c} times in production code (lines {lines}), {b} in the baseline. "
                    f"The {LAYER[top_module(f)]} layer must not use the {LAYER[t]} layer (#6740): "
                    f"move what it needs down a layer, or pass it in. If this is deliberate and "
                    f"reviewed: python3 scripts/ci/layering.py write")
    for f, d in base.items():
        for t, b in d.items():
            c = now.get(f, {}).get(t, 0)
            if c < b:
                lower.append(f"backend/src/{f} -> crate::{t}: {b} -> {c}")
    for p in problems:
        print(p)
    total = sum(sum(d.values()) for d in now.values())
    btotal = sum(sum(d.values()) for d in base.values())
    if lower:
        print(f"::notice title=Layering ratchet can tighten::{len(lower)} upward reference count(s) "
              "fell below the baseline; `python3 scripts/ci/layering.py write` records it: "
              + "; ".join(lower[:10]))
    print(f"layering: {total} upward references in {len(now)} files (baseline {btotal})"
          + (f", {len(problems)} over the baseline" if problems else ""))
    return 1 if problems else 0


def cmd_report(src):
    pairs = {}
    for f, d in counts(scan(src)).items():
        for t, c in d.items():
            key = (top_module(f), t)
            n, files = pairs.get(key, (0, 0))
            pairs[key] = (n + c, files + 1)
    for (a, b), (n, files) in sorted(pairs.items(), key=lambda x: -x[1][0]):
        print(f"{a:18s} ({LAYER[a]:10s}) -> {b:12s} ({LAYER[b]:5s})  {n:5d} refs  {files:4d} files")
    return 0


def cmd_write(src, baseline_path):
    now = counts(scan(src))
    with open(baseline_path, "w", encoding="utf-8") as fh:
        json.dump({"_comment": "Upward references per file in backend/src production code; "
                   "scripts/ci/layering.py check fails when one grows (#6740).",
                   "files": now}, fh, indent=1, sort_keys=True)
        fh.write("\n")
    print(f"layering: wrote {sum(sum(d.values()) for d in now.values())} references "
          f"in {len(now)} files to {os.path.relpath(baseline_path, REPO)}")
    return 0


def main(argv):
    src = os.environ.get("AK_LAYERING_SRC", os.path.join(REPO, "backend", "src"))
    baseline = os.environ.get("AK_LAYERING_BASELINE",
                              os.path.join(REPO, "scripts", "ci", "layering-baseline.json"))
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
