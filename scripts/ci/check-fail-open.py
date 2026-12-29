#!/usr/bin/env python3
"""Fail-open ratchet for the download gate: the counts can only go down (#6824).

#6819 was a `_ => Ok(())` arm in the quarantine gate that served any status it
did not recognise. The same rule was copied into SQL predicates, and an error
swallowed on a policy or settings read fails open the same way. This counts
three shapes in production code, compares each count with
scripts/ci/fail-open-baseline.json, and fails when one grows. It reads
backend/src and, for the two Rust rules, every file of the ak-gates crate
(GATES_CRATE), where the gate decisions live next to their Kani proofs. That
crate has no baseline entries: its counts are 0. A count that falls is
reported so the baseline can be tightened; it never fails, so two pull
requests that each remove one do not conflict.

Rules:

    wildcard-allow  In a gate module (GATE_FILES, and all of ak-gates), a
                    catch-all match arm (`_`, `Some(_)`, `Err(_)`, alone or in
                    an or-pattern such as `Err(_) | Ok(false)` or `Some(_) |
                    None`, with or without a guard) whose body allows:
                    `Ok(())`, `Ok(true)`, `true`, `Some(true)`, an empty
                    block, or an `Allow` value.
                    Name the cases instead; on an enum clippy's
                    `wildcard_enum_match_arm` is denied in the gate modules as
                    well (it does not look inside an `Option`).
    status-sql      Anywhere outside the schema layer (SQL_EXEMPT), a raw SQL
                    copy of the quarantine status rule: a negated comparison
                    with a status literal (`NOT IN ('quarantined', ...`,
                    `IS DISTINCT FROM 'rejected'`, `<> 'rejected'`); a list
                    of two or more status literals (`IN ('released', 'clean',
                    'unscanned', 'flagged')`); `= ANY` / `<> ALL` over an
                    `ARRAY[...]` of status literals; `NOT (` in front of the
                    column; or a `CASE quarantine_status ...` or `CASE WHEN
                    quarantine_status ...` whose `ELSE` is `true` (a sort
                    order's `CASE` is not a predicate and is not counted).
                    A literal other than `quarantined` / `rejected` counts
                    only next to a `quarantine_status` column. The blessed
                    shapes are the macros in BLESSED_MACROS, each exempt only
                    in the file that defines it: use one of them. A copy
                    listed in BLESSED_COPIES (a compile-checked statement
                    that carries a blessed macro verbatim, pinned by a test)
                    is exempt too.
    swallowed-read  In a gate module, `.unwrap_or_default()`, `.ok()`,
                    `.unwrap_or(None | false | true)`,
                    `.unwrap_or_else(|_| false | true | None | Default::default()
                    | Vec::new() | T::default())`, `.map_or(false | true |
                    None, ..)`, or `matches!(<read>.await, Ok(true | false))`:
                    an error that turns into a default instead of a refusal.
                    Propagate it (`?`) or map it to a refusal.

Production code only: test modules (as scripts/ci/test-shards.py finds them)
and `#[cfg(test)]` items do not count, nor do `#[cfg(kani)]` items in ak-gates
(the proofs), comments (all three rules) and string literals (wildcard-allow
and swallowed-read). Not counted (documented
gaps): a catch-all written as a named binding (`other => Ok(())`); an error
that falls through an `if let Ok(true) = read().await { deny }` to an allow
after it; a closure body in braces (`unwrap_or_else(|_| { false })`); a
status set bound as a parameter (`= ANY($1)`); a `CASE` on the column whose
fail-open `ELSE` is not the literal `true`; and SQL built at run time from
fragments.

    check-fail-open.py check            compare with the baseline (Check Rust)
    check-fail-open.py raises <file>    fail when the baseline raises any count
                                        relative to an older copy (the PR's
                                        base), or when that copy cannot be
                                        read: the baseline only shrinks
    check-fail-open.py write            rewrite the baseline from the tree
                                        (after a removal; it never makes an
                                        increase pass, `raises` refuses it)
    check-fail-open.py list [rule]      every counted site, file:line
"""

import importlib.util
import json
import os
import re
import sys

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))

# The modules that decide whether bytes are served: the quarantine half and the
# scan-policy half of the download gate, and the scan-state classification the
# policy reads.
GATE_FILES = [
    "services/quarantine_service.rs",
    "services/policy_service.rs",
    "services/scan_state.rs",
]

# The crate the pure gate decisions live in, relative to backend/. Every file of
# it is a gate module. It is found next to the scanned src tree, so the base
# branch's copy of this script reads it from the pull request's tree too.
GATES_CRATE = "crates/ak-gates/src"

# The SQL shapes of the status rule, each tested against the download gate,
# and the one file that may define each. A macro of the same name elsewhere is
# counted like any other copy.
BLESSED_MACROS = {
    "carries_no_hold_sql": "services/quarantine_service.rs",
    "quarantine_may_land_sql": "services/quarantine_service.rs",
    "scan_status_write_allowed_sql": "services/quarantine_service.rs",
    "pending_row_held_sql": "services/index_time.rs",
    "hold_rank_sql": "services/oci_manifests.rs",
    "hosted_gallery_listed": "api/handlers/vscode.rs",
    # Write side, not a gate: when an upsert writes new bytes it clears only a
    # NULL, `released` or timed upload hold and keeps every other status, an
    # unrecognised one included. A legacy timed hold with a NULL source counts
    # as an upload hold (`COALESCE(quarantine_source, 'upload')`).
    "hold_reset_on_new_bytes_sql": "services/quarantine_service.rs",
}

# Known verbatim copies of a blessed macro in a compile-checked statement
# (`sqlx::query!` cannot take `concat!`): per file, the text that opens the
# copy and the text that follows it. Each copy is pinned to its macro by a
# test, so the span between the two is exempt. Each opening must occur once
# in the file's production code; if it is missing, the copy counts as usual.
BLESSED_COPIES = {
    # ArtifactService::upload's upsert: hold_reset_on_new_bytes_sql through
    # upsert_hold_reset_sql!, pinned by upload_statement_carries_the_hold_reset.
    "services/artifact_service.rs": [
        ("-- the compile-checked macro (pinned by a test there).", "name = EXCLUDED.name"),
    ],
}

# The schema layer: CHECK constraints list the statuses, they are not a rule.
SQL_EXEMPT = {"db", "migration_compat", "migration_repair", "migration_safety"}

RULES = ["wildcard-allow", "status-sql", "swallowed-read"]

STATUSES = {"quarantined", "rejected", "released", "clean", "unscanned", "flagged"}
HOLDS = {"quarantined", "rejected"}

CATCH_ALL = r"(?:_|Some\(\s*_\s*\)|Err\(\s*_\s*\))"
# The rest of an or-pattern after the catch-all (`| None`, `| Ok(false)`).
OR_REST = r"(?:\s*\|\s*[\w:]+(?:\([^()]*\))?)*"
ALLOWS = (r"(?:return\s+)?(?:Ok\(\s*\(\s*\)\s*\)|Ok\(\s*true\s*\)|true\b|Some\(\s*true\s*\)"
          r"|(?:\w+::)*Allow(?:ed)?\b|\{\s*(?:return\s+)?(?:Ok\(\s*\(\s*\)\s*\)\s*;?\s*)?\})")
# A guard runs lazily to the arm's `=>`; it may contain `==`.
WILDCARD_ALLOW = re.compile(r"(?<![\w.])" + CATCH_ALL + OR_REST
                            + r"\s*(?:if\b[^;{}]*?)?=>\s*" + ALLOWS)
DEFAULTS = r"(?:false|true|None|Default::default\(\s*\)|Vec::new\(\s*\)|[\w:]+::default\(\s*\))"
SWALLOWED = re.compile(
    r"\.unwrap_or_default\(\s*\)|\.ok\(\s*\)|\.unwrap_or\(\s*(?:None|false|true)\s*\)"
    r"|\.unwrap_or_else\(\s*\|\s*\w*\s*\|\s*" + DEFAULTS + r"\s*\)"
    r"|\.map_or\(\s*(?:false|true|None)\s*,"
    r"|matches!\(\s*[^;]*?\.await\s*,\s*Ok\(\s*(?:true|false)\s*\)\s*\)")
# An operator followed by a quoted literal (list). `[\s\\]*` crosses a Rust
# string continuation (`\` at the end of a line).
GAP = r"[\s\\]*"
SQL_OP = re.compile(r"(?i)(?<![\w])(NOT" + GAP + r"IN" + GAP + r"\(|IN" + GAP + r"\(|<>|!=|IS" + GAP
                    + r"DISTINCT" + GAP + r"FROM)" + GAP + r"('[^']*'(?:" + GAP + r"," + GAP
                    + r"'[^']*')*)")
COLUMN = re.compile(r"(?i)quarantine_status[\s\\\"]*$")
# `= ANY (ARRAY['quarantined', ...])`, `<> ALL(ARRAY[...])`.
SQL_ARRAY = re.compile(r"(?i)(?:=|<>|!=)" + GAP + r"(?:ANY|ALL)" + GAP + r"\(" + GAP + r"ARRAY" + GAP
                       + r"\[" + GAP + r"('[^']*'(?:" + GAP + r"," + GAP + r"'[^']*')*)")
SQL_NOT_COLUMN = re.compile(r"(?i)(?<![\w])NOT" + GAP + r"\(" + GAP + r"[\w.]*quarantine_status\b")
SQL_CASE = re.compile(r"(?i)(?<![\w])CASE" + GAP + r"(WHEN" + GAP + r"(?:NOT" + GAP + r")?)?"
                      r"[\w.]*quarantine_status\b")


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(REPO, "scripts", "ci", file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


LAYERING = load("layering", "layering.py")


def top_module(rel):
    return LAYERING.top_module(rel)


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def production_mask(stripped_lines, mods):
    """Per line, whether it is production code. A vertical tab (whitespace to
    `str.strip`) marks every line; the lines production_text blanks lose it."""
    marked = [s + "\x0b" for s in stripped_lines]
    out = LAYERING.production_text(marked, mods).split("\n")
    return ["\x0b" in line for line in out]


def macro_spans(stripped, names):
    """(start, end) offsets of the bodies of `macro_rules! <name>` for `names`."""
    spans = []
    for m in re.finditer(r"macro_rules!\s*(\w+)\s*\{", stripped):
        if m.group(1) not in names:
            continue
        depth, i = 0, m.end() - 1
        while i < len(stripped):
            if stripped[i] in "([{":
                depth += 1
            elif stripped[i] in ")]}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        spans.append((m.start(), i + 1))
    return spans


def copy_spans(text, rel):
    """(start, end) offsets of the BLESSED_COPIES spans of `rel` in `text`."""
    spans = []
    for opening, after in BLESSED_COPIES.get(rel, []):
        if text.count(opening) != 1:
            continue
        start = text.index(opening) + len(opening)
        end = text.find(after, start)
        if end != -1:
            spans.append((start, end))
    return spans


def blank(text, spans):
    out = list(text)
    for a, b in spans:
        for k in range(a, min(b, len(out))):
            if out[k] != "\n":
                out[k] = " "
    return "".join(out)


def status_sql_sites(text):
    """Line numbers of the status-rule copies in `text` (comments and test code
    already blanked, string literals kept)."""
    lines = []
    for m in SQL_OP.finditer(text):
        op = re.sub(r"[\s\\]+", " ", m.group(1)).upper()
        literals = [s.strip("'").strip() for s in re.findall(r"'[^']*'", m.group(2))]
        if not literals or any(s not in STATUSES for s in literals):
            continue
        near_column = COLUMN.search(text[max(0, m.start() - 40):m.start()]) is not None
        if op.startswith("IN"):
            hit = len(literals) >= 2 and (near_column or set(literals) <= HOLDS)
        else:
            hit = near_column or literals[0] in HOLDS
        if hit:
            lines.append(line_of(text, m.start()))
    for m in SQL_ARRAY.finditer(text):
        literals = [s.strip("'").strip() for s in re.findall(r"'[^']*'", m.group(1))]
        if literals and all(s in STATUSES for s in literals):
            lines.append(line_of(text, m.start()))
    for m in SQL_NOT_COLUMN.finditer(text):
        lines.append(line_of(text, m.start()))
    for m in SQL_CASE.finditer(text):
        end = re.search(r"(?i)\bEND\b", text[m.end():])
        body = text[m.end():m.end() + (end.start() if end else 0)]
        if re.search(r"(?i)\bELSE" + GAP + r"true\b", body):
            lines.append(line_of(text, m.start()))
    return sorted(set(lines))


def shown(rel):
    """The path from the repository root of a counted file: ak-gates files are
    keyed by their path under backend/, the others by theirs under backend/src."""
    return f"backend/{rel}" if rel.startswith(GATES_CRATE + "/") else f"backend/src/{rel}"


def rust_rule_hits(found, rel, prod):
    """Record the wildcard-allow and swallowed-read sites of `prod`."""
    for rule, pattern in (("wildcard-allow", WILDCARD_ALLOW), ("swallowed-read", SWALLOWED)):
        hits = [line_of(prod, m.start()) for m in pattern.finditer(prod)]
        if hits:
            found[rule][rel] = hits


def scan_gates_crate(src, ts, found):
    """Record the sites in ak-gates; False when the crate has no source there."""
    root = os.path.normpath(os.path.join(src, "..", GATES_CRATE))
    files = {}
    for rel in sorted(ts.rust_files(root)):
        with open(os.path.join(root, rel), encoding="utf-8") as fh:
            stripped = LAYERING.strip(fh.read())
        # A proof is no more production code than a test: blank both alike.
        lines = stripped.replace("#[cfg(kani)]", "#[cfg(test)]").split("\n")
        files[rel] = (lines, list(ts.find_modules(root, rel, lines)))
    not_shipped = {m["body_file"] for _, mods in files.values() for m in mods}
    for rel, (lines, mods) in files.items():
        if rel not in not_shipped:
            rust_rule_hits(found, f"{GATES_CRATE}/{rel}", LAYERING.production_text(lines, mods))
    return bool(files)


def scan(src):
    """({rule: {file: [line, ...]}}, [gate paths missing from the tree])."""
    ts = load("test_shards", "test-shards.py")
    modules, _stray, per_file = ts.scan(src)
    test_files = {m["body_file"] for m in modules if m["body_file"]}
    found = {r: {} for r in RULES}
    for rel, (lines, mods) in sorted(per_file.items()):
        if rel in test_files:
            continue
        text = "\n".join(lines)
        stripped = LAYERING.strip(text)
        stripped_lines = stripped.split("\n")
        if rel in GATE_FILES:
            rust_rule_hits(found, rel, LAYERING.production_text(stripped_lines, mods))
        if top_module(rel) in SQL_EXEMPT:
            continue
        mask = production_mask(stripped_lines, mods)
        # Blank (same length, so offsets stay put) test code and line comments.
        kept = [line if mask[n] and not line.lstrip().startswith("//") else " " * len(line)
                for n, line in enumerate(lines)]
        sql_text = "\n".join(kept)
        spans = macro_spans(stripped, {n for n, f in BLESSED_MACROS.items() if f == rel})
        spans += copy_spans(sql_text, rel)
        hits = status_sql_sites(blank(sql_text, spans))
        if hits:
            found["status-sql"][rel] = hits
    missing = [shown(f) for f in GATE_FILES if f not in per_file]
    if not scan_gates_crate(src, ts, found):
        missing.append(f"backend/{GATES_CRATE}")
    return found, missing


def counts(found):
    return {r: {f: len(v) for f, v in sorted(found[r].items())} for r in RULES}


def load_baseline(path):
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    rules = doc.setdefault("rules", {})
    for r in RULES:
        rules.setdefault(r, {})
    return doc


HOW = {
    "wildcard-allow": "a catch-all match arm that allows in a gate module. Name every case "
                      "the arm stands for, and refuse what is left (#6819).",
    "status-sql": "a raw SQL copy of the quarantine status rule. Use one of the blessed "
                  "macros (" + ", ".join(BLESSED_MACROS) + ") so every copy stays the "
                  "download gate's rule.",
    "swallowed-read": "an error turned into a default in a gate module. Propagate it with `?` "
                      "or map it to a refusal: a failed policy or settings read must deny.",
}


def cmd_check(src, baseline_path):
    found, missing = scan(src)
    now = counts(found)
    doc = load_baseline(baseline_path)
    problems, lower = [], []
    for f in missing:
        problems.append(f"::error title=Fail-open ratchet: gate module missing::{f} "
                        f"is listed in GATE_FILES or GATES_CRATE of "
                        f"scripts/ci/check-fail-open.py but is not in the tree. Update the "
                        f"list (and the baseline) with the rename.")
    for r in RULES:
        base = doc["rules"][r]
        for f, c in now[r].items():
            b = base.get(f, 0)
            if c > b:
                where = ", ".join(str(n) for n in found[r][f])
                problems.append(
                    f"::error file={shown(f)},line={found[r][f][-1]},title=Fail-open "
                    f"ratchet: {r}::{shown(f)} has {c} {r} site(s) (lines {where}); the "
                    f"baseline allows {b}. A new one is {HOW[r]} The baseline only goes down "
                    f"(#6824).")
        for f, b in base.items():
            c = now[r].get(f, 0)
            if c < b:
                lower.append(f"{r} {shown(f)}: {b} -> {c}")
    for p in problems:
        print(p)
    if lower:
        print(f"::notice title=Fail-open ratchet can tighten::{len(lower)} count(s) fell below "
              f"the baseline; run `python3 scripts/ci/check-fail-open.py write`: "
              + "; ".join(lower[:10]))
    summary = ", ".join(f"{r} {sum(now[r].values())} (baseline "
                        f"{sum(doc['rules'][r].values())})" for r in RULES)
    print(f"fail-open: {summary}" + (f", {len(problems)} problem(s)" if problems else ""))
    return 1 if problems else 0


def cmd_raises(baseline_path, old_path):
    """Fail when the baseline raises any count relative to `old_path`."""
    new = load_baseline(baseline_path)
    try:
        old = load_baseline(old_path)
    except (OSError, ValueError) as e:
        print(f"::error title=Fail-open baseline not checked::the base baseline {old_path} "
              f"could not be read ({e}), so a raise cannot be ruled out.")
        return 1
    rows = []
    for r in RULES:
        for f, c in new["rules"][r].items():
            b = old["rules"][r].get(f, 0)
            if c > b:
                rows.append((r, f, b, c))
    for r, f, b, c in rows:
        print(f"::error file=scripts/ci/fail-open-baseline.json,title=Fail-open baseline "
              f"raised::{r} {shown(f)}: {b} -> {c}. The baseline only goes down (#6824): "
              f"remove the new site instead.")
    if not rows:
        print("fail-open: this change raises no baseline count")
    return 1 if rows else 0


def cmd_write(src, baseline_path):
    found, missing = scan(src)
    if missing:
        print("fail-open: gate modules not in the tree: " + ", ".join(missing), file=sys.stderr)
        return 1
    now = counts(found)
    with open(baseline_path, "w", encoding="utf-8") as fh:
        json.dump({"_comment": "Fail-open sites per rule and file in backend/src and "
                   "ak-gates production code; scripts/ci/check-fail-open.py check fails when one grows and "
                   "`raises` when this file does (#6824). It only goes down.",
                   "rules": now}, fh, indent=1, sort_keys=True)
        fh.write("\n")
    print("fail-open: wrote " + ", ".join(f"{r} {sum(now[r].values())}" for r in RULES)
          + f" to {os.path.relpath(baseline_path, REPO)}")
    return 0


def cmd_list(src, only):
    found, _missing = scan(src)
    for r in RULES:
        if only and r != only:
            continue
        for f, lines in found[r].items():
            for n in lines:
                print(f"{r}\t{shown(f)}:{n}")
    return 0


def main(argv):
    src = os.environ.get("AK_FAIL_OPEN_SRC", os.path.join(REPO, "backend", "src"))
    baseline = os.environ.get("AK_FAIL_OPEN_BASELINE",
                              os.path.join(REPO, "scripts", "ci", "fail-open-baseline.json"))
    if len(argv) == 3 and argv[1] == "raises":
        return cmd_raises(baseline, argv[2])
    if len(argv) in (2, 3) and argv[1] == "list":
        return cmd_list(src, argv[2] if len(argv) == 3 else None)
    if len(argv) != 2 or argv[1] not in ("check", "write"):
        print(__doc__, file=sys.stderr)
        return 2
    if argv[1] == "write":
        return cmd_write(src, baseline)
    return cmd_check(src, baseline)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
