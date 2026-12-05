#!/usr/bin/env python3
"""Fail-open ratchet for the download gate: the counts can only go down (#6824).

#6819 was a `_ => Ok(())` arm in the quarantine gate that served any status it
did not recognise. The same rule was copied into SQL predicates, and an error
swallowed on a policy or settings read fails open the same way. This counts
three shapes in backend/src production code, compares each count with
scripts/ci/fail-open-baseline.json, and fails when one grows. A count that
falls is reported so the baseline can be tightened; it never fails, so two
pull requests that each remove one do not conflict.

Rules:

    wildcard-allow  In a gate module (GATE_FILES), a catch-all match arm
                    (`_`, `Some(_)`, `Some(_) | None`) whose body allows:
                    `Ok(())`, `Ok(true)`, `true`, `Some(true)`, an empty
                    block, or an `Allow` value. Name the cases instead; on a
                    typed status clippy's `wildcard_enum_match_arm` is denied
                    in the gate modules as well.
    status-sql      Anywhere outside the schema layer (SQL_EXEMPT), a raw SQL
                    copy of the quarantine status rule: a negated comparison
                    with a status literal (`NOT IN ('quarantined', ...`,
                    `IS DISTINCT FROM 'rejected'`, `<> 'rejected'`), or a list
                    of two or more status literals (`IN ('released', 'clean',
                    'unscanned', 'flagged')`). A literal other than
                    `quarantined` / `rejected` counts only next to a
                    `quarantine_status` column. The blessed shapes are the
                    macros in BLESSED_MACROS, whose bodies are not counted:
                    use one of them.
    swallowed-read  In a gate module, `.unwrap_or_default()`, `.ok()` or
                    `.unwrap_or(None | false | true)`: an error that turns
                    into a default instead of a refusal. Propagate it (`?`)
                    or map it to a refusal.

Production code only: test modules (as scripts/ci/test-shards.py finds them)
and `#[cfg(test)]` items do not count, nor do comments (all three rules) and
string literals (wildcard-allow and swallowed-read). Not counted (documented
gaps): a catch-all written as a named binding (`other => Ok(())`), a status
set bound as a parameter (`= ANY($1)`), and SQL built at run time from
fragments.

    check-fail-open.py check            compare with the baseline (Check Rust)
    check-fail-open.py raises <file>    fail when the baseline raises any count
                                        relative to an older copy (the PR's
                                        base): the baseline only shrinks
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

# The SQL shapes of the status rule, each tested against the download gate.
BLESSED_MACROS = [
    "carries_no_hold_sql",            # quarantine_service
    "quarantine_may_land_sql",        # quarantine_service
    "scan_status_write_allowed_sql",  # quarantine_service
    "pending_row_held_sql",           # index_time
    "hold_rank_sql",                  # oci_manifests
    "hosted_gallery_listed",          # api/handlers/vscode
]

# The schema layer: CHECK constraints list the statuses, they are not a rule.
SQL_EXEMPT = {"db", "migration_compat", "migration_repair", "migration_safety"}

RULES = ["wildcard-allow", "status-sql", "swallowed-read"]

STATUSES = {"quarantined", "rejected", "released", "clean", "unscanned", "flagged"}
HOLDS = {"quarantined", "rejected"}

CATCH_ALL = r"(?:_|Some\(\s*_\s*\)(?:\s*\|\s*None)?|None\s*\|\s*Some\(\s*_\s*\))"
ALLOWS = (r"(?:return\s+)?(?:Ok\(\s*\(\s*\)\s*\)|Ok\(\s*true\s*\)|true\b|Some\(\s*true\s*\)"
          r"|(?:\w+::)*Allow(?:ed)?\b|\{\s*(?:return\s+)?(?:Ok\(\s*\(\s*\)\s*\)\s*;?\s*)?\})")
WILDCARD_ALLOW = re.compile(r"(?<![\w.])" + CATCH_ALL + r"\s*(?:if\b[^=]*?)?=>\s*" + ALLOWS)
SWALLOWED = re.compile(r"\.unwrap_or_default\(\s*\)|\.ok\(\s*\)|\.unwrap_or\(\s*(?:None|false|true)\s*\)")
# An operator followed by a quoted literal (list). `[\s\\]*` crosses a Rust
# string continuation (`\` at the end of a line).
GAP = r"[\s\\]*"
SQL_OP = re.compile(r"(?i)(?<![\w])(NOT" + GAP + r"IN" + GAP + r"\(|IN" + GAP + r"\(|<>|!=|IS" + GAP
                    + r"DISTINCT" + GAP + r"FROM)" + GAP + r"('[^']*'(?:" + GAP + r"," + GAP
                    + r"'[^']*')*)")
COLUMN = re.compile(r"(?i)quarantine_status[\s\\\"]*$")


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
    return lines


def scan(src):
    """({rule: {file: [line, ...]}}, [gate files missing from the tree])."""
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
            prod = LAYERING.production_text(stripped_lines, mods)
            for rule, pattern in (("wildcard-allow", WILDCARD_ALLOW), ("swallowed-read", SWALLOWED)):
                hits = [line_of(prod, m.start()) for m in pattern.finditer(prod)]
                if hits:
                    found[rule][rel] = hits
        if top_module(rel) in SQL_EXEMPT:
            continue
        mask = production_mask(stripped_lines, mods)
        # Blank (same length, so offsets stay put) test code and line comments.
        kept = [line if mask[n] and not line.lstrip().startswith("//") else " " * len(line)
                for n, line in enumerate(lines)]
        sql_text = "\n".join(kept)
        spans = macro_spans(stripped, set(BLESSED_MACROS))
        hits = status_sql_sites(blank(sql_text, spans))
        if hits:
            found["status-sql"][rel] = hits
    missing = [f for f in GATE_FILES if f not in per_file]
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
        problems.append(f"::error title=Fail-open ratchet: gate module missing::backend/src/{f} "
                        f"is listed in GATE_FILES of scripts/ci/check-fail-open.py but is not "
                        f"in the tree. Update GATE_FILES (and the baseline) with the rename.")
    for r in RULES:
        base = doc["rules"][r]
        for f, c in now[r].items():
            b = base.get(f, 0)
            if c > b:
                where = ", ".join(str(n) for n in found[r][f])
                problems.append(
                    f"::error file=backend/src/{f},line={found[r][f][-1]},title=Fail-open "
                    f"ratchet: {r}::backend/src/{f} has {c} {r} site(s) (lines {where}); the "
                    f"baseline allows {b}. A new one is {HOW[r]} The baseline only goes down "
                    f"(#6824).")
        for f, b in base.items():
            c = now[r].get(f, 0)
            if c < b:
                lower.append(f"{r} backend/src/{f}: {b} -> {c}")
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
    except (OSError, ValueError):
        print("fail-open: no base baseline to compare with")
        return 0
    rows = []
    for r in RULES:
        for f, c in new["rules"][r].items():
            b = old["rules"][r].get(f, 0)
            if c > b:
                rows.append((r, f, b, c))
    for r, f, b, c in rows:
        print(f"::error file=scripts/ci/fail-open-baseline.json,title=Fail-open baseline "
              f"raised::{r} backend/src/{f}: {b} -> {c}. The baseline only goes down (#6824): "
              f"remove the new site instead.")
    if not rows:
        print("fail-open: this change raises no baseline count")
    return 1 if rows else 0


def cmd_write(src, baseline_path):
    found, missing = scan(src)
    if missing:
        print("fail-open: GATE_FILES not in the tree: " + ", ".join(missing), file=sys.stderr)
        return 1
    now = counts(found)
    with open(baseline_path, "w", encoding="utf-8") as fh:
        json.dump({"_comment": "Fail-open sites per rule and file in backend/src production "
                   "code; scripts/ci/check-fail-open.py check fails when one grows and "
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
                print(f"{r}\tbackend/src/{f}:{n}")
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
