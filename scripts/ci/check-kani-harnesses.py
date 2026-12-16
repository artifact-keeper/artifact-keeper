#!/usr/bin/env python3
"""Harness rules for the Kani proofs under backend/crates (#6830).

Three rules, each for a way a proof can pass without proving anything or
cost far more than it should:

    unwind   Every harness (`#[kani::proof]` or `#[kani::proof_for_contract]`)
             carries `#[kani::unwind(N)]`. Without a bound Kani unwinds a
             loop until it runs out of memory or patience: one missing bound
             turned a 0.07 s proof into more than 12 minutes in a trial.
    cover    Every harness body has at least one `kani::cover!`. Kani reports
             a cover that no input reaches, so a harness whose assumptions
             contradict each other (and which therefore "proves" anything)
             is noticed.
    assume   Every `kani::assume(..)` has a comment on the line above it, or
             at the end of its own line, saying why the restriction is sound.

    check-kani-harnesses.py check        check every .rs file under backend/crates
    check-kani-harnesses.py self-test    show that each rule fires on a broken sample
"""

import os
import re
import sys

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
ROOT = "backend/crates"

PROOF_ATTR = re.compile(r"^\s*#\[kani::proof(_for_contract\b[^\]]*)?\]")
UNWIND_ATTR = re.compile(r"^\s*#\[kani::unwind\(\s*\d+\s*\)\]")
ATTR = re.compile(r"^\s*#\[")
FN = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?fn\s+(\w+)")
ASSUME = re.compile(r"\bkani::assume\s*\(")
COVER = re.compile(r"\bkani::cover!\s*\(")


def strip_comment(line):
    """The code part of a line: everything before a `//` outside a string."""
    in_string = False
    i = 0
    while i < len(line):
        c = line[i]
        if in_string:
            if c == "\\":
                i += 1
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
        elif line.startswith("//", i):
            return line[:i]
        i += 1
    return line


def harnesses(lines):
    """Yield (name, attribute lines, first body line index, last body line index)."""
    i = 0
    while i < len(lines):
        if not PROOF_ATTR.match(lines[i]):
            i += 1
            continue
        # The attribute block this proof attribute sits in, in both directions.
        start = i
        while start > 0 and ATTR.match(lines[start - 1]):
            start -= 1
        j = i
        while j < len(lines) and (ATTR.match(lines[j]) or not lines[j].strip()):
            j += 1
        m = FN.match(lines[j]) if j < len(lines) else None
        if not m:
            yield ("?", lines[start:j], i, i)
            i = j + 1
            continue
        depth = 0
        opened = False
        k = j
        while k < len(lines):
            code = strip_comment(lines[k])
            depth += code.count("{") - code.count("}")
            opened = opened or "{" in code
            if opened and depth <= 0:
                break
            k += 1
        yield (m.group(1), lines[start:j], j, k)
        i = k + 1


def check_text(text, path):
    problems = []
    lines = text.split("\n")
    count = 0
    for name, attrs, first, last in harnesses(lines):
        count += 1
        where = f"{path}:{first + 1}"
        if not any(UNWIND_ATTR.match(a) for a in attrs):
            problems.append((where, "unwind", f"harness `{name}` has no #[kani::unwind(N)]"))
        body = lines[first:last + 1]
        if not any(COVER.search(strip_comment(b)) for b in body):
            problems.append((where, "cover", f"harness `{name}` has no kani::cover!"))
    for n, line in enumerate(lines):
        code = strip_comment(line)
        if not ASSUME.search(code):
            continue
        trailing = line[len(code):].strip()
        above = lines[n - 1].strip() if n else ""
        if not trailing and not above.startswith("//"):
            problems.append((f"{path}:{n + 1}", "assume",
                             "kani::assume with no comment saying why it is sound"))
    return count, problems


def check():
    total = 0
    problems = []
    for dirpath, _dirs, files in os.walk(os.path.join(REPO, ROOT)):
        for f in sorted(files):
            if not f.endswith(".rs"):
                continue
            full = os.path.join(dirpath, f)
            rel = os.path.relpath(full, REPO)
            with open(full, encoding="utf-8") as fh:
                count, found = check_text(fh.read(), rel)
            total += count
            problems += found
    for where, rule, message in problems:
        file, line = where.rsplit(":", 1)
        print(f"::error file={file},line={line},title=Kani harness rules: {rule}::{message} "
              f"(scripts/ci/check-kani-harnesses.py explains the rule)")
    if total == 0:
        print(f"::error title=Kani harness rules::no harness found under {ROOT}; "
              f"the check is looking in the wrong place")
        return 1
    print(f"kani harnesses: {total} checked, {len(problems)} problem(s)")
    return 1 if problems else 0


GOOD = """
    /// A comment.
    #[kani::proof]
    #[kani::unwind(1)]
    fn good() {
        let x: u8 = kani::any();
        // Bound of the proof.
        kani::assume(x < 4);
        kani::assume(x != 9); // never a stored value
        assert!(x < 4);
        kani::cover!(x == 3, "top of the range");
    }
"""

SAMPLES = [
    ("a harness that follows the rules", GOOD, set()),
    ("no unwind", GOOD.replace("    #[kani::unwind(1)]\n", ""), {"unwind"}),
    ("unwind above the proof attribute still counts",
     GOOD.replace("    #[kani::proof]\n    #[kani::unwind(1)]\n",
                  "    #[kani::unwind(1)]\n    #[kani::proof]\n"), set()),
    ("no cover", GOOD.replace('        kani::cover!(x == 3, "top of the range");\n', ""),
     {"cover"}),
    ("a cover that is only in a comment",
     GOOD.replace("        kani::cover!(x == 3", "        // kani::cover!(x == 3"), {"cover"}),
    ("an assume with no comment", GOOD.replace("        // Bound of the proof.\n", ""),
     {"assume"}),
    ("a contract proof is a harness too",
     GOOD.replace("#[kani::proof]", "#[kani::proof_for_contract(f)]")
         .replace("    #[kani::unwind(1)]\n", ""), {"unwind"}),
]


def self_test():
    failed = 0
    for what, text, expected in SAMPLES:
        _count, problems = check_text(text, "sample.rs")
        got = {rule for _where, rule, _message in problems}
        ok = got == expected
        failed += not ok
        print(f"{'ok  ' if ok else 'FAIL'}  {what}: expected {sorted(expected) or 'clean'}, "
              f"got {sorted(got) or 'clean'}")
    return 1 if failed else 0


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) == 2 else ""
    if mode == "check":
        sys.exit(check())
    if mode == "self-test":
        sys.exit(self_test())
    print(__doc__, file=sys.stderr)
    sys.exit(2)
