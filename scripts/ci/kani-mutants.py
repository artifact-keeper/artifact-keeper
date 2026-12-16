#!/usr/bin/env python3
"""Show that the Kani harnesses in ak-gates notice a broken gate (#6830).

A proof that passes says nothing until it has been seen to fail (#6821, "a
check counts only once it has been seen to fail"). Each mutant below is one
deliberate break of a decision function in backend/crates/ak-gates: the text
in `find` is replaced by `replace`, the named harness is run, and the mutant
is "killed" when Kani reports VERIFICATION:- FAILED for it. A mutant that
survives, a mutant whose `find` text is not in the file exactly once (the
code moved on and the mutant is stale), and a run that fails for any other
reason (it does not compile) all fail this script.

The source file is restored after every mutant, and on exit however the
script ends.

    kani-mutants.py            run every mutant
    kani-mutants.py <name>...  run the named mutants
    kani-mutants.py --list     the mutants and the harness expected to kill each
"""

import os
import subprocess
import sys

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
CRATE = "ak-gates"
SRC = "backend/crates/ak-gates/src"

# (name, file under SRC, find, replace, harness expected to fail)
MUTANTS = [
    (
        # The #6819 defect: a status this build does not recognise downloads.
        "unknown-status-downloads",
        "quarantine.rs",
        "QuarantineStatus::Unknown => DownloadDecision::UnknownStatus,",
        "QuarantineStatus::Unknown => DownloadDecision::Allow,",
        "unrecognised_status_blocks",
    ),
    (
        "rejected-downloads",
        "quarantine.rs",
        "QuarantineStatus::Rejected => DownloadDecision::Rejected,",
        "QuarantineStatus::Rejected => DownloadDecision::Allow,",
        "rejected_never_downloads",
    ),
    (
        # A hold with no expiry lapses.
        "permanent-hold-lapses",
        "quarantine.rs",
        "            DownloadDecision::Held\n        }",
        "            DownloadDecision::Allow\n        }",
        "permanent_hold_never_lapses",
    ),
    (
        # Off by one at the instant of expiry.
        "expiry-off-by-one",
        "quarantine.rs",
        "if now >= until {",
        "if now > until {",
        "timed_hold_blocks_until_expiry",
    ),
    (
        # The comparison the wrong way round: a hold that blocks only after
        # its window. `lapsed_hold_stays_lapsed` is the harness about time.
        "expiry-reversed",
        "quarantine.rs",
        "if now >= until {",
        "if now <= until {",
        "lapsed_hold_stays_lapsed",
    ),
    (
        # A status that carries no hold is blocked: an outage, not a leak,
        # and only the two-directional harness sees it.
        "flagged-is-held",
        "quarantine.rs",
        "        | QuarantineStatus::Unscanned\n        | QuarantineStatus::Flagged => DownloadDecision::Allow,",
        "        | QuarantineStatus::Unscanned => DownloadDecision::Allow,\n"
        "        QuarantineStatus::Flagged => DownloadDecision::Held,",
        "downloads_exactly_when_cleared_or_lapsed",
    ),
    (
        "admin-quarantine-over-a-rejection",
        "quarantine.rs",
        "QuarantineStatus::Rejected => false,",
        "QuarantineStatus::Rejected => true,",
        "admin_quarantine_refused_exactly_on_rejection",
    ),
    (
        # Quarantine-now refused on a downloadable status leaves it downloadable.
        "admin-quarantine-refused-on-clean",
        "quarantine.rs",
        "        QuarantineStatus::Rejected => false,\n        QuarantineStatus::Unscanned\n        | QuarantineStatus::Clean",
        "        QuarantineStatus::Rejected | QuarantineStatus::Clean => false,\n        QuarantineStatus::Unscanned",
        "admin_quarantine_always_blocks",
    ),
    (
        # A stored value decodes to a different status.
        "parse-crossed-values",
        "quarantine.rs",
        '"rejected" => Self::Rejected,',
        '"rejected" => Self::Released,',
        "known_statuses_round_trip",
    ),
    (
        # Decoding accepts text that is not a stored value.
        "parse-accepts-other-text",
        "quarantine.rs",
        '"clean" => Self::Clean,',
        '"clean" | "ok" => Self::Clean,',
        "parse_is_exact",
    ),
]


def run_mutant(name, file, find, replace, harness):
    path = os.path.join(REPO, SRC, file)
    with open(path, encoding="utf-8") as f:
        original = f.read()
    if original.count(find) != 1:
        print(f"::error title=Kani mutants: stale mutant::{name}: the text to replace occurs "
              f"{original.count(find)} times in {SRC}/{file}, expected exactly once. "
              f"Update the mutant in scripts/ci/kani-mutants.py.")
        return False
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(original.replace(find, replace))
        proc = subprocess.run(
            # --exact wants the full path; proofs live in `<module>::proofs`.
            ["cargo", "kani", "-p", CRATE, "--harness",
             f"{os.path.splitext(file)[0]}::proofs::{harness}", "--exact",
             "--output-format=terse"],
            cwd=REPO, capture_output=True, text=True)
    finally:
        with open(path, "w", encoding="utf-8") as f:
            f.write(original)
    out = proc.stdout + proc.stderr
    if proc.returncode != 0 and "VERIFICATION:- FAILED" in out:
        print(f"killed    {name}  (by {harness})")
        return True
    if "VERIFICATION:- SUCCESSFUL" in out:
        print(f"::error title=Kani mutants: survived::{name}: {harness} still verifies with the "
              f"gate broken, so it does not check what it claims to.")
    else:
        print(f"::error title=Kani mutants: no verdict::{name}: Kani gave no verdict for "
              f"{harness} (exit {proc.returncode}); the mutant may not compile.")
        print(out[-3000:])
    return False


def main(argv):
    if argv[1:] == ["--list"]:
        for name, _file, _find, _replace, harness in MUTANTS:
            print(f"{name}\t{harness}")
        return 0
    wanted = set(argv[1:])
    unknown = wanted - {m[0] for m in MUTANTS}
    if unknown:
        print(f"unknown mutant(s): {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2
    selected = [m for m in MUTANTS if not wanted or m[0] in wanted]
    results = [run_mutant(*m) for m in selected]
    print(f"{sum(results)} of {len(results)} mutants killed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
