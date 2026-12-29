# Backend split prototype: tools, measurements and reviews

Work in progress, kept for reference. **Not for merging.** This is the material behind the numbers in #7496 (issue #6741): a script split the backend into crates, and the result was built, tested and measured.

The split code itself is not here. The scripts generate it from a checkout, so it can be made again. It was made from main at `647fa0eab` (23 December 2026) and will need changes to run on newer code.

## Where the real work is

- #7496 (`fix/6741-backend-crate-split`, draft, for 1.14.0) untangles the layers in place. No crate is cut there yet.
- The commit before this one on this branch moves the chunked-upload driver out of `test_db_helpers.rs`. That is needed before a first crate can be cut. It is a prototype on old code and has to be redone on top of #7496.

## Contents

| Path | What it is |
|---|---|
| `audit.md`, `coupling.py` | Which modules depend on which, before the untangling |
| `comparison.md` | The results in one place. The pick at the top replaces the older one below it |
| `panel/` | The question, and six independent reviews of the options |
| `splitter/`, `splitter-tests/` | The scripts that write the crates (`gen.py`) and choose what goes where (`plan.py`, `labels.py`) |
| `boxing/` | The scripts that return boxed futures from large `async fn`s, and the size ranking they use |
| `replay/` | The last 20 backend commits, mapped to the files of each layout, to time real rebuilds |
| `bench/` | Build, test and server speed measurements |
| `results/` | The raw numbers |

The scripts expect a work folder in `$WORK` and some prepared containers. They are a record of how the numbers were made, not a tool to run as is.

## Names used in the scripts and results

| Name | Layout |
|---|---|
| `a` | One crate, as on main |
| `b` | 4 crates |
| `p2` | About 24 crates, one per package family ("grouped") |
| `s` | 11 larger crates ("S") |
| `...x` | The same with nearly all large `async fn`s boxed (about 1,765). Dropped, as it costs about 4% CPU |
| `...y` | The same with 83 boxed |
| `cgu4`, `cgu16` | 4 or 16 codegen units instead of 1 |

## Read the numbers with care

- The builds ran on shared machines, with 4 CPUs each.
- The rows marked with a star in `comparison.md` come from the `x` layouts, which would not ship.
- 16 of the 20 replayed commits touch shared code and still rebuild most of the backend.
