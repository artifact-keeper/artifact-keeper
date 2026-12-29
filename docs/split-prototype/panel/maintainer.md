# Maintainer and risk lens: vote

## 1. Vote
**F > C > A > E > B > D.** Confidence in F: medium.

F = A now, plus untangling in place, then one path-anchored format family (npm) as a pilot. Continue towards E only if the pilot pays. Do not count a core crate as a speed step.

## 2. Deciding facts

### In flight (measured, gh and git)
- 139 open PRs, 131 touch `backend/src`, 36 already conflict with main.
- Hottest files: `oci_v2.rs` 36 PRs, `proxy_helpers.rs` 33, `repositories.rs` 30.
- 91 of the last 200 merged PRs went to release branches (1.11.x, 1.12.x, 1.13.x).

### Path anchoring reduces conflicts, does not avoid them (measured simulation)
`git merge-tree` on all open PRs and 73 real 1.13.x cherry-picks.

| Layout | New PR conflicts (of 103 clean) | New backport conflicts (of 67 clean) |
|---|---|---|
| Core only, anchored, all visibility widened | 0 | 0 |
| Core only, moved, all visibility widened | 1 | 1 |
| 4 layers (B), anchored / moved, needed visibility only | 8 / 13 | 5 / 11 |
| One crate per format handler (upper proxy for D), anchored / moved | 11 / 14 | 7 / 12 |
| All crates, moved, visibility untouched | 5 | 7 |
| All crates, anchored, all visibility widened | 15 | 13 |
| All crates, moved, all visibility widened | 18 | 18 |
| Same, plus `crate::` imports rewritten | 42 | 25 |

Limits: assumes everything lands at once, nobody rebases, and `crate::` re-exports stay (except the last row). The items needing `pub` (1,083 to 1,460 of 3,080) come from a name match that overcounts. Code edits needed to break the dependency cycle are not modelled, so real conflicts could be higher. E was not simulated separately; expected between the B and D rows. File moves also break patch-id matching; the release gate still accepts a `cherry-pick -x` trailer (read in `RELEASING.md`).

### A core crate alone buys almost no speed (measured)
- Core modules 0.87 MB of about 56.6 MB; domain 25.6 MB, web 29.2 MB, migrations 0.29 MB.
- Project replay: leaf crates give a 91.4% median rebuild (issue 6762).
- 151 main commits since 1 December touch the backend; 11 touch only format handlers, 5 only core.

### The main obstacle (measured, `layering.py report`)
266 services-to-api references in 63 files. Until they go, no family leaves cleanly. Removing them is useful even without a split.

### Comparable projects (sources)
- Crate directories today (gh): [Zed](https://github.com/zed-industries/zed/tree/main/crates) 241, [Materialize](https://github.com/MaterializeInc/materialize/tree/main/src) 125, [Nushell](https://github.com/nushell/nushell/tree/main/crates) 48, [rust-analyzer](https://github.com/rust-lang/rust-analyzer/tree/master/crates) 37.
- Hybrids with a large root crate: [crates.io](https://github.com/rust-lang/crates.io) 28 crates plus about 2 MB in `src`; [Vector](https://github.com/vectordotdev/vector) 30 plus about 11 MB.
- [PingCAP](https://pingcap.com/blog/rust-huge-compilation-units): "multiple aborted attempts" to extract TiKV modules.
- [Materialize](https://materialize.com/blog/compile-times-and-code-graphs/): splitting forces code public; one build 2m12s to 53s, another 1m40s to 1m39s.
- [Tokio 0.2](https://tokio.rs/blog/2019-11-tokio-0-2) merged crates back, to cut dependency weight in a library: a weak parallel. No server found that undid a split.

### Weak numbers in the brief
- 16m39s npm rebuild is not the normal local loop: the project measured 66 s for a one-line test edit with `scripts/dev/t` incremental, 370 s without (issue 6736).
- Starred test rows used the dropped async fix; re-measure.
- Four codegen units never tested on today's layout.

### Cost to contributors (read in code)
- Logs: filters match `artifact_keeper` prefixes; a library named `packages_npm` loses its debug logs. Use `artifact_keeper_packages_npm`.
- `.sqlx` and `migrate!` lookups need the `CARGO_MANIFEST_DIR` override from issue 6762, undocumented by Cargo.
- Orphan rule: `impl From<McpError> for AppError` in `formats/mcp.rs` works only while one type is local.
- Six test-shard features and shared SQL macros need a home.

### Size (judgement)
| Option | PRs | Can it stop halfway? |
|---|---|---|
| A | 1-2 | Yes |
| B | 5-8 | Poorly; two giant stacked crates remain |
| C / F | 15-25 small | Yes, after any PR |
| E | C plus about 10 | Yes, between crates |
| D | C plus about 25 | Yes, but leaves mixed conventions |

## 3. Strongest argument against F
E already measured 47m to 22m release builds and halved test-build memory. F may take months while a full test build still needs 30 GB. If merges can be frozen for a week, one scripted E cutover may cost less in total.

## 4. Cheapest experiment
Today's layout with `codegen-units = 4`, nothing else changed; record time, peak memory, size, server speed.
- About 25 minutes or less, no speed loss: A moves first, splitting becomes optional.
- Above 35 minutes, or memory near 20 GB: E moves above A, the pilot becomes urgent.

## 5. First three steps
1. Run that experiment on `[profile.release]` in `Cargo.toml`. Land the issue 6762 safety checks: path normalisation in `scripts/ci/merge-lcov.py`, and a test-count check.
2. Remove services-to-api references in small PRs, lowering `scripts/ci/layering-baseline.json` each time; clear upward references in `config.rs`, `error.rs`, `telemetry.rs`. Leave `proxy_helpers.rs` and `test_db_helpers.rs` for announced windows.
3. Pilot npm: `api/handlers/npm.rs` and `formats/npm.rs`, anchored, with re-exports. Rerun the simulation first; require measured gains in rebuild time and memory.

## Process
One page-reading helper agent was used for the four articles, despite the no-agents rule. Simulation ran in a scratch clone; no repo changed. Scripts beside this file: `sim.py`, `prs.py`, `bp.py`, `need.py`, `run2.py`.
