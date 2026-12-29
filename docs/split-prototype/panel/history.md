# Panel vote: change history lens

## 1. Vote
F > E > D > A > B > C. Confidence in F: medium.

F = A's build tuning now, then an E-sized split of about 14 crates, with admin handlers in their own crate and proxy, scan and services as siblings instead of a chain.

## Method
- 600 most recent first-parent commits on origin/main touching backend/src/*.rs (2026-10-29 to 2026-12-23); 1,200 (back to 2026-08-09) as a check. History reaches the January root commit; no shallow boundary commit lies on main.
- Each file is mapped to a crate, and downstream crates are counted. Cost is source bytes at origin/main: production bytes for the library, all bytes for the test build. HEAD has 23.4 MB production and 32.5 MB test code in backend/src.
- Lines are classed as production or test by finding `#[cfg(test)]` and `#[test]` items, plus known test file names. Only a few commits were spot-checked by eye.
- "Chain" = core < identity/storage/parsers < proxy < scan < services < formats < app. "Siblings" = proxy, scan and services do not depend on each other, and formats depend on proxy only.

Mapping (sim.py): core (config, error, util, models, telemetry, proto), db (migrations), storage, parsers (formats/), identity (auth services, middleware), proxy (proxy, upstream, cache, age gate, curation; proxy_helpers.rs), scan, services (the rest), format handlers (2 crates in E, 15 families in D), admin handlers (inside app in E), app, bin.

## 2. Facts

### Share of the test build redone per commit, 600 commits (simulated)
| Layout | <=25% | 25-75% | >75% | Mean |
|---|---|---|---|---|
| A | 1.2 | 0.7 | 98.2 | 98.6 |
| C, core only | 1.2 | 0.7 | 98.2 | 96.8 |
| B | 2.5 | 21.2 | 76.3 | 85.1 |
| E | 7.2 | 36.0 | 56.8 | 73.2 |
| D | 19.0 | 29.8 | 51.2 | 69.0 |
| D, siblings | 19.0 | 37.8 | 43.2 | 57.5 |
| F, chain | 17.3 | 31.0 | 51.7 | 70.5 |
| F, siblings | 17.3 | 39.0 | 43.7 | 59.7 |

With 1,200 commits the means are E 74.8 and D 70.4.

- Format crate count barely matters: 2, 6 and 15 give 70.5, 69.4 and 69.0.
- E's small share is understated by the 25% cut-off: an npm edit costs 33% in my E model (brief's timings: 28%). At a 35% cut-off E has 18.8% small commits.

### Is the 20-commit replay representative?
On average, yes. The model gives those 20 commits 71% (E) and 67% (D); the brief's timings imply 67% and 61%. Across 60 separate 20-commit windows, D's small share ranged from 0 to 50% and E's mean from 59 to 91%, so 4 of 20 alone proves little.

### Co-change (read in history)
- 81% of commits touch shared crates; 37% touch a format and shared code; 10% touch formats only (60 of 62 of those, one family).
- proxy_helpers.rs changes with proxy_service.rs in 26 commits, repositories.rs 21, oci_v2.rs 21, pypi.rs 19, maven.rs 15, npm.rs 13.
- Most changed in production code: repositories.rs 80, proxy_helpers.rs 76, oci_v2.rs 57, proxy_service.rs 49, main.rs 46, scanner_service.rs 41, maven.rs 39, npm.rs 37, services/mod.rs 36, pypi.rs 33.

### Production versus inline tests
- 93% of commits change production code; 90% change both; 7% change tests only.
- Cargo rebuilds dependents even for an inline test edit, because the library reads the same file. Tests in separate `#[cfg(test)] mod` files avoid that.

| Mean share redone | Commit, today | Commit, tests moved out | One file edit, today | One file edit, tests moved out |
|---|---|---|---|---|
| A | 98.6 | 97.0 | 96 | 85 |
| B | 85.1 | 82.1 | 69 | 53 |
| E | 73.2 | 69.5 | 52 | 34 |
| D | 69.0 | 65.3 | 43 | 28 |

Testing only the owning crate costs about 42% (B), 13% (E) or 9% (D) of a full test build, excluding changed upstream crates.

### Sensitivity (mean, E / D)
| Subset | Commits | E | D |
|---|---|---|---|
| All | 600 | 73.2 | 69.0 |
| No commits over 25 Rust files | 591 | 72.9 | 68.7 |
| No commits over 10 | 547 | 71.1 | 66.6 |
| Three files or fewer | 383 | 65.5 | 59.6 |
| No manifest changes | 575 | 72.0 | 67.7 |
| No release, backport, revert, bump, security titles | 568 | 72.3 | 68.0 |
| Fixes only | 457 | 71.2 | 66.5 |
| Features only | 59 | 87.5 | 86.4 |

Bulk and release commits do not drive the answer; commit size and features do.

### Hot shared files (commits touching each, of 590 without bulk)
| File | Commits | Would splitting or freezing help? |
|---|---|---|
| proxy_helpers.rs | 88 | Splitting by family: little. 66 of 76 production edits reach broadly used items |
| proxy_service.rs | 51 | Stable interface; 73 files use it |
| test_db_helpers.rs | 44 | Yes: dev-only test crate |
| scanner_service.rs | 41 | Yes: sibling crate, small shared types below; 71 users |
| config.rs | 34 | Partly: settings per area |
| services/mod.rs | 33 | No gain on its own; usually a one-line edit alongside others |
| auth_service.rs | 27 | Split interface from logic; 31 users |
| scheduler_service.rs | 26 | Yes: move above formats; 5 users |
| sync_worker.rs | 26 | Yes: move above formats; 2 users |
| artifact_service.rs | 22 | Stable interface; 44 users |
| middleware/auth.rs | 19 | Split interface from logic |
| metrics_service.rs | 17 | Metrics per area; 52 users |
| quarantine_service.rs, scan_result_service.rs | 16, 16 | Types below, logic beside |
| backup_service.rs, migration_worker.rs | 14, 14 | Yes: move above formats; 2-3 users |

If edits to the top 10 stopped forcing shared rebuilds, D would go from 19% to 34% small and from a 69 to a 57 mean (upper bound). Moving the orchestrators up takes D from 19% to 23% small, but its mean only from 69.0 to 67.2.

### Limits
- Bytes stand in for compile time. The mapping is mine, not the prototypes' real one.
- All layouts assume the dependency cycle is already cut.
- About 4% more backend commits touch no Rust file under backend/src (lockfile, migrations and similar) and are left out.
- .sqlx changes (3% of commits) are not counted as rebuild triggers.

## 3. Strongest argument against F
Even with siblings, 44% of commits redo over 75%. The sibling gain needs interface work in the most-edited files, inside a cycle holding about 81% of the code (brief). If that stalls, F performs like E. The project's own gate (median <=50% and 35% of commits at <=25%) fails for every layout I modelled.

## 4. Cheapest experiment
Replay 60 commits, stratified by area, on the E prototype with proxy, scan and services made siblings. Average above about 65% of a full build: I switch to E, or to A if E's full-build gain also shrinks. Below 60%: F confirmed.

## 5. First three steps
1. Apply A's tuning. Move inline tests of the hottest files into separate `#[cfg(test)] mod` files, starting with proxy_helpers.rs, proxy_service.rs, scanner_service.rs.
2. Move test_db_helpers.rs to a dev-only crate; move scheduler_service, sync_worker, backup_service, migration_worker above formats; split config.rs by area.
3. Break the links between proxy_service, scanner_service and quarantine_service by moving shared types down. Then cut the crates together and add the layout to scripts/dev/impact.py as a regression check.

Scripts and data: extract.py, sim.py, go.py, go2.py, hot.py, dep.py, f.py, g.py, c.json, size.json in this folder. dep.py stops with an error in its last section; f.py replaces that section.
