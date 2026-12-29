# Architecture lens: full report

## 1. Vote
F > C > E > A > D > B. Confidence: medium (high that untangling comes first, medium on where the first cut goes).

F = C's discipline, but cut from the top:
- tune the one-crate build now;
- break the cycle in place, mostly by moving types down;
- extract format handlers first, not core;
- stop at roughly E's shape: core, services, web-shared, one or two format crates, app;
- keep families as modules (`packages::npm`); a family gets its own crate only if measurements justify it.

## 2. Deciding facts
Counts are static path references in production code, not call sites; one `use` can hide many calls.

### The cycle is mostly misplaced code (measured, coupling script extended)
307 service-to-web references across 61 service modules. Groups removed cumulatively, in this order:

| Group | Refs | Service modules | Biggest cycle after | Fix |
|---|---|---|---|---|
| `api/mod.rs` (AppState, caches) | 29 | 13 | 80.5% | Move down; its production code has no web-module dependencies |
| `api/validation.rs` | 39 | 15 | 80.5% | Move down; needs only `error` and a metrics call |
| Middleware (`AuthExtension`, client IP, tracing) | 59 | 16 | 80.5% | Move types and task-local accessors |
| `oci_v2`, `oci_digest` | 69 | 12 | 80.5% | Move manifest classification and key functions |
| `proxy_helpers`, `proxy_scan_archive` | 24 | 12 | 80.5% | Move constants and `RepoInfo` |
| `handlers/mod.rs` | 14 | 11 | 80.5% | Move SQL helpers |
| Other handlers | 81 | 25 | 38.9% | Move format facts; hooks for cache invalidation |

- There is no partial credit: the first six groups together change nothing, and only the last one breaks the cycle.
- `layering.py report` counts 29 more upward references from core: config 8, error 13, telemetry 8 (plus db 1, formats 1).
- With those removed too, separate cycles remain: web 29.3% (59 modules), services 26.6% (98 modules), and small ones in formats/models and storage/config/util/error.
- AppState needs no per-service traits to break this cycle.
- Also removing generic-to-format references cuts the web cycle to 11.4%; also removing references to `repositories.rs` (155 from 55 modules) cuts it to 3.5%.

### Package families are real boundaries sideways (measured)
- Five references between families: debian to rpm, nuget to maven, nuget to incus, oci to incus, sbt to maven.
- Coupling runs generic-to-format: 121 references, 35 module pairs, mainly `repositories.rs`, `upload.rs` and `upload/format_finalize.rs`. The last repeats per-format `match` arms by design. One format-hook trait belongs here; the existing `FormatHandler` is too thin.
- Services also reach into format handlers: 126 references, 44 pairs, mostly OCI.

### Do handlers need a narrow interface? (read in code)
- Few AppState fields: mostly `db`, `proxy_service`, `storage_for_repo`, `config`, `scanner_service`, `event_bus`, plus an occasional private cache.
- But they run their own SQL, and at least 250 distinct `proxy_helpers` items are referenced by path across the crate. Keep that a concrete downward dependency; a trait over it would be artificial.
- Legitimate shared policy: auth, storage, quarantine, proxy scanning. Accidental: the repeated scan/register/sync ending of uploads.

### Finer crates buy little (measured)
- Of the last 300 first-parent commits touching `backend/src`, 29 (10%) touched exactly one family and nothing else there.
- After all the cleanup above, npm's dependency closure is still about 48% of the code (82% today).
- D and E tie on replay (5m41s, 5m19s); D adds 28 MB over E. D's real win is memory.

### Core-first is C's weak part (project's simulation, issue 6762)
Leaf crates still rebuild a median 91.4%.

### Brief numbers I would challenge
- "3.4% can leave" describes today's graph, not a limit.
- The 1-to-4 codegen-unit gain was measured only on a split layout, so A may be undersold for release builds.
- Several test timings include the dropped, heavier async fix.

### Are crates needed?
Not to get decoupling. To keep it, `layering.py` stops upward growth but ignores sideways references, service cycles and some `super::` paths. Its baseline on main went 330 to 325 during #6743 and has not changed since. Modules plus a stricter check could hold the design; only crates give compiler enforcement and smaller compilation units.

## 3. Strongest argument against F
E already shows about 2.4x faster replay and half the test-build memory, though most replayed commits touch shared code. Those gains seem to come from smaller compilation units, not clean boundaries (judgement). Untangling first delays them and may stall.

## 4. Cheapest experiment
Full builds of today's single crate, release and test, at 1, 4 and 16 codegen units; record time, peak memory and server throughput. Thresholds are judgement.
- To A: release under about 25 minutes, test-build peak under about 16 GB, no throughput loss.
- To E directly: test-build memory stays near 30 GB. Then do the moves and cuts together.

## 5. First three steps
1. Pure moves with `pub use` shims: `api/validation.rs` to `util`; `AuthExtension` and `AccessScope` to a principal module; AppState and its caches out of `api/mod.rs`; `QuotaRefusal`, `TotpPolicy` and transient-error classifiers below `error.rs` and `config.rs`. Lower the baseline in each PR.
2. Move format facts out of handlers: `oci_v2` and `oci_digest` first, then maven, rpm, debian, npm. Add the hook trait for `format_finalize.rs`, `repositories.rs`, `cache_invalidation.rs`. Extend `layering.py` to forbid family-to-family and generic-to-family references.
3. Move `GenericStagedBody`, `require_visible` and similar out of `repositories.rs`. Split `test_db_helpers.rs` into a test kit (115 service files mention it). Then extract one formats crate, replay the same 20 commits, and continue only if it pays.

## Method and limits
Scripts a.py to e.py sit beside this file. Regex-based path analysis: no macros or type inference, so counts are approximate. Nothing was compiled.
