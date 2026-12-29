# Panel vote: CI and build caching lens

## 1. Vote
F > C > E > A > D > B. Confidence: medium.
F = option C, plus: fix the slow CI jobs first, and ship crate-aware CI with the first cut. Aim for E-sized crates, not 24.

## 2. Deciding facts

### PR time is mostly compile, and compiles are swapping (measured; 48 successful PR runs, 22-25 Dec)
- Wall about 22 min when nothing queues; overall p50 29, p90 102.
- Worst heavy-job queue per run: p50 4, p90 57 min. About 140-155 job-minutes per run, so bursts queue.
- p50 job time: Check Rust 17.5, handlers-1 17.5, services-2 17.2, handlers-2 15.2, router 14.8, handlers-3 13.2, services-1 12.8, bins 11.3, Windows check 9.1, integration 22.3 (16 of 48 runs).
- p50 build / test steps: handlers-1 10.5 / 5.6; services-2 6.9 / 8.1; integration 9.9 + 1.4 build, 9.4 run.
- Clippy in four warm-cache runs: pass 1 about 3 min, profiling pass about 3, unit-test pass 10-12, at the 12.9 GiB cap with about 7.5 GiB swap.
- Two runs of 22 Dec (50960695983, 50932263432) had no rust-cache; the warm runs read were full hits.
- Sample is successful runs only; re-run attempts show shorter walls.

### Tuning helps but has a floor (measured on hosted amd64, backend crate only)
| Commit's runs (CI / Docker Publish) | `ci` profile | `release` |
|---|---|---|
| 51493429273 / 51493429124 | 22m42 | 30m08 |
| 51459792685 / 51459792361 | 17m19 | 30m15 |
| 51226419403 / 51226419312 | 16m54 | 31m43 |
| 51500851267 / 51500851255 | 18m56 | 36m11 |
- 25-48% less, but `ci` also drops LTO and uses opt-level 2, so this is not codegen units alone.
- The brief's 29m to 15m codegen-unit result is from a split layout; do not assume it for today's crate.
- ci.yml records that the handlers-1 peak comes before LLVM: codegen units, linker and debuginfo do not lower it.

### Content-hash reuse on GitHub needs the split (read in source and docs)
- rust-cache drops workspace crates by default; keeping them fails on fresh checkout mtimes. Cargo checksum freshness is still an open tracking issue (rust-lang/cargo#14136).
- sccache hashes content, but caches library crates only. Test harnesses, binaries and integration tests are never cached (mozilla/sccache docs/Rust.md and src/compiler/rust.rs).
- Build once and share between jobs saves duplicates in one run only, and recreates the all-tests compile (30 GB in the brief).
- Bazel caches test results but needs the same split plus a remote cache.
- What works: sccache for libraries, plus skipping a crate's tests when its dependency-closure hash already passed on main.
- Forks (118 of 139 open PRs) can read main's cache, not write it. Cache use: 5.5 GB of the default 10 GB.

### Reuse is modest
26 of the last 200 backend commits touched only handlers or formats, excluding proxy_helpers, handlers/mod.rs and manifests (measured). Agrees with the brief's 4 of 20.

### Releases get parallelism, not reuse
- Docker recompiles all workspace code whenever backend/ changes. ak-build-info embeds the commit and, in release builds, the clock.
- Issue 6174 asks for no restored cross-run cache in release binaries.
- Arm64 backend compile: 27-45 min. The 23 Dec candidate waited 69 min for images.
- v1.13.4 Mac binaries: 77 min (arm64) and 92 min (Intel). PR 7475 has since moved binary builds to the candidate.

### Estimated effect (judgement, not measured)
| Option | PR, no queue (now ~22) | Arm64 image compile (now ~40) |
|---|---|---|
| A | 17-19 | 25-32 |
| B | 18-20 | 30-35 |
| C, early steps | 16-19 | 30-38 |
| E | 14-16; ~10 leaf edits with test skipping | 18-24 |
| D | 14-17; ~9 leaf edits with test skipping | 22-27 |

### What breaks when code moves
- Shards: `ak_test_shard` is set only by backend/build.rs; the 884 gated lines would silently compile to nothing in a new crate.
- .config/nextest.toml matches module paths; renamed modules lose serialization without an error.
- 266 files mention test_db_helpers; `cfg(test)` items do not cross crates.
- About 80 CI, script and Docker files name backend paths or the package. Keep files in place (issue 6762's recipe).
- Coverage: path normalization is already in the draft PR's merge-lcov.py.

## 3. Strongest argument against my choice
Most PRs touch shared code, so they gain only the cold-compile improvement, perhaps 6-8 min. In bursts queueing costs far more; cutting job-minutes inside one crate could help sooner with no migration risk.

## 4. Cheapest deciding experiment
Existing E prototype on a hosted 16 GB runner, workspace crates cold: clippy on all targets, plus the slowest instrumented test leg. Both under 10 min without heavy swap: go ahead. Either above about 14 min: I switch to A.

## 5. First three steps
1. Tune now. ci.yml: split clippy's unit-test pass into two shard groups. test-shards.py: rebalance handlers-1 and services-2. Trial codegen-units = 4 on today's crate; check server speed before shipping.
2. Crate-aware CI before any cut. Share the shard cfg; add a test-count check against main; derive affected crates from cargo metadata, failing open to a full run; full runs in the merge queue. Pass build info in from the binary (debian.rs, health.rs, metrics_service.rs).
3. Extract one path-anchored core crate (config, models, errors, utilities) with sccache written only from main. Continue only if hosted p50 and job-minutes both fall.
