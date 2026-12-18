# Backend build performance

The measured numbers behind the build-decoupling work (#6736, PR #6743): how
long the edit-build-test loop and CI take, how they were measured, and how to
measure them again. The raw samples are in
[`build-performance.json`](build-performance.json).

Rules for every number here (decision record rev. 2):

- Local numbers come from greyhorn through `akbuild`, one slot (8 CPUs, a
  32 GiB cgroup cap), with nothing else running on akbuild, n=5 per mode,
  reported as median and p90.
- Memory is the cgroup's `memory.peak` (page cache included), not VmHWM.
- CI numbers come from the Actions API (`scripts/ci/build-metrics-report.py`)
  and say how many runs they rest on. Hosted runners vary 10-20% run to run.

## The local loop: incremental compilation on vs off

Cargo's dev and test profiles are incremental by default, so a plain local
setup already gets the "on" numbers below. The "off" numbers are what a setup
that turned incremental off pays: CI and akbuild export `CARGO_INCREMENTAL=0`,
and so do some contributors' shells. `scripts/dev/t` asks for incremental
through `CARGO_PROFILE_{DEV,TEST}_INCREMENTAL=true` (which beats a cargo config
that disabled it, not an exported `CARGO_INCREMENTAL=0`, which it reports).
The comparison says what an incremental-off setup gives up, not what this PR
changes for a default one.

What a contributor waits for after a one-line edit in a test body (the best
case: a production edit also recompiles the library for every shard that is
built). File: `backend/src/api/handlers/alpine.rs` (shard handlers-1, 145
tests). Samples alternate off, on, off, on, so both modes see the same load.
sccache was off for both modes. Every edit carries a per-run nonce, so no
compile can be answered from an earlier run.

Run bl2-lbi3, greyhorn, 2026-12-03 08:31 to 09:36 (-06:00), source `094fcce7`,
rustc 1.98.0. The host load logger recorded no other akbuild job during the
run (131 of 131 samples).

| Command | Incremental off: median (p90) | Incremental on: median (p90) | n |
|---|---|---|---|
| `scripts/dev/t alpine.rs` (check, shard test build, 145 tests) | 370.2 s (380.2 s) | 66.3 s (69.6 s) | 5 + 5 |
| `cargo check -p artifact-keeper-backend --lib` | 108.1 s (109.0 s) | 23.6 s (25.1 s) | 5 + 5 |
| Cold `scripts/dev/t` from an empty target dir | 507.7 s | 555.9 s | one ordered pair (off first) |
| Target dir after the run | 4.9 GB | 13 GB | |
| Job cgroup memory.peak (cumulative over the job, page cache included) | 21.8 GB after the first cold build; the slot's 32 GiB cap from the second cold build on | | |

```mermaid
xychart-beta
    title "scripts/dev/t after a one-line test edit (s), alpine.rs, n=5 per mode"
    x-axis ["1", "2", "3", "4", "5"]
    y-axis "seconds" 0 --> 400
    bar [372.3, 370.2, 385.4, 364.9, 364.4]
    bar [69.1, 69.9, 65.3, 66.1, 66.3]
```

```mermaid
xychart-beta
    title "cargo check --lib after a one-line test edit (s), n=5 per mode"
    x-axis ["1", "2", "3", "4", "5"]
    y-axis "seconds" 0 --> 120
    bar [109.4, 108.1, 108.1, 107.7, 108.5]
    bar [26.0, 23.7, 23.6, 23.5, 23.6]
```

In both charts the first series is incremental off and the second is
incremental on, sample by sample. A p90 over n=5 is an interpolation between
the two slowest samples; the charts show every sample.

```mermaid
xychart-beta
    title "Cold scripts/dev/t, empty target dir (s), n=1 per mode"
    x-axis ["incremental off", "incremental on"]
    y-axis "seconds" 0 --> 600
    bar [507.7, 555.9]
```

Reading it:

- With incremental, the loop after this edit takes about a fifth of the time
  (370 to 66 s), and so does `cargo check` (108 to 24 s). The edit is in a
  test body, the near-best case; a production-code edit recompiles more.
  Incremental costs 9% more on one cold build (n=1) and 2.7x the disk.
- A default cargo setup already has it. CI keeps `CARGO_INCREMENTAL=0`, and
  no committed incremental setting changes (the dev-profile debuginfo
  settings in Cargo.toml do reach the test profile; CI's cache keys shift
  once).
- sccache and incremental, tested on a toy crate with sccache 0.19.0 and
  0.20.1: with the default profile, or with `CARGO_PROFILE_DEV_INCREMENTAL=true`,
  cargo passes `-C incremental` and sccache runs the call (it does not cache
  incremental compiles). With `CARGO_INCREMENTAL=1` set, both versions
  refuse every rustc call ("incremental compilation is prohibited"); 0.20
  accepts `SCCACHE_ALLOW_INCREMENTAL=1`, 0.19 has no such switch. So
  `scripts/dev/t` never sets `CARGO_INCREMENTAL`.

Footnotes:

- bl2-lbi2 (07:36 to 08:23) gave the same incremental-on numbers (65-72 s,
  24-26 s). Its incremental-off numbers are not usable: with sccache on, its
  edits were byte-identical to an earlier run's, and the off-mode check came
  from the cache (12.1 s).
- Two incremental-off samples taken while two other builds ran (424.4 s and
  433.5 s, bl2-lb0) are left out.

## CI: the PR critical path

Baseline: `scripts/ci/build-metrics-baseline.json`. It covers 7 days of
completed `ci.yml` runs before this work, with 86 same-repo PR runs (72
successful). Branch: the PR #6743 runs listed below. That is n=5, so read the
comparison as indicative, not as a p50.

| Metric | Baseline, same-repo PRs: p50 (p90) | PR #6743 runs |
|---|---|---|
| Router leg, build step | 979.5 s (1303.5 s), n=86 | 459, 596, 488, 713, 737 s |
| bins leg, build step | (inside router) | 483, 618, 626, 612, 489 s |
| Check Rust clippy (profiling check included) | 691.5 s (960.9 s), n=84 | 641, 898, 910, 689, 708 s |
| Run wall time to CI Complete | 22.9 min (28.2 min), n=71 successful first attempts | 18.6, 24.9, 18.4 min (n=3 successful runs); also 17.3 min on run 1, which failed in services-2 |

```mermaid
xychart-beta
    title "Router leg build step (s): baseline p50 and p90 (n=86) vs PR #6743 runs (n=5)"
    x-axis ["base p50", "base p90", "run 1", "run 2", "run 3", "run 4", "run 5"]
    y-axis "seconds" 0 --> 1400
    bar [979.5, 1303.5, 459, 596, 488, 713, 737]
```

What it does and does not do:

- **What it does:** moving `--bins` out of the router leg shortens the
  critical path. It does not reduce compile work: the bins leg compiles the
  non-test library plus `main.rs`'s harness, which the router leg used to.
- **Effect on PR wall time:** about 3 to 4 minutes on PRs that skip the
  integration tests, as an estimate, not a measurement over 20 runs. Before
  the change the router leg finished at a median of about 20 min (baseline
  above), and in 91 sampled runs the next-longest job finished at a median
  of 16.5 min on the 59 runs without integration tests (decision record
  rev. 2). Router now finishes with the other legs, so the critical path
  falls to that 16.5 min. On the 32 runs with integration tests, the next
  job finished at 20.4 min, so they gain about nothing.
- **What now finishes last:** handlers-2, router or Check Rust's clippy,
  which has a pass that lints every unit test in one rustc. Per-leg test
  linting is the next CI cut.

## Stage 2 invariants

`cargo nextest list` for every leg, and the OpenAPI export, at the stage-2 base
(`43208288`) and at each stage-2 commit (greyhorn, bl2-s1 and bl2-s2):

| | Base | Each stage-2 commit |
|---|---|---|
| Tests (router, bins, handlers-1/2/3, services-1/2) | 23616 | 23618 |
| Test names removed | | 0 |
| Test names added | | 2 (`api::app_state_builder_tests::*`) |
| OpenAPI export | sha256 f84289d6eaa910bd, 1715975 bytes | identical |

Each commit on the branch also builds on its own: `cargo check --locked
--workspace` with no warnings, plus `test-shards.py check` and `layering.py
check`. Run bl2-rx.

## Gate G1: history replay

`python3 scripts/dev/impact.py --rev origin/main --commits 300` (simulation in
source bytes, no builds). Full table and charts are on #6736. G1 fails in every
sibling layout (best case v3: test-build median 49.9%, 20.3% of commits at 25%
or less, against at most 50% and at least 35%). So #6743 does not invert
AppState or cut sibling crates.

## How to measure again

- Local loop (one akbuild slot, nothing else running):
  `FILE=backend/src/api/handlers/alpine.rs N=5 scripts/perf/loop-bench-interleaved.sh`
  with `RUSTC_WRAPPER=` set, so sccache cannot answer either mode.
- CI: `python3 scripts/ci/build-metrics-report.py --days 7 --baseline scripts/ci/build-metrics-baseline.json`
  (the nightly Build Metrics workflow runs the same).
- Replay: `python3 scripts/dev/impact.py --rev origin/main --commits 300 --json out.json`.
