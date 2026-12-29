# Compiler and build performance lens

**Vote: F > C > E > A > D > B. Confidence in F: medium.** No builds were run for this report.

F has three parts:
- Tune the build now.
- Untangle in place.
- Then cut sibling crates towards E's roughly 11-crate shape, with the go/no-go gate on the first *sibling* cut, not on core.

Plain C would probably stop too early. The project's replay of its leaf-crate layout still rebuilds a median 91.4% ([#6762](https://github.com/artifact-keeper/artifact-keeper/issues/6762)).

## Deciding facts

**1. Memory needs a split** (project measurement, [#6336](https://github.com/artifact-keeper/artifact-keeper/issues/6336), PR #6334)
- One CI test shard uses 11.5 GB after borrow checking and 18.0 GB after monomorphization collection, both before LLVM.
- Codegen units, debug info and the linker therefore don't move that peak. Linking takes 6 s and already uses lld.
- sqlx macros are already built at opt-level 3, with about 550 checked query uses. Little is expected there.

**2. Option A may get much of the release *time* gain** (project measurement; the size of the gain is judgement)
- Going from 1 to 16 codegen units with thin LTO unchanged cut the macOS release leg from 178 to 69 min (`release-binaries.yml`). That runner was swapping, so expect less on Linux.
- Keep `lto = "thin"`. `false` still means thin-local LTO, and `"off"` disables LTO ([Cargo docs](https://doc.rust-lang.org/cargo/reference/profiles.html)).

**3. The "Today" rebuild rows look non-incremental** (inference)
- 13-17 min is about the same as the 13m49s full build.
- The project measured 370 s without incremental and 66 s with it, for a one-line test edit in one shard (`docs/development/build-performance.md`). That is a near-best case and a smaller scope than the brief's full test build.
- The split's local edit advantage is therefore unproven. Its advantage for CI, which sets `CARGO_INCREMENTAL=0`, stands.

**4. There may be a better remedy than boxing, but not on the pinned 1.98.0** (compiler source; untested here)
- `share-generics` is off by default at opt-level 2 and 3, and on at 0, 1, s and z. Async duplication is thus mainly an optimized-build problem.
- Since 1.91, public free async functions also compile their body in the defining crate ([#143290](https://github.com/rust-lang/rust/pull/143290)). Without sharing, downstream crates still compile their own copy.
- Rust 1.101 (released 24 December) makes `#[inline(never)]` on an `async fn` apply to its `poll` body ([#149245](https://github.com/rust-lang/rust/pull/149245)). The compiler lets `inline(never)` instances be reused across crates even without `share-generics`.
- That should avoid both the allocation and the duplicate. On 1.98 the attribute only reaches the outer constructor.
- Catch: the automatic body compilation covers free functions, not methods. A method never polled in its own crate may still be duplicated.

**5. Nightly-only options are not usable now** (source)
- The parallel front end is [on by default only on nightly](https://blog.rust-lang.org/2026/11/16/enabling-parallel-frontend-on-nightly/), with 2 threads. The post reports mean gains of 22% for check and 12.5% for optimized builds, and warns of higher memory use.
- `-Zshare-generics` and [Cranelift](https://nnethercote.github.io/perf-book/build-configuration.html) also need nightly.

**Weak numbers in the brief**
- B has no async fix, so its row is not comparable.
- The starred rows use the dropped heavy fix.
- The 29m to 15m codegen-unit result is from a split layout, not today's.
- `impact.py` re-run for siblings-v3 over 300 commits: median test rebuild 55.9%, and 25% of commits rebuild everything. It models a different layout from E, but it argues against expecting npm-edit savings generally.

## Strongest argument against F

Option A plus incremental builds may remove most of the *waiting*. The rest is a memory problem that shards and swap already contain. Against that, F costs months of refactoring across many open PRs. If larger runners were acceptable, A alone could win.

## Cheapest experiment

Build **today's** layout in release with 1, 4 and 16 codegen units on the same 4 CPUs. Record time, peak memory, size and requests per second. Add one incremental npm-edit rebuild of the full test build.
- **A moves to first** if release is about 22 min or less, server speed is within 1-2%, and the incremental rebuild is under about 3 min, provided 20-30 GB peaks are acceptable.
- **E moves up** if release stays above 35 min.

## First three steps

1. **Tune:** run that experiment, then set `codegen-units` in the root `Cargo.toml` `[profile.release]`. Keep thin LTO. Leave `[profile.ci]` alone apart from one trial of `lto = "off"`.
2. **Toolchain:** bump `rust-toolchain.toml` and the matching workflow pins to 1.101 in their own PR. On the split prototype, replace the 83 boxed functions with `#[inline(never)]`, then compare size and duplicate `{closure#0}` symbols. If it works, D's size penalty shrinks and D could pass A.
3. **Untangle:** use `scripts/ci/layering.py` to drive the `services` to `api` references down. Split `test_db_helpers` and `api/handlers/proxy_helpers.rs`. Then cut one real sibling format crate and continue only if peak memory and the replay median both fall.
