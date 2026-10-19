# Testing Guide

This document covers the testing infrastructure for Artifact Keeper, including unit tests, integration tests, and end-to-end (E2E) tests.

## Quick Start

### Run All Tests Locally

```bash
# The backend tests of what you changed (one shard; see "The local test loop" below)
scripts/dev/t

# E2E tests with Docker (fully automated, no human in the loop)
./scripts/run-e2e-tests.sh
```

### Run Tests in CI/CD

Tests run automatically on push/PR via GitHub Actions. See `.github/workflows/ci.yml`.

## Test Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        Test Pyramid                              │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│                      ┌───────────────┐                           │
│                      │  E2E Tests    │  Native client tests      │
│                      │  (Docker)     │  (PyPI, NPM, Cargo, etc)  │
│                     ┌┴───────────────┴┐                          │
│                    ┌┴─────────────────┴┐                         │
│                   ┌┴───────────────────┴┐                        │
│                   │  Integration Tests   │  Cargo test            │
│                   │  (PostgreSQL)        │  (API + DB)            │
│                  ┌┴─────────────────────┴┐                       │
│                 ┌┴───────────────────────┴┐                      │
│                ┌┴─────────────────────────┴┐                     │
│                │       Unit Tests          │  Cargo test          │
│                │    (Functions, logic)      │  (Isolated)         │
│                └───────────────────────────┘                     │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

## Backend Tests

### The local test loop: `scripts/dev/t`

Do not run the whole unit suite locally: one rustc holding every shard's tests
does not fit a 32 GB machine, and CI takes 18-26 min. Run the tests of what you
changed instead:

```bash
scripts/dev/t                       # files changed vs upstream/main (else origin/main), worktree included
scripts/dev/t backend/src/services/foo_service.rs
scripts/dev/t --shard services-1    # every test in one shard (or `bins`)
scripts/dev/t --print               # show what would run
scripts/dev/t -- --no-capture       # anything after -- goes to cargo nextest
```

It maps each changed file to the CI shard that owns its tests (the gate above
the test module, see "Test shards" below), builds that one shard uninstrumented
and incrementally in a target dir of its own (`target/t/<shard>`), and runs the
file's test modules with `cargo nextest`. A production file with no tests of
its own runs the test modules that name it by path (`crate::services::foo`);
`backend/tests/<name>.rs` runs that integration target; `main.rs` and `bin/**`
run the bin-target tests. The first build of a shard costs about one CI leg's
build; after that an edit recompiles the backend crate once.

Resource cost, measured on greyhorn (docs/development/build-performance.md):

- After a one-line test edit, about 66 s with incremental compilation and
  about 370 s without it. `scripts/dev/t` asks for incremental through the
  profile variables (they work under sccache too); an exported
  `CARGO_INCREMENTAL=0` turns it off, and the script says so.
- A shard's target dir is about 13 GB incremental (5 GB without), and each
  worktree has its own. `rm -rf target/t/<shard>` is always safe; it only
  costs that shard's next build.
- One shard's test build peaks at 16-19 GiB. On a 16 GB machine, use
  `scripts/dev/t --check --lib-only` (what the pre-push hook runs) and let CI
  run the tests; for a test-heavy change, `scripts/dev/t --check` compiles
  the touched shards' tests without running them.

DB-backed tests skip and report PASS without `DATABASE_URL`. With it set,
`scripts/dev/t` exports `AK_TESTS_REQUIRE_DB=1`, so an unreachable database
fails instead:

```bash
./scripts/dev.sh start
set -a; . ./.env.local-dev; set +a
scripts/dev/t
```

### Running Backend Tests by hand

```bash
# One shard, as one CI leg runs it (use nextest, not plain `cargo test`; see CLAUDE.md)
cargo nextest run --workspace --lib --features test-shard-services-1 --test-threads 8

# Run with test output shown
cargo nextest run --workspace --lib --features test-shard-services-1 --no-capture

# Run specific tests: name the file and scripts/dev/t picks the shard and filter
scripts/dev/t backend/src/services/fd_limit.rs

# Run one integration suite (#[ignore]d; requires PostgreSQL and DATABASE_URL)
cargo nextest run --workspace --run-ignored ignored-only --test integration_tests
```

The route-authorization guard (`iam_route_guard::api_v1_declarations_match_the_live_router`) is an ordinary unit test in the `router` shard. When it fails because a route was added or annotated, see "Declaring route authorization" in [CONTRIBUTING.md](CONTRIBUTING.md); the baseline is regenerated with `AK_UPDATE_AUTHZ_BASELINE=1`.

### Test Location

- `backend/tests/integration_tests.rs` - API integration tests
- `backend/src/**/*.rs` - Unit tests (inline `#[cfg(test)]` modules)

## Automated E2E Testing with Docker

Run fully automated E2E tests without any manual setup:

```bash
# Run all E2E tests in containers
./scripts/run-e2e-tests.sh

# Force rebuild containers
./scripts/run-e2e-tests.sh --build

# Clean up after tests
./scripts/run-e2e-tests.sh --clean
```

### How It Works

```
┌─────────────────────────────────────────────────────────────────┐
│                    docker-compose.test.yml                       │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ┌─────────────┐     ┌─────────────┐     ┌─────────────┐        │
│  │  PostgreSQL │────▶│   Backend   │◀────│  Native     │        │
│  │   (tmpfs)   │     │   (Rust)    │     │  Clients    │        │
│  └─────────────┘     └─────────────┘     └─────────────┘        │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

### Container Details

| Service | Image | Purpose |
|---------|-------|---------|
| `postgres` | postgres:18-alpine | Test database (tmpfs for speed) |
| `backend` | Custom (Rust) | API server |
| `pypi-test` | python:3.14-slim | PyPI native client test |
| `npm-test` | node:26-slim | NPM native client test |
| `cargo-test` | rust:1.98-slim | Cargo native client test |

### The e2e admin credential

The e2e stacks (`docker-compose.test.yml`, `docker-compose.concurrency-e2e.yml`,
`docker-compose.mesh-e2e.yml`, `scripts/*/docker-compose.yml`, `proof/compose.*.yml`)
and the scripts that log in to them all take the value from ONE file,
[`.env.test`](.env.test) at the repository root, so the stack and the scripts
cannot disagree and the password is written down in exactly one place:

* the compose files read it through each service's `env_file:`, which is
  relative to the compose file — no `--env-file` flag, no change to how you
  invoke `docker compose`;
* host-side scripts source it through `scripts/lib/test-env.sh`, which walks up
  to the same file. Scripts running inside an e2e container do not need that:
  compose has already injected the same variables from the same file.

`.env.test` is written in the syntax that is both a dotenv file and a POSIX
shell script, which is what lets one file serve both. Every assignment in it
uses `:-`, so an exported value always wins:

```bash
# Give the run a credential that exists nowhere in this repository.
export AK_TEST_ADMIN_PASSWORD="$(openssl rand -base64 24)"
docker compose -f docker-compose.test.yml --profile smoke up
```

`scripts/run-e2e-tests.sh` does that for you and prints the value so you can
drive the same stack from another shell. Unset, everything falls back to the
placeholder in `.env.test`, so an unconfigured local run still works.

These stacks are torn down with `down -v` at the end of a run and hold nothing
worth protecting — but they are also the files people copy when they start a
deployment, which is why the fallback is a placeholder that announces what it
is rather than a plausible-looking password (#3490), and why there is only one
of it (#3938: sixty copies of one password string is indistinguishable from a
leaked credential to a secret scanner). A real deployment must set
`ADMIN_PASSWORD` (or `INITIAL_ADMIN_PASSWORD_FILE`) from its own secret store;
see the root `docker-compose.yml`.

Individual scripts still honour `ADMIN_PASS` / `ADMIN_USER` if you want to
point one at a registry that is not one of these stacks.

## CI/CD Integration

### GitHub Actions

Tests run automatically via `.github/workflows/ci.yml`:

### Jobs

1. **check-rust** - `cargo fmt` and `cargo clippy`
2. **test-backend-unit-shard** - the unit tests as a matrix on GitHub-hosted
   runners: one leg per test shard (`--lib`), plus a `bins` leg for the
   bin-target tests (`--bins`). Each leg is one `cargo llvm-cov`-instrumented
   build plus its `lcov.info` (see "Test shards" below)
3. **test-backend-integration** - the PostgreSQL-backed integration suites
   (pushes and backend-touching PRs)
4. **test-backend-unit** - the required `🧪 Backend Unit Tests` check: passes
   when every shard and the integration suites passed
5. **coverage-gates** - merges the shards' reports, then the 50% floor, 70%
   new-code and duplication gates (pull requests, advisory)
6. **build-backend-image** - Container image build
7. **smoke-e2e** - Native client smoke tests
8. **security-audit** - Dependency audit

### Build and test time metrics

Every Rust CI leg uploads a `build-metrics-<leg>` artifact: the build and test
step walls, and `memory.peak` / `memory.swap.peak` of the build's cgroup and of
the job (`scripts/ci/leg-metrics.py`). The nightly **Build Metrics** workflow
(`.github/workflows/build-metrics.yml`) reports p50/p90 per leg over the last 7
days from the Actions API, same-repo and fork pull requests apart, and fails
when a p50 reaches 1.25x of `scripts/ci/build-metrics-baseline.json` (a warning
from 1.10x). Refresh the baseline in a pull request after a change meant to move
build times:

```bash
python3 scripts/ci/build-metrics-report.py --days 7 --write-baseline scripts/ci/build-metrics-baseline.json
```

The local loop has its own benchmark: `scripts/perf/loop-bench.sh` edits one
line in a test body, re-runs a command (normally `scripts/dev/t <file>`) five
times after a warm-up, and reports the median, optionally pinned to 4 CPUs and
16 GiB (`--pin`, a hosted runner's shape).

### Flaky tests: the quarantine

The blocking unit-test run never retries (`--profile ci`, `retries = 0`): past
"flakes" were real races. A test that is flaky for a reason outside the change
under review goes into `.config/quarantine.toml` with its issue, an owner and an
expiry (format in the file's header). It then leaves the blocking run and runs
in the non-blocking "Run quarantined tests" step of its leg, with the `nightly`
profile's retries, after the leg's coverage report, so they add nothing to
coverage. An entry past its `expires` date drops out of the filters (its test
is blocking again) and `check` warns. `python3 scripts/ci/quarantine.py check`
(Check Rust) fails on a malformed id, a security test (a best-effort name
denylist), a lifetime over 30 days from the first quarantine, more
than two renewals or ten entries, or a test that no longer exists. On a pull
request, `quarantine.py report` annotates every entry it adds or extends, and
warns when the same pull request also edits `backend/src`.

### Test shards

Every inline `#[cfg(test)]` test module in `backend/src` carries a shard
gate directly above it, e.g. `#[cfg(ak_test_shard = "services-1")]`, so CI can
compile and run the ~17.5k unit tests in several smaller pieces (one rustc
holding all of them peaks at ~16.7 GiB instrumented). A plain
`cargo nextest run` / `cargo test` / clippy enables no shard feature and
compiles every test, which needs more memory than most machines have; use
`scripts/dev/t` (above) instead. To reproduce one CI leg exactly:

```bash
cargo nextest run --workspace --lib --features test-shard-handlers-1 \
  -E "$(python3 scripts/ci/test-shards.py filter handlers-1)"
```

Which shard a module belongs to follows from its file (and whether it builds
the whole router) — `python3 scripts/ci/test-shards.py apply` writes the
attributes and `check` (run by Check Rust) verifies them. A new test module
needs nothing but `apply`. Forgetting it does not fail CI: a module without
the gate is compiled in every leg, `filter` (the `-E` above) runs its tests in
only the leg its file maps to, and `check` leaves a warning on the pull
request naming the module and the `apply` command. The exception is a module
that builds the whole router (`create_router`, directly or through a shared
helper such as `test_db_helpers::assert_admin_routes_refuse_repo_scoped_tokens`):
ungated, it puts the router into every leg's compile, several GiB of rustc
peak each (#6336), so `check` fails on it. A test module that calls
helpers in another test module (`super::other_tests::helper()`,
`crate::formats::pypi::tests::..`) pulls that module into its own shard;
`apply` works this out, and `check` fails if the gates as written would leave
a shard unable to compile it.

## Coverage Goals

| Test Type | Target Coverage |
|-----------|-----------------|
| Unit Tests | 80%+ |
| E2E Tests | Critical paths |

## Resources

- [Cargo Test Documentation](https://doc.rust-lang.org/cargo/commands/cargo-test.html)
