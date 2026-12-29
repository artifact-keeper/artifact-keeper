# Contributing to Artifact Keeper

Thanks for your interest in contributing! Here's how to get started.

## Getting Started

1. Fork the repository
2. Clone your fork: `git clone https://github.com/YOUR_USERNAME/artifact-keeper.git`
3. Enable the git hooks: `./scripts/setup-hooks.sh` (one time, see [Git hooks](#git-hooks))
4. Create a feature branch: `git checkout -b feat/your-feature` (use `fix/`, `chore/`, or `docs/` as appropriate)
5. Make your changes
6. Run the same checks CI runs (see [What CI checks](#what-ci-checks))
7. If the change is user-facing, add a CHANGELOG fragment (see [Changelog entries](#changelog-entries))
8. Commit and push to your fork
9. Open a Pull Request against `main`, referencing an issue (`Closes #N`)

## Layering ratchet

The backend is being split into layered crates (#6736). Until then,
`scripts/ci/layering.py check` keeps lower layers (core, migrations, domain:
`config`, `error`, `util`, `models`, `services`, `storage`, `formats`, ...)
from gaining references to higher ones (`api`, `grpc`, `cli`, `main`). If it
fails on your change, move the item you need down a layer or pass it in as an
argument; do not raise `scripts/ci/layering-baseline.json` to make it pass.
When your change removes an upward reference, `check` fails until you lock the
decrease in with `python3 scripts/ci/layering.py write` (it only lowers
entries) and commit the baseline.
The one sanctioned raise is absorbing a merged `pending` delta when `check`
asks for it (`python3 scripts/ci/layering.py write`, never deleting the entry
by hand); `pending` is otherwise frozen. CLAUDE.md, "Layering ratchet", has
the details.

## Git hooks

Run `./scripts/setup-hooks.sh` once after cloning (or `./scripts/dev.sh setup`). It points
git at the version-controlled hooks in `.githooks/`, which need git, cargo and python3 (without
python3 the pre-push hook falls back to a plain `cargo check`), no extra tooling to install:

- **pre-commit** runs `cargo fmt --all -- --check` when Rust files are staged (instant).
- **pre-push** runs `scripts/dev/t --check --lib-only` with `SQLX_OFFLINE=true`: the layering
  ratchet and `cargo check` of the library and bins. Compile errors are caught before they reach
  a red PR. It needs cargo and python3, no database, and it does not compile or run the tests
  (one shard's test build peaks at 16-19 GiB). CI runs them on every PR.

To test while you work, run `scripts/dev/t` (see "The local test loop" in
[TESTING.md](TESTING.md)): it runs the tests of the files you changed, one shard at a time.

To run the touched tests before a push as well, set `AK_PRE_PUSH_TESTS=1`. The hook then runs
`scripts/dev/t` on the pushed commits, which uses `cargo nextest run`, the runner CI uses
(`cargo nextest run --workspace --lib` per shard), and stops with a message if either of these
is missing:

- [cargo-nextest](https://nexte.st): `cargo install cargo-nextest --locked`. Many tests rely on
  its one process per test, so plain `cargo test` fails on a clean tree (#3479).
- A migrated throwaway database in `DATABASE_URL`. The tests create and delete rows across the
  whole schema, so never point this at a live instance. `./scripts/dev.sh start` needs
  `sqlx-cli` (`cargo install sqlx-cli --locked`); `./scripts/dev.sh reset` wipes it afterwards:

```bash
./scripts/dev.sh start
set -a; . ./.env.local-dev; set +a
AK_PRE_PUSH_TESTS=1 git push
```

The npm scan-on-proxy regression tests in `handlers-1` skip locally when npm
is unavailable. CI uses Node.js 22 with npm 10.9.9 and sets
`AK_TESTS_REQUIRE_NPM=1` so missing npm fails instead of silently skipping.
Local runs do not enforce a particular npm version; use
`npm install --global npm@10.9.9` to match CI.

A full test build peaks around 20 GB of rustc memory, which is why this is not the default.

The hooks are fast local feedback, not a substitute for CI. Bypass once with
`git commit --no-verify` / `git push --no-verify` only when you genuinely need to.

## The offline query cache (`.sqlx/`)

CI and the git hooks compile with `SQLX_OFFLINE=true` against the committed `.sqlx/` cache.
After adding or changing a `sqlx::query!` macro, regenerate it against a migrated throwaway
database and commit the result:

```bash
export DATABASE_URL=postgresql://registry:registry@localhost:5432/artifact_registry
sqlx migrate run --source backend/migrations
cargo sqlx prepare --workspace -- --all-targets
cargo sqlx prepare --workspace --check -- --all-targets   # the cache is reproducible
```

Keep the `-- --all-targets`. Without it the inline test modules are not compiled, so prepare
deletes the entry for every query that only a test uses, and the next offline test build fails
(#4092). Do not hand-edit `.sqlx/*.json`; a hand-written entry goes stale the next time the
schema changes and makes `--check` fail for everyone.

## What CI checks

Every PR must be fully green before merge. The pipeline (`.github/workflows/ci.yml` and
related workflows) enforces, in order of how fast you can reproduce each locally:

| Gate | What it runs | Reproduce locally |
| --- | --- | --- |
| Formatting | `cargo fmt --all -- --check` | `cargo fmt --all -- --check` (pre-commit hook) |
| Lint | `cargo clippy --workspace --all-targets -- -D warnings` | same command |
| Migration slots | migration files must have unique numeric prefixes | `ls backend/migrations/ \| tail` |
| Unit tests | `cargo nextest run --workspace --lib` per test shard, plus a `bins` leg for `--bins` (one instrumented build per leg, GitHub-hosted matrix; see TESTING.md "Test shards") | `scripts/dev/t` (the tests of what you changed) or `scripts/dev/t --shard <name>` (one whole leg). Not the unsharded `--lib` run: it builds all ~23k tests in one rustc and does not fit 32 GB |
| Shell tests | `scripts/ci/test-*.sh`, the CHANGELOG/workflow gates, dtrack-init | `for t in scripts/ci/test-*.sh; do bash "$t"; done` |
| Coverage floor | 50% of lines, read from the shards' merged `lcov.info` in the hosted `coverage-gates` job (PRs only, advisory) | per shard: `cargo llvm-cov nextest --workspace --lib --features test-shard-<name> -E "$(python3 scripts/ci/test-shards.py filter <name>)" --summary-only`; the whole floor needs every shard, so read it from CI |
| New-code coverage | new/changed lines must be >= 70% covered (skipped under 10 new lines) | add tests for the lines you changed |
| Duplication | jscpd over changed `.rs` files, <= 3% | `jscpd --min-lines 10 --threshold 3 --format rust <files>` |
| Integration tests | `#[ignore]`d `backend/tests/*` suites, run in Backend Integration Tests on pushes and backend-touching PRs | `./scripts/dev.sh start` then `cargo nextest run --workspace --run-ignored ignored-only --test <name>` |
| Smoke E2E | docker compose up + smoke profile | `./scripts/run-e2e-tests.sh` |
| Security audit | `cargo audit` on the dependency tree | `cargo audit` |
| Linked issue | PR body must reference an issue (`Closes #N`) | n/a (PR body) |
| E2E proof (advisory) | a bug-fix PR declares its end-to-end proof or exemption (see [End-to-end proof for bug fixes](#end-to-end-proof-for-bug-fixes)) | `python3 scripts/ci/check-e2e-proof.py pr --pr <N> --no-write` |
| Gate test | a PR labelled `behaviour-change` or `breaking-change` cites the test-repo PR that updates the release gate, or `Gate-Exempt:` (see [Gate tests for behaviour changes](#gate-tests-for-behaviour-changes)) | `python3 scripts/ci/check-e2e-proof.py gate --pr <N>` |
| CHANGELOG fragments | every `changes/unreleased/*.md` is well-formed | `python3 scripts/ci/changelog-fragments.py validate` |
| CodeQL | static analysis | n/a (runs in CI) |

The hooks cover the fmt gate and compile errors, and with `AK_PRE_PUSH_TESTS=1` the unit tests.
Run clippy yourself. The coverage, duplication, and linked-issue gates run only in CI, so check
those before pushing a large change. Do not use
"push and see if CI passes" as a workflow, and do not bypass a failing gate with `--admin`.

## Changelog entries

Do not edit `CHANGELOG.md`. Each PR with a user-facing change adds **one new file**
`changes/unreleased/<issue-or-pr-number>-<slug>.md`, so no two PRs touch the same file and
merging one PR does not put every other open PR into conflict:

```markdown
---
section: Fixed
issues: [#1234]
risk: low
migration: none
affects: [maven]
action_required: false
---
- **What changed, in one bold sentence** (#1234). Why it was wrong and what the fix does.
```

`section` is one of `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`. The
body is exactly the bullet as it would read in `CHANGELOG.md`, and it must cite the issues
listed in `issues`.

The four upgrade-risk fields feed the website's "Should I Upgrade" page:
`risk` (`none`, `low`, `behavior-change`, `breaking`), `migration` (`none`, `online`,
`one-way`), `affects` (format and feature keys from
[`scripts/ci/fragment-affects-keys.txt`](scripts/ci/fragment-affects-keys.txt), or `[]`) and
`action_required` (`true`, `false`). They are required in `Changed`, `Removed`, `Security` and
`Deprecated` fragments and default to `none`, `none`, `[]`, `false` elsewhere. CI rejects an
unknown value or key and lists the valid ones. Full rules: [changes/README.md](changes/README.md). The maintainers
assemble the fragments into `CHANGELOG.md` when a release is cut. CI-only changes need no
fragment.

## Development Setup

### Prerequisites

- Rust: the toolchain pinned in `rust-toolchain.toml` (rustup installs it on first use)
- Python 3.11+ (the CI scripts; `quarantine.py` needs `tomllib`)
- PostgreSQL 16
- Docker & Docker Compose (for integration tests)

### Running Locally

```bash
# Start dependencies
docker compose up -d postgres opensearch

# Run the backend
cargo run

# Run the tests of what you changed (one shard; see TESTING.md, "The local test loop")
scripts/dev/t
```

## Getting Help

- **Quick questions and setup help**: the `#help` forum on [Discord](https://discord.gg/8T7NW2PeS2)
- **Working on a contribution**: say hello in `#contributing` on Discord, or comment on the issue you are picking up
- **Ideas and design proposals**: [GitHub Discussions](https://github.com/artifact-keeper/artifact-keeper/discussions)
- **Security issues**: report privately as described in [SECURITY.md](SECURITY.md)

## What to Contribute

- **Bug reports** — File an issue with steps to reproduce
- **Bug fixes** — Open a PR referencing the issue
- **New package format handlers** — See the WASM plugin system and [example plugin](https://github.com/artifact-keeper/artifact-keeper-example-plugin)
- **Documentation improvements** — Docs live in `site/src/content/docs/`
- **Feature requests** — Open a discussion in [GitHub Discussions](https://github.com/artifact-keeper/artifact-keeper/discussions)

## Guidelines

- Keep PRs focused on a single change
- Follow existing code style (`cargo fmt` enforces this)
- Add tests for new functionality
- Update documentation if your change affects user-facing behavior

### Offloading CPU-bound work with `spawn_blocking`

Request handlers run on the shared Tokio runtime workers. A long
synchronous computation on a worker stalls every other task scheduled on
that thread, so CPU-bound work over caller-controlled input must be moved
off the async path with `tokio::task::spawn_blocking`.

Wrap a parse/compute step in `spawn_blocking` when **both** are true:

- it is synchronous and CPU-bound (regex scans, XML/JSON deserialization,
  archive extraction, hashing, key generation), and
- the input size is attacker- or client-controlled and can exceed ~1 MiB
  (proxied upstream index/metadata bodies, uploaded manifests, SBOMs).

Pair the offload with an explicit size cap and reject oversized bodies
before parsing, as the PEP 503 simple-index proxy does
(`api/handlers/pypi.rs`: `MAX_SIMPLE_ROOT_BODY_BYTES` + `spawn_blocking`).
Small, bounded inputs (a single coordinate string, a short header) do not
need offloading.

## Declaring route authorization

Every `/api/v1` operation is meant to declare what authorization it needs, in
its `#[utoipa::path]` annotation. Nothing enforces the declaration yet: it is
metadata that a CI guard checks, and the handler's own checks stay
authoritative. The permission catalog (`backend/src/api/authz/catalog.rs`) is the
only source of permission names.

Declare exactly one of these forms:

```rust
#[utoipa::path(
    put,
    path = "/{key}/labels",
    context_path = "/api/v1/repositories",
    // A catalog permission on the resource named by a resolver:
    extensions(
        ("x-required-permission" = json!("repository.label.manage")),
        ("x-resource" = json!("repo:key")),
    ),
    // ...
)]
// or, for an operation that needs a login but no permission, or none at all:
//     extensions(("x-auth-requirement" = json!("authenticated")))
//     extensions(("x-auth-requirement" = json!("public")))
```

- `x-required-permission` and `x-resource` always go together. The resolver
  must be one of the closed set in `backend/src/api/authz/declaration.rs`
  (`repo:key`, `artifact:id`, `project:id`, `group:id`, `instance`), and the
  permission must be applicable at the resolver's scope (`project.read` cannot
  be checked on a repository). The part after `:` is the route's path
  parameter: `repo:key` needs a `{key}` in the path.
- The operation must be in the OpenAPI document: listed in `paths(...)` of its
  module's `#[derive(OpenApi)]` struct, which `module_docs()` in
  `backend/src/api/openapi.rs` includes.
- Register each method explicitly (`get(..).post(..)`). OpenAPI cannot describe
  `any(..)` or a `.fallback(..)`, so the guard lists them as `ANY`, `OTHER` or
  `FALLBACK` and they cannot be declared.
- Unknown permissions, unknown resolvers, partial or conflicting declarations
  fail the guard with the operation named.

The guard test (`iam_route_guard::api_v1_declarations_match_the_live_router`,
in `backend/src/api/routes.rs`) compares the declarations with the assembled
router in both directions and requires the operations that are still
undeclared to equal `backend/src/api/authz/uncovered_api_v1_routes.txt`:

- **You added a route and the guard fails.** Declare its authorization as above.
  Do not add it to the baseline to get CI green.
- **You declared an existing route and the guard fails.** The baseline lists a
  route that is now covered. Regenerate it and commit the diff, which should
  only remove lines:

  ```bash
  AK_UPDATE_AUTHZ_BASELINE=1 cargo nextest run --lib api_v1_declarations
  ```

  Only `1` turns regeneration on, and it refuses to add routes. If new
  undeclared routes really have to go in (for example, a rebase brought them
  in), set `AK_AUTHZ_BASELINE_ALLOW_ADDITIONS=1` too and say why in the pull
  request.

The admin diagnostics that exist only with the `profiling` feature are excluded
by name in `backend/src/api/authz/route_inventory.rs`.

The baseline file is generated, never edited by hand, and is expected to shrink
to empty before authorization enforcement is switched on. Background and the
plan for the following steps are in the IAM epic (#4214).

## Regression-test contract for bug fixes

Every PR that fixes a bug must land with a regression test that fails on
`main` and passes on the PR. This is enforced by checkbox in the PR
template and by reviewer policy: `fix/*` PRs are not approved without
the box checked.

The test can live wherever fits the bug:

- **Unit test** in the same crate as the fixed code, when the bug is
  in pure logic.
- **Integration test** in the same repo, when the bug requires a real
  database, storage backend, or HTTP client.
- **End-to-end test** in
  [`artifact-keeper-test`](https://github.com/artifact-keeper/artifact-keeper-test),
  when the bug surfaces only when the deployed system is exercised
  through its native client (`mvn`, `npm`, `docker pull`, etc.).

For PRs that aren't bug fixes (`feat/`, `chore/`, `docs/`, `ci/`,
`refactor/`), check the "N/A" box on the template.

This is part of [Hardening Core](https://github.com/orgs/artifact-keeper/projects/2),
the stability program tracking the work to make every release deploy
clean from a fresh helm install.

## End-to-end proof for bug fixes

On top of the regression test above, every bug fix comes with an end-to-end
test in [`artifact-keeper-test`](https://github.com/artifact-keeper/artifact-keeper-test),
or says why it cannot have one. A unit test proves the function; the end-to-end
test proves the deployment, driven the way a user drives it.

**What counts as a bug PR:** the linked `Closes #N` issue is `type:bug`, or the
title type is `fix`, or the head branch matches `fix/*`.

**Declaring the proof.** The PR body declares it with one of these lines
(outside HTML comments and code blocks, which are ignored):

| Line | Meaning |
| --- | --- |
| `E2E: artifact-keeper-test#N` | A test PR that adds or extends a tier or suite. |
| `E2E: tier <name>` | An existing tier that covers the issue (its manifest `COVERS` it). |
| `E2E: suite tests/<area>/<file>.sh` | Existing coverage that goes red on the bug and names the issue. |
| `E2E-Exempt: <category>: <reason>` | No end-to-end test, with the reason. Also needs the label `no-e2e-required`. |
| no line, with the maintainer's label `needs-e2e-test` | Deferred. The check passes, the label is copied to the issue, and the release backstop blocks until a tier covers it. |

**Exemption categories:** `test-only`, `build-ci`, `deps`, `docs`,
`internal-unreachable` (must name the unit or integration test),
`race-window` (must name the barrier, failpoint or stress test that forces the
window), and `embargoed: GHSA-...` (while the advisory is a draft, the public
tier asserts only a harmless facet).

**Automatic exemptions:** title types `test`, `ci`, `docs`, `chore` and
`build`, and diffs only in docs, `.github`, `scripts`, `changes`, `Cargo.lock`
or audit config (`.cargo/audit.toml`, `.trivyignore`, `.vex/`). These apply
**only when no linked issue is `type:bug`** (a PR that is a bug PR only through
its `fix` title or `fix/*` branch). If the issue it closes is `type:bug`, the
PR needs an `E2E:` line or an explicit `E2E-Exempt:` whatever its title or diff
says, and the release backstop applies the same rule.

**Flake fixes** carry the `ci` or `testing` label and a line
`Flake-Proof: <how reproduced>; <N> consecutive passes under <load>`. File new
flaky-test issues as `type:chore` + `ci`, not `type:bug`.

**What the check verifies on the test PR:** it lives in artifact-keeper-test,
is open or merged, touches `deploy-test/harness/tiers/**` or `tests/**`, names
the backend issue (`artifact-keeper#N`), and has a `## Validation` section with
a RED line (the pre-fix image fails the FIX cases) and a GREEN line (the fixed
image passes). The tier conventions (names, `COVERS=`, `FIX #N:` case labels,
the Validation format) are in the test repo.

**Release lines:** a PR into `release/X.Y.x` cites a test PR whose base is the
test repo's `release/X.Y.x`, and tiers and suites are read from that branch. A
backport inherits its original PR's exemption through the `(cherry picked from
commit ...)` trailer.

A backend fix may merge before its test PR. The release preflight (check 7)
is the backstop: every closed `type:bug` issue in the milestone needs a tier
that covers it and is wired into the release gate, an exemption on its PR, or a
reviewed row in [`scripts/ci/e2e-exemptions.tsv`](scripts/ci/e2e-exemptions.tsv).

The PR check is `Require E2E proof for bug fixes`
([`require-e2e-proof.yml`](.github/workflows/require-e2e-proof.yml), rules in
`scripts/ci/check-e2e-proof.py`). It is **advisory** until the 1.12.0 backfill
lands: it reports a warning but does not block the merge. Run it locally with
`python3 scripts/ci/check-e2e-proof.py pr --pr <number> --no-write`.

## Gate tests for behaviour changes

A PR that deliberately changes observable behaviour (a status code, a default,
a response shape, a default policy) must move the release gate in
[`artifact-keeper-test`](https://github.com/artifact-keeper/artifact-keeper-test)
with it. Otherwise the gate keeps asserting the old contract and goes red only
on the release candidate: in the 1.12.0 cycle that happened with hosted `npm
audit` answering 501/503, quota refusals moving from 507 to 403, OCI
`SIZE_INVALID`, the per-provider SSO account binding and the default
`accepted_grade_status`.

**Turning it on.** The author or a reviewer applies the label
`behaviour-change` (`breaking-change` turns it on too). The PR then declares
one of these lines in its body (outside HTML comments and code blocks, which
are ignored):

| Line | Meaning |
| --- | --- |
| `Gate: artifact-keeper-test#N` | The test PR that updates or adds the gate tier or suite for the new behaviour. An `E2E: artifact-keeper-test#N` line counts too. |
| `Gate-Exempt: <reason>` | No gate tier or suite asserts the old behaviour, and why (10+ characters). |

**What the check verifies on the test PR:** it lives in artifact-keeper-test,
is open or merged, targets the same-named branch as this PR (`main`, or the
test repo's `release/X.Y.x` for a backport), touches
`deploy-test/harness/tiers/**` or `tests/**`, and names this PR or one of its
linked issues (`artifact-keeper#N`). Every `Gate:` line must hold.

The check is `Require gate test for behaviour changes`, the second job of
[`require-e2e-proof.yml`](.github/workflows/require-e2e-proof.yml) (rules in
`scripts/ci/check-e2e-proof.py gate`). It **blocks** a labelled PR and passes
on every other one. It reads the body and labels from the event, so it re-runs
when you edit the body or change the labels; re-running an old run sees the
old body. Run it locally with
`python3 scripts/ci/check-e2e-proof.py gate --pr <number>`.

## Reporting Security Issues

Please do **not** open a public issue for security vulnerabilities. Instead, email the maintainers directly or use GitHub's private vulnerability reporting.

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
