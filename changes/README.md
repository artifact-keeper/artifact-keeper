# CHANGELOG fragments

Every PR that changes what ships records its CHANGELOG entry as **one new
file** in [`unreleased/`](unreleased/), not as an edit to `CHANGELOG.md`. No
two PRs touch the same file, so merging one PR no longer puts every other
open PR into conflict and back through CI. The release prep renders the
fragments into the new `## [X.Y.Z] - <date>` section of `CHANGELOG.md` and
deletes them (`scripts/release/assemble-changelog.sh`, RELEASING.md step 3).

## Format

`changes/unreleased/<pr-or-issue-number>-<slug>.md`, for example
`changes/unreleased/4145-conda-repodata-deadlock.md`:

```markdown
---
section: Fixed
issues: [#4145, #4129]
risk: low
migration: none
affects: [conda_native, remote]
action_required: false
---
- **Eight concurrent anonymous conda repodata requests no longer deadlock the buffered-metadata proxy path** (#4145, #4129). What was wrong, why, and what changed -- written exactly as the bullet would read in `CHANGELOG.md`.

  Further paragraphs are indented two spaces, as in `CHANGELOG.md`.
```

- **File name**: the issue number the entry is about (or the PR number when
  there is no issue), a hyphen, and a short slug of lowercase letters, digits
  and single hyphens. The number decides the order entries render in within
  their section.
- **`section`**: one of `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`,
  `Security` ([Keep a Changelog](https://keepachangelog.com/en/1.1.0/); they
  render in that order).
- **`issues`**: the `#N` references the entry is about, at least one. Each
  must also appear in the body.
- **Body**: exactly one top-level `- ` bullet, in the house style: a bold lead
  sentence, then the issue references in parentheses on the same line, then
  the why and the what. Release preflight check 5 reconciles each entry by the
  **first** `#N` on its `- ` line, so lead with the issue the PR closes.

- **`risk`, `migration`, `affects`, `action_required`**: the upgrade-risk
  fields, below. Required in `Changed`, `Removed`, `Security` and
  `Deprecated`; optional elsewhere.

One fragment per entry. A PR that genuinely makes two unrelated user-facing
changes adds two fragments.

## Upgrade-risk fields

The website's "Should I Upgrade" page shows, for every entry since 1.14.0,
what upgrading across it costs. It reads these four fields, not the prose:

| Field | Values | Meaning |
|---|---|---|
| `risk` | `none`, `low`, `behavior-change`, `breaking` | `none`: nothing a user can observe changes except the fix or feature itself being there. `low`: a changed code path that could surprise in an edge case. `behavior-change`: something that worked one way now works another (a status code, a default, a response shape, a policy). `breaking`: something that worked stops working until the user changes a client, a config or a script. |
| `migration` | `none`, `online`, `one-way` | `online`: a database migration or backfill that runs at boot while the server keeps serving, and that the previous release can run on top of. `one-way`: after it runs, rolling back to the previous release is not supported (a dropped or rewritten column, a re-encoded blob). |
| `affects` | `[]` or a list of keys | Who is touched: the package format keys the site uses (`maven`, `npm`, `docker`, `conda_native`, ...) and the feature keys `sso`, `ldap`, `saml`, `oidc`, `tokens`, `storage`, `s3`, `azure`, `gcs`, `replication`, `remote`, `virtual`, `scanning`, `quarantine`, `webhooks`, `metrics`, `database`, `helm-chart`, `web-ui`, `api`, `cli`, or `all` alone. The list is [`scripts/ci/fragment-affects-keys.txt`](../scripts/ci/fragment-affects-keys.txt); its format keys mirror the site's `src/data/formats.ts`. |
| `action_required` | `true`, `false` | `true` when an operator or user must do something before or after upgrading (change a config, re-push, run an endpoint, rotate a token). Say what in the body. |

They are **required** in `Changed`, `Removed`, `Security` and `Deprecated`
fragments, because those are the entries a reader checks before upgrading.
Elsewhere they are optional and default to `risk: none`, `migration: none`,
`affects: []`, `action_required: false`; set them anyway when a fix or a
feature does carry risk (a migration, a changed default). Pick the honest
value, not the reassuring one: an entry marked `none` is one the site tells
readers they can skip.

A `Changed` example:

```markdown
---
section: Changed
issues: [#5123]
risk: behavior-change
migration: online
affects: [npm, virtual]
action_required: true
---
- **Virtual npm repositories now resolve dist-tags from the first member that has the package** (#5123). Why and what. Clients pinned to a tag served by a later member must set `resolve_order` (see docs).
```

The release prep writes the fields, with each entry's section, lead sentence
and issues, to `.github/release-notes/<X.Y.Z>.changes.json` (schema in the
docstring of `scripts/ci/changelog-fragments.py`); the front matter itself is
not rendered into `CHANGELOG.md`.

CI-only and workflow-only changes that ship nothing to a user need no
fragment.

## Checking a fragment

```bash
python3 scripts/ci/changelog-fragments.py validate          # every fragment
scripts/release/assemble-changelog.sh --check 9.9.9         # preview the section
python3 scripts/ci/changelog-fragments.py render-sidecar 9.9.9   # preview the risk JSON
```

CI runs the first as part of `scripts/ci/check-changelog-unreleased.sh`.

## Transition

PRs opened before fragments existed may still add their bullet under
`## [Unreleased]` in `CHANGELOG.md`; CI accepts that, and the assembler merges
those bullets with the fragments at the cut. New PRs should add a fragment.
