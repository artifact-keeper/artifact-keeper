---
section: Security
issues: [#6765]
risk: none
migration: none
affects: []
action_required: false
---
- **CI workflows no longer expand the GHCR token and actor into `docker login` scripts** (#6765). The `Login to GHCR` steps in `ci.yml` and `scheduled-tests.yml` wrote `secrets.GITHUB_TOKEN` and `github.actor` into the rendered shell script through `${{ }}`, the pattern zizmor reports as high `template-injection`. Both now reach the script through `env:`, and so does the release version in `release.yml`'s release notes step. No product behaviour changes.
