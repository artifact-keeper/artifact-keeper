---
section: Fixed
issues: [#7237]
risk: low
migration: none
affects: [go, composer, rubygems, hex, pub, conan, cran, remote]
action_required: false
---
- **The Package Age Policy no longer holds the version listings of a Go, Composer, RubyGems, Hex, Pub, Conan or CRAN Remote** (#7237). Upstream dates a listing at its last release, and one without `Last-Modified` was held from its first fetch, so with the policy on a Remote answered 409 for the listing and no version resolved, old ones included. Now served without a hold: Go `@v/list` and `@latest`, Composer `packages.json`, `p2/<vendor>/<package>.json` (and `~dev.json`) and the v1 `p/` metadata, RubyGems `specs.4.8.gz`, `latest_specs.4.8.gz`, `prerelease_specs.4.8.gz`, `versions`, `info/<name>` and `api/v1/gems/<name>.json`, Hex `names`, `versions` and `packages/<name>`, Pub `api/packages/<name>`, Conan recipe and package `latest` and `revisions` and a revision's package search, and CRAN `src/contrib/PACKAGES` and `PACKAGES.gz`. The young version's own file (module zip, dist, gem, tarball, archive, Conan file, source package) and its per-version document are still held until the window passes, like npm, PyPI, Maven and Cargo. A listing already cached under a hold keeps it until the window passes or an admin releases it. Contributed by @nicola-preda.
