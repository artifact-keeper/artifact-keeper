---
section: Fixed
issues: [#7237]
risk: low
migration: none
affects: [go, composer, rubygems, hex, pub, conan, cran, remote]
action_required: false
---
- **The Package Age Policy no longer holds the version listings of a Go, Composer, RubyGems, Hex, Pub, Conan or CRAN Remote** (#7237). Upstream dates a listing at its last release, and one without `Last-Modified` was held from its first fetch, so with the policy on a Remote answered 409 for the listing and no version resolved, old ones included. Now served without a hold: Go `@v/list`, `@latest`, a version's `.info` and the checksum database under `sumdb/<host>/`, Composer `packages.json`, `p2/<vendor>/<package>.json` (and `~dev.json`, also when fetched through the upstream's `metadata-url`) and the v1 provider indexes and documents under `p/` (`p/<vendor>/<package>$<hash>.json` and `p/<vendor>/<package>/<hash>.json`), RubyGems `specs.4.8.gz`, `latest_specs.4.8.gz`, `prerelease_specs.4.8.gz`, `versions`, `names`, `info/<name>` and `api/v1/gems/<name>.json`, Hex `names`, `versions` and `packages/<name>`, Pub `api/packages/<name>`, Conan the recipe search, recipe and package `latest` and `revisions`, a revision's package search and its recipe or package `files` listing, and CRAN `src/contrib/PACKAGES` and `PACKAGES.gz`. The young version's own file (module `.mod` and zip, dist, gem, tarball, archive, Conan file, source package) and its per-version document are still held until the window passes, like npm, PyPI, Maven and Cargo. A v1 Composer upstream whose `provider-lazy-url` points outside `p/` keeps that document under the hold. A listing already cached under a hold keeps it until the window passes or an admin releases it. Contributed by @nicola-preda.
