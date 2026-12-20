---
section: Fixed
issues: [#7250, #7237]
risk: low
migration: none
affects: [debian, rpm, alpine, conda_native, helm, remote]
action_required: false
---
- **The Package Age Policy no longer holds the repository indexes of a Debian, RPM, Alpine, Conda or Helm Remote** (#7250, part of #7237). The #5933 exemption covered npm, PyPI, Maven and Cargo listings only. These upstreams regenerate their indexes on every sync and date them then, so with the policy on a Remote answered 409 for its indexes most of the time and no package resolved, old ones included. Now served without a hold: a Debian suite's `Release.gpg`, `Packages*`, `Sources*`, `Translation-*`, `Contents-*`, dep11 `Components-*.yml`, `icons-*.tar.gz` and `CID-Index-*.json.gz`, `Commands-*`, their pdiffs and `by-hash/` copies (suite and flat layout, `InRelease` and `Release` already were), RPM `repodata/repomd.xml` with its signature and the metadata files it lists, Alpine `APKINDEX.tar.gz`, a Conda subdir's `repodata.json` in every encoding, `current_repodata.json`, `run_exports.json`, `patch_instructions.json`, `repodata.json.sig`, the CEP-16 shard index and shards and the channel's `channeldata.json`, and Helm `index.yaml`. The young version's own file (`.deb`, `.rpm`, `.apk`, Conda package, chart) is still held until the window passes, and is still listed, like Maven and Cargo. An index already cached under a hold keeps it until the window passes or an admin releases it. Contributed by @nicola-preda.
