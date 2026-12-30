---
section: Changed
issues: [#6763]
risk: none
migration: none
affects: []
action_required: false
---
- **Release candidates no longer dispatch the CLI build cache warm-up** (#6763, #6178). Since #6766 `release.yml` restores no build cache, so the warm-up workflow compiled the five CLI targets on `main` for every candidate, several runner hours, and saved caches nothing read. The workflow, the candidate job that dispatched it and the dispatch script are gone. The check that `release.yml` restores no build cache now also refuses `sccache` and `RUSTC_WRAPPER`, and lets a setup action's `cache: false` through. Nothing changes in what ships.
