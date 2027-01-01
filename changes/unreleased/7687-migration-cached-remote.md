---
section: Fixed
issues: [#7687]
risk: behavior-change
migration: none
affects: [api, remote]
action_required: false
---
- **A migration leaves out the cached files of remote repositories when it was told to** (#7687). `include_cached_remote: false`, the "Cached remote artifacts" checkbox in the web UI, was accepted and then ignored. A remote (Nexus proxy) repository is now created on the target without its cached files, in a run, a dry run and a resumed job, and the assessment does not count them. An API client that leaves the field out keeps the transfer it had: the default for a left-out field is now `true`. A job created before the upgrade without the field was stored with `false`, so if it is started or resumed after the upgrade it leaves out the cached files; create it again to include them. Nothing that an earlier migration already copied is removed.
