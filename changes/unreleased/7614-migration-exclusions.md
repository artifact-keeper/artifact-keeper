---
section: Fixed
issues: [#7614]
risk: low
migration: none
affects: [api]
action_required: false
---
- **A migration leaves out the repositories and paths it was told to exclude** (#7614). `exclude_repos` and `exclude_paths`, which are also the Exclude fields in the web UI, were accepted and then ignored, so everything was migrated. Both now apply to the run, a dry run and a resumed job. The assessment leaves out excluded repositories, and says that its counts still include excluded paths. Exclusions win over `include_repos` and go by the name in the source. `*` matches any characters, `/` included, and `?` exactly one. Nothing that an earlier migration already copied is removed.
