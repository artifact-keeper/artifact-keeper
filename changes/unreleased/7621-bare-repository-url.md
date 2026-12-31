---
section: Fixed
issues: [#7621, #7619]
risk: low
migration: none
affects: [api]
action_required: false
---
- **The bare URL of a repository answers 200 instead of 404, for every format** (#7621, #7619). Artifactory's Test button on a remote repository requests exactly the configured URL, so an Artifactory with an Artifact Keeper repository as its upstream reported a failed connection although packages could be downloaded. `GET` and `HEAD` on `/<format>/<repo>/`, with or without the last slash, now answer 200 to whoever may read the repository, 401 or 404 otherwise, and 400 when the repository has another format. The upstream is not contacted. This also holds for Maven, where the URL of a Remote used to return the upstream's own index page (#1880). Uploads to `/pypi/<repo>/` are unchanged.
