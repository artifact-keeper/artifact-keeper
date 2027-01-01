---
section: Fixed
issues: [#7673]
risk: low
migration: none
affects: [docker, remote]
action_required: false
---
- **A "no downloads" lifecycle policy on a remote Docker repository no longer removes images that are still being pulled** (#7673). Pulls through a remote repository are recorded in the proxy download history, but the policy looked only at the history of hosted downloads, so every cached image counted as unused once its first pull was older than the period, and its tags disappeared from the tag view. In remote repositories `no_downloads_days` policies, and `composite` policies with that condition, now also look for a proxy pull of the same digest or the same path inside the period, in the preview and in the run. Such a policy therefore deletes less than before on a remote repository. Images it removed earlier come back with the next pull.
