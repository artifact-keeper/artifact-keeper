---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [docker, quarantine]
action_required: false
---
- **A hold on a multi-platform image also withholds its platform manifests** (#7524, GHSA-xw69-gwpx-fgm4). While the index of a multi-platform image is quarantined or rejected, a platform manifest that is reachable only through held indexes is refused by digest too: on the native pull, on path-addressed downloads, on replication to a peer and on promotion. A platform manifest that has a tag of its own, or that belongs to another index that is not held, stays available. Any user who may push to the repository can therefore make a held platform manifest available again, by pushing a new index or a tag that names it, and any user who may delete can do so by deleting the held index. To withhold it regardless, place a hold on the platform manifest itself.
