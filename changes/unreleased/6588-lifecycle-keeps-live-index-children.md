---
section: Fixed
issues: [#6588]
---
- **A lifecycle policy no longer trashes a child manifest that a live image index still references** (#6588). The per-platform manifests of a multi-arch image are usually pushed by digest before their index, so they are older than it, and every policy type judged each one on its own. A `max_age_days` sweep then trashed a child of a fresh, tagged index, and `GET /v2/<image>/manifests/<child digest>` (so the pull of that platform) answered 404 while the index still answered 200. Every policy now leaves out the by-digest row of a child (the row a pull by digest needs) while an index of the same image is still named by a tag or by-digest reference that stays. This is the rule storage GC already uses for those children, and nested indexes are followed level by level. An index that the same run removes takes its children with it. A tag on a child's bytes expires as before. A preview reads the same rows, writes nothing, and reports the same count. A size quota leaves held children out of its eviction candidates, so they can no longer pin a repository over its quota.

  **Children trashed before the upgrade stay broken.** This fix does not restore them, so they keep answering 404 by digest. `docs/operations/oci-manifests-reconcile.md` ("Children trashed before 1.13.0") gives a query that lists them and one that restores them.
