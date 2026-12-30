# OCI manifest existence table: reconcile and readers

`oci_manifests` records each OCI manifest a repository holds, independent of
its tags (#1683, first slice #4433). Every push, proxy cache fill and
migration import writes its row in the same transaction as the tag, and a
delete by digest or a delete of the last tag removes it (#4449).

Since 1.12.0 the table is also what the registry reads (#1683, third slice):

- **Manifest GET, HEAD and DELETE by digest** on a hosted (local or staging)
  repository resolve through the repository's row, scoped to the requested
  image name. A tag of the image always resolves. Without one, the row
  resolves unless the digest was deleted under that image name (every
  manifest row of the image for those bytes is in the trash, #4525), with one
  exception: a manifest whose rows went to the trash only through tag
  deletes still resolves while an index that references it is live under the
  image, so the untagged child of a tagged index keeps pulling. A tagged
  manifest with no row yet is served from its tag and counted in
  `ak_oci_manifest_reads_without_row_total`; the read does not write the row,
  the next reconcile adds it. 1.11 writes the row in the same transaction as
  the tag, so this only happens for a manifest committed before 1.11 whose
  row the backfill could not add (its body unreadable or not matching its
  digest, counted in `ak_oci_manifests_reconcile_failures_total`), or while a
  replica older than 1.11 still takes pushes. A Virtual repository resolves a
  hosted member's digest through the member's row first.
- **The referrers API** lists a referrer while the repository records the
  referrer itself; a referrer that was deleted, or whose row the reconcile
  removed, is not listed. The listing follows the referrer, not the subject:
  the distribution spec lists every manifest whose `subject` names the digest
  and lets referrers be pushed before their subject, so a referrer is listed
  whether its subject was never pushed, was deleted, or was deleted and pushed
  again. Deleting a subject does not delete its signatures or SBOMs; delete
  them by digest when they should go too.
- **Storage GC** keeps an `oci-manifests/<digest>` object while any repository
  on its backend records the digest, in the orphan-key sweep, the recorded
  candidate sweep and the pre-delete re-check. The tag and tagged-index-edge
  arms it used before stay as a guard for a manifest not recorded yet. The
  blob-ref prune keeps the `manifest_blob_refs` of a child whose index is
  still recorded (so pulling the index never fails on the child's layers),
  and when it prunes the refs of a manifest it retires the manifest's row in
  the same run if nothing else keeps it.

Since 1.12.0 a hosted repository also scopes manifest and blob digests to the
image name that holds them, through per-image links the reconcile backfills;
see [OCI digests scoped to the image name](oci-image-scope.md) (#5793).

The #1681 content-addressable fallback, which inferred that a repository owned
a digest from its `manifest_blob_refs` and `oci_manifest_refs` rows, is gone:
the row is that proof now. Like those rows it is per repository, which is what
stops one repository from serving another's manifest by digest on a shared
cloud backend.

## Why a reconcile

Some changes reach the reference tables without passing through the writers
that keep `oci_manifests` exact:

- a 1.11.x replica serving pushes or deletes during a rolling upgrade (a
  pre-268 replica writes no row at all);
- the lifecycle tag prune, which removes the tags of expired images (since
  1.13.0 the sweep also removes their rows and edges itself, see below; the
  reconcile retires what a failed unwind left);
- the startup orphan-tag reconciliation of migrated repositories.

Without a repair, the table would claim manifests that answer 404 by digest,
or miss manifests that serve fine.

## What it does

Each pass, under a cluster-wide advisory lock (one replica at a time):

1. **Adds** a row for every manifest that is tagged, is a locally stored child
   of an index, or is proven by its own edge rows (an image manifest's
   `manifest_blob_refs` or an index's `oci_manifest_refs` parent rows, written
   at push time and kept across a tag overwrite), and has no row. For a
   sha256 digest, the edge-only arm also requires a live `artifacts` row in
   the same repository with the matching checksum, regardless of its path.
   This check excludes stale edges with no matching live row, including
   edges left by a purge whose body is gone from storage. It applies both
   when selecting candidates and when re-checking before insertion. The body
   is read from storage and its digest verified first, exactly as the startup
   backfill does.
2. **Removes** a row when the manifest is no longer addressable:
   - no tag points at it;
   - no index edge names it as a child while that index is tagged, has a live
     `artifacts` row, or still has its own row (so the leaf of an index of
     indexes and the child of a migrated index kept only by checksum keep
     theirs);
   - no live `artifacts` row in its repository stores it (by
     `oci-manifests/<digest>` key or, for an older migrated manifest, by
     checksum); and
   - its own edge rows (above) are gone, or every manifest-shaped `artifacts`
     row of the digest is in the trash.

   Rows touched in the last 10 minutes are left alone. Each removal re-checks
   the condition under the row's lock, so a push that re-tags the digest in
   between keeps its row. A pass sweeps again while the previous sweep removed
   something (a removed index can leave its children stale), up to eight
   sweeps.

Removing a row deletes no storage object itself: storage GC reclaims the bytes
on its next run once nothing records the manifest.

## Rolling upgrade from 1.11

**Upgrade note:** Migration 268 (`oci_manifests`) shipped in 1.11.0. If a
tag was overwritten before migration 268, its old digest may still have edge
rows and a stored manifest body but no live artifact row with that checksum.
Such an edge-only digest is no longer a backfill candidate. Direct upgrades
from 1.10 or earlier to this release are not supported; upgrade through 1.12
first so that its backfill can record those manifests.

A 1.11 replica still derives existence from tags: it serves a digest that a
tag of the image points at, or that the repository's edge rows prove it
pushed and that was not deleted under the image. 1.11 writes and removes
`oci_manifests` rows itself (the dual write since 1.11.0), but has no
reconcile. In a mixed fleet:

| Manifest | 1.11 replica | 1.12 replica |
|---|---|---|
| Tagged | 200 | 200 |
| Last tag deleted | 404 | 404 |
| Tag moved to another digest (old digest, refs not yet pruned by GC) | 200 | 200 (row kept by its refs) |
| Same, after a GC run pruned its refs | 404 | 404 (row retired in that GC run) |
| Expired by a lifecycle policy | 404 | 404 (per-image trash check; row removed by the next reconcile) |
| Untagged child of a tagged index, its own tag deleted | 404 | 200 |
| Child of a tagged index, deleted by digest | 404 | 404 (its row is removed by the delete; the index's edge stays) |
| Child of an untagged index that still pulls by digest | 404 once its own tag was deleted, and a 1.11 GC run may reclaim its object and layers | 200, kept by GC |
| Tagged, no row yet (a pre-1.11 manifest the backfill could not record) | 200 | 200 (served from the tag until the reconcile adds the row) |

The reconcile never removes a row a 1.11 replica has just written: the 1.11
push writes the row and its tag in one transaction and refreshes
`last_referenced_at`, and rows younger than 10 minutes are skipped. Every
removal it does make is of a manifest a 1.11 replica already answers 404 for.

Storage GC is a singleton across replicas, so during the upgrade a 1.11
replica may win a scheduled GC run. A 1.11 GC run uses the old predicate and
can reclaim the child of an untagged index (the "child of an untagged index"
row above): its manifest object once the child's trashed `artifacts` rows
pass `GC_TRASH_RETENTION_DAYS`, and its layers once a live blob pass
(`BLOB_GC_ENABLED=true`) prunes the child's blob refs. There is no switch that
turns the scheduled GC off on one replica, so while 1.11 replicas run:

- leave `BLOB_GC_ENABLED` unset on the 1.11 replicas (the default: the blob
  pass dry-runs and prunes no blob refs);
- set `GC_TRASH_RETENTION_DAYS` on the 1.11 replicas to more days than the
  rollout takes (the shipped default `0` reaps trashed rows on the next run);
- do not call the admin storage-GC endpoints on a 1.11 replica.

A delete served by a 1.11 replica also still runs the 1.11 unwind: deleting
the last tag of an index that a tagged index of indexes references drops the
middle index's child edges, so its children lose their rows at the next
reconcile and their blob protection. Avoid deleting nested index tags until
the rollout is finished.

## Lifecycle sweeps unwind their manifests (1.13.0)

Since 1.13.0 a lifecycle sweep removes the index rows of the manifests it
leaves untagged right after its tag prune, as a delete does (#6581): the
`oci_manifest_refs`, `manifest_blob_refs` and `oci_manifest_subjects` edges
and the `oci_manifests` row. A manifest that is still tagged or stored by a
live row is left alone, and a child that a live index still references keeps
its row. Storage GC can then reclaim the swept manifests at once instead of
after the next reconcile.

No lifecycle policy trashes a child manifest that a live index still
references (#6588). Before a policy's soft-delete, the by-digest row of a child
(`v2/<image>/manifests/<digest>`, the row a pull by digest needs) is left out
when an index of the same image is named by a tag or by-digest reference whose
own row stays. Storage GC applies the same rule to these children. Nested
indexes are followed level by level. An index that the run removes does not
hold its children, so they go with it in the same run. A tag on a child's bytes
(`app:1.0-amd64`) is not held and expires like any other row. A preview reads
the same rows and writes nothing. A size quota leaves held children out of its
eviction candidates.

One narrow race remains. If a tag that makes an index live again commits while
a run is in progress, a child that the run already decided to remove is still
trashed, and it answers 404 by digest until it is restored or re-pushed.

### Children trashed before 1.13.0

The fix does not restore the children that sweeps trashed before the upgrade.
Those still answer 404 by digest. To find them (by-digest child rows in the
trash that a live, tagged index of the same image still references, and whose
`oci_manifests` record is still there):

```sql
SELECT DISTINCT c.repository_id, pt.name AS image, c.version AS digest, c.deleted_at
FROM artifacts c
JOIN oci_manifest_refs r ON r.repository_id = c.repository_id AND r.child_digest = c.version
JOIN oci_tags pt ON pt.repository_id = r.repository_id AND pt.manifest_digest = r.parent_digest
                AND c.path = 'v2/' || pt.name || '/manifests/' || c.version
JOIN artifacts pa ON pa.repository_id = pt.repository_id
                 AND pa.path = 'v2/' || pt.name || '/manifests/' || pt.tag
                 AND pa.version = pt.tag AND pa.is_deleted = false
WHERE c.is_deleted AND c.storage_key = 'oci-manifests/' || c.version
  AND EXISTS (SELECT 1 FROM oci_manifests m WHERE m.repository_id = c.repository_id AND m.digest = c.version);
```

Review the list before restoring anything. A child that someone deleted by
digest on purpose while its index stayed tagged also shows up, because that
delete keeps the index's edge. To restore them, together with the by-digest
reference and the image link that the sweep's cascade removed:

```sql
WITH held AS (
    SELECT DISTINCT c.id, c.repository_id, pt.name AS image, c.version AS digest
    FROM artifacts c
    JOIN oci_manifest_refs r ON r.repository_id = c.repository_id AND r.child_digest = c.version
    JOIN oci_tags pt ON pt.repository_id = r.repository_id AND pt.manifest_digest = r.parent_digest
                    AND c.path = 'v2/' || pt.name || '/manifests/' || c.version
    JOIN artifacts pa ON pa.repository_id = pt.repository_id
                     AND pa.path = 'v2/' || pt.name || '/manifests/' || pt.tag
                     AND pa.version = pt.tag AND pa.is_deleted = false
    WHERE c.is_deleted AND c.storage_key = 'oci-manifests/' || c.version
      AND EXISTS (SELECT 1 FROM oci_manifests m WHERE m.repository_id = c.repository_id AND m.digest = c.version)
    -- AND c.repository_id = '<repository id>'
), restored AS (
    UPDATE artifacts a SET is_deleted = false FROM held WHERE a.id = held.id
    RETURNING held.repository_id, held.image, held.digest
), refs AS (
    INSERT INTO oci_tags (repository_id, name, tag, manifest_digest, manifest_content_type)
    SELECT r.repository_id, r.image, r.digest, r.digest, m.content_type
    FROM restored r JOIN oci_manifests m ON m.repository_id = r.repository_id AND m.digest = r.digest
    ON CONFLICT (repository_id, name, tag) DO NOTHING
)
INSERT INTO oci_image_manifests (repository_id, image, digest)
SELECT r.repository_id, r.image, r.digest
FROM restored r JOIN oci_manifests m ON m.repository_id = r.repository_id AND m.digest = r.digest
ON CONFLICT DO NOTHING;
```

- **Nested indexes.** Run it again until it restores nothing: a middle index has to come back before its own children qualify.
- **Purged rows.** A child whose trashed row or `oci_manifests` record is already gone (trash retention, storage GC) cannot be restored this way. Push the image again instead.

The unwind runs 500 digests per transaction. Each transaction holds one
transaction-level advisory lock per digest (the per-manifest lock pushes,
deletes and promotions also take), so up to 500 at once. That fits the
default shared lock table (`max_locks_per_transaction` 64 x `max_connections`
100). If you lowered either, or many sweeps run at once next to other
lock-heavy work, raise `max_locks_per_transaction`: running out fails the
chunk with "out of shared memory", the chunk is logged and skipped, and the
reconcile retires its rows later.

## Schedule

The pass runs at startup (it includes the backfill that used to run alone)
and then every `OCI_MANIFESTS_RECONCILE_INTERVAL_SECS` seconds, default 21600
(6 hours). `0` keeps only the startup pass. The value is read once at
startup, so changing it takes a restart. Every replica runs its own timer; a
pass that finds another replica holding the lock is skipped, not queued.

The removal scan walks `oci_manifests` in primary-key order and answers each
row with index lookups on `oci_tags`, `oci_manifest_refs`,
`manifest_blob_refs`, `oci_manifests` and `artifacts`, so its cost grows with
the table, not with `artifacts`. One statement examines at most 1000 rows.

`OCI_MANIFESTS_RECONCILE_STATEMENT_TIMEOUT_SECS` (default 30, `0` disables)
limits each scan statement and each statement that removes a stale row, also
when the storage GC removes it. A window of rows that times out is tried again
with 100 rows and then skipped until the next pass; after five skipped windows
in a row the sweep stops. If the warning `stale-row scan timed out` repeats
for the same rows, run `ANALYZE` on the five tables above, then raise the
limit.

## Metrics

| Metric | Type | Meaning |
|---|---|---|
| `ak_oci_manifests_reconcile_rows_added_total` | counter | Rows added for manifests that had none. |
| `ak_oci_manifests_reconcile_rows_removed_total` | counter | Rows removed for manifests that are no longer addressable, by the reconcile or by the GC's blob-ref prune. |
| `ak_oci_manifests_reconcile_failures_total` | counter | Candidates that could not be added (unreadable or mismatching body), rows that could not be removed, and scan windows skipped after a timeout. Retried next pass. |
| `ak_oci_manifest_reads_without_row_total` | counter | Digest reads on a hosted repository served from a tag because the manifest has no row yet. |

A healthy instance settles at zero additions per pass once the upgrade is
complete, and `ak_oci_manifest_reads_without_row_total` stays flat. Removals
follow deletes and lifecycle expiries. Steady failures point at manifest
bodies missing from storage.
