# TLA+ models

The Lean models one directory up prove that a single decision rule gives the
right answer. These models cover what Lean doesn't: the protocols whose
correctness depends on how several workers, replicas, transactions and user
requests interleave. TLC, the TLA+ model checker, explores every
interleaving up to small bounds (two workers, a few user operations, a lease
expiry and a crash) and either finds a behaviour that breaks the property or
reports that none exists within those bounds.

As with the Lean models, a model here is a hand-written copy of the Rust
protocol, not a translation of it. Each module names the Rust statements it
mirrors and says what it leaves out; re-read it whenever those statements
change.

## Checking

```bash
formal/tla/check.sh     # Java 11+; fetches the pinned tla2tools.jar once
```

Every model has one `.cfg` per configuration, and the first line of each says
what TLC must find: `Expected: no error.` or `Expected: <Property> violated`.
`check.sh` runs them all (a few minutes on a laptop) and fails when a result differs;
`check.sh --deep` also runs the configurations tagged `[deep]`, whose larger
bounds take minutes.
A configuration that is *meant* to fail, such as the code as built or a
partial fix, is checked as strictly as one that passes: if a change to the
model makes the known counterexample disappear, that is a regression in the
model.

To read a counterexample, run TLC on one configuration:

```bash
cd formal/tla
java -cp .tools/tla2tools-1.7.4.jar tlc2.TLC -deadlock -config StorageGc_purge_race.cfg StorageGc.tla
```

## Models

| Model | Mirrors | Result |
|---|---|---|
| `LeaseClaim.tla` | The claim / renew / recover pattern of `cluster_work.rs`, shared by about 20 queues (`claim_token` with `FOR UPDATE SKIP LOCKED`) | The token fences database writes: a job completes once, and only by the claim current at commit; with a fair recovery sweep every job completes (`_guarantees`). It does not fence the job's side effect: the effect is at-least-once (`_effect_once`), and an owner that stalls past its TTL can land its effect after a later owner committed (`_late_effect`). Re-checking the claim before the effect narrows that window but does not close it (`_late_effect_checked`). Any protocol that depends on the order of effects has to fence them at the receiver or bound them in time. |
| `StorageGc.tla` | `guard_cas_key_for_commit` and the upload commit (`artifact_service.rs`); the GC claim, re-check, delete and `finish_journal` / `release_journal` (`storage_gc_service.rs`); restore and `TrashService::purge` (`trash_service.rs`) | Properties: every live and every trashed row's object exists (`LiveHasBytes`, `TrashedHasBytes`), and unreferenced objects are eventually freed. **As built:** (a) `_purge_race`: purge never takes the `oci_gc_candidates` slot that uploads and GC handshake on, so an upload of the same bytes to another path commits while purge deletes the object, leaving a live row with no bytes; (b) `_purge_commitfail`: purge deletes the object before its transaction commits, and a failed Maven sidecar delete (`reclaim_maven_sidecars` returns `Err`) rolls the purge back, leaving a trashed row with no bytes that restore refuses; (c) `_stale_lease`: a GC delete that runs longer than the 15-minute lease lands after an upload committed; `_retention`: a row trashed between GC's check and its `DELETE … is_deleted = true` is lost (a millisecond window). `_shared_slot` shows the first fix for (a) needs the slot finish guarded by its owner (`finish_journal` deletes by id alone). `_fixed` (purge joins the slot handshake and deletes after commit; GC re-reads its lease before deleting; owner-guarded finish) passes, including liveness, and also at 3 paths and 2 uploads (447K states). `_fixed_strict` records its cost: an object whose GC gave up is left for the scrubber. |
| `OciBlobGc.tla` | Blob mark, `claim_marked_blob`, the re-check and delete (`storage_gc_service.rs`); blob HEAD, `persist_tag_and_refs_in_tx` and `try_mount_blob` (`api/handlers/oci_v2.rs`) | Properties: a live manifest's blobs have a row and an object (`Served`, `RowsBacked`); pushes finish and orphans are reclaimed. **As built:** `_asbuilt`: a client HEADs a blob that is marked for deletion (200), skips the upload, the sweep deletes the row, and the manifest PUT, whose `FOR UPDATE` locks zero rows unchecked, answers 201; pulls then fail `404 BLOB_UNKNOWN`. `_mount`: a cross-repository mount reads its source unlocked and checks the object outside its transaction, so it can commit a row between the sweep's re-check and delete. Hiding marked rows from HEAD (`_headonly`) or a tombstone check on mount (`_mountjournal`) is not enough. `_fixed` (the manifest PUT refuses rows its lock did not find, `MANIFEST_BLOB_UNKNOWN`; the mount re-reads its source `FOR SHARE` in its transaction) passes. Its bounds are fixed in the spec (one digest, one client per repository, one GC pass), so the pass is narrower than the others. |
| `ProxySingleFlight.tla` | Cross-replica single flight of one cache key: the in-process leader slot, `open_as_cluster_leader` and its fallbacks, `hold_lease_until_published` (`proxy_hydration.rs`), the publish and `pin_storage_etag` (`proxy_service.rs`) | Sanity: reverting #4013, #4012 or the 2b2688c9 slot cleanup brings each historical symptom back. **As built:** when a fault lets two writers fill one key and the upstream changes between them, a writer pins the other writer's ETag, so a reader's pin check passes on mismatched bytes and the response is aborted (`_asbuilt`, `_asbuilt_torn`; self-healing, rare); and a lock winner does not re-check the cache, so a fill that completed meanwhile is fetched again (`_healthy`, efficiency only). `_fixed` (pin only your own bytes; re-check after winning the lock) passes, at `[deep]` bounds too (7.7M states). |
| `SchedulerLease.tla` | Singleton scheduler jobs and shutdown: `try_acquire_scheduler_lease`, `release_scheduler_leases_held_by` (`cluster_work.rs`), `with_renewed_lease`, `wait_for_scheduler_jobs` (`scheduler_service.rs`), the drain (`shutdown_drain.rs`, `main.rs`) | **As built:** an acquire in flight when the drain starts joins the live set only after the wait looked at it, so its lease is released while its job starts (`_drain_overlap`, `_drain_release`; millisecond window); a second in-process trigger rotates the token and both run (`_reentry`, the #6507 shape; latent: 17 of 18 leases have no per-process guard but only one trigger today); a database stall past the TTL overlaps two holders (`_lapse_overlap`, documented in #3502) and the overlap ends (`_lapse_bounded`). `_fixed` (re-check the drain where the lease joins the live set; a per-process guard) passes with drain completion and takeover, also with a stall. |
| `ReplicaReadRouting.tla` | **Design-phase, no code yet** (#6982, read routing to a standby). Touches the watermark read of `auth_middleware` / `AuthInterceptor::intercept` (`is_token_invalidated_replica_safe`), `enforce_download_gate` / `download_gate` (`quarantine_service.rs`), the "wrote nothing" classification of `db_read_retry.rs`, and the auth cache evicted by `cache_invalidation.rs` | Properties: a client reads its acknowledged publish (`ReadYourWrites`; for any client, `ReadAfterAnyPublish`), a request that starts after an acknowledged revoke or hold is not authenticated or served (`NoRevokedAccept`, `NoHeldServe`), a client never sees the artifact and then a 404 (`MonotonicReads`). **Naive** (every read on a standby) breaks all of them (`_naive_*`). A per-session position (`stickyLsn`) fixes only the publisher's own reads: another principal (`_sticky_other`), a revoke and a hold are other sessions' writes. A per-repository position (`repoLsn`) covers every reader and the hold, not the revoke (`_repolsn_revoked`). Watermark read on the primary (`authOnPrimary`) or revoke and hold acknowledged only after every standby applied them (`syncApply`) closes that; `_pair` and `_pair_sync` are the smallest sets passing the three required properties, and `stickySeen` adds `MonotonicReads` with two standbys (`_fixed`, `_fixed_sync`; `_fixed_*uses_replica` shows the standby is still used). With today's auth cache, an eviction followed by a refill from a lagging standby re-caches the stale answer (`_cache_naive`); `syncApply` does not prevent it because the NOTIFY outruns the standby (`_cache_sync`), reading the watermark on the primary does (`_cache_fixed`). |
| `EventPartitionRotation.tla` | **Design-phase, no code yet** (#6982, `download_statistics` partitioned by time). Replaces the batched DELETE of `download_stats_retention.rs`; rows come from `record_download` through the queue of `download_event_dispatch.rs` (`insert_stats_batch`) | Properties: an event inside the window is stored in its own partition (`InsertHasHome`; `InsertNeverMisses` is the strict form that counts expired events too), nothing inside the window is dropped (`NoEarlyDrop`, `Conserved`), a dropped partition is not re-created once expired (`NoResurrect`), droppable periods go (`Reclaimed`). Two workers interleave freely (no lease assumed), a local clock may read one period ahead, an event may be flushed periods late. **Naive** (create the current period, plan drops on the local clock): an insert at the period boundary has no partition (`_naive_boundary`), a clock that is ahead drops a period early (`_naive_earlydrop`), a stalled pass re-creates a dropped partition (`_naive_resurrect`). Creating ahead needs skew + 1 periods (`_ahead_short`); create-on-demand resurrects (`_ondemand`); a default partition leaks late rows and blocks the CREATE of any period it holds a row of (`_default_leak`, `_default_blocked`) unless it is swept (`_default_swept`); discarding expired events still races the drop (`_discard_race`) unless drops wait a grace period that a skewed clock cannot use up and that exceeds the inserter's stall (`_grace_skew`, `_grace_stall`). `_fixed` (create ahead, re-read the database clock under the DDL lock for CREATE and DROP, discard expired events, grace period) passes everything including liveness. |

The two rows marked design-phase model a proposal, not code: their `_naive`
configurations are the simplest version of the design, and their fixes are
candidate guards. Once one is built, re-point the module at the Rust
statements and treat it like the others.

## Adding a model

1. Pick a protocol, not a function: something whose steps are separate
   statements, requests or processes that other actors can interleave with.
2. Name every Rust statement each action mirrors, and say what is left out.
   Merging two Rust statements into one action removes interleavings, so a
   counterexample found that way is still real; splitting one does the
   opposite, so don't.
3. Model the code as built first, and keep its counterexample as an
   `Expected: <Property> violated` configuration.
4. Add each proposed fix as a member of a `Fixes` constant and keep every
   configuration that still fails: they record why the simpler fix was not
   enough.
5. Keep the bounds small enough that `check.sh` stays fast, and raise them by
   hand once before trusting a pass (`StorageGc_fixed` also passes at 3 paths
   and 2 uploads, about 447,000 states). Tag a configuration `[deep]` on its
   first line when its bounds take minutes; `check.sh --deep` runs those.
6. Add a row to the table above.
