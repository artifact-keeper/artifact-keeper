//! Repository attribution for row-less Maven flat-key objects (#2574, #2584).
//!
//! On shared cloud namespaces (S3/GCS/Azure) every repository's Maven objects
//! live under the same bare `maven/{path}` key space -- the per-repository
//! `storage_path` prefix that isolates filesystem backends is not applied. A
//! *row-less* object (a GAV-grouped companion file, a verbatim
//! `maven-metadata.xml`, or a stored checksum sidecar) carries no inherent
//! repository attribution, so a naive "is there a foreign row?" check treats it
//! as unowned for *every* repository and re-opens the cross-tenant hole #2504
//! closed.
//!
//! This module resolves the single owning repository of a flat key from the
//! catalog (live artifact rows, the `maven_flat_object_owner` attribution
//! table backfilled by migration 163 and qualified by storage backend in
//! migration 168, and parent-artifact metadata `files[]`), and uses that to:
//!
//! * gate reads -- serve a legacy flat object only to its genuine owner
//!   ([`flat_key_readable`]); and
//! * gate writes -- refuse a cross-repository overwrite before the write
//!   ([`guard_flat_key_writable`], a read-only check), then commit a
//!   first-writer-wins attribution claim only after the object bytes are
//!   successfully written ([`claim_flat_key_on_write`]). Splitting the check
//!   from the claim keeps an aborted or coordinate-invalid write from flipping
//!   ownership of a foreign unattributed key (#2584, V3b).
//!
//! Filesystem backends physically isolate each repository's key space, so every
//! entry point short-circuits to the pre-existing behavior there and never
//! consults the catalog.

use once_cell::sync::Lazy;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, Result};

/// Checksum / signature suffixes that inherit their base object's owner.
const CHECKSUM_SUFFIXES: [&str; 4] = [".sha1", ".md5", ".sha256", ".asc"];

/// If `storage_key` ends in a checksum/signature suffix, return the base key.
fn strip_checksum_suffix(storage_key: &str) -> Option<&str> {
    CHECKSUM_SUFFIXES
        .iter()
        .find_map(|suffix| storage_key.strip_suffix(suffix))
}

// Every owner lookup is parameterized by `$1` = storage_key and `$2` =
// storage_backend. The backend qualifier is what closes #2671: on a MIXED
// backend deployment the same flat storage-key string names two physically
// distinct objects (one per cloud), so owner resolution must only consider rows
// whose repository lives on the *same* backend as the caller. Without it, two
// repositories on different backends collide on one key and both fail closed.

/// Distinct owning repositories of a live `artifacts` row at exactly this key,
/// restricted to repositories on `$2` (LIMIT 2 -- one row is a clean owner, two
/// rows means the key is ambiguous on that backend).
const OWNER_BY_ARTIFACT_ROW_SQL: &str = "SELECT DISTINCT a.repository_id FROM artifacts a \
     JOIN repositories r ON r.id = a.repository_id \
     WHERE a.storage_key = $1 AND a.is_deleted = false AND r.storage_backend = $2 \
     LIMIT 2";

/// The one definition of "does a parent artifact's metadata `files[]` array
/// name this storage key?", shared by every caller that asks the question
/// (#3156).
///
/// `files_expr` is the SQL expression yielding the `files` array (e.g.
/// `am.metadata->'files'`) and `key_expr` the expression yielding the storage
/// key to look for -- a bind parameter (`$1::text`) on the read path, an outer
/// column (`o.storage_key`) or a derived expression (`regexp_replace(...)`) in
/// the delete guards. Both are SQL fragments composed by this crate, never
/// caller input.
///
/// Two facts are encoded here, and both must hold for every caller:
///
/// * **Both key spellings match.** No handler in the current tree writes
///   `files[]` -- the #418-era GAV-grouped upload handler that did has since
///   been removed, so every such row is legacy, carried by deployments
///   upgraded through that version. It serialized entries with camelCase keys
///   (`"storageKey"`); snake_case `storage_key` is accepted as a fallback
///   spelling for hand-repaired rows (#2706). Migration 170 backfills the
///   attribution table
///   from both spellings, and `expand_maven_secondary_files` /
///   `sbom.rs` read camelCase. A caller that matched only one spelling had a
///   predicate that never fired on real data -- harmless on the read path
///   (fails closed, 404) but *destructive* in a `NOT EXISTS` delete guard,
///   where an unmatched live companion reads as unreferenced and is purged
///   (#3156). Keeping the fragment in one place is what stops the two sides
///   drifting apart again (the #418 -> #2706 shape).
/// * **Containment, not `jsonb_array_elements`.** Matching with `@>` lets the
///   GIN index from migration 179 serve the lookup; the per-row `EXISTS` over
///   `jsonb_array_elements` it replaces cannot use any index and forced a
///   sequential scan of all of `artifact_metadata` (#2942). Containment
///   against an array operand is false when `files` is not an array, so the
///   explicit `jsonb_typeof(...) = 'array'` guard the `EXISTS` form needed is
///   implicit here.
pub(crate) fn metadata_files_name_key_sql(files_expr: &str, key_expr: &str) -> String {
    format!(
        "({files_expr} @> jsonb_build_array(jsonb_build_object('storageKey', {key_expr})) \
          OR {files_expr} @> jsonb_build_array(jsonb_build_object('storage_key', {key_expr})))"
    )
}

/// Sidecar suffixes a *delete guard* must strip before asking whether the
/// object's BASE is still referenced (#3160/#3188).
///
/// Nothing ever references a sidecar by name: a parent artifact's `files[]`
/// lists the companion, never the companion's `.sha1`. So a guard that tests
/// the sidecar key verbatim always misses -- and in a `NOT EXISTS` guard a
/// miss means DELETE. A sidecar is referenced exactly when its base is, which
/// is why every such guard has to be run a second time against the stripped
/// key.
///
/// The read path in this module has always known this: [`strip_checksum_suffix`]
/// resolves a sidecar's owner from its base via [`CHECKSUM_SUFFIXES`]. This list
/// must stay a superset of that one, or a sidecar the read path still serves
/// (because its base resolves an owner) is one the delete path treats as
/// unreferenced and purges -- the same read-path / delete-guard disagreement
/// that produced #3156.
///
/// This is deliberately **not** `storage_gc_service::MAVEN_SIDECAR_SUFFIXES`,
/// which serves a different and opposite purpose: that list *derives keys to
/// delete* when GC reclaims a base object, so adding a suffix to it widens
/// deletion. This list only ever *spares*, so it is the union of every suffix
/// any path can produce -- the four GC derives, plus `.asc`, which migrations
/// 163 and 170 step (3') both backfill into `maven_flat_object_owner`
/// (`VALUES ('.sha1'), ('.md5'), ('.sha256'), ('.asc')`) and which the GC
/// predicate's own regex omits. Erring wide is the safe direction here:
/// a suffix listed in error spares an object that a later GC pass will
/// reclaim anyway, while a suffix missing destroys a served one.
pub(crate) const GUARDED_SIDECAR_SUFFIXES: [&str; 5] =
    [".md5", ".sha1", ".sha256", ".sha512", ".asc"];

/// Every `maven_flat_object_owner.source` value the SYSTEM writes, and
/// therefore the only rows storage GC may treat as reclaimable (#3431).
///
/// An owner row plays two roles, and they pull in opposite directions. Since
/// #2574/#2585 the row is what makes a *row-less* legacy object READABLE
/// (owner-table resolution, the last layer of [`attributed_owner`]) — for an
/// object whose only catalog record is its owner row, that row is the primary
/// record and nothing else can reconstruct it. But the orphan flat-object
/// sweep enumerates its delete candidates from the same table, so without a
/// source filter the row that makes an object servable is also the row that
/// queues it for deletion: every catalog-anchor arm of the sweep's predicate
/// is true by construction, and permanently, for exactly that class. An
/// operator who repaired a fail-closed 404 by inserting an attribution row —
/// the documented remediation for keys the migration-163/170 catalog-only
/// backfill cannot see — got a 200 for one hour and then lost the bytes
/// (#3431).
///
/// The invariant that separates safe from unsafe reclaim: GC may only delete
/// keys whose attribution row the system itself WROTE and can RE-DERIVE.
/// Those rows are caches over other catalog state, so once the anchors are
/// gone the row is stale by definition. This list is that set, and it is
/// exhaustive against the writers:
///
/// * `primary_row`, `metadata_files`, `metadata_rollup`, `derived_checksum` —
///   migration 163 steps (1), (2), (4a/4b/4c) and (3)/(4d); migration 170
///   re-runs (2') and (3') for the camelCase `files[]` spelling.
/// * `write_claim` — [`insert_claim`] and [`claim_flat_key_for_write`], the
///   only runtime writers.
///
/// `write_claim` stays reclaimable **deliberately**: an orphaned claim left by
/// a crashed first publish is precisely the leftover the sweep exists to
/// collect, and its row is re-derivable (the next publish re-claims the key).
///
/// This is an ALLOWLIST, not a denylist, so the failure direction is safe: any
/// value written by a future code path, an external repair tool, or an
/// operator's `INSERT ... 'manual'` is unknown here and therefore PROTECTED
/// until someone deliberately adds it. A new system-written source that is
/// forgotten here leaks storage; a hand-written source treated as system-owned
/// destroys the only copy of an object.
///
/// Scope: this is a **sweep**-level invariant, not a table-level one. The
/// other place that enumerates delete candidates from this table —
/// `collect_repo_maven_flat_keys` in the repository-delete purge — is
/// deliberately NOT filtered by source: there the trigger is an operator
/// explicitly deleting the very repository the row names as owner, so an
/// operator-written row saying "repo X owns this key" plus "delete repo X" is
/// a coherent instruction, and the rows CASCADE away with the repository in
/// any case (sparing the objects would leak them permanently, since nothing
/// would be left to track them). What made GC different is that the row's
/// mere existence past the one-hour age floor was the entire trigger.
pub(crate) const SYSTEM_WRITTEN_ATTRIBUTION_SOURCES: [&str; 5] = [
    "primary_row",
    "metadata_files",
    "derived_checksum",
    "metadata_rollup",
    "write_claim",
];

/// SQL predicate: was `source_expr` written by the system, i.e. is the row a
/// re-derivable cache that GC may reclaim? Built from
/// [`SYSTEM_WRITTEN_ATTRIBUTION_SOURCES`] so the list and the SQL cannot
/// drift.
pub(crate) fn system_written_source_sql(source_expr: &str) -> String {
    let list = SYSTEM_WRITTEN_ATTRIBUTION_SOURCES
        .iter()
        .map(|s| format!("'{s}'"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("{source_expr} IN ({list})")
}

/// The `(md5|sha1|...)` regex alternation built from
/// [`GUARDED_SIDECAR_SUFFIXES`], so the SQL and the list cannot drift.
fn guarded_sidecar_alternation() -> String {
    GUARDED_SIDECAR_SUFFIXES
        .iter()
        .map(|s| s.trim_start_matches('.'))
        .collect::<Vec<_>>()
        .join("|")
}

/// SQL predicate: does `key_expr` name a checksum/signature sidecar?
///
/// Pairs with [`sidecar_base_key_sql`]: a guard arm is only meaningful for
/// keys that actually are sidecars, and without this test `regexp_replace`
/// returns the key unchanged, so the arm would degenerate into a duplicate of
/// the verbatim guard it is meant to complement.
pub(crate) fn is_sidecar_key_sql(key_expr: &str) -> String {
    let alt = guarded_sidecar_alternation();
    format!(r"{key_expr} ~ '\.({alt})$'")
}

/// SQL expression stripping a [`GUARDED_SIDECAR_SUFFIXES`] suffix off
/// `key_expr`, yielding the base object key the sidecar belongs to. Keys that
/// are not sidecars come back unchanged -- always gate on
/// [`is_sidecar_key_sql`].
pub(crate) fn sidecar_base_key_sql(key_expr: &str) -> String {
    let alt = guarded_sidecar_alternation();
    format!(r"regexp_replace({key_expr}, '\.({alt})$', '')")
}

/// Trailing filename of a Maven rollup document. The `maven-metadata.xml` at a
/// group/artifact/version directory is what resolves version ranges and the
/// `LATEST`/`RELEASE` markers (Maven repository metadata spec, "Repository
/// Metadata" — `maven-metadata.xml` is the only file name the layout defines
/// for it), so losing one breaks *resolution*, not merely verification.
const MAVEN_METADATA_FILENAME: &str = "maven-metadata.xml";

/// SQL predicate: does `key_expr` name a `maven-metadata.xml` rollup document,
/// or a checksum/signature sidecar of one?
///
/// The sidecar suffix is stripped first ([`sidecar_base_key_sql`]), so
/// `.../maven-metadata.xml.sha1` and `.../maven-metadata.xml.asc` answer the
/// same as the document itself — a rollup and its sidecars stand or fall
/// together, which is the #3192 invariant applied to the rollup.
pub(crate) fn is_metadata_rollup_key_sql(key_expr: &str) -> String {
    let base = sidecar_base_key_sql(key_expr);
    format!("{base} LIKE '%/{MAVEN_METADATA_FILENAME}'")
}

/// SQL expression yielding the directory prefix a `maven-metadata.xml` rollup
/// summarises (`maven/g/a/` for `maven/g/a/maven-metadata.xml`), for use as the
/// left operand of a `LIKE ... || '%'` anchor test. Only meaningful for keys
/// [`is_metadata_rollup_key_sql`] accepts — always gate on it.
///
/// Do not build that anchor test by hand: use
/// [`metadata_rollup_dir_anchor_sql`], which carries the `ESCAPE ''` clause
/// described below.
///
/// The rollup is anchored (spared) while ANY live artifact remains under that
/// prefix: the document describes the whole groupId/artifactId subtree, so it
/// is still being served as long as one member of the subtree is.
///
/// **The anchor test MUST be written `LIKE <prefix> || '%' ESCAPE ''`.** The
/// pattern operand is a stored key, so whatever characters it contains are
/// interpreted as pattern syntax — and the direction differs by character:
///
/// * `%` and `_` widen the match, so the test matches a SUPERSET of the real
///   directory. In a `NOT EXISTS` delete guard that is over-PROTECT: the safe
///   direction, a recoverable leak rather than a loss. `ESCAPE ''` preserves
///   this behavior deliberately.
/// * `\` is Postgres's DEFAULT `LIKE` escape character, and it does the
///   opposite. Without an `ESCAPE` clause, `maven/a\b/` becomes the pattern
///   `maven/ab/`: the rollup's own live artifact at `maven/a\b/1.0/x.jar`
///   NO LONGER MATCHES, the guard reads "nothing anchors this", and the
///   document is DELETED while it is still being served. Verified on
///   Postgres 16: `'maven/a\b/1.0/x.jar' LIKE 'maven/a\b/' || '%'` is FALSE
///   without the clause and TRUE with `ESCAPE ''`.
///
/// So the pre-`ESCAPE` comment here — "can only ever over-PROTECT" — was true
/// of `%`/`_` and false of `\`, and a Maven upload can put a literal backslash
/// in a coordinate (`%5C` in the request path decodes to one). `ESCAPE ''`
/// disables escape processing entirely, which makes the invariant hold as
/// stated for every character.
///
/// `ESCAPE ''` and not [`crate::api::handlers::escape_like_literal`] +
/// `ESCAPE '\'`: the prefix is derived in SQL (`substr`/`regexp_replace`),
/// never in Rust, so the Rust helper cannot reach it; and a SQL-side escaper
/// would make `%`/`_` match EXACTLY, converting today's harmless over-protect
/// into a new class of delete on an unrecoverable path. Keeping the failure
/// direction as leak-not-loss is worth more here than exactness.
///
/// `ESCAPE ''` does NOT cost a trigram index on the probed column: `LIKE ...
/// ESCAPE` is planned as `~~ like_escape(pattern, '')`, still an indexable
/// `~~`, and forced index-scan vs seq-scan produce identical row sets on a
/// corpus containing `\`, `\\`, `%`, `_` and non-ASCII keys.
pub(crate) fn metadata_rollup_dir_prefix_sql(key_expr: &str) -> String {
    let base = sidecar_base_key_sql(key_expr);
    format!("substr({base}, 1, length({base}) - length('{MAVEN_METADATA_FILENAME}'))")
}

/// SQL predicate: does `artifact_key_expr` name an artifact under the directory
/// prefix that the rollup at `rollup_key_expr` summarises?
///
/// `ESCAPE ''` is load-bearing — see [`metadata_rollup_dir_prefix_sql`].
/// Both delete paths (the GC sweep's guard 3 and the repository-delete
/// collector) go through this one fragment so the escape mode cannot be
/// applied to one and forgotten on the other.
pub(crate) fn metadata_rollup_dir_anchor_sql(
    artifact_key_expr: &str,
    rollup_key_expr: &str,
) -> String {
    let prefix = metadata_rollup_dir_prefix_sql(rollup_key_expr);
    format!("{artifact_key_expr} LIKE {prefix} || '%' ESCAPE ''")
}

/// Distinct owning repositories of a live parent artifact whose metadata
/// `files[]` array lists this key (legacy GAV-grouped uploads whose companion
/// files have no row of their own), restricted to repositories on `$2`. LIMIT 2
/// for the same ambiguity test.
///
/// The `files[]` match is [`metadata_files_name_key_sql`] -- the same fragment
/// the repository-delete and GC delete guards use.
static OWNER_BY_METADATA_FILES_SQL: Lazy<String> = Lazy::new(|| {
    format!(
        "SELECT DISTINCT a.repository_id \
         FROM artifact_metadata am \
         JOIN artifacts a ON a.id = am.artifact_id \
         JOIN repositories r ON r.id = a.repository_id \
         WHERE a.is_deleted = false \
           AND r.storage_backend = $2 \
           AND {files_match} \
         LIMIT 2",
        files_match = metadata_files_name_key_sql("am.metadata->'files'", "$1::text"),
    )
});

/// The attribution table (backfilled legacy keys + write-time claims). The
/// `(storage_backend, storage_key)` primary key means this yields at most one
/// owner per backend.
const OWNER_BY_ATTRIBUTION_TABLE_SQL: &str = "SELECT repository_id FROM maven_flat_object_owner \
     WHERE storage_key = $1 AND storage_backend = $2 LIMIT 2";

/// Outcome of a single attribution-layer lookup.
enum LayerResult {
    /// No repository owns the key in this layer -- try the next layer.
    Absent,
    /// Exactly one repository owns the key.
    Owner(Uuid),
    /// Two or more repositories reference the key -- ambiguous, fail closed.
    Ambiguous,
}

/// Run one owner lookup (parameterized by storage_key + storage_backend) and
/// classify the result.
async fn query_layer(
    db: &PgPool,
    sql: &str,
    storage_backend: &str,
    storage_key: &str,
) -> Result<LayerResult> {
    let owners: Vec<Uuid> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(storage_key)
        .bind(storage_backend)
        .fetch_all(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(match owners.as_slice() {
        [] => LayerResult::Absent,
        [only] => LayerResult::Owner(*only),
        _ => LayerResult::Ambiguous,
    })
}

/// Resolve the owner of a flat key on `storage_backend` directly (without
/// checksum-suffix stripping): (a) a live `artifacts` row, then (b) the
/// `maven_flat_object_owner` table, then (c) a live parent artifact whose
/// metadata `files[]` references the key -- each restricted to the same
/// backend. A layer that names two or more repositories is ambiguous and
/// resolves to `None` (no tenant may read it) rather than arbitrarily picking
/// one owner.
///
/// The attribution table is consulted *before* the metadata-files derivation
/// (#2942), for two reasons:
///
/// * Correctness: the table is the claims ledger -- write-time
///   first-writer-wins claims ([`claim_flat_key_on_write`]), the 163/170
///   backfills, and operator repairs all record ownership there, and
///   [`guard_flat_key_writable`] enforces against it. An explicit claim must
///   outrank an attribution *derived* from another repository's metadata, or
///   the read path could disagree with the write guard about who owns a key.
/// * Cost: the table lookup is a primary-key probe, while the metadata
///   derivation scans `artifact_metadata`; on deployments with a populated
///   ledger the derivation now runs only for keys the table has never seen.
async fn resolve_direct(
    db: &PgPool,
    storage_backend: &str,
    storage_key: &str,
) -> Result<Option<Uuid>> {
    for sql in [
        OWNER_BY_ARTIFACT_ROW_SQL,
        OWNER_BY_ATTRIBUTION_TABLE_SQL,
        OWNER_BY_METADATA_FILES_SQL.as_str(),
    ] {
        match query_layer(db, sql, storage_backend, storage_key).await? {
            LayerResult::Absent => continue,
            LayerResult::Owner(owner) => return Ok(Some(owner)),
            LayerResult::Ambiguous => return Ok(None),
        }
    }
    Ok(None)
}

/// Resolve the single repository that owns the physical object at
/// (`storage_backend`, `storage_key`), or `None` when the key is unattributed
/// (unowned, or ambiguous across repositories on that backend). The backend is
/// part of the object's physical identity: the same flat key on two different
/// backends names two distinct objects with independent owners (#2671).
/// Resolution order: (a) live `artifacts` row, (b) `maven_flat_object_owner`
/// table, (c) live parent artifact metadata `files[]`, and if the key is a
/// checksum/signature sidecar, (d) strip the suffix and resolve the base key the
/// same way.
pub async fn attributed_owner(
    db: &PgPool,
    storage_backend: &str,
    storage_key: &str,
) -> Result<Option<Uuid>> {
    if let Some(owner) = resolve_direct(db, storage_backend, storage_key).await? {
        return Ok(Some(owner));
    }
    // (d) Checksum/signature sidecar: inherit the base object's owner.
    if let Some(base) = strip_checksum_suffix(storage_key) {
        if let Some(owner) = resolve_direct(db, storage_backend, base).await? {
            return Ok(Some(owner));
        }
    }
    Ok(None)
}

/// May the flat `maven/{path}` object at `storage_key` be served to
/// `repository_id`?
///
/// Filesystem backends short-circuit to `true` -- each repository physically
/// owns its whole key space. On shared cloud namespaces the key is readable iff
/// it is attributed to exactly this repository; unowned and foreign-owned keys
/// are both refused. A database error fails closed (`false`): never serve a flat
/// key we cannot prove belongs to the caller.
pub async fn flat_key_readable(
    db: &PgPool,
    repository_id: Uuid,
    storage_backend: &str,
    storage_key: &str,
) -> bool {
    if storage_backend == "filesystem" {
        return true;
    }
    matches!(
        attributed_owner(db, storage_backend, storage_key).await,
        Ok(Some(owner)) if owner == repository_id
    )
}

/// Insert a single first-writer-wins claim row (racing claims resolved by the
/// `(storage_backend, storage_key)` primary-key `ON CONFLICT DO NOTHING`).
async fn insert_claim(
    db: &PgPool,
    repository_id: Uuid,
    storage_backend: &str,
    storage_key: &str,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO maven_flat_object_owner (storage_backend, storage_key, repository_id, source) \
         VALUES ($1, $2, $3, 'write_claim') \
         ON CONFLICT (storage_backend, storage_key) DO NOTHING",
    )
    .bind(storage_backend)
    .bind(storage_key)
    .bind(repository_id)
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(())
}

/// Guard a flat `maven/{path}` write by `repository_id`, BEFORE the write runs.
///
/// This is a read-only check -- it must never mutate attribution, because it
/// runs before the object bytes are written and before coordinate/validation
/// steps that can still reject the request. A guard that claimed the key here
/// would flip ownership of a foreign *unattributed* key on any aborted or
/// coordinate-invalid write, leaking the victim's bytes on the next GET (V3b).
///
/// Filesystem backends short-circuit to `Ok` (isolated key space). On shared
/// cloud namespaces: a key owned by a *different* repository is refused with a
/// `403 Forbidden` ([`AppError::Authorization`], the cross-repository poisoning
/// guard, #2584); a key already owned by this repository, and a currently
/// unowned key, are both allowed to proceed. The unowned key is only *claimed*
/// after its bytes are successfully written, via [`claim_flat_key_on_write`].
pub async fn guard_flat_key_writable(
    db: &PgPool,
    repository_id: Uuid,
    storage_backend: &str,
    storage_key: &str,
) -> Result<()> {
    if storage_backend == "filesystem" {
        return Ok(());
    }
    match attributed_owner(db, storage_backend, storage_key).await? {
        Some(owner) if owner != repository_id => Err(AppError::Authorization(format!(
            "storage key '{storage_key}' is owned by another repository; \
             refusing cross-repository overwrite"
        ))),
        // Own key, or currently unowned: allow the write. Attribution for an
        // unowned key is committed only on write success (claim_flat_key_on_write).
        Some(_) | None => Ok(()),
    }
}

/// Record the first-writer-wins attribution claim for a flat key that this
/// repository has just SUCCESSFULLY written, closing V3b: a claim row exists
/// only for a request that actually persisted the requester's own bytes to
/// exactly this key. Call this immediately after the `storage.put` for
/// `storage_key` returns `Ok` (for both row-less puts and the main artifact).
///
/// Filesystem backends short-circuit (isolated key space, no attribution rows).
/// On cloud the claim is idempotent (`ON CONFLICT DO NOTHING`); a concurrent
/// legitimate first-writer race resolves to whichever `put` committed first,
/// the same accepted first-publish race as before. Only the exact written key
/// is claimed -- derived checksum/signature sidecars are claimed by their own
/// successful puts, never speculatively here.
pub async fn claim_flat_key_on_write(
    db: &PgPool,
    repository_id: Uuid,
    storage_backend: &str,
    storage_key: &str,
) -> Result<()> {
    if storage_backend == "filesystem" {
        return Ok(());
    }
    insert_claim(db, repository_id, storage_backend, storage_key).await
}

/// Outcome of an atomic pre-write first-claim on a flat key
/// ([`claim_flat_key_for_write`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlatKeyWriteClaim {
    /// Filesystem backend: each repository owns an isolated key space, so there
    /// is no shared namespace to claim and nothing to release.
    NotApplicable,
    /// This repository just inserted the first-writer claim row for a
    /// previously-unclaimed key. It may proceed with the write; if the write
    /// does NOT complete, the caller MUST call [`release_flat_key_claim`] so an
    /// aborted or storage-failed write never leaves a foreign unattributed key
    /// attributed to this repository (V3b, #2584).
    Claimed,
    /// This repository already owned the key: an idempotent overwrite of its
    /// own object. Nothing new was inserted, so a failed write leaves prior,
    /// valid ownership intact and no release is performed.
    AlreadyOwned,
}

impl FlatKeyWriteClaim {
    /// True when this outcome represents a claim row freshly inserted by the
    /// current request that must be rolled back if the gated write fails.
    pub fn needs_release_on_failure(self) -> bool {
        matches!(self, FlatKeyWriteClaim::Claimed)
    }
}

/// Atomically claim a flat `maven/{path}` key for a write, BEFORE the object
/// bytes are written -- closing the first-publish TOCTOU race (#2586).
///
/// [`guard_flat_key_writable`] is a read-only check, so two repositories that
/// concurrently first-publish the SAME previously-unowned key both observe it
/// as unowned, both pass the guard, and both write. The object store is
/// last-writer-wins on the bytes, while the historical post-write
/// `ON CONFLICT DO NOTHING` claim ([`claim_flat_key_on_write`]) attributes the
/// key to whichever INSERT landed first. Those two "winners" are independent, so
/// the persisted bytes and the attributed owner can disagree -- and the loser's
/// bytes are then served to the attributed winner, cross-tenant, defeating the
/// #2504/#2574 write guard for the first writer.
///
/// This closes the window by making the first-claim the *gate* on the write: a
/// single atomic `INSERT ... ON CONFLICT DO NOTHING` picks the one owner before
/// any bytes are written. Exactly one concurrent first-writer inserts the row
/// ([`FlatKeyWriteClaim::Claimed`]) and proceeds; a repository that already owns
/// the key overwrites its own object ([`FlatKeyWriteClaim::AlreadyOwned`]); every
/// other repository is refused with `403 Forbidden` and NEVER writes, so it can
/// never overwrite the winner's bytes. The persisted bytes and the attributed
/// owner are thus always the same repository.
///
/// This runs AFTER [`guard_flat_key_writable`], which must be kept: the guard
/// rejects a key already owned by another repository via a live artifact row,
/// parent metadata `files[]`, or a metadata rollup -- ownership that is NOT in
/// the claim table and so would not conflict here. The atomic claim only closes
/// the remaining concurrent-first-publish window on an otherwise-unowned key.
///
/// V3b is preserved: call this immediately before the `storage.put` (after all
/// coordinate parsing and validation), so an aborted or invalid request never
/// reaches it; and if the `put` itself fails, release a freshly
/// [`Claimed`](FlatKeyWriteClaim::Claimed) row with [`release_flat_key_claim`].
///
/// Filesystem backends short-circuit to
/// [`NotApplicable`](FlatKeyWriteClaim::NotApplicable).
pub async fn claim_flat_key_for_write(
    db: &PgPool,
    repository_id: Uuid,
    storage_backend: &str,
    storage_key: &str,
) -> Result<FlatKeyWriteClaim> {
    let mut conn = db
        .acquire()
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    claim_flat_key_for_write_on(&mut conn, repository_id, storage_backend, storage_key).await
}

/// [`claim_flat_key_for_write`] on a caller-supplied connection. Hosted Maven
/// publishes claim the key under the per-key lock, before writing the object.
/// The claim commits or rolls back with the artifact row, and a waiter that
/// times out acquiring the lock never claims the key (#7445).
pub async fn claim_flat_key_for_write_on(
    conn: &mut sqlx::PgConnection,
    repository_id: Uuid,
    storage_backend: &str,
    storage_key: &str,
) -> Result<FlatKeyWriteClaim> {
    if storage_backend == "filesystem" {
        return Ok(FlatKeyWriteClaim::NotApplicable);
    }
    // Atomic first-writer-wins: of N concurrent writers to the same unclaimed
    // (backend, key), exactly one INSERT returns a row; the rest hit the
    // primary-key ON CONFLICT and return nothing.
    let inserted: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO maven_flat_object_owner \
         (storage_backend, storage_key, repository_id, source) \
         VALUES ($1, $2, $3, 'write_claim') \
         ON CONFLICT (storage_backend, storage_key) DO NOTHING \
         RETURNING repository_id",
    )
    .bind(storage_backend)
    .bind(storage_key)
    .bind(repository_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    if inserted.is_some() {
        return Ok(FlatKeyWriteClaim::Claimed);
    }
    // A claim row already existed. The conflict is on this exact
    // (storage_backend, storage_key) primary key, so the attribution table is
    // authoritative for who holds the key: read it directly.
    let owner: Option<Uuid> = sqlx::query_scalar(
        "SELECT repository_id FROM maven_flat_object_owner \
         WHERE storage_backend = $1 AND storage_key = $2",
    )
    .bind(storage_backend)
    .bind(storage_key)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    match owner {
        Some(owner) if owner == repository_id => Ok(FlatKeyWriteClaim::AlreadyOwned),
        // Owned by another repository (lost the race, or a pre-existing foreign
        // claim), or a row that vanished under us: fail closed, never write.
        _ => Err(AppError::Authorization(format!(
            "storage key '{storage_key}' was concurrently claimed by another \
             repository; refusing cross-repository first-publish race"
        ))),
    }
}

/// Roll back a freshly-inserted [`FlatKeyWriteClaim::Claimed`] row when the
/// write it gated did not complete, so an aborted or storage-failed write never
/// leaves a foreign unattributed key attributed to this repository (V3b, #2584).
///
/// Deletes only a `write_claim` row for exactly this (backend, key) owned by
/// this repository -- never a backfilled/derived attribution or another
/// repository's row. Non-[`Claimed`](FlatKeyWriteClaim::Claimed) outcomes and
/// filesystem backends are no-ops. Best-effort at the call site: a release
/// failure must not mask the original write error.
pub async fn release_flat_key_claim(
    db: impl sqlx::PgExecutor<'_>,
    claim: FlatKeyWriteClaim,
    repository_id: Uuid,
    storage_backend: &str,
    storage_key: &str,
) -> Result<()> {
    if !claim.needs_release_on_failure() {
        return Ok(());
    }
    sqlx::query(
        "DELETE FROM maven_flat_object_owner \
         WHERE storage_backend = $1 AND storage_key = $2 \
           AND repository_id = $3 AND source = 'write_claim'",
    )
    .bind(storage_backend)
    .bind(storage_key)
    .bind(repository_id)
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(())
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;

    /// The shared `files[]` fragment must always emit BOTH spellings and use
    /// containment. Every caller — the read path and the three delete guards
    /// (#3156) — is built from it, so this is the one place the property has
    /// to hold. Cheap enough to run without a database.
    #[test]
    fn metadata_files_name_key_sql_matches_both_spellings_by_containment() {
        let sql = metadata_files_name_key_sql("am.metadata->'files'", "o.storage_key");
        assert!(
            sql.contains("jsonb_build_object('storageKey', o.storage_key)"),
            "camelCase spelling (what the GAV-grouped upload handler writes) \
             must be matched: {sql}"
        );
        assert!(
            sql.contains("jsonb_build_object('storage_key', o.storage_key)"),
            "snake_case fallback spelling must be matched: {sql}"
        );
        assert_eq!(
            sql.matches("am.metadata->'files' @>").count(),
            2,
            "both spellings must be tested with jsonb containment so the \
             migration-179 GIN index can serve them: {sql}"
        );
        assert!(
            !sql.contains("jsonb_array_elements"),
            "the per-row EXISTS form is not index-eligible: {sql}"
        );

        // The two branches must be a DISJUNCTION, and nothing above pins that:
        // every assertion so far still holds if `OR` is "simplified" to `AND`.
        // A `files[]` entry carries ONE spelling, so requiring both would make
        // the fragment match nothing on real data -- silently restoring the
        // #3156 data loss in all three NOT EXISTS delete guards (an unmatched
        // live companion reads as unreferenced and is purged) and breaking the
        // read path at the same time. Assert the connective directly, then pin
        // the whole rendered fragment.
        assert!(
            !sql.contains(" AND "),
            "the two spellings must be OR-ed, never AND-ed: a files[] entry \
             carries one spelling, so an AND matches nothing on real data and \
             re-opens the #3156 purge of live companions: {sql}"
        );
        assert_eq!(
            sql,
            "(am.metadata->'files' @> jsonb_build_array(jsonb_build_object('storageKey', o.storage_key)) \
             OR am.metadata->'files' @> jsonb_build_array(jsonb_build_object('storage_key', o.storage_key)))",
            "rendered fragment changed; every caller (read path + three delete \
             guards) depends on this exact shape -- update deliberately, and \
             keep the two branches OR-ed"
        );
    }

    /// The guard suffix list must stay a SUPERSET of the list GC derives
    /// sidecar keys to delete from (#3160/#3188).
    ///
    /// The two lists point in opposite directions. `MAVEN_SIDECAR_SUFFIXES`
    /// widens *deletion*: a suffix added there makes GC reclaim that sidecar
    /// class. `GUARDED_SIDECAR_SUFFIXES` widens *sparing*. So a suffix that GC
    /// deletes but no guard strips is a key that gets purged while its base is
    /// still served — the #3160 bug, re-created one suffix at a time. `.asc`
    /// is the standing example in the other direction: migrations 163 and 170
    /// step (3') backfill `.asc` attribution rows, so it must be guarded even
    /// though GC never derives it.
    #[test]
    fn guarded_sidecar_suffixes_are_a_superset_of_the_gc_derived_list() {
        for suffix in crate::services::storage_gc_service::MAVEN_SIDECAR_SUFFIXES {
            assert!(
                GUARDED_SIDECAR_SUFFIXES.contains(&suffix),
                "{suffix} is derived for deletion by GC but not stripped by the \
                 delete guards: its base could be spared while it is purged"
            );
        }
        // ...and a superset of the READ path's own list. This is the tighter
        // constraint, and the one that states the bug exactly:
        // `strip_checksum_suffix` already resolves a sidecar's owner from its
        // BASE, so the read path has always known sidecars inherit base
        // ownership. A suffix the read path resolves but the delete guard does
        // not strip is precisely a sidecar that stays *served* (its base
        // resolves an owner) while the delete path treats it as unreferenced
        // and purges it -- the #3160/#3188 shape, and the same read-path /
        // delete-guard disagreement as #3156.
        for suffix in CHECKSUM_SUFFIXES {
            assert!(
                GUARDED_SIDECAR_SUFFIXES.contains(&suffix),
                "{suffix} is resolved to its base by the read path \
                 (strip_checksum_suffix) but not stripped by the delete guards: \
                 the object stays served while the delete path purges it"
            );
        }
        assert!(
            GUARDED_SIDECAR_SUFFIXES.contains(&".asc"),
            "migrations 163 and 170 step (3') backfill `.asc` attribution rows, \
             so `.asc` sidecars must be guarded against their base"
        );
    }

    /// Both sidecar helpers must be built from [`GUARDED_SIDECAR_SUFFIXES`] and
    /// anchor at end-of-string. An unanchored or hand-edited alternation would
    /// silently stop matching a suffix class, and in a `NOT EXISTS` guard a key
    /// that stops matching is a key that gets DELETED.
    ///
    /// This is the only check on the sidecar guards that runs WITHOUT a
    /// database — `collect_repo_maven_flat_keys_spares_sidecar_of_spared_base_3160`
    /// skips silently when `DATABASE_URL` is unset.
    #[test]
    fn sidecar_helpers_render_every_guarded_suffix_anchored() {
        let base = sidecar_base_key_sql("o.storage_key");
        let is_sidecar = is_sidecar_key_sql("o.storage_key");
        for suffix in GUARDED_SIDECAR_SUFFIXES {
            let bare = suffix.trim_start_matches('.');
            assert!(base.contains(bare), "{suffix} missing from {base}");
            assert!(
                is_sidecar.contains(bare),
                "{suffix} missing from {is_sidecar}"
            );
        }
        assert_eq!(
            base, r"regexp_replace(o.storage_key, '\.(md5|sha1|sha256|sha512|asc)$', '')",
            "rendered base-key expression changed; the repository-delete sidecar \
             guards depend on this exact shape"
        );
        assert_eq!(
            is_sidecar, r"o.storage_key ~ '\.(md5|sha1|sha256|sha512|asc)$'",
            "rendered sidecar test changed; without the `$` anchor a key merely \
             CONTAINING a suffix would be treated as a sidecar"
        );
    }

    /// The read path's owner lookup is built from the shared fragment, not an
    /// inline copy — this is what stopped it drifting from the delete guards.
    #[test]
    fn owner_by_metadata_files_sql_uses_the_shared_fragment() {
        assert!(
            OWNER_BY_METADATA_FILES_SQL.contains(&metadata_files_name_key_sql(
                "am.metadata->'files'",
                "$1::text"
            ))
        );
    }

    async fn seed_artifact(pool: &PgPool, repo_id: Uuid, path: &str, storage_key: &str) {
        sqlx::query(
            "INSERT INTO artifacts \
             (repository_id, path, name, size_bytes, checksum_sha256, content_type, storage_key) \
             VALUES ($1, $2, $3, 1, $4, 'application/octet-stream', $5)",
        )
        .bind(repo_id)
        .bind(path)
        .bind(path)
        .bind("0".repeat(64))
        .bind(storage_key)
        .execute(pool)
        .await
        .expect("seed artifact");
    }

    #[test]
    fn test_strip_checksum_suffix() {
        assert_eq!(
            strip_checksum_suffix("maven/a/b.jar.sha1"),
            Some("maven/a/b.jar")
        );
        assert_eq!(
            strip_checksum_suffix("maven/a/b.jar.md5"),
            Some("maven/a/b.jar")
        );
        assert_eq!(
            strip_checksum_suffix("maven/a/b.jar.sha256"),
            Some("maven/a/b.jar")
        );
        assert_eq!(
            strip_checksum_suffix("maven/a/b.pom.asc"),
            Some("maven/a/b.pom")
        );
        assert_eq!(strip_checksum_suffix("maven/a/b.jar"), None);
    }

    #[tokio::test]
    async fn test_attributed_owner_from_live_row() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_a, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        set_repo_backend(&pool, repo_a, "s3").await;
        let key = format!("maven/com/acme/live/1.0/live-1.0-{}.jar", Uuid::new_v4());
        seed_artifact(&pool, repo_a, "com/acme/live/1.0/live-1.0.jar", &key).await;
        assert_eq!(
            attributed_owner(&pool, "s3", &key).await.expect("query"),
            Some(repo_a)
        );
        tdh::cleanup(&pool, repo_a, Uuid::nil()).await;
    }

    #[tokio::test]
    async fn test_attributed_owner_checksum_inherits_base() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_a, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        set_repo_backend(&pool, repo_a, "s3").await;
        let base = format!("maven/com/acme/cs/1.0/cs-1.0-{}.jar", Uuid::new_v4());
        seed_artifact(&pool, repo_a, "com/acme/cs/1.0/cs-1.0.jar", &base).await;
        // The .sha1 sidecar has no row of its own but inherits the base owner.
        let checksum = format!("{base}.sha1");
        assert_eq!(
            attributed_owner(&pool, "s3", &checksum)
                .await
                .expect("query"),
            Some(repo_a)
        );
        tdh::cleanup(&pool, repo_a, Uuid::nil()).await;
    }

    #[tokio::test]
    async fn test_attributed_owner_none_when_orphan() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let key = format!("maven/com/acme/orphan/{}/orphan.pom", Uuid::new_v4());
        assert_eq!(
            attributed_owner(&pool, "s3", &key).await.expect("query"),
            None
        );
    }

    #[tokio::test]
    async fn test_attributed_owner_none_when_ambiguous() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_a, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        let (repo_b, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        // Two repositories on the SAME backend hold a live row at the SAME flat
        // key (legacy pre-#2504 multi-owner state on one shared namespace). The
        // key is ambiguous, so it is attributed to neither -- 404 for both
        // tenants, not an arbitrary pick.
        set_repo_backend(&pool, repo_a, "s3").await;
        set_repo_backend(&pool, repo_b, "s3").await;
        let key = format!("maven/com/acme/amb/1.0/amb-1.0-{}.jar", Uuid::new_v4());
        seed_artifact(&pool, repo_a, "com/acme/amb/1.0/amb-1.0.jar", &key).await;
        seed_artifact(&pool, repo_b, "com/acme/amb/1.0/amb-1.0.jar", &key).await;
        assert_eq!(
            attributed_owner(&pool, "s3", &key).await.expect("query"),
            None
        );
        assert!(!flat_key_readable(&pool, repo_a, "s3", &key).await);
        assert!(!flat_key_readable(&pool, repo_b, "s3", &key).await);
        tdh::cleanup(&pool, repo_b, Uuid::nil()).await;
        tdh::cleanup(&pool, repo_a, Uuid::nil()).await;
    }

    #[tokio::test]
    async fn test_flat_key_readable_ownership_polarity() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_a, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        let (repo_b, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        set_repo_backend(&pool, repo_a, "s3").await;
        set_repo_backend(&pool, repo_b, "s3").await;
        let key = format!("maven/com/acme/pol/1.0/pol-1.0-{}.jar", Uuid::new_v4());
        seed_artifact(&pool, repo_b, "com/acme/pol/1.0/pol-1.0.jar", &key).await;

        // Owner reads it on cloud; a foreign repo does not (the #2504 hole
        // stays closed).
        assert!(flat_key_readable(&pool, repo_b, "s3", &key).await);
        assert!(!flat_key_readable(&pool, repo_a, "s3", &key).await);

        // An unowned key is refused on cloud (fail-closed) ...
        let orphan = format!("maven/com/acme/pol/1.0/pol-1.0-{}.pom", Uuid::new_v4());
        assert!(!flat_key_readable(&pool, repo_a, "s3", &orphan).await);
        // ... but every key is readable on a repo-isolated filesystem backend.
        assert!(flat_key_readable(&pool, repo_a, "filesystem", &key).await);
        assert!(flat_key_readable(&pool, repo_a, "filesystem", &orphan).await);

        tdh::cleanup(&pool, repo_b, Uuid::nil()).await;
        tdh::cleanup(&pool, repo_a, Uuid::nil()).await;
    }

    #[tokio::test]
    async fn test_guard_does_not_claim_then_claim_on_write_blocks_second_tenant() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_a, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        let (repo_b, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        let key = format!("maven/com/acme/claim/1.0/claim-1.0-{}.pom", Uuid::new_v4());

        // The pre-write guard allows an unowned key BUT must NOT attribute it
        // (V3b): a request that aborts before writing must leave no owner row.
        guard_flat_key_writable(&pool, repo_a, "s3", &key)
            .await
            .expect("unowned key allowed to proceed");
        assert_eq!(
            attributed_owner(&pool, "s3", &key).await.expect("query"),
            None,
            "guard must not create a claim before the write succeeds"
        );

        // Only after a successful write is the claim committed -- for exactly
        // the written key, not its derived checksum sidecars.
        claim_flat_key_on_write(&pool, repo_a, "s3", &key)
            .await
            .expect("claim on write success");
        assert_eq!(
            attributed_owner(&pool, "s3", &key).await.expect("query"),
            Some(repo_a)
        );
        // No speculative claim ROW is inserted for the derived checksum key --
        // it is claimed only by its own successful write. (It still *resolves*
        // to the base owner via checksum-suffix inheritance, which is intended.)
        let sidecar_rows: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM maven_flat_object_owner WHERE storage_key = $1",
        )
        .bind(format!("{key}.sha1"))
        .fetch_one(&pool)
        .await
        .expect("count");
        assert_eq!(sidecar_rows, 0, "no speculative sidecar claim row");

        // The owner may overwrite its own key; a second tenant is refused (403).
        guard_flat_key_writable(&pool, repo_a, "s3", &key)
            .await
            .expect("owner re-write allowed");
        let err = guard_flat_key_writable(&pool, repo_b, "s3", &key)
            .await
            .expect_err("second tenant must be refused");
        assert!(matches!(err, AppError::Authorization(_)));

        // Filesystem writes never consult or mutate the catalog.
        let fs_key = format!("maven/com/acme/fs/1.0/fs-1.0-{}.pom", Uuid::new_v4());
        guard_flat_key_writable(&pool, repo_b, "filesystem", &fs_key)
            .await
            .expect("filesystem write always allowed");
        claim_flat_key_on_write(&pool, repo_b, "filesystem", &fs_key)
            .await
            .expect("filesystem claim is a no-op");
        assert_eq!(
            attributed_owner(&pool, "filesystem", &fs_key)
                .await
                .expect("query"),
            None
        );

        clear_claims(&pool, &[repo_a, repo_b]).await;
        tdh::cleanup(&pool, repo_b, Uuid::nil()).await;
        tdh::cleanup(&pool, repo_a, Uuid::nil()).await;
    }

    #[tokio::test]
    async fn test_aborted_write_does_not_flip_ownership_of_foreign_key() {
        // V3b regression: an attacker's write that passes the pre-write guard
        // (the key is unattributed) but then ABORTS -- coordinate-invalid path,
        // validation failure, storage error -- must leave the key unattributed,
        // so a victim's legacy bytes are never re-attributed to the attacker.
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (attacker, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        let key = format!("maven/com/victimco/internal-{}.txt", Uuid::new_v4());

        // Guard passes (unowned), but the request aborts -> claim_on_write is
        // never reached.
        guard_flat_key_writable(&pool, attacker, "s3", &key)
            .await
            .expect("guard allows unowned key to proceed");

        // No owner row was created, so nobody can read the key on cloud (404).
        assert_eq!(
            attributed_owner(&pool, "s3", &key).await.expect("query"),
            None
        );
        assert!(!flat_key_readable(&pool, attacker, "s3", &key).await);

        clear_claims(&pool, &[attacker]).await;
        tdh::cleanup(&pool, attacker, Uuid::nil()).await;
    }

    /// #2586 regression: the first-publish TOCTOU race is closed.
    ///
    /// Two repositories concurrently first-publish the SAME previously-unowned
    /// flat key. Both pass the read-only `guard_flat_key_writable` (the key is
    /// unowned for both), then both drive the atomic write-claim gate. Exactly
    /// ONE must win and be allowed to write; the other must be refused (403),
    /// so the stored bytes and the attributed owner can never disagree.
    ///
    /// PRE-FIX behavior (demonstrated by the assertions): the write path was
    /// `guard` (both pass) -> `put` (both write, last bytes win) ->
    /// `claim_flat_key_on_write` (an `ON CONFLICT DO NOTHING` that returns
    /// `Ok(())` for BOTH). Both writers therefore succeeded, so the loser's
    /// bytes could be served under the winner's attribution. This test FAILS
    /// against that gate (both `claim_flat_key_on_write` calls return `Ok`, so
    /// there is no single winner) and PASSES against the atomic
    /// `claim_flat_key_for_write` gate (one `Claimed`, one `Authorization`).
    #[tokio::test]
    async fn test_first_publish_race_single_winner_2586() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_a, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        let (repo_b, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        set_repo_backend(&pool, repo_a, "s3").await;
        set_repo_backend(&pool, repo_b, "s3").await;

        // A brand-new flat key, unowned by either repository.
        let key = format!("maven/com/acme/race/1.0/race-1.0-{}.pom", Uuid::new_v4());

        // Both first-publishers pass the read-only guard (the TOCTOU window).
        guard_flat_key_writable(&pool, repo_a, "s3", &key)
            .await
            .expect("repo A passes the read-only guard on an unowned key");
        guard_flat_key_writable(&pool, repo_b, "s3", &key)
            .await
            .expect("repo B passes the read-only guard on an unowned key");

        // Drive the atomic claim gate for both, concurrently, on the same key.
        let (res_a, res_b) = tokio::join!(
            claim_flat_key_for_write(&pool, repo_a, "s3", &key),
            claim_flat_key_for_write(&pool, repo_b, "s3", &key),
        );

        // Exactly one is allowed to proceed (Claimed) and one is refused (403).
        let a_ok = matches!(res_a, Ok(FlatKeyWriteClaim::Claimed));
        let b_ok = matches!(res_b, Ok(FlatKeyWriteClaim::Claimed));
        assert!(
            a_ok ^ b_ok,
            "exactly one first-publisher may win the flat key; got A={res_a:?} B={res_b:?}"
        );
        let (loser_res, winner) = if a_ok {
            (res_b, repo_a)
        } else {
            (res_a, repo_b)
        };
        assert!(
            matches!(loser_res, Err(AppError::Authorization(_))),
            "the losing first-publisher must be refused as cross-repository; got {loser_res:?}"
        );

        // The attributed owner is exactly the winner, and only the winner may
        // read the key -- bytes and attribution agree, so no cross-tenant serve.
        assert_eq!(
            attributed_owner(&pool, "s3", &key).await.expect("query"),
            Some(winner),
            "the single winner owns the key"
        );
        let loser = if winner == repo_a { repo_b } else { repo_a };
        assert!(flat_key_readable(&pool, winner, "s3", &key).await);
        assert!(
            !flat_key_readable(&pool, loser, "s3", &key).await,
            "the loser must not be able to read the winner's object"
        );

        // The winner may idempotently overwrite its own key (AlreadyOwned), and
        // the loser is still refused on a retry.
        assert_eq!(
            claim_flat_key_for_write(&pool, winner, "s3", &key)
                .await
                .expect("winner re-claim"),
            FlatKeyWriteClaim::AlreadyOwned
        );
        assert!(matches!(
            claim_flat_key_for_write(&pool, loser, "s3", &key).await,
            Err(AppError::Authorization(_))
        ));

        clear_claims(&pool, &[repo_a, repo_b]).await;
        tdh::cleanup(&pool, repo_b, Uuid::nil()).await;
        tdh::cleanup(&pool, repo_a, Uuid::nil()).await;
    }

    /// #2586 / V3b: a claimed-but-failed write releases its claim, leaving a
    /// foreign unattributed key unattributed (no ownership flip on abort).
    #[tokio::test]
    async fn test_claim_release_restores_unowned_2586() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_a, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        set_repo_backend(&pool, repo_a, "s3").await;
        let key = format!("maven/com/victimco/legacy-{}.bin", Uuid::new_v4());

        // Claim (as if about to write), then the put fails -> release.
        let claim = claim_flat_key_for_write(&pool, repo_a, "s3", &key)
            .await
            .expect("claim");
        assert_eq!(claim, FlatKeyWriteClaim::Claimed);
        assert_eq!(
            attributed_owner(&pool, "s3", &key).await.expect("query"),
            Some(repo_a),
            "a fresh claim attributes the key while the write is in flight"
        );
        release_flat_key_claim(&pool, claim, repo_a, "s3", &key)
            .await
            .expect("release");
        assert_eq!(
            attributed_owner(&pool, "s3", &key).await.expect("query"),
            None,
            "releasing a failed write's claim leaves the key unattributed (V3b)"
        );

        // A NotApplicable/AlreadyOwned outcome never deletes anything.
        insert_claim(&pool, repo_a, "s3", &key)
            .await
            .expect("re-seed a durable claim");
        release_flat_key_claim(&pool, FlatKeyWriteClaim::AlreadyOwned, repo_a, "s3", &key)
            .await
            .expect("no-op release");
        assert_eq!(
            attributed_owner(&pool, "s3", &key).await.expect("query"),
            Some(repo_a),
            "AlreadyOwned release must not delete the durable claim"
        );

        // Filesystem backends short-circuit the whole gate.
        let fs_key = format!("maven/com/acme/fs-{}.pom", Uuid::new_v4());
        assert_eq!(
            claim_flat_key_for_write(&pool, repo_a, "filesystem", &fs_key)
                .await
                .expect("filesystem claim"),
            FlatKeyWriteClaim::NotApplicable
        );

        clear_claims(&pool, &[repo_a]).await;
        tdh::cleanup(&pool, repo_a, Uuid::nil()).await;
    }

    async fn set_repo_backend(pool: &PgPool, repo_id: Uuid, backend: &str) {
        sqlx::query("UPDATE repositories SET storage_backend = $1 WHERE id = $2")
            .bind(backend)
            .bind(repo_id)
            .execute(pool)
            .await
            .expect("set repo backend");
    }

    /// #2671 regression: on a MIXED-backend deployment the same flat storage
    /// key names two physically distinct objects (one per cloud). Attribution
    /// must be qualified by backend so each tenant resolves to ITSELF as the
    /// single owner of its own object, instead of both collapsing onto one
    /// `storage_key`-only PK row that reads as ambiguous and fails closed
    /// (404 read / 403 write) for BOTH tenants.
    ///
    /// This test FAILS on the pre-fix code (`attributed_owner` ignored the
    /// backend, so the two live rows collided into an ambiguous result and
    /// `flat_key_readable` returned false for both) and PASSES after the fix
    /// (migration 168 + backend-scoped resolution).
    #[tokio::test]
    async fn test_mixed_backend_same_key_no_collision_2671() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_s3, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        let (repo_gcs, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        // The two repositories live on two DIFFERENT cloud backends.
        set_repo_backend(&pool, repo_s3, "s3").await;
        set_repo_backend(&pool, repo_gcs, "gcs").await;

        // The SAME flat storage key -- the same Maven GAV maps to the same key
        // string, but the two objects are physically distinct (one in S3, one
        // in GCS).
        let key = format!("maven/com/acme/mix/1.0/mix-1.0-{}.jar", Uuid::new_v4());
        seed_artifact(&pool, repo_s3, "com/acme/mix/1.0/mix-1.0.jar", &key).await;
        seed_artifact(&pool, repo_gcs, "com/acme/mix/1.0/mix-1.0.jar", &key).await;

        // Each backend's object resolves to its OWN single owner -- no collision.
        assert_eq!(
            attributed_owner(&pool, "s3", &key).await.expect("query"),
            Some(repo_s3),
            "the s3 object must attribute to the s3 repository"
        );
        assert_eq!(
            attributed_owner(&pool, "gcs", &key).await.expect("query"),
            Some(repo_gcs),
            "the gcs object must attribute to the gcs repository"
        );

        // Each tenant can read its OWN object on its OWN backend (the bug made
        // both 404).
        assert!(
            flat_key_readable(&pool, repo_s3, "s3", &key).await,
            "s3 tenant must read its own object"
        );
        assert!(
            flat_key_readable(&pool, repo_gcs, "gcs", &key).await,
            "gcs tenant must read its own object"
        );

        // Cross-backend isolation still holds: neither owns the other's object.
        assert!(!flat_key_readable(&pool, repo_s3, "gcs", &key).await);
        assert!(!flat_key_readable(&pool, repo_gcs, "s3", &key).await);

        // And write attribution is likewise per-backend: each may claim/own its
        // own object without the other's claim blocking it (#2671, write side).
        let wkey = format!("maven/com/acme/mix/1.0/mix-1.0-{}.pom", Uuid::new_v4());
        claim_flat_key_on_write(&pool, repo_s3, "s3", &wkey)
            .await
            .expect("s3 claim");
        claim_flat_key_on_write(&pool, repo_gcs, "gcs", &wkey)
            .await
            .expect("gcs claim must not collide with the s3 claim");
        guard_flat_key_writable(&pool, repo_s3, "s3", &wkey)
            .await
            .expect("s3 owner re-write allowed");
        guard_flat_key_writable(&pool, repo_gcs, "gcs", &wkey)
            .await
            .expect("gcs owner re-write allowed");
        assert_eq!(
            attributed_owner(&pool, "s3", &wkey).await.expect("query"),
            Some(repo_s3)
        );
        assert_eq!(
            attributed_owner(&pool, "gcs", &wkey).await.expect("query"),
            Some(repo_gcs)
        );

        clear_claims(&pool, &[repo_s3, repo_gcs]).await;
        tdh::cleanup(&pool, repo_gcs, Uuid::nil()).await;
        tdh::cleanup(&pool, repo_s3, Uuid::nil()).await;
    }

    async fn clear_claims(pool: &PgPool, repos: &[Uuid]) {
        for repo in repos {
            sqlx::query("DELETE FROM maven_flat_object_owner WHERE repository_id = $1")
                .bind(repo)
                .execute(pool)
                .await
                .ok();
        }
    }

    /// Seed a parent artifact plus an `artifact_metadata` row whose `files[]`
    /// lists a row-less companion under the given JSON key spelling.
    async fn seed_parent_with_files_entry(
        pool: &PgPool,
        repo_id: Uuid,
        parent_path: &str,
        parent_key: &str,
        json_key_name: &str,
        companion_key: &str,
    ) {
        let parent_id: Uuid = sqlx::query_scalar(
            "INSERT INTO artifacts \
             (repository_id, path, name, size_bytes, checksum_sha256, content_type, storage_key) \
             VALUES ($1, $2, $3, 1, $4, 'application/octet-stream', $5) \
             RETURNING id",
        )
        .bind(repo_id)
        .bind(parent_path)
        .bind(parent_path)
        .bind("0".repeat(64))
        .bind(parent_key)
        .fetch_one(pool)
        .await
        .expect("seed parent artifact");
        let files = serde_json::json!([{ json_key_name: companion_key }]);
        sqlx::query(
            "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
             VALUES ($1, 'maven', jsonb_build_object('files', $2::jsonb))",
        )
        .bind(parent_id)
        .bind(files)
        .execute(pool)
        .await
        .expect("seed artifact_metadata");
    }

    /// Regression for the `files[]` key-casing mismatch: the GAV-grouped upload
    /// handler has always written camelCase `"storageKey"` entries (#418), but
    /// the metadata-files owner lookup matched snake_case `'storage_key'` only
    /// -- so the layer NEVER matched real data and every legacy row-less
    /// companion (`.pom`/`.module`/`-sources.jar` of a GAV-grouped upload)
    /// failed closed on cloud backends.
    ///
    /// This test FAILS on the pre-fix SQL (attributed_owner returns None for a
    /// camelCase entry) and PASSES with the COALESCE fix.
    #[tokio::test]
    async fn test_attributed_owner_from_metadata_files_camelcase() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        set_repo_backend(&pool, repo, "s3").await;
        let gav = Uuid::new_v4();
        let parent_key = format!("maven/com/acme/camel/{gav}/camel-1.0.jar");
        let companion_key = format!("maven/com/acme/camel/{gav}/camel-1.0.pom");
        seed_parent_with_files_entry(
            &pool,
            repo,
            "com/acme/camel/1.0/camel-1.0.jar",
            &parent_key,
            "storageKey", // what the upload handler actually writes
            &companion_key,
        )
        .await;

        // The row-less companion attributes to the parent's repository...
        assert_eq!(
            attributed_owner(&pool, "s3", &companion_key)
                .await
                .expect("query"),
            Some(repo),
            "camelCase files[] entry must attribute the companion to its parent's repo"
        );
        // ...and is readable by that repository (this is what 404'd pre-fix).
        assert!(
            flat_key_readable(&pool, repo, "s3", &companion_key).await,
            "owner must read its own row-less companion"
        );
        // Derived checksum sidecars inherit the companion's owner.
        assert_eq!(
            attributed_owner(&pool, "s3", &format!("{companion_key}.sha1"))
                .await
                .expect("query"),
            Some(repo)
        );
        // A foreign repository still cannot read it (isolation unchanged).
        let (foreign, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        set_repo_backend(&pool, foreign, "s3").await;
        assert!(!flat_key_readable(&pool, foreign, "s3", &companion_key).await);

        tdh::cleanup(&pool, foreign, Uuid::nil()).await;
        tdh::cleanup(&pool, repo, Uuid::nil()).await;
    }

    /// Snake_case entries (hand-repaired rows, or data written by an external
    /// importer following the migration's spelling) keep working -- COALESCE
    /// accepts both spellings.
    #[tokio::test]
    async fn test_attributed_owner_from_metadata_files_snake_case() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        set_repo_backend(&pool, repo, "s3").await;
        let gav = Uuid::new_v4();
        let parent_key = format!("maven/com/acme/snake/{gav}/snake-1.0.jar");
        let companion_key = format!("maven/com/acme/snake/{gav}/snake-1.0.pom");
        seed_parent_with_files_entry(
            &pool,
            repo,
            "com/acme/snake/1.0/snake-1.0.jar",
            &parent_key,
            "storage_key",
            &companion_key,
        )
        .await;
        assert_eq!(
            attributed_owner(&pool, "s3", &companion_key)
                .await
                .expect("query"),
            Some(repo),
            "snake_case files[] entry must keep attributing after the fix"
        );
        tdh::cleanup(&pool, repo, Uuid::nil()).await;
    }

    /// The attribution table is the claims ledger: an explicit claim (write-time
    /// first-writer-wins, backfill, or operator repair) must outrank an
    /// attribution *derived* from another repository's metadata `files[]`, so
    /// the read path always agrees with `guard_flat_key_writable`, which
    /// enforces against the recorded claim (#2942).
    ///
    /// This test FAILS under the pre-fix layer order (metadata derivation
    /// consulted first would attribute the key to the parent's repository) and
    /// PASSES with the table consulted first.
    #[tokio::test]
    async fn test_attribution_table_claim_outranks_metadata_derivation() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (claimant, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        let (deriver, _, _) = tdh::create_repo(&pool, "local", "maven").await;
        set_repo_backend(&pool, claimant, "s3").await;
        set_repo_backend(&pool, deriver, "s3").await;
        let gav = Uuid::new_v4();
        let parent_key = format!("maven/com/acme/prec/{gav}/prec-1.0.jar");
        let contested_key = format!("maven/com/acme/prec/{gav}/prec-1.0.pom");
        // `deriver`'s parent metadata lists the contested key...
        seed_parent_with_files_entry(
            &pool,
            deriver,
            "com/acme/prec/1.0/prec-1.0.jar",
            &parent_key,
            "storageKey",
            &contested_key,
        )
        .await;
        // ...but `claimant` holds the recorded claim.
        sqlx::query(
            "INSERT INTO maven_flat_object_owner \
             (storage_backend, storage_key, repository_id, source) \
             VALUES ('s3', $1, $2, 'write_claim')",
        )
        .bind(&contested_key)
        .bind(claimant)
        .execute(&pool)
        .await
        .expect("seed claim");

        assert_eq!(
            attributed_owner(&pool, "s3", &contested_key)
                .await
                .expect("query"),
            Some(claimant),
            "a recorded claim must outrank metadata-derived attribution"
        );
        assert!(
            flat_key_readable(&pool, claimant, "s3", &contested_key).await,
            "the claimant reads its claimed key"
        );
        assert!(
            !flat_key_readable(&pool, deriver, "s3", &contested_key).await,
            "the deriving repository must not read a key claimed by another"
        );

        clear_claims(&pool, &[claimant, deriver]).await;
        tdh::cleanup(&pool, deriver, Uuid::nil()).await;
        tdh::cleanup(&pool, claimant, Uuid::nil()).await;
    }
}
