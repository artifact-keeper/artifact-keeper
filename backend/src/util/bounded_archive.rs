//! Bounded archive decompression for ingestion/serve metadata extraction.
//!
//! Every format that needs package coordinates (name/version/description)
//! decompresses the uploaded or served archive *inside the request handler* to
//! read a single small metadata file (`Chart.yaml`, `.nuspec`, `pubspec.yaml`,
//! `METADATA`, `.podspec.json`, `metadata.config`, …). Those extractors never
//! touch the scanner's bounded extractors (`unpack_*_limited`, #2514) nor the
//! Debian-index cap (#2482), so historically they decoded a gzip/zip/bz2 stream
//! with **no cap on total decompressed bytes**, walked tar entries with **no
//! entry-count cap**, and read the target entry with **no per-entry cap** — a
//! decompression-bomb / unbounded-memory surface at upload and serve time.
//!
//! This module consolidates the proven bounding primitives into three shared
//! helpers so every ingestion metadata extractor gets the same three caps with
//! one implementation:
//!
//! 1. a **total decompressed-byte budget** on the decoded stream (default
//!    128 MiB, env [`MAX_INGEST_DECOMPRESSED_BYTES_ENV`]) — the core mechanism;
//!    it defeats both the *pre-target-inflation* bomb (huge entries walked
//!    before the metadata file) and the *entry-count* bomb (the walk hits the
//!    byte budget and stops),
//! 2. an **entry-count cap** (default 10 000, env
//!    [`MAX_INGEST_ARCHIVE_ENTRIES_ENV`]) — defence-in-depth against
//!    inode/entry-count bombs with a clearer error. For ZIPs the count declared
//!    in the end-of-central-directory record (or ZIP64 EOCD) is checked BEFORE
//!    [`zip::ZipArchive::new`] parses the central directory, so a body near the
//!    upload cap with millions of tiny entries is refused without that
//!    temporary parse (#5526); the post-parse `archive.len()` check stays as the
//!    authoritative second line for the parsed central directory,
//! 3. an **8 MiB per-metadata-entry cap** ([`MAX_INGEST_METADATA_ENTRY_BYTES`])
//!    — a metadata file larger than this is itself a bomb.
//!
//! Reference implementations reused here (do not re-derive):
//! - the scanner's `positive_env_or` env-override idiom and `copy_entry_bounded`
//!   running-budget check (#2514),
//! - the Debian index `.take()` byte budget (#2482),
//! - **`api/handlers/swift.rs::extract_manifest_from_zip`** — already correctly
//!   bounded (`size()` pre-check + `.take(N + 1)` per entry, random-access zip
//!   so unmatched entries are never inflated); this module generalises exactly
//!   that pattern to the other formats.
//!
//! All caps sit far above real packages — metadata files are KB-scale, so a
//! legitimate large chart/wheel/nupkg/pod/gem reads only a few KB before the
//! match and never approaches a cap. A cap breach is surfaced as
//! [`AppError::Validation`] (HTTP 400) so ingestion **rejects** the bomb rather
//! than silently truncating or hanging.

use std::collections::HashMap;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::error::{AppError, Result};

/// Total decompressed bytes any single ingestion metadata-extraction may
/// consume before it is rejected as a suspected decompression bomb. 128 MiB
/// matches the Debian #2482 index cap; it is generous for real charts/wheels/
/// nupkgs (whose metadata files are KB) — the cap only bites on bombs or on
/// pre-target inflation.
pub const DEFAULT_MAX_INGEST_DECOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;

/// Env var overriding [`DEFAULT_MAX_INGEST_DECOMPRESSED_BYTES`]. Value is a
/// plain decimal byte count; blank/zero/non-numeric falls back to the default.
/// Named to mirror the scanner's `MAX_SCAN_EXTRACTED_BYTES` so operators tune
/// ingestion and scan caps with the same idiom.
pub const MAX_INGEST_DECOMPRESSED_BYTES_ENV: &str = "MAX_INGEST_DECOMPRESSED_BYTES";

/// Default maximum tar/zip entries walked while searching for the metadata
/// file. 10 000 matches conda's `MAX_TAR_ENTRIES`; bounds inode/entry-count
/// bombs.
pub const DEFAULT_MAX_INGEST_ARCHIVE_ENTRIES: u64 = 10_000;

/// Env var overriding [`DEFAULT_MAX_INGEST_ARCHIVE_ENTRIES`] (#4093), for
/// packages that legitimately ship more files (a Composer package that
/// vendors its dependencies). Value is a plain decimal entry count;
/// blank/zero/non-numeric falls back to the default, like
/// [`MAX_INGEST_DECOMPRESSED_BYTES_ENV`].
pub const MAX_INGEST_ARCHIVE_ENTRIES_ENV: &str = "MAX_INGEST_ARCHIVE_ENTRIES";

/// Maximum bytes read for the single matched metadata entry (`Chart.yaml` /
/// `.nuspec` / `pubspec.yaml` / `METADATA` / …). 8 MiB is ≥ helm's prior 4 MiB
/// per-entry cap; a metadata file larger than this is itself a bomb.
pub const MAX_INGEST_METADATA_ENTRY_BYTES: u64 = 8 * 1024 * 1024;

/// Parse a positive-integer environment override, falling back to `default`
/// when the variable is unset, blank, non-numeric, or zero (a zero cap would
/// reject every upload, so it is treated as "unset"). Mirrors the scanner's
/// `positive_env_or` so the parse/filter logic reads identically.
pub fn positive_env_or(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(default)
}

/// Effective total decompressed-byte ceiling, honouring
/// [`MAX_INGEST_DECOMPRESSED_BYTES_ENV`] over the default.
pub fn max_ingest_decompressed_bytes() -> u64 {
    positive_env_or(
        MAX_INGEST_DECOMPRESSED_BYTES_ENV,
        DEFAULT_MAX_INGEST_DECOMPRESSED_BYTES,
    )
}

/// Effective archive entry-count ceiling, honouring
/// [`MAX_INGEST_ARCHIVE_ENTRIES_ENV`] over the default.
pub fn max_ingest_archive_entries() -> u64 {
    positive_env_or(
        MAX_INGEST_ARCHIVE_ENTRIES_ENV,
        DEFAULT_MAX_INGEST_ARCHIVE_ENTRIES,
    )
}

/// Reject `archive` when its central directory holds more entries than
/// [`max_ingest_archive_entries`]. Shared by this module's ZIP readers and by
/// readers such as MCPB's manifest lookup that do not go through
/// [`read_metadata_from_zip`].
pub fn check_zip_entry_count<R: Read + Seek>(archive: &zip::ZipArchive<R>) -> Result<()> {
    check_zip_entry_count_value(archive.len() as u64, max_ingest_archive_entries())
}

/// Stand-in for a ZIP64 count that cannot be read from the scanned tail. A
/// real count this large cannot be represented by `zip`, so the comparison
/// helper always rejects it instead of skipping the pre-parse guard (#5526).
const UNREADABLE_ZIP64_ENTRY_COUNT: u64 = u64::MAX;

/// Compare a parsed or declared ZIP entry count with an explicit ceiling. The
/// one error shape keeps the pre-parse refusal (#5526) indistinguishable from
/// the authoritative post-parse `archive.len()` refusal.
fn check_zip_entry_count_value(entry_count: u64, max_entries: u64) -> Result<()> {
    if entry_count == UNREADABLE_ZIP64_ENTRY_COUNT || entry_count > max_entries {
        return Err(AppError::Validation(format!(
            "{ZIP_TOO_MANY_ENTRIES} (> {}); refusing suspected decompression bomb",
            max_entries
        )));
    }
    Ok(())
}

/// How the entry-count refusal starts, pre-parse or post-parse.
const ZIP_TOO_MANY_ENTRIES: &str = "ZIP archive contains too many entries";

/// Whether `err` is the ZIP entry-count refusal, so a caller that tolerates
/// an unreadable archive can still refuse one that is over the ceiling.
pub fn is_zip_entry_count_refusal(err: &AppError) -> bool {
    matches!(err, AppError::Validation(msg) if msg.starts_with(ZIP_TOO_MANY_ENTRIES))
}

const ZIP_EOCD_SIGNATURE: &[u8; 4] = b"PK\x05\x06";
const ZIP64_LOCATOR_SIGNATURE: &[u8; 4] = b"PK\x06\x07";
const ZIP64_EOCD_SIGNATURE: &[u8; 4] = b"PK\x06\x06";
const ZIP_EOCD_LEN: usize = 22;
const ZIP64_LOCATOR_LEN: usize = 20;
const ZIP64_EOCD_MIN_LEN: usize = 56;
/// An EOCD, its maximum-length comment, a ZIP64 locator and a minimum ZIP64
/// EOCD all fit in this tail. No other part of the archive is needed to read
/// the declared entry count.
const ZIP_END_SCAN_BYTES: usize =
    ZIP_EOCD_LEN + u16::MAX as usize + ZIP64_LOCATOR_LEN + ZIP64_EOCD_MIN_LEN;

fn read_le_u16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn read_le_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn read_le_u64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

/// Every EOCD candidate in `tail`, last first: each EOCD signature whose
/// record and comment end at or before `tail`'s end, the same test `zip`
/// applies (trailing bytes after the comment are valid to it). `zip` tries
/// the last candidate first and, when that one is unusable, falls back to an
/// earlier one, so a record placed inside the real record's comment can be
/// the last candidate without being the one `zip` parses
/// (GHSA-3c26-mq3c-g9vc). The pre-parse check therefore bounds every
/// candidate, not just the last.
fn zip_eocd_candidates(tail: &[u8]) -> impl Iterator<Item = usize> + '_ {
    let mut end = tail.len();
    std::iter::from_fn(move || {
        while end >= ZIP_EOCD_LEN {
            let at = tail[..end]
                .windows(4)
                .rposition(|w| w == ZIP_EOCD_SIGNATURE)?;
            end = at;
            if at + ZIP_EOCD_LEN <= tail.len() {
                let comment_len = read_le_u16(tail, at + 20)? as usize;
                if at + ZIP_EOCD_LEN + comment_len <= tail.len() {
                    return Some(at);
                }
            }
        }
        None
    })
}

/// Find the ZIP64 EOCD immediately preceding the locator at `before`. Its
/// `size` field includes an optional extensible-data sector, so the record
/// start is located by matching the signature whose record ends at `before`
/// rather than assuming the minimum 56-byte length.
fn find_zip64_eocd_before(tail: &[u8], before: usize) -> Option<usize> {
    if before < ZIP64_EOCD_MIN_LEN {
        return None;
    }
    for at in (0..=before - ZIP64_EOCD_MIN_LEN).rev() {
        if tail.get(at..at + 4)? != ZIP64_EOCD_SIGNATURE {
            continue;
        }
        let size = usize::try_from(read_le_u64(tail, at + 4)?).ok()?;
        if size < 44 {
            continue;
        }
        if at.checked_add(12)?.checked_add(size)? == before {
            return Some(at);
        }
    }
    None
}

/// The entry count the EOCD candidate at `eocd` declares, or `None` when
/// `zip` skips that candidate without parsing a central directory for it: a
/// 32-bit record whose disk fields describe a multi-disk archive. Skipping
/// those keeps a stray signature in compressed data or a comment from
/// refusing a valid archive, since such bytes almost never also carry
/// single-disk fields.
fn zip_eocd_candidate_count(tail: &[u8], eocd: usize) -> Option<u64> {
    let disk = read_le_u16(tail, eocd + 4)?;
    let disk_with_cd = read_le_u16(tail, eocd + 6)?;
    let on_disk16 = read_le_u16(tail, eocd + 8)?;
    let total16 = read_le_u16(tail, eocd + 10)?;
    let cd_size = read_le_u32(tail, eocd + 12)?;
    let cd_offset = read_le_u32(tail, eocd + 16)?;
    let single_disk = disk == 0 && disk_with_cd == 0 && on_disk16 == total16;
    if total16 != u16::MAX && cd_size != u32::MAX && cd_offset != u32::MAX {
        return single_disk.then_some(u64::from(total16));
    }

    // A ZIP64 archive stores the real total in the ZIP64 EOCD, pointed to by
    // the locator directly before the EOCD. If either is outside the scanned
    // tail, refuse instead of falling back to the placeholder: a raised entry
    // ceiling could otherwise accept the placeholder and skip this guard.
    // Without a locator `zip` reads the record as 32-bit, and skips it when
    // its disk fields are multi-disk.
    let locator = eocd.checked_sub(ZIP64_LOCATOR_LEN);
    let has_locator = locator.is_some_and(|locator| {
        tail.get(locator..locator + 4) == Some(ZIP64_LOCATOR_SIGNATURE.as_slice())
    });
    let Some(locator) = locator.filter(|_| has_locator) else {
        return single_disk.then_some(UNREADABLE_ZIP64_ENTRY_COUNT);
    };
    let Some(zip64) = find_zip64_eocd_before(tail, locator) else {
        return Some(UNREADABLE_ZIP64_ENTRY_COUNT);
    };
    Some(read_le_u64(tail, zip64 + 32).unwrap_or(UNREADABLE_ZIP64_ENTRY_COUNT))
}

/// Read the declared central-directory entry count from the EOCD candidates
/// in `tail` (and their ZIP64 EOCDs where the 16-bit fields are sentinels):
/// the largest count of any candidate `zip` could parse, so whichever one it
/// settles on is bounded (GHSA-3c26-mq3c-g9vc). `None` means the tail holds
/// no recognisable ZIP end record; the caller then relies on the post-parse
/// `archive.len()` check. A sentinel whose ZIP64 record cannot be read is
/// reported as [`UNREADABLE_ZIP64_ENTRY_COUNT`] so the caller refuses it.
pub fn declared_zip_entry_count_from_tail(tail: &[u8]) -> Option<u64> {
    zip_eocd_candidates(tail)
        .filter_map(|eocd| zip_eocd_candidate_count(tail, eocd))
        .max()
}

/// Read the declared entry count from the end of `reader` without consuming
/// it. The reader is rewound to its original position even when the tail is
/// malformed, so `ZipArchive::new` still sees the same bytes.
pub fn declared_zip_entry_count<R: Read + Seek>(reader: &mut R) -> Option<u64> {
    let pos = reader.stream_position().ok()?;
    let len = reader.seek(SeekFrom::End(0)).ok()?;
    let tail_len = usize::try_from(len.min(ZIP_END_SCAN_BYTES as u64)).ok()?;
    let tail = (|| -> io::Result<Vec<u8>> {
        reader.seek(SeekFrom::End(-(tail_len as i64)))?;
        let mut tail = vec![0u8; tail_len];
        reader.read_exact(&mut tail)?;
        Ok(tail)
    })();
    let _ = reader.seek(SeekFrom::Start(pos));
    declared_zip_entry_count_from_tail(&tail.ok()?)
}

/// Refuse a declared entry count above `max_entries` before a ZIP is parsed.
/// Call this on an already-buffered tail (MCPB's inspection holds one) or via
/// [`check_declared_zip_entry_count_limited`] on a reader.
pub fn check_declared_zip_entry_count_in_tail(tail: &[u8], max_entries: u64) -> Result<()> {
    if let Some(count) = declared_zip_entry_count_from_tail(tail) {
        check_zip_entry_count_value(count, max_entries)?;
    }
    Ok(())
}

/// [`check_declared_zip_entry_count_in_tail`] with the shared ceiling.
pub fn check_declared_zip_entry_count_from_tail(tail: &[u8]) -> Result<()> {
    check_declared_zip_entry_count_in_tail(tail, max_ingest_archive_entries())
}

/// Pre-parse counterpart of [`check_zip_entry_count`] with an explicit ceiling.
/// Readers that raise the ceiling for a name walk use this so the declared
/// count is checked against the same limit as the post-parse one.
pub fn check_declared_zip_entry_count_limited<R: Read + Seek>(
    reader: &mut R,
    max_entries: u64,
) -> Result<()> {
    if let Some(count) = declared_zip_entry_count(reader) {
        check_zip_entry_count_value(count, max_entries)?;
    }
    Ok(())
}

/// [`check_declared_zip_entry_count_limited`] with the shared ceiling.
pub fn check_declared_zip_entry_count<R: Read + Seek>(reader: &mut R) -> Result<()> {
    check_declared_zip_entry_count_limited(reader, max_ingest_archive_entries())
}

/// Open `reader` as a ZIP for ingest with the shared entry ceiling
/// (GHSA-3c26-mq3c-g9vc): an archive whose declared count is over
/// [`max_ingest_archive_entries`] is refused before `zip::ZipArchive::new`
/// parses its central directory, and one whose parsed count is over it
/// after (#5526). The outer `Err` is that refusal; the inner one is `zip`'s
/// own, for the caller to report in its words.
pub fn open_ingest_zip<R: Read + Seek>(
    reader: R,
) -> Result<zip::result::ZipResult<zip::ZipArchive<R>>> {
    open_ingest_zip_limited(reader, max_ingest_archive_entries())
}

/// `_limited` seam for [`open_ingest_zip`].
pub fn open_ingest_zip_limited<R: Read + Seek>(
    mut reader: R,
    max_entries: u64,
) -> Result<zip::result::ZipResult<zip::ZipArchive<R>>> {
    check_declared_zip_entry_count_limited(&mut reader, max_entries)?;
    match zip::ZipArchive::new(reader) {
        Ok(archive) => {
            check_zip_entry_count_value(archive.len() as u64, max_entries)?;
            Ok(Ok(archive))
        }
        Err(e) => Ok(Err(e)),
    }
}

// ---------------------------------------------------------------------------
// Concurrency cap (#2561)
// ---------------------------------------------------------------------------
//
// The three per-archive caps above bound a *single* extraction's memory/CPU,
// but place no bound on the NUMBER of extractions running at once. Every
// ingestion/serve metadata extractor decodes on the request path, so N parallel
// uploads decode N archives concurrently — N × up-to-`max_ingest_decompressed_bytes()`
// decode buffers plus N × decompressor CPU at the same time. This mirrors the
// scanner's own concurrent-extraction gap (`scanner_service.rs` #2540), which
// caps in-flight scan-workspace extractions with a process-wide semaphore.
//
// This module adds the ingestion analogue: a process-wide semaphore whose
// permits bound the number of concurrent ingestion decodes. Unlike the
// scanner's FIFO *blocking* acquire (detached background scans have no client
// latency SLA and must complete), ingestion decode happens on the request path,
// so the guard is acquired FAST-FAIL: on saturation it sheds the request with a
// 503 ([`AppError::ServiceUnavailable`]) instead of queueing more decode work.
// The async seam ([`with_ingest_extraction_async`]) first waits a short,
// bounded time with a capped queue before it sheds (#6221; see "Bounded wait
// before shedding" below); a waiter holds no permit, so the bound is unchanged.
// It is a *separate* semaphore from the scanner's, so ingestion and scan
// extractions do not double-count against one shared budget.

/// Default cap on how many ingestion/serve archive decompressions may run at
/// once, across ALL format extractors. Bounds worst-case concurrent decode
/// memory/CPU to roughly `cap × per-archive-cap`. A small default keeps the
/// out-of-the-box worst case modest while still allowing parallel uploads.
#[cfg(not(test))]
pub const DEFAULT_MAX_CONCURRENT_INGEST_EXTRACTIONS: usize = 8;

/// #3407: the `--lib` test binary runs ~15k tests concurrently against one
/// process, and the DB-backed ones publish real archives through the real
/// handlers. Because these caps FAST-FAIL rather than queue, a production-sized
/// budget of 8 turns "more than eight tests happened to be decoding at the same
/// instant" into a 503, which is how the NuGet `push_db_tests`/`read_db_tests`
/// cluster failed intermittently — on transport, not on any assertion.
///
/// A test-only budget, never compiled into the shipped binary (`cfg(test)` is
/// not set for it, and `backend/tests/` links the library without it). The
/// production defaults, the env overrides, and the fairness behaviour are all
/// unchanged; only the number of permits the test binary hands itself differs.
#[cfg(test)]
pub const DEFAULT_MAX_CONCURRENT_INGEST_EXTRACTIONS: usize = 4096;

/// Env var overriding [`DEFAULT_MAX_CONCURRENT_INGEST_EXTRACTIONS`]. A blank,
/// non-numeric, or zero value falls back to the default (a zero cap would wedge
/// every upload, so it is treated as "unset").
pub const MAX_CONCURRENT_INGEST_EXTRACTIONS_ENV: &str = "MAX_CONCURRENT_INGEST_EXTRACTIONS";

/// Clamp a parsed permit count into the range tokio's `Semaphore` accepts.
/// `Semaphore::new` panics above [`Semaphore::MAX_PERMITS`] (2^61 - 1), and a
/// panic inside the `OnceLock` initializer would re-panic on EVERY subsequent
/// decode (the init is retried), wedging all ingestion — so an absurd override
/// is clamped rather than trusted. The floor of 1 keeps the semaphore usable
/// even if a caller ever bypasses `positive_env_or`'s zero filter.
fn clamp_ingest_permits(v: u64) -> usize {
    usize::try_from(v)
        .unwrap_or(usize::MAX)
        .clamp(1, Semaphore::MAX_PERMITS)
}

/// Effective concurrent-ingest-extraction cap, honouring
/// [`MAX_CONCURRENT_INGEST_EXTRACTIONS_ENV`] over the default, clamped to what
/// `Semaphore::new` accepts (see [`clamp_ingest_permits`]).
fn max_concurrent_ingest_extractions() -> usize {
    clamp_ingest_permits(positive_env_or(
        MAX_CONCURRENT_INGEST_EXTRACTIONS_ENV,
        DEFAULT_MAX_CONCURRENT_INGEST_EXTRACTIONS as u64,
    ))
}

/// Process-wide semaphore bounding concurrent ingestion decompressions. Seeded
/// once from [`max_concurrent_ingest_extractions`]; each in-flight extraction
/// holds one permit (via [`IngestExtractionGuard`]) only for the duration of the
/// decode. Never `close()`d — it lives for the process lifetime.
fn ingest_extraction_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(max_concurrent_ingest_extractions())))
}

/// RAII guard representing one in-flight ingestion decompression. Hold it across
/// the (synchronous) decode call and drop it promptly afterwards — dropping it
/// releases the permit(s) so a slow downstream (DB/storage) never keeps a decode
/// slot occupied. Acquire it with [`acquire_ingest_extraction`].
///
/// The guard holds up to two permits: the process-wide global permit (the hard
/// ceiling, #2561) and — when the extraction is attributed to a tenant (#2598) —
/// the tenant's per-tenant sub-limit permit. Both are released together on drop.
#[must_use = "hold the guard across the decode; dropping it immediately releases the permit"]
#[derive(Debug)]
pub struct IngestExtractionGuard {
    /// Global ceiling permit (#2561) — always held.
    _global: OwnedSemaphorePermit,
    /// Per-tenant sub-limit permit (#2598) — held only on the keyed path; the
    /// global-only `_from` seam and background/unattributed callers leave it
    /// `None`.
    _tenant: Option<OwnedSemaphorePermit>,
}

/// Try to reserve one ingestion-decompression slot on `sem`, FAST-FAIL: on
/// saturation return an [`AppError::ServiceUnavailable`] (HTTP 503) rather than
/// blocking, so an overloaded server sheds excess decode work instead of piling
/// up memory/CPU. The `_from` seam takes the semaphore explicitly so tests can
/// drive a local cap without touching the process singleton.
///
/// This is the *global-only* acquire (no per-tenant sub-limit); the keyed
/// fairness path is [`acquire_ingest_extraction_paired`].
fn acquire_ingest_extraction_from(sem: &Arc<Semaphore>) -> Result<IngestExtractionGuard> {
    match sem.clone().try_acquire_owned() {
        Ok(permit) => Ok(IngestExtractionGuard {
            _global: permit,
            _tenant: None,
        }),
        Err(_) => Err(global_ingest_busy_err()),
    }
}

/// The 503 shed when the *global* ingestion ceiling is saturated.
fn global_ingest_busy_err() -> AppError {
    AppError::ServiceUnavailable(
        "Server is busy decompressing other uploads; please retry shortly".to_string(),
    )
}

/// Reserve one process-wide ingestion-decompression slot, FAST-FAIL to a 503 on
/// saturation. Applies the per-tenant fairness sub-limit (#2598) for the
/// ambient tenant (see [`current_tenant`]) *before* the global ceiling, so a
/// single noisy tenant can never consume the whole global budget and starve its
/// neighbours. Call this in the async handler immediately before invoking the
/// (synchronous) archive extractor and hold the returned guard across that call.
/// Most call sites should prefer [`with_ingest_extraction`] /
/// [`with_ingest_extraction_async`], which scope the permit for you.
pub fn acquire_ingest_extraction() -> Result<IngestExtractionGuard> {
    acquire_ingest_extraction_keyed(
        ingest_extraction_semaphore(),
        &current_tenant(),
        max_concurrent_ingest_extractions_per_tenant(),
    )
}

/// Run `decode` (a synchronous archive decompression) while holding one
/// process-wide ingestion-decompression slot. FAST-FAILS with the 503
/// [`AppError::ServiceUnavailable`] on saturation *without* invoking `decode`;
/// otherwise the permit is held exactly for the duration of `decode` and
/// released as it returns (before any DB/storage work in the caller). `decode`'s
/// own return value — `Result`, `Option`, plain value — passes through inside
/// the `Ok`, so callers layer their existing error mapping on top:
///
/// ```ignore
/// let spec = with_ingest_extraction(|| extract_gemspec(&body))
///     .map_err(|e| e.into_response())?   // 503 shed
///     .map_err(|e| bad_request(e))?;     // decode's own error
/// ```
///
/// **This budget is for the *ingest* (publish/upload) path only.** A read path
/// that needs to re-open a stored archive must use
/// [`with_registry_extraction`] instead — see its docs for why.
pub fn with_ingest_extraction<T>(decode: impl FnOnce() -> T) -> Result<T> {
    let _permit = acquire_ingest_extraction()?;
    Ok(decode())
}

/// `_from` seam for [`with_ingest_extraction`] — lets unit tests drive a local
/// (global-only) cap without touching the process singleton or the per-tenant
/// registry.
fn with_ingest_extraction_from<T>(sem: &Arc<Semaphore>, decode: impl FnOnce() -> T) -> Result<T> {
    let _permit = acquire_ingest_extraction_from(sem)?;
    Ok(decode())
}

/// Like [`with_ingest_extraction`] but holds the slot across an `.await` — for
/// decodes that hop to a blocking thread (`spawn_blocking`) so the permit must
/// span the join. Being async, it waits a bounded time for a slot before
/// shedding (#6221, [`acquire_ingest_extraction_waiting`]): a short burst of
/// uploads queues instead of failing, and a flood still gets the same 503. The
/// future is never constructed when the request is shed.
pub async fn with_ingest_extraction_async<T, F>(decode: impl FnOnce() -> F) -> Result<T>
where
    F: std::future::Future<Output = T>,
{
    let _permit = acquire_ingest_extraction_waiting().await?;
    Ok(decode().await)
}

/// Waiting counterpart of [`with_ingest_extraction`] for an async caller whose
/// decode is synchronous (#6230). It waits for a slot exactly as
/// [`with_ingest_extraction_async`] does, then runs `decode` and releases the
/// permit as it returns, before any DB/storage work in the caller. `decode` is
/// never invoked when the request is shed.
///
/// Every request-path caller that can `.await` uses this rather than the
/// fast-fail [`with_ingest_extraction`]: tokio hands a freed permit to a
/// queued waiter before any `try_acquire` can see it, so a fast-fail caller
/// always sheds while an async upload waits in a line it needs.
pub async fn with_ingest_extraction_waiting<T>(decode: impl FnOnce() -> T) -> Result<T> {
    let _permit = acquire_ingest_extraction_waiting().await?;
    Ok(decode())
}

// ---------------------------------------------------------------------------
// Per-tenant fairness sub-limit (#2598)
// ---------------------------------------------------------------------------
//
// The global cap above (#2561) bounds worst-case aggregate decode memory/CPU,
// but it is fair only in aggregate: one noisy tenant firing many concurrent
// uploads can consume every global permit and starve other tenants, which then
// see 503s caused entirely by a neighbour. This layer adds per-tenant fairness
// at the SAME acquire seam so all ~20 extractor call sites inherit it.
//
// Fairness key: the **repository** (`TenantKey::Repo(repo_id)`). A repository is
// AK's natural tenant boundary — it belongs to exactly one organisation and
// every ingestion/serve decode targets exactly one repo. Crucially,
// `repo_visibility_middleware` already resolves the repo id once for every
// format ingestion/serve route, so a single ambient scope set there
// ([`run_with_tenant_scope`]) attributes every downstream extractor decode to
// its tenant with no per-handler plumbing. Contexts with no request-scoped repo
// (background curation sync / migration import, or the middleware branches that
// never resolve a repo) run under [`TenantKey::Unattributed`], a shared bucket
// still bounded by the global ceiling.
//
// Mechanism: each tenant gets its own small semaphore (the sub-limit). An
// acquire takes the tenant sub-permit FIRST (fast-fail 503 when the tenant is
// already at its sub-limit, so it sheds without ever touching a global permit),
// THEN the global permit as the hard backstop (fast-fail 503 when the global
// ceiling is saturated). Shedding both with a 503 mirrors #2561's fast-fail
// semantics rather than queueing more decode work. The sub-limit is clamped to
// at most the global ceiling (a sub-limit above the ceiling can never bind).
//
// The tenant semaphores live in a `Weak`-valued registry: while a tenant holds
// any permit its semaphore is kept alive by the guard's owned permit; once idle
// the `Arc` drops, the `Weak` dies, and the entry self-cleans on the next
// lookup, so the registry cannot grow unboundedly across a churn of tenants.

/// Fairness key identifying a tenant for the per-tenant ingest sub-limit.
///
/// See the module note above: the repository is the tenant boundary. Background
/// or pre-resolve contexts with no request-scoped repo share
/// [`TenantKey::Unattributed`], which is still bounded by the global ceiling.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TenantKey {
    /// A request attributed to a specific repository.
    Repo(uuid::Uuid),
    /// No request-scoped repository (background workers, or middleware branches
    /// that never resolved a repo). One shared bucket, global ceiling only.
    Unattributed,
}

/// Default per-tenant sub-limit: at most this many concurrent ingestion decodes
/// may be attributed to a single tenant. Kept below the global default (8) so
/// one tenant cannot monopolise the global budget; the remainder always stays
/// available to other tenants.
#[cfg(not(test))]
pub const DEFAULT_MAX_CONCURRENT_INGEST_EXTRACTIONS_PER_TENANT: usize = 4;

/// #3407: the per-tenant sub-limit binds even harder than the global one in the
/// test binary. `run_with_tenant_scope` is called by `repo_visibility_middleware`,
/// but the handler tests drive routers built by `tdh::Fixture::router_with_auth`,
/// which does not include that middleware — so `current_tenant()` returns
/// [`TenantKey::Unattributed`] for **every** test in the binary and all of them
/// contend for one shared four-permit bucket. Five concurrent uploads anywhere
/// in the suite shed the fifth.
///
/// See the sibling global default for why this is `cfg(test)`-only.
#[cfg(test)]
pub const DEFAULT_MAX_CONCURRENT_INGEST_EXTRACTIONS_PER_TENANT: usize = 1024;

// Compile-time invariant: the per-tenant sub-limit must be strictly below the
// global cap, or one tenant could take the whole global budget and the fairness
// layer would be a no-op. Enforced at compile time so a future edit to either
// default that breaks the relationship fails the build.
const _: () = assert!(
    DEFAULT_MAX_CONCURRENT_INGEST_EXTRACTIONS_PER_TENANT
        < DEFAULT_MAX_CONCURRENT_INGEST_EXTRACTIONS,
    "the per-tenant ingest sub-limit default must be strictly below the global cap default"
);

/// Env var overriding [`DEFAULT_MAX_CONCURRENT_INGEST_EXTRACTIONS_PER_TENANT`].
/// Same blank/non-numeric/zero fallback rules as the global cap; additionally
/// clamped to at most the effective global ceiling (see
/// [`effective_per_tenant_cap`]).
pub const MAX_CONCURRENT_INGEST_EXTRACTIONS_PER_TENANT_ENV: &str =
    "MAX_CONCURRENT_INGEST_EXTRACTIONS_PER_TENANT";

/// Clamp a configured per-tenant sub-limit into `[1, global]`. A sub-limit above
/// the global ceiling can never bind (the global backstop sheds first), so it is
/// pointless and is clamped to the ceiling; the floor of 1 keeps the sub-limit
/// usable. Pure (no env / no singletons) so it is trivially unit-testable.
fn effective_per_tenant_cap(configured: usize, global: usize) -> usize {
    configured.min(global).max(1)
}

/// Effective per-tenant concurrent-ingest sub-limit, honouring
/// [`MAX_CONCURRENT_INGEST_EXTRACTIONS_PER_TENANT_ENV`] over the default and
/// clamped to the global ceiling.
fn max_concurrent_ingest_extractions_per_tenant() -> usize {
    let configured = clamp_ingest_permits(positive_env_or(
        MAX_CONCURRENT_INGEST_EXTRACTIONS_PER_TENANT_ENV,
        DEFAULT_MAX_CONCURRENT_INGEST_EXTRACTIONS_PER_TENANT as u64,
    ));
    effective_per_tenant_cap(configured, max_concurrent_ingest_extractions())
}

tokio::task_local! {
    /// The tenant the current request's ingestion decodes are attributed to.
    /// Set once per request by `repo_visibility_middleware` via
    /// [`run_with_tenant_scope`]; unset outside a request (background workers).
    static INGEST_TENANT: TenantKey;
}

/// The tenant key in ambient scope, or [`TenantKey::Unattributed`] when none is
/// set (background workers, tests, or the pre-resolve middleware branches).
/// A plain synchronous read — safe to call from the non-async acquire seam.
fn current_tenant() -> TenantKey {
    INGEST_TENANT
        .try_with(|k| k.clone())
        .unwrap_or(TenantKey::Unattributed)
}

/// Run `fut` with `key` as the ambient ingest tenant, so every
/// `acquire_ingest_extraction` / `with_ingest_extraction*` call made while `fut`
/// runs is attributed to that tenant's fairness sub-limit. Called by
/// `repo_visibility_middleware` around the downstream handler once the repo is
/// resolved — the single seam that gives every format extractor per-tenant
/// fairness with no per-handler plumbing.
pub async fn run_with_tenant_scope<F>(key: TenantKey, fut: F) -> F::Output
where
    F: std::future::Future,
{
    INGEST_TENANT.scope(key, fut).await
}

/// Process-wide registry of per-tenant sub-semaphores. `Weak` values so an idle
/// tenant's semaphore self-evicts once no permit is held (see the module note).
fn tenant_registry() -> &'static Mutex<HashMap<TenantKey, Weak<Semaphore>>> {
    static REG: OnceLock<Mutex<HashMap<TenantKey, Weak<Semaphore>>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Get (or create) the sub-semaphore for `key`, sized `per_tenant`. While a
/// tenant holds any permit the returned `Arc` (ultimately the guard's owned
/// permit) keeps it alive; once idle the `Weak` dies and the entry is pruned on
/// the next lookup, bounding the registry to the set of *currently active*
/// tenants.
fn tenant_semaphore_for(key: &TenantKey, per_tenant: usize) -> Arc<Semaphore> {
    let mut map = tenant_registry()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    if let Some(existing) = map.get(key).and_then(Weak::upgrade) {
        return existing;
    }
    // Miss or dead entry: prune any other dead entries (cheap self-cleaning),
    // then create and register a fresh sub-semaphore for this tenant.
    map.retain(|_, w| w.strong_count() > 0);
    let sem = Arc::new(Semaphore::new(per_tenant));
    map.insert(key.clone(), Arc::downgrade(&sem));
    sem
}

/// Acquire against an explicit (global, tenant) semaphore pair, FAST-FAIL. Takes
/// the tenant sub-permit first (so a tenant at its sub-limit sheds without
/// touching a global permit), then the global permit as the hard backstop. On a
/// global shed the already-taken tenant permit is dropped on early return, so no
/// permit leaks. The explicit-pair signature is the deterministic unit-test
/// seam (no singletons / no ambient scope).
fn acquire_ingest_extraction_paired(
    global_sem: &Arc<Semaphore>,
    tenant_sem: &Arc<Semaphore>,
) -> Result<IngestExtractionGuard> {
    let tenant_permit = tenant_sem
        .clone()
        .try_acquire_owned()
        .map_err(|_| tenant_ingest_busy_err())?;
    let global_permit = global_sem
        .clone()
        .try_acquire_owned()
        .map_err(|_| global_ingest_busy_err())?;
    Ok(IngestExtractionGuard {
        _global: global_permit,
        _tenant: Some(tenant_permit),
    })
}

/// Keyed acquire: resolve the tenant sub-semaphore for `key` from the registry
/// and acquire the (tenant, global) pair. This is the production path
/// [`acquire_ingest_extraction`] uses with the process singleton global.
fn acquire_ingest_extraction_keyed(
    global_sem: &Arc<Semaphore>,
    key: &TenantKey,
    per_tenant: usize,
) -> Result<IngestExtractionGuard> {
    let tenant_sem = tenant_semaphore_for(key, per_tenant);
    acquire_ingest_extraction_paired(global_sem, &tenant_sem)
}

// ---------------------------------------------------------------------------
// Bounded wait before shedding (#6221)
// ---------------------------------------------------------------------------
//
// Fast-fail sheds a request the moment the caps are full, even when a permit
// will free up a few hundred milliseconds later. Clients that retry a 503 on
// POST cope with that, but twine (urllib3 retries GET only) and poetry do not,
// so a CI matrix publishing five wheels to one repository at once failed the
// fifth publish against a healthy server.
//
// The async acquire therefore waits a short, bounded time for a permit before
// shedding the same 503 as before. The caps themselves do not change: a
// waiting request holds no permit and decodes nothing, so concurrent decode
// memory/CPU is still bounded by `global cap x per-archive budget` (#2561) and
// one repository still gets at most its sub-limit (#2598). tokio's `Semaphore`
// is FIFO, so waiters are admitted in arrival order and a fresh `try_acquire`
// cannot overtake them.
//
// What a waiter does hold is its connection and its staged request body. The
// upload handlers on this path stage the body to a scratch file before they
// decode, so for almost every format that is a file descriptor and disk. Only
// pacman holds the body as `Bytes`, and that buffer is already charged to
// `UPLOAD_MEMORY_BUDGET_BYTES` before the handler runs. The number of waiters
// is capped anyway, per repository and globally, and a request that finds its
// line full sheds at once, exactly as before. A request waits in at most one
// line at a time (its repository's, then the global one), and the lines are
// separate, so the bound on parked requests is
//
//     global_queue + (global_cap + global_queue) / per_repo_cap * per_repo_queue
//
// because a repository's line is non-empty only while that repository holds
// all `per_repo_cap` of its permits, and the permits held at once are at most
// the decoding ones plus the global-line waiters. With the defaults that is
// 32 + (8 + 32) / 4 * 8 = 112 parked requests, well under
// `GLOBAL_MAX_CONCURRENCY` (512); one principal is further held to
// `UPLOAD_MAX_IN_FLIGHT_PER_PRINCIPAL` (64).
// The 112 assumes the default per-repo cap of 4: with a lower per-repo cap and
// both queue ceilings the formula can exceed `GLOBAL_MAX_CONCURRENCY` (512),
// which still bounds it.
//
// Only the async seams wait. The synchronous `with_ingest_extraction` /
// `acquire_ingest_extraction` cannot wait without blocking a runtime worker,
// so they keep fast-failing. Because tokio hands a freed permit to a queued
// waiter before any `try_acquire` can see it, a synchronous caller always
// sheds while a line it needs is non-empty, i.e. during a burst of async
// uploads. Every request-path caller therefore uses a waiting seam
// ([`with_ingest_extraction_async`], [`with_ingest_extraction_waiting`] or
// [`acquire_ingest_extraction_waiting`]) (#6230); the fast-fail one is left
// to the background scheduler and migration worker, which have no client
// waiting and retry on their next pass.

/// Default time, in seconds, an upload waits for an ingest-extraction permit
/// before it is shed with 503. A single metadata decode takes milliseconds to a
/// few seconds, so 15 s drains a queue of several uploads per slot.
///
/// The wait is NOT exempt from other timeouts. The native format upload routes
/// (`/pypi/...`, `/pacman/...`, and most others) are not byte-transfer routes
/// (`api::routes::is_byte_transfer_path`), so `GLOBAL_REQUEST_TIMEOUT_SECS`
/// (default 120 s) covers the body transfer, this wait and everything after
/// it together. [`MAX_INGEST_EXTRACTION_WAIT_SECS`] keeps the wait to a
/// quarter of that default; an operator who lowers the request timeout should
/// lower this wait with it, or a slow upload can hit the request timeout
/// (a dropped connection) instead of the 503.
#[cfg(not(test))]
pub const DEFAULT_INGEST_EXTRACTION_WAIT_SECS: u64 = 15;

/// #6221: in the test binary the waiting handler tests run on real time and
/// CI does not retry, so they get a wait they never reach when correct. The
/// one test that wants the shed scopes a short wait with
/// [`test_support::with_ingest_wait`].
#[cfg(test)]
pub const DEFAULT_INGEST_EXTRACTION_WAIT_SECS: u64 = 30;

/// Env var overriding [`DEFAULT_INGEST_EXTRACTION_WAIT_SECS`]. `0` turns the
/// wait off (the pre-#6221 fast-fail); blank or non-numeric falls back to the
/// default. Values above [`MAX_INGEST_EXTRACTION_WAIT_SECS`] are clamped.
pub const INGEST_EXTRACTION_WAIT_SECS_ENV: &str = "INGEST_EXTRACTION_WAIT_SECS";

/// Ceiling on the configurable wait: a quarter of the default
/// `GLOBAL_REQUEST_TIMEOUT_SECS`, which also covers the body transfer on the
/// format upload routes (see [`DEFAULT_INGEST_EXTRACTION_WAIT_SECS`]).
pub const MAX_INGEST_EXTRACTION_WAIT_SECS: u64 = 30;

/// Default number of requests that may wait for a permit for ONE repository.
/// Twice the per-repository sub-limit: a burst of up to 12 uploads to one
/// repository (4 decoding, 8 queued) is absorbed, a larger flood is shed.
pub const DEFAULT_MAX_QUEUED_INGEST_EXTRACTIONS_PER_TENANT: usize = 8;

/// Env var overriding [`DEFAULT_MAX_QUEUED_INGEST_EXTRACTIONS_PER_TENANT`].
/// `0` disables queueing for every repository (fast-fail); blank or
/// non-numeric falls back to the default; values above
/// [`MAX_QUEUED_INGEST_EXTRACTIONS_PER_TENANT_LIMIT`] are clamped.
pub const MAX_QUEUED_INGEST_EXTRACTIONS_PER_TENANT_ENV: &str =
    "MAX_QUEUED_INGEST_EXTRACTIONS_PER_TENANT";

/// Default number of requests that may wait for a permit across ALL
/// repositories (the global ceiling's queue). Four times the global cap.
pub const DEFAULT_MAX_QUEUED_INGEST_EXTRACTIONS: usize = 32;

/// Env var overriding [`DEFAULT_MAX_QUEUED_INGEST_EXTRACTIONS`]. Same rules as
/// the per-repository queue cap; clamped to
/// [`MAX_QUEUED_INGEST_EXTRACTIONS_LIMIT`].
pub const MAX_QUEUED_INGEST_EXTRACTIONS_ENV: &str = "MAX_QUEUED_INGEST_EXTRACTIONS";

/// Ceiling on [`MAX_QUEUED_INGEST_EXTRACTIONS_PER_TENANT_ENV`].
pub const MAX_QUEUED_INGEST_EXTRACTIONS_PER_TENANT_LIMIT: usize = 32;

/// Ceiling on [`MAX_QUEUED_INGEST_EXTRACTIONS_ENV`]. Even at both ceilings,
/// with the default caps, the parked-request bound from the section note is
/// 128 + (8 + 128) / 4 * 32 = 1216; operators raising these should raise
/// `GLOBAL_MAX_CONCURRENCY` to match.
pub const MAX_QUEUED_INGEST_EXTRACTIONS_LIMIT: usize = 128;

/// Read a non-negative integer env var: unset, blank or non-numeric gives
/// `default`; unlike [`positive_env_or`], `0` is a valid value (it switches the
/// wait or the queue off).
fn non_negative_env_or(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(default)
}

/// The wait and queue limits one acquire runs under. Pure data so the
/// deterministic test seam can pass its own.
#[derive(Clone, Copy, Debug)]
struct IngestWaitPolicy {
    wait: std::time::Duration,
    max_tenant_waiters: usize,
    max_global_waiters: usize,
}

impl IngestWaitPolicy {
    /// The effective policy from the env overrides and defaults.
    fn from_env() -> Self {
        let wait_secs = non_negative_env_or(
            INGEST_EXTRACTION_WAIT_SECS_ENV,
            DEFAULT_INGEST_EXTRACTION_WAIT_SECS,
        )
        .min(MAX_INGEST_EXTRACTION_WAIT_SECS);
        let queue = |name, default: usize, limit: usize| {
            usize::try_from(non_negative_env_or(name, default as u64))
                .unwrap_or(usize::MAX)
                .min(limit)
        };
        #[cfg_attr(not(test), allow(unused_mut))]
        let mut wait = std::time::Duration::from_secs(wait_secs);
        #[cfg(test)]
        if let Ok(scoped) = test_support::INGEST_WAIT.try_with(|w| *w) {
            wait = scoped;
        }
        Self {
            wait,
            max_tenant_waiters: queue(
                MAX_QUEUED_INGEST_EXTRACTIONS_PER_TENANT_ENV,
                DEFAULT_MAX_QUEUED_INGEST_EXTRACTIONS_PER_TENANT,
                MAX_QUEUED_INGEST_EXTRACTIONS_PER_TENANT_LIMIT,
            ),
            max_global_waiters: queue(
                MAX_QUEUED_INGEST_EXTRACTIONS_ENV,
                DEFAULT_MAX_QUEUED_INGEST_EXTRACTIONS,
                MAX_QUEUED_INGEST_EXTRACTIONS_LIMIT,
            ),
        }
    }
}

/// Counts the requests waiting on one semaphore, so the queue can be capped.
#[derive(Debug, Default)]
struct WaitLine {
    waiting: std::sync::atomic::AtomicUsize,
}

/// One place in a [`WaitLine`]; leaving (drop, including when the request
/// future is cancelled) frees the place.
#[derive(Debug)]
struct WaitTicket {
    line: Arc<WaitLine>,
}

impl WaitLine {
    /// Take a place in the line, or `None` when `max` requests already wait.
    fn join(line: &Arc<WaitLine>, max: usize) -> Option<WaitTicket> {
        use std::sync::atomic::Ordering;
        line.waiting
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()?;
        Some(WaitTicket {
            line: Arc::clone(line),
        })
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.waiting.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl Drop for WaitTicket {
    fn drop(&mut self) {
        self.line
            .waiting
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// The global ceiling's wait line.
fn global_wait_line() -> &'static Arc<WaitLine> {
    static LINE: OnceLock<Arc<WaitLine>> = OnceLock::new();
    LINE.get_or_init(|| Arc::new(WaitLine::default()))
}

/// Per-repository wait lines, `Weak`-valued like the tenant semaphores: a line
/// lives only while some request waits in it, so the map is bounded by the set
/// of repositories that currently have a waiter.
fn tenant_wait_line_registry() -> &'static Mutex<HashMap<TenantKey, Weak<WaitLine>>> {
    static REG: OnceLock<Mutex<HashMap<TenantKey, Weak<WaitLine>>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Get (or create) the wait line for `key`.
fn tenant_wait_line_for(key: &TenantKey) -> Arc<WaitLine> {
    let mut map = tenant_wait_line_registry()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    if let Some(existing) = map.get(key).and_then(Weak::upgrade) {
        return existing;
    }
    map.retain(|_, w| w.strong_count() > 0);
    let line = Arc::new(WaitLine::default());
    map.insert(key.clone(), Arc::downgrade(&line));
    line
}

/// How many requests wait for `key`'s per-repository permit right now.
#[cfg(test)]
pub(crate) fn queued_ingest_extractions_for(key: &TenantKey) -> usize {
    tenant_wait_line_registry()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .get(key)
        .and_then(Weak::upgrade)
        .map_or(0, |line| line.len())
}

/// Take a permit from `sem`, waiting until `deadline` if none is free and a
/// place in `line` (at most `max_waiters` long) is available. Sheds with
/// `busy()` when the line is full or the deadline passes. The fast path (a
/// permit is free) does not yield.
async fn acquire_or_wait(
    sem: &Arc<Semaphore>,
    line: &Arc<WaitLine>,
    max_waiters: usize,
    deadline: tokio::time::Instant,
    busy: fn() -> AppError,
) -> Result<OwnedSemaphorePermit> {
    if let Ok(permit) = sem.clone().try_acquire_owned() {
        return Ok(permit);
    }
    if tokio::time::Instant::now() >= deadline {
        return Err(busy());
    }
    let Some(_ticket) = WaitLine::join(line, max_waiters) else {
        return Err(busy());
    };
    match tokio::time::timeout_at(deadline, sem.clone().acquire_owned()).await {
        Ok(Ok(permit)) => Ok(permit),
        // Elapsed, or closed (never happens: the semaphores live for the
        // process). Either way the same 503 as the fast-fail path.
        _ => Err(busy()),
    }
}

/// The 503 shed when a repository's own sub-limit is saturated.
fn tenant_ingest_busy_err() -> AppError {
    AppError::ServiceUnavailable(
        "Too many concurrent uploads for this repository; please retry shortly".to_string(),
    )
}

/// Waiting counterpart of [`acquire_ingest_extraction_paired`]: tenant permit
/// first, then the global one, both under ONE deadline so the total wait never
/// exceeds `policy.wait`. A shed while waiting for the global permit drops the
/// tenant permit already taken, so nothing leaks. This explicit-argument form
/// is the deterministic unit-test seam.
async fn acquire_ingest_extraction_paired_waiting(
    global: (&Arc<Semaphore>, &Arc<WaitLine>),
    tenant: (&Arc<Semaphore>, &Arc<WaitLine>),
    policy: IngestWaitPolicy,
) -> Result<IngestExtractionGuard> {
    let deadline = tokio::time::Instant::now() + policy.wait;
    let tenant_permit = acquire_or_wait(
        tenant.0,
        tenant.1,
        policy.max_tenant_waiters,
        deadline,
        tenant_ingest_busy_err,
    )
    .await?;
    let global_permit = acquire_or_wait(
        global.0,
        global.1,
        policy.max_global_waiters,
        deadline,
        global_ingest_busy_err,
    )
    .await?;
    Ok(IngestExtractionGuard {
        _global: global_permit,
        _tenant: Some(tenant_permit),
    })
}

/// Reserve one ingestion-decompression slot for the ambient tenant, waiting a
/// bounded time for one to free up before shedding with the same 503 as
/// [`acquire_ingest_extraction`] (#6221). See the section note above for the
/// limits and why they keep the #2561/#2598 bounds intact.
pub async fn acquire_ingest_extraction_waiting() -> Result<IngestExtractionGuard> {
    let key = current_tenant();
    let tenant_sem = tenant_semaphore_for(&key, max_concurrent_ingest_extractions_per_tenant());
    let tenant_line = tenant_wait_line_for(&key);
    acquire_ingest_extraction_paired_waiting(
        (ingest_extraction_semaphore(), global_wait_line()),
        (&tenant_sem, &tenant_line),
        IngestWaitPolicy::from_env(),
    )
    .await
}

// ---------------------------------------------------------------------------
// Registry/read-path extraction budget
//
// A few read paths must re-open an archive that is already stored, to recover a
// fact about it that was not captured at publish (the hex registry's
// `inner_checksum` for artifacts published before that capture existed). That
// decode needs the same bounding as ingestion, but it must NOT draw on the same
// budget:
//
//   * The ingest semaphore is shared by EVERY format's publish path. Spending
//     its permits on reads lets read traffic shed *publishes* — across formats
//     that have nothing to do with the reader. A handful of concurrent
//     anonymous GETs could 503 every upload in the product.
//   * The two have opposite shapes. Ingest decode is once per upload, bounded
//     by the client's own upload rate. A registry read can fan out to one
//     decode per release *within a single request*, so it saturates a small
//     budget far more easily.
//
// Reads therefore get their own semaphore with the same fast-fail-503
// discipline. Saturating it degrades registry reads only; publishes are
// untouched. This budget is a backstop, not the primary mechanism — callers are
// expected to persist what they recover so the re-read happens at most once per
// artifact rather than once per request.
// ---------------------------------------------------------------------------

/// Default cap on how many registry/read-path archive decompressions may run at
/// once. Separate from (and additive to)
/// [`DEFAULT_MAX_CONCURRENT_INGEST_EXTRACTIONS`].
pub const DEFAULT_MAX_CONCURRENT_REGISTRY_EXTRACTIONS: usize = 4;

/// Env var overriding [`DEFAULT_MAX_CONCURRENT_REGISTRY_EXTRACTIONS`]. Same
/// blank/non-numeric/zero fallback rules as the ingest cap.
pub const MAX_CONCURRENT_REGISTRY_EXTRACTIONS_ENV: &str = "MAX_CONCURRENT_REGISTRY_EXTRACTIONS";

/// Effective concurrent-registry-extraction cap.
fn max_concurrent_registry_extractions() -> usize {
    clamp_ingest_permits(positive_env_or(
        MAX_CONCURRENT_REGISTRY_EXTRACTIONS_ENV,
        DEFAULT_MAX_CONCURRENT_REGISTRY_EXTRACTIONS as u64,
    ))
}

/// Process-wide semaphore bounding concurrent registry/read-path
/// decompressions. Deliberately a *different* singleton from
/// [`ingest_extraction_semaphore`] so read load can never shed uploads.
fn registry_extraction_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(max_concurrent_registry_extractions())))
}

/// Run `decode` (a synchronous archive decompression on a *read* path) while
/// holding one process-wide registry-decompression slot. Identical
/// fast-fail-503 semantics to [`with_ingest_extraction`], but on its own budget
/// — see the module note above for why the two must not share.
pub fn with_registry_extraction<T>(decode: impl FnOnce() -> T) -> Result<T> {
    with_ingest_extraction_from(registry_extraction_semaphore(), decode)
}

/// Reserve one registry/read-path decompression slot as a guard, FAST-FAIL to
/// the 503 [`AppError::ServiceUnavailable`] on saturation. For a read path whose
/// decode spans `.await`s (upstream fetches, `spawn_blocking` hops) and must
/// hold ONE slot for the whole build rather than one per decode step.
pub fn acquire_registry_extraction() -> Result<IngestExtractionGuard> {
    acquire_ingest_extraction_from(registry_extraction_semaphore())
}

/// Test-only scaffolding for suites that manipulate the process-wide extraction
/// semaphores.
#[cfg(test)]
pub(crate) mod test_support {
    /// Serializes tests that touch the PROCESS-WIDE extraction semaphores,
    /// wherever they live in the crate.
    ///
    /// `cargo test` runs tests as threads in one process, so a test that
    /// deliberately saturates a singleton would otherwise shed a concurrent
    /// test's acquire and make it flake. (Under `cargo nextest`, which CI uses,
    /// each test is its own process and this is moot — but the suite must be
    /// correct under both runners.) The semaphores are process-wide, so the lock
    /// guarding them has to be too: a per-module lock would not serialize a
    /// handler test against a `bounded_archive` test.
    ///
    /// A `tokio::sync::Mutex` rather than a `std` one because async tests hold
    /// the guard across `.await`.
    static SINGLETON_SEM_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Take the lock from a synchronous test.
    pub(crate) fn lock_singletons() -> tokio::sync::MutexGuard<'static, ()> {
        SINGLETON_SEM_LOCK.blocking_lock()
    }

    /// Take the lock from an async test; safe to hold across `.await`.
    pub(crate) async fn lock_singletons_async() -> tokio::sync::MutexGuard<'static, ()> {
        SINGLETON_SEM_LOCK.lock().await
    }

    tokio::task_local! {
        /// #6221: a per-test override of the ingest wait, so a test that
        /// wants the shed need not change the default the others rely on.
        pub(crate) static INGEST_WAIT: std::time::Duration;
    }

    /// Run `fut` with every ingest wait inside it set to `wait`.
    pub(crate) async fn with_ingest_wait<F: std::future::Future>(
        wait: std::time::Duration,
        fut: F,
    ) -> F::Output {
        INGEST_WAIT.scope(wait, fut).await
    }

    /// #6230: take every one of `tenant`'s per-repository permits, and NO
    /// global ones. Holding real guards would also take a global permit each,
    /// and a few tests doing so in parallel exhaust the test binary's global
    /// cap, so they would shed one another.
    pub(crate) fn hold_full_tenant_bucket(
        tenant: &super::TenantKey,
    ) -> Vec<tokio::sync::OwnedSemaphorePermit> {
        let cap = super::max_concurrent_ingest_extractions_per_tenant();
        let sem = super::tenant_semaphore_for(tenant, cap);
        (0..cap)
            .map(|_| sem.clone().try_acquire_owned().expect("tenant permit"))
            .collect()
    }

    /// #6230: run `request` (a handler call) attributed to `tenant` while
    /// every one of that repository's ingest permits is held, and release them
    /// only once the request is queued for one. Returns the request's output
    /// and whether it queued. A request that sheds instead of waiting (the
    /// fast-fail acquire) never queues, gets its 503 before the permits are
    /// released, and reports `false`. Only `tenant`'s bucket is filled, so
    /// other tests' decodes are unaffected.
    pub(crate) async fn run_queued_behind_full_tenant<F>(
        tenant: super::TenantKey,
        request: F,
    ) -> (F::Output, bool)
    where
        F: std::future::Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let held = hold_full_tenant_bucket(&tenant);
        let task = tokio::spawn(super::run_with_tenant_scope(tenant.clone(), request));
        let mut queued = false;
        for _ in 0..20_000 {
            if super::queued_ingest_extractions_for(&tenant) > 0 {
                queued = true;
                break;
            }
            if task.is_finished() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        drop(held);
        (task.await.expect("request task"), queued)
    }
}

/// A `Read` wrapper enforcing a hard cumulative-byte budget on a *decoded*
/// stream. Once `budget` bytes have been read it probes for one more byte: a
/// genuine EOF exactly at the budget passes, but any further data trips an
/// [`io::ErrorKind::InvalidData`] error carrying [`BOMB_SENTINEL`]. This makes a
/// decompression bomb abort *mid-inflate* (the budget is on the stream, not on
/// a buffered result), and — unlike a bare `.take()` — surfaces an explicit
/// error instead of silently truncating the archive.
struct BudgetReader<R> {
    inner: R,
    remaining: u64,
}

/// Marker embedded in the budget-breach `io::Error` so the tar/zip boundary can
/// translate it into a clear "decompression bomb" validation error.
const BOMB_SENTINEL: &str = "ingest decompression budget exceeded";

impl<R: Read> BudgetReader<R> {
    fn new(inner: R, budget: u64) -> Self {
        Self {
            inner,
            remaining: budget,
        }
    }
}

impl<R: Read> Read for BudgetReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            // Budget spent: distinguish a clean EOF from further inflation.
            let mut probe = [0u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => Err(io::Error::new(io::ErrorKind::InvalidData, BOMB_SENTINEL)),
            };
        }
        let cap = std::cmp::min(buf.len() as u64, self.remaining) as usize;
        let n = self.inner.read(&mut buf[..cap])?;
        self.remaining -= n as u64;
        Ok(n)
    }
}

/// Seeking neither spends the budget nor gives any back, so re-reading counts.
impl<R: Seek> Seek for BudgetReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }

    /// Forwarded: the default seeks, which empties a `BufReader`.
    fn stream_position(&mut self) -> io::Result<u64> {
        self.inner.stream_position()
    }
}

/// Whether an `io::Error` raised during an archive walk is a [`BudgetReader`]
/// budget breach rather than a genuine I/O or format error.
///
/// Callers that wrap their own stream with [`budgeted_to`] and drive their own
/// tar walk need this to tell "this archive is a decompression bomb" apart from
/// "this archive is corrupt", so they can emit their own message naming their
/// own limits instead of the generic one [`map_archive_err`] produces.
pub fn is_decompression_budget_breach(err: &io::Error) -> bool {
    err.to_string().contains(BOMB_SENTINEL)
}

/// Translate a low-level archive `io::Error` into an [`AppError::Validation`],
/// mapping a budget breach to an explicit decompression-bomb message.
fn map_archive_err(context: &str, err: &io::Error) -> AppError {
    if is_decompression_budget_breach(err) {
        AppError::Validation(
            "Archive expands beyond the decompression budget; refusing suspected decompression bomb"
                .to_string(),
        )
    } else {
        AppError::Validation(format!("{}: {}", context, err))
    }
}

/// Wrap a *decoded* stream in the shared total-byte budget so a decompression
/// bomb aborts mid-inflate. Use when a caller must drive its own tar/zip walk
/// (e.g. to keep a format-specific per-entry cap or message) but still wants the
/// module's total-byte defence; pair it with [`max_ingest_archive_entries`] for
/// the entry-count cap. A budget breach surfaces as an [`io::Error`] during the
/// walk, which the caller maps to its own validation error.
pub fn budgeted<R: Read>(reader: R) -> impl Read {
    budgeted_to(reader, max_ingest_decompressed_bytes())
}

/// Like [`budgeted`] but with an explicit byte budget. Callers that decompress a
/// *whole* stream (not a tar walk) — e.g. an upstream repo index — use this to
/// pick a budget appropriate to the payload, and unit tests use it to drive a
/// tiny budget against a tiny fixture.
pub fn budgeted_to<R: Read>(reader: R, budget: u64) -> impl Read {
    BudgetReader::new(reader, budget)
}

/// [`budgeted_to`] for a random-access reader: at most `budget` bytes are read
/// in all, so opening a ZIP cannot load a larger central directory than that.
pub fn budgeted_seekable<R: Read + Seek>(reader: R, budget: u64) -> impl Read + Seek {
    BudgetReader::new(reader, budget)
}

/// Read at most `cap` bytes from `reader`, rejecting input that exceeds `cap`.
///
/// Reads `cap + 1` bytes so an exactly-at-cap breach is detected rather than
/// silently truncated (mirrors swift's `.take(N + 1)` re-check). Used both for
/// the matched metadata entry inside the tar/zip walkers and directly by
/// callers that read a single already-located archive entry (conda zip-entry
/// reads, pypi wheel `METADATA`).
pub fn read_capped<R: Read>(reader: R, cap: u64, what: &str) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    reader
        .take(cap + 1)
        .read_to_end(&mut buf)
        .map_err(|e| AppError::Validation(format!("Failed to read {}: {}", what, e)))?;
    if buf.len() as u64 > cap {
        return Err(AppError::Validation(format!(
            "{} exceeds the maximum allowed size of {} bytes",
            what, cap
        )));
    }
    Ok(buf)
}

/// Walk an already-budget-wrapped tar stream, returning the first entry whose
/// path satisfies `matches`. Enforces the entry-count cap and reads the matched
/// entry through the per-entry cap. The total-byte budget is enforced by the
/// [`BudgetReader`] the caller wrapped `archive_reader` in, so *skipped* entries
/// (which tar must still inflate to reach the next header) also count against
/// the budget — defeating the pre-target-inflation bomb.
fn read_tar_entries<R: Read>(
    archive_reader: R,
    matches: impl Fn(&Path) -> bool,
    max_entries: u64,
    max_entry: u64,
) -> Result<Option<Vec<u8>>> {
    let mut archive = tar::Archive::new(archive_reader);

    let entries = archive
        .entries()
        .map_err(|e| map_archive_err("Invalid archive", &e))?;

    let mut entries_seen: u64 = 0;
    for entry in entries {
        let mut entry = entry.map_err(|e| map_archive_err("Invalid archive entry", &e))?;

        entries_seen += 1;
        if entries_seen > max_entries {
            return Err(AppError::Validation(format!(
                "Archive contains too many entries (> {}); refusing suspected decompression bomb",
                max_entries
            )));
        }

        let path = entry
            .path()
            .map_err(|e| map_archive_err("Invalid entry path", &e))?
            .to_path_buf();

        if matches(&path) {
            let bytes = read_capped(&mut entry, max_entry, "archive metadata entry")?;
            return Ok(Some(bytes));
        }
    }

    Ok(None)
}

/// Read the first matching metadata entry from a gzip-compressed tar stream,
/// bounded by the total-byte budget, entry-count cap, and per-entry cap.
/// `matches` selects the target entry by its path (e.g. `pubspec.yaml`,
/// `.podspec.json`). Returns `Ok(None)` when no entry matches (not a bomb) and
/// `Err` when any cap is breached.
pub fn read_metadata_from_tar_gz<R: Read>(
    reader: R,
    matches: impl Fn(&Path) -> bool,
) -> Result<Option<Vec<u8>>> {
    read_metadata_from_tar_gz_limited(
        reader,
        matches,
        max_ingest_decompressed_bytes(),
        max_ingest_archive_entries(),
        MAX_INGEST_METADATA_ENTRY_BYTES,
    )
}

/// `_limited` seam for [`read_metadata_from_tar_gz`] — lets unit tests drive
/// tiny caps against tiny fixtures instead of building 128 MiB.
pub fn read_metadata_from_tar_gz_limited<R: Read>(
    reader: R,
    matches: impl Fn(&Path) -> bool,
    max_total: u64,
    max_entries: u64,
    max_entry: u64,
) -> Result<Option<Vec<u8>>> {
    read_metadata_from_decoded_tar_limited(
        flate2::read::MultiGzDecoder::new(reader),
        matches,
        max_total,
        max_entries,
        max_entry,
    )
}

/// Read the first matching metadata entry from a bzip2-compressed tar stream
/// (conda v1 `.tar.bz2`), with the same three caps as the gzip variant.
pub fn read_metadata_from_tar_bz2<R: Read>(
    reader: R,
    matches: impl Fn(&Path) -> bool,
) -> Result<Option<Vec<u8>>> {
    read_metadata_from_tar_bz2_limited(
        reader,
        matches,
        max_ingest_decompressed_bytes(),
        max_ingest_archive_entries(),
        MAX_INGEST_METADATA_ENTRY_BYTES,
    )
}

/// `_limited` seam for [`read_metadata_from_tar_bz2`].
pub fn read_metadata_from_tar_bz2_limited<R: Read>(
    reader: R,
    matches: impl Fn(&Path) -> bool,
    max_total: u64,
    max_entries: u64,
    max_entry: u64,
) -> Result<Option<Vec<u8>>> {
    read_metadata_from_decoded_tar_limited(
        // `MultiBzDecoder`, not `BzDecoder`: pbzip2/lbzip2 write a conda v1
        // package as a sequence of independent bzip2 streams over one tar, and
        // the single-stream decoder stops at the first boundary — silently
        // yielding no metadata when `info/index.json` sits past it (#4067).
        bzip2::read::MultiBzDecoder::new(reader),
        matches,
        max_total,
        max_entries,
        max_entry,
    )
}

/// Read the first matching metadata entry from an **xz**-compressed tar stream
/// (debian `control.tar.xz`, incus `.tar.xz` images). xz of null/repeated bytes
/// amplifies even harder than gzip, so the total-byte budget on the decoded
/// stream is the primary defence.
pub fn read_metadata_from_tar_xz<R: Read>(
    reader: R,
    matches: impl Fn(&Path) -> bool,
) -> Result<Option<Vec<u8>>> {
    read_metadata_from_tar_xz_limited(
        reader,
        matches,
        max_ingest_decompressed_bytes(),
        max_ingest_archive_entries(),
        MAX_INGEST_METADATA_ENTRY_BYTES,
    )
}

/// `_limited` seam for [`read_metadata_from_tar_xz`].
pub fn read_metadata_from_tar_xz_limited<R: Read>(
    reader: R,
    matches: impl Fn(&Path) -> bool,
    max_total: u64,
    max_entries: u64,
    max_entry: u64,
) -> Result<Option<Vec<u8>>> {
    read_metadata_from_decoded_tar_limited(
        xz2::read::XzDecoder::new(reader),
        matches,
        max_total,
        max_entries,
        max_entry,
    )
}

/// Read the first matching metadata entry from a **zstd**-compressed tar stream
/// (debian `control.tar.zst`, incus `.tar.zst` images). Like xz, zstd bombs
/// amplify hard, so the decoded-stream budget is the primary defence.
pub fn read_metadata_from_tar_zst<R: Read>(
    reader: R,
    matches: impl Fn(&Path) -> bool,
) -> Result<Option<Vec<u8>>> {
    read_metadata_from_tar_zst_limited(
        reader,
        matches,
        max_ingest_decompressed_bytes(),
        max_ingest_archive_entries(),
        MAX_INGEST_METADATA_ENTRY_BYTES,
    )
}

/// `_limited` seam for [`read_metadata_from_tar_zst`].
pub fn read_metadata_from_tar_zst_limited<R: Read>(
    reader: R,
    matches: impl Fn(&Path) -> bool,
    max_total: u64,
    max_entries: u64,
    max_entry: u64,
) -> Result<Option<Vec<u8>>> {
    let decoder = zstd::Decoder::new(reader)
        .map_err(|e| AppError::Validation(format!("Invalid zstd stream: {}", e)))?;
    read_metadata_from_decoded_tar_limited(decoder, matches, max_total, max_entries, max_entry)
}

/// Read the first matching metadata entry from an **already-decoded** tar stream
/// where the caller chose the decompressor at runtime (e.g. incus dispatches on
/// magic bytes, debian on the ar member extension, producing a `Box<dyn Read>`).
/// Wraps the decoded stream in the shared total-byte budget and applies the
/// entry-count + per-entry caps. This is the single seam through which every
/// tar-family helper flows.
pub fn read_metadata_from_decoded_tar<R: Read>(
    decoded: R,
    matches: impl Fn(&Path) -> bool,
) -> Result<Option<Vec<u8>>> {
    read_metadata_from_decoded_tar_limited(
        decoded,
        matches,
        max_ingest_decompressed_bytes(),
        max_ingest_archive_entries(),
        MAX_INGEST_METADATA_ENTRY_BYTES,
    )
}

/// `_limited` seam for [`read_metadata_from_decoded_tar`]; the common core all
/// tar-family variants delegate to.
pub fn read_metadata_from_decoded_tar_limited<R: Read>(
    decoded: R,
    matches: impl Fn(&Path) -> bool,
    max_total: u64,
    max_entries: u64,
    max_entry: u64,
) -> Result<Option<Vec<u8>>> {
    read_tar_entries(
        BudgetReader::new(decoded, max_total),
        matches,
        max_entries,
        max_entry,
    )
}

/// Decompress a standalone **gzip** stream (not a tar) to bytes, bounded by
/// `max` so a gzip bomb aborts mid-inflate rather than buffering the whole
/// inflated payload. Used for rubygems' `metadata.gz` inner blob. Returns `Err`
/// when the decompressed size exceeds `max`.
pub fn decompress_gz_capped<R: Read>(reader: R, max: u64, what: &str) -> Result<Vec<u8>> {
    read_capped(flate2::read::GzDecoder::new(reader), max, what)
}

/// Read the first matching metadata entry from a *plain* (uncompressed) tar
/// stream (hex outer tarball). No decoder, but the same entry-count and
/// per-entry caps apply; the total-byte budget bounds the walk (a plain tar
/// still has low amplification, but the entry-count and per-entry caps bound
/// worst-case memory to a single entry).
pub fn read_metadata_from_tar<R: Read>(
    reader: R,
    matches: impl Fn(&Path) -> bool,
) -> Result<Option<Vec<u8>>> {
    read_metadata_from_tar_limited(
        reader,
        matches,
        max_ingest_decompressed_bytes(),
        max_ingest_archive_entries(),
        MAX_INGEST_METADATA_ENTRY_BYTES,
    )
}

/// `_limited` seam for [`read_metadata_from_tar`].
pub fn read_metadata_from_tar_limited<R: Read>(
    reader: R,
    matches: impl Fn(&Path) -> bool,
    max_total: u64,
    max_entries: u64,
    max_entry: u64,
) -> Result<Option<Vec<u8>>> {
    read_metadata_from_decoded_tar_limited(reader, matches, max_total, max_entries, max_entry)
}

/// Read the first matching metadata entry from a ZIP archive (`.nupkg`, `.whl`,
/// `.conda` v2). Zip is random-access, so unmatched entries are never inflated
/// and no total-stream budget is needed; instead an entry-count cap is checked
/// up front and the matched entry is read through a header-size pre-check plus
/// the per-entry `.take()` cap — exactly swift's `extract_manifest_from_zip`
/// pattern. `matches` selects the target entry by its name, read from the
/// central directory BEFORE the entry is opened (#3886): an unmatched entry
/// is never opened, so a corrupt or unsupported entry that is not the target
/// no longer fails the read.
pub fn read_metadata_from_zip<R: Read + Seek>(
    reader: R,
    matches: impl Fn(&str) -> bool,
) -> Result<Option<Vec<u8>>> {
    read_metadata_from_zip_limited(
        reader,
        matches,
        max_ingest_archive_entries(),
        MAX_INGEST_METADATA_ENTRY_BYTES,
    )
}

/// `_limited` seam for [`read_metadata_from_zip`].
pub fn read_metadata_from_zip_limited<R: Read + Seek>(
    mut reader: R,
    matches: impl Fn(&str) -> bool,
    max_entries: u64,
    max_entry: u64,
) -> Result<Option<Vec<u8>>> {
    // #5526: refuse an over-ceiling declared count before `ZipArchive::new`
    // parses the whole central directory. The parsed check below stays.
    check_declared_zip_entry_count_limited(&mut reader, max_entries)?;
    let mut archive = zip::ZipArchive::new(reader)
        .map_err(|e| AppError::Validation(format!("Invalid ZIP archive: {}", e)))?;

    check_zip_entry_count_value(archive.len() as u64, max_entries)?;

    for i in 0..archive.len() {
        // Match on the central-directory name BEFORE opening the entry, so an
        // unmatched entry costs one string comparison rather than a local-
        // header read; large archives (a 12k-entry wheel, #3886) walk cheaply.
        if !archive
            .name_for_index(i)
            .is_some_and(|name| name.as_deref().is_ok_and(&matches))
        {
            continue;
        }
        let mut file = archive
            .by_index(i)
            .map_err(|e| AppError::Validation(format!("Cannot read ZIP entry: {}", e)))?;
        if !file.is_file() {
            continue;
        }
        // Header size is a hint (the central directory may lie); reject an
        // oversized entry up front, then re-check with the `.take()` read.
        if file.size() > max_entry {
            return Err(AppError::Validation(format!(
                "ZIP metadata entry exceeds the maximum allowed size of {} bytes",
                max_entry
            )));
        }
        let bytes = read_capped(&mut file, max_entry, "ZIP metadata entry")?;
        return Ok(Some(bytes));
    }

    Ok(None)
}

/// Whether an archive entry name would escape, or not be relative to, the
/// directory a client extracts into (#4673): an absolute path (`/x`), a
/// backslash-rooted path (`\\x`, a UNC `\\\\host\\share`), a drive-qualified
/// path (`C:...`), or any `..` segment, with either separator.
pub fn is_unsafe_archive_entry_name(name: &str) -> bool {
    let b = name.as_bytes();
    name.starts_with(['/', '\\'])
        || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
        || name.split(['/', '\\']).any(|segment| segment == "..")
}

/// Walk a zip's central directory (names only, nothing is opened or
/// inflated) and refuse it if any entry name is unsafe to extract
/// ([`is_unsafe_archive_entry_name`]). Bounded like
/// [`read_metadata_from_zip`]: the entry-count cap is checked first.
/// Formats that store an archive verbatim after only inspecting it use this
/// so a client that later unzips the stored bytes naively is not handed a
/// path-traversal entry (#4673).
pub fn reject_unsafe_zip_entry_names<R: Read + Seek>(archive: &zip::ZipArchive<R>) -> Result<()> {
    check_zip_entry_count(archive)?;
    for i in 0..archive.len() {
        if let Some(name) = archive.name_for_index(i) {
            // zip 9 decodes the name as UTF-8 or CP437 and refuses anything
            // else; a name this check cannot read is a name it cannot vet.
            let name = name.map_err(|e| {
                AppError::Validation(format!(
                    "ZIP archive entry {i} has an undecodable name: {e}"
                ))
            })?;
            if is_unsafe_archive_entry_name(&name) {
                let shown: String = name.chars().take(200).collect();
                return Err(AppError::Validation(format!(
                    "ZIP archive entry {shown:?} is an absolute path or escapes the archive root"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// #4673: names a naive unzip would resolve outside its target directory.
    #[test]
    fn unsafe_archive_entry_names() {
        for name in [
            "..",
            "../x",
            "a/../b",
            "a/..",
            "/etc/passwd",
            "\\x",
            "\\\\host\\share\\x",
            "a\\..\\b",
            "C:\\x",
            "z:x",
        ] {
            assert!(is_unsafe_archive_entry_name(name), "{name}");
        }
        for name in ["a/b", "a..b", "..a/b..", "dir/", "./a", "1:x", ""] {
            assert!(!is_unsafe_archive_entry_name(name), "{name}");
        }
    }

    /// Tests using only local semaphores need not take these.
    use super::test_support::{lock_singletons, lock_singletons_async};

    fn tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        for (name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, *data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    fn plain_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, *data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut cursor);
            let opts: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            for (name, data) in entries {
                w.start_file(*name, opts).unwrap();
                w.write_all(data).unwrap();
            }
            w.finish().unwrap();
        }
        cursor.into_inner()
    }

    /// A ZIP end record with no central directory, used to prove the declared
    /// count is refused before `ZipArchive::new` tries to parse the body.
    fn zip_eocd_tail(entries: u16, comment_len: u16) -> Vec<u8> {
        let mut tail = ZIP_EOCD_SIGNATURE.to_vec();
        tail.extend_from_slice(&0u16.to_le_bytes()); // this disk
        tail.extend_from_slice(&0u16.to_le_bytes()); // disk with central dir
        tail.extend_from_slice(&entries.to_le_bytes()); // entries on this disk
        tail.extend_from_slice(&entries.to_le_bytes()); // total entries
        tail.extend_from_slice(&0u32.to_le_bytes()); // central dir size
        tail.extend_from_slice(&0u32.to_le_bytes()); // central dir offset
        tail.extend_from_slice(&comment_len.to_le_bytes());
        tail.extend(vec![b'c'; comment_len as usize]);
        tail
    }

    /// ZIP64 end records with the 16-bit sentinels in the ordinary EOCD.
    fn zip64_tail(entries: u64) -> Vec<u8> {
        zip64_tail_with_extensible_data(entries, 0)
    }

    fn zip64_tail_with_extensible_data(entries: u64, extra_len: usize) -> Vec<u8> {
        let mut tail = ZIP64_EOCD_SIGNATURE.to_vec();
        tail.extend_from_slice(&(44u64 + extra_len as u64).to_le_bytes()); // record size
        tail.extend_from_slice(&45u16.to_le_bytes()); // version made by
        tail.extend_from_slice(&45u16.to_le_bytes()); // version needed
        tail.extend_from_slice(&0u32.to_le_bytes()); // this disk
        tail.extend_from_slice(&0u32.to_le_bytes()); // disk with central dir
        tail.extend_from_slice(&entries.to_le_bytes()); // entries on this disk
        tail.extend_from_slice(&entries.to_le_bytes()); // total entries
        tail.extend_from_slice(&0u64.to_le_bytes()); // central dir size
        tail.extend_from_slice(&0u64.to_le_bytes()); // central dir offset
        tail.extend(vec![0; extra_len]); // extensible data sector
        tail.extend_from_slice(ZIP64_LOCATOR_SIGNATURE);
        tail.extend_from_slice(&0u32.to_le_bytes()); // disk with ZIP64 EOCD
        tail.extend_from_slice(&0u64.to_le_bytes()); // ZIP64 EOCD offset
        tail.extend_from_slice(&1u32.to_le_bytes()); // total disks
        tail.extend_from_slice(ZIP_EOCD_SIGNATURE);
        tail.extend_from_slice(&0u16.to_le_bytes()); // this disk
        tail.extend_from_slice(&0u16.to_le_bytes()); // disk with central dir
        tail.extend_from_slice(&u16::MAX.to_le_bytes()); // entries on this disk
        tail.extend_from_slice(&u16::MAX.to_le_bytes()); // total entries
        tail.extend_from_slice(&u32::MAX.to_le_bytes()); // central dir size
        tail.extend_from_slice(&u32::MAX.to_le_bytes()); // central dir offset
        tail.extend_from_slice(&0u16.to_le_bytes()); // comment length
        tail
    }

    fn is_chart(p: &Path) -> bool {
        p.ends_with("Chart.yaml")
    }

    #[test]
    fn positive_env_or_falls_back_on_blank_zero_nonnumeric() {
        assert_eq!(positive_env_or("AK_TEST_UNSET_VAR_XYZ", 42), 42);
    }

    /// #4093: the archive entry-count cap is read from
    /// `MAX_INGEST_ARCHIVE_ENTRIES` the way the decompressed-byte budget is
    /// read from `MAX_INGEST_DECOMPRESSED_BYTES`: default when unset, a
    /// positive integer wins, blank / zero / non-numeric fall back to the
    /// default. The override stays BELOW the default so a concurrently running
    /// test that relies on the cap refusing an over-cap archive still sees a
    /// refusal while the variable is set.
    #[test]
    fn max_ingest_archive_entries_env_override_4093() {
        let key = MAX_INGEST_ARCHIVE_ENTRIES_ENV;
        assert_eq!(key, "MAX_INGEST_ARCHIVE_ENTRIES");
        let saved = std::env::var(key).ok();

        std::env::remove_var(key);
        assert_eq!(max_ingest_archive_entries(), 10_000);
        assert_eq!(
            max_ingest_archive_entries(),
            DEFAULT_MAX_INGEST_ARCHIVE_ENTRIES
        );

        std::env::set_var(key, "2500");
        assert_eq!(max_ingest_archive_entries(), 2_500);
        std::env::set_var(key, " 9000 ");
        assert_eq!(max_ingest_archive_entries(), 9_000);

        for bad in ["0", "", "   ", "abc", "-1", "1.5"] {
            std::env::set_var(key, bad);
            assert_eq!(
                max_ingest_archive_entries(),
                DEFAULT_MAX_INGEST_ARCHIVE_ENTRIES,
                "value {bad:?} should fall back to the default"
            );
        }

        match saved {
            Some(v) => std::env::set_var(key, v),
            None => std::env::remove_var(key),
        }
    }

    #[test]
    fn tar_gz_normal_metadata_returns_bytes() {
        let archive = tar_gz(&[("chart/Chart.yaml", b"name: nginx\nversion: 1.2.3")]);
        let out = read_metadata_from_tar_gz_limited(
            &archive[..],
            is_chart,
            1024 * 1024,
            1000,
            1024 * 1024,
        )
        .unwrap();
        assert_eq!(out.unwrap(), b"name: nginx\nversion: 1.2.3");
    }

    #[test]
    fn tar_gz_absent_metadata_returns_none() {
        let archive = tar_gz(&[("chart/values.yaml", b"key: val")]);
        let out = read_metadata_from_tar_gz_limited(
            &archive[..],
            is_chart,
            1024 * 1024,
            1000,
            1024 * 1024,
        )
        .unwrap();
        assert!(out.is_none());
    }

    #[test]
    fn tar_gz_total_budget_breach_is_rejected() {
        // A highly-compressible 1 MiB payload placed BEFORE the target entry,
        // inflated past a tiny total budget → rejected mid-inflate even though
        // the compressed fixture is tiny (the pre-target-inflation bomb shape).
        let filler = vec![0u8; 1024 * 1024];
        let archive = tar_gz(&[
            ("chart/big.bin", &filler[..]),
            ("chart/Chart.yaml", b"name: x\nversion: 1"),
        ]);
        let err =
            read_metadata_from_tar_gz_limited(&archive[..], is_chart, 4096, 1000, 1024 * 1024);
        assert!(err.is_err(), "pre-target inflation past budget must reject");
    }

    #[test]
    fn tar_gz_entry_count_breach_is_rejected() {
        let mut entries: Vec<(String, Vec<u8>)> = (0..50)
            .map(|i| (format!("chart/f{}", i), vec![b'a']))
            .collect();
        entries.push(("chart/Chart.yaml".to_string(), b"name: x".to_vec()));
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(n, d)| (n.as_str(), d.as_slice()))
            .collect();
        let archive = tar_gz(&refs);
        let err =
            read_metadata_from_tar_gz_limited(&archive[..], is_chart, 1024 * 1024, 10, 1024 * 1024);
        assert!(err.is_err(), "entry-count breach must reject");
    }

    #[test]
    fn tar_gz_per_entry_breach_is_rejected() {
        let archive = tar_gz(&[("chart/Chart.yaml", &vec![b'a'; 4096][..])]);
        let err =
            read_metadata_from_tar_gz_limited(&archive[..], is_chart, 1024 * 1024, 1000, 1024);
        assert!(err.is_err(), "oversized metadata entry must reject");
    }

    #[test]
    fn plain_tar_normal_and_missing() {
        let archive = plain_tar(&[("metadata.config", b"x")]);
        let out = read_metadata_from_tar_limited(
            &archive[..],
            |p| p == Path::new("metadata.config"),
            1024 * 1024,
            1000,
            1024 * 1024,
        )
        .unwrap();
        assert_eq!(out.unwrap(), b"x");

        let out2 = read_metadata_from_tar_limited(
            &archive[..],
            |p| p == Path::new("nope"),
            1024 * 1024,
            1000,
            1024 * 1024,
        )
        .unwrap();
        assert!(out2.is_none());
    }

    #[test]
    fn bz2_roundtrip_and_budget() {
        let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::default());
        {
            let mut builder = tar::Builder::new(&mut enc);
            let data = b"name: x";
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "info/index.json", &data[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let compressed = enc.finish().unwrap();
        let out = read_metadata_from_tar_bz2_limited(
            &compressed[..],
            |p| p == Path::new("info/index.json"),
            1024 * 1024,
            1000,
            1024 * 1024,
        )
        .unwrap();
        assert_eq!(out.unwrap(), b"name: x");
    }

    /// pbzip2/lbzip2 write a conda v1 `.tar.bz2` as a sequence of independent
    /// bzip2 streams over one continuous tar. `info/index.json` sitting past
    /// the first stream boundary must still be found (#4067).
    #[test]
    fn bz2_multistream_metadata_past_first_stream_is_read() {
        let filler = vec![b'f'; 2000];
        let index = br#"{"name":"x","version":"1.0"}"#;
        let tar_bytes = plain_tar(&[("info/files", &filler[..]), ("info/index.json", &index[..])]);
        // Split on a 512-byte tar-record boundary: header(512) + padded
        // 2000-byte payload(2048) = 2560, so stream 2 begins exactly at the
        // `info/index.json` header.
        let split = 512 + 2048;
        let mut enc1 = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::default());
        enc1.write_all(&tar_bytes[..split]).unwrap();
        let stream1 = enc1.finish().unwrap();
        let mut enc2 = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::default());
        enc2.write_all(&tar_bytes[split..]).unwrap();
        let stream2 = enc2.finish().unwrap();
        let mut multistream = stream1;
        multistream.extend_from_slice(&stream2);

        let out = read_metadata_from_tar_bz2_limited(
            &multistream[..],
            |p| p == Path::new("info/index.json"),
            1024 * 1024,
            1000,
            1024 * 1024,
        )
        .unwrap();
        assert_eq!(
            out.as_deref(),
            Some(&index[..]),
            "metadata past the first bzip2 stream boundary must be read"
        );
    }

    #[test]
    fn zip_normal_absent_and_oversized() {
        let archive = zip_bytes(&[("lib/foo.nuspec", b"<id>Foo</id>")]);
        let cursor = std::io::Cursor::new(&archive);
        let out =
            read_metadata_from_zip_limited(cursor, |n| n.ends_with(".nuspec"), 1000, 1024 * 1024)
                .unwrap();
        assert_eq!(out.unwrap(), b"<id>Foo</id>");

        // Absent.
        let cursor2 = std::io::Cursor::new(&archive);
        let out2 =
            read_metadata_from_zip_limited(cursor2, |n| n.ends_with(".missing"), 1000, 1024 * 1024)
                .unwrap();
        assert!(out2.is_none());

        // Oversized matched entry.
        let big = zip_bytes(&[("a.nuspec", &vec![b'a'; 4096][..])]);
        let cursor3 = std::io::Cursor::new(&big);
        let err = read_metadata_from_zip_limited(cursor3, |n| n.ends_with(".nuspec"), 1000, 1024);
        assert!(err.is_err(), "oversized zip entry must reject");
    }

    #[test]
    fn zip_entry_count_breach_is_rejected() {
        let entries: Vec<(String, Vec<u8>)> = (0..20)
            .map(|i| (format!("f{}.txt", i), vec![b'a']))
            .collect();
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(n, d)| (n.as_str(), d.as_slice()))
            .collect();
        let archive = zip_bytes(&refs);
        let cursor = std::io::Cursor::new(&archive);
        let err =
            read_metadata_from_zip_limited(cursor, |n| n.ends_with(".nuspec"), 5, 1024 * 1024);
        assert!(err.is_err(), "zip entry-count breach must reject");
    }

    #[test]
    fn declared_zip_entry_count_reads_eocd_and_zip64_5526() {
        assert_eq!(
            declared_zip_entry_count_from_tail(&zip_eocd_tail(7, 0)),
            Some(7)
        );
        assert_eq!(
            declared_zip_entry_count_from_tail(&zip_eocd_tail(9, 11)),
            Some(9)
        );
        assert_eq!(
            declared_zip_entry_count_from_tail(&zip64_tail(123)),
            Some(123)
        );
        assert_eq!(declared_zip_entry_count_from_tail(&[]), None);
    }

    /// `zip` accepts data after the EOCD comment, so one trailing byte must not
    /// make the declared count invisible to the pre-parse check (#5526).
    #[test]
    fn trailing_bytes_do_not_hide_declared_zip_count_5526() {
        let mut tail = zip_eocd_tail(20, 5);
        tail.extend_from_slice(b"trailing");
        assert_eq!(declared_zip_entry_count_from_tail(&tail), Some(20));

        let err = check_declared_zip_entry_count_limited(&mut std::io::Cursor::new(&tail), 5)
            .expect_err("trailing bytes must not skip the declared-count check");
        assert!(err.to_string().contains("too many entries"), "{err}");
    }

    #[test]
    fn declared_count_check_rewinds_reader_5526() {
        let mut cursor = std::io::Cursor::new(zip_eocd_tail(1, 0));
        assert_eq!(declared_zip_entry_count(&mut cursor), Some(1));
        assert_eq!(
            cursor.position(),
            0,
            "the pre-parse peek must not consume the ZIP"
        );
    }

    /// #5526: the body is not a readable ZIP at all, but its declared count
    /// already exceeds the cap, so the refusal must name the count rather than
    /// reach `ZipArchive::new` and report a generic format error.
    #[test]
    fn over_cap_declared_zip_count_is_refused_before_parsing_5526() {
        for tail in [zip_eocd_tail(20, 0), zip64_tail(20)] {
            let err = read_metadata_from_zip_limited(
                std::io::Cursor::new(&tail),
                |_| false,
                5,
                1024 * 1024,
            )
            .expect_err("an over-cap declared count must be refused before parsing");
            assert!(err.to_string().contains("too many entries"), "{err}");
        }
    }

    /// #5526: a sentinel in the ordinary EOCD must fail closed when the ZIP64
    /// record is outside the scanned tail or its locator is missing. Falling
    /// back to the 16-bit placeholder would let a raised ceiling skip the
    /// pre-parse guard.
    #[test]
    fn unreadable_zip64_declared_count_is_refused_5526() {
        let large_record = zip64_tail_with_extensible_data(20, ZIP_END_SCAN_BYTES);
        let scanned_tail = &large_record[large_record.len() - ZIP_END_SCAN_BYTES..];
        assert_eq!(
            declared_zip_entry_count_from_tail(scanned_tail),
            Some(UNREADABLE_ZIP64_ENTRY_COUNT)
        );

        let mut no_locator = zip64_tail(20);
        let locator_at = no_locator.len() - ZIP_EOCD_LEN - ZIP64_LOCATOR_LEN;
        no_locator.drain(locator_at..locator_at + ZIP64_LOCATOR_LEN);
        assert_eq!(
            declared_zip_entry_count_from_tail(&no_locator),
            Some(UNREADABLE_ZIP64_ENTRY_COUNT)
        );

        for bytes in [large_record, no_locator] {
            let err = check_declared_zip_entry_count_limited(&mut std::io::Cursor::new(&bytes), 5)
                .expect_err("an unreadable ZIP64 count must fail closed");
            assert!(err.to_string().contains("too many entries"), "{err}");
        }
    }

    /// 20 empty stored entries with `comment` as the archive comment.
    fn archive_with_comment(comment: &[u8]) -> Vec<u8> {
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut cursor);
            let opts: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            for i in 0..20 {
                w.start_file(format!("f{i:02}"), opts).unwrap();
            }
            w.set_raw_comment(comment.into()).unwrap();
            w.finish().unwrap();
        }
        cursor.into_inner()
    }

    /// A 22-byte end record with the given disk fields, counts and central
    /// directory offset, and no comment of its own.
    fn end_record(disk: u16, entries: u16, cd_size: u32, cd_offset: u32) -> Vec<u8> {
        let mut r = ZIP_EOCD_SIGNATURE.to_vec();
        r.extend_from_slice(&disk.to_le_bytes()); // this disk
        r.extend_from_slice(&disk.to_le_bytes()); // disk with central dir
        r.extend_from_slice(&entries.to_le_bytes()); // entries on this disk
        r.extend_from_slice(&entries.to_le_bytes()); // total entries
        r.extend_from_slice(&cd_size.to_le_bytes());
        r.extend_from_slice(&cd_offset.to_le_bytes());
        r.extend_from_slice(&0u16.to_le_bytes()); // comment length
        r
    }

    /// GHSA-3c26-mq3c-g9vc: an end record inside the real record's comment is
    /// the last candidate, but `zip` cannot use it (its central directory
    /// would start past it) and falls back to the real one. The declared
    /// count must be the real one, so the ceiling still applies.
    #[test]
    fn an_end_record_in_the_comment_does_not_hide_the_real_count() {
        let bytes = archive_with_comment(&end_record(0, 1, 46, 0xFFFF_FFF0));
        assert_eq!(
            zip::ZipArchive::new(std::io::Cursor::new(&bytes))
                .unwrap()
                .len(),
            20,
            "control: zip parses the real central directory"
        );
        assert_eq!(
            declared_zip_entry_count(&mut std::io::Cursor::new(&bytes)),
            Some(20)
        );
        let err = check_declared_zip_entry_count_limited(&mut std::io::Cursor::new(&bytes), 10)
            .expect_err("the real count is over the ceiling");
        assert!(err.to_string().contains("too many entries"), "{err}");
    }

    /// The other side: a stray end-record signature that `zip` skips without
    /// parsing anything (multi-disk fields) must not refuse a valid archive,
    /// even when the count it carries is over the ceiling.
    #[test]
    fn a_stray_multi_disk_record_does_not_refuse_a_valid_archive() {
        let bytes = archive_with_comment(&end_record(1, 60_000, 0, 0));
        assert_eq!(
            zip::ZipArchive::new(std::io::Cursor::new(&bytes))
                .unwrap()
                .len(),
            20,
            "control: zip skips the stray record"
        );
        assert_eq!(
            declared_zip_entry_count(&mut std::io::Cursor::new(&bytes)),
            Some(20)
        );
        check_declared_zip_entry_count_limited(&mut std::io::Cursor::new(&bytes), 30)
            .expect("the archive is within the ceiling");
    }

    /// [`open_ingest_zip_limited`] refuses on the declared count before
    /// parsing, on the parsed count after, and hands back `zip`'s own error
    /// for bytes that are not a ZIP.
    #[test]
    fn open_ingest_zip_applies_the_ceiling_before_and_after_parsing() {
        let declared_only = zip_eocd_tail(20, 0);
        let err = open_ingest_zip_limited(std::io::Cursor::new(&declared_only), 5)
            .expect_err("declared count over the ceiling");
        assert!(is_zip_entry_count_refusal(&err), "{err}");

        let entries: Vec<(String, Vec<u8>)> =
            (0..20).map(|i| (format!("f{i}"), vec![b'a'])).collect();
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(n, d)| (n.as_str(), d.as_slice()))
            .collect();
        let real = zip_bytes(&refs);
        let err =
            open_ingest_zip_limited(std::io::Cursor::new(&real), 19).expect_err("over the ceiling");
        assert!(is_zip_entry_count_refusal(&err), "{err}");
        let archive = open_ingest_zip_limited(std::io::Cursor::new(&real), 20)
            .expect("within the ceiling")
            .expect("a ZIP");
        assert_eq!(archive.len(), 20);

        let not_zip = open_ingest_zip_limited(std::io::Cursor::new(b"not a zip"), 5)
            .expect("no declared count to refuse");
        assert!(not_zip.is_err(), "zip's own error is handed back");
        assert!(!is_zip_entry_count_refusal(&AppError::Validation(
            "Invalid ZIP archive".into()
        )));
    }

    /// Production `ZipArchive::new` call sites outside this module, with
    /// whether a declared-count check precedes them.
    fn zip_open_sites() -> Vec<(String, bool)> {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut sites = Vec::new();
        let mut stack = vec![src.clone()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("read src dir") {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let rel = path
                    .strip_prefix(&src)
                    .expect("under src")
                    .to_string_lossy()
                    .replace('\\', "/");
                let name = rel.rsplit('/').next().unwrap_or(&rel);
                if !rel.ends_with(".rs")
                    || rel == "util/bounded_archive.rs"
                    || rel.contains("/tests/")
                    || name == "tests.rs"
                    || name.ends_with("_tests.rs")
                {
                    continue;
                }
                let text = std::fs::read_to_string(&path).expect("read source");
                let lines: Vec<&str> = text.lines().collect();
                let mut i = 0;
                while i < lines.len() {
                    let line = lines[i];
                    let trimmed = line.trim_start();
                    // Skip an item gated to tests: up to its closing brace at
                    // the same indent, or the one line when it ends with `;`.
                    if trimmed.starts_with("#[cfg(")
                        && trimmed.contains("test")
                        && !trimmed.contains("not(")
                    {
                        let indent = &line[..line.len() - trimmed.len()];
                        let mut j = i + 1;
                        while j < lines.len() && lines[j].trim_start().starts_with("#[") {
                            j += 1;
                        }
                        if lines.get(j).is_some_and(|l| l.trim_end().ends_with(';')) {
                            i = j + 1;
                            continue;
                        }
                        let close = format!("{indent}}}");
                        while j < lines.len() && lines[j].trim_end() != close {
                            j += 1;
                        }
                        i = j + 1;
                        continue;
                    }
                    if line.contains("ZipArchive::new(") && !trimmed.starts_with("//") {
                        let guarded = lines[i.saturating_sub(40)..i]
                            .iter()
                            .any(|l| l.contains("declared_zip_entry_count"));
                        sites.push((rel.clone(), guarded));
                    }
                    i += 1;
                }
            }
        }
        sites.sort();
        sites
    }

    /// GHSA-3c26-mq3c-g9vc: every production `zip::ZipArchive::new` outside
    /// this module is preceded by a declared-count check (or goes through
    /// [`open_ingest_zip`], which is here), so a crafted central directory
    /// is refused before it is parsed. The listed exceptions read archives
    /// that only an administrator supplies, or inventory a scanned JVM
    /// archive best-effort with a ceiling of its own; shrink the list when
    /// one of them is bounded, and do not grow it.
    #[test]
    fn zip_archives_are_opened_behind_the_entry_ceiling() {
        let unguarded: Vec<String> = zip_open_sites()
            .into_iter()
            .filter(|(_, guarded)| !guarded)
            .map(|(file, _)| file)
            .collect();
        assert_eq!(
            unguarded,
            [
                "services/artifactory_import.rs",
                "services/trivy_fs_scanner.rs",
                "services/wasm_plugin_service.rs",
            ],
            "a ZipArchive::new call site has no declared-count check before it; \
             open the archive with bounded_archive::open_ingest_zip or call \
             check_declared_zip_entry_count first"
        );
    }

    /// The parsed count stays authoritative: the comparison helper must still
    /// refuse a real `ZipArchive` over the cap, independent of the pre-parse
    /// tail check. `zip` sizes its parsed directory from the declared count, so
    /// a forged low declaration cannot be used to exercise this directly.
    #[test]
    fn parsed_zip_entry_count_check_stays_authoritative_5526() {
        let entries: Vec<(String, Vec<u8>)> =
            (0..20).map(|i| (format!("f{i}.txt"), vec![b'a'])).collect();
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(n, d)| (n.as_str(), d.as_slice()))
            .collect();
        let archive = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes(&refs))).unwrap();
        assert_eq!(archive.len(), 20);

        let err = check_zip_entry_count_value(archive.len() as u64, 5)
            .expect_err("the parsed count remains the authoritative check");
        assert!(err.to_string().contains("too many entries"), "{err}");
    }

    // -----------------------------------------------------------------------
    // #3886: PyPI's wheel lookup raised ITS entry cap to 1,000,000 and the walk
    // now matches on the central-directory name before opening an entry. The
    // default `read_metadata_from_zip` callers (nuget, composer, vscode, the
    // scanner) must keep the 10,000-entry cap, and the 8 MiB inflate cap must
    // still fire under the raised lookup cap.
    // -----------------------------------------------------------------------

    fn zip_with_filler(filler: usize, target: &str, data: &[u8], deflate: bool) -> Vec<u8> {
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut cursor);
            let stored: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            let target_opts = if deflate {
                stored.compression_method(zip::CompressionMethod::Deflated)
            } else {
                stored
            };
            for i in 0..filler {
                w.start_file(format!("f/{i}"), stored).unwrap();
            }
            w.start_file(target, target_opts).unwrap();
            w.write_all(data).unwrap();
            w.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn default_zip_callers_keep_entry_cap_3886() {
        let json = br#"{"name":"acme/pkg","version":"1.0.0"}"#;
        // A non-PyPI caller: composer's upload parser goes through
        // `read_metadata_from_zip` with the shared cap.
        let ok = zip_with_filler(10, "composer.json", json, false);
        assert!(crate::formats::composer::ComposerHandler::parse_composer_json(&ok).is_ok());
        let over = zip_with_filler(
            max_ingest_archive_entries() as usize,
            "composer.json",
            json,
            false,
        );
        let err = crate::formats::composer::ComposerHandler::parse_composer_json(&over)
            .expect_err("composer must still refuse > max_ingest_archive_entries()");
        assert!(err.to_string().contains("too many entries"), "{err}");
        assert!(read_metadata_from_zip(std::io::Cursor::new(&over), |n| n
            .ends_with("composer.json"))
        .is_err());
    }

    #[test]
    fn default_zip_callers_keep_inflate_cap_3886() {
        let bomb = vec![0u8; (MAX_INGEST_METADATA_ENTRY_BYTES + 1) as usize];
        let archive = zip_with_filler(0, "composer.json", &bomb, true);
        assert!(
            archive.len() < 1024 * 1024,
            "premise: the entry is a small deflate bomb"
        );
        assert!(crate::formats::composer::ComposerHandler::parse_composer_json(&archive).is_err());
    }

    /// The raised lookup cap bounds only the name walk: the one matched entry
    /// is still refused past `MAX_INGEST_METADATA_ENTRY_BYTES`, both when its
    /// header is honest and when it understates the inflated size.
    #[test]
    fn raised_entry_cap_still_enforces_inflate_cap_3886() {
        let bomb = vec![0u8; (MAX_INGEST_METADATA_ENTRY_BYTES + 1) as usize];
        let is_meta = |n: &str| n == "demo-1.0.dist-info/METADATA";
        let honest = zip_with_filler(10_001, "demo-1.0.dist-info/METADATA", &bomb, true);
        assert!(read_metadata_from_zip_limited(
            std::io::Cursor::new(&honest),
            is_meta,
            1_000_000,
            MAX_INGEST_METADATA_ENTRY_BYTES,
        )
        .is_err());

        // Rewrite every recorded uncompressed size of the target to 16 bytes
        // (local header offset 22, central directory offset 24), so the
        // header pre-check passes and only the streaming `.take()` cap stands.
        let mut lying = zip_with_filler(0, "demo-1.0.dist-info/METADATA", &bomb, true);
        let patch = |buf: &mut Vec<u8>, sig: &[u8], off: usize| {
            let mut i = 0;
            while let Some(p) = buf[i..].windows(4).position(|w| w == sig) {
                let at = i + p + off;
                buf[at..at + 4].copy_from_slice(&16u32.to_le_bytes());
                i = i + p + 4;
            }
        };
        patch(&mut lying, b"PK\x03\x04", 22);
        patch(&mut lying, b"PK\x01\x02", 24);
        match read_metadata_from_zip_limited(
            std::io::Cursor::new(&lying),
            is_meta,
            1_000_000,
            MAX_INGEST_METADATA_ENTRY_BYTES,
        ) {
            Err(_) => {}
            Ok(Some(bytes)) => assert!(
                bytes.len() as u64 <= MAX_INGEST_METADATA_ENTRY_BYTES,
                "a lying header must not inflate past the cap"
            ),
            Ok(None) => {}
        }
    }

    #[test]
    fn read_capped_rejects_oversized() {
        assert!(read_capped(&b"abcdef"[..], 3, "x").is_err());
        assert_eq!(read_capped(&b"ab"[..], 8, "x").unwrap(), b"ab");
    }

    fn tar_xz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(xz2::write::XzEncoder::new(Vec::new(), 6));
        for (name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, *data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    fn tar_zst(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let raw = plain_tar(entries);
        zstd::encode_all(std::io::Cursor::new(raw), 3).unwrap()
    }

    fn is_meta(p: &Path) -> bool {
        p == Path::new("metadata.yaml")
    }

    #[test]
    fn xz_normal_and_total_budget_breach() {
        let archive = tar_xz(&[("metadata.yaml", b"name: img\nversion: 1")]);
        let out = read_metadata_from_tar_xz_limited(
            &archive[..],
            is_meta,
            1024 * 1024,
            1000,
            1024 * 1024,
        )
        .unwrap();
        assert_eq!(out.unwrap(), b"name: img\nversion: 1");

        // 2 MiB of zeros before the target entry → past a tiny budget → reject.
        let filler = vec![0u8; 2 * 1024 * 1024];
        let bomb = tar_xz(&[("big.bin", &filler[..]), ("metadata.yaml", b"x")]);
        assert!(bomb.len() < 64 * 1024, "xz of zeros compresses tiny");
        let err = read_metadata_from_tar_xz_limited(&bomb[..], is_meta, 4096, 1000, 1024 * 1024);
        assert!(
            err.is_err(),
            "xz pre-target inflation past budget must reject"
        );
    }

    #[test]
    fn zst_normal_and_total_budget_breach() {
        let archive = tar_zst(&[("metadata.yaml", b"name: img\nversion: 2")]);
        let out = read_metadata_from_tar_zst_limited(
            &archive[..],
            is_meta,
            1024 * 1024,
            1000,
            1024 * 1024,
        )
        .unwrap();
        assert_eq!(out.unwrap(), b"name: img\nversion: 2");

        let filler = vec![0u8; 2 * 1024 * 1024];
        let bomb = tar_zst(&[("big.bin", &filler[..]), ("metadata.yaml", b"x")]);
        assert!(bomb.len() < 64 * 1024, "zstd of zeros compresses tiny");
        let err = read_metadata_from_tar_zst_limited(&bomb[..], is_meta, 4096, 1000, 1024 * 1024);
        assert!(
            err.is_err(),
            "zstd pre-target inflation past budget must reject"
        );
    }

    #[test]
    fn decompress_gz_capped_normal_and_bomb() {
        // Normal small blob round-trips.
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(b"name: g\nversion: 1").unwrap();
        let gz = enc.finish().unwrap();
        assert_eq!(
            decompress_gz_capped(&gz[..], 1024 * 1024, "x").unwrap(),
            b"name: g\nversion: 1"
        );

        // A gzip bomb: tiny compressed, inflates past the cap → reject.
        let mut enc2 = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        enc2.write_all(&vec![0u8; 4 * 1024 * 1024]).unwrap();
        let bomb = enc2.finish().unwrap();
        assert!(bomb.len() < 64 * 1024, "gzip of zeros compresses tiny");
        assert!(
            decompress_gz_capped(&bomb[..], 1024, "x").is_err(),
            "gzip bomb past cap must reject"
        );
    }

    #[test]
    fn decoded_tar_generic_matches_plain() {
        // The generic decoded-tar seam over a plain (already-"decoded") stream.
        let archive = plain_tar(&[("metadata.yaml", b"ok")]);
        let out =
            read_metadata_from_decoded_tar_limited(&archive[..], is_meta, 1024 * 1024, 1000, 1024)
                .unwrap();
        assert_eq!(out.unwrap(), b"ok");
    }

    // -----------------------------------------------------------------------
    // #2561 — concurrent-ingest-extraction cap
    // -----------------------------------------------------------------------

    #[test]
    fn max_concurrent_ingest_extractions_env_override() {
        // Default when unset; a valid override wins; blank / non-numeric / zero
        // fall back to the default (a zero cap would wedge every upload).
        let key = MAX_CONCURRENT_INGEST_EXTRACTIONS_ENV;
        let saved = std::env::var(key).ok();

        std::env::remove_var(key);
        assert_eq!(
            max_concurrent_ingest_extractions(),
            DEFAULT_MAX_CONCURRENT_INGEST_EXTRACTIONS
        );

        std::env::set_var(key, "3");
        assert_eq!(max_concurrent_ingest_extractions(), 3);

        std::env::set_var(key, "64");
        assert_eq!(max_concurrent_ingest_extractions(), 64);

        for bad in ["0", "", "   ", "abc", "-1"] {
            std::env::set_var(key, bad);
            assert_eq!(
                max_concurrent_ingest_extractions(),
                DEFAULT_MAX_CONCURRENT_INGEST_EXTRACTIONS,
                "value {:?} should fall back to default",
                bad
            );
        }

        // A parseable-but-absurd value above tokio's `Semaphore::MAX_PERMITS`
        // (2^61 - 1) must be CLAMPED, not passed through: `Semaphore::new`
        // panics above that bound, and a panicking `OnceLock` initializer
        // re-panics on every subsequent decode, wedging all ingestion. Kept in
        // this test fn (not a sibling) so no two tests race on the env var.
        std::env::set_var(key, "9999999999999999999");
        assert_eq!(
            max_concurrent_ingest_extractions(),
            Semaphore::MAX_PERMITS,
            "huge override must clamp to Semaphore::MAX_PERMITS, not panic"
        );

        match saved {
            Some(v) => std::env::set_var(key, v),
            None => std::env::remove_var(key),
        }
    }

    /// #3407 regression: many concurrent ingest acquires must succeed in the
    /// test binary.
    ///
    /// Every test in this binary shares one tenant bucket. `run_with_tenant_scope`
    /// is installed by `repo_visibility_middleware`, but the handler tests drive
    /// routers from `tdh::Fixture::router_with_auth`, which does not include it —
    /// so `current_tenant()` is `TenantKey::Unattributed` for all of them. With
    /// the production sub-limit of 4 and a FAST-FAIL acquire, the fifth
    /// simultaneous decode anywhere in the suite got a 503, which is what the
    /// NuGet `push_db_tests`/`read_db_tests` cluster was actually failing on.
    ///
    /// This drives the real singleton path (`acquire_ingest_extraction`), not
    /// the explicit-pair unit seam, because the singleton sizing is the thing
    /// that regressed. It fails on `main`.
    #[test]
    fn many_concurrent_unattributed_ingest_acquires_do_not_shed() {
        let mut guards = Vec::new();
        for i in 0..64 {
            match acquire_ingest_extraction() {
                Ok(g) => guards.push(g),
                Err(e) => panic!(
                    "acquire #{i} shed with {e}; the shared Unattributed bucket \
                     must not bind in the test binary (#3407)"
                ),
            }
        }
        assert_eq!(guards.len(), 64);
        // Permits release on drop; holding them all at once is the point.
        drop(guards);
    }

    #[test]
    fn clamp_ingest_permits_bounds_and_floor() {
        // In-range values pass through untouched.
        assert_eq!(clamp_ingest_permits(1), 1);
        assert_eq!(
            clamp_ingest_permits(DEFAULT_MAX_CONCURRENT_INGEST_EXTRACTIONS as u64),
            DEFAULT_MAX_CONCURRENT_INGEST_EXTRACTIONS
        );

        // The exact bound is accepted; anything above clamps to it.
        assert_eq!(
            clamp_ingest_permits(Semaphore::MAX_PERMITS as u64),
            Semaphore::MAX_PERMITS
        );
        assert_eq!(
            clamp_ingest_permits(Semaphore::MAX_PERMITS as u64 + 1),
            Semaphore::MAX_PERMITS
        );
        assert_eq!(
            clamp_ingest_permits(9_999_999_999_999_999_999),
            Semaphore::MAX_PERMITS
        );
        assert_eq!(clamp_ingest_permits(u64::MAX), Semaphore::MAX_PERMITS);

        // Floor: a zero (only reachable if positive_env_or's filter is ever
        // bypassed) still yields a usable semaphore.
        assert_eq!(clamp_ingest_permits(0), 1);

        // The clamped ceiling actually constructs without panicking.
        let _sem = Semaphore::new(clamp_ingest_permits(u64::MAX));
    }

    #[test]
    fn acquire_ingest_extraction_fast_fails_when_saturated() {
        // A *local* cap-1 semaphore (not the process singleton) so this test is
        // deterministic regardless of test-thread count.
        let sem = Arc::new(Semaphore::new(1));

        // Under cap: the first acquire succeeds.
        let first = acquire_ingest_extraction_from(&sem).expect("first acquire is under cap");

        // Saturated: the next acquire FAST-FAILS to a 503 (ServiceUnavailable),
        // it does NOT block.
        let err = acquire_ingest_extraction_from(&sem)
            .expect_err("acquire past the cap must fail fast, not block");
        assert!(
            matches!(err, AppError::ServiceUnavailable(_)),
            "saturation must map to a 503 ServiceUnavailable, got {:?}",
            err
        );

        // Releasing the guard frees the slot promptly (no permit leak): a
        // subsequent acquire succeeds again.
        drop(first);
        let _third = acquire_ingest_extraction_from(&sem)
            .expect("slot must be reusable after the guard drops");
    }

    #[test]
    fn global_wrappers_uncontended_happy_path() {
        let _lock = lock_singletons();
        // The process-wide entry points (which the handlers call) work
        // uncontended: acquire + release, then a scoped decode passes through.
        let guard = acquire_ingest_extraction().expect("global acquire uncontended");
        drop(guard);
        let out = with_ingest_extraction(|| 5).expect("global scoped decode uncontended");
        assert_eq!(out, 5);
    }

    #[test]
    fn with_ingest_extraction_runs_decode_and_releases() {
        let sem = Arc::new(Semaphore::new(1));

        // Under cap: the decode runs and its value passes through.
        let out = with_ingest_extraction_from(&sem, || 41 + 1).expect("under-cap decode runs");
        assert_eq!(out, 42);

        // The permit was released when the closure returned: the slot is free
        // again immediately (no leak), so a second scoped decode also runs.
        let out2 = with_ingest_extraction_from(&sem, || "ok").expect("slot released after decode");
        assert_eq!(out2, "ok");

        // Saturated: the decode is NEVER invoked and the caller gets the 503.
        let held = acquire_ingest_extraction_from(&sem).expect("hold the only slot");
        let mut ran = false;
        let err = with_ingest_extraction_from(&sem, || ran = true)
            .expect_err("saturated helper must shed");
        assert!(
            matches!(err, AppError::ServiceUnavailable(_)),
            "saturation must map to a 503 ServiceUnavailable, got {:?}",
            err
        );
        assert!(!ran, "decode must not run when the acquire sheds");
        drop(held);
    }

    #[tokio::test]
    async fn with_ingest_extraction_async_holds_across_await() {
        let _lock = lock_singletons_async().await;
        // Happy path on the process-wide semaphore (uncontended in tests):
        // the future runs to completion and its value passes through.
        let out = with_ingest_extraction_async(|| async { 7 * 6 })
            .await
            .expect("uncontended async decode runs");
        assert_eq!(out, 42);
    }

    #[test]
    fn under_cap_ingest_extractions_all_proceed() {
        // With headroom every concurrent extraction proceeds unchanged.
        let sem = Arc::new(Semaphore::new(4));
        let g1 = acquire_ingest_extraction_from(&sem).expect("1/4");
        let g2 = acquire_ingest_extraction_from(&sem).expect("2/4");
        let g3 = acquire_ingest_extraction_from(&sem).expect("3/4");
        // Fourth still fits; fifth would shed.
        let g4 = acquire_ingest_extraction_from(&sem).expect("4/4");
        assert!(
            acquire_ingest_extraction_from(&sem).is_err(),
            "the 5th concurrent extraction past a cap of 4 must shed"
        );
        drop((g1, g2, g3, g4));
    }

    /// The registry (read) budget and the ingest (publish) budget must be
    /// SEPARATE singletons. This is the invariant that stops read traffic from
    /// shedding uploads: the hex registry read path re-reads stored tarballs
    /// once per release, so a single anonymous request can fan out to many
    /// extractions. If those spent ingest permits, ~8 concurrent anonymous
    /// registry GETs would 503 publishes across EVERY format in the product.
    #[test]
    fn registry_and_ingest_extraction_semaphores_are_distinct_singletons() {
        assert!(
            !Arc::ptr_eq(
                ingest_extraction_semaphore(),
                registry_extraction_semaphore()
            ),
            "reads and publishes must not share one budget"
        );
    }

    #[test]
    fn registry_and_ingest_extraction_budgets_are_independent() {
        let _lock = lock_singletons();
        // Saturate the real ingest budget completely.
        let ingest_sem = ingest_extraction_semaphore();
        let mut held = Vec::new();
        while let Ok(g) = acquire_ingest_extraction_from(ingest_sem) {
            held.push(g);
        }
        assert!(!held.is_empty(), "ingest budget must have had permits");
        assert!(
            acquire_ingest_extraction_from(ingest_sem).is_err(),
            "ingest budget is now saturated"
        );

        // A registry read must still proceed: it draws on its own budget.
        let out = with_registry_extraction(|| "read served")
            .expect("registry reads must not be shed by a saturated INGEST budget");
        assert_eq!(out, "read served");

        drop(held);
    }

    /// The converse: a saturated registry budget must never shed a publish.
    #[test]
    fn saturated_registry_budget_does_not_shed_ingest() {
        let _lock = lock_singletons();
        let registry_sem = registry_extraction_semaphore();
        let mut held = Vec::new();
        while let Ok(g) = acquire_ingest_extraction_from(registry_sem) {
            held.push(g);
        }
        assert!(!held.is_empty(), "registry budget must have had permits");
        assert!(
            acquire_ingest_extraction_from(registry_sem).is_err(),
            "registry budget is now saturated"
        );

        let out = with_ingest_extraction(|| "publish served")
            .expect("publishes must not be shed by a saturated REGISTRY budget");
        assert_eq!(out, "publish served");

        drop(held);
    }

    #[test]
    fn registry_extraction_runs_the_decode_and_passes_the_value_through() {
        let _lock = lock_singletons();
        let out = with_registry_extraction(|| 6 * 7).expect("uncontended decode runs");
        assert_eq!(out, 42);
    }

    // -----------------------------------------------------------------------
    // #2598 — per-tenant fairness sub-limit
    // -----------------------------------------------------------------------

    fn repo_key(n: u128) -> TenantKey {
        TenantKey::Repo(uuid::Uuid::from_u128(n))
    }

    #[test]
    fn effective_per_tenant_cap_clamps_to_ceiling_and_floor() {
        // In-range passes through.
        assert_eq!(effective_per_tenant_cap(4, 8), 4);
        assert_eq!(effective_per_tenant_cap(8, 8), 8);
        // Above the global ceiling clamps DOWN to the ceiling (a sub-limit that
        // can never bind is pointless).
        assert_eq!(effective_per_tenant_cap(100, 8), 8);
        assert_eq!(effective_per_tenant_cap(usize::MAX, 8), 8);
        // Floor of 1 keeps the sub-limit usable even at a degenerate 0.
        assert_eq!(effective_per_tenant_cap(0, 8), 1);
    }

    /// A single tenant cannot exceed its sub-limit even while the GLOBAL ceiling
    /// still has ample room — the fairness sub-limit, not the global cap, is
    /// what bounds one tenant. Mirrors #2561's saturation test but per tenant.
    #[test]
    fn one_tenant_cannot_exceed_its_sub_limit_while_global_has_room() {
        let global = Arc::new(Semaphore::new(8)); // plenty of global headroom
        let tenant = Arc::new(Semaphore::new(2)); // this tenant's sub-limit

        let g1 = acquire_ingest_extraction_paired(&global, &tenant).expect("tenant 1/2");
        let g2 = acquire_ingest_extraction_paired(&global, &tenant).expect("tenant 2/2");

        // The 3rd concurrent decode for this tenant sheds a 503 — even though
        // the global ceiling still has 6 permits free.
        let err = acquire_ingest_extraction_paired(&global, &tenant)
            .expect_err("a tenant past its sub-limit must shed, not consume global permits");
        assert!(
            matches!(err, AppError::ServiceUnavailable(_)),
            "tenant-sub-limit saturation must map to a 503, got {:?}",
            err
        );
        assert_eq!(
            global.available_permits(),
            6,
            "a single tenant must not exhaust the global ceiling"
        );

        // Releasing the tenant's guards frees its slots promptly (no leak).
        drop((g1, g2));
        let _g = acquire_ingest_extraction_paired(&global, &tenant)
            .expect("tenant slot reusable after release");
    }

    /// Cross-tenant isolation under load: tenant A saturating its own sub-limit
    /// does not starve tenant B, which draws on its own sub-limit and the shared
    /// global headroom.
    #[test]
    fn tenant_a_saturating_its_sub_limit_does_not_starve_tenant_b() {
        let global = Arc::new(Semaphore::new(8));
        let tenant_a = Arc::new(Semaphore::new(2));
        let tenant_b = Arc::new(Semaphore::new(2));

        // A saturates its own sub-limit.
        let a1 = acquire_ingest_extraction_paired(&global, &tenant_a).expect("A 1/2");
        let a2 = acquire_ingest_extraction_paired(&global, &tenant_a).expect("A 2/2");
        assert!(
            acquire_ingest_extraction_paired(&global, &tenant_a).is_err(),
            "A is capped at its own sub-limit"
        );

        // B is unaffected — it is not shed by A's saturation.
        let b1 = acquire_ingest_extraction_paired(&global, &tenant_b)
            .expect("B must not be starved by A saturating its sub-limit");
        let b2 = acquire_ingest_extraction_paired(&global, &tenant_b).expect("B 2/2");
        assert!(
            acquire_ingest_extraction_paired(&global, &tenant_b).is_err(),
            "B is likewise capped at ITS own sub-limit"
        );

        drop((a1, a2, b1, b2));
    }

    /// The global ceiling remains the HARD backstop: once it is exhausted, a
    /// tenant that is still under its own sub-limit is nonetheless shed.
    #[test]
    fn global_ceiling_is_the_hard_backstop_across_tenants() {
        let global = Arc::new(Semaphore::new(2)); // smaller than the sub-limits
        let tenant_a = Arc::new(Semaphore::new(4));
        let tenant_b = Arc::new(Semaphore::new(4));

        let a1 = acquire_ingest_extraction_paired(&global, &tenant_a).expect("A 1");
        let a2 = acquire_ingest_extraction_paired(&global, &tenant_a).expect("A 2");
        assert_eq!(global.available_permits(), 0, "global now exhausted");

        // B is well under its own sub-limit (0/4), yet the global backstop sheds.
        let err = acquire_ingest_extraction_paired(&global, &tenant_b)
            .expect_err("the global ceiling must shed once exhausted, regardless of sub-limit");
        assert!(matches!(err, AppError::ServiceUnavailable(_)));
        // The tenant permit taken before the global shed was released on the
        // early return — B's sub-limit is intact.
        assert_eq!(
            tenant_b.available_permits(),
            4,
            "a global shed must not leak the tenant permit"
        );

        drop((a1, a2));
        let _b = acquire_ingest_extraction_paired(&global, &tenant_b)
            .expect("B proceeds once the global frees up");
    }

    #[test]
    fn tenant_semaphore_registry_is_per_key_and_self_cleaning() {
        let key_a = repo_key(0xA);
        let key_b = repo_key(0xB);

        // Same key returns the SAME sub-semaphore while it is live.
        let sa1 = tenant_semaphore_for(&key_a, 3);
        let sa2 = tenant_semaphore_for(&key_a, 3);
        assert!(
            Arc::ptr_eq(&sa1, &sa2),
            "a live tenant reuses one sub-semaphore"
        );

        // Distinct keys get distinct sub-semaphores.
        let sb = tenant_semaphore_for(&key_b, 3);
        assert!(
            !Arc::ptr_eq(&sa1, &sb),
            "distinct tenants get distinct sub-semaphores"
        );
        assert_eq!(
            sa1.available_permits(),
            3,
            "sub-semaphore sized as requested"
        );

        // Drop every strong ref to A's semaphore → its Weak dies and the entry
        // self-cleans on the next lookup; a fresh, usable semaphore is built.
        drop((sa1, sa2));
        let sa3 = tenant_semaphore_for(&key_a, 3);
        assert_eq!(
            sa3.available_permits(),
            3,
            "a re-created tenant sub-semaphore starts fresh"
        );
    }

    #[tokio::test]
    async fn ambient_tenant_scope_sets_and_reverts_the_key() {
        // Outside any scope the key defaults to Unattributed.
        assert_eq!(current_tenant(), TenantKey::Unattributed);

        let key = repo_key(7);
        let seen = run_with_tenant_scope(key.clone(), async { current_tenant() }).await;
        assert_eq!(seen, key, "inside the scope the ambient key is the tenant");

        // The scope reverts on exit.
        assert_eq!(current_tenant(), TenantKey::Unattributed);
    }

    #[tokio::test]
    async fn public_acquire_reads_the_ambient_tenant_key() {
        let _lock = lock_singletons_async().await;
        let key = repo_key(0xFEED);
        run_with_tenant_scope(key.clone(), async {
            // The public seam resolves the ambient key (not Unattributed) and
            // acquires a tenant + global permit successfully.
            let guard = acquire_ingest_extraction().expect("acquire under ambient tenant");
            assert_eq!(current_tenant(), key);
            drop(guard);
            // Scoped decode helper also flows through the keyed path.
            let out = with_ingest_extraction(|| 21 * 2).expect("scoped decode under tenant");
            assert_eq!(out, 42);
        })
        .await;
    }

    // -----------------------------------------------------------------------
    // #6221: bounded wait before shedding
    // -----------------------------------------------------------------------

    fn policy(wait_secs: u64, tenant_q: usize, global_q: usize) -> IngestWaitPolicy {
        IngestWaitPolicy {
            wait: std::time::Duration::from_secs(wait_secs),
            max_tenant_waiters: tenant_q,
            max_global_waiters: global_q,
        }
    }

    /// Local semaphores and lines, so these tests never touch the singletons.
    struct Budget {
        global: Arc<Semaphore>,
        global_line: Arc<WaitLine>,
        tenant: Arc<Semaphore>,
        tenant_line: Arc<WaitLine>,
    }

    impl Budget {
        fn new(global: usize, tenant: usize) -> Arc<Self> {
            Arc::new(Self {
                global: Arc::new(Semaphore::new(global)),
                global_line: Arc::new(WaitLine::default()),
                tenant: Arc::new(Semaphore::new(tenant)),
                tenant_line: Arc::new(WaitLine::default()),
            })
        }

        async fn acquire(&self, p: IngestWaitPolicy) -> Result<IngestExtractionGuard> {
            acquire_ingest_extraction_paired_waiting(
                (&self.global, &self.global_line),
                (&self.tenant, &self.tenant_line),
                p,
            )
            .await
        }
    }

    /// Spin (without advancing the paused clock) until `cond` holds.
    async fn until(cond: impl Fn() -> bool) {
        for _ in 0..10_000 {
            if cond() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("condition never became true");
    }

    fn message(err: &AppError) -> String {
        match err {
            AppError::ServiceUnavailable(m) => m.clone(),
            other => panic!("expected a 503 ServiceUnavailable, got {other:?}"),
        }
    }

    /// A request that finds the repository's sub-limit full waits, and is
    /// admitted as soon as a permit is released, well before the deadline.
    #[tokio::test(start_paused = true)]
    async fn waiting_acquire_is_admitted_when_a_permit_frees_6221() {
        let b = Budget::new(8, 1);
        let held = b.acquire(policy(15, 8, 32)).await.expect("first is free");

        let start = tokio::time::Instant::now();
        let bb = Arc::clone(&b);
        let waiter = tokio::spawn(async move { bb.acquire(policy(15, 8, 32)).await });
        until(|| b.tenant_line.len() == 1).await;
        drop(held);

        let guard = waiter
            .await
            .unwrap()
            .expect("admitted once the permit frees");
        assert!(start.elapsed() < std::time::Duration::from_secs(15));
        assert_eq!(
            b.tenant_line.len(),
            0,
            "the ticket is returned on admission"
        );
        drop(guard);
        assert_eq!(b.tenant.available_permits(), 1, "tenant permit released");
        assert_eq!(b.global.available_permits(), 8, "global permit released");
    }

    /// When no permit frees within the wait, the request gets the SAME 503 as
    /// the fast-fail path, which `AppError` renders with `Retry-After`.
    #[tokio::test(start_paused = true)]
    async fn waiting_acquire_times_out_with_the_same_503_6221() {
        let b = Budget::new(8, 1);
        let _held = b.acquire(policy(15, 8, 32)).await.expect("first is free");

        let fast_fail =
            acquire_ingest_extraction_paired(&b.global, &b.tenant).expect_err("fast-fail sheds");

        let start = tokio::time::Instant::now();
        let err = b
            .acquire(policy(15, 8, 32))
            .await
            .expect_err("no permit freed within the wait");
        assert_eq!(start.elapsed(), std::time::Duration::from_secs(15));
        assert_eq!(message(&err), message(&fast_fail), "same body as before");
        assert_eq!(b.tenant_line.len(), 0, "a timed-out waiter leaves the line");

        let resp = axum::response::IntoResponse::into_response(err);
        assert_eq!(resp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            resp.headers().contains_key(axum::http::header::RETRY_AFTER),
            "the shed still carries Retry-After"
        );
    }

    /// The queue is bounded: past `max_tenant_waiters` a request sheds at once
    /// without waiting. The queued ones are still admitted, in arrival order.
    #[tokio::test(start_paused = true)]
    async fn full_queue_fast_fails_and_queued_waiters_are_admitted_in_order_6221() {
        let b = Budget::new(8, 1);
        let held = b.acquire(policy(15, 2, 32)).await.expect("first is free");

        let order = Arc::new(Mutex::new(Vec::new()));
        let mut waiters = Vec::new();
        for i in 0..2 {
            let (bb, order) = (Arc::clone(&b), Arc::clone(&order));
            waiters.push(tokio::spawn(async move {
                let g = bb.acquire(policy(15, 2, 32)).await?;
                order.lock().unwrap().push(i);
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                drop(g);
                Ok::<_, AppError>(())
            }));
            let want = i + 1;
            until(|| b.tenant_line.len() == want).await;
        }

        let start = tokio::time::Instant::now();
        let err = b
            .acquire(policy(15, 2, 32))
            .await
            .expect_err("the queue is full");
        assert_eq!(
            start.elapsed(),
            std::time::Duration::ZERO,
            "overflow does not wait"
        );
        assert!(message(&err).contains("this repository"));

        drop(held);
        for w in waiters {
            w.await.unwrap().expect("queued waiter admitted");
        }
        assert_eq!(*order.lock().unwrap(), vec![0, 1], "FIFO admission");
        assert_eq!(b.tenant_line.len(), 0);
        assert_eq!(b.tenant.available_permits(), 1);
    }

    /// The #6221 reproduction: six concurrent uploads to one repository with the
    /// production caps (4 per repository, 8 global) all succeed, and no more
    /// than four ever decode at once.
    #[tokio::test(start_paused = true)]
    async fn six_concurrent_uploads_to_one_repository_all_succeed_6221() {
        let b = Budget::new(8, 4);
        let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peak = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tasks: Vec<_> = (0..6)
            .map(|_| {
                let (b, in_flight, peak) =
                    (Arc::clone(&b), Arc::clone(&in_flight), Arc::clone(&peak));
                tokio::spawn(async move {
                    use std::sync::atomic::Ordering::SeqCst;
                    let _g = b
                        .acquire(policy(
                            15,
                            DEFAULT_MAX_QUEUED_INGEST_EXTRACTIONS_PER_TENANT,
                            DEFAULT_MAX_QUEUED_INGEST_EXTRACTIONS,
                        ))
                        .await?;
                    let now = in_flight.fetch_add(1, SeqCst) + 1;
                    peak.fetch_max(now, SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    in_flight.fetch_sub(1, SeqCst);
                    Ok::<_, AppError>(())
                })
            })
            .collect();
        for t in tasks {
            t.await.unwrap().expect("every upload is admitted");
        }
        assert_eq!(peak.load(std::sync::atomic::Ordering::SeqCst), 4);
        assert_eq!(b.tenant.available_permits(), 4);
        assert_eq!(b.global.available_permits(), 8);
    }

    /// A wait on the GLOBAL ceiling shares the one deadline, and its shed
    /// drops the tenant permit already taken.
    #[tokio::test(start_paused = true)]
    async fn global_wait_timeout_releases_the_tenant_permit_6221() {
        let b = Budget::new(1, 4);
        let _held = b.acquire(policy(15, 8, 32)).await.expect("first is free");

        let start = tokio::time::Instant::now();
        let err = b.acquire(policy(15, 8, 32)).await.expect_err("global full");
        assert_eq!(start.elapsed(), std::time::Duration::from_secs(15));
        assert_eq!(message(&err), message(&global_ingest_busy_err()));
        assert_eq!(
            b.tenant.available_permits(),
            3,
            "only the holder's permit is out"
        );
        assert_eq!(b.global_line.len(), 0);

        // A full GLOBAL queue also fast-fails.
        let err = b
            .acquire(policy(15, 8, 0))
            .await
            .expect_err("no global queue");
        assert_eq!(message(&err), message(&global_ingest_busy_err()));
        assert_eq!(b.tenant.available_permits(), 3);
    }

    /// `INGEST_EXTRACTION_WAIT_SECS=0` (or a zero queue) is the old fast-fail.
    #[tokio::test(start_paused = true)]
    async fn zero_wait_or_zero_queue_is_fast_fail_6221() {
        let b = Budget::new(8, 1);
        let _held = b.acquire(policy(15, 8, 32)).await.expect("first is free");
        let start = tokio::time::Instant::now();
        b.acquire(policy(0, 8, 32)).await.expect_err("zero wait");
        b.acquire(policy(15, 0, 32)).await.expect_err("zero queue");
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);
        assert_eq!(b.tenant_line.len(), 0);
    }

    /// A waiter whose request is dropped (client disconnect) leaves the line.
    #[tokio::test(start_paused = true)]
    async fn cancelled_waiter_leaves_the_line_6221() {
        let b = Budget::new(8, 1);
        let held = b.acquire(policy(15, 1, 32)).await.expect("first is free");
        let bb = Arc::clone(&b);
        let waiter = tokio::spawn(async move { bb.acquire(policy(15, 1, 32)).await });
        until(|| b.tenant_line.len() == 1).await;
        waiter.abort();
        let _ = waiter.await;
        assert_eq!(b.tenant_line.len(), 0, "cancellation frees the place");
        drop(held);
        let _g = b.acquire(policy(15, 1, 32)).await.expect("slot free again");
    }

    #[test]
    fn ingest_wait_policy_env_overrides_6221() {
        let keys = [
            INGEST_EXTRACTION_WAIT_SECS_ENV,
            MAX_QUEUED_INGEST_EXTRACTIONS_PER_TENANT_ENV,
            MAX_QUEUED_INGEST_EXTRACTIONS_ENV,
        ];
        let saved: Vec<_> = keys.iter().map(|k| std::env::var(k).ok()).collect();

        for k in keys {
            std::env::remove_var(k);
        }
        let p = IngestWaitPolicy::from_env();
        assert_eq!(p.wait.as_secs(), DEFAULT_INGEST_EXTRACTION_WAIT_SECS);
        assert_eq!(
            p.max_tenant_waiters,
            DEFAULT_MAX_QUEUED_INGEST_EXTRACTIONS_PER_TENANT
        );
        assert_eq!(p.max_global_waiters, DEFAULT_MAX_QUEUED_INGEST_EXTRACTIONS);

        // Zero is honoured (switches the wait/queue off) ...
        for k in keys {
            std::env::set_var(k, "0");
        }
        let p = IngestWaitPolicy::from_env();
        assert_eq!(p.wait, std::time::Duration::ZERO);
        assert_eq!((p.max_tenant_waiters, p.max_global_waiters), (0, 0));

        // ... blank / non-numeric fall back, and the wait is clamped.
        std::env::set_var(INGEST_EXTRACTION_WAIT_SECS_ENV, "100000");
        std::env::set_var(MAX_QUEUED_INGEST_EXTRACTIONS_PER_TENANT_ENV, " ");
        std::env::set_var(MAX_QUEUED_INGEST_EXTRACTIONS_ENV, "lots");
        let p = IngestWaitPolicy::from_env();
        assert_eq!(p.wait.as_secs(), MAX_INGEST_EXTRACTION_WAIT_SECS);
        assert_eq!(
            p.max_tenant_waiters,
            DEFAULT_MAX_QUEUED_INGEST_EXTRACTIONS_PER_TENANT
        );
        assert_eq!(p.max_global_waiters, DEFAULT_MAX_QUEUED_INGEST_EXTRACTIONS);

        // ... and the queue caps are clamped too.
        std::env::set_var(MAX_QUEUED_INGEST_EXTRACTIONS_PER_TENANT_ENV, "100000");
        std::env::set_var(MAX_QUEUED_INGEST_EXTRACTIONS_ENV, "18446744073709551615");
        let p = IngestWaitPolicy::from_env();
        assert_eq!(
            p.max_tenant_waiters,
            MAX_QUEUED_INGEST_EXTRACTIONS_PER_TENANT_LIMIT
        );
        assert_eq!(p.max_global_waiters, MAX_QUEUED_INGEST_EXTRACTIONS_LIMIT);

        for (k, v) in keys.iter().zip(saved) {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }

    // -----------------------------------------------------------------------
    // #6230: the inline (synchronous-decode) callers wait too
    // -----------------------------------------------------------------------

    /// The inline seam no longer sheds a request whose repository bucket is
    /// full: it queues, and its decode runs once a permit frees. With the
    /// fast-fail `with_ingest_extraction` the request never queued and got
    /// the 503 while the permits were still held.
    #[tokio::test]
    async fn waiting_inline_decode_is_admitted_when_a_permit_frees_6230() {
        let tenant = TenantKey::Repo(uuid::Uuid::new_v4());
        let ran = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let r = Arc::clone(&ran);
        let (out, queued) = test_support::run_queued_behind_full_tenant(tenant, async move {
            with_ingest_extraction_waiting(|| {
                r.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                "decoded"
            })
            .await
        })
        .await;
        assert!(queued, "the inline decode must wait for a permit");
        assert_eq!(out.expect("admitted once a permit frees"), "decoded");
        assert_eq!(ran.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Fairness with the async seam restored: an inline decode that arrives
    /// while an async upload already waits for the same repository is admitted
    /// after it (FIFO) instead of shedding at once.
    #[tokio::test]
    async fn inline_decode_queues_behind_an_async_waiter_6230() {
        let tenant = TenantKey::Repo(uuid::Uuid::new_v4());
        let mut held = test_support::hold_full_tenant_bucket(&tenant);
        let order = Arc::new(Mutex::new(Vec::new()));
        let o = Arc::clone(&order);
        let async_upload = tokio::spawn(run_with_tenant_scope(tenant.clone(), async move {
            with_ingest_extraction_async(|| async { o.lock().unwrap().push("async") }).await
        }));
        until_queued(&tenant, 1).await;
        let o = Arc::clone(&order);
        let inline = tokio::spawn(run_with_tenant_scope(tenant.clone(), async move {
            with_ingest_extraction_waiting(|| o.lock().unwrap().push("inline")).await
        }));
        until_queued(&tenant, 2).await;
        // Free ONE permit: it goes to the async upload, the first in line;
        // the inline decode is admitted when the async upload releases it.
        drop(held.pop());
        async_upload.await.unwrap().expect("async upload admitted");
        inline
            .await
            .unwrap()
            .expect("inline decode admitted, not shed");
        drop(held);
        assert_eq!(*order.lock().unwrap(), vec!["async", "inline"]);
        assert_eq!(queued_ingest_extractions_for(&tenant), 0);
    }

    /// A shed inline request never runs its decode, and gets the same 503.
    #[tokio::test]
    async fn waiting_inline_decode_shed_skips_the_decode_6230() {
        let tenant = TenantKey::Repo(uuid::Uuid::new_v4());
        let _held = test_support::hold_full_tenant_bucket(&tenant);
        let err = run_with_tenant_scope(tenant, async {
            test_support::with_ingest_wait(
                std::time::Duration::from_millis(50),
                with_ingest_extraction_waiting::<()>(|| {
                    panic!("decode must not run when the request is shed")
                }),
            )
            .await
        })
        .await
        .expect_err("no permit freed within the wait");
        assert_eq!(message(&err), message(&tenant_ingest_busy_err()));
    }

    async fn until_queued(tenant: &TenantKey, n: usize) {
        for _ in 0..20_000 {
            if queued_ingest_extractions_for(tenant) >= n {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        panic!("never saw {n} queued");
    }
}
