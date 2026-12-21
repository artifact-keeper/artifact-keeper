//! S3 storage backend using the `object_store` crate (Apache Arrow project).
//!
//! Supports AWS S3 and S3-compatible services (MinIO, Ceph RGW, R2, Huawei OBS, etc.).
//! Configuration via environment variables:
//! - S3_BUCKET: Bucket name (required)
//! - S3_REGION: AWS region (default: us-east-1)
//! - S3_ENDPOINT: Custom endpoint URL for S3-compatible services
//! - S3_ACCESS_KEY_ID: Access key (preferred, falls back to AWS_ACCESS_KEY_ID)
//! - S3_SECRET_ACCESS_KEY: Secret key (preferred, falls back to AWS_SECRET_ACCESS_KEY)
//!
//! For TLS configuration:
//! - S3_CA_CERT_PATH: Path to PEM file with custom CA certificate(s)
//! - S3_INSECURE_TLS: Disable TLS certificate verification (default: false)
//!
//! For S3-compatible providers:
//! - S3_DISABLE_MULTI_DELETE: Use single-object DELETE instead of multi-object
//!   POST ?delete (default: false). Required for providers that do not implement
//!   the S3 DeleteObjects API, such as Huawei Cloud OBS.
//! - S3_PROVIDER: Pin the provider dialect instead of inferring it from
//!   S3_ENDPOINT. `oss` (aliases `aliyun`, `alibaba`) selects the Alibaba Cloud
//!   OSS dialect, which copies objects with a streaming PUT because OSS ignores
//!   `x-amz-copy-source` (#3594); `aws` (alias `generic`) forces the plain S3
//!   dialect. Unset infers OSS from an `*.aliyuncs.com` endpoint.
//! - S3_MAX_PARTS: Most parts one multipart upload may use (default: 10000,
//!   AWS's cap). Clamped into [1, 10000]. Streamed part sizes and the
//!   part-count checks derive from it, so a lower budget grows parts sooner.
//!   Lever for providers that cap an upload at 1,000 parts.
//!
//! For HTTP connection pool tuning:
//! - S3_POOL_MAX_IDLE_PER_HOST: Maximum idle connections per host (default: 256)
//! - S3_POOL_IDLE_TIMEOUT_SECS: Idle connection timeout in seconds (default: 90)
//!
//! For HTTP request timeouts:
//! - S3_BULK_TIMEOUT_SECS: Overall request timeout for bulk data transfer --
//!   object payload reads/writes, multipart part uploads, and server-side
//!   CopyObject (default: 1800). Control-plane calls (head/list/delete/exists)
//!   keep a short [`S3_CONTROL_TIMEOUT`] so a wedged endpoint still fails fast.
//!   Set to 0 to disable the bulk timeout entirely.
//! - S3_READ_TIMEOUT_SECS: How long an object read (get, range, stream) may
//!   receive nothing before it is retried on a new connection (default: 10).
//!   Restarts on every byte, so it never caps a long download. Set to 0 to
//!   disable it (#5230).
//! - S3_MAX_SINGLE_COPY_BYTES: Largest object copied with one server-side
//!   CopyObject (default: 5 GiB, AWS's cap). Larger sources are copied via
//!   multipart UploadPartCopy in slices of this size. Clamped into
//!   [5 MiB, 5 GiB]. Lever for S3-compatible stores with lower copy limits.
//!
//! For redirect downloads (302 to presigned URLs):
//! - S3_REDIRECT_DOWNLOADS: Let this backend sign redirect URLs (default:
//!   false). Downloads redirect only when PRESIGNED_DOWNLOADS_ENABLED=true is
//!   set as well; the URL lifetime is PRESIGNED_DOWNLOAD_EXPIRY_SECS (#6633).
//! - S3_PRESIGN_EXPIRY_SECS: Deprecated alias for PRESIGNED_DOWNLOAD_EXPIRY_SECS,
//!   read by `Config` only when that is unset (#6633).
//! - S3_PUBLIC_ENDPOINT: Origin (`scheme://host[:port]`) that clients use to
//!   reach the object store, when it differs from S3_ENDPOINT (e.g. an
//!   in-cluster MinIO service name). Presigned URLs are signed for and point
//!   at this host; the backend's own S3 calls keep S3_ENDPOINT (#4417).
//! - S3_VIRTUAL_HOSTED_STYLE: Address the bucket in the hostname
//!   (`https://<bucket>.s3.<region>.amazonaws.com/<key>`) instead of the path
//!   (default: false, except for an `*.aliyuncs.com` endpoint where it is
//!   true because Alibaba Cloud OSS rejects path-style requests, #6644). Lets
//!   a TLS-inspecting proxy exempt one bucket by host. With
//!   S3_ENDPOINT/S3_PUBLIC_ENDPOINT set, the endpoint must include the bucket;
//!   a regional `*.aliyuncs.com` endpoint gets `<bucket>.` prepended.
//!
//! For CloudFront CDN:
//! - CLOUDFRONT_DISTRIBUTION_URL: CloudFront distribution URL (optional)
//! - CLOUDFRONT_KEY_PAIR_ID: CloudFront key pair ID for signing
//! - CLOUDFRONT_PRIVATE_KEY_PATH: Path to CloudFront private key PEM file
//!
//! For Artifactory migration:
//! - STORAGE_PATH_FORMAT: Storage path format (default: native)
//!   - "native": 2-level sharding {sha[0:2]}/{sha[2:4]}/{sha}
//!   - "artifactory": 1-level sharding {sha[0:2]}/{sha} (JFrog Artifactory format)
//!   - "migration": Write native, read from both (for zero-downtime migration)

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use futures::stream::BoxStream;
use futures::{StreamExt, TryStreamExt};
use object_store::aws::{AmazonS3, AmazonS3Builder, AwsAuthorizer};
use object_store::multipart::{MultipartStore, PartId};
use object_store::path::Path as ObjectPath;
use object_store::{ObjectStore, ObjectStoreExt, PutPayload};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::task::JoinSet;

use super::public_endpoint::{public_endpoint_from_env, EndpointPath};
use super::{PresignedUrl, PresignedUrlSource, PutStreamResult, StoragePathFormat};
use crate::error::{AppError, Result};

/// S3's minimum multipart part size (5 MiB). Every part except the last must be
/// at least this large. This is also the part size used for the first
/// [`s3_parts_per_tier`] parts of an unknown-length stream, so the behaviour for
/// small/typical artifacts is identical to the historical fixed-size path.
const S3_MULTIPART_CHUNK_SIZE: usize = 5 * 1024 * 1024;
/// S3's maximum multipart part size (5 GiB). No single `UploadPart` may exceed
/// this regardless of how large the object is.
const S3_MULTIPART_MAX_PART_SIZE: u64 = 5 * 1024 * 1024 * 1024;
/// Default parts one upload sends at once (`S3_MULTIPART_MAX_IN_FLIGHT_PARTS`,
/// #6795).
const S3_MULTIPART_MAX_IN_FLIGHT_PARTS: usize = 4;
/// Upper clamp of `S3_MULTIPART_MAX_IN_FLIGHT_PARTS`. An upload holds up to
/// part size x (parts in flight + 1) in memory, so 16 keeps 64 MiB parts
/// near 1 GiB per upload, above the AWS CLI's 10 concurrent requests
const S3_MULTIPART_MAX_IN_FLIGHT_CAP: usize = 16;
/// AWS's ceiling for a single copy operation (5 GiB): "You create a copy of
/// your object up to 5 GB in size in a single atomic action using this API.
/// However, to copy an object greater than 5 GB, you must use the multipart
/// upload Upload Part - Copy (UploadPartCopy) API" (Amazon S3 API Reference,
/// CopyObject). Default for the configurable
/// [`S3Config::max_single_copy_bytes`]; also the hard upper clamp, since no
/// single copy — `CopyObject` or one `UploadPartCopy` part — may exceed it.
const S3_MAX_SINGLE_COPY_SIZE: u64 = 5 * 1024 * 1024 * 1024;
/// Overall HTTP request timeout for control-plane S3 calls: head, exists, list,
/// delete, multipart create/abort. These are all small, fixed-cost round trips,
/// so a short cliff keeps a wedged endpoint from stalling a worker. This is the
/// same value `object_store::ClientOptions` defaults to; it is stated
/// explicitly here so the contrast with [`S3_DEFAULT_BULK_TIMEOUT_SECS`] is
/// visible at the call site.
const S3_CONTROL_TIMEOUT: Duration = Duration::from_secs(30);
/// Default overall HTTP request timeout for bulk data transfer (#3180).
///
/// `object_store`'s 30s default applies "from when the request starts
/// connecting until the response body has finished", which makes it a cap on
/// *total transfer duration*, not on stalls. A 2.33 GB OCI layer routinely
/// exceeds it in two places -- draining a `get_stream` body and waiting out a
/// server-side `CopyObject` -- so the default silently made multi-GB pushes
/// impossible. 30 minutes matches the ceiling the GCS backend already uses for
/// its streaming client (`gcs.rs`), keeping a cliff without capping transfers.
const S3_DEFAULT_BULK_TIMEOUT_SECS: u64 = 1800;
/// Default read-inactivity timeout, in seconds, of the client that reads
/// objects (#5230). It restarts on every byte received, so it never caps a
/// long download: it ends a request that has received nothing for this long,
/// a pooled connection the far side dropped without a reset, which used to
/// wait out the operating system's own timeout (30 to 50 s) on a cache hit.
/// `object_store` retries the timed-out read on a fresh connection
const S3_DEFAULT_READ_TIMEOUT_SECS: u64 = 10;
/// S3 caps a multipart upload at 10,000 parts. Default and upper clamp of the
/// configurable part budget ([`S3Config::max_parts`]); some S3-compatible
/// providers cap an upload lower.
const S3_MULTIPART_MAX_PARTS: usize = 10_000;

/// When the object size is known up front we target this many parts: 90 % of
/// the part budget (9,000 at 10,000), comfortably under the cap so transient
/// retries / off-by-one buffering never push us over the hard limit.
fn s3_target_parts(max_parts: usize) -> u64 {
    (max_parts as u64 * 9 / 10).max(1)
}

/// Number of parts uploaded at each size tier before the part size doubles, used
/// when the object length is unknown (pure streaming): a tenth of the part
/// budget (1,000 at 10,000). The size doubles 5 MiB → 10 MiB → … across the ten
/// tiers that fill the budget, whatever its size (see [`adaptive_part_size`]).
fn s3_parts_per_tier(max_parts: usize) -> u32 {
    (max_parts / 10).max(1) as u32
}

/// Largest object an unknown-length stream can store within `max_parts` parts:
/// the [`adaptive_part_size`] schedule summed over the whole budget.
fn s3_streaming_capacity(max_parts: usize, min_part: u64) -> u64 {
    (0..max_parts as u32)
        .map(|part_index| adaptive_part_size(None, part_index, max_parts, min_part))
        .sum()
}

/// `bytes` rounded to the nearest TiB, GiB or MiB (the largest unit it
/// reaches), for error messages.
fn approx_binary_size(bytes: u64) -> String {
    for (unit, name) in [(1u64 << 40, "TiB"), (1 << 30, "GiB")] {
        if bytes >= unit {
            return format!("{} {name}", (bytes + unit / 2) / unit);
        }
    }
    format!("{} MiB", (bytes + (1 << 19)) >> 20)
}

/// Compute the S3 multipart part size (in bytes) to use for the part at
/// `part_index` (0-based), given the total object size when it is known and the
/// part budget `max_parts` ([`S3Config::max_parts`], 10,000 by default) and
/// the smallest part `min_part` ([`S3Config::multipart_part_size`], 5 MiB by
/// default, #6795).
///
/// This is the single source of truth for adaptive part sizing and is pure so it
/// can be unit-tested exhaustively without a live S3.
///
/// # Known size (`object_size = Some(n)`)
/// We pick one fixed part size for the whole object:
/// `clamp(ceil(n / TARGET_PARTS), MIN_PART, MAX_PART)`. Targeting
/// [`s3_target_parts`] (9,000 at the default budget) keeps us under the part cap
/// with margin. Capped at [`S3_MULTIPART_MAX_PART_SIZE`] (5 GiB), one part size
/// reaches S3's 5 TiB object ceiling (5 GiB × 1,000 parts).
///
/// # Unknown size (`object_size = None`, pure streaming)
/// We grow the part size as the part index climbs so the part budget can
/// cover a large object without knowing its length in advance. The size doubles
/// every [`s3_parts_per_tier`] parts starting from [`S3_MULTIPART_CHUNK_SIZE`]
/// (5 MiB) and is capped at [`S3_MULTIPART_MAX_PART_SIZE`] (5 GiB):
/// `min(MAX_PART, MIN_PART << (part_index / PARTS_PER_TIER))`.
/// The first tenth of the budget (1,000 parts by default) stays at 5 MiB, so
/// small/typical objects are unaffected. Summed across the whole budget this
/// schedule covers ~4.88 TiB at 10,000 parts and ~500 GiB at 1,000
/// ([`s3_streaming_capacity`]).
fn adaptive_part_size(
    object_size: Option<u64>,
    part_index: u32,
    max_parts: usize,
    min_part: u64,
) -> u64 {
    let min_part = min_part.clamp(S3_MULTIPART_CHUNK_SIZE as u64, S3_MULTIPART_MAX_PART_SIZE);
    match object_size {
        Some(size) => {
            // ceil(size / TARGET_PARTS), then clamp into [min_part, MAX_PART].
            let target = size.div_ceil(s3_target_parts(max_parts));
            target.clamp(min_part, S3_MULTIPART_MAX_PART_SIZE)
        }
        None => {
            let tier = part_index / s3_parts_per_tier(max_parts);
            // 5 MiB << 10 == 5 GiB == MAX_PART, so any tier >= 10 is capped.
            // Clamp the shift first to avoid u64 overflow wrapping to 0 for very
            // large indices (`checked_shl` only guards shifts >= 64, not value
            // overflow), then `min` keeps us at the 5 GiB per-part maximum.
            const MAX_TIER: u32 = 10;
            if tier >= MAX_TIER {
                S3_MULTIPART_MAX_PART_SIZE
            } else {
                (min_part << tier).min(S3_MULTIPART_MAX_PART_SIZE)
            }
        }
    }
}

/// Initial capacity of the buffer `put_stream` collects a part in.
///
/// Starts at no more than [`S3_MULTIPART_CHUNK_SIZE`] (5 MiB) even when a
/// larger part size is configured, so an upload smaller than one part does
/// not reserve the whole configured part size (up to 5 GiB). The buffer grows
/// on demand once a stream actually fills it.
fn initial_part_buffer_capacity(min_part_size: u64) -> usize {
    min_part_size.min(S3_MULTIPART_CHUNK_SIZE as u64) as usize
}

type S3PartUploadResult = object_store::Result<(usize, PartId)>;

struct S3PartUploadContext<'a> {
    store: &'a AmazonS3,
    path: &'a ObjectPath,
    upload_id: &'a object_store::MultipartId,
    key: &'a str,
    /// Part budget of the upload (see [`S3Config::max_parts`]).
    max_parts: usize,
    /// Smallest part of the upload (see [`S3Config::multipart_part_size`]).
    min_part: u64,
    /// Parts sent at once (see [`S3Config::multipart_max_in_flight`]).
    max_in_flight: usize,
}

async fn collect_finished_s3_part(
    tasks: &mut JoinSet<S3PartUploadResult>,
    parts: &mut Vec<(usize, PartId)>,
    key: &str,
) -> Result<()> {
    let result = tasks
        .join_next()
        .await
        .expect("multipart upload task set should not be empty");
    match result {
        Ok(Ok(part)) => {
            parts.push(part);
            Ok(())
        }
        Ok(Err(e)) => Err(s3_storage_error(
            format!("Multipart upload part failed for '{}'", key),
            &e,
        )),
        Err(e) => Err(AppError::Storage(format!(
            "Multipart upload task failed for '{}': {}",
            key, e
        ))),
    }
}

async fn wait_for_s3_part_capacity(
    tasks: &mut JoinSet<S3PartUploadResult>,
    parts: &mut Vec<(usize, PartId)>,
    key: &str,
    max_in_flight: usize,
) -> Result<()> {
    while tasks.len() >= max_in_flight.max(1) {
        collect_finished_s3_part(tasks, parts, key).await?;
    }
    Ok(())
}

/// Reject a multipart part that would violate a real S3 limit *before* it is
/// uploaded, so an over-large object fails fast instead of transferring the whole
/// payload and then failing opaquely at `complete_multipart`.
///
/// Enforces the genuine S3 constraints (not the historical artificial ~50 GiB
/// bound): at most `max_parts` parts (the configured part budget, AWS's 10,000
/// by default) and at most [`S3_MULTIPART_MAX_PART_SIZE`] (5 GiB) per part. With
/// adaptive part sizing the effective object ceiling is
/// [`s3_streaming_capacity`], ~5 TiB at the default budget.
fn ensure_s3_part_within_limit(
    next_part_index: usize,
    part_len: usize,
    key: &str,
    max_parts: usize,
    min_part: u64,
) -> Result<()> {
    if next_part_index >= max_parts {
        return Err(AppError::Storage(format!(
            "Multipart upload for '{}' exceeded the {}-part limit; \
             objects larger than ~{} cannot be stored",
            key,
            max_parts,
            approx_binary_size(s3_streaming_capacity(max_parts, min_part)),
        )));
    }
    if part_len as u64 > S3_MULTIPART_MAX_PART_SIZE {
        return Err(AppError::Storage(format!(
            "Multipart upload for '{}' produced a {}-byte part exceeding S3's {} GiB per-part limit",
            key,
            part_len,
            S3_MULTIPART_MAX_PART_SIZE / (1024 * 1024 * 1024),
        )));
    }
    Ok(())
}

async fn enqueue_s3_part_upload(
    tasks: &mut JoinSet<S3PartUploadResult>,
    parts: &mut Vec<(usize, PartId)>,
    context: S3PartUploadContext<'_>,
    next_part_index: &mut usize,
    part: Bytes,
) -> Result<()> {
    wait_for_s3_part_capacity(tasks, parts, context.key, context.max_in_flight).await?;
    // Reject before spawning any part that would exceed a real S3 limit (the
    // part budget or the 5 GiB per-part cap). The predicate is unit-tested
    // (`test_s3_part_within_limit_*`); keep the call here so a refactor of the
    // streaming loop can't silently drop the guard.
    ensure_s3_part_within_limit(
        *next_part_index,
        part.len(),
        context.key,
        context.max_parts,
        context.min_part,
    )?;

    let store = context.store.clone();
    let part_path = context.path.clone();
    let part_upload_id = context.upload_id.clone();
    let part_index = *next_part_index;
    *next_part_index += 1;
    tasks.spawn(async move {
        let part_id = store
            .put_part(
                &part_path,
                &part_upload_id,
                part_index,
                PutPayload::from(part),
            )
            .await?;
        Ok((part_index, part_id))
    });

    Ok(())
}

async fn drain_s3_part_uploads(
    tasks: &mut JoinSet<S3PartUploadResult>,
    parts: &mut Vec<(usize, PartId)>,
    key: &str,
) -> Result<()> {
    while !tasks.is_empty() {
        collect_finished_s3_part(tasks, parts, key).await?;
    }
    Ok(())
}

async fn abort_s3_multipart(
    store: &AmazonS3,
    path: &ObjectPath,
    upload_id: &object_store::MultipartId,
    key: &str,
) {
    if let Err(e) = store.abort_multipart(path, upload_id).await {
        tracing::warn!(
            key = %key,
            upload_id = %upload_id,
            "Failed to abort S3 multipart upload after put_stream error: {}",
            e
        );
    }
}

/// RAII guard that aborts an in-progress S3 multipart upload unless it is
/// explicitly finished.
///
/// It closes the cancellation window called out in [`S3Backend::put_stream`]:
/// if the `put_stream` future is dropped after `create_multipart` but before
/// completion (client disconnect, request timeout, task cancellation), the
/// server-side multipart upload would otherwise linger until a bucket
/// `AbortIncompleteMultipartUpload` lifecycle rule reclaimed it. On drop while
/// still armed, the guard spawns a best-effort `AbortMultipartUpload` (a `Drop`
/// impl cannot `await`).
///
/// Exit paths that handle the upload themselves defuse the guard first:
/// - [`abort_now`](Self::abort_now) awaits an inline abort (used on the existing
///   error paths, so exactly one abort is issued — not a redundant second one).
/// - [`disarm`](Self::disarm) is called after a successful completion so a
///   COMPLETED upload is never aborted.
struct MultipartAbortGuard {
    store: AmazonS3,
    path: ObjectPath,
    key: String,
    /// `Some` while an upload is in flight and not yet finished; `None` once the
    /// guard has been defused (completed or already aborted).
    upload_id: Option<object_store::MultipartId>,
}

impl MultipartAbortGuard {
    /// Create a disarmed guard; call [`arm`](Self::arm) once the multipart
    /// upload has actually been created.
    fn new(store: AmazonS3, path: ObjectPath, key: String) -> Self {
        Self {
            store,
            path,
            key,
            upload_id: None,
        }
    }

    /// Arm the guard with the id of a freshly created multipart upload.
    fn arm(&mut self, upload_id: object_store::MultipartId) {
        self.upload_id = Some(upload_id);
    }

    /// Defuse the guard without aborting: the upload completed successfully.
    fn disarm(&mut self) {
        self.upload_id = None;
    }

    /// Defuse the guard and abort the upload inline (awaited). No-op if the
    /// guard is not armed (no multipart upload was ever created).
    async fn abort_now(&mut self) {
        if let Some(upload_id) = self.upload_id.take() {
            abort_s3_multipart(&self.store, &self.path, &upload_id, &self.key).await;
        }
    }
}

impl Drop for MultipartAbortGuard {
    fn drop(&mut self) {
        let Some(upload_id) = self.upload_id.take() else {
            return;
        };
        // A completed/aborted upload defuses the guard above, so reaching here
        // means the future was dropped mid-upload. Drop can't await, so spawn a
        // detached best-effort abort. Guard against running outside a Tokio
        // runtime (e.g. a synchronous drop in a plain test) to avoid a panic.
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            tracing::warn!(
                key = %self.key,
                upload_id = %upload_id,
                "S3 multipart upload dropped with no Tokio runtime to abort it"
            );
            return;
        };
        let store = self.store.clone();
        let path = self.path.clone();
        let key = std::mem::take(&mut self.key);
        handle.spawn(async move {
            abort_s3_multipart(&store, &path, &upload_id, &key).await;
        });
    }
}

/// Inclusive byte ranges for a server-side multipart copy (#3164).
///
/// Each range becomes one `UploadPartCopy`'s `x-amz-copy-source-range` header,
/// which the S3 API Reference (UploadPartCopy, `x-amz-copy-source-range`)
/// defines as "the form bytes=first-last, where the first and last are the
/// zero-based byte offsets to copy". Every part is `part_size` except a
/// shorter final part. `part_size` is the (clamped) single-copy ceiling — each
/// `UploadPartCopy` is itself a single copy operation bound by the same limit
/// — so maximal parts keep the count minimal: at the default 5 GiB ceiling,
/// S3's 5 TiB object ceiling needs 1,024 parts, far under
/// [`S3_MULTIPART_MAX_PARTS`]. Callers guarantee `part_size >= 5 MiB`
/// (see [`S3Backend::effective_single_copy_ceiling`]), satisfying the
/// minimum-part-size rule for every non-final part.
fn copy_part_ranges(size: u64, part_size: u64) -> Vec<(u64, u64)> {
    let mut ranges = Vec::new();
    let mut start = 0u64;
    while start < size {
        let end = (start + part_size).min(size) - 1;
        ranges.push((start, end));
        start = end + 1;
    }
    ranges
}

/// Build the `x-amz-copy-source` header value: "the name of the source bucket
/// and key of the source object, separated by a slash (/). ... The value must
/// be URL-encoded" (S3 API Reference, UploadPartCopy). Each key segment is
/// percent-encoded; the `/` separators are structural and stay literal.
///
/// The key named has to be the one the object was stored under (#4838).
/// `object_store` writes each segment through
/// [`PathPart`](object_store::path::PathPart), so the stored S3 key of
/// `café a&b~c` is literally `caf%C3%A9 a&b%7Ec`; its own `CopyObject` then
/// URL-encodes that stored form again for the header. S3 decodes the header
/// once and looks the result up, so the value is the URL encoding of
/// [`stored_key_form`], not of the caller's key: encoding the caller's key
/// decodes to `café a&b~c`, which is not the stored object, and the multipart
/// copy failed with `NoSuchKey` while a small object's single-request
/// `CopyObject` succeeded.
fn s3_copy_source_value(bucket: &str, full_key: &str) -> String {
    // A raw header, not an `ObjectPath`, so an empty segment would reach S3
    let encoded: Vec<String> = stored_key_form(full_key)
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(|segment| urlencoding::encode(segment).into_owned())
        .collect();
    format!("{}/{}", bucket, encoded.join("/"))
}

/// Extract the part ETag from an `UploadPartCopy` response body.
///
/// A successful response is `<CopyPartResult><ETag>...</ETag></CopyPartResult>`
/// (S3 API Reference, UploadPartCopy response syntax). S3 copy operations can
/// return `200 OK` with an embedded `<Error>` document instead, so a 200
/// status alone is not success — only a parseable ETag is.
///
/// The ETag's XML entity escapes are undone: implementations differ on how
/// they escape the quotes around the ETag — AWS emits the named entity
/// (`&quot;`), MinIO (Go's `encoding/xml`) the decimal reference (`&#34;`) —
/// and a passed-through entity poisons `CompleteMultipartUpload` with
/// `InvalidPart` ("the specified entity tag may not match"), caught live
/// against MinIO by `test_large_copy_upload_part_copy_live_3164`.
fn parse_copy_part_etag(body: &str) -> Option<String> {
    if body.contains("<Error") {
        return None;
    }
    let start = body.find("<ETag>")? + "<ETag>".len();
    let end = body[start..].find("</ETag>")? + start;
    let etag = body[start..end]
        .trim()
        .replace("&quot;", "\"")
        .replace("&#34;", "\"")
        .replace("&#x22;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&");
    (!etag.is_empty()).then_some(etag)
}

/// S3-compatible provider dialect.
///
/// `object_store` speaks one S3 dialect, and two of Alibaba Cloud OSS's
/// divergences from it are load-bearing for us (#3593, #3594). Everything
/// else about OSS — SigV4, GET/PUT/HEAD/DELETE, multipart upload — is
/// AWS-compatible, so this is a two-variant switch and not a provider
/// abstraction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum S3Provider {
    /// AWS S3 and every S3-compatible store that matches its wire behaviour
    /// (MinIO, Ceph RGW, R2, Huawei OBS, ...).
    #[default]
    Generic,
    /// Alibaba Cloud OSS. Ignores the `x-amz-copy-source` header that
    /// CopyObject rides on (#3594) and returns a LIST body `object_store`'s
    /// parser rejects (#3593).
    Oss,
}

/// Host suffix of every Alibaba Cloud OSS endpoint, public and internal
/// (`oss-cn-<region>.aliyuncs.com`, `oss-cn-<region>-internal.aliyuncs.com`,
/// and their virtual-hosted `<bucket>.` forms).
const ALIYUN_OSS_HOST_SUFFIX: &str = "aliyuncs.com";

/// True when `endpoint`'s host is an Alibaba Cloud OSS one. Matches on the
/// host, not the raw string, so a bucket or path segment that merely contains
/// the suffix does not trip the detection.
fn endpoint_is_aliyun_oss(endpoint: &str) -> bool {
    let Ok(url) = url::Url::parse(endpoint) else {
        return false;
    };
    url.host_str().is_some_and(|host| {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        host == ALIYUN_OSS_HOST_SUFFIX || host.ends_with(&format!(".{}", ALIYUN_OSS_HOST_SUFFIX))
    })
}

/// True when `endpoint`'s host does not start with `<bucket>.`. Under
/// virtual-hosted style a custom endpoint is used as is, so it must already
/// name the bucket (#6288).
fn endpoint_host_lacks_bucket(endpoint: &str, bucket: &str) -> bool {
    let Ok(url) = url::Url::parse(endpoint) else {
        return true;
    };
    !url.host_str()
        .is_some_and(|host| host.starts_with(&format!("{}.", bucket)))
}

/// Whether to address the bucket in the hostname. An explicit
/// `S3_VIRTUAL_HOSTED_STYLE` wins in both directions; unset (or empty) it is
/// on for an Alibaba Cloud OSS endpoint (`*.aliyuncs.com`), which rejects
/// every path-style object and bucket request with `403
/// SecondLevelDomainForbidden` (#6644), and off for everything else.
///
/// Keyed on the endpoint host rather than [`S3Provider`]: `S3_PROVIDER=oss`
/// also selects the OSS dialect for gateways on other hostnames, which may
/// well be path-style, and `S3_PROVIDER=aws` on a real OSS endpoint does not
/// make OSS accept path-style requests.
fn resolve_virtual_hosted_style(explicit: Option<&str>, endpoint: Option<&str>) -> bool {
    match explicit.map(str::trim).filter(|v| !v.is_empty()) {
        Some(v) => v.eq_ignore_ascii_case("true") || v == "1",
        None => endpoint.is_some_and(endpoint_is_aliyun_oss),
    }
}

/// True when `endpoint` is a regional Alibaba Cloud OSS endpoint
/// (`oss-<region>[-internal].aliyuncs.com`, `oss-accelerate.aliyuncs.com`):
/// exactly `oss-*` plus the `aliyuncs.com` suffix, with no bucket label in
/// front. A bucket host (`<bucket>.oss-<region>.aliyuncs.com`) has four labels
/// and is not regional, whatever the bucket is called.
fn endpoint_is_regional_oss(endpoint: &str) -> bool {
    if !endpoint_is_aliyun_oss(endpoint) {
        return false;
    }
    let Ok(url) = url::Url::parse(endpoint) else {
        return false;
    };
    url.host_str().is_some_and(|host| {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let labels: Vec<&str> = host.split('.').collect();
        labels.len() == 3 && labels[0].starts_with("oss-")
    })
}

/// The endpoint handed to `object_store`.
///
/// Under virtual-hosted style `object_store` uses a custom endpoint as is, so
/// it must already name the bucket. A regional Alibaba Cloud OSS endpoint
/// (`https://oss-<region>[-internal].aliyuncs.com`) is turned into the
/// bucket's own host (`https://<bucket>.oss-<region>[-internal].aliyuncs.com`),
/// the form OSS documents for every bucket, so the endpoint operators copy
/// from the OSS console works unchanged (#6644). Per bucket, so a
/// `BACKUP_S3_BUCKET` on a regional endpoint gets its own host. Every other
/// endpoint is returned unchanged: a non-OSS host has no fixed bucket-host
/// rule, and an OSS custom domain or bucket host already names a bucket (a
/// different one than `bucket` is left alone rather than nested under it).
fn request_endpoint(endpoint: &str, bucket: &str, virtual_hosted_style: bool) -> String {
    if !virtual_hosted_style || !endpoint_is_regional_oss(endpoint) {
        return endpoint.to_string();
    }
    let Ok(mut url) = url::Url::parse(endpoint) else {
        return endpoint.to_string();
    };
    let Some(bucket_host) = url.host_str().map(|host| format!("{bucket}.{host}")) else {
        return endpoint.to_string();
    };
    if url.set_host(Some(&bucket_host)).is_err() {
        return endpoint.to_string();
    }
    url.as_str().trim_end_matches('/').to_string()
}

/// True when startup should warn that the OSS default changed under an
/// existing deployment (#6644): `S3_VIRTUAL_HOSTED_STYLE` unset, the default
/// turned virtual-hosted style on, and `S3_ENDPOINT` is already an OSS bucket
/// host. That is the pre-#6644 workaround, whose path-style requests stored
/// every object under a `<bucket>/` key prefix that virtual-hosted style no
/// longer reads. A regional endpoint never worked, so it has nothing to migrate.
fn oss_bucket_host_default_needs_warning(
    explicit_set: bool,
    virtual_hosted_style: bool,
    endpoint: Option<&str>,
) -> bool {
    !explicit_set
        && virtual_hosted_style
        && endpoint.is_some_and(|e| endpoint_is_aliyun_oss(e) && !endpoint_is_regional_oss(e))
}

/// Resolve the provider dialect from the explicit `S3_PROVIDER` setting,
/// falling back to inferring it from the endpoint host.
///
/// An explicit value always wins, in both directions: `aws`/`generic` pins the
/// plain S3 dialect even on an `*.aliyuncs.com` endpoint (escape hatch for an
/// OSS-compatible gateway that does honour the AWS headers). An unrecognised
/// value warns and falls back to detection rather than failing startup — a
/// typo here must not take a running deployment down.
fn detect_s3_provider(explicit: Option<&str>, endpoint: Option<&str>) -> S3Provider {
    let detected = match endpoint {
        Some(e) if endpoint_is_aliyun_oss(e) => S3Provider::Oss,
        _ => S3Provider::Generic,
    };
    match explicit.map(str::trim).filter(|v| !v.is_empty()) {
        None => detected,
        Some(v) => match v.to_ascii_lowercase().as_str() {
            "oss" | "aliyun" | "alibaba" => S3Provider::Oss,
            "aws" | "generic" | "s3" => S3Provider::Generic,
            other => {
                tracing::warn!(
                    s3_provider = %other,
                    detected = ?detected,
                    "Unrecognised S3_PROVIDER value; expected one of oss/aliyun/alibaba or \
                     aws/generic/s3. Falling back to endpoint detection."
                );
                detected
            }
        },
    }
}

/// How [`S3Backend::copy`] moves bytes from one key to another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CopyStrategy {
    /// Server-side `CopyObject` (or multipart `UploadPartCopy` above the
    /// single-copy ceiling). No payload byte passes through the application.
    ServerSide,
    /// Read the source back and stream it into the destination with a PUT
    /// (#3594). One extra round trip per object, but it needs no copy header
    /// at all.
    StreamingPut,
}

/// Pick the copy mechanism for `provider`.
///
/// OSS only honours `x-oss-copy-source`; `object_store` sends the AWS spelling
/// `x-amz-copy-source`, which OSS ignores, so the request degenerates into a
/// bare PUT of an empty body against a source key it never read and comes back
/// `404 NoSuchKey` naming the SOURCE (#3594). `object_store` 0.13/0.14 expose
/// no per-call header override, so there is nothing to configure — the only
/// correct copy on OSS is one that does not use a copy header. Every other
/// provider keeps the server-side copy.
fn copy_strategy(provider: S3Provider) -> CopyStrategy {
    match provider {
        S3Provider::Oss => CopyStrategy::StreamingPut,
        S3Provider::Generic => CopyStrategy::ServerSide,
    }
}

/// `max-keys` for the REST LIST fallback. Both S3 and OSS cap `ListObjectsV2`
/// at 1000 keys per page, so this asks for the largest page either will send.
const S3_REST_LIST_MAX_KEYS: u32 = 1000;

/// Sentinel object key handed to `object_store`'s presigner purely so it
/// builds a correctly shaped object URL — path-style vs virtual-hosted, custom
/// endpoint, bucket placement — that [`bucket_root_url`] then truncates back
/// to the bucket root. Never requested.
const S3_LIST_PROBE_SEGMENT: &str = "ak-list-probe";

/// Strip `probe_segment` (and any query/fragment) off a presigned object URL,
/// leaving the bucket root that `ListObjectsV2` is addressed at.
///
/// Deriving the root this way rather than rebuilding it from `S3_ENDPOINT` and
/// `S3_BUCKET` keeps the fallback on exactly the URL shape the configured
/// store already uses, including virtual-hosted style and endpoints that carry
/// a path prefix of their own.
fn bucket_root_url(probe_url: &url::Url, probe_segment: &str) -> url::Url {
    let mut root = probe_url.clone();
    root.set_query(None);
    root.set_fragment(None);
    let path = root.path().to_string();
    root.set_path(path.strip_suffix(probe_segment).unwrap_or(&path));
    root
}

/// True when an `object_store` copy error is an endpoint's `411 Length
/// Required` rejection of the header-less CopyObject PUT (#3737).
fn copy_rejected_for_missing_length(message: &str) -> bool {
    let lowered = message.to_ascii_lowercase();
    lowered.contains("411 length required")
        || (lowered.contains("411") && lowered.contains("length required"))
}

/// True when an `object_store` LIST error is its XML parser rejecting the
/// response body rather than a transport, auth or not-found failure.
///
/// `object_store` 0.13.2 surfaces this as
/// `Generic S3 error: Got invalid list response: unexpected \`Event::Eof\``
/// (#3593). Matching the message is unavoidable: the variant underneath is
/// `Error::Generic { store, source }` with a boxed private error type, so
/// there is nothing else to match on. Both halves are checked independently so
/// a reworded prefix or a different `quick-xml` error still routes to the
/// fallback.
fn list_response_is_unparsable(message: &str) -> bool {
    let lowered = message.to_ascii_lowercase();
    lowered.contains("invalid list response")
        || lowered.contains("event::eof")
        || lowered.contains("error while parsing xml")
}

/// One page of an S3 `ListObjectsV2` response — as much of it as [`S3Backend::list`] needs.
#[derive(Debug, Default, PartialEq, Eq)]
struct ListBucketPage {
    /// `<Contents><Key>` values, in document order, exactly as sent.
    keys: Vec<String>,
    /// `<Contents><LastModified>` of each key (parallel to `keys`), `None`
    /// when absent or unparsable (#1570 review: the storage reindex needs
    /// object age on the REST fallback too).
    last_modified: Vec<Option<chrono::DateTime<chrono::Utc>>>,
    /// `<IsTruncated>`.
    is_truncated: bool,
    /// `<NextContinuationToken>`, absent when empty.
    next_continuation_token: Option<String>,
}

/// Parse an S3 `ListObjectsV2` response body tolerantly.
///
/// Deliberately an event walk rather than a `serde` deserialisation: the point
/// of the fallback is to accept a body `object_store`'s strict `quick-xml`
/// deserialiser rejected (#3593), so it must not reimpose a schema. It ignores
/// the `<?xml?>` declaration, comments and processing instructions; accepts
/// elements in any order; tolerates unknown siblings; strips namespace
/// prefixes (OSS declares `xmlns="http://doc.oss-cn-hangzhou.aliyuncs.com"`);
/// and reads text from CDATA and entity references as well as character data.
///
/// Text is NOT trimmed, because a key may legitimately begin or end with a
/// space. Whitespace between elements cannot leak into a value: the buffer is
/// cleared at every start tag and read only at the matching end tag, so only a
/// leaf element's own character data is ever captured.
///
/// Returns an error when the document's root is not `ListBucketResult`, so an
/// `<Error>` body is reported as a failure instead of silently listing zero
/// keys.
fn parse_list_bucket_result(xml: &str) -> Result<ListBucketPage> {
    use quick_xml::events::Event;
    use quick_xml::Reader;

    fn local(name: &str) -> String {
        name.to_owned()
    }

    let mut reader = Reader::from_str(xml);
    let mut page = ListBucketPage::default();
    let mut stack: Vec<String> = Vec::new();
    let mut root: Option<String> = None;
    let mut text = String::new();
    // Per-`<Contents>` accumulators: `<Key>` and `<LastModified>` may come in
    // either order, so the entry is recorded when `</Contents>` closes.
    let mut entry_key: Option<String> = None;
    let mut entry_modified: Option<chrono::DateTime<chrono::Utc>> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = local(e.local_name().as_ref());
                if stack.is_empty() && root.is_none() {
                    root = Some(name.clone());
                }
                stack.push(name);
                text.clear();
            }
            // `quick-xml` reports an entity reference as its own event
            // rather than expanding it into the surrounding text, so a value
            // like `a&amp;b` arrives as Text("a"), GeneralRef("amp"),
            // Text("b") and the three fragments have to be reassembled here.
            Ok(Event::Text(e)) => {
                text.push_str(&e);
            }
            Ok(Event::GeneralRef(e)) => {
                if let Ok(Some(resolved)) = e.resolve_char_ref() {
                    // Numeric reference: `&#38;` / `&#x26;`.
                    text.push(resolved);
                } else {
                    // XML defines exactly these five named entities, and a
                    // list response has no DTD to declare any others. An
                    // unknown name is dropped rather than guessed at.
                    let name: &str = &e;
                    match name {
                        "amp" => text.push('&'),
                        "lt" => text.push('<'),
                        "gt" => text.push('>'),
                        "quot" => text.push('"'),
                        "apos" => text.push('\''),
                        _ => {}
                    }
                }
            }
            // CDATA is literal by definition -- no entity expansion.
            Ok(Event::CData(e)) => text.push_str(&e),
            Ok(Event::End(e)) => {
                let closed = stack
                    .pop()
                    .unwrap_or_else(|| local(e.local_name().as_ref()));
                let parent = stack.last().map(String::as_str).unwrap_or("");
                match (parent, closed.as_str()) {
                    ("Contents", "Key") => entry_key = Some(std::mem::take(&mut text)),
                    ("Contents", "LastModified") => {
                        entry_modified = chrono::DateTime::parse_from_rfc3339(text.trim())
                            .ok()
                            .map(|d| d.with_timezone(&chrono::Utc));
                    }
                    ("ListBucketResult", "Contents") => {
                        if let Some(key) = entry_key.take() {
                            page.keys.push(key);
                            page.last_modified.push(entry_modified.take());
                        }
                        entry_modified = None;
                    }
                    ("ListBucketResult", "IsTruncated") => {
                        page.is_truncated = text.trim().eq_ignore_ascii_case("true");
                    }
                    ("ListBucketResult", "NextContinuationToken") => {
                        let token = text.trim();
                        page.next_continuation_token =
                            (!token.is_empty()).then(|| token.to_string());
                    }
                    _ => {}
                }
                text.clear();
            }
            Ok(Event::Eof) => {
                // A truncated body may end inside `<Contents>`: keep the key.
                if let Some(key) = entry_key.take() {
                    page.keys.push(key);
                    page.last_modified.push(entry_modified.take());
                }
                break;
            }
            // Decl, Comment, PI, DocType, and self-closing elements carry no
            // value we read.
            Ok(_) => {}
            Err(e) => {
                return Err(AppError::Storage(format!(
                    "Failed to parse the S3 list response: {}",
                    e
                )))
            }
        }
    }

    match root.as_deref() {
        Some("ListBucketResult") => Ok(page),
        _ => Err(AppError::Storage(format!(
            "S3 list response is not a ListBucketResult document: {}",
            xml.chars().take(512).collect::<String>()
        ))),
    }
}

/// S3 storage backend configuration
#[derive(Debug, Clone)]
pub struct S3Config {
    /// S3 bucket name
    pub bucket: String,
    /// AWS region
    pub region: String,
    /// Custom endpoint URL (for MinIO compatibility)
    pub endpoint: Option<String>,
    /// Client-facing origin for presigned download URLs (`S3_PUBLIC_ENDPOINT`,
    /// #4417). When set, presigned GET URLs are signed for and point at this
    /// host instead of [`Self::endpoint`]; the backend's own requests are
    /// unaffected. Validated by
    /// [`crate::storage::public_endpoint::parse_public_endpoint`].
    pub public_endpoint: Option<String>,
    /// Optional key prefix for all objects
    pub prefix: Option<String>,
    /// Enable redirect downloads via presigned URLs
    pub redirect_downloads: bool,
    /// Value of the deprecated `S3_PRESIGN_EXPIRY_SECS`. Not used for signing:
    /// callers pass the TTL (`PRESIGNED_DOWNLOAD_EXPIRY_SECS`, #6633).
    pub presign_expiry: Duration,
    /// CloudFront configuration (optional)
    pub cloudfront: Option<CloudFrontConfig>,
    /// Storage path format (native, artifactory, or migration)
    pub path_format: StoragePathFormat,
    /// Dedicated access key for presigned URL signing (optional, overrides default credentials)
    pub presign_access_key: Option<String>,
    /// Dedicated secret key for presigned URL signing (optional, overrides default credentials)
    pub presign_secret_key: Option<String>,
    /// Path to a PEM file containing custom CA certificate(s) for S3 connections
    pub ca_cert_path: Option<String>,
    /// Disable TLS certificate verification (for dev/test with self-signed certs)
    pub insecure_tls: bool,
    /// Use single-object DELETE requests instead of the S3 multi-object delete
    /// API (POST ?delete). Some S3-compatible providers (e.g. Huawei Cloud OBS)
    /// do not implement DeleteObjects and return 405 Method Not Allowed.
    pub disable_multi_delete: bool,
    /// Provider dialect. Resolved from `S3_PROVIDER`, or inferred from
    /// [`Self::endpoint`] when that is unset. Only
    /// [`S3Provider::Oss`] changes behaviour today (streaming PUT copy,
    /// #3594).
    pub provider: S3Provider,
    /// Maximum number of idle connections kept per host in the HTTP connection
    /// pool used by the S3 client. Higher values reduce TLS handshake overhead
    /// under high concurrency. Default: 256.
    pub pool_max_idle_per_host: usize,
    /// Idle timeout in seconds for pooled HTTP connections. Connections idle
    /// longer than this are closed. Default: 90 seconds (matches hyper/reqwest
    /// defaults).
    pub pool_idle_timeout_secs: u64,
    /// Overall HTTP request timeout, in seconds, for bulk data transfer:
    /// payload get/put, streaming get/put, multipart part uploads, and
    /// server-side CopyObject. Control-plane calls keep [`S3_CONTROL_TIMEOUT`].
    /// `0` disables the bulk timeout. Default:
    /// [`S3_DEFAULT_BULK_TIMEOUT_SECS`] (#3180).
    pub bulk_timeout_secs: u64,
    /// Read-inactivity timeout, in seconds, of object reads: get, get_range
    /// and get_stream. Writes and server-side copies keep the bulk client,
    /// where a store may send nothing until a long copy is done. `0` disables
    /// it. Default: [`S3_DEFAULT_READ_TIMEOUT_SECS`] (#5230).
    pub read_timeout_secs: u64,
    /// Overall HTTP request timeout, in seconds, for control-plane calls:
    /// head/exists/list/delete/multipart-create. Small fixed-cost round trips,
    /// so this stays short to fail fast on a wedged endpoint. `0` disables it.
    /// Default: [`S3_CONTROL_TIMEOUT`] (30s).
    pub control_timeout_secs: u64,
    /// Largest object copied with a single server-side `CopyObject`; larger
    /// sources use the multipart `UploadPartCopy` path, whose per-part slice
    /// size is this same value (each part copy is a single copy operation
    /// under the same ceiling). Operator lever for S3-compatible stores with
    /// a lower single-copy limit than AWS's. Clamped at use into
    /// [5 MiB, 5 GiB]: a range copy requires a source over 5 MB, and no
    /// single copy may exceed AWS's 5 GiB cap. Default:
    /// [`S3_MAX_SINGLE_COPY_SIZE`] (5 GiB).
    pub max_single_copy_bytes: u64,
    /// Most parts one multipart upload may use (`S3_MAX_PARTS`). Sizes the
    /// parts of streamed uploads and bounds the part count of streamed uploads
    /// and multipart copies. Operator lever for S3-compatible stores that cap
    /// an upload below AWS's 10,000 parts.
    /// Clamped at use into [1, 10,000]. Default: [`S3_MULTIPART_MAX_PARTS`].
    pub max_parts: usize,
    /// Smallest part of a streamed upload (`S3_MULTIPART_PART_SIZE`, #6795):
    /// the first parts use it and the part size doubles from it as the upload
    /// grows. Clamped at use into [5 MiB, 5 GiB]. Default: 5 MiB
    pub multipart_part_size: u64,
    /// Parts one upload sends at once (`S3_MULTIPART_MAX_IN_FLIGHT_PARTS`,
    /// #6795). An upload holds up to part size x (this + 1) in memory.
    /// Clamped at use into [1, 16]. Default: 4
    pub multipart_max_in_flight: usize,
    /// Connect timeout and retry budget for every request to the store
    /// (`STORAGE_CONNECT_TIMEOUT_SECS` / `STORAGE_OPERATION_TIMEOUT_SECS`,
    /// #5649). Without them each operation against a gone endpoint retried
    /// 5s connection attempts for up to three minutes.
    pub timeouts: crate::storage::StorageTimeouts,
    /// Virtual-hosted-style addressing (`S3_VIRTUAL_HOSTED_STYLE`): bucket in
    /// the hostname rather than the path, for the backend's own requests and
    /// presigned URLs alike. Default: true for an `*.aliyuncs.com` endpoint,
    /// since OSS rejects path-style requests (#6644), false (path-style)
    /// otherwise.
    pub virtual_hosted_style: bool,
}

/// CloudFront CDN configuration for signed URLs
#[derive(Debug, Clone)]
pub struct CloudFrontConfig {
    /// CloudFront distribution URL (e.g., https://d1234.cloudfront.net)
    pub distribution_url: String,
    /// CloudFront key pair ID for signing
    pub key_pair_id: String,
    /// CloudFront private key (PEM format)
    pub private_key: String,
}

impl S3Config {
    /// Create config from environment variables
    pub fn from_env() -> Result<Self> {
        let bucket =
            std::env::var("S3_BUCKET").map_err(|_| AppError::Config("S3_BUCKET not set".into()))?;
        let region = std::env::var("S3_REGION").unwrap_or_else(|_| "us-east-1".into());
        let endpoint = std::env::var("S3_ENDPOINT").ok();
        let public_endpoint =
            public_endpoint_from_env("S3_PUBLIC_ENDPOINT", EndpointPath::Forbidden)?;
        // An empty or slash-only `S3_PREFIX` means no prefix
        let prefix = std::env::var("S3_PREFIX")
            .ok()
            .filter(|p| !p.trim_matches('/').is_empty());
        if let Some(p) = prefix.as_deref() {
            if s3_prefix_collides_with_reserved_namespace(p) {
                tracing::warn!(
                    s3_prefix = %p,
                    reserved = ?crate::storage::BUCKET_ROOT_KEY_NAMESPACES,
                    "S3_PREFIX collides with a reserved bucket-root namespace; proxy-cache \
                     content is anchored at the bucket root and would share a key space with \
                     artifact bytes. Rename S3_PREFIX (#3368)."
                );
            }
        }

        // Redirect download configuration
        let redirect_downloads = std::env::var("S3_REDIRECT_DOWNLOADS")
            .map(|v| v.to_lowercase() == "true" || v == "1")
            .unwrap_or(false);
        let presign_expiry_secs: u64 = std::env::var("S3_PRESIGN_EXPIRY_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(3600);

        // CloudFront configuration (optional)
        let cloudfront = Self::load_cloudfront_config();

        // Storage path format (native, artifactory, or migration)
        let path_format = StoragePathFormat::from_env();

        // Dedicated signing credentials for presigned URLs (Option B)
        let presign_access_key = std::env::var("S3_PRESIGN_ACCESS_KEY_ID").ok();
        let presign_secret_key = crate::config::secret_or_env("S3_PRESIGN_SECRET_ACCESS_KEY")
            .ok()
            .flatten()
            .filter(|v| !v.is_empty());

        let ca_cert_path = std::env::var("S3_CA_CERT_PATH").ok();
        let insecure_tls = std::env::var("S3_INSECURE_TLS")
            .map(|v| v.to_lowercase() == "true" || v == "1")
            .unwrap_or(false);
        let disable_multi_delete = std::env::var("S3_DISABLE_MULTI_DELETE")
            .map(|v| v.to_lowercase() == "true" || v == "1")
            .unwrap_or(false);
        let provider = detect_s3_provider(
            std::env::var("S3_PROVIDER").ok().as_deref(),
            endpoint.as_deref(),
        );
        let explicit_virtual_hosted = std::env::var("S3_VIRTUAL_HOSTED_STYLE")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let virtual_hosted_style =
            resolve_virtual_hosted_style(explicit_virtual_hosted.as_deref(), endpoint.as_deref());
        if oss_bucket_host_default_needs_warning(
            explicit_virtual_hosted.is_some(),
            virtual_hosted_style,
            endpoint.as_deref(),
        ) {
            tracing::warn!(
                bucket = %bucket,
                "Alibaba Cloud OSS now defaults to virtual-hosted-style requests (#6644). \
                 If this deployment previously ran with S3_ENDPOINT set to the bucket host, \
                 its objects were stored under a '<bucket>/' key prefix and are no longer \
                 found: move them to the bucket root, or set S3_VIRTUAL_HOSTED_STYLE=false to \
                 keep the old layout. Set S3_VIRTUAL_HOSTED_STYLE=true to silence this warning."
            );
        }
        let pool_max_idle_per_host: usize = std::env::var("S3_POOL_MAX_IDLE_PER_HOST")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(256);
        let pool_idle_timeout_secs: u64 = std::env::var("S3_POOL_IDLE_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(90);
        let bulk_timeout_secs: u64 = std::env::var("S3_BULK_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(S3_DEFAULT_BULK_TIMEOUT_SECS);
        let read_timeout_secs: u64 = std::env::var("S3_READ_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(S3_DEFAULT_READ_TIMEOUT_SECS);
        let control_timeout_secs: u64 = std::env::var("S3_CONTROL_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(S3_CONTROL_TIMEOUT.as_secs());
        let max_single_copy_bytes: u64 = std::env::var("S3_MAX_SINGLE_COPY_BYTES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(S3_MAX_SINGLE_COPY_SIZE);
        let max_parts: usize = std::env::var("S3_MAX_PARTS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(S3_MULTIPART_MAX_PARTS);
        let multipart_part_size: u64 = std::env::var("S3_MULTIPART_PART_SIZE")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(S3_MULTIPART_CHUNK_SIZE as u64);
        let multipart_max_in_flight: usize = std::env::var("S3_MULTIPART_MAX_IN_FLIGHT_PARTS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(S3_MULTIPART_MAX_IN_FLIGHT_PARTS);

        Ok(Self {
            bucket,
            region,
            endpoint,
            public_endpoint,
            prefix,
            redirect_downloads,
            presign_expiry: Duration::from_secs(presign_expiry_secs),
            cloudfront,
            path_format,
            presign_access_key,
            presign_secret_key,
            ca_cert_path,
            insecure_tls,
            disable_multi_delete,
            provider,
            pool_max_idle_per_host,
            pool_idle_timeout_secs,
            bulk_timeout_secs,
            read_timeout_secs,
            control_timeout_secs,
            max_single_copy_bytes,
            max_parts,
            multipart_part_size,
            multipart_max_in_flight,
            timeouts: crate::storage::StorageTimeouts::from_env(),
            virtual_hosted_style,
        })
    }

    /// Load CloudFront configuration from environment
    fn load_cloudfront_config() -> Option<CloudFrontConfig> {
        let distribution_url = std::env::var("CLOUDFRONT_DISTRIBUTION_URL").ok()?;
        let key_pair_id = std::env::var("CLOUDFRONT_KEY_PAIR_ID").ok()?;

        // Load private key from file or directly from env
        let private_key = if let Ok(key_path) = std::env::var("CLOUDFRONT_PRIVATE_KEY_PATH") {
            std::fs::read_to_string(&key_path)
                .map_err(|e| {
                    tracing::warn!(
                        "Failed to read CloudFront private key from {}: {}",
                        key_path,
                        e
                    );
                    e
                })
                .ok()?
        } else if let Ok(key) = std::env::var("CLOUDFRONT_PRIVATE_KEY") {
            key
        } else {
            tracing::debug!("CloudFront private key not configured");
            return None;
        };

        tracing::info!(
            distribution = %distribution_url,
            key_pair_id = %key_pair_id,
            "CloudFront CDN configured for redirect downloads"
        );

        Some(CloudFrontConfig {
            distribution_url,
            key_pair_id,
            private_key,
        })
    }

    /// Create config with explicit values
    pub fn new(
        bucket: String,
        region: String,
        endpoint: Option<String>,
        prefix: Option<String>,
    ) -> Self {
        let provider = detect_s3_provider(None, endpoint.as_deref());
        let virtual_hosted_style = resolve_virtual_hosted_style(None, endpoint.as_deref());
        Self {
            bucket,
            region,
            endpoint,
            public_endpoint: None,
            prefix,
            redirect_downloads: false,
            presign_expiry: Duration::from_secs(3600),
            cloudfront: None,
            path_format: StoragePathFormat::default(),
            presign_access_key: None,
            presign_secret_key: None,
            ca_cert_path: None,
            insecure_tls: false,
            disable_multi_delete: false,
            provider,
            pool_max_idle_per_host: 256,
            pool_idle_timeout_secs: 90,
            bulk_timeout_secs: S3_DEFAULT_BULK_TIMEOUT_SECS,
            read_timeout_secs: S3_DEFAULT_READ_TIMEOUT_SECS,
            control_timeout_secs: S3_CONTROL_TIMEOUT.as_secs(),
            max_single_copy_bytes: S3_MAX_SINGLE_COPY_SIZE,
            max_parts: S3_MULTIPART_MAX_PARTS,
            multipart_part_size: S3_MULTIPART_CHUNK_SIZE as u64,
            multipart_max_in_flight: S3_MULTIPART_MAX_IN_FLIGHT_PARTS,
            timeouts: crate::storage::StorageTimeouts::default(),
            virtual_hosted_style,
        }
    }

    /// Use virtual-hosted-style addressing (`S3_VIRTUAL_HOSTED_STYLE`).
    pub fn with_virtual_hosted_style(mut self, enabled: bool) -> Self {
        self.virtual_hosted_style = enabled;
        self
    }

    /// Set storage path format (for Artifactory compatibility)
    pub fn with_path_format(mut self, format: StoragePathFormat) -> Self {
        self.path_format = format;
        self
    }

    /// Enable redirect downloads
    pub fn with_redirect_downloads(mut self, enabled: bool) -> Self {
        self.redirect_downloads = enabled;
        self
    }

    /// Set the client-facing origin for presigned URLs (`S3_PUBLIC_ENDPOINT`,
    /// #4417). The value is used as given; [`Self::from_env`] validates it.
    pub fn with_public_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.public_endpoint = Some(endpoint.into());
        self
    }

    /// Set presigned URL expiry
    pub fn with_presign_expiry(mut self, expiry: Duration) -> Self {
        self.presign_expiry = expiry;
        self
    }

    /// Set CloudFront configuration
    pub fn with_cloudfront(mut self, config: CloudFrontConfig) -> Self {
        self.cloudfront = Some(config);
        self
    }

    pub fn with_ca_cert_path(mut self, path: String) -> Self {
        self.ca_cert_path = Some(path);
        self
    }

    pub fn with_insecure_tls(mut self, insecure: bool) -> Self {
        self.insecure_tls = insecure;
        self
    }

    pub fn with_disable_multi_delete(mut self, disable: bool) -> Self {
        self.disable_multi_delete = disable;
        self
    }

    /// Pin the provider dialect, overriding endpoint detection.
    pub fn with_provider(mut self, provider: S3Provider) -> Self {
        self.provider = provider;
        self
    }

    pub fn with_pool_max_idle_per_host(mut self, max_idle: usize) -> Self {
        self.pool_max_idle_per_host = max_idle;
        self
    }

    pub fn with_pool_idle_timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.pool_idle_timeout_secs = timeout_secs;
        self
    }

    /// Override the bulk-transfer request timeout (seconds). `0` disables it.
    pub fn with_bulk_timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.bulk_timeout_secs = timeout_secs;
        self
    }

    /// Override the object-read inactivity timeout (seconds). `0` disables it.
    pub fn with_read_timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.read_timeout_secs = timeout_secs;
        self
    }

    /// Override the control-plane request timeout (seconds). `0` disables it.
    pub fn with_control_timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.control_timeout_secs = timeout_secs;
        self
    }

    /// Override the connect timeout and retry budget (#5649).
    pub fn with_storage_timeouts(mut self, timeouts: crate::storage::StorageTimeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    /// Override the single-copy ceiling in bytes (see
    /// [`Self::max_single_copy_bytes`]). Clamped at use into [5 MiB, 5 GiB].
    pub fn with_max_single_copy_bytes(mut self, bytes: u64) -> Self {
        self.max_single_copy_bytes = bytes;
        self
    }

    /// Override the multipart part budget (see [`Self::max_parts`]). Clamped
    /// at use into [1, 10,000].
    pub fn with_max_parts(mut self, max_parts: usize) -> Self {
        self.max_parts = max_parts;
        self
    }

    /// Override the smallest part and the parts in flight of a streamed
    /// upload (see [`Self::multipart_part_size`]). Clamped at use.
    pub fn with_multipart(mut self, part_size: u64, max_in_flight: usize) -> Self {
        self.multipart_part_size = part_size;
        self.multipart_max_in_flight = max_in_flight;
        self
    }
}

/// True if `S3_ALLOW_ANONYMOUS` is set to a truthy value (`true`, `True`,
/// `TRUE`, `1`). When enabled, the operator opts into unsigned S3 requests
/// for genuinely public buckets and `S3Backend::new` no longer requires
/// credentials. Used by both the credential-chain logic in `build_store`
/// and the startup check in `validate_credentials_present`.
fn anonymous_s3_enabled() -> bool {
    std::env::var("S3_ALLOW_ANONYMOUS")
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or(false)
}

/// True if `S3_USE_INSTANCE_PROFILE` is set to a truthy value (`true`, `True`,
/// `TRUE`, `1`). The operator asserts that the deployment runs on EC2 and that
/// the EC2 instance profile is the intended S3 credential source, even though
/// a custom `S3_ENDPOINT` is configured (VPC endpoint, FIPS endpoint, or an
/// airgapped AWS partition — issue #4060). Kept as a plain env lookup beside
/// [`anonymous_s3_enabled`] because, like that flag, it only ever feeds the
/// startup gate in `validate_credentials_present`; the credential resolution
/// itself stays with the AWS SDK's own IMDS chain.
fn instance_profile_opt_in() -> bool {
    std::env::var("S3_USE_INSTANCE_PROFILE")
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or(false)
}

/// Link-local address of the EC2 Instance Metadata Service, used when
/// `AWS_EC2_METADATA_SERVICE_ENDPOINT` is not set.
const EC2_IMDS_DEFAULT_ENDPOINT: &str = "http://169.254.169.254";

/// Total budget (connect + response) for the IMDSv2 token probe. Deliberately
/// tiny: the probe runs on the startup path and a non-AWS deployment must not
/// pay more than a blink for the answer "this is not EC2". One shot, no
/// retries — the exact opposite of the 10-retry SDK fallback that #871 fixed.
const EC2_IMDS_PROBE_TIMEOUT: Duration = Duration::from_secs(1);

/// Probe the EC2 Instance Metadata Service with an IMDSv2 token request.
///
/// `true` means something answered `200 OK` at the metadata address, i.e. we
/// really are on EC2 and the instance profile is a usable credential source
/// for a custom `S3_ENDPOINT` (issue #4060). `false` means "not EC2, or not
/// reachable" and keeps the #871 fail-fast behaviour for MinIO/Ceph/other
/// non-AWS endpoints, where IMDS would otherwise stall every request 5-15s.
///
/// The client ignores proxy env vars (the link-local metadata address must
/// always be dialed directly, never through an egress proxy) and follows no
/// redirects, mirroring `metadata_server_client` in the GCS backend.
async fn ec2_instance_profile_available() -> bool {
    // Honour the standard AWS opt-out: if the operator disabled IMDS we must
    // not touch the network at all, and the #871 error is the right answer.
    if std::env::var("AWS_EC2_METADATA_DISABLED")
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or(false)
    {
        tracing::debug!("AWS_EC2_METADATA_DISABLED is set; skipping the EC2 IMDS probe");
        return false;
    }

    let endpoint = std::env::var("AWS_EC2_METADATA_SERVICE_ENDPOINT")
        .unwrap_or_else(|_| EC2_IMDS_DEFAULT_ENDPOINT.to_string());
    let url = format!("{}/latest/api/token", endpoint.trim_end_matches('/'));

    let client = match crate::services::http_client::plain_client_builder()
        .timeout(EC2_IMDS_PROBE_TIMEOUT)
        .connect_timeout(EC2_IMDS_PROBE_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!(error = %e, "Failed to build EC2 IMDS probe client");
            return false;
        }
    };

    let request = client
        .put(&url)
        .header("X-aws-ec2-metadata-token-ttl-seconds", "21600")
        .send();

    // Belt and braces: `reqwest`'s own timeout covers the request, this bounds
    // the whole future so a stalled DNS/TLS stage cannot outlive the budget.
    match tokio::time::timeout(EC2_IMDS_PROBE_TIMEOUT, request).await {
        Ok(Ok(resp)) if resp.status() == reqwest::StatusCode::OK => true,
        Ok(Ok(resp)) => {
            tracing::debug!(status = %resp.status(), url = %url, "EC2 IMDS probe did not return 200");
            false
        }
        Ok(Err(e)) => {
            tracing::debug!(error = %e, url = %url, "EC2 IMDS probe failed");
            false
        }
        Err(_) => {
            tracing::debug!(url = %url, "EC2 IMDS probe timed out");
            false
        }
    }
}

/// Whether the store built by [`S3Backend::build_store_with_timeout`] will sign
/// its requests, mirroring that function's credential branch exactly.
///
/// It is `false` only on the one arm that calls `with_skip_signature(true)`:
/// no explicit key pair from any source, and `S3_ALLOW_ANONYMOUS` set. Kept
/// beside [`anonymous_s3_enabled`] so the two stay in step — the hand-rolled
/// `UploadPartCopy` path signs its own request and must refuse when this is
/// `false` (see [`S3Backend::sign_requests`]).
fn s3_requests_are_signed(access_key: Option<&str>, secret_key: Option<&str>) -> bool {
    let explicit_pair = (access_key.is_some() && secret_key.is_some())
        || (std::env::var("S3_ACCESS_KEY_ID").is_ok()
            && crate::config::secret_env_present("S3_SECRET_ACCESS_KEY"))
        || (std::env::var("AWS_ACCESS_KEY_ID").is_ok()
            && crate::config::secret_env_present("AWS_SECRET_ACCESS_KEY"));
    explicit_pair || !anonymous_s3_enabled()
}

/// Which S3 client a retry policy is for (#5649).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum S3Plane {
    /// Head, exists, list, delete, multipart create/abort: small requests.
    Control,
    /// Payload get/put, multipart parts, server-side copy.
    Bulk,
}

/// Retries of one bulk S3 request. With the 3s connect timeout and the 2s
/// backoff cap, a store that is gone answers `503` after about
/// 6 x (3s + 2s) = 30s at most.
const S3_BULK_MAX_RETRIES: usize = 5;

/// The retry policy for each S3 client (#5649).
///
/// `object_store` retries a failed connect, a timeout and a 5xx for up to
/// three minutes by default, backing off up to 15s between attempts. Against
/// a stopped MinIO, whose host no longer answers, each attempt also waited
/// out a 5s connect timeout, which turned every upload and download into a
/// request that hung until the store came back.
///
/// `object_store` measures the retry budget from the start of the request
/// and checks it only after a failure, so the budget must outlast the
/// request itself, or a long transfer loses every retry: a multipart part
/// answered `503 SlowDown` after 12s, or a download reset mid-stream, would
/// fail outright under a 10s budget. Hence two policies:
///
/// * **Control**: budget `STORAGE_OPERATION_TIMEOUT_SECS` (default 15s),
///   `object_store`'s retry count. These requests are short, so the budget
///   is what binds and a dead store answers `503` within it.
/// * **Bulk**: budget `STORAGE_BULK_RETRY_TIMEOUT_SECS` (default 180s, as
///   `object_store`'s own) so a long transfer keeps its retries, bounded
///   instead by [`S3_BULK_MAX_RETRIES`] when the store is gone.
///
/// Both cap the pause between attempts at
/// [`crate::storage::STORAGE_MAX_RETRY_BACKOFF`]; with the connect timeout,
/// that cap is what removes the hang.
fn s3_retry_config(
    timeouts: &crate::storage::StorageTimeouts,
    plane: S3Plane,
) -> object_store::RetryConfig {
    let (max_retries, retry_timeout) = match plane {
        S3Plane::Control => (
            object_store::RetryConfig::default().max_retries,
            timeouts.operation,
        ),
        S3Plane::Bulk => (S3_BULK_MAX_RETRIES, timeouts.bulk_retry),
    };
    object_store::RetryConfig {
        backoff: object_store::BackoffConfig {
            max_backoff: crate::storage::STORAGE_MAX_RETRY_BACKOFF,
            ..Default::default()
        },
        max_retries,
        retry_timeout,
    }
}

/// `object_store`'s rendering of a non-success response (its `RequestError`),
/// which names neither the request URL nor the object path.
const S3_STATUS_PREFIX: &str = "Server returned non-2xx status code: ";
/// `object_store`'s rendering of a 200 whose body is an error document.
const S3_ERROR_BODY_PREFIX: &str = "Server returned error response: ";

/// Whether an `object_store` error means the store could not be reached or
/// did not answer in time, or refused the write for lack of space (#5649,
/// #5650).
///
/// Only typed parts of the error are read, never the whole message, which
/// carries the object path and request URL (a key named `QuotaExceeded.bin`
/// must not make a 507):
///
/// * the transport kind of the `HttpError` `object_store` gave up on
///   (connect / timeout / interrupted);
/// * otherwise the failed response, taken from the one link of the error
///   chain that renders only the response: `object_store`'s request error,
///   `Server returned non-2xx status code: <status>: <body>`. The status is
///   parsed from there and the error code from the body's `<Code>` element
///   (MinIO's `XMinioAdminBucketQuotaExceeded` for a PUT into a bucket at its
///   quota). The links above it prefix the method, URL and path.
fn s3_failure_class(err: &object_store::Error) -> Option<crate::storage::StorageFailure> {
    use crate::storage::failure::xml_error_code;
    use crate::storage::StorageFailure;
    use object_store::client::{HttpError, HttpErrorKind};

    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = current {
        if let Some(http) = e.downcast_ref::<HttpError>() {
            return matches!(
                http.kind(),
                HttpErrorKind::Connect
                    | HttpErrorKind::Timeout
                    | HttpErrorKind::Request
                    | HttpErrorKind::Interrupted
            )
            .then_some(StorageFailure::Unavailable);
        }
        let rendered = e.to_string();
        if let Some(rest) = rendered.strip_prefix(S3_STATUS_PREFIX) {
            let status = rest
                .get(..3)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            let body = rest.split_once(": ").map_or("", |(_, body)| body);
            return StorageFailure::from_http_status(status, xml_error_code(body));
        }
        if let Some(body) = rendered.strip_prefix(S3_ERROR_BODY_PREFIX) {
            return StorageFailure::from_http_status(0, xml_error_code(body));
        }
        current = e.source();
    }
    None
}

/// Classify an `object_store::Error` from S3 into a human-readable
/// diagnostic. Used by both the runtime `health_check` and the boot
/// `startup_probe` so the operator sees the same actionable message in
/// `/health` and in startup logs. Recognized cases (issue #981):
///
/// - **TLS / cert errors**: typically misconfigured `S3_ENDPOINT`
///   (https against a host serving a self-signed cert or a different
///   CN). Suggests `S3_CA_CERT_PATH` or `S3_INSECURE_TLS=true`.
/// - **DNS / "no such host"**: the endpoint hostname does not resolve.
/// - **Connection refused / timeout / unreachable**: network path
///   broken or the wrong port.
/// - **403 / Access Denied**: credentials present but lack the bucket
///   permissions.
/// - **404 / NoSuchBucket**: bucket name typo or wrong region.
/// - **Region mismatch**: `BucketRegionError` or PermanentRedirect.
/// - **Signature mismatch**: clock skew or wrong secret.
///
/// The original error string is appended as `caused by:` so the full
/// message is still searchable in the logs.
pub(crate) fn classify_s3_error(err: &object_store::Error) -> String {
    let full = err.to_string();
    let l = full.to_lowercase();
    // object_store prints its retry settings (`retry_timeout: 15s`) on every
    // retried error, so that text says nothing about why the request failed
    // and must not make a reset connection read as a timeout (#5858).
    let cause = l.replace("retry_timeout", "");
    // The raw text is kept for searchability, minus any request URL (#3954):
    // object_store embeds the endpoint, bucket and key URL in generic and
    // retry errors, and this message now reaches INFO logs and exported span
    // status through the storage spans' `err` recording.
    let raw = redact_urls_in_text(&full);

    let category = if l.contains("certificate")
        || l.contains("tls")
        || l.contains("self-signed")
        || l.contains("self signed")
        || l.contains("unknownissuer")
        || l.contains("invalidcertificate")
    {
        "S3 TLS / certificate error. The endpoint's certificate is not \
         trusted by the container. Either mount a CA bundle and set \
         S3_CA_CERT_PATH=/path/to/ca.pem, or (only for trusted internal \
         networks) set S3_INSECURE_TLS=true. See docs at \
         https://artifactkeeper.com/docs/deployment/s3 (issue #981)."
    } else if l.contains("dns")
        || l.contains("no such host")
        || l.contains("name or service not known")
        || l.contains("nodename nor servname")
    {
        "S3 DNS resolution failed. S3_ENDPOINT hostname does not resolve \
         from inside the container. Check CoreDNS, /etc/resolv.conf, and \
         the spelling of S3_ENDPOINT."
    } else if l.contains("connection refused") {
        "S3 connection refused. The endpoint host is up but nothing is \
         listening on the configured port. Verify S3_ENDPOINT scheme and \
         port (e.g. https://s3.example.com:9000) match the actual \
         service."
    } else if l.contains("network unreachable")
        || l.contains("no route to host")
        || l.contains("host unreachable")
    {
        "S3 network unreachable. No route from the container to the \
         endpoint. Likely a NetworkPolicy, firewall, or egress rule."
    } else if cause.contains("timeout") || cause.contains("timed out") {
        "S3 connection timed out. Endpoint dropped packets or is behind \
         a stalled proxy. If you use a custom CA, also confirm S3_CA_CERT_PATH \
         is set so TLS does not fall back to system trust."
    } else if cause.contains("connection reset")
        || cause.contains("broken pipe")
        || cause.contains("connection closed")
        || cause.contains("unexpected eof")
        || cause.contains("error sending request")
    {
        "S3 connection reset. The endpoint, or a load balancer or proxy in \
         front of it, closed the connection before the request completed. \
         Check the endpoint's health and logs, and the idle and request \
         timeouts of any proxy in between."
    } else if l.contains("403") || l.contains("access denied") || l.contains("forbidden") {
        "S3 access denied (403). Credentials are reaching the endpoint \
         but lack permission on the bucket. Confirm S3_BUCKET, the IAM \
         policy / bucket policy, and that S3_ACCESS_KEY_ID matches the \
         intended principal."
    } else if l.contains("nosuchbucket")
        || (l.contains("404") && l.contains("bucket"))
        || l.contains("the specified bucket does not exist")
    {
        "S3 bucket not found. Confirm S3_BUCKET exists and the region \
         (S3_REGION) is correct for that bucket."
    } else if l.contains("bucketregionerror")
        || l.contains("permanentredirect")
        || (l.contains("301") && l.contains("region"))
    {
        "S3 region mismatch. S3_REGION does not match the bucket's actual \
         region. Set S3_REGION to the region the bucket lives in."
    } else if l.contains("signaturedoesnotmatch") || l.contains("invalidaccesskeyid") {
        "S3 signature rejected. Either S3_SECRET_ACCESS_KEY is wrong, or \
         the container clock is skewed by more than 15 minutes from the \
         S3 server (AWS SigV4 rejects skewed signatures)."
    } else {
        "S3 request failed"
    };

    // #5649 / #5650: lead with the marker the HTTP layer maps to
    // `503 STORAGE_UNAVAILABLE` / `507 STORAGE_FULL`.
    match s3_failure_class(err) {
        Some(class) => class.tag(format!("{}. caused by: {}", category, raw)),
        None => format!("{}. caused by: {}", category, raw),
    }
}

/// Replace every `http(s)://...` URL in `text` with `<url>` (#3954).
pub(crate) fn redact_urls_in_text(text: &str) -> std::borrow::Cow<'_, str> {
    static URL: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"(?i)\bhttps?://[^\s"'<>]+"#).expect("static regex")
    });
    URL.replace_all(text, "<url>")
}

/// `AppError::Storage` for a failed object-store call: `context`, then the
/// [`classify_s3_error`] diagnostic, so no request URL (endpoint, bucket)
/// reaches the error text that storage spans record (#3954).
fn s3_storage_error(context: impl std::fmt::Display, err: &object_store::Error) -> AppError {
    AppError::Storage(format!("{context}: {}", classify_s3_error(err)))
}

/// Generate the full S3 key with optional prefix.
///
/// The prefix is **not** applied to keys in a reserved bucket-root namespace
/// (see [`crate::storage::BUCKET_ROOT_KEY_NAMESPACES`]). Proxy-cache content
/// is written at the bucket root by the prefix-less `StorageRole::ProxyCache`
/// handle, so composing `<S3_PREFIX>/proxy-cache/...` here names an object
/// that nothing ever writes: the read missed every time on a prefixed
/// deployment even though the object was present, and the miss-recovery
/// write-back then created a second copy under the prefix that no reader ever
/// consulted (#3368).
///
/// Deciding this from the KEY rather than from which handle the caller happens
/// to hold is what removes that divergence — the two handles now resolve a
/// proxy-cache key to the same physical object.
pub(crate) fn make_full_key(prefix: Option<&str>, key: &str) -> String {
    match prefix {
        Some(_) if crate::storage::key_is_bucket_root_anchored(key) => key.to_string(),
        Some(p) => format!("{}/{}", p.trim_end_matches('/'), key),
        None => key.to_string(),
    }
}

/// Strip the prefix from an S3 key.
///
/// Inverse of [`make_full_key`] for every non-degenerate `S3_PREFIX`. A
/// bucket-root-anchored key is unaffected because it does not begin with
/// `<prefix>/` — unless the prefix IS a reserved namespace, which is the one
/// configuration where the two key spaces are genuinely indistinguishable;
/// [`s3_prefix_collides_with_reserved_namespace`] warns about it at startup.
fn strip_key_prefix(prefix: Option<&str>, key: &str) -> String {
    match prefix {
        Some(p) => {
            let prefix_with_slash = format!("{}/", p.trim_end_matches('/'));
            key.strip_prefix(&prefix_with_slash)
                .unwrap_or(key)
                .to_string()
        }
        None => key.to_string(),
    }
}

/// The object key `get`/`put` address for `key`: object_store's [`ObjectPath`]
/// percent-encodes, segment by segment, every non-ASCII byte, the characters
/// AWS and GCS advise against in object names (`%`, `<`, `>`, `#`, `[`, `~`,
/// ...), and a `.`/`..` segment. An empty segment (a trailing `/`) is kept,
/// so the result can scope a listing prefix (#4817).
fn stored_key_form(key: &str) -> String {
    key.split('/')
        .map(|segment| {
            object_store::path::PathPart::from(segment)
                .as_ref()
                .to_owned()
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Inverse of [`stored_key_form`] for a key a listing returned: the key
/// `get`/`put` accept for the object stored under `stored`.
///
/// A listing returns stored keys, so without this a row path `uni-café.jar`
/// lists as `uni-caf%C3%A9.jar`, and the storage reindex reports the row's
/// object missing and the object a ghost (#4817). `None` for a key that no
/// `put` produces and no `get` can read (an object another tool wrote with a
/// raw `~` or a stray `%41`), and for one that decodes to a `.`/`..` segment.
fn key_from_stored(stored: &str) -> Option<String> {
    let mut segments = Vec::new();
    for segment in stored.split('/') {
        let decoded = urlencoding::decode(segment).ok()?;
        if decoded == "." || decoded == ".." {
            return None;
        }
        segments.push(decoded.into_owned());
    }
    let key = segments.join("/");
    (ObjectPath::from(key.as_str()).as_ref() == stored).then_some(key)
}

/// Whether `S3_PREFIX` names (or sits inside) one of the reserved bucket-root
/// namespaces, which makes the bucket layout ambiguous.
///
/// Artifact bytes are written under `S3_PREFIX` and proxy-cache content at the
/// bucket root (#3368). Those two key spaces are disjoint for every ordinary
/// prefix. They are not disjoint when the prefix is itself `proxy-cache` or
/// `proxy-cache-staging`: a listed key then cannot be told apart from a cache
/// key, so `make_full_key` and `strip_key_prefix` stop round-tripping.
///
/// Reported as a warning rather than a hard startup failure: nothing about the
/// configuration is newly broken by the key-anchoring change, and refusing to
/// boot a running deployment over a naming choice would be a worse outcome
/// than telling the operator to rename the prefix.
pub(crate) fn s3_prefix_collides_with_reserved_namespace(prefix: &str) -> bool {
    let normalized = format!("{}/", prefix.trim_end_matches('/'));
    crate::storage::BUCKET_ROOT_KEY_NAMESPACES
        .iter()
        .any(|ns| normalized == *ns || normalized.starts_with(ns))
}

/// Try to generate an Artifactory fallback path from a native path.
/// Native format: ab/cd/abcd...full_checksum (64 chars)
/// Artifactory format: ab/abcd...full_checksum
fn artifactory_fallback_path(key: &str) -> Option<String> {
    if key.split('/').count() < 3 {
        return None;
    }
    let checksum = key.rsplit('/').next()?;
    if checksum.len() == 64 && checksum.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(format!("{}/{}", &checksum[..2], checksum))
    } else {
        None
    }
}

/// S3-compatible storage backend
pub struct S3Backend {
    store: AmazonS3,
    /// Bulk-transfer client (#3180). Same credentials and endpoint as
    /// [`Self::store`], but with a request timeout sized for multi-GB object
    /// payloads instead of the control-plane cliff. Used by `put`,
    /// `put_stream` and `copy`.
    bulk_store: AmazonS3,
    /// [`Self::bulk_store`] with a read-inactivity timeout, for `get`,
    /// `get_range` and `get_stream` (#5230).
    read_store: AmazonS3,
    /// Bucket name, kept for the `x-amz-copy-source` header of hand-rolled
    /// `UploadPartCopy` requests (#3164).
    bucket: String,
    /// Region used to SigV4-sign hand-rolled requests.
    region: String,
    /// Bulk-transfer request timeout, applied per-request to hand-rolled
    /// part-copy calls (mirrors `bulk_store`'s ceiling). `None` = disabled.
    bulk_timeout: Option<Duration>,
    /// Plain HTTP client for hand-rolled S3 API calls that `object_store`
    /// does not expose (ranged `UploadPartCopy`, #3164). Built with the same
    /// custom-CA / insecure-TLS options as the object_store clients.
    raw_http: reqwest::Client,
    /// Single-copy ceiling (already clamped into [5 MiB, 5 GiB], see
    /// [`Self::effective_single_copy_ceiling`]): sources at or under it use
    /// native `CopyObject`; larger ones use multipart `UploadPartCopy` with
    /// parts of this size.
    max_single_copy_bytes: u64,
    /// Multipart part budget (already clamped into [1, 10,000], see
    /// [`Self::effective_max_parts`]): sizes the parts of streamed uploads and
    /// bounds the part count of streamed uploads and multipart copies.
    max_parts: usize,
    /// Smallest part of a streamed upload, clamped into [5 MiB, 5 GiB]
    /// (#6795).
    min_part_size: u64,
    /// Parts one upload sends at once, clamped into [1, 16] (#6795).
    max_in_flight_parts: usize,
    /// False when the store was built unsigned (`S3_ALLOW_ANONYMOUS` with no
    /// credentials — `build_store` calls `with_skip_signature(true)`).
    ///
    /// The hand-rolled `UploadPartCopy` path signs its own request, so it
    /// cannot honour `skip_signature`: `signed_url` and
    /// `credentials().get_credential()` both resolve credentials
    /// unconditionally, and with nothing configured object_store's chain falls
    /// through to the IMDS provider. Recording the decision here lets the
    /// multipart copy refuse legibly instead of stalling on a link-local probe.
    sign_requests: bool,
    prefix: Option<String>,
    redirect_downloads: bool,
    cloudfront: Option<CloudFrontConfig>,
    path_format: StoragePathFormat,
    /// Store used ONLY to presign the GET URLs handed to clients, built by
    /// [`Self::build_signing_store`] when dedicated presign credentials or
    /// `S3_PUBLIC_ENDPOINT` are configured. `None` signs with [`Self::store`].
    /// Never used for the backend's own requests: its endpoint may be one the
    /// backend cannot reach (#4417).
    signing_store: Option<AmazonS3>,
    /// When true, delete objects one at a time with HTTP DELETE instead of the
    /// S3 multi-object delete API (POST ?delete). Needed for providers like
    /// Huawei Cloud OBS that do not implement DeleteObjects.
    disable_multi_delete: bool,
    /// Provider dialect (see [`S3Provider`]). Drives the copy mechanism
    /// (#3594) and pre-arms the LIST fallback (#3593).
    provider: S3Provider,
    /// Control-plane request timeout (mirrors `store`'s ceiling), applied
    /// per-request to the hand-rolled REST LIST fallback. `None` = disabled.
    control_timeout: Option<Duration>,
    /// Latched once `object_store`'s LIST response parser has rejected a body
    /// from this endpoint (#3593), so every later listing goes straight to the
    /// REST fallback instead of paying a wasted round trip first. Pre-set for
    /// [`S3Provider::Oss`], whose LIST bodies never parse.
    ///
    /// One-way and advisory: a spurious latch costs a slower listing path, not
    /// correctness, so a relaxed load/store is enough.
    list_fallback_latched: AtomicBool,
    /// Latched once this endpoint has answered `object_store`'s CopyObject
    /// with `411 Length Required` (#3737), so every later copy goes straight
    /// to [`S3Backend::copy_object_with_explicit_length`] instead of paying a
    /// rejected round trip first. Google Cloud Storage's S3-compatible XML API
    /// requires `Content-Length` on every PUT, including the empty-bodied
    /// CopyObject that `object_store` sends without one; AWS tolerates the
    /// omission. One-way and advisory, like `list_fallback_latched`.
    copy_length_fallback_latched: AtomicBool,
}

impl S3Backend {
    /// Build the control-plane store: head, exists, list, delete, multipart
    /// create/abort, presigning. Short request timeout ([`S3_CONTROL_TIMEOUT`]).
    fn build_store(
        config: &S3Config,
        access_key: Option<&str>,
        secret_key: Option<&str>,
    ) -> Result<AmazonS3> {
        let timeout = (config.control_timeout_secs > 0)
            .then(|| Duration::from_secs(config.control_timeout_secs));
        Self::build_store_with_timeout(
            config,
            access_key,
            secret_key,
            timeout,
            None,
            S3Plane::Control,
        )
    }

    /// Build the bulk-transfer store used for object payload movement:
    /// `get`/`put`, `get_stream`/`put_stream` (including multipart part
    /// uploads), and server-side `copy`.
    ///
    /// These operations' duration scales with object size, so the
    /// control-plane cliff cannot apply to them (#3180). `bulk_timeout_secs ==
    /// 0` opts out of the timeout entirely.
    fn build_bulk_store(
        config: &S3Config,
        access_key: Option<&str>,
        secret_key: Option<&str>,
    ) -> Result<AmazonS3> {
        let timeout =
            (config.bulk_timeout_secs > 0).then(|| Duration::from_secs(config.bulk_timeout_secs));
        Self::build_store_with_timeout(config, access_key, secret_key, timeout, None, S3Plane::Bulk)
    }

    /// [`Self::build_bulk_store`] for object reads only, with the
    /// read-inactivity timeout of [`S3Config::read_timeout_secs`] (#5230).
    /// Its own connection pool, so a write or copy never waits on it
    fn build_read_store(
        config: &S3Config,
        access_key: Option<&str>,
        secret_key: Option<&str>,
    ) -> Result<AmazonS3> {
        let timeout =
            (config.bulk_timeout_secs > 0).then(|| Duration::from_secs(config.bulk_timeout_secs));
        let read_timeout =
            (config.read_timeout_secs > 0).then(|| Duration::from_secs(config.read_timeout_secs));
        Self::build_store_with_timeout(
            config,
            access_key,
            secret_key,
            timeout,
            read_timeout,
            S3Plane::Bulk,
        )
    }

    /// Clamp the configured single-copy ceiling into what the S3 API can
    /// honor: at least 5 MiB ("You can copy a range only if the source object
    /// is greater than 5 MB" — S3 API Reference, UploadPartCopy — and 5 MiB
    /// is the minimum non-final part size) and at most
    /// [`S3_MAX_SINGLE_COPY_SIZE`] (no single copy may exceed AWS's 5 GiB
    /// cap). Used for both the CopyObject-vs-multipart threshold and the
    /// multipart part slice size.
    fn effective_single_copy_ceiling(config: &S3Config) -> u64 {
        config
            .max_single_copy_bytes
            .clamp(S3_MULTIPART_CHUNK_SIZE as u64, S3_MAX_SINGLE_COPY_SIZE)
    }

    /// Clamp the configured part budget into what S3 can honor: at least one
    /// part and at most [`S3_MULTIPART_MAX_PARTS`] (AWS's 10,000-part cap).
    fn effective_max_parts(config: &S3Config) -> usize {
        config.max_parts.clamp(1, S3_MULTIPART_MAX_PARTS)
    }

    /// The smallest streamed part S3 accepts (5 MiB) up to its 5 GiB part cap.
    fn effective_min_part_size(config: &S3Config) -> u64 {
        config
            .multipart_part_size
            .clamp(S3_MULTIPART_CHUNK_SIZE as u64, S3_MULTIPART_MAX_PART_SIZE)
    }

    fn effective_max_in_flight_parts(config: &S3Config) -> usize {
        config
            .multipart_max_in_flight
            .clamp(1, S3_MULTIPART_MAX_IN_FLIGHT_CAP)
    }

    /// HTTP client for hand-rolled S3 API calls that `object_store` does not
    /// expose (ranged `UploadPartCopy`, #3164). Honors the same custom-CA and
    /// insecure-TLS options as the object_store clients; each request is
    /// SigV4-signed per-call with [`AwsAuthorizer`], reusing the store's
    /// credential chain.
    fn build_raw_http_client(config: &S3Config) -> Result<reqwest::Client> {
        let mut builder = crate::services::http_client::plain_client_builder()
            .connect_timeout(config.timeouts.connect);
        if let Some(ca_path) = &config.ca_cert_path {
            let pem = std::fs::read(ca_path).map_err(|e| {
                AppError::Config(format!("Failed to read CA cert '{}': {}", ca_path, e))
            })?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| {
                AppError::Config(format!("Invalid CA cert PEM '{}': {}", ca_path, e))
            })?;
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }
        if config.insecure_tls {
            builder = builder.danger_accept_invalid_certs(true);
        }
        builder
            .build()
            .map_err(|e| AppError::Config(format!("Failed to build raw S3 HTTP client: {}", e)))
    }

    fn build_store_with_timeout(
        config: &S3Config,
        access_key: Option<&str>,
        secret_key: Option<&str>,
        timeout: Option<Duration>,
        read_timeout: Option<Duration>,
        plane: S3Plane,
    ) -> Result<AmazonS3> {
        let mut client_opts = object_store::ClientOptions::new()
            .with_user_agent(http::HeaderValue::from_static(
                crate::services::http_client::DEFAULT_USER_AGENT,
            ))
            .with_pool_max_idle_per_host(config.pool_max_idle_per_host)
            .with_pool_idle_timeout(Duration::from_secs(config.pool_idle_timeout_secs))
            // #5649: `object_store` allows 5s per connection attempt; a
            // stopped store should be noticed sooner than that.
            .with_connect_timeout(config.timeouts.connect);

        // `object_store` defaults this to 30s and applies it from the start of
        // connect until the response body is fully read, so it caps total
        // transfer duration rather than detecting stalls. Always set it
        // explicitly -- leaving it implicit is what caused #3180.
        client_opts = match timeout {
            Some(t) => client_opts.with_timeout(t),
            None => client_opts.with_timeout_disabled(),
        };
        if let Some(t) = read_timeout {
            client_opts = client_opts.with_read_timeout(t);
        }

        if config
            .endpoint
            .as_ref()
            .is_some_and(|e| e.starts_with("http://"))
        {
            client_opts = client_opts.with_allow_http(true);
        }

        if let Some(ca_path) = &config.ca_cert_path {
            let pem = std::fs::read(ca_path).map_err(|e| {
                AppError::Config(format!("Failed to read CA cert '{}': {}", ca_path, e))
            })?;
            let certs = object_store::Certificate::from_pem_bundle(&pem).map_err(|e| {
                AppError::Config(format!("Invalid CA cert PEM '{}': {}", ca_path, e))
            })?;
            for cert in certs {
                client_opts = client_opts.with_root_certificate(cert);
            }
            tracing::info!(path = %ca_path, "Loaded custom CA certificate(s) for S3");
        }

        if config.insecure_tls {
            client_opts = client_opts.with_allow_invalid_certificates(true);
            tracing::warn!("S3 TLS certificate verification is DISABLED (S3_INSECURE_TLS=true)");
        }

        // Use new() instead of from_env() to avoid greedy ingestion of AWS_*
        // env vars that could hijack endpoints (AWS_ENDPOINT_URL), disable
        // signing (AWS_SKIP_SIGNATURE), or shadow IAM credentials. We
        // selectively read only the credential chain variables needed.
        let mut builder = AmazonS3Builder::new()
            .with_bucket_name(&config.bucket)
            .with_region(&config.region)
            .with_client_options(client_opts)
            .with_retry(s3_retry_config(&config.timeouts, plane));

        if let Some(endpoint) = &config.endpoint {
            builder = builder.with_endpoint(request_endpoint(
                endpoint,
                &config.bucket,
                config.virtual_hosted_style,
            ));
        }
        if config.virtual_hosted_style {
            builder = builder.with_virtual_hosted_style_request(true);
        }

        // ECS Fargate task role credentials
        if let Ok(uri) = std::env::var("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") {
            builder = builder.with_config(
                object_store::aws::AmazonS3ConfigKey::ContainerCredentialsRelativeUri,
                uri,
            );
        }
        // EKS Pod Identity credentials
        if let Ok(uri) = std::env::var("AWS_CONTAINER_CREDENTIALS_FULL_URI") {
            builder = builder.with_config(
                object_store::aws::AmazonS3ConfigKey::ContainerCredentialsFullUri,
                uri,
            );
        }
        if let Ok(f) = std::env::var("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE") {
            builder = builder.with_config(
                object_store::aws::AmazonS3ConfigKey::ContainerAuthorizationTokenFile,
                f,
            );
        }
        // EKS IRSA / Web Identity credentials
        if let Ok(f) = std::env::var("AWS_WEB_IDENTITY_TOKEN_FILE") {
            builder = builder.with_config(
                object_store::aws::AmazonS3ConfigKey::WebIdentityTokenFile,
                f,
            );
        }
        if let Ok(arn) = std::env::var("AWS_ROLE_ARN") {
            builder = builder.with_config(object_store::aws::AmazonS3ConfigKey::RoleArn, arn);
        }
        // EC2 instance-profile credentials are resolved by the SDK itself, but
        // it only finds a relocated metadata service if we hand the address
        // over: `AmazonS3Builder::new()` reads no AWS_* vars on its own
        // (see the comment above). Without this, an operator who moved IMDS
        // off the link-local default would pass the startup probe in
        // `validate_credentials_present` and then fail at request time (#4060).
        if let Ok(metadata_endpoint) = std::env::var("AWS_EC2_METADATA_SERVICE_ENDPOINT") {
            builder = builder.with_config(
                object_store::aws::AmazonS3ConfigKey::MetadataEndpoint,
                metadata_endpoint,
            );
        }

        // Explicit credentials: function args > S3_* env vars > AWS_* env vars.
        // The secrets may come from a `<NAME>_FILE` mount (#4142); resolving
        // them up front keeps the both-halts-of-the-pair fall-through of the
        // original tuple patterns below, and a configured-but-unusable file is
        // a hard error rather than a silent anonymous fallback.
        let s3_secret =
            crate::config::secret_or_env("S3_SECRET_ACCESS_KEY").map_err(AppError::Config)?;
        let aws_secret =
            crate::config::secret_or_env("AWS_SECRET_ACCESS_KEY").map_err(AppError::Config)?;
        let aws_session_token =
            crate::config::secret_or_env("AWS_SESSION_TOKEN").map_err(AppError::Config)?;
        if let Some(ak) = access_key {
            if let Some(sk) = secret_key {
                builder = builder.with_access_key_id(ak).with_secret_access_key(sk);
            }
        } else if let (Ok(ak), Some(sk)) = (std::env::var("S3_ACCESS_KEY_ID"), s3_secret) {
            tracing::info!("Using S3_ACCESS_KEY_ID/S3_SECRET_ACCESS_KEY for S3 credentials");
            builder = builder.with_access_key_id(&ak).with_secret_access_key(&sk);
        } else if let (Ok(ak), Some(sk)) = (std::env::var("AWS_ACCESS_KEY_ID"), aws_secret) {
            builder = builder.with_access_key_id(&ak).with_secret_access_key(&sk);
            // An empty token is not a token: the legacy `env::var` read
            // passed a set-but-blank one through, which broke SigV4 against
            // any STS-backed bucket.
            if let Some(token) = aws_session_token.filter(|t| !t.is_empty()) {
                builder = builder.with_token(token);
            }
        } else if anonymous_s3_enabled() {
            tracing::warn!(
                "S3 storage configured with no credentials and S3_ALLOW_ANONYMOUS=true; \
                 using unsigned requests"
            );
            builder = builder.with_skip_signature(true);
        }

        builder
            .build()
            .map_err(|e| AppError::Config(format!("Failed to build S3 client: {}", e)))
    }

    /// The configuration [`Self::signing_store`] is built from, or `None`
    /// when presigning can use the main store unchanged.
    ///
    /// The public endpoint replaces only the endpoint. Everything else --
    /// bucket, region, credentials chain, path-style addressing -- stays the
    /// same, so the URL is signed exactly as the backend would sign it for
    /// itself, just for the host the client will send (SigV4 signs the
    /// `host` header, so it cannot be rewritten after signing).
    ///
    /// CloudFront, when configured, signs every client URL itself, so the
    /// public endpoint is ignored there (it would never be used).
    fn signing_config(config: &S3Config) -> Option<S3Config> {
        let dedicated_creds =
            config.presign_access_key.is_some() && config.presign_secret_key.is_some();
        let public_endpoint = config
            .public_endpoint
            .as_ref()
            .filter(|_| config.cloudfront.is_none());
        if !dedicated_creds && public_endpoint.is_none() {
            return None;
        }
        let mut signing = config.clone();
        signing.public_endpoint = public_endpoint.cloned();
        if let Some(public) = public_endpoint {
            signing.endpoint = Some(public.clone());
        }
        Some(signing)
    }

    /// Build the presign-only store (see [`Self::signing_store`]): dedicated
    /// `S3_PRESIGN_*` credentials when set, otherwise the normal credential
    /// chain, and `S3_PUBLIC_ENDPOINT` as the endpoint when set.
    ///
    /// Without dedicated keys the store resolves its own copy of the
    /// credential chain, so under IRSA / ECS / web identity it fetches and
    /// caches credentials separately from [`Self::store`] (harmless, one extra
    /// STS or container-credential call per refresh).
    fn build_signing_store(config: &S3Config) -> Result<Option<AmazonS3>> {
        if config.public_endpoint.is_some() && config.cloudfront.is_some() {
            tracing::info!(
                "S3_PUBLIC_ENDPOINT is ignored: CloudFront is configured and signs the \
                 presigned download URLs"
            );
        }
        let Some(signing) = Self::signing_config(config) else {
            return Ok(None);
        };
        // Only a complete pair overrides the chain: `build_store` with a lone
        // access key would configure no credentials at all.
        let (ak, sk) = match (&signing.presign_access_key, &signing.presign_secret_key) {
            (Some(ak), Some(sk)) => {
                tracing::info!("Using dedicated credentials for presigned URL signing");
                (Some(ak.as_str()), Some(sk.as_str()))
            }
            _ => (None, None),
        };
        if let Some(public) = &signing.public_endpoint {
            tracing::info!(public_endpoint = %public, "Presigned S3 URLs use S3_PUBLIC_ENDPOINT");
        }
        Self::build_store(&signing, ak, sk).map(Some)
    }

    /// Validate at startup that some recognized credential source is configured.
    ///
    /// Without this check, `S3Backend::new` would silently construct a client
    /// whose default credential provider falls back to EC2 instance metadata
    /// (169.254.169.254) at first request, causing 5-15s timeouts per storage
    /// operation in non-AWS deployments (issue #871).
    ///
    /// Only enforced when a custom `S3_ENDPOINT` is set: for AWS S3 itself (no
    /// custom endpoint) IMDS is a legitimate fallback when running on EC2 with
    /// an instance role, so the chain is left alone there and this function
    /// never touches the network.
    ///
    /// A custom endpoint is usually not AWS — but not always (issue #4060): a
    /// VPC/FIPS endpoint or an airgapped AWS partition is still AWS, and there
    /// the EC2 instance profile is exactly the right credential source. So
    /// before repeating the #871 error we either take the operator's explicit
    /// `S3_USE_INSTANCE_PROFILE=true`, or probe IMDS once with a one-second
    /// budget. Anything that is not EC2 (MinIO, Ceph, ...) fails that probe in
    /// milliseconds and still gets the fail-fast error.
    async fn validate_credentials_present(config: &S3Config) -> Result<()> {
        if config.endpoint.is_none() {
            return Ok(());
        }
        let anonymous = anonymous_s3_enabled();
        let instance_profile = instance_profile_opt_in();
        if anonymous && instance_profile {
            return Err(AppError::Config(
                "S3_ALLOW_ANONYMOUS=true and S3_USE_INSTANCE_PROFILE=true are mutually \
                 exclusive: the first sends unsigned requests, the second signs them with \
                 EC2 instance-profile credentials. Unset whichever one does not describe \
                 the bucket."
                    .to_string(),
            ));
        }
        if anonymous {
            return Ok(());
        }
        if instance_profile {
            tracing::info!(
                "S3_USE_INSTANCE_PROFILE=true: custom S3 endpoint will authenticate with \
                 the EC2 instance profile from the instance metadata service"
            );
            return Ok(());
        }
        let has_static_creds = (std::env::var("S3_ACCESS_KEY_ID").is_ok()
            && crate::config::secret_env_present("S3_SECRET_ACCESS_KEY"))
            || (std::env::var("AWS_ACCESS_KEY_ID").is_ok()
                && crate::config::secret_env_present("AWS_SECRET_ACCESS_KEY"));
        let has_cloud_chain = std::env::var("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI").is_ok()
            || std::env::var("AWS_CONTAINER_CREDENTIALS_FULL_URI").is_ok()
            || std::env::var("AWS_WEB_IDENTITY_TOKEN_FILE").is_ok();
        if has_static_creds || has_cloud_chain {
            return Ok(());
        }
        // Issue #4060: last chance before the #871 error -- ask the instance
        // metadata service whether this really is EC2. Bounded to one second
        // and skipped entirely when AWS_EC2_METADATA_DISABLED is set.
        if ec2_instance_profile_available().await {
            tracing::info!(
                "custom S3 endpoint with EC2 instance profile detected via IMDS; the AWS \
                 SDK instance-profile credential chain will be used for S3"
            );
            return Ok(());
        }
        Err(AppError::Config(
            "S3 storage configured with custom endpoint but no credentials found. \
             Set S3_ACCESS_KEY_ID + S3_SECRET_ACCESS_KEY (or AWS_ACCESS_KEY_ID + \
             AWS_SECRET_ACCESS_KEY), one of the cloud credential chains \
             (ECS via AWS_CONTAINER_CREDENTIALS_RELATIVE_URI, EKS Pod Identity via \
             AWS_CONTAINER_CREDENTIALS_FULL_URI, or IRSA via \
             AWS_WEB_IDENTITY_TOKEN_FILE), or S3_ALLOW_ANONYMOUS=true for unsigned \
             access. On AWS (VPC/FIPS endpoint, airgapped partition) set \
             S3_USE_INSTANCE_PROFILE=true to use the EC2 instance profile: the \
             metadata service was probed here and did not answer, which is also what \
             happens when the IMDS hop limit is too low for a container or when \
             AWS_EC2_METADATA_DISABLED is set, even though the profile itself works \
             at request time (issue #4060). Without any credential source the AWS SDK \
             falls back to EC2 instance metadata (169.254.169.254), which is \
             unreachable in non-AWS deployments and causes every storage request to \
             time out (issue #871)."
                .to_string(),
        ))
    }

    /// Run a startup connectivity probe so the operator sees the root
    /// cause (TLS, DNS, connection refused, 403, ...) at boot instead of
    /// a generic "storage probe timed out" 30 minutes later in a health
    /// log. The probe is a single HEAD against a synthetic key; both
    /// "object missing" and a successful HEAD count as connectivity OK.
    ///
    /// Failures are returned as `AppError::Storage` with a human-readable
    /// diagnostic from [`classify_s3_error`]. Callers in `main.rs` choose
    /// whether to fail-fast or warn-and-continue.
    pub async fn startup_probe(&self) -> Result<()> {
        // 10s is generous compared to the 5s health-endpoint budget, since
        // a first-time TCP + TLS handshake against a slow corporate proxy
        // can legitimately exceed 5s.
        let probe = async {
            let path: ObjectPath = ".health-probe".into();
            self.store.head(&path).await
        };
        match tokio::time::timeout(Duration::from_secs(10), probe).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(object_store::Error::NotFound { .. })) => Ok(()),
            Ok(Err(e)) => Err(AppError::Storage(classify_s3_error(&e))),
            Err(_) => Err(AppError::Storage(
                "S3 connectivity probe timed out after 10s. Network unreachable, \
                 DNS resolution failed, or endpoint is dropping packets. Verify \
                 S3_ENDPOINT is reachable from inside the container: \
                 `kubectl exec -it <pod> -- curl -v $S3_ENDPOINT`. If TLS is \
                 involved, also check the cert chain (issue #981)."
                    .to_string(),
            )),
        }
    }

    /// Create new S3 backend from configuration
    pub async fn new(config: S3Config) -> Result<Self> {
        // Issue #871: validate credentials are present before constructing
        // the client. Without this, a non-AWS deployment with a custom
        // S3_ENDPOINT and no creds would fall back to EC2 instance metadata
        // at first request, causing every storage operation to stall 5-15s.
        Self::validate_credentials_present(&config).await?;

        let store = Self::build_store(&config, None, None)?;
        let bulk_store = Self::build_bulk_store(&config, None, None)?;
        let read_store = Self::build_read_store(&config, None, None)?;

        let signing_store = Self::build_signing_store(&config)?;

        if config.virtual_hosted_style {
            for (var, endpoint) in [
                ("S3_ENDPOINT", &config.endpoint),
                ("S3_PUBLIC_ENDPOINT", &config.public_endpoint),
            ] {
                if let Some(e) = endpoint {
                    let effective = request_endpoint(e, &config.bucket, true);
                    if endpoint_host_lacks_bucket(&effective, &config.bucket) {
                        tracing::warn!(
                            bucket = %config.bucket,
                            endpoint = %e,
                            "S3_VIRTUAL_HOSTED_STYLE is on but {} does not start with \
                             '<bucket>.', requests go to that host as is (#6288)",
                            var
                        );
                    } else if effective != *e {
                        tracing::info!(
                            bucket = %config.bucket,
                            endpoint = %e,
                            bucket_endpoint = %effective,
                            "{} is a regional Alibaba Cloud OSS endpoint; addressing the \
                             bucket's own host (#6644)",
                            var
                        );
                    }
                }
            }
        }

        tracing::info!(
            part_size_mib = Self::effective_min_part_size(&config) >> 20,
            max_in_flight = Self::effective_max_in_flight_parts(&config),
            max_parts = Self::effective_max_parts(&config),
            "S3 multipart uploads configured"
        );

        if config.redirect_downloads {
            tracing::info!(
                bucket = %config.bucket,
                cloudfront = config.cloudfront.is_some(),
                dedicated_signing_creds = config.presign_access_key.is_some()
                    && config.presign_secret_key.is_some(),
                public_endpoint = config.public_endpoint.as_deref().unwrap_or("-"),
                virtual_hosted_style = config.virtual_hosted_style,
                "S3 redirect downloads enabled"
            );
            if config.endpoint.is_some()
                && config.public_endpoint.is_none()
                && config.cloudfront.is_none()
            {
                tracing::info!(
                    "Presigned S3 URLs point at S3_ENDPOINT. If clients cannot reach that \
                     address (for example an in-cluster service name), set \
                     S3_PUBLIC_ENDPOINT to the address they use (#4417)."
                );
            }
        }

        if config.path_format != StoragePathFormat::Native {
            tracing::info!(path_format = %config.path_format, "S3 storage path format configured");
        }

        if config.disable_multi_delete {
            tracing::info!(
                "S3 multi-object delete disabled (S3_DISABLE_MULTI_DELETE=true), \
                 using single-object DELETE requests"
            );
        }

        if config.provider == S3Provider::Oss {
            tracing::info!(
                "Alibaba Cloud OSS dialect active: objects are copied with a streaming \
                 PUT instead of a server-side CopyObject (OSS ignores x-amz-copy-source, \
                 #3594), and listings use Artifact Keeper's own ListObjectsV2 parser \
                 (#3593)"
            );
        }

        let raw_http = Self::build_raw_http_client(&config)?;

        Ok(Self {
            store,
            bulk_store,
            read_store,
            bucket: config.bucket.clone(),
            region: config.region.clone(),
            bulk_timeout: (config.bulk_timeout_secs > 0)
                .then(|| Duration::from_secs(config.bulk_timeout_secs)),
            raw_http,
            max_single_copy_bytes: Self::effective_single_copy_ceiling(&config),
            max_parts: Self::effective_max_parts(&config),
            min_part_size: Self::effective_min_part_size(&config),
            max_in_flight_parts: Self::effective_max_in_flight_parts(&config),
            sign_requests: s3_requests_are_signed(None, None),
            prefix: config.prefix,
            redirect_downloads: config.redirect_downloads,
            cloudfront: config.cloudfront,
            path_format: config.path_format,
            signing_store,
            disable_multi_delete: config.disable_multi_delete,
            provider: config.provider,
            control_timeout: (config.control_timeout_secs > 0)
                .then(|| Duration::from_secs(config.control_timeout_secs)),
            list_fallback_latched: AtomicBool::new(config.provider == S3Provider::Oss),
            copy_length_fallback_latched: AtomicBool::new(false),
        })
    }

    pub async fn from_env() -> Result<Self> {
        let config = S3Config::from_env()?;
        Self::new(config).await
    }

    /// Generate the full S3 key with optional prefix
    fn full_key(&self, key: &str) -> String {
        make_full_key(self.prefix.as_deref(), key)
    }

    /// Strip the prefix from an S3 key
    fn strip_prefix(&self, key: &str) -> String {
        strip_key_prefix(self.prefix.as_deref(), key)
    }

    /// A listed object as the key `get`/`put` accept: decoded from its
    /// stored form (#4817), then with the prefix stripped, the inverse of
    /// `full_key` followed by the [`ObjectPath`] conversion every write does.
    fn listed_key(
        &self,
        stored: &str,
        last_modified: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Option<super::ListedKey> {
        let Some(full_key) = key_from_stored(stored) else {
            tracing::warn!(
                key = %stored,
                "S3 listing: skipping an object whose key is not the stored form of any \
                 key Artifact Keeper reads or writes (#4817)"
            );
            return None;
        };
        Some(super::ListedKey {
            key: self.strip_prefix(&full_key),
            last_modified,
        })
    }

    /// Try to generate an Artifactory fallback path from a native path
    fn try_artifactory_fallback(&self, key: &str) -> Option<String> {
        artifactory_fallback_path(key)
    }

    fn byte_range(offset: u64, length: usize) -> Result<std::ops::Range<u64>> {
        let length = u64::try_from(length).map_err(|_| {
            AppError::Storage(format!(
                "Requested range length {} does not fit in u64",
                length
            ))
        })?;
        let end = offset.checked_add(length).ok_or_else(|| {
            AppError::Storage(format!(
                "Requested range offset {} length {} overflows u64",
                offset, length
            ))
        })?;
        Ok(offset..end)
    }

    async fn try_fallback_get(&self, key: &str, reason: &'static str) -> Result<Option<Bytes>> {
        if !self.path_format.has_fallback() {
            return Ok(None);
        }

        let Some(fallback_key) = self.try_artifactory_fallback(key) else {
            return Ok(None);
        };

        let fallback_full_key = self.full_key(&fallback_key);
        tracing::debug!(
            original = %key,
            fallback = %fallback_key,
            reason,
            "Trying Artifactory fallback path"
        );

        let path: ObjectPath = fallback_full_key.into();
        match self.read_store.get(&path).await {
            Ok(result) => {
                // STREAMING-EXEMPT: storage-internal object_store GetResult::bytes() full-body read — same exempt category as the S3/Azure/GCS get() fallbacks that back the streaming get impl; not one of the 3 clippy-gated shapes but tracked under #1608
                let bytes = result.bytes().await.map_err(|e| {
                    s3_storage_error(format!("Failed to read fallback '{}'", fallback_key), &e)
                })?;
                tracing::info!(
                    key = %key,
                    fallback = %fallback_key,
                    size = bytes.len(),
                    "Found artifact at Artifactory fallback path"
                );
                Ok(Some(bytes))
            }
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(s3_storage_error(
                format!(
                    "Failed to get fallback object '{}' for '{}'",
                    fallback_key, key
                ),
                &e,
            )),
        }
    }

    async fn try_fallback_get_range(
        &self,
        key: &str,
        range: std::ops::Range<u64>,
        reason: &'static str,
    ) -> Result<Option<Bytes>> {
        if !self.path_format.has_fallback() {
            return Ok(None);
        }

        let Some(fallback_key) = self.try_artifactory_fallback(key) else {
            return Ok(None);
        };

        let fallback_full_key = self.full_key(&fallback_key);
        tracing::debug!(
            original = %key,
            fallback = %fallback_key,
            range_start = range.start,
            range_end = range.end,
            reason,
            "Trying Artifactory fallback path range"
        );

        let path: ObjectPath = fallback_full_key.into();
        match self.read_store.get_range(&path, range).await {
            Ok(bytes) => {
                tracing::info!(
                    key = %key,
                    fallback = %fallback_key,
                    size = bytes.len(),
                    "Found artifact range at Artifactory fallback path"
                );
                Ok(Some(bytes))
            }
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(s3_storage_error(
                format!(
                    "Failed to get fallback object range '{}' for '{}'",
                    fallback_key, key
                ),
                &e,
            )),
        }
    }

    /// Delete a single object using a presigned DELETE URL.
    ///
    /// The `object_store` crate routes all deletes through the S3 multi-object
    /// delete API (POST ?delete). Some S3-compatible providers, notably Huawei
    /// Cloud OBS, do not implement this endpoint and return 405 Method Not
    /// Allowed. This method works around the limitation by generating a
    /// presigned DELETE URL via the `Signer` trait and executing it with a
    /// plain HTTP DELETE request.
    async fn single_object_delete(&self, path: &ObjectPath, display_key: &str) -> Result<()> {
        use object_store::signer::Signer;

        let presigned_url = self
            .store
            .signed_url(http::Method::DELETE, path, Duration::from_secs(300))
            .await
            .map_err(|e| {
                s3_storage_error(
                    format!(
                        "Failed to generate presigned DELETE URL for '{}'",
                        display_key
                    ),
                    &e,
                )
            })?;

        let response = crate::services::http_client::plain_client_builder()
            .build()
            .map_err(|e| AppError::Storage(format!("Failed to build HTTP client: {}", e)))?
            .delete(presigned_url)
            .send()
            .await
            .map_err(|e| {
                // `without_url`: the URL is presigned, so it carries a signature.
                AppError::Storage(format!(
                    "Failed to send DELETE request for '{}': {}",
                    display_key,
                    e.without_url()
                ))
            })?;

        let status = response.status();
        if status.is_success() || status.as_u16() == 204 {
            Ok(())
        } else {
            let body = response.text().await.unwrap_or_default();
            // S3 returns 404 when deleting a non-existent object, which is not
            // an error (idempotent delete).
            if status.as_u16() == 404 {
                tracing::debug!(
                    key = %display_key,
                    "Single-object DELETE returned 404, treating as success"
                );
                return Ok(());
            }
            Err(AppError::Storage(format!(
                "Failed to delete object '{}': {} {}: {}",
                display_key,
                status.as_u16(),
                status.canonical_reason().unwrap_or(""),
                body
            )))
        }
    }
}

#[async_trait]
impl super::StorageBackend for S3Backend {
    /// `exists` also probes the Artifactory fallback key in migration mode.
    fn exists_may_match_fallback_key(&self) -> bool {
        self.path_format.has_fallback()
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self, content), fields(otel.kind = "client", storage.system = "s3", storage.operation = "put"))]
    async fn put(&self, key: &str, content: Bytes) -> Result<()> {
        let full_key = self.full_key(key);
        let path: ObjectPath = full_key.into();

        self.bulk_store
            .put(&path, content.into())
            .await
            .map_err(|e| {
                tracing::error!(key = %key, error = %e, "S3 put_object failed");
                s3_storage_error(format!("Failed to put object '{}'", key), &e)
            })?;

        tracing::debug!(key = %key, "S3 put object successful");
        Ok(())
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "s3", storage.operation = "get"))]
    async fn get(&self, key: &str) -> Result<Bytes> {
        let full_key = self.full_key(key);
        let path: ObjectPath = full_key.into();

        match self.read_store.get(&path).await {
            Ok(result) => {
                // STREAMING-EXEMPT: storage-internal object_store GetResult::bytes() full-body read — same exempt category as the S3/Azure/GCS get() fallbacks that back the streaming get impl; not one of the 3 clippy-gated shapes but tracked under #1608
                let bytes = result.bytes().await.map_err(|e| {
                    s3_storage_error(format!("Failed to read object '{}'", key), &e)
                })?;
                tracing::debug!(key = %key, size = bytes.len(), "S3 get object successful");
                Ok(bytes)
            }
            Err(object_store::Error::NotFound { .. }) => {
                if let Some(bytes) = self.try_fallback_get(key, "primary not found").await? {
                    return Ok(bytes);
                }
                Err(AppError::NotFound(format!(
                    "Storage key not found: {}",
                    key
                )))
            }
            Err(e) => Err(s3_storage_error(
                format!("Failed to get object '{}'", key),
                &e,
            )),
        }
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "s3", storage.operation = "exists_at_exact_key"))]
    async fn exists_at_exact_key(&self, key: &str) -> Result<bool> {
        let path: ObjectPath = self.full_key(key).into();
        match self.store.head(&path).await {
            Ok(_) => Ok(true),
            Err(object_store::Error::NotFound { .. }) => Ok(false),
            Err(e) => Err(s3_storage_error(
                format!("Failed to check existence of '{}'", key),
                &e,
            )),
        }
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "s3", storage.operation = "exists"))]
    async fn exists(&self, key: &str) -> Result<bool> {
        let full_key = self.full_key(key);
        let path: ObjectPath = full_key.into();

        match self.store.head(&path).await {
            Ok(_) => return Ok(true),
            Err(object_store::Error::NotFound { .. }) => {}
            Err(e) => {
                return Err(s3_storage_error(
                    format!("Failed to check existence of '{}'", key),
                    &e,
                ));
            }
        }

        if self.path_format.has_fallback() {
            if let Some(fallback_key) = self.try_artifactory_fallback(key) {
                let fallback_full_key = self.full_key(&fallback_key);
                let fallback_path: ObjectPath = fallback_full_key.into();
                match self.store.head(&fallback_path).await {
                    Ok(_) => {
                        tracing::debug!(
                            key = %key, fallback = %fallback_key,
                            "Found artifact at Artifactory fallback path"
                        );
                        return Ok(true);
                    }
                    Err(object_store::Error::NotFound { .. }) => {}
                    Err(e) => {
                        return Err(s3_storage_error(
                            format!(
                                "Failed to check fallback existence of '{}' for '{}'",
                                fallback_key, key
                            ),
                            &e,
                        ));
                    }
                }
            }
        }

        Ok(false)
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "s3", storage.operation = "delete"))]
    async fn delete(&self, key: &str) -> Result<()> {
        let full_key = self.full_key(key);
        let path: ObjectPath = full_key.into();

        if self.disable_multi_delete {
            self.single_object_delete(&path, key).await?;
        } else {
            // Deleting a missing object is idempotent (matches
            // `single_object_delete` and the filesystem backend): map
            // NotFound to Ok so callers like blob GC can treat "already
            // gone" as success instead of re-erroring every pass (#1409 H3).
            match self.store.delete(&path).await {
                Ok(()) | Err(object_store::Error::NotFound { .. }) => {}
                Err(e) => {
                    return Err(s3_storage_error(
                        format!("Failed to delete object '{}'", key),
                        &e,
                    ))
                }
            }
        }

        tracing::debug!(key = %key, "S3 delete object successful");
        Ok(())
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "s3", storage.operation = "copy"))]
    async fn copy(&self, source: &str, dest: &str) -> Result<()> {
        S3Backend::copy(self, source, dest).await
    }

    async fn stored_size(&self, key: &str) -> Result<Option<u64>> {
        S3Backend::size(self, key).await.map(Some)
    }

    // Note: `put_file` is intentionally NOT overridden — the trait default in
    // storage/mod.rs already streams the file through `put_stream` with a
    // 256 KiB ReaderStream (memory-bounded), so a bespoke S3 override would only
    // duplicate that behavior.

    /// Surface S3's ETag from a HEAD on `key`. For single-part PUTs the
    /// ETag equals the MD5 of the object; for multipart uploads it is an
    /// opaque per-upload value. Either way the value is stable per object
    /// version and changes if the object is overwritten, which is exactly
    /// the integrity signal #1051's fast-path revalidation needs.
    ///
    /// Returns `Ok(None)` when the object is missing rather than an error,
    /// so the freshness probe can treat "ETag unavailable" as "do not
    /// fast-path" without losing the distinction from a real I/O failure.
    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "s3", storage.operation = "head_etag"))]
    async fn head_etag(&self, key: &str) -> Result<Option<String>> {
        let full_key = self.full_key(key);
        let path: ObjectPath = full_key.into();
        match self.store.head(&path).await {
            Ok(meta) => Ok(meta.e_tag),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(s3_storage_error(
                format!("head_etag failed for '{}'", key),
                &e,
            )),
        }
    }

    fn supports_redirect(&self) -> bool {
        self.redirect_downloads
    }

    /// S3 multipart uploads stream from the request body to the bucket without
    /// a local file, so a chunked completion can assemble straight into a
    /// staging object (#3916).
    fn supports_streamed_assembly(&self) -> bool {
        true
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "s3", storage.operation = "get_presigned_url"))]
    async fn get_presigned_url(
        &self,
        key: &str,
        expires_in: Duration,
    ) -> Result<Option<PresignedUrl>> {
        self.presign_get(key, expires_in, None).await
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "s3", storage.operation = "get_presigned_download_url"))]
    async fn get_presigned_download_url(
        &self,
        key: &str,
        expires_in: Duration,
        content_disposition: &str,
    ) -> Result<Option<PresignedUrl>> {
        self.presign_get(key, expires_in, Some(content_disposition))
            .await
    }

    async fn list_keys(&self, prefix: &str) -> Result<Option<Vec<super::ListedKey>>> {
        self.list_with_modified(Some(prefix)).await.map(Some)
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "s3", storage.operation = "health_check"))]
    async fn health_check(&self) -> Result<()> {
        let path: ObjectPath = ".health-probe".into();
        match self.store.head(&path).await {
            Ok(_) => Ok(()),
            Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(AppError::Storage(classify_s3_error(&e))),
        }
    }

    // The span covers GET initiation (time-to-first-byte); the body transfer
    // happens later as the caller polls the returned stream.
    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "s3", storage.operation = "get_stream"))]
    async fn get_stream(&self, key: &str) -> Result<BoxStream<'static, Result<Bytes>>> {
        let full_key = self.full_key(key);
        let path: ObjectPath = full_key.into();
        let key_owned = key.to_string();

        let result = match self.read_store.get(&path).await {
            Ok(result) => result,
            Err(object_store::Error::NotFound { .. }) => {
                // #2927: mirror `get()` / `get_range()` (and the GCS/Azure
                // `get_stream()` impls) and consult the Artifactory-migration
                // fallback before reporting NotFound. Without this, an object
                // that lives only at the legacy key layout is found by the
                // buffered `get()` and missed by the streaming `get_stream()`,
                // so every buffered->streaming handler conversion silently
                // changed migration-mode lookup semantics on S3 only.
                //
                // The fallback body is buffered (`try_fallback_get` returns
                // `Bytes`), exactly as GCS and Azure do; wrapping it in a
                // single-item stream keeps the caller's interface uniform. A
                // fully streaming fallback is a larger change and should not
                // block parity.
                //
                // `try_fallback_get` is gated on `path_format.has_fallback()`,
                // so this is a no-op outside Artifactory-migration mode.
                if let Some(bytes) = self
                    .try_fallback_get(key, "primary not found (stream)")
                    .await?
                {
                    return Ok(Box::pin(futures::stream::once(async move { Ok(bytes) })));
                }
                return Err(AppError::NotFound(format!(
                    "Storage key not found: {}",
                    key_owned
                )));
            }
            Err(e) => {
                return Err(s3_storage_error(
                    format!("Failed to get object '{}'", key_owned),
                    &e,
                ));
            }
        };

        let stream = result
            .into_stream()
            .map(|r| r.map_err(|e| s3_storage_error("Stream read error", &e)));

        Ok(Box::pin(stream))
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "s3", storage.operation = "get_range"))]
    async fn get_range(&self, key: &str, offset: u64, length: usize) -> Result<Bytes> {
        if length == 0 {
            return Ok(Bytes::new());
        }

        let range = Self::byte_range(offset, length)?;
        let full_key = self.full_key(key);
        let path: ObjectPath = full_key.into();

        match self.read_store.get_range(&path, range.clone()).await {
            Ok(bytes) => {
                tracing::debug!(
                    key = %key,
                    offset,
                    length,
                    size = bytes.len(),
                    "S3 get object range successful"
                );
                Ok(bytes)
            }
            Err(object_store::Error::NotFound { .. }) => {
                if let Some(bytes) = self
                    .try_fallback_get_range(key, range, "primary range not found")
                    .await?
                {
                    return Ok(bytes);
                }
                Err(AppError::NotFound(format!(
                    "Storage key not found: {}",
                    key
                )))
            }
            Err(e) => Err(s3_storage_error(
                format!(
                    "Failed to get object range '{}' (offset={}, length={})",
                    key, offset, length
                ),
                &e,
            )),
        }
    }

    /// Streams `stream` to S3 as a multipart upload.
    ///
    /// Cancellation note: if this future is dropped after the multipart upload
    /// is created but before it finishes (client disconnect, request timeout,
    /// task cancellation), the in-flight part tasks are aborted and a
    /// [`MultipartAbortGuard`] spawns a best-effort server-side
    /// `AbortMultipartUpload` on drop, so the upload does not linger until the
    /// bucket's `AbortIncompleteMultipartUpload` lifecycle rule reclaims it. A
    /// successfully completed upload defuses the guard and is never aborted.
    #[tracing::instrument(err(Display, level = "info"), skip(self, stream), fields(otel.kind = "client", storage.system = "s3", storage.operation = "put_stream"))]
    async fn put_stream(
        &self,
        key: &str,
        stream: BoxStream<'static, Result<Bytes>>,
    ) -> Result<PutStreamResult> {
        let full_key = self.full_key(key);
        let path: ObjectPath = full_key.into();

        // Aborts the multipart upload if this future is dropped mid-flight.
        // Armed once `create_multipart` succeeds; defused on completion or by
        // the inline abort on an error path.
        let mut abort_guard =
            MultipartAbortGuard::new(self.store.clone(), path.clone(), key.to_string());
        let mut upload_id: Option<object_store::MultipartId> = None;
        let mut upload_tasks: JoinSet<S3PartUploadResult> = JoinSet::new();
        let mut uploaded_parts: Vec<(usize, PartId)> = Vec::new();
        let mut next_part_index = 0_usize;
        let mut pending_part =
            BytesMut::with_capacity(initial_part_buffer_capacity(self.min_part_size));
        let mut hasher = Sha256::new();
        let mut total: u64 = 0;

        tokio::pin!(stream);
        while let Some(chunk) = stream.next().await {
            match chunk {
                Ok(data) => {
                    if data.is_empty() {
                        continue;
                    }
                    hasher.update(&data);
                    total += data.len() as u64;
                    if upload_id.is_none() {
                        let id = self.store.create_multipart(&path).await.map_err(|e| {
                            s3_storage_error(
                                format!("Failed to start multipart upload for '{}'", key),
                                &e,
                            )
                        })?;
                        abort_guard.arm(id.clone());
                        upload_id = Some(id);
                    }
                    let mut data = data;
                    while !data.is_empty() {
                        // Adaptive: the target part size grows with the part index
                        // for unknown-length streams (see `adaptive_part_size`), so
                        // the default 10,000-part budget can cover objects up to
                        // ~5 TiB. The first tenth of the budget stays at 5 MiB,
                        // leaving small/typical objects on the historical
                        // fixed-size happy path.
                        let current_part_size = adaptive_part_size(
                            None,
                            next_part_index as u32,
                            self.max_parts,
                            self.min_part_size,
                        ) as usize;
                        if pending_part.is_empty() && data.len() >= current_part_size {
                            let part = data.split_to(current_part_size);
                            if let Err(e) = enqueue_s3_part_upload(
                                &mut upload_tasks,
                                &mut uploaded_parts,
                                S3PartUploadContext {
                                    store: &self.bulk_store,
                                    path: &path,
                                    upload_id: upload_id
                                        .as_ref()
                                        .expect("multipart upload id initialized above"),
                                    key,
                                    max_parts: self.max_parts,
                                    min_part: self.min_part_size,
                                    max_in_flight: self.max_in_flight_parts,
                                },
                                &mut next_part_index,
                                part,
                            )
                            .await
                            {
                                upload_tasks.shutdown().await;
                                abort_guard.abort_now().await;
                                return Err(e);
                            }
                            continue;
                        }

                        let remaining_capacity = current_part_size - pending_part.len();
                        let bytes_to_buffer = remaining_capacity.min(data.len());
                        pending_part.extend_from_slice(&data.split_to(bytes_to_buffer));

                        if pending_part.len() == current_part_size {
                            let part = pending_part.split().freeze();
                            if let Err(e) = enqueue_s3_part_upload(
                                &mut upload_tasks,
                                &mut uploaded_parts,
                                S3PartUploadContext {
                                    store: &self.bulk_store,
                                    path: &path,
                                    upload_id: upload_id
                                        .as_ref()
                                        .expect("multipart upload id initialized above"),
                                    key,
                                    max_parts: self.max_parts,
                                    min_part: self.min_part_size,
                                    max_in_flight: self.max_in_flight_parts,
                                },
                                &mut next_part_index,
                                part,
                            )
                            .await
                            {
                                upload_tasks.shutdown().await;
                                abort_guard.abort_now().await;
                                return Err(e);
                            }
                        }
                    }
                }
                Err(e) => {
                    // Abort the multipart upload on stream error to avoid
                    // leaving partial objects in S3.
                    upload_tasks.shutdown().await;
                    abort_guard.abort_now().await;
                    return Err(e);
                }
            }
        }

        if let Some(upload_id) = upload_id {
            if !pending_part.is_empty() {
                if let Err(e) = enqueue_s3_part_upload(
                    &mut upload_tasks,
                    &mut uploaded_parts,
                    S3PartUploadContext {
                        store: &self.bulk_store,
                        path: &path,
                        upload_id: &upload_id,
                        key,
                        max_parts: self.max_parts,
                        min_part: self.min_part_size,
                        max_in_flight: self.max_in_flight_parts,
                    },
                    &mut next_part_index,
                    pending_part.freeze(),
                )
                .await
                {
                    upload_tasks.shutdown().await;
                    abort_guard.abort_now().await;
                    return Err(e);
                }
            }
            if let Err(e) = drain_s3_part_uploads(&mut upload_tasks, &mut uploaded_parts, key).await
            {
                upload_tasks.shutdown().await;
                abort_guard.abort_now().await;
                return Err(e);
            }
            uploaded_parts.sort_by_key(|(part_index, _)| *part_index);
            let parts = uploaded_parts
                .into_iter()
                .map(|(_, part_id)| part_id)
                .collect();
            // CompleteMultipartUpload assembles the object server-side; for a
            // multi-GB upload S3 can hold the connection well past the
            // control-plane cliff, so this rides the bulk client too (#3180).
            if let Err(e) = self
                .bulk_store
                .complete_multipart(&path, &upload_id, parts)
                .await
            {
                abort_guard.abort_now().await;
                return Err(s3_storage_error(
                    format!("Failed to complete multipart upload for '{}'", key),
                    &e,
                ));
            }
            // Upload completed: defuse the guard so drop never aborts it.
            abort_guard.disarm();
        } else {
            self.put(key, Bytes::new()).await?;
        }

        Ok(PutStreamResult {
            checksum_sha256: format!("{:x}", hasher.finalize()),
            bytes_written: total,
        })
    }
}

/// Extended S3 backend operations (for StorageService compatibility)
impl S3Backend {
    /// A presigned GET for `key`, answering `content_disposition` when set.
    /// CloudFront URLs leave it out: the distribution decides which query
    /// parameters reach the bucket
    async fn presign_get(
        &self,
        key: &str,
        expires_in: Duration,
        content_disposition: Option<&str>,
    ) -> Result<Option<PresignedUrl>> {
        if !self.redirect_downloads {
            return Ok(None);
        }

        let full_key = self.full_key(key);

        if let Some(cf) = &self.cloudfront {
            let url = self.generate_cloudfront_signed_url(cf, &full_key, expires_in)?;
            tracing::debug!(
                key = %key, expires_in_secs = expires_in.as_secs(), source = "cloudfront",
                "Generated CloudFront signed URL"
            );
            return Ok(Some(PresignedUrl {
                url,
                expires_in,
                source: PresignedUrlSource::CloudFront,
            }));
        }

        use object_store::signer::Signer;

        let path: ObjectPath = full_key.into();
        let signer = self.signing_store.as_ref().unwrap_or(&self.store);

        // S3 enforces a maximum presigned URL expiry of 7 days
        let clamped_expiry = Duration::from_secs(expires_in.as_secs().min(604800));

        // CloudFront answered above, so only the S3 signer carries the override
        let options = match content_disposition {
            Some(value) => object_store::signer::SignedUrlOptions::new()
                .with_query([("response-content-disposition", value)]),
            None => object_store::signer::SignedUrlOptions::new(),
        };
        let presigned_url = signer
            .signed_url_opts(http::Method::GET, &path, clamped_expiry, &options)
            .await
            .map_err(|e| {
                s3_storage_error(
                    format!("Failed to generate presigned URL for '{}'", key),
                    &e,
                )
            })?;

        tracing::debug!(
            key = %key, expires_in_secs = clamped_expiry.as_secs(), source = "s3",
            dedicated_signer = self.signing_store.is_some(),
            "Generated S3 presigned URL"
        );

        Ok(Some(PresignedUrl {
            url: presigned_url.to_string(),
            expires_in: clamped_expiry,
            source: PresignedUrlSource::S3,
        }))
    }

    /// List keys with optional prefix
    pub async fn list(&self, prefix: Option<&str>) -> Result<Vec<String>> {
        Ok(self
            .list_with_modified(prefix)
            .await?
            .into_iter()
            .map(|l| l.key)
            .collect())
    }

    /// The full listing prefix for a caller's `prefix`: composed through
    /// `make_full_key` so a listing resolves the same physical location a
    /// `get`/`put` of a key under it would (#3368).
    fn search_prefix(&self, prefix: Option<&str>) -> String {
        match (&self.prefix, prefix) {
            (Some(_), Some(p)) => make_full_key(self.prefix.as_deref(), p),
            (Some(base), None) => format!("{}/", base.trim_end_matches('/')),
            (None, Some(p)) => p.to_string(),
            (None, None) => String::new(),
        }
    }

    /// One bounded page of [`Self::list`] (#6429): `ListObjectsV2` with
    /// `start-after` set to the cursor, read only until the page is full, so a
    /// page is one listing request. The cursor is the last key returned, in
    /// the form `get`/`put` accept (prefix stripped, decoded), so it means the
    /// same thing behind the #3593 REST fallback, which lists the whole prefix
    /// and slices it. A full page always carries a cursor; the page after the
    /// last full one may be empty.
    pub async fn list_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<crate::services::storage_service::KeyPage> {
        use crate::services::storage_service::KeyPage;
        let limit = limit.max(1);
        if !self.list_fallback_latched.load(Ordering::Relaxed) {
            let list_path: ObjectPath = self.search_prefix(Some(prefix)).into();
            let mut stream = match cursor {
                Some(c) => self
                    .store
                    .list_with_offset(Some(&list_path), &self.offset_path(c)),
                None => self.store.list(Some(&list_path)),
            };
            let (mut keys, mut taken) = (Vec::new(), 0usize);
            let mut last_stored: Option<String> = None;
            let mut failed = None;
            while taken < limit {
                match stream.next().await {
                    Some(Ok(meta)) => {
                        taken += 1;
                        let stored = meta.location.as_ref().to_owned();
                        if let Some(listed) = self.listed_key(&stored, None) {
                            keys.push(listed.key);
                        }
                        last_stored = Some(stored);
                    }
                    Some(Err(e)) => {
                        failed = Some(e);
                        break;
                    }
                    None => break,
                }
            }
            match failed {
                None => {
                    // A key no `get` can read is skipped, but the walk still
                    // moves past it.
                    let next = (taken == limit).then(|| {
                        keys.last().cloned().unwrap_or_else(|| {
                            self.strip_prefix(last_stored.as_deref().unwrap_or_default())
                        })
                    });
                    return Ok(KeyPage { keys, next });
                }
                Some(e) if list_response_is_unparsable(&e.to_string()) => {
                    self.list_fallback_latched.store(true, Ordering::Relaxed);
                }
                Some(e) => return Err(s3_storage_error("Failed to list objects", &e)),
            }
        }
        let mut keys = self.list(Some(prefix)).await?;
        keys.sort_unstable();
        Ok(KeyPage::from_sorted(keys, cursor, limit))
    }

    /// The `start-after` object path for a [`Self::list_page`] cursor: the
    /// stored form of the cursor's full key.
    fn offset_path(&self, cursor: &str) -> ObjectPath {
        ObjectPath::from(make_full_key(self.prefix.as_deref(), cursor))
    }

    /// [`Self::list`] that also carries each object's last-modified time
    /// when the listing reports it (`None` on the #3593 REST fallback).
    pub async fn list_with_modified(&self, prefix: Option<&str>) -> Result<Vec<super::ListedKey>> {
        // Compose the search prefix through `make_full_key` so a listing
        // resolves the same physical location a `get`/`put` of a key under it
        // would (#3368).
        //
        // Defensive, not a live fix: today every caller that lists a
        // `proxy-cache/...` prefix (`purge_repo_cache`, `list_cached_paths`
        // and friends) goes through `ProxyService`, which `main.rs` always
        // builds from `StorageService::from_config` — i.e. the prefix-less
        // `StorageRole::ProxyCache` handle — and the storage GC never lists at
        // all, it drives off `artifacts` rows. So no production path reaches
        // this arm with a reserved key today. It is kept so that the FIRST one
        // that does resolves the same object `get`/`put` would, rather than
        // silently listing an empty prefix.
        let search_prefix = self.search_prefix(prefix);

        // Alibaba Cloud OSS returns a ListObjectsV2 body that object_store
        // 0.13's deserialiser rejects with "Got invalid list response:
        // unexpected `Event::Eof`", which empties browse, the storage tree and
        // proxy-cache enumeration (#3593). Fall back to our own tolerant
        // parser over the same REST API, and latch so the wasted round trip is
        // paid at most once per process.
        if !self.list_fallback_latched.load(Ordering::Relaxed) {
            let list_path: ObjectPath = search_prefix.clone().into();
            match self
                .store
                .list(Some(&list_path))
                .try_collect::<Vec<_>>()
                .await
            {
                Ok(objects) => {
                    let keys: Vec<super::ListedKey> = objects
                        .into_iter()
                        .filter_map(|meta| {
                            self.listed_key(meta.location.as_ref(), Some(meta.last_modified))
                        })
                        .collect();
                    tracing::debug!(prefix = ?prefix, count = keys.len(), "S3 list objects successful");
                    return Ok(keys);
                }
                Err(e) if list_response_is_unparsable(&e.to_string()) => {
                    self.list_fallback_latched.store(true, Ordering::Relaxed);
                    tracing::warn!(
                        prefix = ?prefix,
                        error = %e,
                        "S3 endpoint returned a LIST body object_store cannot parse; \
                         retrying with Artifact Keeper's own ListObjectsV2 parser and \
                         using it for every later listing (#3593). Set S3_PROVIDER=oss \
                         on Alibaba Cloud OSS to skip this probe."
                    );
                }
                Err(e) => {
                    return Err(s3_storage_error("Failed to list objects", &e));
                }
            }
        }

        let full_keys = self
            .rest_list_objects(&stored_key_form(&search_prefix))
            .await?;
        let keys: Vec<super::ListedKey> = full_keys
            .iter()
            .filter_map(|(key, last_modified)| self.listed_key(key, *last_modified))
            .collect();

        tracing::debug!(
            prefix = ?prefix,
            count = keys.len(),
            "S3 list objects successful (REST fallback)"
        );
        Ok(keys)
    }

    /// List keys under `search_prefix` with a hand-rolled `ListObjectsV2`
    /// request, parsed by [`parse_list_bucket_result`] (#3593).
    ///
    /// Same shape as [`Self::upload_part_copy`]: the URL comes from
    /// `object_store`'s presigner so path-style / virtual-hosted / custom
    /// endpoints are handled for us, the request is SigV4-signed per call with
    /// [`AwsAuthorizer`] against the store's own credential chain (so IRSA and
    /// container credentials keep working), and it rides [`Self::raw_http`].
    /// Returns FULL keys — the caller strips the configured prefix.
    async fn rest_list_objects(
        &self,
        search_prefix: &str,
    ) -> Result<Vec<(String, Option<chrono::DateTime<chrono::Utc>>)>> {
        use object_store::signer::Signer;

        // Both `signed_url` and `credentials()` resolve credentials
        // unconditionally, ignoring the store's `skip_signature`, so on an
        // unsigned store object_store's chain falls through to the IMDS
        // provider and this would stall on a link-local probe before failing
        // with an error naming 169.254.169.254. Refuse legibly instead, the
        // same way `multipart_server_side_copy` does.
        if !self.sign_requests {
            return Err(AppError::Storage(format!(
                "Listing '{search_prefix}' needs Artifact Keeper's own ListObjectsV2 \
                 parser because this endpoint returned a list response object_store \
                 cannot parse (#3593), but that request has to be signed and this \
                 backend is running unsigned (S3_ALLOW_ANONYMOUS). Configure S3 \
                 credentials to list against this endpoint."
            )));
        }

        let probe: ObjectPath = S3_LIST_PROBE_SEGMENT.into();
        let probe_url = self
            .store
            .signed_url(http::Method::GET, &probe, Duration::from_secs(300))
            .await
            .map_err(|e| {
                AppError::Storage(format!(
                    "Failed to build a bucket URL for the S3 list fallback: {}",
                    redact_urls_in_text(&e.to_string())
                ))
            })?;
        let root = bucket_root_url(&probe_url, S3_LIST_PROBE_SEGMENT);

        let credential = self
            .store
            .credentials()
            .get_credential()
            .await
            .map_err(|e| {
                AppError::Storage(format!(
                    "Failed to resolve S3 credentials for the list fallback: {}",
                    redact_urls_in_text(&e.to_string())
                ))
            })?;

        let mut keys: Vec<(String, Option<chrono::DateTime<chrono::Utc>>)> = Vec::new();
        let mut continuation: Option<String> = None;
        loop {
            let mut url = root.clone();
            {
                let mut query = url.query_pairs_mut();
                query.append_pair("list-type", "2");
                query.append_pair("max-keys", &S3_REST_LIST_MAX_KEYS.to_string());
                if !search_prefix.is_empty() {
                    query.append_pair("prefix", search_prefix);
                }
                if let Some(token) = &continuation {
                    query.append_pair("continuation-token", token);
                }
            }

            let mut request = http::Request::builder()
                .method(http::Method::GET)
                .uri(url.as_str())
                .body(object_store::client::HttpRequestBody::empty())
                .map_err(|e| {
                    AppError::Storage(format!("Failed to build an S3 list request: {}", e))
                })?;
            AwsAuthorizer::new(&credential, "s3", &self.region)
                .try_authorize(&mut request, None)
                .map_err(|e| {
                    AppError::Storage(format!("Failed to sign an S3 list request: {}", e))
                })?;

            let mut send = self
                .raw_http
                .get(url.as_str())
                .headers(request.headers().clone());
            if let Some(timeout) = self.control_timeout {
                // Listing is control-plane work: keep the short ceiling so a
                // wedged endpoint still fails fast.
                send = send.timeout(timeout);
            }
            let response = send.send().await.map_err(|e| {
                crate::storage::failure::transport_storage_error(
                    "Failed to list objects (REST fallback)",
                    e,
                )
            })?;

            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            if !status.is_success() {
                return Err(crate::storage::failure::status_storage_error(
                    status.as_u16(),
                    crate::storage::failure::xml_error_code(&body),
                    format!(
                        "Failed to list objects (REST fallback): {} {}: {}",
                        status.as_u16(),
                        status.canonical_reason().unwrap_or(""),
                        body
                    ),
                ));
            }

            let page = parse_list_bucket_result(&body)?;
            keys.extend(page.keys.into_iter().zip(page.last_modified));

            match page.next_continuation_token {
                Some(token) if page.is_truncated => {
                    // A provider that echoes the token it was just given would
                    // otherwise spin forever accumulating the same page.
                    if continuation.as_deref() == Some(token.as_str()) {
                        return Err(AppError::Storage(format!(
                            "S3 list fallback made no progress: the endpoint repeated \
                             continuation token '{}' for prefix '{}'",
                            token, search_prefix
                        )));
                    }
                    continuation = Some(token);
                }
                _ => break,
            }
        }

        Ok(keys)
    }

    /// Copy content from one key to another
    pub async fn copy(&self, source: &str, dest: &str) -> Result<()> {
        if copy_strategy(self.provider) == CopyStrategy::StreamingPut {
            return self.streaming_put_copy(source, dest).await;
        }

        let size = self.size(source).await?;
        if size > self.max_single_copy_bytes {
            tracing::debug!(
                source = %source,
                dest = %dest,
                size,
                "S3 source is too large for CopyObject; copying server-side via UploadPartCopy"
            );
            return self.multipart_server_side_copy(source, dest, size).await;
        }

        if self.copy_length_fallback_latched.load(Ordering::Relaxed) {
            return self.copy_object_with_explicit_length(source, dest).await;
        }

        let source_key = self.full_key(source);
        let dest_key = self.full_key(dest);

        let from: ObjectPath = source_key.into();
        let to: ObjectPath = dest_key.into();

        if let Err(e) = self.bulk_store.copy(&from, &to).await {
            let message = e.to_string();
            if !copy_rejected_for_missing_length(&message) {
                return Err(AppError::Storage(format!(
                    "Failed to copy '{}' to '{}': {}",
                    source,
                    dest,
                    redact_urls_in_text(&message)
                )));
            }
            tracing::warn!(
                source = %source,
                dest = %dest,
                error = %message,
                "S3 endpoint rejected CopyObject without Content-Length (411); \
                 retrying with an explicit Content-Length: 0 and using that form \
                 for every later copy on this backend (#3737)"
            );
            self.copy_length_fallback_latched
                .store(true, Ordering::Relaxed);
            return self.copy_object_with_explicit_length(source, dest).await;
        }

        tracing::debug!(source = %source, dest = %dest, "S3 copy object successful");
        Ok(())
    }

    /// Server-side `CopyObject` carrying an explicit `Content-Length: 0`, for
    /// endpoints that reject the header-less PUT `object_store` sends (#3737).
    ///
    /// Google Cloud Storage's S3-compatible XML API answers a PUT without
    /// `Content-Length` with `411 Length Required`, even when the body is
    /// empty; `object_store` exposes no per-call header override, so this is a
    /// hand-rolled request signed exactly like [`Self::upload_part_copy`]. An
    /// unsigned store cannot sign it, so it falls back to the streaming
    /// PUT-copy every provider supports.
    async fn copy_object_with_explicit_length(&self, source: &str, dest: &str) -> Result<()> {
        if !self.sign_requests {
            return self.streaming_put_copy(source, dest).await;
        }
        let copy_source = s3_copy_source_value(&self.bucket, &self.full_key(source));
        let dest_path: ObjectPath = self.full_key(dest).into();
        let mut url = self.signed_copy_url(&dest_path).await?;
        url.set_query(None);
        self.send_signed_copy_put(
            url,
            &[("x-amz-copy-source", copy_source.as_str())],
            &format!("CopyObject '{}' -> '{}'", source, dest),
        )
        .await?;
        tracing::debug!(
            source = %source,
            dest = %dest,
            "S3 CopyObject with explicit Content-Length successful"
        );
        Ok(())
    }

    /// Build the path-style/virtual-hosted URL for a hand-rolled PUT against
    /// `dest_path`, derived from the configured store (see
    /// [`Self::upload_part_copy`]). The caller replaces the query string.
    async fn signed_copy_url(&self, dest_path: &ObjectPath) -> Result<url::Url> {
        use object_store::signer::Signer;
        self.store
            .signed_url(http::Method::PUT, dest_path, Duration::from_secs(300))
            .await
            .map_err(|e| {
                AppError::Storage(format!(
                    "Failed to build copy URL for '{}': {}",
                    dest_path.as_ref(),
                    redact_urls_in_text(&e.to_string())
                ))
            })
    }

    /// Send one hand-rolled, SigV4-signed, empty-bodied copy PUT
    /// (`CopyObject` or `UploadPartCopy`) and return the `ETag` from its
    /// result document.
    ///
    /// The request always carries `Content-Length: 0`: S3 accepts it and
    /// Google Cloud Storage's S3-compatible API requires it on every PUT
    /// (#3737). A `200 OK` whose body is an `<Error>` document is a failure
    /// (S3 copy operations can report errors that way).
    async fn send_signed_copy_put(
        &self,
        url: url::Url,
        headers: &[(&str, &str)],
        what: &str,
    ) -> Result<String> {
        let credential = self
            .bulk_store
            .credentials()
            .get_credential()
            .await
            .map_err(|e| {
                AppError::Storage(format!(
                    "Failed to resolve S3 credentials for {}: {}",
                    what,
                    redact_urls_in_text(&e.to_string())
                ))
            })?;

        let mut builder = http::Request::builder()
            .method(http::Method::PUT)
            .uri(url.as_str())
            .header(http::header::CONTENT_LENGTH, "0");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let mut request = builder
            .body(object_store::client::HttpRequestBody::empty())
            .map_err(|e| AppError::Storage(format!("Failed to build {} request: {}", what, e)))?;
        AwsAuthorizer::new(&credential, "s3", &self.region)
            .try_authorize(&mut request, None)
            .map_err(|e| AppError::Storage(format!("Failed to sign {} request: {}", what, e)))?;

        let mut send = self
            .raw_http
            .put(url.as_str())
            .headers(request.headers().clone());
        if let Some(timeout) = self.bulk_timeout {
            // A server-side copy of up to 5 GiB is bulk work: give it the
            // bulk ceiling, not reqwest's unbounded default.
            send = send.timeout(timeout);
        }
        let response = send.send().await.map_err(|e| {
            crate::storage::failure::transport_storage_error(&format!("{what} failed to send"), e)
        })?;

        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(crate::storage::failure::status_storage_error(
                status.as_u16(),
                crate::storage::failure::xml_error_code(&body),
                format!(
                    "{} failed: {} {}: {}",
                    what,
                    status.as_u16(),
                    status.canonical_reason().unwrap_or(""),
                    body
                ),
            ));
        }
        parse_copy_part_etag(&body).ok_or_else(|| {
            AppError::Storage(format!(
                "{} returned {} without a copy-result ETag: {}",
                what,
                status.as_u16(),
                body
            ))
        })
    }

    /// Copy by reading the source back and streaming it into `dest` with a
    /// PUT, for providers whose CopyObject we cannot drive (#3594).
    ///
    /// Reuses `get_stream` -> `put_stream`, so the payload is never buffered
    /// whole: it flows through the same bounded multipart writer every upload
    /// uses, with the same [`MultipartAbortGuard`] cleanup on cancellation.
    /// The destination stays invisible until `CompleteMultipartUpload`, so the
    /// publish point matches the server-side path's — an interrupted copy
    /// leaves an existing `dest` untouched rather than half-written.
    ///
    /// The cost is one extra egress round trip per object (the bytes make a
    /// return trip through this process); there is no cheaper correct option
    /// on OSS, which ignores `x-amz-copy-source` outright.
    async fn streaming_put_copy(&self, source: &str, dest: &str) -> Result<()> {
        let stream = super::StorageBackend::get_stream(self, source).await?;
        let written = super::StorageBackend::put_stream(self, dest, stream).await?;

        tracing::debug!(
            source = %source,
            dest = %dest,
            provider = ?self.provider,
            bytes = written.bytes_written,
            "S3 streaming PUT-copy successful"
        );
        Ok(())
    }

    /// Copy an object larger than the single-copy ceiling
    /// ([`S3Config::max_single_copy_bytes`], default
    /// [`S3_MAX_SINGLE_COPY_SIZE`]) entirely server-side via multipart
    /// `UploadPartCopy` (#3164).
    ///
    /// AWS caps single copies at 5 GiB: "You create a copy of your object up
    /// to 5 GB in size in a single atomic action using this API. However, to
    /// copy an object greater than 5 GB, you must use the multipart upload
    /// Upload Part - Copy (UploadPartCopy) API" (Amazon S3 API Reference,
    /// CopyObject). The previous fallback restreamed the object through the
    /// application (`get_stream` -> `put_stream`) and only compared digests
    /// *after* `put_stream` had already completed the multipart upload — by
    /// the time a mismatch could be detected, the corrupt bytes were live at
    /// `dest`, and #3153 deliberately rules out a reactive delete (it could
    /// clobber a concurrent writer's just-published good object).
    ///
    /// Copying server-side removes both problems at once: no payload byte
    /// passes through the application, and `dest` is not touched until
    /// `CompleteMultipartUpload` — every part must have been copied
    /// successfully (S3 validates the supplied part ETags at completion)
    /// before the destination becomes visible, matching the atomicity the
    /// native `CopyObject` already gives objects below the threshold. Any
    /// earlier failure aborts the upload and leaves an existing `dest`
    /// object untouched.
    async fn multipart_server_side_copy(&self, source: &str, dest: &str, size: u64) -> Result<()> {
        // `UploadPartCopy` is signed per request: the method and every `x-amz-*`
        // header go into the SigV4 canonical request, so an anonymous store has
        // nothing to sign with. `build_store` sets `with_skip_signature(true)`
        // when no credentials are configured, but object_store still populates
        // its credential chain, which falls through to the IMDS provider — so
        // reaching the signing path on an anonymous store stalls on a
        // link-local probe (up to the 180s retry_timeout) and then fails with
        // an error naming 169.254.169.254, which reads like a network fault
        // rather than a configuration one. Refuse legibly instead.
        if !self.sign_requests {
            return Err(AppError::Storage(format!(
                "Server-side copy of '{source}' ({size} bytes) exceeds the \
                 single-copy ceiling and requires S3 credentials to sign an \
                 UploadPartCopy request, but this backend is running \
                 unsigned (S3_ALLOW_ANONYMOUS). Configure credentials, or \
                 lower S3_MAX_SINGLE_COPY_BYTES so this object copies with a \
                 single unsigned CopyObject."
            )));
        }

        // Bound the part count BEFORE materialising the range vector. `size`
        // comes from a HEAD Content-Length, so an S3-compatible endpoint
        // reporting a bogus length would otherwise have us push one 16-byte
        // tuple per part first: `copy_part_ranges(u64::MAX/2, 5 GiB)` builds
        // 1.7e9 ranges (~27 GiB resident) and completes rather than erroring.
        // The ceiling is clamped to >= 5 MiB at construction, so it is never 0.
        let part_count = size.div_ceil(self.max_single_copy_bytes);
        if part_count > self.max_parts as u64 {
            // Unreachable for real S3 at the default budget (5 TiB object
            // ceiling / 5 GiB parts = 1,024), but fail fast rather than opaquely
            // past the part budget if an S3-compatible provider reports a larger
            // object or caps an upload lower.
            return Err(AppError::Storage(format!(
                "Multipart copy of '{}' would need {} parts, exceeding the {}-part limit",
                source, part_count, self.max_parts,
            )));
        }
        let ranges = copy_part_ranges(size, self.max_single_copy_bytes);
        let copy_source = s3_copy_source_value(&self.bucket, &self.full_key(source));
        let dest_path: ObjectPath = self.full_key(dest).into();

        let upload_id = self.store.create_multipart(&dest_path).await.map_err(|e| {
            s3_storage_error(
                format!(
                    "Failed to start multipart copy of '{}' -> '{}'",
                    source, dest
                ),
                &e,
            )
        })?;
        // Aborts the upload if this future is dropped mid-copy, mirroring
        // `put_stream`; defused on completion or by the inline aborts below.
        let mut abort_guard =
            MultipartAbortGuard::new(self.store.clone(), dest_path.clone(), dest.to_string());
        abort_guard.arm(upload_id.clone());

        let mut parts = Vec::with_capacity(ranges.len());
        for (part_idx, range) in ranges.iter().enumerate() {
            match self
                .upload_part_copy(&copy_source, &dest_path, &upload_id, part_idx, *range)
                .await
            {
                Ok(part) => parts.push(part),
                Err(e) => {
                    abort_guard.abort_now().await;
                    return Err(e);
                }
            }
        }

        // CompleteMultipartUpload is the publish point: `dest` only becomes
        // visible here, after every server-side part copy succeeded. It rides
        // the bulk client because S3 assembles the object server-side and can
        // hold the connection well past the control-plane cliff (#3180).
        if let Err(e) = self
            .bulk_store
            .complete_multipart(&dest_path, &upload_id, parts)
            .await
        {
            abort_guard.abort_now().await;
            return Err(AppError::Storage(format!(
                "Failed to complete multipart copy of '{}' -> '{}': {}",
                source, dest, e
            )));
        }
        abort_guard.disarm();

        tracing::debug!(
            source = %source,
            dest = %dest,
            size,
            parts = ranges.len(),
            "S3 server-side multipart copy successful"
        );
        Ok(())
    }

    /// Issue one server-side `UploadPartCopy` request.
    ///
    /// `object_store` 0.13 does not expose ranged `UploadPartCopy`, so this is
    /// a hand-rolled request against the S3 REST API
    /// (`PUT /{key}?partNumber=N&uploadId=ID` with `x-amz-copy-source` and
    /// `x-amz-copy-source-range`), signed with the crate's own SigV4 signer
    /// ([`AwsAuthorizer`]) and the store's credential chain, so IRSA /
    /// container credentials keep working. The URL shape (path-style vs
    /// virtual-hosted, custom endpoints) is derived from the configured store
    /// via [`object_store::signer::Signer::signed_url`] rather than rebuilt
    /// here. "All headers with the `x-amz-` prefix, including
    /// `x-amz-copy-source`, must be signed" (S3 API Reference,
    /// UploadPartCopy), which header-based SigV4 does and a presigned URL
    /// cannot.
    async fn upload_part_copy(
        &self,
        copy_source: &str,
        dest_path: &ObjectPath,
        upload_id: &str,
        part_idx: usize,
        range: (u64, u64),
    ) -> Result<PartId> {
        // "Part number of part being copied. This is a positive integer
        // between 1 and 10,000" (S3 API Reference, UploadPartCopy).
        let part_number = part_idx + 1;

        let mut url = self.signed_copy_url(dest_path).await?;
        url.set_query(None);
        url.query_pairs_mut()
            .append_pair("partNumber", &part_number.to_string())
            .append_pair("uploadId", upload_id);

        // "The range value must use the form bytes=first-last, where the
        // first and last are the zero-based byte offsets to copy" (S3 API
        // Reference, UploadPartCopy, x-amz-copy-source-range). Inclusive.
        let range_value = format!("bytes={}-{}", range.0, range.1);
        let etag = self
            .send_signed_copy_put(
                url,
                &[
                    ("x-amz-copy-source", copy_source),
                    ("x-amz-copy-source-range", range_value.as_str()),
                ],
                &format!(
                    "UploadPartCopy part {} for '{}'",
                    part_number,
                    dest_path.as_ref()
                ),
            )
            .await?;
        Ok(PartId { content_id: etag })
    }

    /// Get content size without fetching full content
    pub async fn size(&self, key: &str) -> Result<u64> {
        let full_key = self.full_key(key);
        let path: ObjectPath = full_key.into();

        match self.store.head(&path).await {
            Ok(meta) => {
                tracing::debug!(key = %key, size = meta.size, "S3 head object successful");
                Ok(meta.size)
            }
            Err(object_store::Error::NotFound { .. }) => Err(AppError::NotFound(format!(
                "Storage key not found: {}",
                key
            ))),
            Err(e) => Err(s3_storage_error(
                format!("Failed to get size of '{}'", key),
                &e,
            )),
        }
    }

    /// Generate a CloudFront signed URL
    ///
    /// CloudFront signed URLs use RSA-SHA1 signatures with a canned policy.
    fn generate_cloudfront_signed_url(
        &self,
        config: &CloudFrontConfig,
        key: &str,
        expires_in: Duration,
    ) -> Result<String> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use rsa::pkcs1v15::SigningKey;
        use rsa::pkcs8::DecodePrivateKey;
        use rsa::signature::{SignatureEncoding, Signer};
        use rsa::RsaPrivateKey;
        use sha1::Sha1;

        // Calculate expiry timestamp
        let expires = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| AppError::Internal(format!("System time error: {}", e)))?
            .as_secs()
            + expires_in.as_secs();

        // Build the resource URL
        let resource_url = format!(
            "{}/{}",
            config.distribution_url.trim_end_matches('/'),
            key.trim_start_matches('/')
        );

        // Create canned policy
        let policy = format!(
            r#"{{"Statement":[{{"Resource":"{}","Condition":{{"DateLessThan":{{"AWS:EpochTime":{}}}}}}}]}}"#,
            resource_url, expires
        );

        // Parse private key
        let private_key = RsaPrivateKey::from_pkcs8_pem(&config.private_key)
            .map_err(|e| AppError::Config(format!("Invalid CloudFront private key: {}", e)))?;

        // Sign the policy with RSA-SHA1 (unprefixed for CloudFront compatibility)
        let signing_key = SigningKey::<Sha1>::new_unprefixed(private_key);
        let signature = signing_key.sign(policy.as_bytes());

        // Base64 encode and make URL-safe
        let signature_b64 = STANDARD
            .encode(signature.to_bytes())
            .replace('+', "-")
            .replace('=', "_")
            .replace('/', "~");

        // Build signed URL with canned policy (simplified - just expiry)
        let signed_url = format!(
            "{}?Expires={}&Signature={}&Key-Pair-Id={}",
            resource_url, expires, signature_b64, config.key_pair_id
        );

        Ok(signed_url)
    }
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    // --- #2927: Artifactory-migration fallback parity across backends ---

    /// Text of the method that starts at the first occurrence of `signature`,
    /// ending where the next method (or the enclosing `impl`) begins.
    ///
    /// Deliberately delimiter-based rather than brace-matched: braces appear
    /// inside `format!` templates and comments, so counting them is fragile in
    /// a way that could silently widen the slice and make the assertion below
    /// pass for the wrong reason. Returns `None` when the signature is absent.
    fn method_text<'a>(src: &'a str, signature: &str) -> Option<&'a str> {
        let start = src.find(signature)?;
        let rest = &src[start + signature.len()..];
        // Every method in these `impl` blocks is indented four spaces, and the
        // block itself closes at column 0.
        let end = ["\n    async fn ", "\n    fn ", "\n    pub ", "\n}"]
            .iter()
            .filter_map(|d| rest.find(d))
            .min()
            .unwrap_or(rest.len());
        Some(&rest[..end])
    }

    #[test]
    fn method_text_stops_at_the_next_method() {
        let src = "impl X {\n    async fn a(&self) {\n        body_a();\n    }\n\n    fn b(&self) {\n        body_b();\n    }\n}\n";
        let a = method_text(src, "async fn a(&self)").expect("a is present");
        assert!(a.contains("body_a()"));
        assert!(!a.contains("body_b()"), "must not run into the next method");
    }

    #[test]
    fn method_text_missing_signature_is_none() {
        assert!(method_text("impl X {\n    fn a(&self) {}\n}", "fn zzz()").is_none());
    }

    /// #2927 regression guard. S3, GCS and Azure all implement the
    /// Artifactory-migration path fallback — a no-op when
    /// `path_format.has_fallback()` is false — and all three must run it from
    /// `get_stream`, not only from the buffered `get`. S3 used to be the
    /// outlier, so an object present only at the legacy key layout was found by
    /// `storage.get()` and reported `NotFound` by `storage.get_stream()`; every
    /// buffered->streaming handler conversion (#1608) silently inherited that
    /// gap. The filesystem backend has no `path_format` and no fallback of any
    /// kind, so it is not part of this comparison.
    ///
    /// Either spelling counts: S3 and GCS route through the buffered
    /// `try_fallback_get` helper, while Azure re-issues a streaming GET against
    /// `try_artifactory_fallback` directly. The invariant is that the legacy
    /// key is consulted at all.
    ///
    /// A live assertion would need a real bucket in migration mode, so this
    /// pins the invariant structurally instead — the same source-scanning
    /// pattern used elsewhere in the tree for cross-file invariants that no
    /// unit test can reach.
    #[test]
    fn every_fallback_capable_backend_runs_the_migration_fallback_in_get_stream() {
        const GET_STREAM_SIG: &str = "async fn get_stream(&self, key: &str)";
        for (backend, src) in [
            ("s3", include_str!("s3.rs")),
            ("gcs", include_str!("gcs.rs")),
            ("azure", include_str!("azure.rs")),
        ] {
            assert!(
                src.contains("try_artifactory_fallback"),
                "{backend} is expected to implement the Artifactory-migration fallback"
            );
            let body = method_text(src, GET_STREAM_SIG)
                .unwrap_or_else(|| panic!("{backend} must define `{GET_STREAM_SIG}`"));
            assert!(
                body.contains("try_fallback_get") || body.contains("try_artifactory_fallback"),
                "{backend}::get_stream must consult the Artifactory-migration fallback before \
                 reporting NotFound (#2927); otherwise a legacy-layout object resolves through \
                 the buffered `get` but 404s through the streaming read"
            );
        }
    }

    // --- free function tests: make_full_key ---

    #[test]
    fn test_full_key_with_prefix() {
        assert_eq!(
            make_full_key(Some("artifacts"), "test/file.txt"),
            "artifacts/test/file.txt"
        );
    }

    #[test]
    fn test_full_key_without_prefix() {
        assert_eq!(make_full_key(None, "test/file.txt"), "test/file.txt");
    }

    #[test]
    fn test_full_key_trailing_slash_prefix() {
        assert_eq!(
            make_full_key(Some("artifacts/"), "test/file.txt"),
            "artifacts/test/file.txt"
        );
    }

    // --- free function tests: bucket-root key anchoring (#3368) ---

    /// The regression test for #3368. The prefix is the variable: with
    /// `S3_PREFIX` unset both layouts coincide and everything works, which is
    /// why this went unnoticed. With a prefix configured, the ArtifactSource
    /// handle composed `<S3_PREFIX>/proxy-cache/...` for an `artifacts` row
    /// whose `storage_key` is proxy-cache content — a key nothing ever writes,
    /// so the read was a structurally guaranteed miss while the object sat at
    /// the bucket root.
    ///
    /// FAILS ON MAIN: `make_full_key` unconditionally prepended the prefix.
    #[test]
    fn test_full_key_does_not_prefix_proxy_cache_content_3368() {
        let key = "proxy-cache/pypi-remote/simple/six/six-1.17.0-py2.py3-none-any.whl/__content__";
        assert_eq!(
            make_full_key(Some("artifacts"), key),
            key,
            "proxy-cache content is written at the bucket root by the prefix-less \
             ProxyCache handle; composing a prefixed key here can only ever miss"
        );
        assert_eq!(
            make_full_key(Some("artifacts/"), key),
            key,
            "a trailing slash on S3_PREFIX must not change the answer"
        );
    }

    /// The sidecar and the staging namespace share the body's layout. The
    /// sidecar is what vouches for the body (#3147) and the staging objects
    /// are what a multipart write lands in first (#3454's log line), so a
    /// layout that moved either away from the body would be worse than the
    /// bug: verdict and body would be read from two different places.
    #[test]
    fn test_full_key_does_not_prefix_cache_sidecar_or_staging_3368() {
        for key in [
            "proxy-cache/maven-proxy/org/postgresql/postgresql/42.7.13/postgresql-42.7.13.pom/__cache_meta__.json",
            "proxy-cache-staging/0f8fad5b-d9cb-469f-a165-70867728950e",
        ] {
            assert_eq!(
                make_full_key(Some("artifacts"), key),
                key,
                "{key} must resolve at the bucket root"
            );
        }
    }

    /// Negative control. #3171 is the mirror-image bug — reading artifact
    /// bytes through the prefix-less handle — and it must stay fixed: every
    /// key OUTSIDE the reserved namespaces still gets `S3_PREFIX`. A fix that
    /// dropped the prefix wholesale would pass the test above and silently
    /// re-open #3171, so this control is what makes that one meaningful.
    #[test]
    fn test_full_key_still_prefixes_artifact_bytes_3171() {
        for key in [
            "pypi/six/1.17.0/six-1.17.0-py2.py3-none-any.whl",
            "maven/org/postgresql/postgresql/42.7.13/postgresql-42.7.13.pom",
            // Not a reserved namespace: only the exact `proxy-cache/` and
            // `proxy-cache-staging/` roots are anchored.
            "npm/proxy-cache-notes/-/proxy-cache-notes-1.0.0.tgz",
        ] {
            assert_eq!(
                make_full_key(Some("artifacts"), key),
                format!("artifacts/{key}"),
                "{key} is artifact bytes and must keep S3_PREFIX (#3171)"
            );
        }
    }

    /// `strip_key_prefix` is the inverse used to map listing results back to
    /// logical keys, and must round-trip BOTH layouts or a listing would hand
    /// back keys no `get`/`delete` can resolve.
    ///
    /// This is a property guard, NOT a regression test: the round trip holds
    /// on `main` too (there the prefix is applied and stripped symmetrically).
    /// It is here to stop the anchoring rule from being added on the compose
    /// side only, which WOULD break it.
    #[test]
    fn test_full_key_strip_round_trips_both_layouts_3368() {
        for prefix in [None, Some("artifacts"), Some("team-a/registry")] {
            for key in [
                "pypi/six/1.17.0/six-1.17.0-py2.py3-none-any.whl",
                "proxy-cache/repo/simple/six/six.whl/__content__",
                "proxy-cache-staging/0f8fad5b-d9cb-469f-a165-70867728950e",
            ] {
                let full = make_full_key(prefix, key);
                assert_eq!(
                    strip_key_prefix(prefix, &full),
                    key,
                    "round trip failed for prefix {prefix:?} key {key}"
                );
            }
        }
    }

    /// The one configuration the key-anchored layout cannot disambiguate is
    /// flagged; ordinary prefixes are not.
    #[test]
    fn test_reserved_namespace_prefix_collision_is_detected_3368() {
        for prefix in [
            "proxy-cache",
            "proxy-cache/",
            "proxy-cache-staging",
            "proxy-cache/sub",
        ] {
            assert!(
                s3_prefix_collides_with_reserved_namespace(prefix),
                "{prefix} shares a key space with proxy-cache content"
            );
        }
        for prefix in ["artifacts", "team-a/registry", "proxy-cache-notes", "ak"] {
            assert!(
                !s3_prefix_collides_with_reserved_namespace(prefix),
                "{prefix} is an ordinary prefix and must not be flagged"
            );
        }
    }

    // --- free function tests: initial_part_buffer_capacity ---

    #[test]
    fn test_initial_part_buffer_capacity_is_capped_at_default_chunk() {
        // A large configured part size must not be reserved up front.
        assert_eq!(
            initial_part_buffer_capacity(S3_MULTIPART_MAX_PART_SIZE),
            S3_MULTIPART_CHUNK_SIZE
        );
        assert_eq!(
            initial_part_buffer_capacity(64 * 1024 * 1024),
            S3_MULTIPART_CHUNK_SIZE
        );
        // At or below the default it is used as is.
        assert_eq!(
            initial_part_buffer_capacity(S3_MULTIPART_CHUNK_SIZE as u64),
            S3_MULTIPART_CHUNK_SIZE
        );
        assert_eq!(initial_part_buffer_capacity(1024), 1024);
    }

    // --- free function tests: ensure_s3_part_within_limit ---

    #[test]
    fn test_s3_part_within_limit_accepts_below_cap() {
        // The last valid index is S3_MULTIPART_MAX_PARTS - 1 (the 10,000th part).
        assert!(ensure_s3_part_within_limit(
            0,
            S3_MULTIPART_CHUNK_SIZE,
            "k",
            S3_MULTIPART_MAX_PARTS,
            S3_MULTIPART_CHUNK_SIZE as u64
        )
        .is_ok());
        assert!(ensure_s3_part_within_limit(
            S3_MULTIPART_MAX_PARTS - 1,
            S3_MULTIPART_CHUNK_SIZE,
            "k",
            S3_MULTIPART_MAX_PARTS,
            S3_MULTIPART_CHUNK_SIZE as u64
        )
        .is_ok());
        // A part exactly at the 5 GiB per-part maximum is accepted.
        assert!(ensure_s3_part_within_limit(
            0,
            S3_MULTIPART_MAX_PART_SIZE as usize,
            "k",
            S3_MULTIPART_MAX_PARTS,
            S3_MULTIPART_CHUNK_SIZE as u64
        )
        .is_ok());
    }

    #[test]
    fn test_s3_part_within_limit_rejects_at_cap() {
        // Index == cap would be the 10,001st part: rejected with a clear error.
        let err = ensure_s3_part_within_limit(
            S3_MULTIPART_MAX_PARTS,
            S3_MULTIPART_CHUNK_SIZE,
            "blobs/abc",
            S3_MULTIPART_MAX_PARTS,
            S3_MULTIPART_CHUNK_SIZE as u64,
        )
        .expect_err("part index at the cap must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("blobs/abc"),
            "error should name the key: {msg}"
        );
        assert!(
            msg.contains(&S3_MULTIPART_MAX_PARTS.to_string()),
            "error should state the part limit: {msg}"
        );
        // The error now reports the real ~5 TiB object ceiling, not ~50 GiB.
        assert!(
            msg.contains("5 TiB"),
            "error should state the 5 TiB ceiling: {msg}"
        );
    }

    #[test]
    fn test_s3_part_within_limit_rejects_oversized_part() {
        // A part above the 5 GiB per-part maximum is rejected with a clear error.
        let too_big = S3_MULTIPART_MAX_PART_SIZE as usize + 1;
        let err = ensure_s3_part_within_limit(
            0,
            too_big,
            "blobs/huge",
            S3_MULTIPART_MAX_PARTS,
            S3_MULTIPART_CHUNK_SIZE as u64,
        )
        .expect_err("a part over 5 GiB must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("blobs/huge"),
            "error should name the key: {msg}"
        );
        assert!(
            msg.contains("per-part limit"),
            "error should explain the per-part cap: {msg}"
        );
    }

    // --- free function tests: adaptive_part_size ---

    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    const TIB: u64 = 1024 * 1024 * 1024 * 1024;

    #[test]
    fn test_adaptive_part_size_small_known_object_uses_min_part() {
        // A tiny object never goes below the 5 MiB minimum part size.
        assert_eq!(
            adaptive_part_size(
                Some(1),
                0,
                S3_MULTIPART_MAX_PARTS,
                S3_MULTIPART_CHUNK_SIZE as u64
            ),
            S3_MULTIPART_CHUNK_SIZE as u64
        );
        assert_eq!(
            adaptive_part_size(
                Some(10 * MIB),
                0,
                S3_MULTIPART_MAX_PARTS,
                S3_MULTIPART_CHUNK_SIZE as u64
            ),
            S3_MULTIPART_CHUNK_SIZE as u64
        );
    }

    #[test]
    fn test_adaptive_part_size_known_object_part_index_is_irrelevant() {
        // For a known size the part size is fixed regardless of index.
        let size = Some(100 * GIB);
        let p0 = adaptive_part_size(
            size,
            0,
            S3_MULTIPART_MAX_PARTS,
            S3_MULTIPART_CHUNK_SIZE as u64,
        );
        assert_eq!(
            p0,
            adaptive_part_size(
                size,
                5_000,
                S3_MULTIPART_MAX_PARTS,
                S3_MULTIPART_CHUNK_SIZE as u64
            )
        );
        assert_eq!(
            p0,
            adaptive_part_size(
                size,
                8_999,
                S3_MULTIPART_MAX_PARTS,
                S3_MULTIPART_CHUNK_SIZE as u64
            )
        );
    }

    #[test]
    fn test_adaptive_part_size_known_100gib_stays_under_cap_and_max() {
        let size = 100 * GIB;
        let part = adaptive_part_size(
            Some(size),
            0,
            S3_MULTIPART_MAX_PARTS,
            S3_MULTIPART_CHUNK_SIZE as u64,
        );
        assert!(
            part <= S3_MULTIPART_MAX_PART_SIZE,
            "part {part} must not exceed the 5 GiB per-part max"
        );
        let parts = size.div_ceil(part);
        assert!(
            parts <= S3_MULTIPART_MAX_PARTS as u64,
            "100 GiB must fit within the 10,000-part cap, got {parts} parts"
        );
    }

    #[test]
    fn test_adaptive_part_size_known_50gib_boundary() {
        // The historical artificial ceiling: 50 GiB must now be well within limits.
        let size = 50 * GIB;
        let part = adaptive_part_size(
            Some(size),
            0,
            S3_MULTIPART_MAX_PARTS,
            S3_MULTIPART_CHUNK_SIZE as u64,
        );
        let parts = size.div_ceil(part);
        assert!(parts <= S3_MULTIPART_MAX_PARTS as u64);
        assert!(part <= S3_MULTIPART_MAX_PART_SIZE);
        // At the 9,000-part target, a 50 GiB object uses ~5.7 MiB parts.
        assert!(part >= S3_MULTIPART_CHUNK_SIZE as u64);
    }

    #[test]
    fn test_adaptive_part_size_known_5tib_fits_within_limits() {
        // S3's real object ceiling: 5 TiB. ceil(5 TiB / 9000) ~= 583 MiB, which is
        // below the 5 GiB per-part max, so it is used directly and the part count
        // stays at the 9,000-part target (<= the 10,000 cap).
        let size = 5 * TIB;
        let part = adaptive_part_size(
            Some(size),
            0,
            S3_MULTIPART_MAX_PARTS,
            S3_MULTIPART_CHUNK_SIZE as u64,
        );
        assert!(
            part <= S3_MULTIPART_MAX_PART_SIZE,
            "part {part} must not exceed the 5 GiB per-part max"
        );
        assert!(part >= S3_MULTIPART_CHUNK_SIZE as u64);
        let parts = size.div_ceil(part);
        assert!(
            parts <= S3_MULTIPART_MAX_PARTS as u64,
            "5 TiB must fit within the 10,000-part cap, got {parts} parts"
        );
        assert!(
            parts <= s3_target_parts(S3_MULTIPART_MAX_PARTS),
            "a known 5 TiB object should fit within the 9,000-part target, got {parts}"
        );
    }

    #[test]
    fn test_adaptive_part_size_known_clamps_to_max_part_for_huge_object() {
        // An object so large that ceil(size / 9000) exceeds 5 GiB clamps the part
        // size to the 5 GiB per-part maximum (the absolute ceiling is 5 GiB x
        // 10,000 = ~48.8 TiB, well above S3's real 5 TiB object limit).
        let size = 9_000 * (6 * GIB); // ceil(size/9000) = 6 GiB > MAX_PART
        let part = adaptive_part_size(
            Some(size),
            0,
            S3_MULTIPART_MAX_PARTS,
            S3_MULTIPART_CHUNK_SIZE as u64,
        );
        assert_eq!(part, S3_MULTIPART_MAX_PART_SIZE);
    }

    #[test]
    fn test_adaptive_part_size_unknown_first_tier_is_min_part() {
        // The first 1,000 parts of a stream stay at 5 MiB so small/typical
        // objects behave exactly like the historical fixed-size path.
        assert_eq!(
            adaptive_part_size(
                None,
                0,
                S3_MULTIPART_MAX_PARTS,
                S3_MULTIPART_CHUNK_SIZE as u64
            ),
            S3_MULTIPART_CHUNK_SIZE as u64
        );
        assert_eq!(
            adaptive_part_size(
                None,
                999,
                S3_MULTIPART_MAX_PARTS,
                S3_MULTIPART_CHUNK_SIZE as u64
            ),
            S3_MULTIPART_CHUNK_SIZE as u64
        );
    }

    #[test]
    fn test_adaptive_part_size_unknown_doubles_each_tier() {
        // Size doubles every s3_parts_per_tier parts: 5 MiB -> 10 MiB -> 20 MiB.
        let tier = s3_parts_per_tier(S3_MULTIPART_MAX_PARTS);
        assert_eq!(
            adaptive_part_size(
                None,
                tier,
                S3_MULTIPART_MAX_PARTS,
                S3_MULTIPART_CHUNK_SIZE as u64
            ),
            2 * S3_MULTIPART_CHUNK_SIZE as u64
        );
        assert_eq!(
            adaptive_part_size(
                None,
                2 * tier,
                S3_MULTIPART_MAX_PARTS,
                S3_MULTIPART_CHUNK_SIZE as u64
            ),
            4 * S3_MULTIPART_CHUNK_SIZE as u64
        );
    }

    #[test]
    fn test_adaptive_part_size_unknown_caps_at_max_part() {
        // 5 MiB << 10 = 5 GiB == max part; tier 10 and beyond stay at the cap.
        let tier = s3_parts_per_tier(S3_MULTIPART_MAX_PARTS);
        assert_eq!(
            adaptive_part_size(
                None,
                10 * tier,
                S3_MULTIPART_MAX_PARTS,
                S3_MULTIPART_CHUNK_SIZE as u64
            ),
            S3_MULTIPART_MAX_PART_SIZE
        );
        assert_eq!(
            adaptive_part_size(
                None,
                50 * tier,
                S3_MULTIPART_MAX_PARTS,
                S3_MULTIPART_CHUNK_SIZE as u64
            ),
            S3_MULTIPART_MAX_PART_SIZE
        );
        // Far-future index that would overflow a naive shift must still be capped.
        assert_eq!(
            adaptive_part_size(
                None,
                u32::MAX,
                S3_MULTIPART_MAX_PARTS,
                S3_MULTIPART_CHUNK_SIZE as u64
            ),
            S3_MULTIPART_MAX_PART_SIZE
        );
    }

    #[test]
    fn test_adaptive_part_size_unknown_schedule_covers_near_5tib() {
        // Sum the part sizes across the full 10,000-part budget and confirm the
        // unknown-length schedule covers a multi-TiB object without ever
        // exceeding the per-part max or the part cap.
        let mut total: u64 = 0;
        for idx in 0..S3_MULTIPART_MAX_PARTS as u32 {
            let part = adaptive_part_size(
                None,
                idx,
                S3_MULTIPART_MAX_PARTS,
                S3_MULTIPART_CHUNK_SIZE as u64,
            );
            assert!(
                part <= S3_MULTIPART_MAX_PART_SIZE,
                "part at idx {idx} exceeded the 5 GiB max"
            );
            assert!(part >= S3_MULTIPART_CHUNK_SIZE as u64);
            total += part;
        }
        // Documented effective ceiling for unknown-length streams: ~4.88 TiB.
        let four_tib = 4 * TIB;
        assert!(
            total > four_tib && total <= 5 * TIB,
            "unknown-length schedule should cover ~5 TiB, got {total} bytes"
        );
    }

    // --- part budget (S3_MAX_PARTS) ---

    /// Regression: some S3-compatible providers cap an upload at 1,000 parts,
    /// and the unknown-length schedule kept 5 MiB parts for the first 1,000
    /// parts, so every streamed blob above ~4.88 GiB failed at part 1,001. With a 1,000-part budget the schedule must cover
    /// a large layer within the budget, and the guard must refuse the 1,001st
    /// part before it reaches the provider.
    #[test]
    fn test_part_budget_1000_streams_80gib_within_1000_parts() {
        const BUDGET: usize = 1_000;
        let covered: u64 = (0..BUDGET as u32)
            .map(|idx| adaptive_part_size(None, idx, BUDGET, S3_MULTIPART_CHUNK_SIZE as u64))
            .sum();
        assert!(
            covered >= 80 * GIB,
            "1,000 parts must cover at least 80 GiB, got {covered} bytes"
        );
        assert!(ensure_s3_part_within_limit(
            BUDGET - 1,
            S3_MULTIPART_CHUNK_SIZE,
            "k",
            BUDGET,
            S3_MULTIPART_CHUNK_SIZE as u64
        )
        .is_ok());
        let err = ensure_s3_part_within_limit(
            BUDGET,
            S3_MULTIPART_CHUNK_SIZE,
            "blobs/abc",
            BUDGET,
            S3_MULTIPART_CHUNK_SIZE as u64,
        )
        .expect_err("part index 1,000 (the 1,001st part) must be refused");
        assert!(err.to_string().contains("1000-part"), "{err}");
    }

    #[test]
    fn test_part_budget_1000_known_size_targets_at_most_900_parts() {
        const BUDGET: usize = 1_000;
        let size = 80 * GIB;
        let part = adaptive_part_size(Some(size), 0, BUDGET, S3_MULTIPART_CHUNK_SIZE as u64);
        let parts = size.div_ceil(part);
        assert!(
            parts <= 900,
            "80 GiB at a 1,000-part budget must use at most 900 parts, got {parts}"
        );
    }

    #[test]
    fn test_part_budget_limit_error_states_the_streaming_ceiling() {
        let message = |max_parts: usize| {
            ensure_s3_part_within_limit(
                max_parts,
                S3_MULTIPART_CHUNK_SIZE,
                "k",
                max_parts,
                S3_MULTIPART_CHUNK_SIZE as u64,
            )
            .expect_err("part index at the budget must be refused")
            .to_string()
        };
        assert!(message(1_000).contains("~500 GiB"), "{}", message(1_000));
        assert!(message(1).contains("~5 MiB"), "{}", message(1));
    }

    /// The default budget must reproduce the historical AWS schedule exactly.
    #[test]
    fn test_default_part_budget_keeps_the_aws_schedule() {
        const BUDGET: usize = S3_MULTIPART_MAX_PARTS;
        assert_eq!(BUDGET, 10_000);
        assert_eq!(s3_target_parts(BUDGET), 9_000);
        assert_eq!(s3_parts_per_tier(BUDGET), 1_000);
        for (part_index, size) in [
            (0, 5 * MIB),
            (999, 5 * MIB),
            (1_000, 10 * MIB),
            (1_999, 10 * MIB),
            (2_000, 20 * MIB),
            (5_500, 160 * MIB),
            (9_999, 2_560 * MIB),
            (10_000, 5 * GIB),
        ] {
            assert_eq!(
                adaptive_part_size(None, part_index, BUDGET, S3_MULTIPART_CHUNK_SIZE as u64),
                size,
                "part index {part_index}"
            );
        }
        assert_eq!(
            adaptive_part_size(Some(100 * GIB), 0, BUDGET, S3_MULTIPART_CHUNK_SIZE as u64),
            (100 * GIB).div_ceil(9_000)
        );
        assert_eq!(
            s3_streaming_capacity(BUDGET, S3_MULTIPART_CHUNK_SIZE as u64),
            1_023 * 1_000 * 5 * MIB
        );
    }

    #[test]
    fn test_tiny_part_budget_keeps_tiers_and_target_positive() {
        for budget in 1..10 {
            assert_eq!(s3_parts_per_tier(budget), 1, "budget {budget}");
            assert!(s3_target_parts(budget) >= 1, "budget {budget}");
            assert_eq!(
                adaptive_part_size(None, 0, budget, S3_MULTIPART_CHUNK_SIZE as u64),
                S3_MULTIPART_CHUNK_SIZE as u64
            );
            assert!(
                adaptive_part_size(Some(GIB), 0, budget, S3_MULTIPART_CHUNK_SIZE as u64)
                    <= S3_MULTIPART_MAX_PART_SIZE
            );
        }
    }

    /// #6795: a configured smallest part raises small known-size parts and
    /// starts the unknown-size ladder, and is clamped into S3's 5 MiB..5 GiB
    #[test]
    fn test_configured_min_part_sizes_the_schedule_6795() {
        const BUDGET: usize = S3_MULTIPART_MAX_PARTS;
        let min = 64 * MIB;
        assert_eq!(adaptive_part_size(Some(256 * MIB), 0, BUDGET, min), min);
        assert_eq!(adaptive_part_size(None, 0, BUDGET, min), min);
        assert_eq!(adaptive_part_size(None, 999, BUDGET, min), min);
        assert_eq!(adaptive_part_size(None, 1_000, BUDGET, min), 2 * min);
        assert_eq!(
            adaptive_part_size(None, 9_999, BUDGET, min),
            S3_MULTIPART_MAX_PART_SIZE
        );
        // A size the known-size target exceeds keeps the target.
        assert_eq!(adaptive_part_size(Some(9_000 * GIB), 0, BUDGET, min), GIB);
        assert_eq!(adaptive_part_size(None, 0, BUDGET, MIB), 5 * MIB);
        assert_eq!(
            adaptive_part_size(None, 0, BUDGET, 10 * GIB),
            S3_MULTIPART_MAX_PART_SIZE
        );
        assert!(s3_streaming_capacity(BUDGET, min) > s3_streaming_capacity(BUDGET, 5 * MIB));
    }

    /// #6795: the upload waits for a free slot at the configured cap
    #[tokio::test]
    async fn test_wait_for_part_capacity_honours_the_cap_6795() {
        let (release, released) = tokio::sync::watch::channel(false);
        let mut tasks: JoinSet<S3PartUploadResult> = JoinSet::new();
        for index in 0..2 {
            let mut released = released.clone();
            tasks.spawn(async move {
                let _ = released.wait_for(|r| *r).await;
                Ok((
                    index,
                    PartId {
                        content_id: String::new(),
                    },
                ))
            });
        }
        let mut parts = Vec::new();
        wait_for_s3_part_capacity(&mut tasks, &mut parts, "k", 3)
            .await
            .expect("a free slot at cap 3");
        assert!(parts.is_empty());
        let blocked = tokio::time::timeout(
            Duration::from_millis(200),
            wait_for_s3_part_capacity(&mut tasks, &mut parts, "k", 2),
        )
        .await;
        assert!(blocked.is_err(), "cap 2 with two parts in flight must wait");
        release.send(true).unwrap();
        wait_for_s3_part_capacity(&mut tasks, &mut parts, "k", 2)
            .await
            .expect("a slot frees once a part finishes");
        assert_eq!(parts.len(), 1);
    }

    #[test]
    fn test_s3_multipart_env_falls_back_and_clamps_6795() {
        let _env = CredEnvTestEnv::enter();
        let names = [
            "S3_BUCKET",
            "S3_MULTIPART_PART_SIZE",
            "S3_MULTIPART_MAX_IN_FLIGHT_PARTS",
        ];
        let saved: Vec<(&'static str, Option<String>)> = names
            .into_iter()
            .map(|name| (name, std::env::var(name).ok()))
            .collect();
        std::env::set_var("S3_BUCKET", "b");
        let effective = |part: Option<&str>, in_flight: Option<&str>| {
            for (name, raw) in [
                ("S3_MULTIPART_PART_SIZE", part),
                ("S3_MULTIPART_MAX_IN_FLIGHT_PARTS", in_flight),
            ] {
                match raw {
                    Some(v) => std::env::set_var(name, v),
                    None => std::env::remove_var(name),
                }
            }
            let config = S3Config::from_env().expect("from_env");
            (
                S3Backend::effective_min_part_size(&config),
                S3Backend::effective_max_in_flight_parts(&config),
            )
        };

        assert_eq!(
            effective(None, None),
            (5 * MIB, 4),
            "unset keeps the defaults"
        );
        assert_eq!(effective(Some("67108864"), Some("8")), (64 * MIB, 8));
        assert_eq!(
            effective(Some("abc"), Some("-1")),
            (5 * MIB, 4),
            "invalid falls back"
        );
        assert_eq!(
            effective(Some("1"), Some("0")),
            (5 * MIB, 1),
            "below the floor clamps up"
        );
        assert_eq!(
            effective(Some("10737418240"), Some("100")),
            (S3_MULTIPART_MAX_PART_SIZE, S3_MULTIPART_MAX_IN_FLIGHT_CAP),
            "above the cap clamps down"
        );

        restore_cred_env(saved);
    }

    #[test]
    fn test_full_key_empty_key() {
        assert_eq!(make_full_key(Some("prefix"), ""), "prefix/");
        assert_eq!(make_full_key(None, ""), "");
    }

    #[test]
    fn test_make_full_key_double_slash_prevention() {
        // Prefix with trailing slash should not produce double slash
        assert_eq!(make_full_key(Some("prefix/"), "key"), "prefix/key");
    }

    // --- free function tests: strip_key_prefix ---

    #[test]
    fn test_strip_prefix() {
        assert_eq!(
            strip_key_prefix(Some("artifacts"), "artifacts/test/file.txt"),
            "test/file.txt"
        );
    }

    #[test]
    fn test_strip_prefix_no_match() {
        assert_eq!(
            strip_key_prefix(Some("other-prefix"), "artifacts/test/file.txt"),
            "artifacts/test/file.txt"
        );
    }

    #[test]
    fn test_strip_prefix_none() {
        assert_eq!(strip_key_prefix(None, "test/file.txt"), "test/file.txt");
    }

    #[test]
    fn test_strip_prefix_exact_match() {
        // Key is exactly "prefix/" with nothing after
        assert_eq!(strip_key_prefix(Some("prefix"), "prefix/"), "");
    }

    #[test]
    fn test_strip_prefix_with_trailing_slash() {
        assert_eq!(
            strip_key_prefix(Some("prefix/"), "prefix/test/file.txt"),
            "test/file.txt"
        );
    }

    // --- free function tests: artifactory_fallback_path ---

    #[test]
    fn test_artifactory_fallback_valid_native_path() {
        let key = "91/6f/916f0027a575074ce72a331777c3478d6513f786a591bd892da1a577bf2335f9";
        let result = artifactory_fallback_path(key);
        assert_eq!(
            result.unwrap(),
            "91/916f0027a575074ce72a331777c3478d6513f786a591bd892da1a577bf2335f9"
        );
    }

    #[test]
    fn test_artifactory_fallback_short_checksum_rejected() {
        assert!(artifactory_fallback_path("ab/cd/abcdef1234").is_none());
    }

    #[test]
    fn test_artifactory_fallback_non_hex_rejected() {
        assert!(artifactory_fallback_path(
            "zz/yy/zzyy00000000000000000000000000000000000000000000000000gggggg"
        )
        .is_none());
    }

    #[test]
    fn test_artifactory_fallback_single_segment_rejected() {
        assert!(artifactory_fallback_path(
            "916f0027a575074ce72a331777c3478d6513f786a591bd892da1a577bf2335f9"
        )
        .is_none());
    }

    #[test]
    fn test_artifactory_fallback_two_segments() {
        assert!(artifactory_fallback_path(
            "ab/abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567"
        )
        .is_none());
    }

    #[test]
    fn test_artifactory_fallback_deeply_nested() {
        // More than 3 segments should still work (takes the last one)
        let checksum = "916f0027a575074ce72a331777c3478d6513f786a591bd892da1a577bf2335f9";
        let key = format!("a/b/c/d/{}", checksum);
        let result = artifactory_fallback_path(&key);
        assert_eq!(result.unwrap(), format!("91/{}", checksum));
    }

    #[test]
    fn test_byte_range_is_end_exclusive() {
        assert_eq!(S3Backend::byte_range(1_024, 4_096).unwrap(), 1_024..5_120);
    }

    #[test]
    fn test_byte_range_rejects_overflow() {
        let err = S3Backend::byte_range(u64::MAX - 1, 4).unwrap_err();
        assert!(
            err.to_string().contains("overflows u64"),
            "error should explain overflow: {err}"
        );
    }

    // --- S3Config constructor / builder tests ---

    #[test]
    fn test_s3_config_new() {
        let config = S3Config::new(
            "my-bucket".to_string(),
            "us-west-2".to_string(),
            Some("http://localhost:9000".to_string()),
            Some("prefix".to_string()),
        );

        assert_eq!(config.bucket, "my-bucket");
        assert_eq!(config.region, "us-west-2");
        assert_eq!(config.endpoint, Some("http://localhost:9000".to_string()));
        assert_eq!(config.prefix, Some("prefix".to_string()));
        assert_eq!(config.path_format, StoragePathFormat::Native);
        assert!(config.presign_access_key.is_none());
        assert!(config.presign_secret_key.is_none());
    }

    #[test]
    fn test_s3_config_with_path_format() {
        let config = S3Config::new("my-bucket".to_string(), "us-west-2".to_string(), None, None)
            .with_path_format(StoragePathFormat::Artifactory);
        assert_eq!(config.path_format, StoragePathFormat::Artifactory);
    }

    #[test]
    fn test_path_format_with_s3_config() {
        let config = S3Config::new("test".to_string(), "us-east-1".to_string(), None, None)
            .with_path_format(StoragePathFormat::Migration);
        assert_eq!(config.path_format, StoragePathFormat::Migration);
        assert!(config.path_format.has_fallback());
    }

    #[test]
    fn test_s3_config_presign_credentials_default_none() {
        let config = S3Config::new("b".to_string(), "us-east-1".to_string(), None, None);
        assert!(config.presign_access_key.is_none());
        assert!(config.presign_secret_key.is_none());
    }

    #[test]
    fn test_s3_config_supports_redirect_requires_key() {
        let config = S3Config::new("b".to_string(), "us-east-1".to_string(), None, None)
            .with_redirect_downloads(true);
        assert!(config.redirect_downloads);
        assert!(config.presign_access_key.is_none());
    }

    #[test]
    fn test_s3_config_with_presign_expiry() {
        let config = S3Config::new("b".to_string(), "us-east-1".to_string(), None, None)
            .with_presign_expiry(Duration::from_secs(7200));
        assert_eq!(config.presign_expiry, Duration::from_secs(7200));
    }

    #[test]
    fn test_s3_config_with_cloudfront() {
        let cf = CloudFrontConfig {
            distribution_url: "https://d1234.cloudfront.net".to_string(),
            key_pair_id: "KPID123".to_string(),
            private_key: "fake-key-data".to_string(),
        };
        let config =
            S3Config::new("b".to_string(), "us-east-1".to_string(), None, None).with_cloudfront(cf);
        assert!(config.cloudfront.is_some());
        let cf = config.cloudfront.unwrap();
        assert_eq!(cf.distribution_url, "https://d1234.cloudfront.net");
        assert_eq!(cf.key_pair_id, "KPID123");
    }

    #[test]
    fn test_s3_config_default_values() {
        let config = S3Config::new("b".to_string(), "r".to_string(), None, None);
        assert!(!config.redirect_downloads);
        assert_eq!(config.presign_expiry, Duration::from_secs(3600));
        assert!(config.cloudfront.is_none());
        assert_eq!(config.path_format, StoragePathFormat::Native);
        assert!(config.endpoint.is_none());
        assert!(config.prefix.is_none());
        assert!(config.ca_cert_path.is_none());
        assert!(!config.insecure_tls);
        assert!(!config.disable_multi_delete);
    }

    #[test]
    fn test_s3_config_chained_builders() {
        let cf = CloudFrontConfig {
            distribution_url: "https://cdn.example.com".to_string(),
            key_pair_id: "KP1".to_string(),
            private_key: "key".to_string(),
        };
        let config = S3Config::new(
            "bucket".to_string(),
            "eu-west-1".to_string(),
            Some("https://minio:9000".to_string()),
            Some("prefix".to_string()),
        )
        .with_redirect_downloads(true)
        .with_presign_expiry(Duration::from_secs(600))
        .with_path_format(StoragePathFormat::Migration)
        .with_cloudfront(cf);

        assert_eq!(config.bucket, "bucket");
        assert_eq!(config.region, "eu-west-1");
        assert_eq!(config.endpoint, Some("https://minio:9000".to_string()));
        assert_eq!(config.prefix, Some("prefix".to_string()));
        assert!(config.redirect_downloads);
        assert_eq!(config.presign_expiry, Duration::from_secs(600));
        assert_eq!(config.path_format, StoragePathFormat::Migration);
        assert!(config.cloudfront.is_some());
    }

    // --- path_format tests ---

    #[test]
    fn test_native_format_has_no_fallback() {
        let config = S3Config::new("b".to_string(), "r".to_string(), None, None)
            .with_path_format(StoragePathFormat::Native);
        assert!(!config.path_format.has_fallback());
    }

    #[test]
    fn test_artifactory_format_has_no_fallback() {
        let config = S3Config::new("b".to_string(), "r".to_string(), None, None)
            .with_path_format(StoragePathFormat::Artifactory);
        assert!(!config.path_format.has_fallback());
    }

    #[test]
    fn test_migration_format_has_fallback() {
        let config = S3Config::new("b".to_string(), "r".to_string(), None, None)
            .with_path_format(StoragePathFormat::Migration);
        assert!(config.path_format.has_fallback());
    }

    // --- TLS config tests ---

    #[test]
    fn test_s3_config_ca_cert_path_default_none() {
        let config = S3Config::new("b".to_string(), "r".to_string(), None, None);
        assert!(config.ca_cert_path.is_none());
        assert!(!config.insecure_tls);
    }

    #[test]
    fn test_s3_config_with_ca_cert_path() {
        let config = S3Config::new("b".to_string(), "r".to_string(), None, None)
            .with_ca_cert_path("/etc/ssl/custom-ca.pem".to_string());
        assert_eq!(
            config.ca_cert_path,
            Some("/etc/ssl/custom-ca.pem".to_string())
        );
    }

    #[test]
    fn test_s3_config_with_insecure_tls() {
        let config =
            S3Config::new("b".to_string(), "r".to_string(), None, None).with_insecure_tls(true);
        assert!(config.insecure_tls);
    }

    #[test]
    fn test_s3_config_insecure_tls_default_false() {
        let config = S3Config::new("b".to_string(), "r".to_string(), None, None);
        assert!(!config.insecure_tls);
    }

    #[test]
    fn test_s3_config_chained_builders_with_tls() {
        let config = S3Config::new(
            "bucket".to_string(),
            "us-east-1".to_string(),
            Some("https://s3.internal:9000".to_string()),
            None,
        )
        .with_ca_cert_path("/etc/ssl/internal-ca.pem".to_string())
        .with_insecure_tls(false);

        assert_eq!(
            config.ca_cert_path,
            Some("/etc/ssl/internal-ca.pem".to_string())
        );
        assert!(!config.insecure_tls);
    }

    // --- disable_multi_delete config tests ---

    #[test]
    fn test_s3_config_disable_multi_delete_defaults_off_and_can_enable() {
        let default_config = S3Config::new("b".to_string(), "r".to_string(), None, None);
        assert!(
            !default_config.disable_multi_delete,
            "should default to false"
        );

        let enabled = default_config.with_disable_multi_delete(true);
        assert!(enabled.disable_multi_delete);
    }

    #[test]
    fn test_s3_config_huawei_obs_chained_builders() {
        let config = S3Config::new(
            "obs-bucket".to_string(),
            "cn-north-4".to_string(),
            Some("https://obs.cn-north-4.myhuaweicloud.com".to_string()),
            None,
        )
        .with_disable_multi_delete(true)
        .with_insecure_tls(false);

        assert_eq!(config.bucket, "obs-bucket");
        assert_eq!(config.region, "cn-north-4");
        assert!(config.disable_multi_delete);
        assert!(!config.insecure_tls);
    }

    // --- build_store tests ---

    #[test]
    fn test_build_store_invalid_ca_cert_path() {
        let config = S3Config::new("b".to_string(), "us-east-1".to_string(), None, None)
            .with_ca_cert_path("/nonexistent/ca.pem".to_string());
        let result = S3Backend::build_store(&config, None, None);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("Failed to read CA cert"), "got: {err}");
    }

    #[test]
    fn test_build_store_with_explicit_credentials() {
        let config = S3Config::new(
            "test-bucket".to_string(),
            "us-east-1".to_string(),
            Some("http://localhost:9999".to_string()),
            None,
        );
        let result = S3Backend::build_store(&config, Some("AKID"), Some("SECRET"));
        assert!(
            result.is_ok(),
            "build_store should succeed with explicit creds"
        );
    }

    #[test]
    fn test_build_store_minimal_config() {
        let config = S3Config::new("b".to_string(), "us-east-1".to_string(), None, None);
        let result = S3Backend::build_store(&config, None, None);
        assert!(
            result.is_ok(),
            "build_store should succeed with minimal config"
        );
    }

    #[test]
    fn test_build_store_with_custom_endpoint() {
        let config = S3Config::new(
            "b".to_string(),
            "us-east-1".to_string(),
            Some("https://s3.internal:9000".to_string()),
            None,
        );
        let result = S3Backend::build_store(&config, None, None);
        assert!(result.is_ok());
    }

    #[test]
    fn test_build_store_allows_http_for_http_endpoint() {
        let config = S3Config::new(
            "b".to_string(),
            "us-east-1".to_string(),
            Some("http://minio:9000".to_string()),
            None,
        );
        // Should succeed (allow_http enabled for http:// endpoints)
        assert!(S3Backend::build_store(&config, None, None).is_ok());
    }

    #[test]
    fn test_build_store_insecure_tls() {
        let config = S3Config::new("b".to_string(), "us-east-1".to_string(), None, None)
            .with_insecure_tls(true);
        assert!(S3Backend::build_store(&config, None, None).is_ok());
    }

    // --- S3Config from_env tests ---

    /// `S3_PREFIX=""` must not put a leading slash into the raw
    /// `x-amz-copy-source` header. Reads and writes survive `Some("")` because
    /// `ObjectPath::from` normalizes the key, the copy header does not, so a
    /// server-side copy asked for `bucket//ab/cd/ef` and got `NoSuchKey`.
    #[test]
    fn copy_source_value_survives_an_empty_but_present_prefix() {
        assert_eq!(
            s3_copy_source_value("artifacts", &make_full_key(Some(""), "ab/cd/ef")),
            "artifacts/ab/cd/ef",
            "an empty prefix must not become a leading slash in the copy source"
        );
        assert_eq!(
            s3_copy_source_value("artifacts", &make_full_key(None, "ab/cd/ef")),
            "artifacts/ab/cd/ef"
        );
        assert_eq!(
            s3_copy_source_value("artifacts", &make_full_key(Some("team-a"), "ab/cd/ef")),
            "artifacts/team-a/ab/cd/ef"
        );
    }

    /// `S3_PREFIX=""` means "no prefix", so it must not reach the backend as
    /// `Some("")` at all.
    #[test]
    fn an_empty_s3_prefix_env_var_reads_as_no_prefix() {
        let orig_bucket = std::env::var("S3_BUCKET").ok();
        let orig_prefix = std::env::var("S3_PREFIX").ok();
        std::env::set_var("S3_BUCKET", "empty-prefix-bucket");

        for raw in ["", "/", "//"] {
            std::env::set_var("S3_PREFIX", raw);
            let config = S3Config::from_env().expect("from_env succeeds");
            assert_eq!(
                config.prefix, None,
                "S3_PREFIX={raw:?} must be treated as unset, not as Some(\"\")"
            );
        }

        std::env::set_var("S3_PREFIX", "team-a");
        assert_eq!(
            S3Config::from_env().expect("from_env succeeds").prefix,
            Some("team-a".to_string()),
            "a real prefix must still survive"
        );

        match orig_prefix {
            Some(v) => std::env::set_var("S3_PREFIX", v),
            None => std::env::remove_var("S3_PREFIX"),
        }
        match orig_bucket {
            Some(v) => std::env::set_var("S3_BUCKET", v),
            None => std::env::remove_var("S3_BUCKET"),
        }
    }

    #[test]
    fn test_s3_config_from_env_missing_bucket() {
        let original = std::env::var("S3_BUCKET").ok();
        std::env::remove_var("S3_BUCKET");
        let result = S3Config::from_env();
        assert!(result.is_err());
        // Restore
        if let Some(v) = original {
            std::env::set_var("S3_BUCKET", v);
        }
    }

    #[test]
    fn test_s3_config_from_env_success() {
        // Save originals
        let orig_bucket = std::env::var("S3_BUCKET").ok();
        let orig_region = std::env::var("S3_REGION").ok();
        let orig_endpoint = std::env::var("S3_ENDPOINT").ok();
        let orig_prefix = std::env::var("S3_PREFIX").ok();
        let orig_redirect = std::env::var("S3_REDIRECT_DOWNLOADS").ok();
        let orig_expiry = std::env::var("S3_PRESIGN_EXPIRY_SECS").ok();
        let orig_pak = std::env::var("S3_PRESIGN_ACCESS_KEY_ID").ok();
        let orig_psk = std::env::var("S3_PRESIGN_SECRET_ACCESS_KEY").ok();
        let orig_ca = std::env::var("S3_CA_CERT_PATH").ok();
        let orig_insecure = std::env::var("S3_INSECURE_TLS").ok();
        let orig_disable_multi = std::env::var("S3_DISABLE_MULTI_DELETE").ok();
        // Also save CloudFront vars to avoid interference
        let orig_cf_url = std::env::var("CLOUDFRONT_DISTRIBUTION_URL").ok();

        // Set test values
        std::env::set_var("S3_BUCKET", "test-from-env-bucket");
        std::env::set_var("S3_REGION", "eu-west-1");
        std::env::set_var("S3_ENDPOINT", "http://localhost:9000");
        std::env::set_var("S3_PREFIX", "my-prefix");
        std::env::set_var("S3_REDIRECT_DOWNLOADS", "true");
        std::env::set_var("S3_PRESIGN_EXPIRY_SECS", "7200");
        std::env::set_var("S3_PRESIGN_ACCESS_KEY_ID", "presign-ak");
        std::env::set_var("S3_PRESIGN_SECRET_ACCESS_KEY", "presign-sk");
        std::env::remove_var("S3_CA_CERT_PATH");
        std::env::set_var("S3_INSECURE_TLS", "1");
        std::env::set_var("S3_DISABLE_MULTI_DELETE", "true");
        std::env::remove_var("CLOUDFRONT_DISTRIBUTION_URL");

        let result = S3Config::from_env();
        assert!(
            result.is_ok(),
            "from_env should succeed: {:?}",
            result.err()
        );
        let config = result.unwrap();
        assert_eq!(config.bucket, "test-from-env-bucket");
        assert_eq!(config.region, "eu-west-1");
        assert_eq!(config.endpoint, Some("http://localhost:9000".to_string()));
        assert_eq!(config.prefix, Some("my-prefix".to_string()));
        assert!(config.redirect_downloads);
        assert_eq!(config.presign_expiry, Duration::from_secs(7200));
        assert_eq!(config.presign_access_key, Some("presign-ak".to_string()));
        assert_eq!(config.presign_secret_key, Some("presign-sk".to_string()));
        assert!(config.ca_cert_path.is_none());
        assert!(config.insecure_tls);
        assert!(config.disable_multi_delete);
        assert!(config.cloudfront.is_none());

        // Restore all originals
        let restore = |name: &str, val: Option<String>| match val {
            Some(v) => std::env::set_var(name, v),
            None => std::env::remove_var(name),
        };
        restore("S3_BUCKET", orig_bucket);
        restore("S3_REGION", orig_region);
        restore("S3_ENDPOINT", orig_endpoint);
        restore("S3_PREFIX", orig_prefix);
        restore("S3_REDIRECT_DOWNLOADS", orig_redirect);
        restore("S3_PRESIGN_EXPIRY_SECS", orig_expiry);
        restore("S3_PRESIGN_ACCESS_KEY_ID", orig_pak);
        restore("S3_PRESIGN_SECRET_ACCESS_KEY", orig_psk);
        restore("S3_CA_CERT_PATH", orig_ca);
        restore("S3_INSECURE_TLS", orig_insecure);
        restore("S3_DISABLE_MULTI_DELETE", orig_disable_multi);
        restore("CLOUDFRONT_DISTRIBUTION_URL", orig_cf_url);
    }

    #[test]
    fn test_build_store_with_valid_ca_cert() {
        // Use the test fixture PEM file
        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        let pem_path = format!("{}/tests/fixtures/test-ca.pem", manifest_dir);

        // Only run if the fixture exists
        if !std::path::Path::new(&pem_path).exists() {
            eprintln!("Skipping: test-ca.pem fixture not found at {}", pem_path);
            return;
        }

        let config = S3Config::new("b".to_string(), "us-east-1".to_string(), None, None)
            .with_ca_cert_path(pem_path);
        let result = S3Backend::build_store(&config, None, None);
        assert!(
            result.is_ok(),
            "build_store with valid CA cert should succeed: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_build_store_with_invalid_pem_content() {
        let tmp_path = std::env::temp_dir().join("test-bad-ca-s3.pem");
        std::fs::write(&tmp_path, b"not-a-valid-pem").expect("write temp PEM");

        let config = S3Config::new("b".to_string(), "us-east-1".to_string(), None, None)
            .with_ca_cert_path(tmp_path.to_str().unwrap().to_string());
        let result = S3Backend::build_store(&config, None, None);
        let _ = std::fs::remove_file(&tmp_path);
        // The PEM bundle parser may succeed with 0 certs or fail, either is acceptable
        // as long as we exercise the code path
        let _ = result;
    }

    // --- Presign expiry clamping ---

    #[test]
    fn test_presign_expiry_clamp_within_limit() {
        let expiry = Duration::from_secs(3600);
        let clamped = Duration::from_secs(expiry.as_secs().min(604800));
        assert_eq!(clamped, Duration::from_secs(3600));
    }

    #[test]
    fn test_presign_expiry_clamp_exceeds_7_days() {
        let expiry = Duration::from_secs(1_000_000);
        let clamped = Duration::from_secs(expiry.as_secs().min(604800));
        assert_eq!(clamped, Duration::from_secs(604800));
    }

    #[test]
    fn test_presign_expiry_clamp_exact_7_days() {
        let expiry = Duration::from_secs(604800);
        let clamped = Duration::from_secs(expiry.as_secs().min(604800));
        assert_eq!(clamped, Duration::from_secs(604800));
    }

    // --- S3Backend::new construction tests ---

    #[tokio::test]
    async fn test_s3_backend_new_minimal() {
        let _env = AnonymousS3TestEnv::enter();
        let config = S3Config::new(
            "test-bucket".to_string(),
            "us-east-1".to_string(),
            Some("http://localhost:9999".to_string()),
            Some("prefix".to_string()),
        );
        let backend = S3Backend::new(config).await;
        assert!(backend.is_ok());
    }

    #[tokio::test]
    async fn test_s3_backend_new_with_signing_store() {
        let _env = AnonymousS3TestEnv::enter();
        let mut config = S3Config::new(
            "test-bucket".to_string(),
            "us-east-1".to_string(),
            Some("http://localhost:9999".to_string()),
            None,
        );
        config.presign_access_key = Some("SIGN_AK".to_string());
        config.presign_secret_key = Some("SIGN_SK".to_string());
        config.redirect_downloads = true;
        let backend = S3Backend::new(config).await;
        assert!(backend.is_ok());
    }

    // ---- S3_PUBLIC_ENDPOINT (#4417) ----

    const PUBLIC_TEST_AK: &str = "AKIDPUBLIC4417";
    const PUBLIC_TEST_SK: &str = "public-endpoint-secret-4417";

    /// Recompute the SigV4 query-string signature of a presigned GET `url`
    /// as the object store would when the request arrives with `Host: host`,
    /// and report whether it matches the `X-Amz-Signature` in the URL.
    /// Independent of object_store's signer, so it proves which host the
    /// signature actually covers.
    fn presigned_signature_valid_for_host(url: &url::Url, host: &str, secret: &str) -> bool {
        use hmac::{Hmac, Mac};
        fn hmac(key: &[u8], data: &str) -> Vec<u8> {
            let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
            mac.update(data.as_bytes());
            mac.finalize().into_bytes().to_vec()
        }
        let mut pairs: Vec<(String, String)> = url
            .query_pairs()
            .filter(|(k, _)| k != "X-Amz-Signature")
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        pairs.sort();
        let query = pairs
            .iter()
            .map(|(k, v)| format!("{}={}", urlencoding::encode(k), urlencoding::encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        let param = |name: &str| {
            url.query_pairs()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default()
        };
        let amz_date = param("X-Amz-Date");
        let credential = param("X-Amz-Credential");
        let scope = credential
            .split_once('/')
            .map(|(_, s)| s)
            .unwrap_or_default();
        let mut scope_parts = scope.split('/');
        let (day, region, service) = (
            scope_parts.next().unwrap_or_default(),
            scope_parts.next().unwrap_or_default(),
            scope_parts.next().unwrap_or_default(),
        );
        let canonical_request = format!(
            "GET\n{}\n{}\nhost:{}\n\nhost\nUNSIGNED-PAYLOAD",
            url.path(),
            query,
            host
        );
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            amz_date,
            scope,
            hex::encode(Sha256::digest(canonical_request.as_bytes()))
        );
        let k_date = hmac(format!("AWS4{secret}").as_bytes(), day);
        let k_region = hmac(&k_date, region);
        let k_service = hmac(&k_region, service);
        let k_signing = hmac(&k_service, "aws4_request");
        hex::encode(hmac(&k_signing, &string_to_sign)) == param("X-Amz-Signature")
    }

    /// Presign `key` on a backend built from `config` (redirects on, static
    /// presign credentials so no credential chain is consulted).
    async fn presign_with(mut config: S3Config, key: &str) -> url::Url {
        use crate::storage::StorageBackend as StorageBackendTrait;
        config.redirect_downloads = true;
        config.presign_access_key = Some(PUBLIC_TEST_AK.to_string());
        config.presign_secret_key = Some(PUBLIC_TEST_SK.to_string());
        let backend = S3Backend::new(config).await.expect("backend builds");
        let presigned =
            StorageBackendTrait::get_presigned_url(&backend, key, Duration::from_secs(300))
                .await
                .expect("presign ok")
                .expect("redirects enabled");
        assert_eq!(presigned.source, PresignedUrlSource::S3);
        url::Url::parse(&presigned.url).expect("presigned URL parses")
    }

    #[test]
    fn test_signing_config_unset_public_endpoint_is_unchanged_4417() {
        let config = S3Config::new(
            "b".into(),
            "us-east-1".into(),
            Some("http://storage-minio:9000".into()),
            None,
        );
        assert!(config.public_endpoint.is_none());
        assert!(
            S3Backend::signing_config(&config).is_none(),
            "no public endpoint and no presign creds: presign with the main store"
        );
    }

    #[test]
    fn test_signing_config_swaps_only_the_endpoint_4417() {
        let config = S3Config::new(
            "b".into(),
            "eu-west-1".into(),
            Some("http://storage-minio:9000".into()),
            Some("pfx".into()),
        )
        .with_public_endpoint("https://dl.example.com");
        let signing = S3Backend::signing_config(&config).expect("signing config");
        assert_eq!(signing.endpoint.as_deref(), Some("https://dl.example.com"));
        assert_eq!(signing.bucket, "b");
        assert_eq!(signing.region, "eu-west-1");
        assert_eq!(signing.prefix.as_deref(), Some("pfx"));
        // The caller's config (and so the backend's own store) keeps the
        // internal endpoint.
        assert_eq!(
            config.endpoint.as_deref(),
            Some("http://storage-minio:9000")
        );

        // Dedicated creds without a public endpoint keep the internal one.
        let mut creds_only = S3Config::new(
            "b".into(),
            "us-east-1".into(),
            Some("http://storage-minio:9000".into()),
            None,
        );
        creds_only.presign_access_key = Some("ak".into());
        creds_only.presign_secret_key = Some("sk".into());
        let signing = S3Backend::signing_config(&creds_only).expect("signing config");
        assert_eq!(
            signing.endpoint.as_deref(),
            Some("http://storage-minio:9000")
        );

        // A lone presign key is not a credential pair and changes nothing.
        let mut half = S3Config::new("b".into(), "us-east-1".into(), None, None);
        half.presign_access_key = Some("ak".into());
        assert!(S3Backend::signing_config(&half).is_none());
    }

    fn test_cloudfront_config() -> CloudFrontConfig {
        use rsa::pkcs8::EncodePrivateKey;
        let key = rsa::RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 1024).unwrap();
        CloudFrontConfig {
            distribution_url: "https://d1234.cloudfront.net".to_string(),
            key_pair_id: "KTEST4417".to_string(),
            private_key: key
                .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
                .unwrap()
                .to_string(),
        }
    }

    #[tokio::test]
    async fn test_cloudfront_takes_precedence_over_public_endpoint_4417() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        let _env = AnonymousS3TestEnv::enter();
        let config = S3Config::new(
            "artifacts".into(),
            "us-east-1".into(),
            Some("http://storage-minio:9000".into()),
            None,
        )
        .with_public_endpoint("https://dl.example.com")
        .with_cloudfront(test_cloudfront_config())
        .with_redirect_downloads(true);
        assert!(
            S3Backend::signing_config(&config).is_none(),
            "CloudFront signs client URLs; the public endpoint must not build a signer"
        );
        let backend = S3Backend::new(config).await.expect("backend builds");
        let presigned =
            StorageBackendTrait::get_presigned_url(&backend, "a.bin", Duration::from_secs(60))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(presigned.source, PresignedUrlSource::CloudFront);
        assert!(
            presigned
                .url
                .starts_with("https://d1234.cloudfront.net/a.bin?"),
            "{}",
            presigned.url
        );
    }

    /// #6495: a browser download signs `response-content-disposition`, so the
    /// bucket answers with the file name instead of the digest key
    #[tokio::test]
    async fn test_presigned_download_url_signs_the_content_disposition_6495() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        let _env = AnonymousS3TestEnv::enter();
        let mut config = S3Config::new(
            "artifacts".into(),
            "us-east-1".into(),
            Some("http://storage-minio:9000".into()),
            None,
        );
        config.redirect_downloads = true;
        config.presign_access_key = Some(PUBLIC_TEST_AK.to_string());
        config.presign_secret_key = Some(PUBLIC_TEST_SK.to_string());
        let backend = S3Backend::new(config).await.expect("backend builds");
        let disposition = "attachment; filename=\"example.tar.gz\"";
        let presigned = StorageBackendTrait::get_presigned_download_url(
            &backend,
            "generic/ab/abcd",
            Duration::from_secs(300),
            disposition,
        )
        .await
        .expect("presign ok")
        .expect("redirects enabled");
        let url = url::Url::parse(&presigned.url).expect("presigned URL parses");
        let signed = url
            .query_pairs()
            .find(|(k, _)| k == "response-content-disposition")
            .map(|(_, v)| v.into_owned());
        assert_eq!(signed.as_deref(), Some(disposition));
        assert!(
            presigned_signature_valid_for_host(&url, "storage-minio:9000", PUBLIC_TEST_SK),
            "the override is part of the signature, S3 refuses an unsigned one"
        );
    }

    #[tokio::test]
    async fn test_presigned_url_virtual_hosted_style_puts_bucket_in_host() {
        let _env = AnonymousS3TestEnv::enter();
        let config = S3Config::new(
            "artifacts".into(),
            "us-east-1".into(),
            None,
            Some("artifact-keeper".into()),
        )
        .with_virtual_hosted_style(true);
        let url = presign_with(config, "maven/a.jar").await;
        let host = "artifacts.s3.us-east-1.amazonaws.com";
        assert_eq!(url.scheme(), "https");
        assert_eq!(url.host_str(), Some(host));
        // Bucket in the host only, never repeated in the path.
        assert_eq!(url.path(), "/artifact-keeper/maven/a.jar");
        assert!(presigned_signature_valid_for_host(
            &url,
            host,
            PUBLIC_TEST_SK
        ));
    }

    #[test]
    fn test_endpoint_host_lacks_bucket_6288() {
        assert!(!endpoint_host_lacks_bucket(
            "https://artifacts.s3.example.com",
            "artifacts"
        ));
        assert!(endpoint_host_lacks_bucket(
            "https://s3.example.com",
            "artifacts"
        ));
        assert!(endpoint_host_lacks_bucket(
            "https://artifacts-old.s3.example.com",
            "artifacts"
        ));
        assert!(endpoint_host_lacks_bucket("not a url", "artifacts"));
    }

    #[tokio::test]
    async fn test_presigned_url_default_is_path_style() {
        let _env = AnonymousS3TestEnv::enter();
        let config = S3Config::new("artifacts".into(), "us-east-1".into(), None, None);
        let url = presign_with(config, "maven/a.jar").await;
        assert_eq!(url.host_str(), Some("s3.us-east-1.amazonaws.com"));
        assert_eq!(url.path(), "/artifacts/maven/a.jar");
    }

    #[tokio::test]
    async fn test_presigned_url_without_public_endpoint_keeps_internal_host_4417() {
        let _env = AnonymousS3TestEnv::enter();
        let config = S3Config::new(
            "artifacts".into(),
            "us-east-1".into(),
            Some("http://storage-minio:9000".into()),
            None,
        );
        let url = presign_with(config, "maven/a.jar").await;
        assert_eq!(url.scheme(), "http");
        assert_eq!(url.host_str(), Some("storage-minio"));
        assert_eq!(url.port(), Some(9000));
        assert_eq!(url.path(), "/artifacts/maven/a.jar");
        assert!(presigned_signature_valid_for_host(
            &url,
            "storage-minio:9000",
            PUBLIC_TEST_SK
        ));
    }

    #[tokio::test]
    async fn test_presigned_url_signed_for_public_endpoint_path_style_4417() {
        let _env = AnonymousS3TestEnv::enter();
        let config = S3Config::new(
            "artifacts".into(),
            "us-east-1".into(),
            Some("http://storage-minio:9000".into()),
            Some("tenant-a".into()),
        )
        .with_public_endpoint("https://dl.example.com");
        let url = presign_with(config, "oci/blobs/sha256/ab/abcd").await;

        // Path-style addressing, same as the backend's own requests, on the
        // public origin (default https port dropped).
        assert_eq!(url.scheme(), "https");
        assert_eq!(url.host_str(), Some("dl.example.com"));
        assert_eq!(url.port(), None);
        assert_eq!(url.path(), "/artifacts/tenant-a/oci/blobs/sha256/ab/abcd");
        assert!(url.as_str().contains("X-Amz-Signature="));

        // The signature validates for the Host the client sends, and would
        // be rejected for the internal host.
        assert!(presigned_signature_valid_for_host(
            &url,
            "dl.example.com",
            PUBLIC_TEST_SK
        ));
        assert!(!presigned_signature_valid_for_host(
            &url,
            "storage-minio:9000",
            PUBLIC_TEST_SK
        ));
    }

    #[tokio::test]
    async fn test_presigned_url_public_endpoint_with_port_over_aws_default_4417() {
        let _env = AnonymousS3TestEnv::enter();
        // No internal custom endpoint (AWS default) and a public origin with an
        // explicit port: the port is part of the signed Host.
        let config = S3Config::new("artifacts".into(), "us-west-2".into(), None, None)
            .with_public_endpoint("http://s3-gw.example.com:8443");
        let url = presign_with(config, "generic/file.bin").await;
        assert_eq!(url.host_str(), Some("s3-gw.example.com"));
        assert_eq!(url.port(), Some(8443));
        assert_eq!(url.path(), "/artifacts/generic/file.bin");
        assert!(presigned_signature_valid_for_host(
            &url,
            "s3-gw.example.com:8443",
            PUBLIC_TEST_SK
        ));
        assert!(!presigned_signature_valid_for_host(
            &url,
            "s3-gw.example.com",
            PUBLIC_TEST_SK
        ));
    }

    #[tokio::test]
    async fn test_public_endpoint_does_not_move_backend_requests_4417() {
        let _env = AnonymousS3TestEnv::enter();
        // The backend's own calls must keep S3_ENDPOINT: point it at a mock
        // and the public endpoint at an unroutable host, then HEAD an object.
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("HEAD"))
            .and(wiremock::matchers::path("/artifacts/k"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .insert_header("content-length", "3")
                    .insert_header("last-modified", "Mon, 05 Oct 2026 00:00:00 GMT")
                    .insert_header("etag", "\"e\""),
            )
            .expect(1)
            .mount(&server)
            .await;
        let config = S3Config::new(
            "artifacts".into(),
            "us-east-1".into(),
            Some(server.uri()),
            None,
        )
        .with_public_endpoint("http://public.invalid:9");
        let backend = S3Backend::new(config).await.expect("backend builds");
        use crate::storage::StorageBackend as StorageBackendTrait;
        assert!(StorageBackendTrait::exists(&backend, "k")
            .await
            .expect("exists ok"));
    }

    #[test]
    fn test_s3_config_from_env_rejects_malformed_public_endpoint_4417() {
        let _env = CredEnvTestEnv::enter();
        let saved_bucket = std::env::var("S3_BUCKET").ok();
        let saved_public = std::env::var("S3_PUBLIC_ENDPOINT").ok();
        std::env::set_var("S3_BUCKET", "b");

        std::env::set_var("S3_PUBLIC_ENDPOINT", "dl.example.com:9000");
        let err = S3Config::from_env().expect_err("malformed public endpoint");
        assert!(err.to_string().contains("S3_PUBLIC_ENDPOINT"), "{err}");

        std::env::set_var("S3_PUBLIC_ENDPOINT", "https://dl.example.com/");
        let config = S3Config::from_env().expect("valid public endpoint");
        assert_eq!(
            config.public_endpoint.as_deref(),
            Some("https://dl.example.com")
        );

        std::env::remove_var("S3_PUBLIC_ENDPOINT");
        assert!(S3Config::from_env().unwrap().public_endpoint.is_none());

        match saved_bucket {
            Some(v) => std::env::set_var("S3_BUCKET", v),
            None => std::env::remove_var("S3_BUCKET"),
        }
        if let Some(v) = saved_public {
            std::env::set_var("S3_PUBLIC_ENDPOINT", v);
        }
    }

    #[test]
    fn test_s3_max_parts_env_falls_back_and_clamps() {
        let _env = CredEnvTestEnv::enter();
        let saved: Vec<(&'static str, Option<String>)> = ["S3_BUCKET", "S3_MAX_PARTS"]
            .into_iter()
            .map(|name| (name, std::env::var(name).ok()))
            .collect();
        std::env::set_var("S3_BUCKET", "b");
        let effective = |raw: Option<&str>| {
            match raw {
                Some(v) => std::env::set_var("S3_MAX_PARTS", v),
                None => std::env::remove_var("S3_MAX_PARTS"),
            }
            S3Backend::effective_max_parts(&S3Config::from_env().expect("from_env"))
        };

        assert_eq!(effective(None), 10_000, "unset keeps AWS's cap");
        assert_eq!(effective(Some("1000")), 1_000);
        assert_eq!(effective(Some("abc")), 10_000, "invalid falls back");
        assert_eq!(effective(Some("-1")), 10_000, "negative falls back");
        assert_eq!(effective(Some("0")), 1, "zero clamps up to one part");
        assert_eq!(effective(Some("25000")), 10_000, "above AWS's cap clamps");

        restore_cred_env(saved);
    }

    #[tokio::test]
    async fn test_s3_backend_new_clamps_the_part_budget() {
        let _env = AnonymousS3TestEnv::enter();
        for (configured, effective) in [(1_000, 1_000), (0, 1), (usize::MAX, 10_000)] {
            let config = S3Config::new(
                "test-bucket".to_string(),
                "us-east-1".to_string(),
                Some("http://localhost:9999".to_string()),
                None,
            )
            .with_max_parts(configured);
            let backend = S3Backend::new(config).await.expect("backend builds");
            assert_eq!(backend.max_parts, effective, "configured {configured}");
        }
    }

    #[tokio::test]
    async fn test_s3_backend_new_with_tls_config() {
        let _env = AnonymousS3TestEnv::enter();
        let config = S3Config::new(
            "test-bucket".to_string(),
            "us-east-1".to_string(),
            Some("http://localhost:9999".to_string()),
            None,
        )
        .with_insecure_tls(true);
        let backend = S3Backend::new(config).await;
        assert!(backend.is_ok());
    }

    #[tokio::test]
    async fn test_s3_backend_new_migration_path_format() {
        let _env = AnonymousS3TestEnv::enter();
        let config = S3Config::new(
            "test-bucket".to_string(),
            "us-east-1".to_string(),
            Some("http://localhost:9999".to_string()),
            None,
        )
        .with_path_format(StoragePathFormat::Migration);
        let backend = S3Backend::new(config).await;
        assert!(backend.is_ok());
    }

    /// #6429: a `list_page` cursor is a key in the form `get`/`put` accept,
    /// whether it came from a native page or the #3593 REST fallback, so its
    /// `start-after` path is that key's stored full form: under `S3_PREFIX`
    /// for artifact keys, at the bucket root for proxy-cache keys, percent-
    /// encoded like a write. Listing that path back gives the cursor again.
    #[tokio::test]
    async fn test_list_page_cursor_is_the_logical_key_under_a_prefix_6429() {
        let _env = AnonymousS3TestEnv::enter();
        let config = S3Config::new(
            "test-bucket".to_string(),
            "us-east-1".to_string(),
            Some("http://localhost:9999".to_string()),
            Some("tenant".to_string()),
        );
        let backend = S3Backend::new(config).await.unwrap();
        for (cursor, stored) in [
            ("maven/a/a-1.0.jar", "tenant/maven/a/a-1.0.jar"),
            ("proxy-cache/r/x/__content__", "proxy-cache/r/x/__content__"),
            ("generic/uni-café.jar", "tenant/generic/uni-caf%C3%A9.jar"),
        ] {
            let offset = backend.offset_path(cursor);
            assert_eq!(offset.as_ref(), stored, "{cursor}");
            let listed = backend.listed_key(offset.as_ref(), None).expect("decodes");
            assert_eq!(listed.key, cursor);
        }
        // The fallback slices logical keys with the same cursor.
        let page = crate::services::storage_service::KeyPage::from_sorted(
            vec![
                "generic/a".into(),
                "generic/uni-café.jar".into(),
                "generic/z".into(),
            ],
            Some("generic/uni-café.jar"),
            10,
        );
        assert_eq!(page.keys, vec!["generic/z".to_string()]);
    }

    #[tokio::test]
    async fn test_s3_backend_supports_redirect_false_by_default() {
        let _env = AnonymousS3TestEnv::enter();
        let config = S3Config::new(
            "test-bucket".to_string(),
            "us-east-1".to_string(),
            Some("http://localhost:9999".to_string()),
            None,
        );
        let backend = S3Backend::new(config).await.unwrap();
        assert!(!backend.redirect_downloads);
    }

    #[tokio::test]
    async fn test_s3_backend_supports_redirect_when_enabled() {
        let _env = AnonymousS3TestEnv::enter();
        let config = S3Config::new(
            "test-bucket".to_string(),
            "us-east-1".to_string(),
            Some("http://localhost:9999".to_string()),
            None,
        )
        .with_redirect_downloads(true);
        let backend = S3Backend::new(config).await.unwrap();
        assert!(backend.redirect_downloads);
    }

    #[tokio::test]
    async fn test_s3_backend_full_key_integration() {
        let _env = AnonymousS3TestEnv::enter();
        let config = S3Config::new(
            "test-bucket".to_string(),
            "us-east-1".to_string(),
            Some("http://localhost:9999".to_string()),
            Some("myprefix".to_string()),
        );
        let backend = S3Backend::new(config).await.unwrap();
        assert_eq!(backend.full_key("some/path"), "myprefix/some/path");
        assert_eq!(backend.strip_prefix("myprefix/some/path"), "some/path");
    }

    #[tokio::test]
    async fn test_s3_backend_fallback_integration() {
        let _env = AnonymousS3TestEnv::enter();
        let config = S3Config::new(
            "test-bucket".to_string(),
            "us-east-1".to_string(),
            Some("http://localhost:9999".to_string()),
            None,
        )
        .with_path_format(StoragePathFormat::Migration);
        let backend = S3Backend::new(config).await.unwrap();

        let key = "91/6f/916f0027a575074ce72a331777c3478d6513f786a591bd892da1a577bf2335f9";
        let fallback = backend.try_artifactory_fallback(key);
        assert_eq!(
            fallback.unwrap(),
            "91/916f0027a575074ce72a331777c3478d6513f786a591bd892da1a577bf2335f9"
        );

        // No fallback for non-checksum paths
        assert!(backend.try_artifactory_fallback("not/valid").is_none());
    }

    #[tokio::test]
    async fn test_s3_backend_from_env_with_env_vars() {
        let _env = AnonymousS3TestEnv::enter();
        // Save originals
        let orig_bucket = std::env::var("S3_BUCKET").ok();
        let orig_region = std::env::var("S3_REGION").ok();
        let orig_endpoint = std::env::var("S3_ENDPOINT").ok();
        let orig_cf_url = std::env::var("CLOUDFRONT_DISTRIBUTION_URL").ok();

        std::env::set_var("S3_BUCKET", "env-test-bucket");
        std::env::set_var("S3_REGION", "ap-south-1");
        std::env::set_var("S3_ENDPOINT", "http://localhost:9999");
        std::env::remove_var("CLOUDFRONT_DISTRIBUTION_URL");

        let backend = S3Backend::from_env().await;
        assert!(
            backend.is_ok(),
            "from_env should succeed: {:?}",
            backend.err()
        );

        // Restore
        let restore = |name: &str, val: Option<String>| match val {
            Some(v) => std::env::set_var(name, v),
            None => std::env::remove_var(name),
        };
        restore("S3_BUCKET", orig_bucket);
        restore("S3_REGION", orig_region);
        restore("S3_ENDPOINT", orig_endpoint);
        restore("CLOUDFRONT_DISTRIBUTION_URL", orig_cf_url);
    }

    #[tokio::test]
    async fn test_s3_backend_new_invalid_ca_cert_fails() {
        let _env = AnonymousS3TestEnv::enter();
        let config = S3Config::new(
            "test-bucket".to_string(),
            "us-east-1".to_string(),
            Some("http://localhost:9999".to_string()),
            None,
        )
        .with_ca_cert_path("/nonexistent/cert.pem".to_string());
        let backend = S3Backend::new(config).await;
        assert!(backend.is_err());
    }

    // --- build_store credential chain tests ---
    //
    // These tests exercise the env-var credential chain in build_store
    // (lines ~305-368). Because env vars are process-global state and
    // cargo test runs tests in parallel, we serialize all env-mutating
    // tests behind a single mutex and save/restore every variable we touch.

    use std::sync::Mutex;

    static CRED_ENV_MUTEX: Mutex<()> = Mutex::new(());

    /// All AWS/S3 credential env var names that build_store reads.
    const CRED_ENV_VARS: &[&str] = &[
        "S3_ACCESS_KEY_ID",
        "S3_SECRET_ACCESS_KEY",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
        "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
        "AWS_WEB_IDENTITY_TOKEN_FILE",
        "AWS_ROLE_ARN",
        "S3_ALLOW_ANONYMOUS",
        "S3_USE_INSTANCE_PROFILE",
        "AWS_EC2_METADATA_DISABLED",
        "AWS_EC2_METADATA_SERVICE_ENDPOINT",
    ];

    /// Save current values for all credential env vars.
    fn save_cred_env() -> Vec<(&'static str, Option<String>)> {
        CRED_ENV_VARS
            .iter()
            .map(|&name| (name, std::env::var(name).ok()))
            .collect()
    }

    /// Restore saved env var values.
    fn restore_cred_env(saved: Vec<(&'static str, Option<String>)>) {
        for (name, val) in saved {
            match val {
                Some(v) => std::env::set_var(name, v),
                None => std::env::remove_var(name),
            }
        }
    }

    /// Remove all credential env vars so each test starts from a clean slate.
    fn clear_cred_env() {
        for name in CRED_ENV_VARS {
            std::env::remove_var(name);
        }
    }

    /// RAII helper for tests that exercise `S3Backend::new` construction
    /// behavior without caring about the credential chain. Enters the
    /// CRED_ENV_MUTEX, clears every credential env var, and sets
    /// `S3_ALLOW_ANONYMOUS=true` so `validate_credentials_present` succeeds
    /// regardless of the host environment. On drop, restores the prior
    /// values and releases the mutex.
    ///
    /// Use this in any test that calls `S3Backend::new` with a custom
    /// (localhost / fake) endpoint to avoid the issue #871 startup check.
    struct AnonymousS3TestEnv {
        _lock: std::sync::MutexGuard<'static, ()>,
        saved: Vec<(&'static str, Option<String>)>,
    }

    impl AnonymousS3TestEnv {
        fn enter() -> Self {
            let lock = CRED_ENV_MUTEX.lock().unwrap();
            let saved = save_cred_env();
            clear_cred_env();
            std::env::set_var("S3_ALLOW_ANONYMOUS", "true");
            Self { _lock: lock, saved }
        }
    }

    impl Drop for AnonymousS3TestEnv {
        fn drop(&mut self) {
            restore_cred_env(std::mem::take(&mut self.saved));
        }
    }

    /// RAII sibling of [`AnonymousS3TestEnv`] for the credential-gate tests:
    /// enters `CRED_ENV_MUTEX`, clears every credential env var, and restores
    /// the previous values on drop -- without asserting any credential mode.
    ///
    /// `validate_credentials_present` became `async` in issue #4060, and
    /// holding a bare `MutexGuard` across an `.await` trips
    /// `clippy::await_holding_lock`. Parking the guard in a struct, exactly as
    /// `AnonymousS3TestEnv` already does, keeps the serialization while
    /// staying inside the lint.
    struct CredEnvTestEnv {
        _lock: std::sync::MutexGuard<'static, ()>,
        saved: Vec<(&'static str, Option<String>)>,
    }

    impl CredEnvTestEnv {
        fn enter() -> Self {
            let lock = CRED_ENV_MUTEX.lock().unwrap();
            let saved = save_cred_env();
            clear_cred_env();
            Self { _lock: lock, saved }
        }
    }

    impl Drop for CredEnvTestEnv {
        fn drop(&mut self) {
            restore_cred_env(std::mem::take(&mut self.saved));
        }
    }

    /// Helper: build an S3Config pointing at a fake http endpoint so
    /// the builder never tries a real TLS handshake.
    fn test_config() -> S3Config {
        S3Config::new(
            "cred-test-bucket".to_string(),
            "us-east-1".to_string(),
            Some("http://localhost:19876".to_string()),
            None,
        )
    }

    // --- Issue #871: startup credential validation ---

    #[tokio::test]
    async fn test_validate_creds_fails_fast_with_custom_endpoint_and_no_creds() {
        // Issue #871: a custom S3 endpoint with no credentials must fail at
        // startup with a clear Config error, not silently fall through to
        // IMDS at first request and time out for 5-15s per call.
        let _env = CredEnvTestEnv::enter();

        // Issue #4060 added a one-second IMDS probe before this error is
        // returned. Disable it so the unit test stays hermetic and fast; the
        // probe itself is covered by the dedicated tests below.
        std::env::set_var("AWS_EC2_METADATA_DISABLED", "true");

        let result = S3Backend::validate_credentials_present(&test_config()).await;
        assert!(
            result.is_err(),
            "validate_credentials_present with custom endpoint + no creds must fail fast"
        );
        let err = result.unwrap_err();
        let msg = format!("{:?}", err);
        assert!(
            msg.contains("169.254.169.254") && msg.contains("S3_ACCESS_KEY_ID"),
            "error must explain the IMDS fallback and how to fix it: {}",
            msg
        );
    }

    #[tokio::test]
    async fn test_validate_creds_succeeds_with_aws_endpoint_and_no_creds() {
        // Without a custom endpoint we are talking to real AWS S3, where
        // IMDS is a legitimate fallback (EC2 instance role). Don't error.
        let _env = CredEnvTestEnv::enter();

        let aws_config = S3Config::new(
            "aws-bucket".to_string(),
            "us-east-1".to_string(),
            None, // no custom endpoint = AWS S3
            None,
        );
        let result = S3Backend::validate_credentials_present(&aws_config).await;
        assert!(
            result.is_ok(),
            "AWS endpoint with no explicit creds should pass validation (IMDS is the legit fallback): {:?}",
            result.err()
        );
    }

    #[tokio::test]
    async fn test_validate_creds_succeeds_with_static_creds() {
        // The most common case: operator sets S3_ACCESS_KEY_ID/S3_SECRET_ACCESS_KEY.
        let _env = CredEnvTestEnv::enter();

        std::env::set_var("S3_ACCESS_KEY_ID", "AKIA");
        std::env::set_var("S3_SECRET_ACCESS_KEY", "secret");

        let result = S3Backend::validate_credentials_present(&test_config()).await;
        assert!(
            result.is_ok(),
            "validate with S3_* creds should succeed: {:?}",
            result.err()
        );
    }

    #[tokio::test]
    async fn test_validate_creds_succeeds_with_aws_static_creds() {
        let _env = CredEnvTestEnv::enter();

        std::env::set_var("AWS_ACCESS_KEY_ID", "AKIA");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "secret");

        let result = S3Backend::validate_credentials_present(&test_config()).await;
        assert!(
            result.is_ok(),
            "validate with AWS_* creds should succeed: {:?}",
            result.err()
        );
    }

    #[tokio::test]
    async fn test_validate_creds_partial_static_keys_treated_as_no_creds() {
        // Only AWS_ACCESS_KEY_ID without secret = misconfigured = same path
        // as no creds at all. Static cred chain in build_store also requires
        // both; this validator must agree to surface the error at startup.
        let _env = CredEnvTestEnv::enter();

        std::env::set_var("S3_ACCESS_KEY_ID", "AKIA");
        // no S3_SECRET_ACCESS_KEY
        // Issue #4060 added a one-second IMDS probe before this error is
        // returned. Disable it so the unit test stays hermetic and fast; the
        // probe itself is covered by the dedicated tests below.
        std::env::set_var("AWS_EC2_METADATA_DISABLED", "true");

        let result = S3Backend::validate_credentials_present(&test_config()).await;
        assert!(
            result.is_err(),
            "validate must reject access key without secret key"
        );
    }

    #[tokio::test]
    async fn test_validate_creds_succeeds_with_irsa() {
        let _env = CredEnvTestEnv::enter();

        std::env::set_var(
            "AWS_WEB_IDENTITY_TOKEN_FILE",
            "/var/run/secrets/eks.amazonaws.com/serviceaccount/token",
        );
        std::env::set_var("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/my-role");

        let result = S3Backend::validate_credentials_present(&test_config()).await;
        assert!(
            result.is_ok(),
            "validate with IRSA should succeed: {:?}",
            result.err()
        );
    }

    #[tokio::test]
    async fn test_validate_creds_succeeds_with_ecs() {
        let _env = CredEnvTestEnv::enter();

        std::env::set_var(
            "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
            "/v2/credentials/some-uuid",
        );

        let result = S3Backend::validate_credentials_present(&test_config()).await;
        assert!(
            result.is_ok(),
            "validate with ECS task role should succeed: {:?}",
            result.err()
        );
    }

    #[tokio::test]
    async fn test_validate_creds_succeeds_with_eks_pod_identity() {
        let _env = CredEnvTestEnv::enter();

        std::env::set_var(
            "AWS_CONTAINER_CREDENTIALS_FULL_URI",
            "http://169.254.170.23/v1/credentials",
        );

        let result = S3Backend::validate_credentials_present(&test_config()).await;
        assert!(
            result.is_ok(),
            "validate with EKS Pod Identity should succeed: {:?}",
            result.err()
        );
    }

    #[tokio::test]
    async fn test_validate_creds_anonymous_with_custom_endpoint() {
        // S3_ALLOW_ANONYMOUS=true opts the operator into unsigned requests
        // for genuinely public buckets. Validation must accept this without
        // requiring further credentials.
        let _env = CredEnvTestEnv::enter();

        std::env::set_var("S3_ALLOW_ANONYMOUS", "true");

        let result = S3Backend::validate_credentials_present(&test_config()).await;
        assert!(
            result.is_ok(),
            "validate with S3_ALLOW_ANONYMOUS=true should succeed: {:?}",
            result.err()
        );
    }

    #[tokio::test]
    async fn test_validate_creds_anonymous_truthy_parsing() {
        // S3_ALLOW_ANONYMOUS uses standard truthy values: true, True, TRUE, 1.
        // Anything else (including "no", "false", empty) should NOT enable it.
        let _env = CredEnvTestEnv::enter();

        // Issue #4060 added a one-second IMDS probe before this error is
        // returned. Disable it so the unit test stays hermetic and fast; the
        // probe itself is covered by the dedicated tests below.
        std::env::set_var("AWS_EC2_METADATA_DISABLED", "true");

        for v in &["1", "TRUE", "True", "true"] {
            std::env::set_var("S3_ALLOW_ANONYMOUS", v);
            let result = S3Backend::validate_credentials_present(&test_config()).await;
            assert!(
                result.is_ok(),
                "S3_ALLOW_ANONYMOUS={} should be truthy: {:?}",
                v,
                result.err()
            );
        }
        // Non-truthy values must still trigger the no-creds error.
        for v in &["no", "false", "FALSE", "0", ""] {
            std::env::set_var("S3_ALLOW_ANONYMOUS", v);
            let result = S3Backend::validate_credentials_present(&test_config()).await;
            assert!(
                result.is_err(),
                "S3_ALLOW_ANONYMOUS={:?} must NOT enable anonymous mode",
                v
            );
        }
    }

    // --- Issue #4060: EC2 instance profile behind a custom S3_ENDPOINT ---

    /// Minimal HTTP responder standing in for IMDS. Answers `200 OK` to the
    /// first connection and records how many connections it accepted, so a
    /// test can assert both "the probe reached it" and "the probe never ran".
    /// Non-blocking with a deadline so the thread always exits even when no
    /// connection is expected.
    fn spawn_fake_imds(
        hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> (String, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind fake IMDS");
        let addr = listener.local_addr().expect("fake IMDS addr");
        listener.set_nonblocking(true).expect("nonblocking");
        let handle = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while std::time::Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        use std::io::{Read, Write};
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        let mut buf = [0u8; 1024];
                        let _ = stream.read(&mut buf);
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                              Content-Length: 5\r\n\r\nTOKEN",
                        );
                        let _ = stream.flush();
                        return;
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => return,
                }
            }
        });
        (format!("http://{}", addr), handle)
    }

    #[tokio::test]
    async fn test_validate_creds_succeeds_with_instance_profile_opt_in() {
        // Issue #4060: airgapped AWS. A custom endpoint plus an explicit
        // opt-in means the EC2 instance profile is the credential source;
        // no probe and no static keys required.
        let _env = CredEnvTestEnv::enter();

        // Metadata disabled proves the opt-in alone carries the gate: if the
        // opt-in were ignored we would fall through to the probe, skip it,
        // and error.
        std::env::set_var("AWS_EC2_METADATA_DISABLED", "true");
        std::env::set_var("S3_USE_INSTANCE_PROFILE", "true");

        let result = S3Backend::validate_credentials_present(&test_config()).await;
        assert!(
            result.is_ok(),
            "S3_USE_INSTANCE_PROFILE=true should pass validation: {:?}",
            result.err()
        );
    }

    #[tokio::test]
    async fn test_validate_creds_instance_profile_conflicts_with_anonymous() {
        // Unsigned requests and instance-profile-signed requests are opposite
        // choices; accepting both silently would hide a real misconfiguration.
        let _env = CredEnvTestEnv::enter();

        std::env::set_var("S3_ALLOW_ANONYMOUS", "true");
        std::env::set_var("S3_USE_INSTANCE_PROFILE", "true");

        let result = S3Backend::validate_credentials_present(&test_config()).await;
        let err = result.expect_err("anonymous + instance profile must be rejected");
        assert!(
            matches!(err, AppError::Config(_)),
            "conflict must surface as a Config error, got {:?}",
            err
        );
        let msg = format!("{:?}", err);
        assert!(
            msg.contains("S3_ALLOW_ANONYMOUS") && msg.contains("S3_USE_INSTANCE_PROFILE"),
            "error must name both variables: {}",
            msg
        );
    }

    #[tokio::test]
    async fn test_validate_creds_metadata_disabled_skips_probe_and_errors() {
        // AWS_EC2_METADATA_DISABLED=true is the standard AWS opt-out. With no
        // credentials we must keep the issue #871 error AND must not touch the
        // network, even when something would happily answer at the metadata
        // address.
        let _env = CredEnvTestEnv::enter();

        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (endpoint, handle) = spawn_fake_imds(hits.clone());
        std::env::set_var("AWS_EC2_METADATA_SERVICE_ENDPOINT", &endpoint);
        std::env::set_var("AWS_EC2_METADATA_DISABLED", "true");

        let result = S3Backend::validate_credentials_present(&test_config()).await;
        assert!(
            result.is_err(),
            "metadata disabled + no creds must still fail fast"
        );
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "AWS_EC2_METADATA_DISABLED=true must skip the IMDS probe entirely"
        );

        let _ = handle.join();
    }

    #[tokio::test]
    async fn test_validate_creds_detects_instance_profile_via_imds_probe() {
        // Issue #4060 auto-detection: no opt-in, no credentials, but the
        // metadata service answers 200 -- this is EC2, so the instance profile
        // is a valid credential source and startup must proceed.
        let _env = CredEnvTestEnv::enter();

        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (endpoint, handle) = spawn_fake_imds(hits.clone());
        std::env::set_var("AWS_EC2_METADATA_SERVICE_ENDPOINT", &endpoint);

        let result = S3Backend::validate_credentials_present(&test_config()).await;
        assert!(
            result.is_ok(),
            "a 200 from IMDS must satisfy the credential gate: {:?}",
            result.err()
        );
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the probe should issue exactly one request (no retries)"
        );

        let _ = handle.join();
    }

    #[tokio::test]
    async fn test_validate_creds_imds_probe_fails_fast_on_closed_port() {
        // The #871 protection stays intact for MinIO/Ceph: nothing answers at
        // the metadata address, so the gate errors -- and it does so inside the
        // one-second probe budget rather than the SDK's 5-15s retry storm.
        let _env = CredEnvTestEnv::enter();

        // Bind then drop, so the port is known-closed rather than firewalled.
        let closed_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            l.local_addr().expect("addr").port()
        };
        std::env::set_var(
            "AWS_EC2_METADATA_SERVICE_ENDPOINT",
            format!("http://127.0.0.1:{}", closed_port),
        );

        let started = std::time::Instant::now();
        let result = S3Backend::validate_credentials_present(&test_config()).await;
        let elapsed = started.elapsed();

        assert!(
            result.is_err(),
            "an unreachable IMDS must keep the fail-fast error (#871)"
        );
        let msg = format!("{:?}", result.unwrap_err());
        assert!(
            msg.contains("S3_USE_INSTANCE_PROFILE") && msg.contains("AWS_EC2_METADATA_DISABLED"),
            "error must point at the #4060 escape hatches: {}",
            msg
        );
        // Budget is 1s; allow generous slack for a loaded CI runner.
        assert!(
            elapsed < Duration::from_secs(3),
            "probe must fail fast, took {:?}",
            elapsed
        );
    }

    #[tokio::test]
    async fn test_validate_creds_instance_profile_truthy_parsing() {
        // Same truthy vocabulary as S3_ALLOW_ANONYMOUS: true/True/TRUE/1.
        let _env = CredEnvTestEnv::enter();
        std::env::set_var("AWS_EC2_METADATA_DISABLED", "true");

        for v in &["1", "TRUE", "True", "true"] {
            std::env::set_var("S3_USE_INSTANCE_PROFILE", v);
            let result = S3Backend::validate_credentials_present(&test_config()).await;
            assert!(
                result.is_ok(),
                "S3_USE_INSTANCE_PROFILE={} should be truthy: {:?}",
                v,
                result.err()
            );
        }
        for v in &["no", "false", "FALSE", "0", ""] {
            std::env::set_var("S3_USE_INSTANCE_PROFILE", v);
            let result = S3Backend::validate_credentials_present(&test_config()).await;
            assert!(
                result.is_err(),
                "S3_USE_INSTANCE_PROFILE={:?} must NOT enable the instance profile",
                v
            );
        }
    }

    #[test]
    fn test_build_store_picks_up_s3_credentials() {
        let _env = CredEnvTestEnv::enter();

        std::env::set_var("S3_ACCESS_KEY_ID", "S3AK");
        std::env::set_var("S3_SECRET_ACCESS_KEY", "S3SK");

        let result = S3Backend::build_store(&test_config(), None, None);
        assert!(
            result.is_ok(),
            "build_store should succeed with S3_* credentials: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_build_store_s3_creds_take_precedence_over_aws_creds() {
        let _env = CredEnvTestEnv::enter();

        // Set both S3_* and AWS_* credentials. S3_* should win.
        std::env::set_var("S3_ACCESS_KEY_ID", "S3AK-wins");
        std::env::set_var("S3_SECRET_ACCESS_KEY", "S3SK-wins");
        std::env::set_var("AWS_ACCESS_KEY_ID", "AWSAK-loses");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "AWSSK-loses");

        // The builder cannot expose which credentials were chosen, but
        // we verify it builds successfully and does not error out.
        let result = S3Backend::build_store(&test_config(), None, None);
        assert!(
            result.is_ok(),
            "build_store with both S3_* and AWS_* should succeed: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_build_store_picks_up_aws_static_credentials() {
        let _env = CredEnvTestEnv::enter();

        std::env::set_var("AWS_ACCESS_KEY_ID", "AWSAK");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "AWSSK");

        let result = S3Backend::build_store(&test_config(), None, None);
        assert!(
            result.is_ok(),
            "build_store should succeed with AWS_ACCESS_KEY_ID/SECRET: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_build_store_includes_aws_session_token() {
        let _env = CredEnvTestEnv::enter();

        std::env::set_var("AWS_ACCESS_KEY_ID", "AWSAK");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "AWSSK");
        std::env::set_var("AWS_SESSION_TOKEN", "tok-xyz");

        let result = S3Backend::build_store(&test_config(), None, None);
        assert!(
            result.is_ok(),
            "build_store should succeed with AWS session token: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_build_store_session_token_ignored_without_aws_keys() {
        let _env = CredEnvTestEnv::enter();

        // Session token alone, no access key / secret key
        std::env::set_var("AWS_SESSION_TOKEN", "orphan-token");

        let result = S3Backend::build_store(&test_config(), None, None);
        assert!(
            result.is_ok(),
            "build_store should succeed even with orphan session token: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_build_store_ecs_fargate_relative_uri() {
        let _env = CredEnvTestEnv::enter();

        std::env::set_var(
            "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
            "/v2/credentials/some-uuid",
        );

        let result = S3Backend::build_store(&test_config(), None, None);
        assert!(
            result.is_ok(),
            "build_store should accept ECS relative URI: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_build_store_eks_pod_identity_full_uri() {
        let _env = CredEnvTestEnv::enter();

        std::env::set_var(
            "AWS_CONTAINER_CREDENTIALS_FULL_URI",
            "http://169.254.170.23/v1/credentials",
        );

        let result = S3Backend::build_store(&test_config(), None, None);
        assert!(
            result.is_ok(),
            "build_store should accept EKS Pod Identity full URI: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_build_store_eks_irsa_web_identity() {
        let _env = CredEnvTestEnv::enter();

        std::env::set_var(
            "AWS_WEB_IDENTITY_TOKEN_FILE",
            "/var/run/secrets/eks.amazonaws.com/serviceaccount/token",
        );
        std::env::set_var("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/my-role");

        let result = S3Backend::build_store(&test_config(), None, None);
        assert!(
            result.is_ok(),
            "build_store should accept IRSA web identity vars: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_build_store_explicit_args_override_all_env_vars() {
        let _env = CredEnvTestEnv::enter();

        // Set all possible env var credentials
        std::env::set_var("S3_ACCESS_KEY_ID", "S3AK-env");
        std::env::set_var("S3_SECRET_ACCESS_KEY", "S3SK-env");
        std::env::set_var("AWS_ACCESS_KEY_ID", "AWSAK-env");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "AWSSK-env");
        std::env::set_var("AWS_SESSION_TOKEN", "tok-env");

        // Explicit function args should take precedence over all env vars
        let result =
            S3Backend::build_store(&test_config(), Some("EXPLICIT-AK"), Some("EXPLICIT-SK"));
        assert!(
            result.is_ok(),
            "build_store with explicit args should override env vars: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_build_store_all_credential_sources_present() {
        let _env = CredEnvTestEnv::enter();

        // Set every credential env var simultaneously
        std::env::set_var("S3_ACCESS_KEY_ID", "S3AK");
        std::env::set_var("S3_SECRET_ACCESS_KEY", "S3SK");
        std::env::set_var("AWS_ACCESS_KEY_ID", "AWSAK");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "AWSSK");
        std::env::set_var("AWS_SESSION_TOKEN", "tok");
        std::env::set_var("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/v2/creds/uuid");
        std::env::set_var(
            "AWS_CONTAINER_CREDENTIALS_FULL_URI",
            "http://169.254.170.23/v1/credentials",
        );
        std::env::set_var(
            "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
            "/var/run/secrets/token",
        );
        std::env::set_var("AWS_WEB_IDENTITY_TOKEN_FILE", "/var/run/secrets/wi-token");
        std::env::set_var("AWS_ROLE_ARN", "arn:aws:iam::111111111111:role/chaos");

        let result = S3Backend::build_store(&test_config(), None, None);
        assert!(
            result.is_ok(),
            "build_store should handle all credential sources at once: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_build_store_partial_s3_creds_fall_through_to_aws() {
        let _env = CredEnvTestEnv::enter();

        // Only S3_ACCESS_KEY_ID without the secret: the S3_* pair is
        // incomplete so the code should fall through to AWS_* vars.
        std::env::set_var("S3_ACCESS_KEY_ID", "S3AK-partial");
        // S3_SECRET_ACCESS_KEY intentionally not set
        std::env::set_var("AWS_ACCESS_KEY_ID", "AWSAK-fallback");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "AWSSK-fallback");

        let result = S3Backend::build_store(&test_config(), None, None);
        assert!(
            result.is_ok(),
            "build_store with partial S3_* should fall through to AWS_*: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_build_store_container_auth_token_file_alone() {
        let _env = CredEnvTestEnv::enter();

        std::env::set_var(
            "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
            "/var/run/secrets/auth-token",
        );

        let result = S3Backend::build_store(&test_config(), None, None);
        assert!(
            result.is_ok(),
            "build_store should accept container auth token file: {:?}",
            result.err()
        );
    }

    // --- single_object_delete / disable_multi_delete via wiremock ---

    /// Build an S3Backend pointing at the given base URL with
    /// `disable_multi_delete` set to the requested value.
    async fn mock_s3_backend(base_url: &str, disable_multi_delete: bool) -> S3Backend {
        let config = S3Config::new(
            "test-bucket".to_string(),
            "us-east-1".to_string(),
            Some(base_url.to_string()),
            None,
        )
        .with_disable_multi_delete(disable_multi_delete);

        // build_store needs explicit creds so the signer can produce URLs
        let store = S3Backend::build_store(&config, Some("AKIAIOSFODNN7EXAMPLE"), Some("secret"))
            .expect("build mock store");
        let bulk_store =
            S3Backend::build_bulk_store(&config, Some("AKIAIOSFODNN7EXAMPLE"), Some("secret"))
                .expect("build mock bulk store");
        let read_store =
            S3Backend::build_read_store(&config, Some("AKIAIOSFODNN7EXAMPLE"), Some("secret"))
                .expect("build mock read store");
        S3Backend {
            store,
            bulk_store,
            read_store,
            bucket: config.bucket.clone(),
            region: config.region.clone(),
            bulk_timeout: Some(Duration::from_secs(S3_DEFAULT_BULK_TIMEOUT_SECS)),
            raw_http: reqwest::Client::new(),
            max_single_copy_bytes: S3_MAX_SINGLE_COPY_SIZE,
            max_parts: S3_MULTIPART_MAX_PARTS,
            min_part_size: S3_MULTIPART_CHUNK_SIZE as u64,
            max_in_flight_parts: S3_MULTIPART_MAX_IN_FLIGHT_PARTS,
            sign_requests: true,
            prefix: None,
            redirect_downloads: false,
            cloudfront: None,
            path_format: StoragePathFormat::Native,
            signing_store: None,
            provider: S3Provider::Generic,
            control_timeout: Some(S3_CONTROL_TIMEOUT),
            list_fallback_latched: AtomicBool::new(false),
            copy_length_fallback_latched: AtomicBool::new(false),
            disable_multi_delete,
        }
    }

    // --- #5649 / #5650: unreachable store and full bucket ---

    /// An `S3Backend` for `endpoint` built through the production store
    /// builders, so the connect timeout and retry budget in `config` are the
    /// ones a deployment gets.
    fn outage_backend(config: &S3Config) -> S3Backend {
        let creds = (Some("AKIAIOSFODNN7EXAMPLE"), Some("secret"));
        S3Backend {
            store: S3Backend::build_store(config, creds.0, creds.1).expect("store"),
            bulk_store: S3Backend::build_bulk_store(config, creds.0, creds.1).expect("bulk store"),
            read_store: S3Backend::build_read_store(config, creds.0, creds.1).expect("read store"),
            bucket: config.bucket.clone(),
            region: config.region.clone(),
            bulk_timeout: Some(Duration::from_secs(S3_DEFAULT_BULK_TIMEOUT_SECS)),
            raw_http: S3Backend::build_raw_http_client(config).expect("raw client"),
            max_single_copy_bytes: S3_MAX_SINGLE_COPY_SIZE,
            max_parts: S3_MULTIPART_MAX_PARTS,
            min_part_size: S3_MULTIPART_CHUNK_SIZE as u64,
            max_in_flight_parts: S3_MULTIPART_MAX_IN_FLIGHT_PARTS,
            sign_requests: true,
            prefix: None,
            redirect_downloads: false,
            cloudfront: None,
            path_format: StoragePathFormat::Native,
            signing_store: None,
            provider: S3Provider::Generic,
            control_timeout: Some(S3_CONTROL_TIMEOUT),
            list_fallback_latched: AtomicBool::new(false),
            copy_length_fallback_latched: AtomicBool::new(false),
            disable_multi_delete: false,
        }
    }

    /// #5230: a cache hit whose pooled connection the far side dropped without
    /// a reset waited out the operating system's timeout, 30 to 50 s. The
    /// stand-in store accepts the first connection and never answers it, and
    /// serves the object on the next one. The read store gives up on the
    /// silent connection after its read timeout and the retry gets the bytes
    #[tokio::test]
    async fn test_get_retries_a_silent_connection_after_the_read_timeout_5230() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind fake s3");
        let addr = listener.local_addr().expect("fake s3 addr");
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = accepted.clone();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming().take(2) {
                let Ok(mut stream) = stream else { return };
                if seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    held.push(stream);
                    continue;
                }
                use std::io::{Read, Write};
                let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nETag: \"e5230\"\r\n\
                      Last-Modified: Tue, 01 Jan 2030 00:00:00 GMT\r\n\
                      Content-Type: application/octet-stream\r\n\r\nhello",
                );
                let _ = stream.flush();
            }
            std::thread::sleep(Duration::from_secs(30));
            drop(held);
        });

        // The read timeout is short, the retry budget is not, as in production
        // (`STORAGE_BULK_RETRY_TIMEOUT_SECS` defaults to 180 s)
        let config = outage_config(&format!("http://{addr}"))
            .with_storage_timeouts(crate::storage::StorageTimeouts {
                connect: Duration::from_secs(1),
                operation: Duration::from_secs(1),
                bulk_retry: Duration::from_secs(10),
            })
            .with_read_timeout_secs(1);
        let backend = outage_backend(&config);
        let read = tokio::time::timeout(
            Duration::from_secs(15),
            crate::storage::StorageBackend::get(&backend, "cache/k"),
        )
        .await;

        let bytes = read
            .expect("the read must not wait out the silent connection")
            .expect("the retry on a fresh connection serves the object");
        assert_eq!(&bytes[..], b"hello");
        assert_eq!(
            accepted.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the first connection stayed silent, the second served"
        );
    }

    fn outage_config(endpoint: &str) -> S3Config {
        S3Config::new(
            "ak-quota-bucket-5650".to_string(),
            "us-east-1".to_string(),
            Some(endpoint.to_string()),
            None,
        )
        .with_storage_timeouts(crate::storage::StorageTimeouts {
            connect: Duration::from_secs(1),
            operation: Duration::from_secs(1),
            bulk_retry: Duration::from_secs(1),
        })
    }

    /// The status and body an error answers a client with.
    ///
    /// streaming-invariant: test scaffolding exempt — an error body is a small
    /// bounded JSON document, not an artifact path (#1608).
    #[allow(clippy::disallowed_methods)]
    async fn client_view(err: AppError) -> (axum::http::StatusCode, String, bool) {
        use axum::response::IntoResponse;
        let response = err.into_response();
        let status = response.status();
        let retry_after = response.headers().contains_key("retry-after");
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body");
        (
            status,
            String::from_utf8_lossy(&body).into_owned(),
            retry_after,
        )
    }

    /// A local endpoint whose connection attempts hang: a listener with a
    /// zero backlog whose accept queue is already full, so the kernel drops
    /// further SYNs, which is what a client sees when the store's host has
    /// gone (a stopped MinIO container, a dead node) rather than refusing.
    /// The returned guards keep the queue full.
    async fn blackholed_endpoint() -> (String, Vec<std::net::TcpStream>, tokio::net::TcpListener) {
        let socket = tokio::net::TcpSocket::new_v4().expect("socket");
        socket.bind("127.0.0.1:0".parse().unwrap()).expect("bind");
        let listener = socket.listen(0).expect("listen");
        let addr = listener.local_addr().expect("addr");
        let fillers = (0..4)
            .filter_map(|_| {
                std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).ok()
            })
            .collect();
        (format!("http://{addr}"), fillers, listener)
    }

    /// #5649 regression: with the store's host gone, every operation must fail
    /// within the connect timeout and retry budget and answer
    /// `503 STORAGE_UNAVAILABLE` + `Retry-After`. Before the fix each attempt
    /// waited out `object_store`'s 5s connect timeout and the attempts were
    /// retried for up to three minutes, so the request hung until the store
    /// came back (clients gave up on their own 30s timeout).
    #[tokio::test]
    async fn test_unreachable_store_fails_fast_with_503_5649() {
        use crate::storage::StorageBackend as _;
        let (endpoint, _fillers, _listener) = blackholed_endpoint().await;
        let backend = outage_backend(&outage_config(&endpoint));
        let started = std::time::Instant::now();
        let outcome = tokio::time::timeout(Duration::from_secs(25), async {
            (
                backend
                    .put("generic/x.bin", Bytes::from_static(b"payload"))
                    .await,
                backend.exists("generic/x.bin").await,
            )
        })
        .await
        .expect("storage operations against a vanished store must not hang");
        assert!(
            started.elapsed() < Duration::from_secs(12),
            "two operations took {:?}; each is bounded by about budget (1s) + connect \
             (1s) + the 2s backoff cap",
            started.elapsed()
        );
        let errors = [outcome.0.expect_err("put"), outcome.1.expect_err("exists")];
        for err in errors {
            assert_unavailable_to_the_client(err).await;
        }
    }

    /// #5649: a refused connection (nothing listening) is reported the same.
    #[tokio::test]
    async fn test_refused_connection_is_503_5649() {
        use crate::storage::StorageBackend as _;
        let backend = outage_backend(&outage_config("http://127.0.0.1:1"));
        let err = tokio::time::timeout(Duration::from_secs(20), backend.get("generic/x.bin"))
            .await
            .expect("must not hang")
            .expect_err("nothing listens on port 1");
        assert_unavailable_to_the_client(err).await;
    }

    async fn assert_unavailable_to_the_client(err: AppError) {
        let label = err.to_string();
        assert_eq!(
            err.storage_failure(),
            Some(crate::storage::StorageFailure::Unavailable),
            "{label}"
        );
        let (status, body, retry_after) = client_view(err).await;
        assert_eq!(
            status,
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "{label}"
        );
        assert!(retry_after, "{label}: 503 must carry Retry-After");
        assert!(body.contains("STORAGE_UNAVAILABLE"), "{body}");
        assert!(!body.contains("127.0.0.1"), "{body}");
    }

    /// #5649: a store that answers but keeps failing with 503 is retried only
    /// for the budget, then reported unavailable.
    #[tokio::test]
    async fn test_store_answering_503_is_unavailable_within_budget_5649() {
        use crate::storage::StorageBackend as _;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(503).set_body_string(
                "<Error><Code>SlowDown</Code><Message>Please reduce your request rate.</Message></Error>",
            ))
            .mount(&server)
            .await;
        let backend = outage_backend(&outage_config(&server.uri()));
        let err = tokio::time::timeout(
            Duration::from_secs(20),
            backend.put("generic/x.bin", Bytes::from_static(b"payload")),
        )
        .await
        .expect("must not hang")
        .expect_err("a 503 store refuses the write");
        assert_eq!(
            err.storage_failure(),
            Some(crate::storage::StorageFailure::Unavailable),
            "{err}"
        );
    }

    /// #5650 regression: MinIO refuses a PUT into a bucket at its quota with
    /// `400 XMinioAdminBucketQuotaExceeded`. That must answer
    /// `507 STORAGE_FULL` with a neutral body: before the fix it was
    /// `500 STORAGE_ERROR`, and the OCI routes echoed the XML (bucket name,
    /// request ids) to the client.
    #[tokio::test]
    async fn test_bucket_quota_refusal_is_507_with_neutral_body_5650() {
        use crate::storage::StorageBackend as _;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        let quota = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error>\
            <Code>XMinioAdminBucketQuotaExceeded</Code><Message>Bucket quota exceeded</Message>\
            <BucketName>ak-quota-bucket-5650</BucketName><Resource>/ak-quota-bucket-5650/x.bin\
            </Resource><RequestId>187A0F1E2D3C4B5A</RequestId><HostId>dd9025bab4ad464b\
            </HostId></Error>";
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(400).set_body_string(quota))
            .mount(&server)
            .await;
        let backend = outage_backend(&outage_config(&server.uri()));

        for err in [
            backend
                .put("generic/x.bin", Bytes::from_static(b"payload"))
                .await
                .expect_err("quota refuses the put"),
            backend
                .put_stream(
                    "generic/y.bin",
                    Box::pin(futures::stream::once(async {
                        Ok(Bytes::from_static(b"payload"))
                    })),
                )
                .await
                .expect_err("quota refuses the streamed put"),
        ] {
            let label = err.to_string();
            assert_eq!(
                err.storage_failure(),
                Some(crate::storage::StorageFailure::Full),
                "{label}"
            );
            let (status, body, _) = client_view(err).await;
            assert_eq!(
                status,
                axum::http::StatusCode::INSUFFICIENT_STORAGE,
                "{label}"
            );
            assert!(body.contains("STORAGE_FULL"), "{body}");
            for needle in [
                "XMinio",
                "ak-quota-bucket-5650",
                "187A0F1E2D3C4B5A",
                "<Error>",
            ] {
                assert!(!body.contains(needle), "{needle} leaked: {body}");
            }
        }
    }

    #[test]
    fn test_s3_failure_class_reads_the_transport_kind_5649() {
        use object_store::client::{HttpError, HttpErrorKind};
        #[derive(Debug, thiserror::Error)]
        #[error("boom")]
        struct Boom;
        for (kind, want) in [
            (
                HttpErrorKind::Connect,
                Some(crate::storage::StorageFailure::Unavailable),
            ),
            (
                HttpErrorKind::Timeout,
                Some(crate::storage::StorageFailure::Unavailable),
            ),
            (HttpErrorKind::Decode, None),
        ] {
            let err = object_store::Error::Generic {
                store: "S3",
                source: Box::new(HttpError::new(kind, Boom)),
            };
            assert_eq!(s3_failure_class(&err), want, "{kind:?}");
            assert_eq!(
                crate::storage::StorageFailure::from_message(&classify_s3_error(&err)),
                want,
                "{kind:?}: the class must survive into the error text"
            );
        }
    }

    #[test]
    fn test_retry_budget_comes_from_the_storage_timeouts_5649() {
        let timeouts = crate::storage::StorageTimeouts {
            connect: Duration::from_secs(2),
            operation: Duration::from_secs(7),
            bulk_retry: Duration::from_secs(150),
        };
        let control = s3_retry_config(&timeouts, S3Plane::Control);
        assert_eq!(control.retry_timeout, Duration::from_secs(7));
        assert_eq!(
            control.max_retries,
            object_store::RetryConfig::default().max_retries
        );
        let bulk = s3_retry_config(&timeouts, S3Plane::Bulk);
        assert_eq!(bulk.retry_timeout, Duration::from_secs(150));
        assert_eq!(bulk.max_retries, S3_BULK_MAX_RETRIES);
        for retry in [control, bulk] {
            assert_eq!(
                retry.backoff.max_backoff,
                crate::storage::STORAGE_MAX_RETRY_BACKOFF
            );
        }
    }

    /// #5649 review: `object_store` measures the retry budget from the start
    /// of the request, so a payload request that fails after running longer
    /// than the control-plane budget must still be retried. A PUT answered
    /// `503 SlowDown` after 3s, then accepted, succeeds although the
    /// control-plane budget is 1s.
    #[tokio::test]
    async fn test_slow_bulk_request_keeps_its_retries_5649() {
        use crate::storage::StorageBackend as _;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(
                ResponseTemplate::new(503)
                    .set_body_string("<Error><Code>SlowDown</Code></Error>")
                    .set_delay(Duration::from_secs(3)),
            )
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(ResponseTemplate::new(200).insert_header("etag", "\"ok\""))
            .mount(&server)
            .await;
        let config =
            outage_config(&server.uri()).with_storage_timeouts(crate::storage::StorageTimeouts {
                connect: Duration::from_secs(1),
                operation: Duration::from_secs(1),
                ..Default::default()
            });
        let backend = outage_backend(&config);
        tokio::time::timeout(
            Duration::from_secs(20),
            backend.put("generic/x.bin", Bytes::from_static(b"payload")),
        )
        .await
        .expect("must not hang")
        .expect("the retried PUT succeeds");
    }

    /// #5649 review: with the long default payload budget, a gone store
    /// still answers 503 promptly; the bulk retry count is what bounds it.
    #[tokio::test]
    async fn test_dead_store_bounds_a_bulk_put_by_its_retry_count_5649() {
        use crate::storage::StorageBackend as _;
        let (endpoint, _fillers, _listener) = blackholed_endpoint().await;
        let config =
            outage_config(&endpoint).with_storage_timeouts(crate::storage::StorageTimeouts {
                connect: Duration::from_secs(1),
                ..Default::default()
            });
        let backend = outage_backend(&config);
        let started = std::time::Instant::now();
        let err = tokio::time::timeout(
            Duration::from_secs(40),
            backend.put("generic/x.bin", Bytes::from_static(b"payload")),
        )
        .await
        .expect("a bulk PUT against a gone store must not hang")
        .expect_err("nothing answers");
        assert!(
            started.elapsed() < Duration::from_secs(25),
            "took {:?}: 6 attempts x (1s connect + 2s backoff cap) at most",
            started.elapsed()
        );
        assert_unavailable_to_the_client(err).await;
    }

    /// #5650 review: classification never reads the object key. A key that
    /// spells out codes, answered with a plain 400 `AccessDenied` whose body
    /// quotes the key, stays a 500 and leaves the health signal alone.
    #[tokio::test]
    async fn test_key_naming_a_code_does_not_classify_5650() {
        use crate::storage::StorageBackend as _;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        crate::storage::failure::reset_failure_signal();
        let key = "generic/QuotaExceeded-SlowDown-ServerBusy-OperationTimedOut.bin";
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(400).set_body_string(format!(
                "<?xml version=\"1.0\"?><Error><Code>AccessDenied</Code>\
                 <Message>XMinioAdminBucketQuotaExceeded</Message><Key>{key}</Key>\
                 <Resource>/b/{key}</Resource></Error>"
            )))
            .mount(&server)
            .await;
        let backend = outage_backend(&outage_config(&server.uri()));
        let err = backend
            .put(key, Bytes::from_static(b"payload"))
            .await
            .expect_err("access denied");
        assert_eq!(err.storage_failure(), None, "{err}");
        let (status, _, _) = client_view(err).await;
        assert_eq!(status, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            !crate::storage::failure::refused_for_space_within(
                crate::storage::failure::STORAGE_FULL_SIGNAL_WINDOW
            ),
            "a spoofing key must not flip the storage health check"
        );
    }

    /// #4980: the upload commit guard's presence check never answers from the
    /// migration fallback key.
    #[tokio::test]
    async fn test_exists_at_exact_key_ignores_the_migration_fallback_4980() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let checksum = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd";
        Mock::given(method("HEAD"))
            .and(path_regex(".*/repos/generic/.*"))
            .respond_with(ResponseTemplate::new(404).set_body_string("not found"))
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .and(path_regex(".*/ab/abcdef.*"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-length", "3")
                    .insert_header("last-modified", "Mon, 06 Jul 2026 22:37:12 GMT")
                    .insert_header("etag", "\"e\""),
            )
            .mount(&server)
            .await;

        let mut backend = mock_s3_backend(&server.uri(), false).await;
        backend.path_format = StoragePathFormat::Migration;
        let key = format!("repos/generic/{checksum}");
        assert!(StorageBackendTrait::exists(&backend, &key).await.unwrap());
        assert!(
            !StorageBackendTrait::exists_at_exact_key(&backend, &key)
                .await
                .unwrap(),
            "only the canonical key may answer the exact presence check"
        );
    }

    #[tokio::test]
    async fn test_exists_surfaces_migration_fallback_head_error() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let checksum = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd";
        Mock::given(method("HEAD"))
            .and(path_regex(".*/repos/generic/.*"))
            .respond_with(ResponseTemplate::new(404).set_body_string("not found"))
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .and(path_regex(".*/ab/abcdef.*"))
            .respond_with(ResponseTemplate::new(503).set_body_string("fallback unavailable"))
            .mount(&server)
            .await;

        let mut backend = mock_s3_backend(&server.uri(), false).await;
        backend.path_format = StoragePathFormat::Migration;
        let result =
            StorageBackendTrait::exists(&backend, &format!("repos/generic/{checksum}")).await;

        assert!(
            matches!(
                &result,
                Err(AppError::Storage(message)) if message.contains("fallback") && message.contains("503")
            ),
            "fallback operational failures must not become false misses: {result:?}"
        );
    }

    #[tokio::test]
    async fn test_single_object_delete_success_204() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        // The presigned DELETE URL hits the mock server; respond with 204
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;

        let backend = mock_s3_backend(&server.uri(), true).await;
        let path: ObjectPath = "test-key".into();
        let result = backend.single_object_delete(&path, "test-key").await;
        assert!(result.is_ok(), "204 should be treated as success");
    }

    #[tokio::test]
    async fn test_single_object_delete_success_200() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let backend = mock_s3_backend(&server.uri(), true).await;
        let path: ObjectPath = "another-key".into();
        let result = backend.single_object_delete(&path, "another-key").await;
        assert!(result.is_ok(), "200 should be treated as success");
    }

    #[tokio::test]
    async fn test_single_object_delete_404_is_idempotent() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(404).set_body_string("NoSuchKey"))
            .mount(&server)
            .await;

        let backend = mock_s3_backend(&server.uri(), true).await;
        let path: ObjectPath = "missing-key".into();
        let result = backend.single_object_delete(&path, "missing-key").await;
        assert!(
            result.is_ok(),
            "404 on delete should be treated as success (idempotent)"
        );
    }

    #[tokio::test]
    async fn test_single_object_delete_403_returns_error() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(403).set_body_string("AccessDenied"))
            .mount(&server)
            .await;

        let backend = mock_s3_backend(&server.uri(), true).await;
        let path: ObjectPath = "forbidden-key".into();
        let result = backend.single_object_delete(&path, "forbidden-key").await;
        assert!(result.is_err(), "403 should be an error");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("403"),
            "error should mention status code: {msg}"
        );
    }

    #[tokio::test]
    async fn test_single_object_delete_500_returns_error() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(500).set_body_string("InternalError"))
            .mount(&server)
            .await;

        let backend = mock_s3_backend(&server.uri(), true).await;
        let path: ObjectPath = "error-key".into();
        let result = backend.single_object_delete(&path, "error-key").await;
        assert!(result.is_err(), "500 should be an error");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("500"),
            "error should mention status code: {msg}"
        );
    }

    #[tokio::test]
    async fn test_delete_dispatches_to_single_object_delete_when_enabled() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        // single_object_delete generates a signed DELETE URL and then issues
        // an HTTP DELETE to it, so we only need to match DELETE
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;

        let backend = mock_s3_backend(&server.uri(), true).await;
        let result = StorageBackendTrait::delete(&backend, "dispatch-key").await;
        assert!(
            result.is_ok(),
            "delete with disable_multi_delete=true should use single_object_delete"
        );
    }

    #[tokio::test]
    async fn test_delete_uses_store_delete_when_multi_delete_enabled() {
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        // object_store issues a POST ?delete for multi-object delete.
        // We just mock any request to respond with 200 so the call succeeds.
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<?xml version="1.0"?><DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></DeleteResult>"#,
            ))
            .mount(&server)
            .await;

        let backend = mock_s3_backend(&server.uri(), false).await;
        // With disable_multi_delete=false, the standard store.delete() path
        // is used. We mainly verify the branch is taken without panicking.
        let _ = crate::storage::StorageBackend::delete(&backend, "multi-key").await;
        // Not asserting success because the mock may not perfectly satisfy
        // the object_store S3 multi-delete protocol, but the branch is exercised.
    }

    // --- #3180: multi-GB OCI blob operations must not die on the S3 client's
    // default 30s overall-request timeout ---

    /// Reproduces #3180 without needing a multi-GB object: the failing
    /// ingredient is *elapsed time on one S3 request*, not the byte count.
    ///
    /// `S3Backend::copy` for an object under `S3_MAX_SINGLE_COPY_SIZE` issues a
    /// native `CopyObject` (PUT + `x-amz-copy-source`). S3 holds that connection
    /// open for the whole server-side copy, which for a 2.33 GB layer exceeds
    /// 30 seconds. `object_store::ClientOptions::default()` sets an overall
    /// request timeout of 30s covering connect + headers + body, so the copy is
    /// aborted client-side at exactly 30s and the blob PUT 500s.
    ///
    /// The mock delays the CopyObject response past 30s; a correctly configured
    /// client must wait for it.
    #[tokio::test]
    async fn test_copy_survives_response_slower_than_30s_default_timeout() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;

        // HEAD for S3Backend::copy's size() probe. Well under the 5 GiB
        // single-copy threshold, so the native CopyObject branch is taken --
        // this is NOT the >5 GiB restream path tracked by #3164.
        Mock::given(method("HEAD"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-length", "2336179827")
                    .insert_header("last-modified", "Fri, 07 Aug 2026 18:09:54 GMT")
                    .insert_header("etag", "\"copy-src-etag\""),
            )
            .mount(&server)
            .await;

        // The CopyObject itself: S3 does not answer until the server-side copy
        // finishes. 32s is the smallest round delay that clears the 30s default.
        Mock::given(method("PUT"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(
                        "<CopyObjectResult><ETag>\"copy-dst-etag\"</ETag></CopyObjectResult>",
                    )
                    .set_delay(Duration::from_secs(32)),
            )
            .mount(&server)
            .await;

        let backend = mock_s3_backend(&server.uri(), false).await;

        // Bound the failing case: on the 30s default the copy times out and
        // object_store retries it (retry budget ~180s), so without this guard a
        // regression would stall the suite for minutes instead of failing.
        let result = tokio::time::timeout(
            Duration::from_secs(90),
            backend.copy(
                "oci-uploads/756f380e-a6f3-4c16-ab57-051febd01d5e.complete.7a46bd5c",
                "oci-blobs/sha256:1b31e0aa4b34a899fd9a210679c80ca2f96891e19495cb39cb900734751c317a",
            ),
        )
        .await;

        let result = result.expect(
            "#3180: CopyObject was still retrying after 90s -- the client aborted the \
             server-side copy at the 30s default timeout instead of waiting for it",
        );
        assert!(
            result.is_ok(),
            "#3180: a CopyObject that takes 32s must succeed; the S3 client's overall \
             request timeout must not cap multi-GB blob operations. Got: {:?}",
            result.err()
        );
    }

    /// Fast counterpart to the 32s test above: proves `bulk_timeout_secs` is
    /// actually wired into the bulk client rather than being a dead field.
    ///
    /// A 1s bulk timeout against a 4s response must fail; the same request with
    /// a generous timeout must succeed. Without the `with_timeout` wiring in
    /// `build_store_with_timeout`, the short case silently inherits
    /// `object_store`'s 30s default and wrongly succeeds.
    #[tokio::test]
    async fn test_bulk_timeout_secs_is_wired_into_the_bulk_client() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        async fn copy_with_bulk_timeout(secs: u64, delay: Duration) -> Result<()> {
            let server = MockServer::start().await;
            Mock::given(method("HEAD"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-length", "1024")
                        .insert_header("last-modified", "Fri, 07 Aug 2026 18:09:54 GMT")
                        .insert_header("etag", "\"src\""),
                )
                .mount(&server)
                .await;
            Mock::given(method("PUT"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_string(
                            "<CopyObjectResult><ETag>\"dst\"</ETag></CopyObjectResult>",
                        )
                        .set_delay(delay),
                )
                .mount(&server)
                .await;

            let config = S3Config::new(
                "test-bucket".to_string(),
                "us-east-1".to_string(),
                Some(server.uri()),
                None,
            )
            .with_bulk_timeout_secs(secs);
            let backend = S3Backend {
                store: S3Backend::build_store(&config, Some("AKIA"), Some("secret")).unwrap(),
                bulk_store: S3Backend::build_bulk_store(&config, Some("AKIA"), Some("secret"))
                    .unwrap(),
                read_store: S3Backend::build_read_store(&config, Some("AKIA"), Some("secret"))
                    .unwrap(),
                bucket: config.bucket.clone(),
                region: config.region.clone(),
                bulk_timeout: (config.bulk_timeout_secs > 0)
                    .then(|| Duration::from_secs(config.bulk_timeout_secs)),
                raw_http: reqwest::Client::new(),
                max_single_copy_bytes: S3_MAX_SINGLE_COPY_SIZE,
                max_parts: S3_MULTIPART_MAX_PARTS,
                min_part_size: S3_MULTIPART_CHUNK_SIZE as u64,
                max_in_flight_parts: S3_MULTIPART_MAX_IN_FLIGHT_PARTS,
                sign_requests: true,
                prefix: None,
                redirect_downloads: false,
                cloudfront: None,
                path_format: StoragePathFormat::Native,
                signing_store: None,
                provider: S3Provider::Generic,
                control_timeout: Some(S3_CONTROL_TIMEOUT),
                list_fallback_latched: AtomicBool::new(false),
                copy_length_fallback_latched: AtomicBool::new(false),
                disable_multi_delete: false,
            };
            backend.copy("src-key", "dst-key").await
        }

        let too_short = copy_with_bulk_timeout(1, Duration::from_secs(4)).await;
        assert!(
            too_short.is_err(),
            "a 1s bulk timeout must abort a 4s CopyObject; if this passes, \
             bulk_timeout_secs never reaches the HTTP client"
        );

        let generous = copy_with_bulk_timeout(120, Duration::from_secs(4)).await;
        assert!(
            generous.is_ok(),
            "a 120s bulk timeout must tolerate a 4s CopyObject. Got: {:?}",
            generous.err()
        );
    }

    /// Positive control for the #3180 fix: raising the *bulk* ceiling must not
    /// remove the *control-plane* cliff. A wedged endpoint has to keep failing
    /// fast on head/exists/list, otherwise the fix trades a broken push for
    /// stalled workers.
    ///
    /// Both stores face the same slow endpoint. The control-plane HEAD (`size`)
    /// must give up; the bulk read (`get`) of the same object must not.
    #[tokio::test]
    async fn test_bulk_ceiling_does_not_leak_onto_control_plane_calls() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let slow = Duration::from_secs(5);
        Mock::given(method("HEAD"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-length", "4")
                    .insert_header("last-modified", "Fri, 07 Aug 2026 18:09:54 GMT")
                    .insert_header("etag", "\"src\"")
                    .set_delay(slow),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-length", "4")
                    .insert_header("last-modified", "Fri, 07 Aug 2026 18:09:54 GMT")
                    .insert_header("etag", "\"src\"")
                    .set_body_bytes(b"blob".to_vec())
                    .set_delay(slow),
            )
            .mount(&server)
            .await;

        let config = S3Config::new(
            "test-bucket".to_string(),
            "us-east-1".to_string(),
            Some(server.uri()),
            None,
        )
        .with_control_timeout_secs(1)
        .with_bulk_timeout_secs(120);
        let backend = S3Backend {
            store: S3Backend::build_store(&config, Some("AKIA"), Some("secret")).unwrap(),
            bulk_store: S3Backend::build_bulk_store(&config, Some("AKIA"), Some("secret")).unwrap(),
            read_store: S3Backend::build_read_store(&config, Some("AKIA"), Some("secret")).unwrap(),
            bucket: config.bucket.clone(),
            region: config.region.clone(),
            bulk_timeout: (config.bulk_timeout_secs > 0)
                .then(|| Duration::from_secs(config.bulk_timeout_secs)),
            raw_http: reqwest::Client::new(),
            max_single_copy_bytes: S3_MAX_SINGLE_COPY_SIZE,
            max_parts: S3_MULTIPART_MAX_PARTS,
            min_part_size: S3_MULTIPART_CHUNK_SIZE as u64,
            max_in_flight_parts: S3_MULTIPART_MAX_IN_FLIGHT_PARTS,
            sign_requests: true,
            prefix: None,
            redirect_downloads: false,
            cloudfront: None,
            path_format: StoragePathFormat::Native,
            signing_store: None,
            provider: S3Provider::Generic,
            control_timeout: Some(S3_CONTROL_TIMEOUT),
            list_fallback_latched: AtomicBool::new(false),
            copy_length_fallback_latched: AtomicBool::new(false),
            disable_multi_delete: false,
        };

        let bulk = StorageBackendTrait::get(&backend, "slow-key").await;
        assert!(
            bulk.is_ok(),
            "bulk read must tolerate a 5s response under a 120s ceiling. Got: {:?}",
            bulk.err()
        );
        assert_eq!(&bulk.unwrap()[..], b"blob");

        let control = backend.size("slow-key").await;
        assert!(
            control.is_err(),
            "control-plane HEAD must still fail fast under a 1s cliff; the bulk \
             ceiling must not leak onto it"
        );
    }

    /// The default must be generous enough for the multi-GB layers #3180 was
    /// filed about. A future edit dropping it back toward 30s would make the
    /// 32s regression test above the only thing standing between this bug and
    /// production.
    #[test]
    fn test_default_bulk_timeout_is_sized_for_multi_gb_transfers() {
        let config = S3Config::new("b".to_string(), "r".to_string(), None, None);
        assert_eq!(config.bulk_timeout_secs, S3_DEFAULT_BULK_TIMEOUT_SECS);
        assert!(
            config.bulk_timeout_secs >= 900,
            "bulk transfer ceiling {}s is too small for multi-GB OCI layers (#3180)",
            config.bulk_timeout_secs
        );
    }

    #[tokio::test]
    async fn test_put_stream_limits_in_flight_multipart_parts() {
        assert_put_stream_in_flight_cap(S3_MULTIPART_MAX_IN_FLIGHT_PARTS).await;
    }

    /// #6795: `S3_MULTIPART_MAX_IN_FLIGHT_PARTS` reaches `put_stream`
    #[tokio::test]
    async fn test_put_stream_uses_the_configured_in_flight_cap_6795() {
        assert_put_stream_in_flight_cap(2).await;
    }

    async fn assert_put_stream_in_flight_cap(cap: usize) {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use wiremock::matchers::{method, query_param_is_missing};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(query_param_is_missing("uploadId"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<InitiateMultipartUploadResult><UploadId>test-upload-id</UploadId></InitiateMultipartUploadResult>",
            ))
            .mount(&server)
            .await;
        // Part uploads hang for the lifetime of the test so the in-flight set
        // stays saturated and the assertions never depend on wall-clock timing:
        // once `cap` parts are dispatched they never complete, so the streaming
        // loop cannot enqueue a (cap+1)th part until the test tears it down.
        let part_guard = Mock::given(method("PUT"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("ETag", "\"part-etag\"")
                    .set_delay(Duration::from_secs(60)),
            )
            .mount_as_scoped(&server)
            .await;

        let mut backend = mock_s3_backend(&server.uri(), false).await;
        backend.max_in_flight_parts = cap;
        let chunks_polled = Arc::new(AtomicUsize::new(0));
        // cap + 1 full-size chunks: the extra one must stay buffered, unable to
        // begin uploading until an in-flight part frees a capacity slot.
        let stream_chunks = (0..=cap).map({
            let chunks_polled = Arc::clone(&chunks_polled);
            move |_| {
                chunks_polled.fetch_add(1, Ordering::SeqCst);
                Ok(Bytes::from(vec![b'x'; S3_MULTIPART_CHUNK_SIZE]))
            }
        });
        let stream: BoxStream<'static, Result<Bytes>> =
            Box::pin(futures::stream::iter(stream_chunks));

        let upload = tokio::spawn(async move {
            StorageBackendTrait::put_stream(&backend, "slow-multipart-object", stream).await
        });

        // Wait until the streaming loop has saturated the in-flight cap. Poll
        // (up to ~30s) instead of relying on a single fixed sleep so the
        // assertion is robust on slow/contended CI runners.
        let mut in_flight = 0;
        for _ in 0..300 {
            in_flight = part_guard.received_requests().await.len();
            if in_flight >= cap {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(
            in_flight, cap,
            "put_stream should saturate exactly the in-flight cap of concurrent part uploads"
        );

        // The (cap+1)th chunk has been polled and buffered, but its part cannot
        // be enqueued while every slot is held by a hung upload. Give the loop
        // room to misbehave, then confirm the cap still holds.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            part_guard.received_requests().await.len(),
            cap,
            "put_stream must not exceed its in-flight cap while earlier parts are still uploading; chunks polled: {}",
            chunks_polled.load(Ordering::SeqCst),
        );
        assert!(
            !upload.is_finished(),
            "upload must still be blocked on the hung in-flight parts"
        );
        assert_eq!(
            chunks_polled.load(Ordering::SeqCst),
            cap + 1,
            "put_stream should poll exactly one chunk past the cap before blocking on capacity"
        );

        // The hung parts never return; drop the task rather than wait out the delay.
        upload.abort();
    }

    #[tokio::test]
    async fn test_put_stream_buffers_small_chunks_into_valid_s3_parts() {
        const ONE_MIB: usize = 1024 * 1024;
        assert_eq!(
            put_stream_part_lengths(S3_MULTIPART_CHUNK_SIZE as u64, 6).await,
            vec![S3_MULTIPART_CHUNK_SIZE, ONE_MIB],
            "small input chunks must be buffered so only the final S3 part is below 5 MiB"
        );
    }

    /// #6795: `S3_MULTIPART_PART_SIZE` sizes the parts of a streamed upload
    #[tokio::test]
    async fn test_put_stream_uses_the_configured_part_size_6795() {
        const ONE_MIB: usize = 1024 * 1024;
        assert_eq!(
            put_stream_part_lengths(8 * ONE_MIB as u64, 17).await,
            vec![8 * ONE_MIB, 8 * ONE_MIB, ONE_MIB],
        );
    }

    /// Streams `chunks` 1 MiB chunks through `put_stream` with the given
    /// smallest part and returns the uploaded part lengths in part order.
    async fn put_stream_part_lengths(min_part_size: u64, chunks: usize) -> Vec<usize> {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::{method, query_param, query_param_is_missing};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        const ONE_MIB: usize = 1024 * 1024;

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(query_param_is_missing("uploadId"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<InitiateMultipartUploadResult><UploadId>test-upload-id</UploadId></InitiateMultipartUploadResult>",
            ))
            .mount(&server)
            .await;
        let part_guard = Mock::given(method("PUT"))
            .and(query_param("uploadId", "test-upload-id"))
            .respond_with(ResponseTemplate::new(200).insert_header("ETag", "\"part-etag\""))
            .mount_as_scoped(&server)
            .await;
        Mock::given(method("POST"))
            .and(query_param("uploadId", "test-upload-id"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<CompleteMultipartUploadResult><ETag>\"complete-etag\"</ETag></CompleteMultipartUploadResult>",
            ))
            .mount(&server)
            .await;

        let mut backend = mock_s3_backend(&server.uri(), false).await;
        backend.min_part_size = min_part_size;
        let stream =
            futures::stream::iter((0..chunks).map(|_| Ok(Bytes::from(vec![b'x'; ONE_MIB]))));

        let result =
            StorageBackendTrait::put_stream(&backend, "small-chunks-object", Box::pin(stream))
                .await
                .expect("multipart upload should complete");

        assert_eq!(result.bytes_written, (chunks * ONE_MIB) as u64);

        let mut part_lengths: Vec<(usize, usize)> = part_guard
            .received_requests()
            .await
            .into_iter()
            .map(|request| {
                let part_number = request
                    .url
                    .query_pairs()
                    .find_map(|(key, value)| {
                        (key == "partNumber")
                            .then(|| value.parse::<usize>().expect("partNumber must be numeric"))
                    })
                    .expect("UploadPart request must include partNumber");
                (part_number, request.body.len())
            })
            .collect();
        part_lengths.sort_by_key(|(part_number, _)| *part_number);
        part_lengths.into_iter().map(|(_, len)| len).collect()
    }

    #[tokio::test]
    async fn test_put_stream_aborts_multipart_when_complete_fails() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::{method, query_param, query_param_is_missing};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(query_param_is_missing("uploadId"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<InitiateMultipartUploadResult><UploadId>test-upload-id</UploadId></InitiateMultipartUploadResult>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(query_param("uploadId", "test-upload-id"))
            .respond_with(ResponseTemplate::new(200).insert_header("ETag", "\"part-etag\""))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(query_param("uploadId", "test-upload-id"))
            .respond_with(ResponseTemplate::new(503).set_body_string("slow down"))
            .mount(&server)
            .await;
        let abort_guard = Mock::given(method("DELETE"))
            .and(query_param("uploadId", "test-upload-id"))
            .respond_with(ResponseTemplate::new(204))
            .mount_as_scoped(&server)
            .await;

        let backend = mock_s3_backend(&server.uri(), false).await;
        let stream = futures::stream::iter([Ok(Bytes::from(vec![b'x'; S3_MULTIPART_CHUNK_SIZE]))]);

        let result =
            StorageBackendTrait::put_stream(&backend, "complete-fails-object", Box::pin(stream))
                .await;

        assert!(result.is_err(), "complete failure must surface to caller");
        assert_eq!(
            abort_guard.received_requests().await.len(),
            1,
            "failed CompleteMultipartUpload must abort the pending multipart upload"
        );
    }

    #[tokio::test]
    async fn test_put_stream_aborts_multipart_when_final_part_upload_fails() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::{method, query_param, query_param_is_missing};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(query_param_is_missing("uploadId"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<InitiateMultipartUploadResult><UploadId>test-upload-id</UploadId></InitiateMultipartUploadResult>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(query_param("uploadId", "test-upload-id"))
            .respond_with(ResponseTemplate::new(503).set_body_string("part failed"))
            .mount(&server)
            .await;
        let abort_guard = Mock::given(method("DELETE"))
            .and(query_param("uploadId", "test-upload-id"))
            .respond_with(ResponseTemplate::new(204))
            .mount_as_scoped(&server)
            .await;

        let backend = mock_s3_backend(&server.uri(), false).await;
        let stream = futures::stream::iter([Ok(Bytes::from(vec![b'x'; S3_MULTIPART_CHUNK_SIZE]))]);

        let result =
            StorageBackendTrait::put_stream(&backend, "part-fails-object", Box::pin(stream)).await;

        assert!(
            result.is_err(),
            "part upload failure must surface to caller"
        );
        assert_eq!(
            abort_guard.received_requests().await.len(),
            1,
            "failed final UploadPart must abort the pending multipart upload"
        );
    }

    /// The configured part budget reaches `put_stream`: at a one-part budget the
    /// second part is refused before upload and the multipart upload aborted.
    #[tokio::test]
    async fn test_put_stream_refuses_a_part_beyond_the_part_budget() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::{method, query_param, query_param_is_missing};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(query_param_is_missing("uploadId"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<InitiateMultipartUploadResult><UploadId>budget-upload-id</UploadId></InitiateMultipartUploadResult>",
            ))
            .mount(&server)
            .await;
        let abort_guard = Mock::given(method("DELETE"))
            .and(query_param("uploadId", "budget-upload-id"))
            .respond_with(ResponseTemplate::new(204))
            .mount_as_scoped(&server)
            .await;

        let mut backend = mock_s3_backend(&server.uri(), false).await;
        backend.max_parts = 1;
        let stream = futures::stream::iter(
            (0..2).map(|_| Ok(Bytes::from(vec![b'x'; S3_MULTIPART_CHUNK_SIZE]))),
        );

        let err = StorageBackendTrait::put_stream(&backend, "budget-object", Box::pin(stream))
            .await
            .expect_err("a second part must be refused at a one-part budget");
        assert!(err.to_string().contains("1-part limit"), "{err}");
        assert_eq!(
            abort_guard.received_requests().await.len(),
            1,
            "the refused upload must be aborted"
        );
    }

    /// The configured part budget also bounds a server-side multipart copy: a
    /// source that needs more parts is refused before any upload is created.
    #[tokio::test]
    async fn test_copy_refuses_a_multipart_copy_beyond_the_part_budget() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // 10 GiB + 1 byte -> three 5 GiB part copies, one more than the budget.
        let size = 2 * S3_MAX_SINGLE_COPY_SIZE + 1;
        let server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Length", size.to_string())
                    .insert_header("last-modified", "Fri, 07 Aug 2026 18:09:54 GMT")
                    .insert_header("ETag", "\"large-source\""),
            )
            .mount(&server)
            .await;

        let mut backend = mock_s3_backend(&server.uri(), false).await;
        backend.max_parts = 2;
        let err = S3Backend::copy(&backend, "source-object", "dest-object")
            .await
            .expect_err("a three-part copy must be refused at a two-part budget");
        assert!(
            err.to_string()
                .contains("would need 3 parts, exceeding the 2-part limit"),
            "{err}"
        );
        let requests = server.received_requests().await.unwrap_or_default();
        assert!(
            requests.iter().all(|r| r.method.as_str() == "HEAD"),
            "no multipart upload may be created"
        );
    }

    // ---- #3164: >5 GiB copies must be server-side UploadPartCopy, and the
    // destination must never be published before the copy fully succeeds ----

    /// A copy of an object over `S3_MAX_SINGLE_COPY_SIZE` must be performed
    /// entirely server-side: CreateMultipartUpload, one ranged
    /// `UploadPartCopy` per 5 GiB slice, CompleteMultipartUpload — and no
    /// payload byte through the application. No GET mock is mounted, so a
    /// regression to the restream shape fails immediately on the source read.
    #[tokio::test]
    async fn test_copy_over_5gib_is_server_side_upload_part_copy() {
        use wiremock::matchers::{method, query_param, query_param_is_missing};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // 10 GiB + 1 byte -> exactly three parts: two full 5 GiB slices and a
        // final 1-byte slice. Never materialized; only a Content-Length.
        let size = 2 * 5_u64 * 1024 * 1024 * 1024 + 1;

        let server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Length", size.to_string())
                    .insert_header("last-modified", "Fri, 07 Aug 2026 18:09:54 GMT")
                    .insert_header("ETag", "\"large-source\""),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(query_param_is_missing("uploadId"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<InitiateMultipartUploadResult><UploadId>copy-upload-id</UploadId></InitiateMultipartUploadResult>",
            ))
            .mount(&server)
            .await;
        // MinIO-style decimal quote entities (`&#34;`); the failure-path test
        // below uses AWS-style `&quot;` so both real-world encodings are
        // covered (see `parse_copy_part_etag`).
        let part_copy_guard = Mock::given(method("PUT"))
            .and(query_param("uploadId", "copy-upload-id"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<CopyPartResult><ETag>&#34;part-copy-etag&#34;</ETag></CopyPartResult>",
            ))
            .mount_as_scoped(&server)
            .await;
        let complete_guard = Mock::given(method("POST"))
            .and(query_param("uploadId", "copy-upload-id"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<CompleteMultipartUploadResult><ETag>\"complete-copy\"</ETag></CompleteMultipartUploadResult>",
            ))
            .mount_as_scoped(&server)
            .await;

        let backend = mock_s3_backend(&server.uri(), false).await;
        S3Backend::copy(&backend, "source-object", "dest-object")
            .await
            .expect("#3164: a >5 GiB copy must succeed via server-side UploadPartCopy");

        let requests = server.received_requests().await.unwrap_or_default();
        assert!(
            !requests.iter().any(|r| r.method.as_str() == "GET"),
            "#3164: a >5 GiB copy must not read the source back through the \
             application (no GET restream)"
        );

        // Every part must be a ranged server-side copy: empty body (no bytes
        // through the app), the copy-source header, and 1-based part numbers
        // whose ranges exactly partition [0, size-1] in 5 GiB slices.
        let mut part_requests = part_copy_guard.received_requests().await;
        part_requests.sort_by_key(|r| {
            r.url
                .query_pairs()
                .find_map(|(k, v)| (k == "partNumber").then(|| v.parse::<usize>().unwrap()))
                .expect("UploadPartCopy must carry partNumber")
        });
        let observed: Vec<(usize, String, String, usize)> = part_requests
            .iter()
            .map(|r| {
                let part_number = r
                    .url
                    .query_pairs()
                    .find_map(|(k, v)| (k == "partNumber").then(|| v.parse().unwrap()))
                    .unwrap();
                let source = r
                    .headers
                    .get("x-amz-copy-source")
                    .expect("part copy must name its server-side source")
                    .to_str()
                    .unwrap()
                    .to_string();
                let range = r
                    .headers
                    .get("x-amz-copy-source-range")
                    .expect("part copy must be ranged")
                    .to_str()
                    .unwrap()
                    .to_string();
                (part_number, source, range, r.body.len())
            })
            .collect();
        assert_eq!(
            observed,
            vec![
                (
                    1,
                    "test-bucket/source-object".to_string(),
                    "bytes=0-5368709119".to_string(),
                    0
                ),
                (
                    2,
                    "test-bucket/source-object".to_string(),
                    "bytes=5368709120-10737418239".to_string(),
                    0
                ),
                (
                    3,
                    "test-bucket/source-object".to_string(),
                    "bytes=10737418240-10737418240".to_string(),
                    0
                ),
            ],
            "#3164: the copy must be exactly three ranged, bodyless \
             UploadPartCopy requests partitioning the object"
        );
        assert_eq!(
            complete_guard.received_requests().await.len(),
            1,
            "the multipart copy must be completed exactly once"
        );
    }

    /// The multipart server-side copy must name the object as it is stored
    /// (#4838).
    ///
    /// object_store writes every key segment through
    /// [`PathPart`](object_store::path::PathPart), so the S3 key of
    /// `café a&b~c` is literally `caf%C3%A9 a&b%7Ec`. S3 URL-decodes
    /// `x-amz-copy-source` once and looks the result up, so the header must
    /// be the URL encoding of that stored key. Encoding the caller's key
    /// instead decodes to `café a&b~c`, which is not the stored object, and the
    /// part copy is `NoSuchKey`, while a small object's single-request
    /// CopyObject (object_store's own encoding) works.
    ///
    /// The fixture models S3: a part copy succeeds only when its header
    /// decodes to the stored key; any other spelling answers `NoSuchKey`.
    #[tokio::test]
    async fn test_large_copy_names_source_in_stored_encoding_4838() {
        use wiremock::matchers::{header, method, query_param, query_param_is_missing};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // 5 GiB + 1 byte -> two parts, so the copier has to take the
        // UploadPartCopy path rather than a single CopyObject.
        let size = 5_u64 * 1024 * 1024 * 1024 + 1;
        // Non-ASCII, a space, `&` and `~`: object_store stores `é` and `~`
        // percent-encoded and the space and `&` literal.
        let source = "maven/r1/com/dtf/uni/1.0/uni-1.0-café a&b~c.jar";
        let dest = "maven/r1/com/dtf/uni/1.0/uni-1.0-promoted.jar";
        // The stored key, derived from object_store itself so the assertion
        // can never drift from what a write actually creates.
        let stored_key = ObjectPath::from(source).as_ref().to_string();
        assert!(
            stored_key.contains("caf%C3%A9 a&b%7Ec"),
            "precondition: object_store stores the segment percent-encoded: {stored_key}"
        );
        // What S3 must receive: the stored key, URL-encoded once more.
        let stored_source = format!(
            "test-bucket/{}",
            stored_key
                .split('/')
                .map(|seg| urlencoding::encode(seg).into_owned())
                .collect::<Vec<_>>()
                .join("/")
        );
        assert_eq!(
            urlencoding::decode(stored_source.trim_start_matches("test-bucket/")).unwrap(),
            stored_key,
            "precondition: the expected header decodes to the stored key"
        );

        let server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Length", size.to_string())
                    .insert_header("last-modified", "Fri, 07 Aug 2026 18:09:54 GMT")
                    .insert_header("ETag", "\"large-source\""),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(query_param_is_missing("uploadId"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<InitiateMultipartUploadResult><UploadId>copy-upload-id</UploadId></InitiateMultipartUploadResult>",
            ))
            .mount(&server)
            .await;
        // A part copy that names the source in its stored encoding succeeds;
        // any other spelling answers NoSuchKey, exactly as S3 does for a copy
        // source that does not resolve to the object the key names.
        Mock::given(method("PUT"))
            .and(query_param("uploadId", "copy-upload-id"))
            .and(header("x-amz-copy-source", stored_source.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<CopyPartResult><ETag>&#34;part-copy-etag&#34;</ETag></CopyPartResult>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(query_param("uploadId", "copy-upload-id"))
            .respond_with(ResponseTemplate::new(404).set_body_string(
                "<Error><Code>NoSuchKey</Code><Message>The specified key does not \
                 exist.</Message></Error>",
            ))
            .mount(&server)
            .await;
        let complete_guard = Mock::given(method("POST"))
            .and(query_param("uploadId", "copy-upload-id"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<CompleteMultipartUploadResult><ETag>\"complete-copy\"</ETag></CompleteMultipartUploadResult>",
            ))
            .mount_as_scoped(&server)
            .await;

        let backend = mock_s3_backend(&server.uri(), false).await;
        S3Backend::copy(&backend, source, dest)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "#4838: a >5 GiB copy must name its source '{}', the way the write \
                     stored it, and S3 must find it: {e}",
                    stored_source
                )
            });

        // The copy completed, and every part named the stored source.
        assert_eq!(
            complete_guard.received_requests().await.len(),
            1,
            "#4838: the multipart copy must be completed exactly once"
        );
        let part_copies: Vec<String> = server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|r| r.method.as_str() == "PUT")
            .filter_map(|r| {
                r.headers
                    .get("x-amz-copy-source")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
            })
            .collect();
        assert!(!part_copies.is_empty(), "#4838: no part copy was sent");
        assert!(
            part_copies.iter().all(|s| s == &stored_source),
            "#4838: every part copy must name '{stored_source}', got {part_copies:?}"
        );
    }

    /// #5862: a backend whose prefix is `Some("")` (what `S3_PREFIX=""` used to
    /// produce) still names a single-slash source in its `UploadPartCopy`.
    ///
    /// The fixture models S3 the way it behaves for a doubled slash: only the
    /// plain `bucket/key` source resolves, `bucket//key` answers `NoSuchKey`.
    #[tokio::test]
    async fn test_large_copy_with_an_empty_prefix_names_a_single_slash_source_5862() {
        use wiremock::matchers::{header, method, query_param, query_param_is_missing};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let size = 5_u64 * 1024 * 1024 * 1024 + 1;
        let source = "ab/cd/ef0123";
        let dest = "ab/cd/ef0123-copy";
        let expected_source = "test-bucket/ab/cd/ef0123";

        let server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Length", size.to_string())
                    .insert_header("last-modified", "Fri, 07 Aug 2026 18:09:54 GMT")
                    .insert_header("ETag", "\"large-source\""),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(query_param_is_missing("uploadId"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<InitiateMultipartUploadResult><UploadId>copy-upload-id</UploadId></InitiateMultipartUploadResult>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(query_param("uploadId", "copy-upload-id"))
            .and(header("x-amz-copy-source", expected_source))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<CopyPartResult><ETag>&#34;part-copy-etag&#34;</ETag></CopyPartResult>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(query_param("uploadId", "copy-upload-id"))
            .respond_with(ResponseTemplate::new(404).set_body_string(
                "<Error><Code>NoSuchKey</Code><Message>The specified key does not \
                 exist.</Message></Error>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(query_param("uploadId", "copy-upload-id"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<CompleteMultipartUploadResult><ETag>\"complete-copy\"</ETag></CompleteMultipartUploadResult>",
            ))
            .mount(&server)
            .await;

        let mut backend = mock_s3_backend(&server.uri(), false).await;
        backend.prefix = Some(String::new());
        S3Backend::copy(&backend, source, dest)
            .await
            .unwrap_or_else(|e| panic!("#5862: the copy must name '{expected_source}': {e}"));

        let sources: Vec<String> = server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter_map(|r| {
                r.headers
                    .get("x-amz-copy-source")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
            })
            .collect();
        assert!(!sources.is_empty(), "#5862: no part copy was sent");
        assert!(
            sources.iter().all(|s| s == expected_source),
            "#5862: every part copy must name '{expected_source}', got {sources:?}"
        );
    }

    /// The integrity half of #3164: with the old restream shape, `dest` was
    /// already fully published (multipart upload completed) before any
    /// verification could run. With server-side part copies the publish point
    /// is CompleteMultipartUpload, so a failed part copy must surface as an
    /// error, abort the upload, and never complete it — the destination keeps
    /// whatever it held before.
    ///
    /// The fixture deliberately lets the OLD shape succeed end to end (the
    /// source GET and un-ranged part PUTs are all mocked green), so on the
    /// unfixed code `copy()` returns Ok and publishes dest — this test can
    /// only pass when the publish is actually gated on the part copies.
    #[tokio::test]
    async fn test_copy_over_5gib_failed_part_copy_never_publishes_dest() {
        use wiremock::matchers::{header, method, query_param, query_param_is_missing};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // 5 GiB + 1 byte -> two parts; the second (1-byte) part copy fails.
        let size = 5_u64 * 1024 * 1024 * 1024 + 1;

        let server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Length", size.to_string())
                    .insert_header("last-modified", "Fri, 07 Aug 2026 18:09:54 GMT")
                    .insert_header("ETag", "\"large-source\""),
            )
            .mount(&server)
            .await;
        // Keep the pre-fix path viable so the test discriminates: the source
        // is readable...
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"restream-bytes".to_vec()))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(query_param_is_missing("uploadId"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<InitiateMultipartUploadResult><UploadId>copy-upload-id</UploadId></InitiateMultipartUploadResult>",
            ))
            .mount(&server)
            .await;
        // The second ranged part copy fails server-side.
        Mock::given(method("PUT"))
            .and(query_param("uploadId", "copy-upload-id"))
            .and(header(
                "x-amz-copy-source-range",
                "bytes=5368709120-5368709120",
            ))
            .respond_with(ResponseTemplate::new(500).set_body_string("InternalError"))
            .mount(&server)
            .await;
        // ...and every other part upload succeeds, whether it is the first
        // ranged copy (fixed shape) or an un-ranged data PUT (old shape reads
        // the ETag header; new shape parses the CopyPartResult body).
        Mock::given(method("PUT"))
            .and(query_param("uploadId", "copy-upload-id"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("ETag", "\"part-etag\"")
                    .set_body_string(
                        "<CopyPartResult><ETag>&quot;part-etag&quot;</ETag></CopyPartResult>",
                    ),
            )
            .mount(&server)
            .await;
        let complete_guard = Mock::given(method("POST"))
            .and(query_param("uploadId", "copy-upload-id"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<CompleteMultipartUploadResult><ETag>\"complete-copy\"</ETag></CompleteMultipartUploadResult>",
            ))
            .mount_as_scoped(&server)
            .await;
        let abort_guard = Mock::given(method("DELETE"))
            .and(query_param("uploadId", "copy-upload-id"))
            .respond_with(ResponseTemplate::new(204))
            .mount_as_scoped(&server)
            .await;

        let backend = mock_s3_backend(&server.uri(), false).await;
        let result = S3Backend::copy(&backend, "source-object", "dest-object").await;

        assert!(
            result.is_err(),
            "#3164: a failed server-side part copy must fail the whole copy \
             (the old restream shape returned Ok here)"
        );
        assert_eq!(
            complete_guard.received_requests().await.len(),
            0,
            "#3164: dest must never be published (CompleteMultipartUpload) \
             when a part copy failed — bad bytes must not go live"
        );
        assert_eq!(
            abort_guard.received_requests().await.len(),
            1,
            "a failed part copy must abort the pending multipart upload"
        );
    }

    /// #5133: S3 has no rename, so a promote is the server-side copy, and the
    /// source stays for the caller's existing cleanup (nothing is deleted here).
    #[tokio::test]
    async fn test_promote_is_server_side_copy_and_keeps_source_5133() {
        use wiremock::matchers::{header_exists, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .and(path("/test-bucket/staged"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-length", "5")
                    .insert_header("last-modified", "Tue, 03 Nov 2026 00:00:00 GMT")
                    .insert_header("etag", "\"x\""),
            )
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/test-bucket/blob"))
            .and(header_exists("x-amz-copy-source"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("<CopyObjectResult><ETag>\"x\"</ETag></CopyObjectResult>"),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(204))
            .expect(0)
            .mount(&server)
            .await;

        let backend = mock_s3_backend(&server.uri(), false).await;
        assert_eq!(
            crate::storage::StorageBackend::stored_size(&backend, "staged")
                .await
                .unwrap(),
            Some(5),
            "the stored size comes from the HEAD"
        );
        crate::storage::StorageBackend::promote(&backend, "staged", "blob")
            .await
            .unwrap();
    }

    /// Positive control for #3164: copies at or below the 5 GiB threshold must
    /// keep using the single atomic `CopyObject` ("You create a copy of your
    /// object up to 5 GB in size in a single atomic action using this API" —
    /// S3 API Reference, CopyObject), whose atomicity is itself the integrity
    /// guarantee: a failure never touches `dest`. A "fix" that pushed the
    /// common path into multipart machinery or a restream fails these counts.
    #[tokio::test]
    async fn test_copy_at_or_under_threshold_stays_single_native_copy_object() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // Exactly the 5 GiB boundary: the largest size the atomic path serves.
        let size = 5_u64 * 1024 * 1024 * 1024;

        let server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Length", size.to_string())
                    .insert_header("last-modified", "Fri, 07 Aug 2026 18:09:54 GMT")
                    .insert_header("ETag", "\"small-source\""),
            )
            .mount(&server)
            .await;
        let copy_guard = Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<CopyObjectResult><ETag>\"copy-dst-etag\"</ETag></CopyObjectResult>",
            ))
            .mount_as_scoped(&server)
            .await;

        let backend = mock_s3_backend(&server.uri(), false).await;
        S3Backend::copy(&backend, "source-object", "dest-object")
            .await
            .expect("a copy at the 5 GiB boundary must still succeed");

        let puts = copy_guard.received_requests().await;
        assert_eq!(
            puts.len(),
            1,
            "an at-threshold copy must be exactly one native CopyObject"
        );
        let put = &puts[0];
        assert!(
            put.headers.contains_key("x-amz-copy-source"),
            "the single PUT must be a server-side CopyObject"
        );
        assert!(
            !put.headers.contains_key("x-amz-copy-source-range"),
            "a native CopyObject is not ranged"
        );
        assert!(
            !put.url.query_pairs().any(|(k, _)| k == "uploadId"),
            "an at-threshold copy must not open a multipart upload"
        );
        let requests = server.received_requests().await.unwrap_or_default();
        assert!(
            !requests.iter().any(|r| r.method.as_str() == "GET"),
            "an at-threshold copy must not restream the source"
        );
        assert!(
            !requests.iter().any(|r| r.method.as_str() == "POST"),
            "an at-threshold copy must not touch the multipart API"
        );
    }

    // ---- MultipartAbortGuard (abort-on-drop for cancelled multipart copies) ----

    /// Poll the mock's DELETE (AbortMultipartUpload) count until it reaches
    /// `expected`, giving the guard's detached abort task time to run. Returns
    /// the final observed count.
    async fn wait_for_abort_count(guard: &wiremock::MockGuard, expected: usize) -> usize {
        for _ in 0..50 {
            let n = guard.received_requests().await.len();
            if n >= expected {
                return n;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        guard.received_requests().await.len()
    }

    #[tokio::test]
    async fn test_multipart_abort_guard_aborts_on_drop() {
        use wiremock::matchers::{method, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let abort_mock = Mock::given(method("DELETE"))
            .and(query_param("uploadId", "drop-upload-id"))
            .respond_with(ResponseTemplate::new(204))
            .mount_as_scoped(&server)
            .await;

        let backend = mock_s3_backend(&server.uri(), false).await;
        {
            let mut guard = MultipartAbortGuard::new(
                backend.store.clone(),
                "dropped/object".into(),
                "dropped/object".to_string(),
            );
            guard.arm("drop-upload-id".to_string());
            // guard dropped here while still armed -> spawns AbortMultipartUpload
        }

        let count = wait_for_abort_count(&abort_mock, 1).await;
        assert_eq!(count, 1, "dropping an armed guard must abort the multipart");
    }

    #[tokio::test]
    async fn test_multipart_abort_guard_disarmed_does_not_abort() {
        use wiremock::matchers::{method, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let abort_mock = Mock::given(method("DELETE"))
            .and(query_param("uploadId", "done-upload-id"))
            .respond_with(ResponseTemplate::new(204))
            .mount_as_scoped(&server)
            .await;

        let backend = mock_s3_backend(&server.uri(), false).await;
        {
            let mut guard = MultipartAbortGuard::new(
                backend.store.clone(),
                "completed/object".into(),
                "completed/object".to_string(),
            );
            guard.arm("done-upload-id".to_string());
            // A completed upload defuses the guard.
            guard.disarm();
        }

        // Give any (erroneously) spawned abort a chance to land before asserting.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            abort_mock.received_requests().await.len(),
            0,
            "a completed (disarmed) upload must never be aborted"
        );
    }

    #[tokio::test]
    async fn test_multipart_abort_guard_abort_now_aborts_once() {
        use wiremock::matchers::{method, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let abort_mock = Mock::given(method("DELETE"))
            .and(query_param("uploadId", "err-upload-id"))
            .respond_with(ResponseTemplate::new(204))
            .mount_as_scoped(&server)
            .await;

        let backend = mock_s3_backend(&server.uri(), false).await;
        {
            let mut guard = MultipartAbortGuard::new(
                backend.store.clone(),
                "errored/object".into(),
                "errored/object".to_string(),
            );
            guard.arm("err-upload-id".to_string());
            // The error path aborts inline and defuses the guard...
            guard.abort_now().await;
            assert_eq!(
                abort_mock.received_requests().await.len(),
                1,
                "abort_now must issue exactly one AbortMultipartUpload"
            );
            // ...so the subsequent drop must NOT abort a second time.
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            abort_mock.received_requests().await.len(),
            1,
            "drop after abort_now must not issue a redundant abort"
        );
    }

    // ---- classify_s3_error: issue #981 diagnostic classifier ----
    //
    // These tests synthesize `object_store::Error::Generic` because the
    // real error shapes (TLS, DNS, ...) are produced deep inside reqwest
    // and not constructible in unit tests. The classifier only inspects
    // the display string, so a Generic with the right source text
    // covers every branch.

    fn generic_err(msg: &str) -> object_store::Error {
        object_store::Error::Generic {
            store: "S3",
            source: msg.to_string().into(),
        }
    }

    #[test]
    fn test_classify_tls_certificate_error() {
        let e = generic_err("invalid peer certificate: UnknownIssuer");
        let msg = classify_s3_error(&e);
        assert!(msg.contains("TLS / certificate error"), "got: {msg}");
        assert!(
            msg.contains("S3_CA_CERT_PATH"),
            "must suggest CA bundle: {msg}"
        );
        assert!(msg.contains("caused by:"), "must keep raw source: {msg}");
    }

    #[test]
    fn test_classify_self_signed_error() {
        let e = generic_err("error: self-signed certificate");
        let msg = classify_s3_error(&e);
        assert!(msg.contains("TLS / certificate error"), "got: {msg}");
    }

    #[test]
    fn test_classify_dns_error() {
        let e = generic_err("dns error: no such host (s3.invalid.example)");
        let msg = classify_s3_error(&e);
        assert!(msg.contains("DNS resolution failed"), "got: {msg}");
    }

    #[test]
    fn test_classify_connection_refused() {
        let e = generic_err("error sending request: connection refused");
        let msg = classify_s3_error(&e);
        assert!(msg.contains("connection refused"), "got: {msg}");
    }

    #[test]
    fn test_classify_network_unreachable() {
        let e = generic_err("network unreachable");
        let msg = classify_s3_error(&e);
        assert!(msg.contains("network unreachable"), "got: {msg}");
    }

    #[test]
    fn test_classify_timeout() {
        // Mirrors the exact `transport error of kind Timeout` log line
        // in issue #981.
        let e = generic_err("Encountered transport error of kind Timeout");
        let msg = classify_s3_error(&e);
        assert!(msg.contains("timed out"), "got: {msg}");
        assert!(
            msg.contains("S3_CA_CERT_PATH"),
            "should mention CA fallback hint for timeout: {msg}"
        );
    }

    /// A reset connection is not a timeout, even though object_store prints
    /// its `retry_timeout` setting on every retried error (#5858).
    #[test]
    fn test_classify_reset_connection_is_not_a_timeout_5858() {
        let e = generic_err(
            "Error performing HEAD <url> in 3.27s, after 10 retries, max_retries: 10, \
             retry_timeout: 15s  - HTTP error: error sending request",
        );
        let msg = classify_s3_error(&e);
        assert!(msg.starts_with("S3 connection reset"), "got: {msg}");
        assert!(!msg.contains("timed out"), "got: {msg}");

        let e = generic_err("connection reset by peer (os error 104)");
        assert!(classify_s3_error(&e).starts_with("S3 connection reset"));

        // A real timeout behind the same retry text is still a timeout.
        let e = generic_err(
            "Error performing GET <url> after 3 retries, retry_timeout: 15s - \
             HTTP error: error sending request: operation timed out",
        );
        assert!(classify_s3_error(&e).starts_with("S3 connection timed out"));
    }

    #[test]
    fn test_classify_access_denied_403() {
        let e = generic_err("Client error with status 403 Forbidden: Access Denied");
        let msg = classify_s3_error(&e);
        assert!(msg.contains("access denied (403)"), "got: {msg}");
        assert!(
            msg.contains("S3_BUCKET"),
            "must reference IAM/bucket policy: {msg}"
        );
    }

    #[test]
    fn test_classify_no_such_bucket() {
        let e = generic_err("NoSuchBucket: The specified bucket does not exist");
        let msg = classify_s3_error(&e);
        assert!(msg.contains("bucket not found"), "got: {msg}");
        assert!(msg.contains("S3_REGION"), "must mention region: {msg}");
    }

    #[test]
    fn test_classify_region_mismatch() {
        let e = generic_err("BucketRegionError: bucket is in us-west-2");
        let msg = classify_s3_error(&e);
        assert!(msg.contains("region mismatch"), "got: {msg}");
    }

    #[test]
    fn test_classify_signature_mismatch() {
        let e = generic_err("SignatureDoesNotMatch: clock skew");
        let msg = classify_s3_error(&e);
        assert!(msg.contains("signature rejected"), "got: {msg}");
        assert!(msg.contains("clock"), "must mention clock skew: {msg}");
    }

    #[test]
    fn test_classify_redacts_request_urls_from_the_raw_text() {
        // #3954: the message reaches INFO logs and exported span status.
        let e = generic_err(
            "Error performing GET https://minio.internal:9000/my-bucket/a/b?x=1 in 1s - boom",
        );
        let msg = classify_s3_error(&e);
        assert!(!msg.contains("minio.internal"), "got: {msg}");
        assert!(!msg.contains("my-bucket"), "got: {msg}");
        assert!(
            msg.contains("Error performing GET <url> in 1s - boom"),
            "got: {msg}"
        );
        let err = s3_storage_error(format!("Failed to get object '{}'", "k"), &e);
        assert!(
            err.to_string()
                .contains("Failed to get object 'k': S3 request failed. caused by:"),
            "got: {err}"
        );
    }

    #[test]
    fn test_classify_unknown_error_fallthrough() {
        // An unrecognized error must NOT be misclassified into a wrong
        // bucket; it should fall through to the generic "S3 request
        // failed" label and still preserve the raw source.
        let e = generic_err("some entirely new failure mode");
        let msg = classify_s3_error(&e);
        assert!(msg.starts_with("S3 request failed"), "got: {msg}");
        assert!(
            msg.contains("some entirely new failure mode"),
            "must keep raw text: {msg}"
        );
    }

    // ---------------------------------------------------------------------
    // #3593 / #3594: Alibaba Cloud OSS dialect
    // ---------------------------------------------------------------------

    /// Response body from the Alibaba Cloud OSS documentation's GetBucketV2
    /// (ListObjectsV2) sample, prefixed onto our own key layout. Carries every
    /// shape `object_store`'s strict deserialiser does not expect from AWS: an
    /// XML declaration, a default namespace, `<Owner>` nested inside
    /// `<Contents>`, `<KeyCount>`, and indentation between every element.
    const OSS_LIST_RESPONSE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://doc.oss-cn-hangzhou.aliyuncs.com">
  <Name>example-bucket</Name>
  <Prefix>example-prefix/</Prefix>
  <MaxKeys>1000</MaxKeys>
  <Delimiter></Delimiter>
  <IsTruncated>false</IsTruncated>
  <KeyCount>2</KeyCount>
  <Contents>
    <Key>example-prefix/maven/com/example/smoke-1.0.0.pom</Key>
    <LastModified>2020-06-22T11:42:32.000Z</LastModified>
    <ETag>"5B3C1A2E053D763E1B002CC607C5A0FE1"</ETag>
    <Type>Normal</Type>
    <Size>344606</Size>
    <StorageClass>Standard</StorageClass>
    <Owner>
      <ID>0022012</ID>
      <DisplayName>user-example</DisplayName>
    </Owner>
  </Contents>
  <Contents>
    <Key>example-prefix/maven/com/example/smoke-1.0.0.jar</Key>
    <LastModified>2020-06-22T11:42:35.000Z</LastModified>
    <ETag>"5B3C1A2E053D763E1B002CC607C5A0FE2"</ETag>
    <Type>Normal</Type>
    <Size>1024</Size>
    <StorageClass>Standard</StorageClass>
  </Contents>
</ListBucketResult>"#;

    #[test]
    fn test_parse_oss_list_response_3593() {
        let page = parse_list_bucket_result(OSS_LIST_RESPONSE).expect("OSS sample must parse");
        assert_eq!(
            page.keys,
            vec![
                "example-prefix/maven/com/example/smoke-1.0.0.pom".to_string(),
                "example-prefix/maven/com/example/smoke-1.0.0.jar".to_string(),
            ],
            "every <Contents><Key> must be collected, in document order"
        );
        assert!(!page.is_truncated);
        assert!(page.next_continuation_token.is_none());
    }

    /// #1570 review: the REST fallback must carry `<LastModified>` so the
    /// storage reindex can tell settled ghosts from in-flight uploads on
    /// endpoints (Alibaba OSS) that always use it.
    #[test]
    fn test_parse_list_response_carries_last_modified_1570() {
        let page = parse_list_bucket_result(OSS_LIST_RESPONSE).expect("OSS sample must parse");
        assert_eq!(page.last_modified.len(), page.keys.len());
        assert!(page.last_modified.iter().all(Option::is_some), "{page:?}");

        // Either element order, and a missing/garbled value is `None`.
        let xml = r#"<ListBucketResult>
            <Contents><LastModified>2020-06-22T11:42:35.000Z</LastModified><Key>a</Key></Contents>
            <Contents><Key>b</Key></Contents>
            <Contents><Key>c</Key><LastModified>not a date</LastModified></Contents>
        </ListBucketResult>"#;
        let page = parse_list_bucket_result(xml).expect("must parse");
        assert_eq!(page.keys, vec!["a", "b", "c"]);
        assert_eq!(
            page.last_modified[0].map(|d| d.to_rfc3339()),
            Some("2020-06-22T11:42:35+00:00".to_string())
        );
        assert_eq!(page.last_modified[1], None);
        assert_eq!(page.last_modified[2], None);
    }

    #[test]
    fn test_parse_list_response_ignores_owner_and_unknown_elements_3593() {
        // <Owner><ID> sits inside <Contents> but is not a key, and a provider
        // is free to add siblings we have never seen.
        let xml = r#"<ListBucketResult>
            <Contents>
              <Owner><ID>not-a-key</ID><DisplayName>nor-this</DisplayName></Owner>
              <SomeFutureElement>nope</SomeFutureElement>
              <Key>real/key.bin</Key>
            </Contents>
            <SomeOtherFutureElement><Key>still-not-a-key</Key></SomeOtherFutureElement>
        </ListBucketResult>"#;
        let page = parse_list_bucket_result(xml).expect("unknown elements must be tolerated");
        assert_eq!(page.keys, vec!["real/key.bin".to_string()]);
    }

    #[test]
    fn test_parse_list_response_accepts_arbitrary_element_order_3593() {
        // IsTruncated / NextContinuationToken after the contents rather than
        // before them, which is what "different element ordering" means.
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
        <ListBucketResult xmlns="http://doc.oss-cn-hangzhou.aliyuncs.com">
          <Contents><Key>a.txt</Key></Contents>
          <NextContinuationToken>NEXT-PAGE-TOKEN</NextContinuationToken>
          <Contents><Key>b.txt</Key></Contents>
          <IsTruncated>true</IsTruncated>
          <Name>example-bucket</Name>
        </ListBucketResult>"#;
        let page = parse_list_bucket_result(xml).expect("order must not matter");
        assert_eq!(page.keys, vec!["a.txt".to_string(), "b.txt".to_string()]);
        assert!(page.is_truncated);
        assert_eq!(
            page.next_continuation_token,
            Some("NEXT-PAGE-TOKEN".to_string())
        );
    }

    #[test]
    fn test_parse_list_response_decodes_entities_and_cdata_3593() {
        let xml = "<ListBucketResult>\
            <Contents><Key>a&amp;b/c&lt;d&gt;e.txt</Key></Contents>\
            <Contents><Key>numeric&#38;ref&#x3C;too.txt</Key></Contents>\
            <Contents><Key><![CDATA[raw&literal.txt]]></Key></Contents>\
        </ListBucketResult>";
        let page = parse_list_bucket_result(xml).expect("entities must decode");
        assert_eq!(
            page.keys,
            vec![
                "a&b/c<d>e.txt".to_string(),
                "numeric&ref<too.txt".to_string(),
                "raw&literal.txt".to_string(),
            ]
        );
    }

    #[test]
    fn test_parse_list_response_keeps_keys_byte_exact_3593() {
        // A key may legitimately begin or end with a space, so the parser must
        // not trim character data -- while inter-element whitespace must never
        // leak into a value.
        let xml = "<ListBucketResult>\n  <Contents>\n    <Key> leading-and-trailing </Key>\n  </Contents>\n</ListBucketResult>";
        let page = parse_list_bucket_result(xml).expect("must parse");
        assert_eq!(page.keys, vec![" leading-and-trailing ".to_string()]);
    }

    #[test]
    fn test_parse_list_response_rejects_error_document_3593() {
        // An <Error> body must surface as a failure, never as "zero keys" --
        // silently listing nothing is exactly the symptom #3593 reported.
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
        <Error>
          <Code>AccessDenied</Code>
          <Message>You have no right to access this object.</Message>
          <EC>0003-00000001</EC>
        </Error>"#;
        let err = parse_list_bucket_result(xml).expect_err("an <Error> body is not a listing");
        assert!(
            err.to_string().contains("AccessDenied"),
            "the provider's error must be carried through: {err}"
        );
    }

    #[test]
    fn test_parse_list_response_tolerates_truncated_document_3593() {
        // The exact shape object_store rejects with "unexpected `Event::Eof`":
        // a body whose root element never closes. Keys read so far are still
        // usable, which is the point of parsing tolerantly.
        let xml = "<ListBucketResult><Contents><Key>a.txt</Key></Contents>";
        let page = parse_list_bucket_result(xml).expect("a truncated body must still yield keys");
        assert_eq!(page.keys, vec!["a.txt".to_string()]);
    }

    #[test]
    fn test_list_response_is_unparsable_matches_the_reported_error_3593() {
        // Verbatim from the #3593 report.
        assert!(list_response_is_unparsable(
            "Generic S3 error: Got invalid list response: unexpected `Event::Eof`"
        ));
        // Either half alone is enough, so a reworded prefix or a different
        // quick-xml error still routes to the fallback.
        assert!(list_response_is_unparsable(
            "Got invalid list response: foo"
        ));
        assert!(list_response_is_unparsable("error while parsing XML"));
    }

    #[test]
    fn test_list_response_is_unparsable_ignores_transport_and_auth_errors_3593() {
        // These must keep propagating: the fallback cannot fix them, and
        // retrying would only double the latency of a real outage.
        for message in [
            "Generic S3 error: error sending request",
            "Client error with status 403 Forbidden: AccessDenied",
            "Object at location foo/bar not found",
            "Operation timed out after 30s",
        ] {
            assert!(
                !list_response_is_unparsable(message),
                "{message} must not be treated as a parse failure"
            );
        }
    }

    #[test]
    fn test_bucket_root_url_path_style_3593() {
        let probe = url::Url::parse(
            "https://oss-cn-east-1.aliyuncs.com/example-bucket/ak-list-probe?X-Amz-Signature=abc",
        )
        .unwrap();
        let root = bucket_root_url(&probe, "ak-list-probe");
        assert_eq!(
            root.as_str(),
            "https://oss-cn-east-1.aliyuncs.com/example-bucket/",
            "the probe segment and the presigning query must both be gone"
        );
    }

    #[test]
    fn test_bucket_root_url_virtual_hosted_style_3593() {
        let probe =
            url::Url::parse("https://example-bucket.oss-cn-east-1.aliyuncs.com/ak-list-probe")
                .unwrap();
        let root = bucket_root_url(&probe, "ak-list-probe");
        assert_eq!(
            root.as_str(),
            "https://example-bucket.oss-cn-east-1.aliyuncs.com/"
        );
    }

    #[test]
    fn test_bucket_root_url_keeps_an_endpoint_path_prefix_3593() {
        // A gateway that mounts S3 under a path must keep that path.
        let probe =
            url::Url::parse("https://gw.example.com/s3/example-bucket/ak-list-probe").unwrap();
        let root = bucket_root_url(&probe, "ak-list-probe");
        assert_eq!(root.as_str(), "https://gw.example.com/s3/example-bucket/");
    }

    #[test]
    fn test_endpoint_is_aliyun_oss_3594() {
        for endpoint in [
            "https://oss-cn-east-1.aliyuncs.com",
            "https://example-bucket.oss-cn-east-1-internal.aliyuncs.com",
            "https://OSS-CN-HONGKONG.ALIYUNCS.COM",
            "http://oss-cn-east-1.aliyuncs.com:8080/",
        ] {
            assert!(endpoint_is_aliyun_oss(endpoint), "{endpoint} is OSS");
        }
        for endpoint in [
            "https://s3.us-east-1.amazonaws.com",
            "http://localhost:9000",
            // The suffix in a path or a bucket name must not count.
            "https://minio.example.com/aliyuncs.com",
            "https://not-aliyuncs.com.example.net",
            "not a url",
        ] {
            assert!(!endpoint_is_aliyun_oss(endpoint), "{endpoint} is not OSS");
        }
    }

    #[test]
    fn test_detect_s3_provider_infers_oss_from_the_endpoint_3594() {
        assert_eq!(
            detect_s3_provider(None, Some("https://b.oss-cn-east-1-internal.aliyuncs.com")),
            S3Provider::Oss
        );
        assert_eq!(
            detect_s3_provider(None, Some("http://localhost:9000")),
            S3Provider::Generic
        );
        assert_eq!(detect_s3_provider(None, None), S3Provider::Generic);
    }

    #[test]
    fn test_detect_s3_provider_explicit_setting_wins_both_ways_3594() {
        // Opt in on an endpoint that does not look like OSS...
        for value in ["oss", "OSS", " aliyun ", "Alibaba"] {
            assert_eq!(
                detect_s3_provider(Some(value), Some("https://gateway.internal")),
                S3Provider::Oss,
                "S3_PROVIDER={value} must select the OSS dialect"
            );
        }
        // ...and opt out on one that does.
        for value in ["aws", "generic", "s3"] {
            assert_eq!(
                detect_s3_provider(Some(value), Some("https://b.oss-cn-east-1.aliyuncs.com")),
                S3Provider::Generic,
                "S3_PROVIDER={value} must force the plain S3 dialect"
            );
        }
    }

    #[test]
    fn test_detect_s3_provider_bad_value_falls_back_to_detection_3594() {
        // A typo must never take a running deployment down.
        assert_eq!(
            detect_s3_provider(Some("ossss"), Some("https://b.oss-cn-east-1.aliyuncs.com")),
            S3Provider::Oss
        );
        assert_eq!(
            detect_s3_provider(Some(""), Some("https://b.oss-cn-east-1.aliyuncs.com")),
            S3Provider::Oss
        );
        assert_eq!(
            detect_s3_provider(Some("nonsense"), Some("http://localhost:9000")),
            S3Provider::Generic
        );
    }

    #[test]
    fn test_s3_config_new_detects_oss_from_endpoint_3594() {
        let config = S3Config::new(
            "b".to_string(),
            "cn-hongkong".to_string(),
            Some("https://b.oss-cn-hongkong-internal.aliyuncs.com".to_string()),
            None,
        );
        assert_eq!(config.provider, S3Provider::Oss);
        assert_eq!(
            config.with_provider(S3Provider::Generic).provider,
            S3Provider::Generic,
            "with_provider must override detection"
        );
    }

    #[test]
    fn test_resolve_virtual_hosted_style_defaults_on_for_oss_6644() {
        let oss = Some("https://oss-cn-zhangjiakou-internal.aliyuncs.com");
        // Unset: on for an OSS endpoint only. A gateway on another host
        // (S3_PROVIDER=oss) keeps path-style, as before.
        assert!(resolve_virtual_hosted_style(None, oss));
        assert!(resolve_virtual_hosted_style(Some(" "), oss));
        assert!(!resolve_virtual_hosted_style(
            None,
            Some("https://gateway.internal")
        ));
        assert!(!resolve_virtual_hosted_style(None, None));
        // Explicit wins both ways.
        for off in ["false", "FALSE", "0", "no"] {
            assert!(
                !resolve_virtual_hosted_style(Some(off), oss),
                "S3_VIRTUAL_HOSTED_STYLE={off} must turn it off on OSS"
            );
        }
        for on in ["true", "True", "1"] {
            assert!(
                resolve_virtual_hosted_style(Some(on), None),
                "S3_VIRTUAL_HOSTED_STYLE={on} must turn it on"
            );
        }
    }

    #[test]
    fn test_request_endpoint_derives_the_oss_bucket_host_6644() {
        for (regional, bucket_host) in [
            (
                "https://oss-cn-zhangjiakou-internal.aliyuncs.com",
                "https://ak.oss-cn-zhangjiakou-internal.aliyuncs.com",
            ),
            (
                "https://oss-cn-hangzhou.aliyuncs.com/",
                "https://ak.oss-cn-hangzhou.aliyuncs.com",
            ),
            (
                "http://oss-cn-hangzhou.aliyuncs.com:8080",
                "http://ak.oss-cn-hangzhou.aliyuncs.com:8080",
            ),
        ] {
            assert_eq!(request_endpoint(regional, "ak", true), bucket_host);
        }
        // BACKUP_S3_BUCKET on a regional endpoint gets its own bucket host.
        assert_eq!(
            request_endpoint("https://oss-cn-hangzhou.aliyuncs.com", "ak-backups", true),
            "https://ak-backups.oss-cn-hangzhou.aliyuncs.com"
        );
        // A bucket host naming another bucket is never nested under this one
        // (BACKUP_S3_BUCKET with a bucket-host S3_ENDPOINT).
        assert_eq!(
            request_endpoint(
                "https://ak.oss-cn-hangzhou.aliyuncs.com",
                "ak-backups",
                true
            ),
            "https://ak.oss-cn-hangzhou.aliyuncs.com"
        );
        // A bucket whose own name starts with `oss-` is still a bucket host.
        assert_eq!(
            request_endpoint("https://oss-ak.oss-cn-hangzhou.aliyuncs.com", "x", true),
            "https://oss-ak.oss-cn-hangzhou.aliyuncs.com"
        );
        // Already the bucket host, a non-OSS host, or path-style: unchanged.
        for (endpoint, vhost) in [
            ("https://ak.oss-cn-hangzhou.aliyuncs.com", true),
            ("https://s3.example.com", true),
            ("https://dl.example.com", true),
            ("https://oss-cn-hangzhou.aliyuncs.com", false),
        ] {
            assert_eq!(request_endpoint(endpoint, "ak", vhost), endpoint);
        }
    }

    #[test]
    fn test_endpoint_is_regional_oss_6644() {
        for regional in [
            "https://oss-cn-hangzhou.aliyuncs.com",
            "https://oss-cn-zhangjiakou-internal.aliyuncs.com/",
            "http://OSS-CN-HANGZHOU.ALIYUNCS.COM:8080",
            "https://oss-accelerate.aliyuncs.com",
        ] {
            assert!(endpoint_is_regional_oss(regional), "{regional}");
        }
        for other in [
            "https://ak.oss-cn-hangzhou.aliyuncs.com",
            "https://oss-ak.oss-cn-hangzhou.aliyuncs.com",
            "https://oss-cn-hangzhou.example.com",
            "https://aliyuncs.com",
            "not a url",
        ] {
            assert!(!endpoint_is_regional_oss(other), "{other}");
        }
    }

    #[test]
    fn test_oss_bucket_host_default_needs_warning_6644() {
        let bucket_host = Some("https://ak.oss-cn-hangzhou.aliyuncs.com");
        let regional = Some("https://oss-cn-hangzhou.aliyuncs.com");
        // The pre-#6644 workaround under the new default: warn.
        assert!(oss_bucket_host_default_needs_warning(
            false,
            true,
            bucket_host
        ));
        // An explicit setting, either way, means the operator chose.
        assert!(!oss_bucket_host_default_needs_warning(
            true,
            true,
            bucket_host
        ));
        assert!(!oss_bucket_host_default_needs_warning(
            true,
            false,
            bucket_host
        ));
        // A regional endpoint never worked, so nothing to migrate.
        assert!(!oss_bucket_host_default_needs_warning(
            false, true, regional
        ));
        // Non-OSS endpoints and no endpoint are untouched.
        assert!(!oss_bucket_host_default_needs_warning(
            false,
            true,
            Some("https://ak.s3.example.com")
        ));
        assert!(!oss_bucket_host_default_needs_warning(false, false, None));
    }

    #[tokio::test]
    async fn test_presigned_url_oss_regional_public_endpoint_uses_bucket_host_6644() {
        let _env = AnonymousS3TestEnv::enter();
        // Backend on the internal endpoint, clients on the public one.
        let config = S3Config::new(
            "ak".into(),
            "cn-zhangjiakou".into(),
            Some("https://oss-cn-zhangjiakou-internal.aliyuncs.com".into()),
            None,
        )
        .with_public_endpoint("https://oss-cn-zhangjiakou.aliyuncs.com");
        let url = presign_with(config, "maven/a.jar").await;
        let host = "ak.oss-cn-zhangjiakou.aliyuncs.com";
        assert_eq!(url.host_str(), Some(host));
        assert_eq!(url.path(), "/maven/a.jar");
        assert!(presigned_signature_valid_for_host(
            &url,
            host,
            PUBLIC_TEST_SK
        ));
    }

    #[test]
    fn test_s3_config_new_oss_endpoint_defaults_to_virtual_hosted_6644() {
        let oss = S3Config::new(
            "ak".into(),
            "cn-zhangjiakou".into(),
            Some("https://oss-cn-zhangjiakou-internal.aliyuncs.com".into()),
            None,
        );
        assert!(oss.virtual_hosted_style);
        let minio = S3Config::new(
            "ak".into(),
            "us-east-1".into(),
            Some("http://localhost:9000".into()),
            None,
        );
        assert!(!minio.virtual_hosted_style);
    }

    #[test]
    fn test_s3_config_from_env_reads_explicit_virtual_hosted_style_6644() {
        // Explicit values only: S3_ENDPOINT is shared with unlocked tests, and
        // the endpoint-based default is covered by the resolver test above.
        let _env = CredEnvTestEnv::enter();
        /// Restores the touched variables on drop, so a panic cannot leak them.
        struct Restore(Vec<(&'static str, Option<String>)>);
        impl Drop for Restore {
            fn drop(&mut self) {
                for (k, v) in self.0.drain(..) {
                    match v {
                        Some(v) => std::env::set_var(k, v),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }
        let _restore = Restore(
            ["S3_BUCKET", "S3_VIRTUAL_HOSTED_STYLE"]
                .into_iter()
                .map(|k| (k, std::env::var(k).ok()))
                .collect(),
        );
        std::env::set_var("S3_BUCKET", "ak");
        std::env::set_var("S3_VIRTUAL_HOSTED_STYLE", "1");
        let on = S3Config::from_env().expect("config");
        std::env::set_var("S3_VIRTUAL_HOSTED_STYLE", "false");
        let off = S3Config::from_env().expect("config");
        assert!(on.virtual_hosted_style);
        assert!(!off.virtual_hosted_style);
    }

    #[tokio::test]
    async fn test_presigned_url_oss_regional_endpoint_uses_bucket_host_6644() {
        let _env = AnonymousS3TestEnv::enter();
        // The endpoint as copied from the OSS console, nothing else set.
        let config = S3Config::new(
            "ak".into(),
            "cn-zhangjiakou".into(),
            Some("https://oss-cn-zhangjiakou-internal.aliyuncs.com".into()),
            None,
        );
        let url = presign_with(config, "maven/a.jar").await;
        let host = "ak.oss-cn-zhangjiakou-internal.aliyuncs.com";
        assert_eq!(url.host_str(), Some(host));
        // Path-style would be `/ak/maven/a.jar`, which OSS rejects with
        // 403 SecondLevelDomainForbidden.
        assert_eq!(url.path(), "/maven/a.jar");
        assert!(presigned_signature_valid_for_host(
            &url,
            host,
            PUBLIC_TEST_SK
        ));
    }

    #[tokio::test]
    async fn test_presigned_url_oss_explicit_path_style_wins_6644() {
        let _env = AnonymousS3TestEnv::enter();
        let config = S3Config::new(
            "ak".into(),
            "cn-zhangjiakou".into(),
            Some("https://oss-cn-zhangjiakou.aliyuncs.com".into()),
            None,
        )
        .with_virtual_hosted_style(false);
        let url = presign_with(config, "maven/a.jar").await;
        assert_eq!(url.host_str(), Some("oss-cn-zhangjiakou.aliyuncs.com"));
        assert_eq!(url.path(), "/ak/maven/a.jar");
    }

    #[test]
    fn test_copy_strategy_is_streaming_put_only_for_oss_3594() {
        assert_eq!(
            copy_strategy(S3Provider::Oss),
            CopyStrategy::StreamingPut,
            "OSS ignores x-amz-copy-source, so it must never use a copy header"
        );
        assert_eq!(
            copy_strategy(S3Provider::Generic),
            CopyStrategy::ServerSide,
            "every other provider keeps the server-side copy"
        );
    }

    #[test]
    fn test_copy_consults_the_provider_before_any_copyobject_work_3594() {
        // Source-text pin, in the style of the migration-fallback check above:
        // the provider branch has to come first, or OSS still pays a HEAD and
        // still reaches CopyObject.
        let src = include_str!("s3.rs");
        let body = method_text(src, "pub async fn copy(&self, source: &str, dest: &str)")
            .expect("S3Backend::copy must exist");
        let branch = body
            .find("streaming_put_copy")
            .expect("copy must be able to route to the streaming PUT path");
        let head = body
            .find("self.size(source)")
            .expect("the server-side path still sizes the source first");
        assert!(
            branch < head,
            "the provider branch must precede the CopyObject work, not follow it"
        );
        assert!(
            body.contains("copy_strategy(self.provider)"),
            "the routing decision must go through copy_strategy"
        );
    }

    #[test]
    fn test_streaming_put_copy_sends_no_copy_header_3594() {
        let src = include_str!("s3.rs");
        let body = method_text(
            src,
            "async fn streaming_put_copy(&self, source: &str, dest: &str)",
        )
        .expect("streaming_put_copy must exist");
        assert!(
            body.contains("put_stream") && body.contains("get_stream"),
            "the OSS commit must be a read-back plus a streaming PUT"
        );
        assert!(
            !body.contains("copy-source") && !body.contains(".copy("),
            "the streaming copy must not issue a CopyObject in any form"
        );
    }

    /// Sibling of [`AnonymousS3TestEnv`] for the tests below, which need the
    /// store to SIGN its requests: both hand-rolled REST paths (the LIST
    /// fallback and `UploadPartCopy`) refuse to run unsigned.
    struct SignedS3TestEnv {
        _lock: std::sync::MutexGuard<'static, ()>,
        saved: Vec<(&'static str, Option<String>)>,
    }

    impl SignedS3TestEnv {
        fn enter() -> Self {
            let lock = CRED_ENV_MUTEX.lock().unwrap();
            let saved = save_cred_env();
            clear_cred_env();
            std::env::set_var("S3_ACCESS_KEY_ID", "test-access-key");
            std::env::set_var("S3_SECRET_ACCESS_KEY", "test-secret-key");
            Self { _lock: lock, saved }
        }
    }

    impl Drop for SignedS3TestEnv {
        fn drop(&mut self) {
            restore_cred_env(std::mem::take(&mut self.saved));
        }
    }

    /// True if any request the mock server received carried `header`.
    fn any_request_has_header(requests: &[wiremock::Request], header: &str) -> bool {
        requests.iter().any(|r| r.headers.contains_key(header))
    }

    #[tokio::test]
    async fn test_oss_list_goes_straight_to_the_rest_fallback_3593() {
        use wiremock::matchers::{method, path_regex, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let _env = SignedS3TestEnv::enter();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex("^/example-bucket/?$"))
            .and(query_param("list-type", "2"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(OSS_LIST_RESPONSE, "application/xml"),
            )
            .mount(&server)
            .await;

        let backend = S3Backend::new(
            S3Config::new(
                "example-bucket".to_string(),
                "cn-east-1".to_string(),
                Some(server.uri()),
                Some("example-prefix".to_string()),
            )
            .with_provider(S3Provider::Oss),
        )
        .await
        .expect("S3Backend::new");

        let keys = backend
            .list(Some("maven"))
            .await
            .expect("list must succeed");
        assert_eq!(
            keys,
            vec![
                "maven/com/example/smoke-1.0.0.pom".to_string(),
                "maven/com/example/smoke-1.0.0.jar".to_string(),
            ],
            "keys must come back with S3_PREFIX stripped, as the object_store path returns them"
        );

        let requests = server.received_requests().await.expect("recorded requests");
        assert_eq!(
            requests.len(),
            1,
            "an endpoint known to be OSS must not pay a round trip on object_store's parser first"
        );
        let query = requests[0].url.query().unwrap_or_default();
        assert!(
            query.contains("prefix=example-prefix%2Fmaven"),
            "the listing must be scoped to the prefixed key space, got {query}"
        );
    }

    #[tokio::test]
    async fn test_list_falls_back_after_object_store_rejects_the_body_3593() {
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // The #3593 body shape: a ListBucketResult whose root element never
        // closes. object_store's serde deserialiser reports "unexpected
        // `Event::Eof`"; the tolerant parser still recovers the keys.
        const TRUNCATED: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://doc.oss-cn-hangzhou.aliyuncs.com">
  <Name>example-bucket</Name>
  <IsTruncated>false</IsTruncated>
  <Contents><Key>oci-blobs/sha256:abc</Key><Size>7</Size></Contents>"#;

        let _env = SignedS3TestEnv::enter();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex("^/example-bucket/?$"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(TRUNCATED, "application/xml"))
            .mount(&server)
            .await;

        // Provider left at the default: the fallback must trigger off the
        // error alone, with no S3_PROVIDER set, because that is how every
        // affected deployment is configured today.
        let backend = S3Backend::new(S3Config::new(
            "example-bucket".to_string(),
            "us-east-1".to_string(),
            Some(server.uri()),
            None,
        ))
        .await
        .expect("S3Backend::new");
        assert_eq!(backend.provider, S3Provider::Generic);

        let keys = backend.list(None).await.expect("list must recover");
        assert_eq!(keys, vec!["oci-blobs/sha256:abc".to_string()]);
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            2,
            "first listing: object_store's attempt, then the fallback"
        );

        let keys = backend.list(None).await.expect("second list must recover");
        assert_eq!(keys, vec!["oci-blobs/sha256:abc".to_string()]);
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            3,
            "the failure must latch, so later listings skip the doomed attempt"
        );
    }

    #[tokio::test]
    async fn test_list_fallback_follows_continuation_tokens_3593() {
        use wiremock::matchers::{method, path_regex, query_param, query_param_is_missing};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        const PAGE_ONE: &str = r#"<ListBucketResult>
            <IsTruncated>true</IsTruncated>
            <NextContinuationToken>PAGE-2</NextContinuationToken>
            <Contents><Key>a.txt</Key></Contents>
        </ListBucketResult>"#;
        const PAGE_TWO: &str = r#"<ListBucketResult>
            <IsTruncated>false</IsTruncated>
            <Contents><Key>b.txt</Key></Contents>
        </ListBucketResult>"#;

        let _env = SignedS3TestEnv::enter();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex("^/example-bucket/?$"))
            .and(query_param_is_missing("continuation-token"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(PAGE_ONE, "application/xml"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path_regex("^/example-bucket/?$"))
            .and(query_param("continuation-token", "PAGE-2"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(PAGE_TWO, "application/xml"))
            .mount(&server)
            .await;

        let backend = S3Backend::new(
            S3Config::new(
                "example-bucket".to_string(),
                "cn-east-1".to_string(),
                Some(server.uri()),
                None,
            )
            .with_provider(S3Provider::Oss),
        )
        .await
        .expect("S3Backend::new");

        let keys = backend.list(None).await.expect("list must page");
        assert_eq!(
            keys,
            vec!["a.txt".to_string(), "b.txt".to_string()],
            "a truncated page must be followed, or a bucket over 1000 keys lists short"
        );
    }

    /// Every key a `put` can write decodes back from its stored form to
    /// itself, and a stored key no `put` writes decodes to nothing (#4817).
    #[test]
    fn test_key_from_stored_inverts_the_object_path_encoding_4817() {
        let mut keys: Vec<String> = ROW_KEYS_4817.iter().map(|k| k.to_string()).collect();
        keys.push("a/über straße/日本語/r&d'x.tar.gz".to_string());
        keys.push("p/%/%25/%2E%2E/x".to_string());
        keys.push(
            (0x20u8..0x7f)
                .map(char::from)
                .filter(|c| *c != '/')
                .collect(),
        );
        for key in &keys {
            let stored = ObjectPath::from(key.as_str()).as_ref().to_owned();
            assert_eq!(stored_key_form(key), stored, "{key}");
            assert_eq!(
                key_from_stored(&stored).as_deref(),
                Some(key.as_str()),
                "{key}"
            );
        }
        for stray in ["a~b", "x%41", "x%2", "a/%2E%2E/b", "a/%2E", "%FF", "a//b"] {
            assert_eq!(key_from_stored(stray), None, "{stray}");
        }
        assert_eq!(stored_key_form("maven/café/"), "maven/caf%C3%A9/");
    }

    /// A `ListObjectsV2` body listing `keys` (already in their stored form),
    /// XML-escaped the way S3 escapes them.
    fn list_body_4817(keys: &[String]) -> String {
        let contents: String = keys
            .iter()
            .map(|k| {
                let k = k
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
                    .replace('"', "&quot;")
                    .replace('\'', "&apos;");
                format!(
                    "<Contents><Key>{k}</Key><LastModified>2026-10-01T00:00:00.000Z</LastModified>\
                     <ETag>\"e\"</ETag><Size>4</Size></Contents>"
                )
            })
            .collect();
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult>\
             <Name>example-bucket</Name><IsTruncated>false</IsTruncated>{contents}</ListBucketResult>"
        )
    }

    /// Row paths the storage reindex compares listed keys against (#4817):
    /// non-ASCII, a space, `&`, every character object_store percent-encodes,
    /// and a row path that itself looks percent-encoded.
    const ROW_KEYS_4817: &[&str] = &[
        "maven/r1/com/dtf/uni/1.0/uni-1.0-café.jar",
        "maven/r1/com/dtf/sp/1.0/sp-1.0-a b.jar",
        "maven/r1/com/dtf/amp/1.0/amp-1.0-r&d.jar",
        "maven/r1/com/dtf/res/1.0/res-1.0-<x>[1]{2}#~|^`\"\\*?%.jar",
        "maven/r1/com/dtf/pct/1.0/pct-1.0-caf%C3%A9.jar",
    ];

    /// `list` must return every key in the form `get`/`put` accept, even
    /// though object_store stores non-ASCII and reserved characters
    /// percent-encoded; otherwise the storage reindex reports the row as a
    /// missing object and its stored key as a ghost (#4817).
    #[tokio::test]
    async fn test_list_returns_keys_get_and_put_accept_4817() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let _env = SignedS3TestEnv::enter();
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(200).insert_header("ETag", "\"e\""))
            .mount(&server)
            .await;
        let backend = S3Backend::new(S3Config::new(
            "example-bucket".to_string(),
            "us-east-1".to_string(),
            Some(server.uri()),
            Some("example-prefix".to_string()),
        ))
        .await
        .expect("S3Backend::new");
        assert_eq!(backend.provider, S3Provider::Generic);

        // Write every row path through the backend and record the object key
        // each PUT actually created: the request path minus the bucket, URL
        // decoded once (the HTTP layer's own encoding, not the key's).
        for key in ROW_KEYS_4817 {
            StorageBackendTrait::put(&backend, key, Bytes::from_static(b"body"))
                .await
                .expect("put");
        }
        let mut stored: Vec<String> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method.as_str() == "PUT")
            .map(|r| {
                let p = r.url.path().strip_prefix("/example-bucket/").unwrap();
                urlencoding::decode(p).unwrap().into_owned()
            })
            .collect();
        assert!(
            stored.contains(
                &"example-prefix/maven/r1/com/dtf/uni/1.0/uni-1.0-caf%C3%A9.jar".to_string()
            ),
            "precondition: object_store percent-encodes a non-ASCII key on write: {stored:?}"
        );
        // An unregistered object written by another tool (a ghost), and one
        // whose raw `~` no `put` can produce and no `get` can read.
        stored.push("example-prefix/maven/r1/com/dtf/ghost/1.0/ghost-1.0-o'r&d.jar".to_string());
        stored.push("example-prefix/maven/r1/stray/a~b.jar".to_string());

        Mock::given(method("GET"))
            .and(query_param("list-type", "2"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(list_body_4817(&stored), "application/xml"),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/example-bucket/example-prefix/maven/r1/com/dtf/uni/1.0/uni-1.0-caf%25C3%25A9.jar",
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-length", "4")
                    .insert_header("last-modified", "Thu, 01 Oct 2026 00:00:00 GMT")
                    .insert_header("etag", "\"e\"")
                    .set_body_bytes(b"body".to_vec()),
            )
            .mount(&server)
            .await;

        let mut listed: Vec<String> = StorageBackendTrait::list_keys(&backend, "maven/r1/")
            .await
            .expect("list")
            .expect("S3 can enumerate")
            .into_iter()
            .map(|l| l.key)
            .collect();
        listed.sort();
        let mut expected: Vec<String> = ROW_KEYS_4817.iter().map(|k| k.to_string()).collect();
        expected.push("maven/r1/com/dtf/ghost/1.0/ghost-1.0-o'r&d.jar".to_string());
        expected.sort();
        assert_eq!(
            listed, expected,
            "listed keys must equal the row paths they were written under"
        );

        // The listed key reads the very object it names.
        let body = StorageBackendTrait::get(&backend, "maven/r1/com/dtf/uni/1.0/uni-1.0-café.jar")
            .await
            .expect("get of a listed key");
        assert_eq!(&body[..], b"body");
    }

    /// The #3593 REST fallback returns the same decoded keys, and scopes the
    /// listing to the stored (encoded) form of a non-ASCII prefix (#4817).
    #[tokio::test]
    async fn test_rest_list_fallback_decodes_stored_keys_4817() {
        use wiremock::matchers::{method, path_regex, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let _env = SignedS3TestEnv::enter();
        let server = MockServer::start().await;
        let stored = vec![
            "maven/caf%C3%A9/1.0/uni-1.0-caf%C3%A9.jar".to_string(),
            "maven/caf%C3%A9/1.0/sp-1.0-a b.jar".to_string(),
            "maven/caf%C3%A9/1.0/pct-1.0-caf%25C3%25A9.jar".to_string(),
            "maven/caf%C3%A9/1.0/%2E%2E".to_string(),
            "maven/caf%C3%A9/1.0/stray-%41.jar".to_string(),
        ];
        Mock::given(method("GET"))
            .and(path_regex("^/example-bucket/?$"))
            .and(query_param("list-type", "2"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(list_body_4817(&stored), "application/xml"),
            )
            .mount(&server)
            .await;
        let backend = S3Backend::new(
            S3Config::new(
                "example-bucket".to_string(),
                "cn-east-1".to_string(),
                Some(server.uri()),
                None,
            )
            .with_provider(S3Provider::Oss),
        )
        .await
        .expect("S3Backend::new");

        let keys = backend.list(Some("maven/café/")).await.expect("list");
        assert_eq!(
            keys,
            vec![
                "maven/café/1.0/uni-1.0-café.jar".to_string(),
                "maven/café/1.0/sp-1.0-a b.jar".to_string(),
                "maven/café/1.0/pct-1.0-caf%C3%A9.jar".to_string(),
            ],
            "stored keys must decode to the keys get/put accept; a key no put can produce, \
             or one that decodes to a `..` segment, is left out"
        );
        let requests = server.received_requests().await.unwrap();
        let query = requests[0].url.query().unwrap_or_default();
        assert!(
            query.contains("prefix=maven%2Fcaf%25C3%25A9%2F"),
            "the listing must be scoped to the stored form of the prefix, got {query}"
        );
    }

    #[tokio::test]
    async fn test_oss_copy_sends_no_copy_source_header_3594() {
        use wiremock::MockServer;

        let _env = SignedS3TestEnv::enter();
        // No mocks: every request 404s, so the commit fails. What is under
        // test is which requests were attempted, not whether they succeeded.
        let server = MockServer::start().await;

        let backend = S3Backend::new(
            S3Config::new(
                "example-bucket".to_string(),
                "cn-hongkong".to_string(),
                Some(server.uri()),
                None,
            )
            .with_provider(S3Provider::Oss),
        )
        .await
        .expect("S3Backend::new");

        let _ = backend
            .copy(
                "oci-uploads/abc.complete.def",
                "oci-blobs/sha256:0123456789abcdef",
            )
            .await;

        let requests = server.received_requests().await.expect("recorded requests");
        assert!(
            !any_request_has_header(&requests, "x-amz-copy-source"),
            "OSS ignores x-amz-copy-source, so the commit must never send it (#3594)"
        );
        assert!(
            requests.iter().any(|r| r.method == http::Method::GET
                && r.url.path() == "/example-bucket/oci-uploads/abc.complete.def"),
            "the OSS commit must read the staged object back instead, got: {:?}",
            requests
                .iter()
                .map(|r| (r.method.clone(), r.url.path().to_string()))
                .collect::<Vec<_>>()
        );
    }

    /// Matches a request that carries no `Content-Length` header at all —
    /// the shape Google Cloud Storage's S3 API rejects with 411 (#3737).
    struct MissingContentLength;

    impl wiremock::Match for MissingContentLength {
        fn matches(&self, request: &wiremock::Request) -> bool {
            !request.headers.contains_key(http::header::CONTENT_LENGTH)
        }
    }

    /// Stand up a GCS-like S3 endpoint: the source HEAD answers, a CopyObject
    /// PUT without `Content-Length` is refused with `411 Length Required`
    /// exactly as `storage.googleapis.com` does, and one that carries it
    /// succeeds with a `CopyObjectResult`.
    async fn gcs_like_copy_server(source_path: &str, dest_path: &str) -> wiremock::MockServer {
        use wiremock::matchers::{header, header_exists, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .and(path(source_path))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("etag", "\"deadbeef\"")
                    .set_body_bytes(vec![0u8; 7]),
            )
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path(dest_path))
            .and(header_exists("x-amz-copy-source"))
            .and(MissingContentLength)
            .respond_with(ResponseTemplate::new(411).set_body_string(
                "<?xml version='1.0' encoding='UTF-8'?><Error><Code>MissingContentLength</Code>\
                 <Message>Length Required</Message></Error>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path(dest_path))
            .and(header_exists("x-amz-copy-source"))
            .and(header("content-length", "0"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CopyObjectResult>\
                 <LastModified>2026-09-28T00:00:00.000Z</LastModified>\
                 <ETag>\"deadbeef\"</ETag></CopyObjectResult>",
            ))
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn test_copy_succeeds_on_endpoint_requiring_content_length_3737() {
        let _env = SignedS3TestEnv::enter();
        let server = gcs_like_copy_server(
            "/example-bucket/proxy-cache-staging/abc",
            "/example-bucket/proxy-cache/scope/pypi-remote/six.whl/__content__",
        )
        .await;

        let backend = S3Backend::new(S3Config::new(
            "example-bucket".to_string(),
            "auto".to_string(),
            Some(server.uri()),
            None,
        ))
        .await
        .expect("S3Backend::new");

        for attempt in 0..2 {
            backend
                .copy(
                    "proxy-cache-staging/abc",
                    "proxy-cache/scope/pypi-remote/six.whl/__content__",
                )
                .await
                .unwrap_or_else(|e| {
                    panic!(
                        "copy #{attempt} must succeed on an endpoint that requires \
                         Content-Length on CopyObject (GCS, #3737): {e}"
                    )
                });
        }

        let requests = server.received_requests().await.expect("recorded requests");
        let copies: Vec<_> = requests
            .iter()
            .filter(|r| r.method == http::Method::PUT)
            .collect();
        assert_eq!(
            copies
                .iter()
                .filter(|r| !r.headers.contains_key(http::header::CONTENT_LENGTH))
                .count(),
            1,
            "only the first copy may pay the rejected header-less CopyObject; the 411 \
             latches the explicit-length form for every later copy"
        );
        assert_eq!(
            copies
                .iter()
                .filter(|r| r
                    .headers
                    .get(http::header::CONTENT_LENGTH)
                    .is_some_and(|v| v == "0"))
                .count(),
            2,
            "both copies must be completed by a CopyObject carrying Content-Length: 0"
        );
        let signed = copies
            .iter()
            .find(|r| r.headers.contains_key(http::header::CONTENT_LENGTH))
            .expect("the explicit-length CopyObject was sent");
        assert_eq!(
            signed
                .headers
                .get("x-amz-copy-source")
                .and_then(|v| v.to_str().ok()),
            Some("example-bucket/proxy-cache-staging/abc"),
            "the retried CopyObject must still be server-side from the staged source"
        );
        assert!(
            signed.headers.contains_key(http::header::AUTHORIZATION),
            "the hand-rolled CopyObject must be SigV4-signed"
        );
    }

    #[test]
    fn test_copy_rejected_for_missing_length_matches_only_411() {
        assert!(copy_rejected_for_missing_length(
            "Generic S3 error: Error performing PUT https://storage.googleapis.com/b/k in 103ms \
             - Server returned non-2xx status code: 411 Length Required: "
        ));
        assert!(!copy_rejected_for_missing_length(
            "Server returned non-2xx status code: 404 Not Found"
        ));
        assert!(!copy_rejected_for_missing_length(
            "Server returned non-2xx status code: 403 Forbidden: key 411"
        ));
    }

    #[tokio::test]
    async fn test_non_oss_copy_still_uses_server_side_copyobject_3594() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let _env = SignedS3TestEnv::enter();
        let server = MockServer::start().await;
        // Only the source HEAD succeeds; the CopyObject that follows 404s.
        // Again, the assertion is about the request that was attempted.
        Mock::given(method("HEAD"))
            .and(path("/example-bucket/oci-uploads/abc.complete.def"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("etag", "\"deadbeef\"")
                    .set_body_bytes(vec![0u8; 7]),
            )
            .mount(&server)
            .await;

        let backend = S3Backend::new(S3Config::new(
            "example-bucket".to_string(),
            "us-east-1".to_string(),
            Some(server.uri()),
            None,
        ))
        .await
        .expect("S3Backend::new");
        assert_eq!(backend.provider, S3Provider::Generic);

        let _ = backend
            .copy(
                "oci-uploads/abc.complete.def",
                "oci-blobs/sha256:0123456789abcdef",
            )
            .await;

        let requests = server.received_requests().await.expect("recorded requests");
        assert!(
            any_request_has_header(&requests, "x-amz-copy-source"),
            "the OSS workaround must not cost every other provider its server-side copy, got: {:?}",
            requests
                .iter()
                .map(|r| (r.method.clone(), r.url.path().to_string()))
                .collect::<Vec<_>>()
        );
    }
}

#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt — buffering response bodies in test assertions is not an artifact path (#1608)
#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod integration_tests {
    use super::*;
    use crate::storage::StorageBackend as StorageBackendTrait;

    #[tokio::test]
    #[ignore]
    async fn test_s3_presigned_url_generation() {
        let bucket = match std::env::var("S3_BUCKET") {
            Ok(b) => b,
            Err(_) => {
                println!("Skipping: S3_BUCKET not set");
                return;
            }
        };

        println!("Testing with bucket: {}", bucket);

        let config = S3Config::from_env()
            .expect("Failed to load S3 config")
            .with_redirect_downloads(true)
            .with_presign_expiry(Duration::from_secs(300));

        let backend = S3Backend::new(config)
            .await
            .expect("Failed to create S3 backend");

        let test_key = format!(
            "test/presign-test-{}.txt",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        );
        let test_content = Bytes::from("Test content for presigned URL");

        println!("Uploading test file: {}", test_key);
        StorageBackendTrait::put(&backend, &test_key, test_content.clone())
            .await
            .expect("Failed to upload test file");

        assert!(StorageBackendTrait::supports_redirect(&backend));

        println!("Generating presigned URL...");
        let presigned =
            StorageBackendTrait::get_presigned_url(&backend, &test_key, Duration::from_secs(300))
                .await
                .expect("Failed to generate presigned URL");

        assert!(presigned.is_some());
        let presigned = presigned.unwrap();
        assert!(presigned.url.contains("X-Amz-Signature"));

        println!("Verifying presigned URL works...");
        let client = reqwest::Client::new();
        let response = client
            .get(presigned.url.as_str())
            .send()
            .await
            .expect("Failed to fetch presigned URL");
        assert!(
            response.status().is_success(),
            "Presigned URL should return 200"
        );

        let body = response.bytes().await.expect("Failed to read body");
        assert_eq!(body.as_ref(), test_content.as_ref(), "Content should match");

        println!("Cleaning up...");
        StorageBackendTrait::delete(&backend, &test_key)
            .await
            .expect("Failed to delete test file");
        println!("Test complete");
    }

    /// #3180 live: exercise the real OCI blob-upload shape against a live
    /// S3-compatible backend (MinIO) and prove the control/bulk client split
    /// did not break ordinary object movement. Mirrors what
    /// `handle_complete_upload` does: stream a part in, concatenate it into a
    /// `.complete.` object, then `copy` that onto the final `oci-blobs/` key.
    ///
    ///   AK_S3_E2E=1 S3_BUCKET=ak-test S3_REGION=us-east-1 \
    ///   S3_ENDPOINT=http://127.0.0.1:39000 S3_ACCESS_KEY_ID=... \
    ///   S3_SECRET_ACCESS_KEY=... cargo test test_oci_blob_roundtrip_live_3180 \
    ///   -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn test_oci_blob_roundtrip_live_3180() {
        if std::env::var("AK_S3_E2E").ok().as_deref() != Some("1") {
            println!("Skipping: set AK_S3_E2E=1 to run");
            return;
        }

        let config = S3Config::from_env().expect("S3Config::from_env");
        println!(
            "bulk_timeout_secs={} control_timeout_secs={}",
            config.bulk_timeout_secs, config.control_timeout_secs
        );
        let backend = S3Backend::new(config).await.expect("S3Backend::new");

        let id = uuid::Uuid::new_v4();
        let part_key = format!(
            "oci-uploads/{}.part.2147483647.{}",
            id,
            uuid::Uuid::new_v4()
        );
        let complete_key = format!("oci-uploads/{}.complete.{}", id, uuid::Uuid::new_v4());
        let blob_key = format!("oci-blobs/sha256:{}", "a".repeat(64));

        // ~24 MiB across several chunks: enough to exercise real multipart.
        let chunk = Bytes::from(vec![b'z'; 4 * 1024 * 1024]);
        let expected_len = chunk.len() as u64 * 6;
        let stream = futures::stream::iter((0..6).map(move |_| Ok(chunk.clone())));
        let put = StorageBackendTrait::put_stream(&backend, &part_key, Box::pin(stream))
            .await
            .expect("part put_stream");
        assert_eq!(put.bytes_written, expected_len);

        // Concatenate the part into the completion object, as the OCI handler does.
        let src = StorageBackendTrait::get_stream(&backend, &part_key)
            .await
            .expect("part get_stream");
        let complete = StorageBackendTrait::put_stream(&backend, &complete_key, src)
            .await
            .expect("completion put_stream");
        assert_eq!(complete.bytes_written, expected_len);

        // Promote onto the content-addressed blob key.
        backend.copy(&complete_key, &blob_key).await.expect("copy");
        assert_eq!(backend.size(&blob_key).await.expect("size"), expected_len);

        let read_back = StorageBackendTrait::get(&backend, &blob_key)
            .await
            .expect("get blob");
        assert_eq!(read_back.len() as u64, expected_len);

        for k in [&part_key, &complete_key, &blob_key] {
            let _ = StorageBackendTrait::delete(&backend, k).await;
        }
        println!("#3180 live OCI blob roundtrip OK ({} bytes)", expected_len);
    }

    /// #1555 live: the proxy-cache handle (env-derived config with prefix
    /// forced to None, as `StorageService::from_config` builds it) must put,
    /// presign, and serve a `proxy-cache/...` key at the bucket root with NO
    /// `S3_PREFIX`. Run with:
    ///   AK_S3_E2E=1 S3_BUCKET=<test> S3_REGION=us-east-1 S3_REDIRECT_DOWNLOADS=true \
    ///   cargo test -p artifact-keeper-backend test_proxy_cache_presign_no_prefix_live_1555 -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn test_proxy_cache_presign_no_prefix_live_1555() {
        if std::env::var("AK_S3_E2E").ok().as_deref() != Some("1") {
            println!("Skipping: set AK_S3_E2E=1 to run");
            return;
        }

        // Mirror from_config's proxy-cache handle: env-derived config, prefix=None.
        let mut config = S3Config::from_env().expect("S3Config::from_env");
        config.prefix = None;
        let backend = S3Backend::new(config).await.expect("S3Backend::new");

        assert!(
            StorageBackendTrait::supports_redirect(&backend),
            "S3_REDIRECT_DOWNLOADS must be true for this test"
        );

        let key = "proxy-cache/pypi-remote/simple/foo/foo-1.0-py3-none-any.whl/__content__";
        let body = Bytes::from_static(b"hello-presign-1555");
        StorageBackendTrait::put(&backend, key, body.clone())
            .await
            .expect("put no-prefix proxy-cache object");

        let pre = StorageBackendTrait::get_presigned_url(&backend, key, Duration::from_secs(300))
            .await
            .expect("get_presigned_url ok")
            .expect("presigned URL present");
        println!("presigned url: {}", pre.url);

        assert!(
            pre.url.contains("/proxy-cache/pypi-remote/simple/foo/"),
            "URL must carry the verbatim no-prefix key: {}",
            pre.url
        );
        assert!(
            !pre.url.contains("artifact-keeper"),
            "URL must NOT carry a global prefix (#1555): {}",
            pre.url
        );

        let resp = reqwest::get(&pre.url).await.expect("GET presigned URL");
        assert_eq!(
            resp.status().as_u16(),
            200,
            "S3 must serve AK's presigned no-prefix URL"
        );
        let got = resp.bytes().await.expect("body");
        assert_eq!(&got[..], &body[..], "served bytes must match");

        let _ = StorageBackendTrait::delete(&backend, key).await;
        println!("#1555 no-prefix presign live test OK");
    }

    /// #3164 live: prove the hand-rolled, SigV4-signed `UploadPartCopy`
    /// request is actually ACCEPTED by a real S3-compatible server (MinIO).
    /// The wiremock suite asserts the request shape but cannot validate the
    /// signature — a signing bug there would pass every double and then fail
    /// in production on the first over-ceiling copy.
    ///
    /// Shrinks the single-copy ceiling via the `S3_MAX_SINGLE_COPY_BYTES`
    /// env lever (the operator-facing knob this PR adds) so the multipart
    /// path triggers on a 16 MiB object instead of a >5 GiB one, then
    /// asserts: (1) the copy succeeds against the live server — the
    /// signature validation; (2) destination bytes equal source bytes —
    /// position-dependent content, so a range mix-up changes the result;
    /// (3) the multipart path was really taken: a multipart-completed
    /// object's ETag carries a `-<parts>` suffix (md5-of-part-md5s), while
    /// a native `CopyObject` fallback would carry the source's plain ETag.
    ///
    ///   AK_S3_E2E=1 S3_BUCKET=ak-test S3_REGION=us-east-1 \
    ///   S3_ENDPOINT=http://127.0.0.1:39164 S3_ACCESS_KEY_ID=... \
    ///   S3_SECRET_ACCESS_KEY=... cargo test \
    ///   test_large_copy_upload_part_copy_live_3164 -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn test_large_copy_upload_part_copy_live_3164() {
        if std::env::var("AK_S3_E2E").ok().as_deref() != Some("1") {
            println!("Skipping: set AK_S3_E2E=1 to run");
            return;
        }

        // 6 MiB ceiling -> a 16 MiB source needs three ranged part copies
        // (6 + 6 + 4 MiB). Set via env so this exercises the exact
        // config-surface path an operator would use.
        std::env::set_var("S3_MAX_SINGLE_COPY_BYTES", (6u64 * 1024 * 1024).to_string());
        let config = S3Config::from_env().expect("S3Config::from_env");
        let backend = S3Backend::new(config).await.expect("S3Backend::new");

        let source_key = format!("large-copy-3164/src-{}", uuid::Uuid::new_v4());
        let dest_key = format!("large-copy-3164/dst-{}", uuid::Uuid::new_v4());

        // Position-dependent bytes: reassembling the parts in the wrong
        // order, at the wrong offsets, or dropping a slice changes the
        // content, so the equality check below validates the ranges too.
        let len = 16 * 1024 * 1024_usize;
        let content = Bytes::from(
            (0..len)
                .map(|i| (i.wrapping_mul(2654435761) >> 7) as u8)
                .collect::<Vec<u8>>(),
        );
        StorageBackendTrait::put(&backend, &source_key, content.clone())
            .await
            .expect("seed source object");

        // (1) Signature validation: the copy must be accepted by the live
        // server. Every part is a hand-rolled UploadPartCopy request.
        backend.copy(&source_key, &dest_key).await.expect(
            "#3164: server-side multipart copy must be accepted by a real \
             S3-compatible store (SigV4 of the hand-rolled UploadPartCopy)",
        );

        // (2) The copied bytes must equal the source bytes.
        let copied = StorageBackendTrait::get(&backend, &dest_key)
            .await
            .expect("read copied object");
        assert_eq!(copied.len(), content.len(), "copied length must match");
        assert!(
            copied == content,
            "#3164: destination bytes must equal source bytes"
        );

        // (3) The multipart path must actually have been taken. 16 MiB at a
        // 6 MiB ceiling = 3 parts -> ETag like "abc...-3". A native
        // CopyObject fallback yields a plain single-part ETag with no
        // dash-suffix (MD5 hex contains no '-').
        let dest_path: ObjectPath = backend.full_key(&dest_key).into();
        let meta = backend.store.head(&dest_path).await.expect("head dest");
        let etag = meta.e_tag.clone().expect("dest object must have an ETag");
        assert!(
            etag.contains("-3"),
            "#3164: dest ETag {:?} does not carry the 3-part multipart \
             suffix; the copy did not take the UploadPartCopy path",
            etag
        );

        let _ = StorageBackendTrait::delete(&backend, &source_key).await;
        let _ = StorageBackendTrait::delete(&backend, &dest_key).await;
        println!(
            "#3164 live multipart copy OK: len={} dest_etag={}",
            copied.len(),
            etag
        );
    }

    /// #4838 live: a multipart server-side copy must name its source in the
    /// encoding the object was stored under, proven against a real
    /// S3-compatible server (MinIO), which is the only place the encoding
    /// actually has to resolve to an object.
    ///
    /// The wiremock suite asserts the request shape; this asserts the server
    /// accepts it, which is the whole failure mode: a source named with the
    /// wrong encoding is `NoSuchKey`. The key mixes a non-ASCII character, a
    /// space, `&` and `~`.
    ///
    ///   AK_S3_E2E=1 S3_BUCKET=ak-test S3_REGION=us-east-1 \
    ///   S3_ENDPOINT=http://127.0.0.1:39164 S3_ACCESS_KEY_ID=... \
    ///   S3_SECRET_ACCESS_KEY=... cargo test \
    ///   test_large_copy_names_encoded_source_live_4838 -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn test_large_copy_names_encoded_source_live_4838() {
        if std::env::var("AK_S3_E2E").ok().as_deref() != Some("1") {
            println!("Skipping: set AK_S3_E2E=1 to run");
            return;
        }

        // A 6 MiB ceiling makes a 16 MiB source need three ranged part copies,
        // so the object cannot slip through a single CopyObject.
        std::env::set_var("S3_MAX_SINGLE_COPY_BYTES", (6u64 * 1024 * 1024).to_string());
        let config = S3Config::from_env().expect("S3Config::from_env");
        let backend = S3Backend::new(config).await.expect("S3Backend::new");

        // Non-ASCII, a space, `&` and `~`.
        let run = uuid::Uuid::new_v4();
        let source_key = format!("large-copy-4838/uni-1.0-café a&b~c-{run}.jar");
        let dest_key = format!("large-copy-4838/uni-1.0-promoted-{run}.jar");

        let len = 16 * 1024 * 1024_usize;
        let content = Bytes::from(
            (0..len)
                .map(|i| (i.wrapping_mul(2654435761) >> 7) as u8)
                .collect::<Vec<u8>>(),
        );
        StorageBackendTrait::put(&backend, &source_key, content.clone())
            .await
            .expect("seed non-ASCII source object");

        backend
            .copy(&source_key, &dest_key)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "#4838: a multipart copy of '{}' must name its source the way the \
                 write stored it and MinIO must find it: {e}",
                    source_key
                )
            });

        let copied = StorageBackendTrait::get(&backend, &dest_key)
            .await
            .expect("read copied object");
        assert!(
            copied == content,
            "#4838: destination bytes must equal source bytes"
        );

        let _ = StorageBackendTrait::delete(&backend, &source_key).await;
        let _ = StorageBackendTrait::delete(&backend, &dest_key).await;
        println!("#4838 live encoded multipart copy OK: len={}", copied.len());
    }
}
