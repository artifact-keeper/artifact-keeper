//! Entity tags computed from a response body.

use sha2::{Digest, Sha256};

/// Compute a quoted ETag from the SHA-256 of the response body bytes.
///
/// The double-quoted form is what `If-None-Match` carries on the wire, so we
/// always emit the canonical form here to keep equality comparison cheap and
/// avoid a quoting layer at the comparison site.
pub fn compute_etag(body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(body);
    let hash = format!("{:x}", hasher.finalize());
    format!("\"{}\"", hash)
}
