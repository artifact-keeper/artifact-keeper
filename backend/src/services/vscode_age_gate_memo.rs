//! This process's short memo of VS Code gallery versions the age gate allowed.
//!
//! `api::handlers::vscode` reads and fills it; a review decision or policy write
//! drops a repository's entries.

/// How long an ALLOWED exact-version age-gate decision stays memoised.
///
/// Short on purpose: the memo is a fan-out collapse, not a policy cache. Every
/// write that can change an outcome — an age-gate policy update, a review
/// approve/reject/reopen — invalidates this repository's entries through
/// [`invalidate_gallery_age_gate_memo`], so the TTL only bounds staleness for
/// edits made in ANOTHER process.
const GALLERY_AGE_GATE_MEMO_TTL: std::time::Duration = std::time::Duration::from_secs(60);

/// Entry ceiling for [`gallery_age_gate_memo`]. Gallery reads are anonymous on
/// a public Remote, so the map needs a bound that does not depend on callers
/// being well behaved. Expired entries are swept on every store; hitting the
/// ceiling clears the map rather than growing it.
const GALLERY_AGE_GATE_MEMO_CAPACITY: usize = 4096;

/// `(repository, casefolded package, `version@targetPlatform`)` — the exact
/// coordinate [`enforce_gallery_age_gate`] evaluates.
pub(crate) type GalleryAgeGateMemoKey = (uuid::Uuid, String, String);

/// Process-local memo of exact-version age-gate decisions that ALLOWED a
/// delivery, mirroring the per-repo TTL cache
/// [`crate::services::quarantine_service`] keeps for its own hot-path lookup.
///
/// Only the ALLOW outcome is memoised. A withheld coordinate must keep
/// reaching the shared seam: that is what records the review request (its
/// `request_count` and `last_requested_at`) and what makes a reopened review
/// re-block on the very next pull. Caching a denial would trade a cheap
/// upstream round-trip for exactly the staleness the gate exists to prevent.
fn gallery_age_gate_memo(
) -> &'static std::sync::RwLock<std::collections::HashMap<GalleryAgeGateMemoKey, std::time::Instant>>
{
    static MEMO: std::sync::OnceLock<
        std::sync::RwLock<std::collections::HashMap<GalleryAgeGateMemoKey, std::time::Instant>>,
    > = std::sync::OnceLock::new();
    MEMO.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()))
}

/// Is this coordinate's ALLOW decision still fresh?
pub(crate) fn gallery_age_gate_memo_allows(key: &GalleryAgeGateMemoKey) -> bool {
    let Ok(memo) = gallery_age_gate_memo().read() else {
        // A poisoned lock means some writer panicked. Re-evaluating the gate is
        // always the safe answer, so read it as a miss rather than recovering.
        return false;
    };
    memo.get(key)
        .is_some_and(|stored| stored.elapsed() < GALLERY_AGE_GATE_MEMO_TTL)
}

/// Record an ALLOW decision, sweeping expired entries to bound memory. Not
/// kept when a decision was invalidated since `epoch` was noted: the ALLOW may
/// rest on the state from before it. The invalidation moves the epoch before
/// it takes this lock, so the check under the lock misses none.
pub(crate) fn gallery_age_gate_memo_allow(key: GalleryAgeGateMemoKey, epoch: u64) {
    let mut memo = match gallery_age_gate_memo().write() {
        Ok(guard) => guard,
        Err(poisoned) => {
            tracing::error!("gallery age-gate memo lock poisoned, recovering to store");
            poisoned.into_inner()
        }
    };
    if crate::services::age_gate_service::decision_epoch() != epoch {
        return;
    }
    memo.retain(|_, stored| stored.elapsed() < GALLERY_AGE_GATE_MEMO_TTL);
    if memo.len() >= GALLERY_AGE_GATE_MEMO_CAPACITY {
        memo.clear();
    }
    memo.insert(key, std::time::Instant::now());
}

/// Drop every memoised ALLOW for a repository, or for all of them when `None`
/// (the cache-invalidation listener may have missed a decision).
///
/// Called from [`crate::services::age_gate_service`] on each write that can
/// change an exact-version outcome — the policy update and every review
/// decision. The memo lives here, beside the only reader, but the writes that
/// invalidate it belong to the service, so the service owns the call.
pub(crate) fn invalidate_gallery_age_gate_memo(repository_id: Option<uuid::Uuid>) {
    let mut memo = gallery_age_gate_memo()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match repository_id {
        Some(id) => memo.retain(|(repo, _, _), _| *repo != id),
        None => memo.clear(),
    }
}
