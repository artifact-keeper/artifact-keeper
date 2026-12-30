//! The age gate's decisions: whether a version held back for being too new
//! may be served, who may relax a review, and what counts as relaxing a
//! repository's policy.

/// The value of an age-gate review row's `status`. Anything that is not one
/// of the three decisions is [`ReviewStatus::Other`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum ReviewStatus {
    Pending,
    Approved,
    Rejected,
    /// Not one of the three values this build writes.
    Other,
}

impl ReviewStatus {
    /// Decode a stored value. Exact match only.
    pub fn parse(raw: &str) -> Self {
        match raw {
            "pending" => Self::Pending,
            "approved" => Self::Approved,
            "rejected" => Self::Rejected,
            _ => Self::Other,
        }
    }
}

/// How an existing review row's recorded basis identity relates to the
/// repository's current policy (mode and normalized upstream fingerprint).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum ReviewIdentityMatch {
    /// Recorded under exactly the current (mode, upstream) identity.
    Matches,
    /// Recorded under a different mode or upstream. A basis or decision from
    /// a different identity must never satisfy the current policy.
    Differs,
    /// Pre-identity row (both columns NULL, written before migration 191).
    /// Manual decisions from that era keep their effect; automatic approvals
    /// do not, because they are recomputable bookkeeping.
    Legacy,
}

/// What the gate reads of an existing review row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Review {
    pub status: ReviewStatus,
    /// Approved by the threshold machinery, not by an administrator, or a
    /// manual approval that predates the file being decided on (the caller's
    /// `approval_predates_file`). Neither is sticky: both are re-derived on
    /// every decision.
    pub is_automatic: bool,
    pub identity: ReviewIdentityMatch,
}

/// Side-effect-free outcome of evaluating a single-version age gate check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgeGateCheckAction {
    Allow,
    BlockRejected,
    AllowAndAutoApprovePending,
    AllowAlreadyApproved,
    BlockAndRequestReview,
    /// The row carries a decision the current policy must not honor (an
    /// automatic approval, or a manual approval bound to a different
    /// identity): void it back to pending under the current basis and
    /// identity, and block. For a manual approval that only predates the file
    /// the caller blocks without voiding: the approval stands for the files
    /// it was made for, and the newer file is recorded for review.
    BlockAndResetReview,
}

impl AgeGateCheckAction {
    /// Whether the version is served.
    pub fn is_allowed(self) -> bool {
        match self {
            Self::Allow | Self::AllowAndAutoApprovePending | Self::AllowAlreadyApproved => true,
            Self::BlockRejected | Self::BlockAndRequestReview | Self::BlockAndResetReview => false,
        }
    }
}

/// The age gate's state machine: maps the existing review row (if any) and
/// whether the version meets the age threshold on the current clock to the
/// action to take.
///
/// The rules, in order:
///
/// * a rejection blocks, whatever the threshold says;
/// * a version that meets the threshold on the current basis is allowed (a
///   pending row may be retired to approved on the way through; the caller
///   keeps it while it may wait on another file);
/// * below the threshold, only a manual approval whose identity matches the
///   current policy (or a pre-identity legacy manual approval) still allows;
/// * a manual approval under a different identity, or any automatic
///   approval, blocks and is voided back to pending (but see
///   [`AgeGateCheckAction::BlockAndResetReview`]);
/// * anything else blocks and records the pending review.
pub fn decide_age_gate_check(
    existing: Option<Review>,
    meets_threshold: bool,
) -> AgeGateCheckAction {
    if let Some(review) = existing {
        if review.status == ReviewStatus::Rejected {
            return AgeGateCheckAction::BlockRejected;
        }
    }
    if meets_threshold {
        if existing.is_some_and(|r| r.status == ReviewStatus::Pending) {
            return AgeGateCheckAction::AllowAndAutoApprovePending;
        }
        return AgeGateCheckAction::Allow;
    }
    let Some(review) = existing else {
        return AgeGateCheckAction::BlockAndRequestReview;
    };
    match review.status {
        ReviewStatus::Approved => {
            if !review.is_automatic && review.identity != ReviewIdentityMatch::Differs {
                AgeGateCheckAction::AllowAlreadyApproved
            } else {
                AgeGateCheckAction::BlockAndResetReview
            }
        }
        ReviewStatus::Pending | ReviewStatus::Rejected | ReviewStatus::Other => {
            AgeGateCheckAction::BlockAndRequestReview
        }
    }
}

/// Which tier of administrator is acting on the age gate (#4238).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum ActorTier {
    Instance,
    Repository,
}

impl ActorTier {
    /// The tier of a caller, from its effective instance-admin bit.
    pub fn of(is_instance_admin: bool) -> Self {
        if is_instance_admin {
            Self::Instance
        } else {
            Self::Repository
        }
    }

    /// Whether this is the instance tier.
    pub fn is_instance(self) -> bool {
        match self {
            Self::Instance => true,
            Self::Repository => false,
        }
    }
}

/// Whether an actor may approve or reopen a review (#4238). Both relax it, so
/// a repository administrator may not do either to a review an instance
/// administrator has decided. Rejecting is not asked here: it only tightens.
pub fn may_relax_review(tier: ActorTier, instance_locked: bool) -> bool {
    match tier {
        ActorTier::Instance => true,
        ActorTier::Repository => !instance_locked,
    }
}

/// Whether replacing one age-gate policy with another makes the gate less
/// strict: disabling it, lowering the minimum age, or switching the age
/// source.
///
/// A mode switch counts because neither mode dominates the other. A disabled
/// gate cannot be weakened further, so any change from one is not a
/// relaxation.
pub fn policy_is_relaxed(
    previous_enabled: bool,
    previous_min_age_days: i32,
    next_enabled: bool,
    next_min_age_days: i32,
    mode_changed: bool,
) -> bool {
    previous_enabled && (!next_enabled || next_min_age_days < previous_min_age_days || mode_changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_status_parses_exactly() {
        assert_eq!(ReviewStatus::parse("pending"), ReviewStatus::Pending);
        assert_eq!(ReviewStatus::parse("approved"), ReviewStatus::Approved);
        assert_eq!(ReviewStatus::parse("rejected"), ReviewStatus::Rejected);
        for raw in ["", "REJECTED", "rejected ", "denied"] {
            assert_eq!(ReviewStatus::parse(raw), ReviewStatus::Other, "{raw:?}");
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// A rejection blocks, whatever the age, the identity or who recorded it.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_rejection_always_blocks() {
        let mut review: Review = kani::any();
        review.status = ReviewStatus::Rejected;
        let meets_threshold: bool = kani::any();
        let action = decide_age_gate_check(Some(review), meets_threshold);
        assert_eq!(action, AgeGateCheckAction::BlockRejected);
        assert!(!action.is_allowed());
        kani::cover!(meets_threshold, "old enough, still rejected");
    }

    /// Below the threshold a version is served only on a manual approval
    /// that was not recorded under a different policy identity, in both
    /// directions.
    #[kani::proof]
    #[kani::unwind(1)]
    fn too_new_is_served_only_on_a_standing_manual_approval() {
        let existing: Option<Review> = kani::any();
        let action = decide_age_gate_check(existing, false);
        let standing = existing.is_some_and(|r| {
            r.status == ReviewStatus::Approved
                && !r.is_automatic
                && r.identity != ReviewIdentityMatch::Differs
        });
        assert_eq!(action.is_allowed(), standing);
        if standing {
            assert_eq!(action, AgeGateCheckAction::AllowAlreadyApproved);
        }
        kani::cover!(standing);
        kani::cover!(existing.is_none());
        kani::cover!(existing.is_some() && !standing);
    }

    /// An automatic approval never serves a version that is below the
    /// threshold now: it is voided.
    #[kani::proof]
    #[kani::unwind(1)]
    fn an_automatic_approval_is_never_sticky() {
        let identity: ReviewIdentityMatch = kani::any();
        let review = Review {
            status: ReviewStatus::Approved,
            is_automatic: true,
            identity,
        };
        let action = decide_age_gate_check(Some(review), false);
        assert_eq!(action, AgeGateCheckAction::BlockAndResetReview);
        kani::cover!(identity == ReviewIdentityMatch::Matches, "same identity");
    }

    /// A manual approval recorded under a different mode or upstream does
    /// not carry over to the current policy.
    #[kani::proof]
    #[kani::unwind(1)]
    fn an_approval_under_another_identity_does_not_carry_over() {
        let is_automatic: bool = kani::any();
        let review = Review {
            status: ReviewStatus::Approved,
            is_automatic,
            identity: ReviewIdentityMatch::Differs,
        };
        let action = decide_age_gate_check(Some(review), false);
        assert_eq!(action, AgeGateCheckAction::BlockAndResetReview);
        kani::cover!(!is_automatic, "manual approval");
    }

    /// The gate never rewrites a row it has no reason to: a reset is only
    /// ever of an approval, and a pending row is only retired when the
    /// version has aged past the threshold.
    #[kani::proof]
    #[kani::unwind(1)]
    fn writes_follow_from_the_row() {
        let existing: Option<Review> = kani::any();
        let meets_threshold: bool = kani::any();
        let action = decide_age_gate_check(existing, meets_threshold);
        if action == AgeGateCheckAction::BlockAndResetReview {
            assert!(existing.is_some_and(|r| r.status == ReviewStatus::Approved));
            assert!(!meets_threshold);
        }
        assert_eq!(
            action == AgeGateCheckAction::AllowAndAutoApprovePending,
            meets_threshold && existing.is_some_and(|r| r.status == ReviewStatus::Pending)
        );
        if existing.is_none() {
            assert!(
                action == AgeGateCheckAction::Allow
                    || action == AgeGateCheckAction::BlockAndRequestReview
            );
            assert_eq!(action.is_allowed(), meets_threshold);
        }
        kani::cover!(action == AgeGateCheckAction::BlockAndResetReview);
        kani::cover!(action == AgeGateCheckAction::AllowAndAutoApprovePending);
        kani::cover!(existing.is_none() && meets_threshold);
    }

    /// Ageing only ever helps: a version served while too new is still
    /// served once it meets the threshold.
    #[kani::proof]
    #[kani::unwind(1)]
    fn ageing_never_blocks_a_served_version() {
        let existing: Option<Review> = kani::any();
        let young = decide_age_gate_check(existing, false);
        let aged = decide_age_gate_check(existing, true);
        if young.is_allowed() {
            assert!(aged.is_allowed());
        }
        kani::cover!(young.is_allowed());
        kani::cover!(!young.is_allowed() && aged.is_allowed());
        kani::cover!(!aged.is_allowed());
    }

    /// Only a repository administrator acting on an instance-locked review
    /// is refused; an instance administrator never is.
    #[kani::proof]
    #[kani::unwind(1)]
    fn only_an_instance_admin_relaxes_a_locked_review() {
        let tier: ActorTier = kani::any();
        let locked: bool = kani::any();
        let allowed = may_relax_review(tier, locked);
        assert_eq!(!allowed, locked && tier == ActorTier::Repository);
        assert!(may_relax_review(ActorTier::Instance, locked));
        assert!(may_relax_review(ActorTier::of(true), locked));
        assert_eq!(may_relax_review(ActorTier::of(false), locked), !locked);
        kani::cover!(!allowed);
        kani::cover!(allowed && locked);
    }

    /// What counts as relaxing a policy, exactly, with the consequences the
    /// lock relies on: an enabled gate is relaxed by disabling it, by any
    /// lower minimum age and by any mode switch; it is never relaxed by an
    /// unchanged policy or by a higher minimum age alone.
    #[kani::proof]
    #[kani::unwind(1)]
    fn policy_relaxation_is_exact() {
        let prev_enabled: bool = kani::any();
        let prev_days: i32 = kani::any();
        let next_enabled: bool = kani::any();
        let next_days: i32 = kani::any();
        let mode_changed: bool = kani::any();
        let relaxed = policy_is_relaxed(
            prev_enabled,
            prev_days,
            next_enabled,
            next_days,
            mode_changed,
        );
        if !prev_enabled {
            assert!(!relaxed);
        }
        if prev_enabled && !next_enabled {
            assert!(relaxed);
        }
        if prev_enabled && next_days < prev_days {
            assert!(relaxed);
        }
        if prev_enabled && mode_changed {
            assert!(relaxed);
        }
        if next_enabled && next_days >= prev_days && !mode_changed {
            assert!(!relaxed);
        }
        kani::cover!(relaxed && next_enabled && !mode_changed, "lower age only");
        kani::cover!(!relaxed && prev_enabled && next_days > prev_days, "raised");
        kani::cover!(prev_days == i32::MIN && next_days == i32::MAX);
    }
}
