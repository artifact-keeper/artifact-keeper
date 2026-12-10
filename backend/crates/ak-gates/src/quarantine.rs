//! The quarantine half of the download gate: the status column's type and
//! the decisions taken on it.

/// The value of `artifacts.quarantine_status` (#6824): the six values the
/// column's CHECK constraint allows, plus [`QuarantineStatus::Unknown`] for
/// anything else. A NULL column is `None` of an `Option<QuarantineStatus>`.
///
/// Decoding never fails: a value this build does not recognise (one a newer
/// node writes during a rolling upgrade, wrong case, or anything written with
/// the constraint dropped) decodes to `Unknown`, so a new status cannot turn
/// an upgrade into an outage. Every decision denies on `Unknown`: the download
/// gate refuses it ([`download_decision`], #6819).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum QuarantineStatus {
    /// Proxy content not yet scanned. Downloads.
    Unscanned,
    /// Scanned, no findings. Downloads.
    Clean,
    /// A scan failed or flagged the artifact for attention. Downloads.
    Flagged,
    /// Held: blocks until `quarantine_until`, or until released when that is
    /// NULL.
    Quarantined,
    /// Released from a hold. Downloads.
    Released,
    /// Rejected during security review. Never downloads.
    Rejected,
    /// A value this build does not recognise. Never downloads.
    Unknown,
}

impl QuarantineStatus {
    /// The values the column's CHECK constraint allows.
    pub const KNOWN: [Self; 6] = [
        Self::Unscanned,
        Self::Clean,
        Self::Flagged,
        Self::Quarantined,
        Self::Released,
        Self::Rejected,
    ];

    /// Decode a stored value. Exact match only: `CLEAN` or `''` is `Unknown`.
    pub fn parse(raw: &str) -> Self {
        match raw {
            "unscanned" => Self::Unscanned,
            "clean" => Self::Clean,
            "flagged" => Self::Flagged,
            "quarantined" => Self::Quarantined,
            "released" => Self::Released,
            "rejected" => Self::Rejected,
            _ => Self::Unknown,
        }
    }

    /// Decode a nullable column value.
    pub fn from_column(raw: Option<&str>) -> Option<Self> {
        raw.map(Self::parse)
    }

    /// The stored value. `Unknown` has none of its own: `"unknown"` is not a
    /// value the CHECK constraint accepts, so a write of it fails, and read
    /// back it decodes to `Unknown` again.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unscanned => "unscanned",
            Self::Clean => "clean",
            Self::Flagged => "flagged",
            Self::Quarantined => "quarantined",
            Self::Released => "released",
            Self::Rejected => "rejected",
            Self::Unknown => "unknown",
        }
    }
}

#[cfg(feature = "sqlx")]
impl sqlx::Type<sqlx::Postgres> for QuarantineStatus {
    fn type_info() -> sqlx::postgres::PgTypeInfo {
        <&str as sqlx::Type<sqlx::Postgres>>::type_info()
    }

    fn compatible(ty: &sqlx::postgres::PgTypeInfo) -> bool {
        <&str as sqlx::Type<sqlx::Postgres>>::compatible(ty)
    }
}

/// Decodes to [`QuarantineStatus::Unknown`] rather than an error, whatever the
/// stored text is.
#[cfg(feature = "sqlx")]
impl<'r> sqlx::Decode<'r, sqlx::Postgres> for QuarantineStatus {
    fn decode(
        value: sqlx::postgres::PgValueRef<'r>,
    ) -> std::result::Result<Self, sqlx::error::BoxDynError> {
        Ok(
            <&str as sqlx::Decode<sqlx::Postgres>>::decode(value)
                .map_or(Self::Unknown, Self::parse),
        )
    }
}

/// What the quarantine gate says about one download.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DownloadDecision {
    /// Serve the bytes.
    Allow,
    /// Held in quarantine: no expiry, or the expiry is still ahead.
    Held,
    /// Rejected during security review.
    Rejected,
    /// The status is one this build does not recognise.
    UnknownStatus,
}

impl DownloadDecision {
    /// Whether the bytes may be served.
    pub fn is_allowed(self) -> bool {
        match self {
            Self::Allow => true,
            Self::Held | Self::Rejected | Self::UnknownStatus => false,
        }
    }
}

/// Decide whether a download should be blocked based on quarantine state.
///
/// Fails closed: only NULL and the statuses that carry no hold (`released`,
/// `clean`, `unscanned`, `flagged`) download, plus a timed hold whose expiry
/// has passed. A value this build does not recognise
/// ([`QuarantineStatus::Unknown`]) blocks, so a status a newer node writes
/// during a rolling upgrade, or any value written with the column's CHECK
/// constraint dropped, cannot turn into a download (#6819). NULL is answered
/// first; the match over the status names every variant
/// (`clippy::wildcard_enum_match_arm` is denied in this crate, and it applies
/// to a match over the bare enum, not over an `Option` of it), so a variant
/// added later does not pass clippy until it is given an answer here.
///
/// `T` is the timestamp type; only its order is used. The backend passes
/// `chrono::DateTime<Utc>`, the proofs use `i64`.
pub fn download_decision<T: PartialOrd>(
    quarantine_status: Option<QuarantineStatus>,
    quarantine_until: Option<T>,
    now: T,
) -> DownloadDecision {
    // NULL: never held.
    let Some(status) = quarantine_status else {
        return DownloadDecision::Allow;
    };
    match status {
        QuarantineStatus::Quarantined => {
            // If the quarantine period has expired, allow the download.
            // The background job or next scan will transition the status,
            // but we should not block reads past the hold window.
            if let Some(until) = quarantine_until {
                if now >= until {
                    return DownloadDecision::Allow;
                }
            }
            DownloadDecision::Held
        }
        QuarantineStatus::Rejected => DownloadDecision::Rejected,
        QuarantineStatus::Released
        | QuarantineStatus::Clean
        | QuarantineStatus::Unscanned
        | QuarantineStatus::Flagged => DownloadDecision::Allow,
        QuarantineStatus::Unknown => DownloadDecision::UnknownStatus,
    }
}

/// Pure legality check for the admin quarantine-now action (#2912).
/// Only a rejection refuses: a hold landing on any other status, an
/// unrecognised one included, blocks the download, which is always safe.
pub fn admin_quarantine_allowed(current: Option<QuarantineStatus>) -> bool {
    let Some(current) = current else {
        return true;
    };
    match current {
        QuarantineStatus::Rejected => false,
        QuarantineStatus::Unscanned
        | QuarantineStatus::Clean
        | QuarantineStatus::Flagged
        | QuarantineStatus::Quarantined
        | QuarantineStatus::Released
        | QuarantineStatus::Unknown => true,
    }
}

/// The status a completed scan gives an artifact under a timed hold that no
/// scan policy refuses: findings reject it, a clean scan releases it. Without
/// a timed hold the scan writes `flagged` or `clean` instead, and both
/// download.
pub fn status_after_scan(has_findings: bool) -> QuarantineStatus {
    if has_findings {
        QuarantineStatus::Rejected
    } else {
        QuarantineStatus::Released
    }
}

/// Where an active hold came from (`artifacts.quarantine_source`, #4510).
/// Recorded next to `quarantine_status = 'quarantined'`, so the download
/// gate can answer a scan-policy hold with the policy 403 instead of the
/// quarantine 409 without matching on the free-text reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum HoldSource {
    /// The upload-time quarantine period; always timed.
    Upload,
    /// An administrator's quarantine-now, or a scan-policy verdict carried
    /// to another row of the same digest.
    Admin,
    /// A scan policy refused the artifact after a scan of this row.
    ScanPolicy,
}

impl HoldSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Admin => "admin",
            Self::ScanPolicy => "scan_policy",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "upload" => Some(Self::Upload),
            "admin" => Some(Self::Admin),
            "scan_policy" => Some(Self::ScanPolicy),
            _ => None,
        }
    }
}

/// How the download gate answers an ACTIVE `quarantined` hold (#4510).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldAnswer {
    /// 409: held pending review (upload period, administrator).
    Quarantine,
    /// 403: the repository's scan policy refuses the artifact.
    ScanPolicy,
    /// The recorded source does not settle it (no source, a source this
    /// build does not recognise, or one that contradicts the row): ask the
    /// scan policy, the same evaluation the gate's policy half runs.
    AskPolicy,
}

/// Classify an active hold by its recorded source (#4510). `source` is
/// `None` for a NULL column and for a value this build does not recognise.
///
/// An `upload` source is only trusted on a timed hold: upload holds always
/// carry an expiry, so `upload` with no expiry is a stale label. A scanner
/// write that makes a hold permanent records its own source since #5153; the
/// label is left on rows written before that, or by an older replica during a
/// rolling upgrade.
pub fn classify_hold_source(source: Option<HoldSource>, timed: bool) -> HoldAnswer {
    let Some(source) = source else {
        return HoldAnswer::AskPolicy;
    };
    match source {
        HoldSource::ScanPolicy => HoldAnswer::ScanPolicy,
        HoldSource::Admin => HoldAnswer::Quarantine,
        HoldSource::Upload => {
            if timed {
                HoldAnswer::Quarantine
            } else {
                HoldAnswer::AskPolicy
            }
        }
    }
}

/// The longest hold window, in minutes: five thousand years. A configured
/// duration beyond it is treated as this. The window can start at an old
/// release date, so the cap has to reach far past the present from there.
pub const MAX_HOLD_MINUTES: i64 = 5_000 * 365 * 24 * 60;

/// A configured hold duration in milliseconds, for adding to a timestamp.
///
/// The duration is a number an administrator typed. It is clamped to
/// five thousand years either way before the multiplication, so no value
/// overflows here or pushes a present-day timestamp out of range.
pub fn hold_window_millis(duration_minutes: i64) -> i64 {
    clamp_hold_minutes(duration_minutes) * 60_000
}

/// A configured hold duration held to five thousand years either way.
pub fn clamp_hold_minutes(duration_minutes: i64) -> i64 {
    duration_minutes.clamp(-MAX_HOLD_MINUTES, MAX_HOLD_MINUTES)
}

/// Kani proofs of the gate. Each harness names the theorem of
/// `formal/ArtifactKeeper/Quarantine/DownloadGate.lean` it replaces; the Lean
/// model proves these about a hand-written copy, the harnesses prove them
/// about the functions above.
///
/// Time is `i64` here. The gate uses nothing of a timestamp but its order, so
/// the proofs hold for any timestamp type whose `>=` is a total order
/// (`chrono::DateTime<Utc>` in the backend); that `chrono` orders instants
/// correctly is assumed, not proved.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// The statuses that carry no hold.
    fn carries_no_hold(status: QuarantineStatus) -> bool {
        matches!(
            status,
            QuarantineStatus::Released
                | QuarantineStatus::Clean
                | QuarantineStatus::Unscanned
                | QuarantineStatus::Flagged
        )
    }

    /// Lean: `rejected_never_downloads`. A rejected artifact is never
    /// downloadable, whatever the clock or the expiry column says.
    #[kani::proof]
    #[kani::unwind(1)]
    fn rejected_never_downloads() {
        let until: Option<i64> = kani::any();
        let now: i64 = kani::any();
        let decision = download_decision(Some(QuarantineStatus::Rejected), until, now);
        assert_eq!(decision, DownloadDecision::Rejected);
        assert!(!decision.is_allowed());
        kani::cover!(until.is_some_and(|t| t <= now), "expiry already passed");
        kani::cover!(until.is_none(), "no expiry");
    }

    /// Lean: `permanent_hold_never_lapses`. A hold with no expiry never
    /// lapses on its own.
    #[kani::proof]
    #[kani::unwind(1)]
    fn permanent_hold_never_lapses() {
        let now: i64 = kani::any();
        let decision = download_decision(Some(QuarantineStatus::Quarantined), None, now);
        assert_eq!(decision, DownloadDecision::Held);
        kani::cover!(now == i64::MAX, "the end of time");
    }

    /// Lean: `timed_hold_blocks_until_expiry`. A timed hold blocks for
    /// exactly its window: blocked if and only if `now < until`.
    #[kani::proof]
    #[kani::unwind(1)]
    fn timed_hold_blocks_until_expiry() {
        let until: i64 = kani::any();
        let now: i64 = kani::any();
        let decision = download_decision(Some(QuarantineStatus::Quarantined), Some(until), now);
        assert_eq!(!decision.is_allowed(), now < until);
        assert!(decision == DownloadDecision::Allow || decision == DownloadDecision::Held);
        kani::cover!(now < until, "inside the window");
        kani::cover!(now == until, "the instant of expiry");
        kani::cover!(now > until, "past the window");
    }

    /// Lean: `lapsed_hold_stays_lapsed`. Time moves a timed hold one way
    /// only: once it has lapsed it stays lapsed.
    #[kani::proof]
    #[kani::unwind(1)]
    fn lapsed_hold_stays_lapsed() {
        let until: i64 = kani::any();
        let now: i64 = kani::any();
        let later: i64 = kani::any();
        // The theorem's hypothesis: `later` is not before `now`.
        kani::assume(now <= later);
        let at_now = download_decision(Some(QuarantineStatus::Quarantined), Some(until), now);
        let at_later = download_decision(Some(QuarantineStatus::Quarantined), Some(until), later);
        if at_now.is_allowed() {
            assert!(at_later.is_allowed());
        }
        kani::cover!(
            at_now.is_allowed() && now < later,
            "lapsed, then time passes"
        );
        kani::cover!(
            !at_now.is_allowed() && at_later.is_allowed(),
            "lapses in between"
        );
    }

    /// Lean: `unrecognised_status_blocks`. A status this build does not
    /// recognise blocks, whatever the clock or the expiry column says.
    #[kani::proof]
    #[kani::unwind(1)]
    fn unrecognised_status_blocks() {
        let until: Option<i64> = kani::any();
        let now: i64 = kani::any();
        let decision = download_decision(Some(QuarantineStatus::Unknown), until, now);
        assert_eq!(decision, DownloadDecision::UnknownStatus);
        assert!(!decision.is_allowed());
        kani::cover!(until.is_some_and(|t| t <= now), "expiry already passed");
    }

    /// Lean: `downloads_only_when_cleared_or_lapsed`, strengthened to both
    /// directions. Over every status, expiry and clock: the gate allows
    /// exactly when the column is NULL, the status carries no hold, or it is
    /// a timed quarantine whose window has passed. `carries_no_hold` names
    /// the cleared set, so a variant added to `QuarantineStatus` that
    /// downloads fails here until it is added there on purpose.
    #[kani::proof]
    #[kani::unwind(1)]
    fn downloads_exactly_when_cleared_or_lapsed() {
        let status: Option<QuarantineStatus> = kani::any();
        let until: Option<i64> = kani::any();
        let now: i64 = kani::any();
        let expected = match status {
            None => true,
            Some(QuarantineStatus::Quarantined) => until.is_some_and(|t| t <= now),
            Some(s) => carries_no_hold(s),
        };
        let decision = download_decision(status, until, now);
        assert_eq!(decision.is_allowed(), expected);
        assert_eq!(decision == DownloadDecision::Allow, decision.is_allowed());
        kani::cover!(status.is_none(), "NULL column");
        kani::cover!(status.is_some_and(carries_no_hold), "no hold");
        kani::cover!(decision == DownloadDecision::Held, "held");
        kani::cover!(decision == DownloadDecision::Rejected, "rejected");
        kani::cover!(decision == DownloadDecision::UnknownStatus, "unrecognised");
        kani::cover!(
            status == Some(QuarantineStatus::Quarantined) && decision.is_allowed(),
            "lapsed hold"
        );
    }

    /// Lean: `admin_quarantine_refused_on_rejection`, strengthened to both
    /// directions: quarantine-now is refused on a rejection and on nothing
    /// else.
    #[kani::proof]
    #[kani::unwind(1)]
    fn admin_quarantine_refused_exactly_on_rejection() {
        let current: Option<QuarantineStatus> = kani::any();
        assert_eq!(
            admin_quarantine_allowed(current),
            current != Some(QuarantineStatus::Rejected)
        );
        kani::cover!(current == Some(QuarantineStatus::Rejected), "rejected");
        kani::cover!(current == Some(QuarantineStatus::Unknown), "unrecognised");
        kani::cover!(current.is_none(), "NULL column");
    }

    /// Lean: `admin_quarantine_always_blocks`. Quarantine-now never makes a
    /// blocked artifact downloadable: where it is allowed, the row it writes
    /// (`quarantined`, no expiry) blocks at every later time; where it is
    /// refused, the artifact was rejected and stays blocked.
    ///
    /// The row written is modelled, as in the Lean: that `write_hold`'s
    /// UPDATE for `HoldAction::Hold` writes exactly that row is the SQL's to
    /// keep, not something this harness sees.
    #[kani::proof]
    #[kani::unwind(1)]
    fn admin_quarantine_always_blocks() {
        let current: Option<QuarantineStatus> = kani::any();
        let until: Option<i64> = kani::any();
        let now: i64 = kani::any();
        let after = if admin_quarantine_allowed(current) {
            download_decision::<i64>(Some(QuarantineStatus::Quarantined), None, now)
        } else {
            download_decision(current, until, now)
        };
        assert!(!after.is_allowed());
        kani::cover!(
            download_decision(current, until, now).is_allowed(),
            "a downloadable artifact becomes blocked"
        );
        kani::cover!(!admin_quarantine_allowed(current), "refused");
    }

    /// Longest stored value (`quarantined`) plus one, so a known value with
    /// a trailing byte is among the inputs.
    const MAX_RAW: usize = 12;

    /// Decoding is exact and fails closed: text decodes to a known status
    /// only when it is that status's stored value byte for byte, so case
    /// variants, padding, prefixes and the empty string are all `Unknown`.
    /// Bounded: every string of up to `MAX_RAW` bytes.
    #[kani::proof]
    #[kani::unwind(14)]
    fn parse_is_exact() {
        let bytes: [u8; MAX_RAW] = kani::any();
        let len: usize = kani::any();
        // The bound of this proof: strings no longer than the buffer.
        kani::assume(len <= MAX_RAW);
        // `parse` takes `&str`; inputs that are not UTF-8 cannot reach it.
        let Ok(raw) = core::str::from_utf8(&bytes[..len]) else {
            return;
        };
        let status = QuarantineStatus::parse(raw);
        if status != QuarantineStatus::Unknown {
            assert!(status.as_str() == raw);
        }
        kani::cover!(
            status == QuarantineStatus::Quarantined,
            "longest known value"
        );
        kani::cover!(status == QuarantineStatus::Clean, "shortest known value");
        kani::cover!(
            status == QuarantineStatus::Unknown && len == 0,
            "empty string"
        );
        kani::cover!(
            status == QuarantineStatus::Unknown && len == MAX_RAW,
            "unknown, full length"
        );
    }

    /// Every known status survives a write and a read: `parse(as_str(s))`
    /// is `s`. With `parse_is_exact`, the stored values and the statuses
    /// correspond one to one.
    #[kani::proof]
    #[kani::unwind(14)]
    fn known_statuses_round_trip() {
        let status: QuarantineStatus = kani::any();
        // `Unknown` has no stored value of its own (see `as_str`).
        kani::assume(status != QuarantineStatus::Unknown);
        assert_eq!(QuarantineStatus::parse(status.as_str()), status);
        kani::cover!(status == QuarantineStatus::Rejected, "rejected");
    }

    /// A scan's verdict on a timed hold and the download gate agree: the
    /// status findings leave never downloads, whatever the clock or a stale
    /// expiry says, and the one a clean scan leaves always does. An artifact
    /// with no timed hold does not get its status from `status_after_scan`.
    #[kani::proof]
    #[kani::unwind(1)]
    fn scan_verdict_decides_the_download() {
        let has_findings: bool = kani::any();
        let until: Option<i64> = kani::any();
        let now: i64 = kani::any();
        let decision = download_decision(Some(status_after_scan(has_findings)), until, now);
        assert_eq!(decision.is_allowed(), !has_findings);
        if has_findings {
            assert_eq!(decision, DownloadDecision::Rejected);
        }
        kani::cover!(
            has_findings && until.is_some_and(|t| t <= now),
            "findings, with a hold window already past"
        );
        kani::cover!(!has_findings, "clean scan");
    }

    /// A hold answers as a scan-policy refusal only when a scan policy
    /// recorded it, and as a plain quarantine only when its source is `admin`
    /// or it is a timed upload hold. Anything else (no source, or an
    /// `upload` label on a hold with no expiry) asks the policy.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_hold_is_answered_by_its_source() {
        let source: Option<HoldSource> = kani::any();
        let timed: bool = kani::any();
        let answer = classify_hold_source(source, timed);
        assert_eq!(
            answer == HoldAnswer::ScanPolicy,
            source == Some(HoldSource::ScanPolicy)
        );
        assert_eq!(
            answer == HoldAnswer::Quarantine,
            source == Some(HoldSource::Admin) || (source == Some(HoldSource::Upload) && timed)
        );
        if source.is_none() {
            assert_eq!(answer, HoldAnswer::AskPolicy);
        }
        kani::cover!(source == Some(HoldSource::Upload) && !timed, "stale label");
        kani::cover!(answer == HoldAnswer::ScanPolicy && timed);
        kani::cover!(source.is_none());
    }

    /// No configured duration overflows: the window is within five thousand
    /// years either way for every `i64`, is exact inside that range, and
    /// keeps the sign of what was configured.
    #[kani::proof]
    #[kani::unwind(1)]
    fn no_configured_duration_overflows() {
        let minutes: i64 = kani::any();
        let millis = hold_window_millis(minutes);
        let cap = MAX_HOLD_MINUTES as i128 * 60_000;
        assert!((millis as i128) <= cap && (millis as i128) >= -cap);
        if minutes >= -MAX_HOLD_MINUTES && minutes <= MAX_HOLD_MINUTES {
            assert_eq!(millis as i128, minutes as i128 * 60_000);
        }
        assert_eq!(millis > 0, minutes > 0);
        assert_eq!(millis < 0, minutes < 0);
        kani::cover!(minutes == i64::MAX);
        kani::cover!(minutes == i64::MIN);
        kani::cover!(minutes == 60);
    }

    /// A longer configured duration never gives a shorter window. Checked
    /// here: the clamp keeps the order of any two durations, and a duration
    /// has the window of its clamped value. `no_configured_duration_overflows`
    /// shows that window is exactly 60,000 times the clamped minutes, a
    /// positive factor, which keeps the order too.
    ///
    /// Split this way because the direct form, comparing two 64-bit
    /// products, took the solver over nine minutes.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_longer_duration_is_never_a_shorter_window() {
        let a: i64 = kani::any();
        let b: i64 = kani::any();
        if a <= b {
            assert!(clamp_hold_minutes(a) <= clamp_hold_minutes(b));
        }
        let clamped = clamp_hold_minutes(a);
        assert!((-MAX_HOLD_MINUTES..=MAX_HOLD_MINUTES).contains(&clamped));
        assert_eq!(hold_window_millis(a), hold_window_millis(clamped));
        kani::cover!(a > MAX_HOLD_MINUTES, "capped above");
        kani::cover!(a < -MAX_HOLD_MINUTES, "capped below");
        kani::cover!(
            a < b && clamp_hold_minutes(a) == clamp_hold_minutes(b),
            "both capped"
        );
        kani::cover!(a < b && clamp_hold_minutes(a) < clamp_hold_minutes(b));
    }
}
