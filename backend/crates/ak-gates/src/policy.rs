//! Instance policy decisions: guest access and API-token expiry.

/// The stored guest-access setting, as read from the settings table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum StoredValue {
    /// No row.
    Absent,
    /// A JSON boolean.
    Value(bool),
    /// A row holding anything else.
    Invalid,
}

impl StoredValue {
    pub fn as_bool(self) -> Option<bool> {
        match self {
            StoredValue::Value(b) => Some(b),
            StoredValue::Absent | StoredValue::Invalid => None,
        }
    }
}

/// Where the guest-access answer came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum GuestSource {
    Environment,
    Database,
    Default,
    Invalid,
    Unavailable,
}

/// The guest-access answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct GuestAccess {
    pub enabled: bool,
    pub source: GuestSource,
    pub stored: Option<bool>,
}

/// Whether guests are admitted: an environment pin wins, then a stored
/// boolean, then the configured default. A stored value that is not a
/// boolean refuses guests.
pub fn resolve_guest_access(
    env_pin: Option<bool>,
    stored: StoredValue,
    default_enabled: bool,
) -> GuestAccess {
    let (enabled, source) = match (env_pin, stored) {
        (Some(pinned), _) => (pinned, GuestSource::Environment),
        (None, StoredValue::Value(db)) => (db, GuestSource::Database),
        (None, StoredValue::Invalid) => (false, GuestSource::Invalid),
        (None, StoredValue::Absent) => (default_enabled, GuestSource::Default),
    };
    GuestAccess {
        enabled,
        source,
        stored: stored.as_bool(),
    }
}

/// The answer when the setting could not be read: the pin if there is one,
/// else the last answer, else refuse. The configured default is not used,
/// so a failed read never admits guests on its own.
pub fn guest_fallback_after_read_failure(
    env_pin: Option<bool>,
    previous: Option<GuestAccess>,
) -> GuestAccess {
    if env_pin.is_some() {
        return resolve_guest_access(env_pin, StoredValue::Absent, false);
    }
    previous.unwrap_or(GuestAccess {
        enabled: false,
        source: GuestSource::Unavailable,
        stored: None,
    })
}

/// The longest expiry any policy may allow, in days.
pub const ABSOLUTE_MAX_EXPIRY_DAYS: i64 = 3650;

/// The API-token expiry policy, as numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct ExpiryRule {
    pub require_expiration: bool,
    pub min_days: i64,
    pub max_days: i64,
    pub default_days: Option<i64>,
    pub apply_to_service_accounts: bool,
}

/// Why a policy is refused when it is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiryRuleError {
    MinBelowOne,
    MaxBelowMin,
    MaxAboveCeiling,
    DefaultOutOfRange(i64),
}

/// A policy is well formed when `1 <= min <= max <= 3650` and its default,
/// if any, lies in `min..=max`.
pub fn validate_expiry_rule(rule: &ExpiryRule) -> Result<(), ExpiryRuleError> {
    if rule.min_days < 1 {
        return Err(ExpiryRuleError::MinBelowOne);
    }
    if rule.max_days < rule.min_days {
        return Err(ExpiryRuleError::MaxBelowMin);
    }
    if rule.max_days > ABSOLUTE_MAX_EXPIRY_DAYS {
        return Err(ExpiryRuleError::MaxAboveCeiling);
    }
    if let Some(d) = rule.default_days {
        if d < rule.min_days || d > rule.max_days {
            return Err(ExpiryRuleError::DefaultOutOfRange(d));
        }
    }
    Ok(())
}

/// What a mint request gets under the policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiryDecision {
    /// The policy does not bind this request: it keeps what it asked for,
    /// which may be no expiry.
    Unconstrained(Option<i64>),
    /// The policy bound the request: the token expires in this many days.
    Applied(i64),
    /// No expiry asked for and the policy has no default.
    RejectedMissing,
    /// The expiry asked for is outside the permitted range.
    RejectedOutOfRange(i64),
}

/// Decide a mint request's expiry. The policy binds when it requires
/// expiration and, for a service account, when it also covers those.
pub fn expiry_decision(
    rule: &ExpiryRule,
    requested_days: Option<i64>,
    is_service_account: bool,
) -> ExpiryDecision {
    if !rule.require_expiration || (is_service_account && !rule.apply_to_service_accounts) {
        return ExpiryDecision::Unconstrained(requested_days);
    }
    match requested_days {
        None => match rule.default_days {
            Some(d) => ExpiryDecision::Applied(d),
            None => ExpiryDecision::RejectedMissing,
        },
        Some(d) if d < rule.min_days || d > rule.max_days => ExpiryDecision::RejectedOutOfRange(d),
        Some(d) => ExpiryDecision::Applied(d),
    }
}

/// Cap an expiry at the expiry of the credential it was exchanged from: the
/// earlier of the two, or `base` when the credential does not expire.
pub fn cap_expiry<T: PartialOrd>(base: T, credential: Option<T>) -> T {
    match credential {
        Some(cap) if cap < base => cap,
        _ => base,
    }
}

/// [`cap_expiry`] for a requested expiry that may be absent (`None` =
/// never): a request for no expiry gets the presenting credential's.
pub fn cap_optional_expiry<T: PartialOrd>(requested: Option<T>, presenter: Option<T>) -> Option<T> {
    match requested {
        Some(expiry) => Some(cap_expiry(expiry, presenter)),
        None => presenter,
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// A pin always wins; without one a malformed stored value refuses
    /// guests, a stored boolean is obeyed, and only a missing row falls to
    /// the default.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_malformed_setting_never_admits_guests() {
        let env_pin: Option<bool> = kani::any();
        let stored: StoredValue = kani::any();
        let default_enabled: bool = kani::any();
        let answer = resolve_guest_access(env_pin, stored, default_enabled);
        match (env_pin, stored) {
            (Some(pinned), _) => assert_eq!(answer.enabled, pinned),
            (None, StoredValue::Invalid) => assert!(!answer.enabled),
            (None, StoredValue::Value(b)) => assert_eq!(answer.enabled, b),
            (None, StoredValue::Absent) => assert_eq!(answer.enabled, default_enabled),
        }
        assert_eq!(answer.source == GuestSource::Environment, env_pin.is_some());
        assert_eq!(answer.stored, stored.as_bool());
        kani::cover!(answer.source == GuestSource::Invalid && default_enabled);
        kani::cover!(env_pin == Some(false) && stored == StoredValue::Value(true));
        kani::cover!(answer.source == GuestSource::Default && answer.enabled);
    }

    /// A failed read admits guests only through a pin or the last answer:
    /// never from nothing, and a pin of "off" always refuses.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_failed_read_never_admits_guests_on_its_own() {
        let env_pin: Option<bool> = kani::any();
        let previous: Option<GuestAccess> = kani::any();
        let answer = guest_fallback_after_read_failure(env_pin, previous);
        if answer.enabled {
            assert!(env_pin == Some(true) || previous.is_some_and(|p| p.enabled));
        }
        if env_pin == Some(false) {
            assert!(!answer.enabled);
        }
        if env_pin.is_none() && previous.is_none() {
            assert!(!answer.enabled);
            assert_eq!(answer.source, GuestSource::Unavailable);
        }
        kani::cover!(answer.enabled && env_pin.is_none());
        kani::cover!(env_pin == Some(false) && previous.is_some_and(|p| p.enabled));
        kani::cover!(answer.source == GuestSource::Unavailable);
    }

    /// Under a well-formed policy that binds the request, the policy step
    /// yields only an expiry inside `min..=max`, at most ten years, and never
    /// none. The presenting credential's expiry may then shorten the result,
    /// never lengthen it. A request the policy does not bind is left as asked.
    #[kani::proof]
    #[kani::unwind(1)]
    fn an_enforced_policy_never_mints_outside_its_range() {
        let rule: ExpiryRule = kani::any();
        let requested: Option<i64> = kani::any();
        let is_service_account: bool = kani::any();
        // Policies are validated when written and when pinned by env.
        kani::assume(validate_expiry_rule(&rule).is_ok());
        let binds =
            rule.require_expiration && (!is_service_account || rule.apply_to_service_accounts);
        match expiry_decision(&rule, requested, is_service_account) {
            ExpiryDecision::Unconstrained(days) => {
                assert!(!binds);
                assert_eq!(days, requested);
            }
            ExpiryDecision::Applied(days) => {
                assert!(binds);
                assert!(rule.min_days <= days && days <= rule.max_days);
                assert!((1..=ABSOLUTE_MAX_EXPIRY_DAYS).contains(&days));
                if let Some(asked) = requested {
                    assert_eq!(days, asked);
                }
            }
            ExpiryDecision::RejectedMissing => {
                assert!(binds && requested.is_none() && rule.default_days.is_none());
            }
            ExpiryDecision::RejectedOutOfRange(days) => {
                assert!(binds);
                assert_eq!(requested, Some(days));
                assert!(days < rule.min_days || days > rule.max_days);
            }
        }
        kani::cover!(binds && requested.is_none() && rule.default_days.is_some());
        kani::cover!(binds && requested == Some(ABSOLUTE_MAX_EXPIRY_DAYS));
        kani::cover!(is_service_account && rule.require_expiration && !binds);
    }

    /// A policy passes validation exactly when `1 <= min <= max <= 3650` and
    /// its default lies in the range.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_valid_policy_is_within_the_ceiling() {
        let rule: ExpiryRule = kani::any();
        let well_formed = 1 <= rule.min_days
            && rule.min_days <= rule.max_days
            && rule.max_days <= ABSOLUTE_MAX_EXPIRY_DAYS
            && rule
                .default_days
                .is_none_or(|d| rule.min_days <= d && d <= rule.max_days);
        assert_eq!(validate_expiry_rule(&rule).is_ok(), well_formed);
        kani::cover!(well_formed && rule.default_days.is_none());
        kani::cover!(validate_expiry_rule(&rule) == Err(ExpiryRuleError::MaxAboveCeiling));
    }

    /// The capped expiry never passes the base nor the credential's own
    /// expiry, and is one of the two.
    #[kani::proof]
    #[kani::unwind(1)]
    fn an_exchanged_token_never_outlives_its_credential() {
        let base: i64 = kani::any();
        let credential: Option<i64> = kani::any();
        let capped = cap_expiry(base, credential);
        assert!(capped <= base);
        match credential {
            Some(cap) => {
                assert!(capped <= cap);
                assert!(capped == cap || capped == base);
            }
            None => assert_eq!(capped, base),
        }
        kani::cover!(credential.is_some_and(|cap| cap < base));
        kani::cover!(credential.is_some_and(|cap| cap > base));
    }

    /// The capped expiry is no later than the one requested nor the
    /// presenter's, is one of the two, and is absent only when both are.
    #[kani::proof]
    #[kani::unwind(1)]
    fn an_optional_expiry_is_capped_at_the_presenter() {
        let requested: Option<i64> = kani::any();
        let presenter: Option<i64> = kani::any();
        let capped = cap_optional_expiry(requested, presenter);
        if let Some(p) = presenter {
            assert!(capped.is_some_and(|r| r <= p));
        }
        if let Some(q) = requested {
            assert!(capped.is_some_and(|r| r <= q));
        }
        assert_eq!(capped.is_none(), requested.is_none() && presenter.is_none());
        assert!(capped == requested || capped == presenter);
        kani::cover!(requested.is_none() && presenter.is_some());
        kani::cover!(matches!((requested, presenter), (Some(q), Some(p)) if q > p));
    }
}
