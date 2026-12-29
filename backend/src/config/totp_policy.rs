//! The system-wide 2FA enforcement policy value and its environment pin.
//! `services::totp_policy` applies it.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// The environment variable that pins (and break-glass overrides) the policy.
pub const TOTP_POLICY_ENV_VAR: &str = "TOTP_POLICY";

/// System-wide 2FA enforcement policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum TotpPolicy {
    /// TOTP stays strictly opt-in (historical behaviour, and the default).
    #[default]
    Disabled,
    /// Administrators must have TOTP enrolled.
    RequiredForAdmins,
    /// Every local user must have TOTP enrolled.
    RequiredForAll,
}

impl TotpPolicy {
    /// Canonical wire/storage spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            TotpPolicy::Disabled => "disabled",
            TotpPolicy::RequiredForAdmins => "required_for_admins",
            TotpPolicy::RequiredForAll => "required_for_all",
        }
    }

    /// Parse a stored/env spelling. Case- and whitespace-insensitive; returns
    /// `None` for anything unrecognized so callers can decide how to fail.
    ///
    /// Deliberately strict about *which* strings are accepted: a typo in
    /// `TOTP_POLICY` must not silently read as "required", nor silently read as
    /// "disabled" when the operator meant to enforce. Callers log and fall back.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "disabled" | "off" | "none" => Some(TotpPolicy::Disabled),
            "required_for_admins" | "admins" => Some(TotpPolicy::RequiredForAdmins),
            "required_for_all" | "all" => Some(TotpPolicy::RequiredForAll),
            _ => None,
        }
    }

    /// Whether this policy enforces anything at all.
    pub fn is_enforcing(self) -> bool {
        !matches!(self, TotpPolicy::Disabled)
    }
}
