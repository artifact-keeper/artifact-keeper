//! Application configuration loaded from environment variables.

use crate::error::{AppError, Result};
#[cfg(not(test))]
use std::env;
use std::path::Path;
/// In test builds `env` resolves to [`test_env`] — a thread-local overlay over
/// the process environment — rather than [`std::env`]. Production builds use
/// [`std::env`] unchanged. See [`test_env`] for why (#3191).
#[cfg(test)]
use test_env as env;

/// Default freshness window for the OCI virtual-resolution negative cache.
pub const DEFAULT_OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS: u64 = 5_000;

/// Default maximum entry count for the OCI virtual-resolution negative cache.
pub const DEFAULT_OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES: usize = 4096;

/// Ceiling for [`Config::oci_virtual_negative_cache_ttl_ms`], tied to the
/// proxy layer's own negative-cache window
/// ([`crate::services::cache_classifier::NEGATIVE_CACHE_TTL_SECS`], 45 s).
///
/// The proxy records a negative only for a *definitive* upstream 404. The
/// virtual resolver's cache is weaker: it records "no member resolved this
/// key", which a throttled (429) or broken (5xx) member produces too. A
/// weaker negative must not outlive the status-gated one beneath it, so the
/// operator knob is clamped to that window rather than to a free-standing
/// number.
pub const MAX_OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS: u64 =
    crate::services::cache_classifier::NEGATIVE_CACHE_TTL_SECS as u64 * 1_000;

/// Ceiling for [`Config::oci_virtual_negative_cache_max_entries`]. The cap is
/// the cache's memory bound, and the key holds caller-supplied
/// `image`/`reference` strings on a path an unauthenticated puller reaches, so
/// it stays bounded: 65 536 is 16x the default and a few tens of MiB.
pub const MAX_OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES: usize = 65_536;

// Each default must stay strictly inside its ceiling, or the clamp would
// silently change the behaviour an untouched deployment has today.
const _: () =
    assert!(DEFAULT_OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS < MAX_OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS);
const _: () = assert!(
    DEFAULT_OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES < MAX_OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES
);

/// Default freshness window for the npm virtual-member negative cache
/// (#3951).
pub const DEFAULT_NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS: u64 = 5_000;

/// Default maximum entry count for the npm virtual-member negative cache.
pub const DEFAULT_NPM_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES: usize = 4096;

/// Ceiling for [`Config::npm_virtual_negative_cache_ttl_ms`], tied to the
/// proxy layer's own negative-cache window
/// ([`crate::services::cache_classifier::NEGATIVE_CACHE_TTL_SECS`], 45 s) —
/// the same reasoning as [`MAX_OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS`]: the
/// virtual member walk's entry records "this member did not have the
/// package", which is weaker than the proxy layer's status-gated upstream
/// 404, so it must not outlive that window.
pub const MAX_NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS: u64 =
    crate::services::cache_classifier::NEGATIVE_CACHE_TTL_SECS as u64 * 1_000;

/// Ceiling for [`Config::npm_virtual_negative_cache_max_entries`]. The cap
/// is the cache's memory bound, and the key holds a caller-supplied package
/// name on a path an unauthenticated `npm install` reaches, so it stays
/// bounded: 65 536 is 16x the default and a few tens of MiB.
pub const MAX_NPM_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES: usize = 65_536;

// Each default must stay strictly inside its ceiling, or the clamp would
// silently change the behaviour an untouched deployment has today.
const _: () =
    assert!(DEFAULT_NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS < MAX_NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS);
const _: () = assert!(
    DEFAULT_NPM_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES < MAX_NPM_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES
);

#[cfg(test)]
mod test_env {
    //! Thread-local overlay over the process environment, compiled only into
    //! test builds (#3191).
    //!
    //! [`super::Config::from_env`] reads ~200 environment variables, so the
    //! tests covering it must control those variables. Historically they did
    //! that with [`std::env::set_var`], which mutates state shared by the
    //! *entire process*. Under `cargo test` the whole suite runs in **one**
    //! process across many threads, so while a config test held the sentinel
    //! `DATABASE_URL=postgresql://127.0.0.1:1/testdb` (a deliberately dead
    //! port), every DB-backed test that happened to start during that window
    //! read the sentinel and failed with `Connection refused (os error 111)`.
    //! Restoring the saved value promptly narrowed the window but could never
    //! close it: the racing reader is on another thread, and no lock held by
    //! this module can cover a reader that does not take it.
    //!
    //! The overlay closes the window instead of narrowing it. Each test thread
    //! gets its own map; [`set_var`] and [`remove_var`] write only to that map,
    //! and [`var`] consults it before falling back to [`std::env::var`]. A
    //! config test therefore sees exactly the environment it asked for, while a
    //! DB-backed test on another thread keeps seeing the real `DATABASE_URL`.
    //! No mutation is ever visible off-thread, so there is no window to lose.
    //!
    //! Note this is why the fix is *not* a connect retry: port 1 is not
    //! transiently unavailable, it is permanently wrong for the lifetime of the
    //! process. Retrying would only make the failure slower.
    //!
    //! `cargo nextest` (used by CI) runs a process per test and was never
    //! affected; this bug bites `cargo test`, which is what developers run
    //! locally.

    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::env::VarError;

    thread_local! {
        /// This thread's overrides. `Some(v)` shadows the process value with
        /// `v`; `None` masks the variable as unset even when the process
        /// defines it (so the "`DATABASE_URL` not set" error paths stay
        /// testable without unsetting it for anyone else).
        static OVERLAY: RefCell<HashMap<String, Option<String>>> =
            RefCell::new(HashMap::new());
    }

    /// Read a variable, preferring this thread's overlay, else the real
    /// process environment.
    pub fn var(key: &str) -> Result<String, VarError> {
        match OVERLAY.with(|o| o.borrow().get(key).cloned()) {
            Some(Some(value)) => Ok(value),
            Some(None) => Err(VarError::NotPresent),
            None => std::env::var(key),
        }
    }

    /// Set a variable **for the current thread only**.
    pub fn set_var(key: &str, value: impl AsRef<str>) {
        OVERLAY.with(|o| {
            o.borrow_mut()
                .insert(key.to_owned(), Some(value.as_ref().to_owned()))
        });
    }

    /// Mask a variable as unset **for the current thread only**.
    pub fn remove_var(key: &str) {
        OVERLAY.with(|o| o.borrow_mut().insert(key.to_owned(), None));
    }
}

/// Read an environment variable and parse it, falling back to a default on missing or invalid values.
/// `SMTP_TLS_CA_CERT` (path or inline PEM), falling back to the shared
/// `CUSTOM_CA_CERT_PATH`. Returns the value and the variable it came from.
fn smtp_tls_ca_cert_from_env() -> Option<(String, &'static str)> {
    let non_empty = |k: &str| env::var(k).ok().filter(|v| !v.trim().is_empty());
    non_empty("SMTP_TLS_CA_CERT")
        .map(|v| (v, "SMTP_TLS_CA_CERT"))
        .or_else(|| non_empty("CUSTOM_CA_CERT_PATH").map(|v| (v, "CUSTOM_CA_CERT_PATH")))
}

fn env_parse<T: std::str::FromStr>(key: &str, default: T) -> T {
    env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Default lifetime of a presigned download URL, in seconds.
const DEFAULT_PRESIGNED_DOWNLOAD_EXPIRY_SECS: u64 = 300;

/// Lifetime of presigned download URLs (#6633). `PRESIGNED_DOWNLOAD_EXPIRY_SECS`
/// wins; when it is unset, the deprecated `S3_PRESIGN_EXPIRY_SECS` is used, so
/// an operator who only set the older name gets the TTL they asked for.
fn presigned_download_expiry_from_env() -> u64 {
    resolve_presigned_download_expiry(
        parse_expiry_secs(env::var("PRESIGNED_DOWNLOAD_EXPIRY_SECS").ok().as_deref()),
        parse_expiry_secs(env::var("S3_PRESIGN_EXPIRY_SECS").ok().as_deref()),
    )
}

/// Parse a TTL variable; a value that is not a number of seconds counts as unset.
fn parse_expiry_secs(raw: Option<&str>) -> Option<u64> {
    raw.and_then(|v| v.parse::<u64>().ok())
}

/// Precedence for the presigned TTL, on already-parsed values (#6633).
fn resolve_presigned_download_expiry(current: Option<u64>, legacy: Option<u64>) -> u64 {
    current
        .or(legacy)
        .unwrap_or(DEFAULT_PRESIGNED_DOWNLOAD_EXPIRY_SECS)
}

/// Startup warning for the deprecated `S3_PRESIGN_EXPIRY_SECS` (#6633), or
/// `None` when it is unset. `current` is the parsed
/// `PRESIGNED_DOWNLOAD_EXPIRY_SECS`, `legacy_raw` the raw
/// `S3_PRESIGN_EXPIRY_SECS`; the verdict follows
/// [`resolve_presigned_download_expiry`] on the same parsed values.
fn s3_presign_expiry_deprecation(current: Option<u64>, legacy_raw: Option<&str>) -> Option<String> {
    let raw = legacy_raw?;
    Some(match (parse_expiry_secs(Some(raw)), current) {
        (None, _) => format!(
            "S3_PRESIGN_EXPIRY_SECS={raw} is deprecated and is not a number of seconds, \
             so it is ignored; set PRESIGNED_DOWNLOAD_EXPIRY_SECS instead (#6633)"
        ),
        (Some(_), Some(_)) => format!(
            "S3_PRESIGN_EXPIRY_SECS={raw} is deprecated and ignored because \
             PRESIGNED_DOWNLOAD_EXPIRY_SECS is set; remove it (#6633)"
        ),
        (Some(legacy), None) => format!(
            "S3_PRESIGN_EXPIRY_SECS is deprecated; rename it to \
             PRESIGNED_DOWNLOAD_EXPIRY_SECS={legacy} (#6633)"
        ),
    })
}

/// The one startup line that says whether downloads from the primary storage
/// backend are redirected, and if not, why (#6633). A redirect needs both
/// `PRESIGNED_DOWNLOADS_ENABLED=true` and a backend that signs URLs
/// (`S3_REDIRECT_DOWNLOADS=true`, `GCS_REDIRECT_DOWNLOADS=true` with a key,
/// `AZURE_REDIRECT_DOWNLOADS=true` with Shared Key auth). Returns whether the
/// line is a warning (exactly one of the two halves is on) and its text.
fn presigned_redirect_startup_message(
    presigned_enabled: bool,
    storage_backend: &str,
    backend_signs: bool,
    expiry_secs: u64,
) -> (bool, String) {
    let backend_setting = match storage_backend {
        "s3" => "S3_REDIRECT_DOWNLOADS=true",
        "gcs" => "GCS_REDIRECT_DOWNLOADS=true with a service account key",
        "azure" => "AZURE_REDIRECT_DOWNLOADS=true with Shared Key auth",
        _ => "a storage backend that signs URLs (S3, GCS or Azure)",
    };
    match (presigned_enabled, backend_signs) {
        (true, true) => {
            // S3 and GCS signers cap a URL at 7 days; log what they sign.
            const SIGNER_MAX_SECS: u64 = 7 * 24 * 60 * 60;
            let capped = matches!(storage_backend, "s3" | "gcs") && expiry_secs > SIGNER_MAX_SECS;
            let (ttl, note) = if capped {
                (SIGNER_MAX_SECS, ", capped at 7 days")
            } else {
                (expiry_secs, "")
            };
            (
                false,
                format!(
                    "Presigned download redirects on: {storage_backend} downloads redirect to \
                     URLs valid for {ttl}s (PRESIGNED_DOWNLOAD_EXPIRY_SECS{note})"
                ),
            )
        }
        (true, false) => (
            true,
            format!(
                "Presigned download redirects off: PRESIGNED_DOWNLOADS_ENABLED=true, but \
                 redirects also need {backend_setting}; downloads stream through the backend"
            ),
        ),
        (false, true) => (
            true,
            format!(
                "Presigned download redirects off: {backend_setting} is set, but redirects \
                 also need PRESIGNED_DOWNLOADS_ENABLED=true; downloads stream through the backend"
            ),
        ),
        (false, false) => (
            false,
            "Presigned download redirects off: PRESIGNED_DOWNLOADS_ENABLED is not set".to_string(),
        ),
    }
}

/// Log the effective presigned-redirect state and TTL once at startup, and
/// warn about the deprecated `S3_PRESIGN_EXPIRY_SECS` (#6633).
/// `backend_signs` is the primary storage backend's `supports_redirect()`.
pub fn log_presigned_redirect_state(config: &Config, backend_signs: bool) {
    if let Some(msg) = s3_presign_expiry_deprecation(
        parse_expiry_secs(env::var("PRESIGNED_DOWNLOAD_EXPIRY_SECS").ok().as_deref()),
        env::var("S3_PRESIGN_EXPIRY_SECS").ok().as_deref(),
    ) {
        tracing::warn!("{msg}");
    }
    let (warn, msg) = presigned_redirect_startup_message(
        config.presigned_downloads_enabled,
        &config.storage_backend,
        backend_signs,
        config.presigned_download_expiry_secs,
    );
    if warn {
        tracing::warn!("{msg}");
    } else {
        tracing::info!("{msg}");
    }
}

/// The `DATABASE_URL` value backend images up to 1.11.x baked into their
/// environment (`ENV DATABASE_URL=set-database-url-at-runtime`). The
/// Dockerfiles no longer set it (#4819); an environment copied from an older
/// container (`docker inspect`, a rendered pod spec) can still carry it, so
/// it counts as unset rather than as a connection string. Scoped to
/// `DATABASE_URL`: for any other setting it is an ordinary value.
const LEGACY_DATABASE_URL_PLACEHOLDER: &str = "set-database-url-at-runtime";

fn is_legacy_image_placeholder(name: &str, value: &str) -> bool {
    name == "DATABASE_URL" && value.trim() == LEGACY_DATABASE_URL_PLACEHOLDER
}

/// Resolve a sensitive setting from the environment (#4142).
///
/// `<NAME>` holds the value directly; `<NAME>_FILE` holds a path to a file
/// that contains the value (Docker/Kubernetes secret mounts, Vault agents,
/// etc.). The direct value wins when both are set — the same precedence as the
/// `DEPENDENCY_TRACK_API_KEY` handling (#2084) and `INITIAL_ADMIN_PASSWORD`
/// (#2803), so operators can override a mounted secret with an env var
/// without editing the mount.
///
/// File contents are trimmed of surrounding whitespace/newlines (a trailing
/// newline from `echo secret > file` is the norm). The direct value is
/// returned verbatim when it is set and non-empty after trimming (to preserve
/// existing behaviour exactly). If the direct value is set but only contains
/// whitespace, it falls through to the file form; if no file form is
/// configured, the legacy value is preserved (potentially the whitespace-only
/// string for certain call sites, or unset).
///
/// When `<NAME>_FILE` is set the file is authoritative: an unreadable or
/// empty file is an error, not a silent fall-through to "unset". An operator
/// who points at a broken mount must get a startup error naming the path
/// (never the contents) rather than a backend that quietly starts with the
/// secret missing.
///
/// Returns `Ok(None)` when neither form is set. Returns `Err(String)` when
/// `<NAME>_FILE` is set to a path that cannot be read or is empty; the string
/// message names the variable and path but never the contents.
pub fn secret_or_env(name: &str) -> std::result::Result<Option<String>, String> {
    let file_var = format!("{name}_FILE");
    let path = env::var(&file_var).ok().filter(|p| !p.trim().is_empty());
    let direct = env::var(name).ok();

    // Treat the placeholder baked into published images as unset so that
    // <NAME>_FILE can take effect (#4819).
    let is_placeholder = direct
        .as_deref()
        .is_some_and(|v| is_legacy_image_placeholder(name, v));
    let direct_usable = direct
        .as_deref()
        .is_some_and(|v| !v.trim().is_empty() && !is_placeholder);
    if direct_usable {
        return Ok(direct);
    }

    let Some(path) = path else {
        if is_placeholder {
            return Ok(None);
        }
        return Ok(direct);
    };

    let path_trimmed = path.trim();
    match std::fs::read_to_string(path_trimmed) {
        Ok(contents) => {
            let value = contents.trim().to_string();
            if value.is_empty() {
                Err(format!(
                    "{file_var} points at {path_trimmed}, but the file is empty"
                ))
            } else {
                Ok(Some(value))
            }
        }
        Err(e) => Err(format!(
            "{file_var} points at {path_trimmed}, but the file could not be read: {e}"
        )),
    }
}

/// Check whether a secret is configured via `<NAME>` or `<NAME>_FILE` (#4142)
/// without reading the file contents. This is the cheap presence form of
/// [`secret_or_env`], for call sites that only need to know *whether*
/// credentials exist (e.g. whether S3 requests will be signed). A direct
/// value counts as present even when blank, exactly like the `env::var(..)
/// .is_ok()` checks this replaces — the store builder passes a blank value
/// through unchanged, so the two stay in step. A `<NAME>_FILE` naming a file
/// that turns out to be unreadable counts as present here too; reading it is
/// the actual reader's job, and its failure is loud there.
pub fn secret_env_present(name: &str) -> bool {
    if env::var(name).is_ok() {
        return true;
    }
    env::var(format!("{name}_FILE").as_str())
        .map(|path| !path.trim().is_empty())
        .unwrap_or(false)
}

/// Default for [`Config::http_header_read_timeout_secs`] (#4665).
pub const DEFAULT_HTTP_HEADER_READ_TIMEOUT_SECS: u64 = 10;

/// Default for [`Config::http_keep_alive_timeout_secs`] (#7509): longer than
/// ingress-nginx's 60 s upstream idle timeout.
pub const DEFAULT_HTTP_KEEP_ALIVE_TIMEOUT_SECS: u64 = 75;

/// Default listen IP for the gRPC and metrics listeners (#2161): every
/// interface, which is what both listeners hard-coded before they were
/// configurable.
pub const DEFAULT_LISTENER_BIND_IP: std::net::IpAddr =
    std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);

/// Parse the listen IP for a secondary listener from env var `key` (#2161).
///
/// Unset or blank means [`DEFAULT_LISTENER_BIND_IP`]. IPv6 literals are
/// accepted bare (`::1`) or bracketed (`[::1]`), since operators copy them out
/// of `host:port` strings. Anything else is a hard startup error rather than
/// a silent fall-back to `0.0.0.0`: an operator who asked for loopback-only
/// and got every interface would be exposed without knowing it.
fn parse_bind_ip(key: &str, raw: Option<&str>) -> Result<std::net::IpAddr> {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(DEFAULT_LISTENER_BIND_IP);
    };
    let unbracketed = value
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(value);
    unbracketed.parse().map_err(|_| {
        AppError::Config(format!(
            "{key} must be an IP address such as 127.0.0.1 or ::1 (no port), got {value:?}"
        ))
    })
}

/// Clamp `BLOB_GC_MIN_AGE_SECS` (#2906) and warn when the result is shorter
/// than a slow real-world push can take. The clamp keeps a typo from either
/// deleting a blob seconds after upload (floor) or disabling blob GC in
/// practice (ceiling).
fn resolve_blob_gc_min_age_secs(raw: u64) -> u64 {
    use crate::services::storage_gc_service as gc;
    let secs = gc::clamp_min_blob_age_secs(raw);
    if secs != raw {
        tracing::warn!(
            requested = raw,
            effective = secs,
            "BLOB_GC_MIN_AGE_SECS is outside [{}, {}] seconds and was clamped",
            gc::MIN_BLOB_AGE_FLOOR_SECS,
            gc::MIN_BLOB_AGE_CEILING_SECS,
        );
    }
    if secs < gc::MIN_BLOB_AGE_RECOMMENDED_SECS {
        tracing::warn!(
            min_age_secs = secs,
            "BLOB_GC_MIN_AGE_SECS is under one hour: a push whose manifest lands \
             later than this after its blobs can lose a blob to GC; use only on \
             short-lived test deployments"
        );
    }
    secs
}

/// Parse a comma-separated environment variable into its trimmed, non-empty
/// entries. Unset or empty yields an empty list.
fn parse_comma_list_env(key: &str) -> Vec<String> {
    parse_comma_list(env::var(key).ok().as_deref())
}

/// The pure half of [`parse_comma_list_env`].
fn parse_comma_list(raw: Option<&str>) -> Vec<String> {
    raw.map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .map(str::to_string)
            .collect()
    })
    .unwrap_or_default()
}

/// Parse a comma-separated list of CIDR ranges from env var `key`.
///
/// Whitespace around each entry is trimmed and empty entries are dropped.
/// Individual entries that fail to parse are logged at warn level and skipped
/// (rather than aborting startup), so one typo never takes down the whole
/// list. An unset or empty var yields an empty list. Shared by the
/// rate-limit exemption (`RATE_LIMIT_TRUSTED_CIDRS`) and trusted-proxy
/// (`RATE_LIMIT_TRUSTED_PROXY_CIDRS`) lists so both honor the same syntax.
fn parse_cidr_list_env(key: &str) -> Vec<crate::api::middleware::rate_limit::CidrRange> {
    env::var(key)
        .ok()
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .filter_map(
                    |c| match crate::api::middleware::rate_limit::CidrRange::parse(c) {
                        Ok(cidr) => Some(cidr),
                        Err(e) => {
                            tracing::warn!("Ignoring invalid CIDR in {}: {}", key, e);
                            None
                        }
                    },
                )
                .collect()
        })
        .unwrap_or_default()
}

/// Default of [`Config::terraform_module_codeload_url`]
pub const DEFAULT_TERRAFORM_MODULE_CODELOAD_URL: &str = "https://codeload.github.com";

/// [`Config::terraform_module_codeload_url`] from its env value: unset is the
/// default, empty or `off` turns the codeload mapping off (`""`).
fn parse_codeload_url(value: Option<&str>) -> String {
    match value.map(str::trim) {
        None => DEFAULT_TERRAFORM_MODULE_CODELOAD_URL.to_string(),
        Some(v) if v.is_empty() || v.eq_ignore_ascii_case("off") => String::new(),
        Some(v) => v.to_string(),
    }
}

/// Trimmed, non-empty value of an optional repository-key setting; blank
/// means "not configured".
fn parse_optional_repo_key(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

/// Parse an opt-in boolean flag from an optional env value.
///
/// Returns `true` only for `"true"` / `"1"` (case-insensitive, trimmed);
/// every other value — including `None` (unset), empty, or garbage — is
/// `false`. Used for safety-critical opt-ins like blob GC where the
/// default MUST be off and only an explicit, recognized affirmative
/// enables it. Pure so the truth table is unit-testable without env.
pub(crate) fn parse_opt_in_flag(value: Option<&str>) -> bool {
    matches!(
        value.map(|v| v.trim().to_lowercase()).as_deref(),
        Some("true" | "1")
    )
}

/// Parse an opt-OUT boolean env flag: defaults to `true` (enabled) when
/// unset or unrecognized, and only an explicit, recognized negative
/// (`false`/`0`, case/whitespace-insensitive) turns it off. Used for
/// features that are ON by default and must stay on unless the operator
/// deliberately disables them — e.g. `RATE_LIMIT_ENABLED` (#1602). Pure so
/// the truth table is unit-testable without touching the environment.
fn parse_opt_out_flag(value: Option<&str>) -> bool {
    !matches!(
        value.map(|v| v.trim().to_lowercase()).as_deref(),
        Some("false" | "0")
    )
}

/// `DATABASE_TCP_KEEPALIVES` (#4549): on unless set to `false`, `0`, `no` or
/// `off`. Read by [`Config::from_env`] and by `artifact-keeper db-migrate`,
/// whose session holds the migration lock for as long as a migration runs.
pub(crate) fn database_tcp_keepalives_from_env() -> bool {
    !matches!(
        env::var("DATABASE_TCP_KEEPALIVES")
            .map(|v| v.trim().to_ascii_lowercase())
            .as_deref(),
        Ok("false" | "0" | "no" | "off")
    )
}

/// Parse the `TOTP_POLICY` env pin (#2805).
///
/// `None` (unset, or set to something unrecognized) means "no pin": the stored
/// `security.totp_policy` setting is used instead. An unparseable value is
/// deliberately *ignored with a warning* rather than defaulted either way — a
/// typo must neither silently disable enforcement an operator already stored in
/// the database, nor silently lock an instance down. Pure so the truth table is
/// unit-testable without touching the environment.
fn parse_totp_policy_env(value: Option<&str>) -> Option<crate::services::totp_policy::TotpPolicy> {
    let raw = value?;
    match crate::services::totp_policy::TotpPolicy::parse(raw) {
        Some(policy) => Some(policy),
        None => {
            tracing::warn!(
                value = %raw,
                "TOTP_POLICY is set but not one of disabled|required_for_admins|required_for_all; \
                 ignoring the pin and using the stored security.totp_policy setting"
            );
            None
        }
    }
}

/// Minimum reap-threshold for the stuck-scan janitor.
///
/// `STUCK_SCAN_THRESHOLD_SECS=0` would match every `running` row on every
/// tick (the SQL becomes `started_at < NOW() - interval '0'`), reaping
/// healthy in-flight scans. A 60 s floor still lets operators configure
/// very aggressive reaping for fast-scan workloads while rejecting the
/// degenerate-zero misconfiguration.
const STUCK_SCAN_THRESHOLD_FLOOR_SECS: u64 = 60;

/// Minimum tick interval for the stuck-scan janitor.
///
/// `tokio::time::interval(Duration::from_secs(0))` panics, so a zero value
/// kills the spawned scheduler task at startup with no operator-visible
/// signal beyond a tokio panic in logs. A 30 s floor is well below the
/// 600 s default and matches the cadence of the existing lifecycle
/// scheduler.
const STUCK_SCAN_INTERVAL_FLOOR_SECS: u64 = 30;

fn clamp_stuck_scan_threshold(value: u64) -> u64 {
    if value < STUCK_SCAN_THRESHOLD_FLOOR_SECS {
        tracing::warn!(
            value,
            floor = STUCK_SCAN_THRESHOLD_FLOOR_SECS,
            "STUCK_SCAN_THRESHOLD_SECS below floor; clamping to floor"
        );
        STUCK_SCAN_THRESHOLD_FLOOR_SECS
    } else {
        value
    }
}

fn clamp_stuck_scan_interval(value: u64) -> u64 {
    if value < STUCK_SCAN_INTERVAL_FLOOR_SECS {
        tracing::warn!(
            value,
            floor = STUCK_SCAN_INTERVAL_FLOOR_SECS,
            "STUCK_SCAN_CHECK_INTERVAL_SECS below floor; clamping to floor"
        );
        STUCK_SCAN_INTERVAL_FLOOR_SECS
    } else {
        value
    }
}

/// Default cap for concurrent bcrypt-bound auth operations.
///
/// bcrypt-cost-12 is CPU-bound and takes roughly 100-300 ms per verify; once
/// in-flight verifies exceed `8 * cores`, additional requests queue behind a
/// saturated blocking-thread pool and the rest of the API starves.
///
/// The floor of 32 (raised from 8 in #1437/#1442 — see CHANGELOG) keeps
/// low-core CI runners from shedding modest concurrent basic-auth load:
/// previously a 2-core CI runner capped at 8 concurrent bcrypts, so a
/// `cargo publish` job that issued 20 parallel requests would fail 12 of
/// them with 503 (counted as "5xx" by upstream stress tests). The 8x
/// multiplier keeps large machines from being capped artificially low.
///
/// Combined with the 3 s queue tolerance in
/// [`acquire_auth_permit_for_bcrypt`](crate::services::auth_service)
/// requests now *briefly wait* for a slot instead of failing instantly,
/// so a burst of 50 concurrent verifies at cap=32 settles cleanly.
fn default_auth_max_concurrency() -> usize {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    std::cmp::max(32, cores.saturating_mul(8))
}

/// Settings for the Device Authorization Grant (RFC 8628, #3461).
///
/// The grant lets a headless client (a CLI, a CI runner, a device without a
/// browser) obtain AK tokens by showing its user a short code that the user
/// approves from an already signed-in browser session. It is an
/// unauthenticated token-issuing surface and a well-known phishing lure
/// (an attacker starts a flow and persuades a victim to approve the code), so
/// it is **off by default**: operators opt in with `DEVICE_AUTH_ENABLED=true`.
/// While it is off, every device route answers 404.
///
/// All numeric settings are clamped to safe ranges when read from the
/// environment, so a typo cannot produce a code that never expires or a
/// polling interval of zero.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceAuthConfig {
    /// Master switch. Env: `DEVICE_AUTH_ENABLED` (`true`/`1`). Default off.
    pub enabled: bool,
    /// Lifetime of a device code / user code pair, in seconds. RFC 8628
    /// §3.2 `expires_in`. Env: `DEVICE_AUTH_CODE_TTL_SECS`, clamped to
    /// 60..=1800. Default 600.
    pub code_ttl_secs: u32,
    /// Minimum seconds between token polls (RFC 8628 §3.2 `interval`). Each
    /// `slow_down` adds 5 seconds for that code. Env:
    /// `DEVICE_AUTH_POLL_INTERVAL_SECS`, clamped to 1..=60. Default 5.
    pub poll_interval_secs: u32,
    /// Device-code requests allowed per client IP per
    /// `rate_limit_window_secs`. Env: `DEVICE_AUTH_CODE_REQUESTS_PER_WINDOW`,
    /// clamped to 1..=1000. Default 10.
    pub code_requests_per_window: u32,
    /// Wrong or malformed user codes one user may submit per
    /// `failed_attempt_window_secs` before verification, approval and denial
    /// are refused with 429. Env: `DEVICE_AUTH_MAX_FAILED_ATTEMPTS_PER_USER`,
    /// clamped to 1..=100. Default 5.
    pub max_failed_attempts_per_user: u32,
    /// The same budget keyed by client IP, so one host cannot multiply its
    /// guesses across many accounts. Env:
    /// `DEVICE_AUTH_MAX_FAILED_ATTEMPTS_PER_IP`, clamped to 1..=1000.
    /// Default 20.
    pub max_failed_attempts_per_ip: u32,
    /// Window for both failed-attempt budgets, in seconds. Env:
    /// `DEVICE_AUTH_FAILED_ATTEMPT_WINDOW_SECS`, clamped to 60..=86400.
    /// Default 900.
    pub failed_attempt_window_secs: u64,
}

impl Default for DeviceAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            code_ttl_secs: 600,
            poll_interval_secs: 5,
            code_requests_per_window: 10,
            max_failed_attempts_per_user: 5,
            max_failed_attempts_per_ip: 20,
            failed_attempt_window_secs: 900,
        }
    }
}

impl DeviceAuthConfig {
    fn from_env() -> Self {
        let d = Self::default();
        Self {
            enabled: matches!(env::var("DEVICE_AUTH_ENABLED").as_deref(), Ok("true" | "1")),
            code_ttl_secs: env_parse("DEVICE_AUTH_CODE_TTL_SECS", d.code_ttl_secs).clamp(60, 1800),
            poll_interval_secs: env_parse("DEVICE_AUTH_POLL_INTERVAL_SECS", d.poll_interval_secs)
                .clamp(1, 60),
            code_requests_per_window: env_parse(
                "DEVICE_AUTH_CODE_REQUESTS_PER_WINDOW",
                d.code_requests_per_window,
            )
            .clamp(1, 1000),
            max_failed_attempts_per_user: env_parse(
                "DEVICE_AUTH_MAX_FAILED_ATTEMPTS_PER_USER",
                d.max_failed_attempts_per_user,
            )
            .clamp(1, 100),
            max_failed_attempts_per_ip: env_parse(
                "DEVICE_AUTH_MAX_FAILED_ATTEMPTS_PER_IP",
                d.max_failed_attempts_per_ip,
            )
            .clamp(1, 1000),
            failed_attempt_window_secs: env_parse(
                "DEVICE_AUTH_FAILED_ATTEMPT_WINDOW_SECS",
                d.failed_attempt_window_secs,
            )
            .clamp(60, 86_400),
        }
    }
}

/// How a Remote repository's upstream fetches are bounded (#5220).
///
/// The connect and read timeouts apply to every upstream request the proxy
/// makes, streamed or buffered.
///
/// A cold buffered fetch runs on its own task, so a client that gives up does
/// not cancel it: its retry joins the fill or reads the filled cache. Nothing
/// else ends such a fill, so it carries its own bounds:
///
/// * The fetch deadline bounds the upstream fetch from the first byte sent to
///   the last byte read. The read timeout restarts on every chunk, so without
///   it an upstream that trickles bytes, or a connection that stalled after
///   its headers, holds the fill for as long as the socket stays open. A
///   fetch that hits the deadline is a transient failure, so stale-if-error
///   still applies. The trade-off: a buffered object that cannot be fetched
///   within the deadline (128 MiB at under ~220 KB/s with the 600-second
///   default) is never cached, where an unbounded fetch would eventually
///   finish. Raise it for slow upstreams with large buffered objects.
/// * The cache write and bookkeeping after the fetch get a fixed extra
///   allowance; past it the fill is abandoned, so a stalled storage or
///   database write cannot hold the single-flight slot (and the cross-replica
///   lock) forever.
/// * At most `max_detached_fills` fills run detached at once. Past that, a
///   fill runs in the request as before and ends if its client goes away, so
///   clients that open many cold paths and disconnect cannot pile up buffered
///   bodies and lock connections.
///
/// A streamed download is not bounded by the deadline, because its length is
/// not bounded either.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProxyUpstreamSettings {
    /// TCP and TLS connect timeout, in seconds. Env:
    /// `PROXY_UPSTREAM_CONNECT_TIMEOUT_SECS`, clamped to 1..=300. Default 10.
    pub connect_secs: u64,
    /// Longest wait for the response headers or for the next body chunk, in
    /// seconds. Env: `PROXY_UPSTREAM_READ_TIMEOUT_SECS`, clamped to 1..=3600.
    /// Default 60.
    pub read_secs: u64,
    /// Deadline of one buffered upstream fetch, in seconds. Env:
    /// `PROXY_UPSTREAM_FETCH_DEADLINE_SECS`, clamped to 1..=86400. Default
    /// 600.
    pub fetch_deadline_secs: u64,
    /// Most fills allowed to run detached from their request at once: buffered
    /// fills, and streamed fills whose client stopped reading after the first
    /// bytes (#5509), each within the fetch deadline plus a 60-second commit
    /// allowance (for a streamed fill, counted from when its client went
    /// away). Refusals are counted in `ak_proxy_detached_fills_total`
    /// (#5617). Env: `PROXY_UPSTREAM_MAX_DETACHED_FILLS`, clamped to
    /// 0..=1024. Default 16. Zero keeps every fill in its request.
    pub max_detached_fills: usize,
    /// Whether a fill whose client went away is still run to completion so
    /// the object is cached (#6400). `true` (the default) keeps the #5220
    /// detached buffered fills and the #5509 streaming drains. `false`
    /// cancels them: a buffered fill stays in its request and ends with it,
    /// and a streamed fill whose client stops reading stops reading upstream,
    /// unless another request on this replica is following the same stream
    /// (it is then finished, so the follower is served). Off also undoes the #5509 fix for ranged reads: a cold `GET` with a
    /// `Range` that ends before the object does no longer fills the cache, so
    /// every such request fetches from upstream again. Env:
    /// `PROXY_UPSTREAM_FINISH_FILL_ON_DISCONNECT`; only `false` or `0` turns
    /// it off.
    pub finish_fill_on_disconnect: bool,
    /// Overall deadline of one streamed upstream body, in seconds, counted
    /// from the request to the upstream (#6400). The read timeout restarts on
    /// every chunk, so without it an upstream that trickles bytes holds a
    /// client-attached stream for as long as its socket stays open. A body
    /// still streaming at the deadline is aborted, and the abort is logged
    /// and counted. The body is read as fast as its client takes it, so a slow
    /// client counts against the deadline too. Env: `PROXY_UPSTREAM_STREAM_DEADLINE_SECS`, clamped to
    /// 0..=604800. Default 0, no deadline (the behaviour before #6400).
    pub stream_deadline_secs: u64,
}

impl Default for ProxyUpstreamSettings {
    fn default() -> Self {
        Self {
            connect_secs: 10,
            read_secs: 60,
            fetch_deadline_secs: 600,
            max_detached_fills: 16,
            finish_fill_on_disconnect: true,
            stream_deadline_secs: 0,
        }
    }
}

impl ProxyUpstreamSettings {
    fn from_env() -> Self {
        let d = Self::default();
        Self {
            connect_secs: env_parse("PROXY_UPSTREAM_CONNECT_TIMEOUT_SECS", d.connect_secs)
                .clamp(1, 300),
            read_secs: env_parse("PROXY_UPSTREAM_READ_TIMEOUT_SECS", d.read_secs).clamp(1, 3600),
            fetch_deadline_secs: env_parse(
                "PROXY_UPSTREAM_FETCH_DEADLINE_SECS",
                d.fetch_deadline_secs,
            )
            .clamp(1, 86_400),
            max_detached_fills: env_parse(
                "PROXY_UPSTREAM_MAX_DETACHED_FILLS",
                d.max_detached_fills,
            )
            .clamp(0, 1024),
            finish_fill_on_disconnect: parse_opt_out_flag(
                env::var("PROXY_UPSTREAM_FINISH_FILL_ON_DISCONNECT")
                    .ok()
                    .as_deref(),
            ),
            stream_deadline_secs: env_parse(
                "PROXY_UPSTREAM_STREAM_DEADLINE_SECS",
                d.stream_deadline_secs,
            )
            .clamp(0, 604_800),
        }
    }

    /// The overall deadline of a streamed upstream body (#6400), or `None`
    /// when none is configured.
    pub fn stream_deadline(&self) -> Option<std::time::Duration> {
        (self.stream_deadline_secs > 0)
            .then(|| std::time::Duration::from_secs(self.stream_deadline_secs))
    }

    /// The connect timeout as a [`std::time::Duration`].
    pub fn connect(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.connect_secs)
    }

    /// The read timeout as a [`std::time::Duration`].
    pub fn read(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.read_secs)
    }

    /// The buffered fetch deadline as a [`std::time::Duration`].
    pub fn fetch_deadline(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.fetch_deadline_secs)
    }
}

/// Instance-wide quotas for operators who need a hard ceiling on what the
/// instance stores and serves, for example on metered object storage or
/// metered egress. Every value is optional; a quota of `0` (the default) is
/// off.
///
/// * `STORAGE_QUOTA_BYTES`: total bytes the instance may store (the
///   `total_storage_bytes` figure of `GET /api/v1/admin/stats`). At the
///   quota every write that would store more bytes is refused with `403
///   STORAGE_QUOTA_EXCEEDED`; downloads, deletes, listing, sign-in and
///   settings keep working. `STORAGE_QUOTA_WARN_PERCENT` (default 80) is the
///   warning threshold.
/// * `TRANSFER_QUOTA_BYTES`: artifact download bytes per calendar month
///   (UTC). `TRANSFER_QUOTA_GRACE_PERCENT` (default 0) extends the hard
///   limit above the quota; once usage reaches the hard limit artifact
///   downloads answer `429 TRANSFER_QUOTA_EXCEEDED` with `Retry-After` until
///   the next month starts. `TRANSFER_QUOTA_WARN_PERCENT` (default 80) is
///   the warning threshold.
/// * `QUOTA_HELP_URL`: an optional `http(s)` link added to every quota
///   refusal and shown in the web UI.
/// * `QUOTA_PRECHECK_BUDGET_MS` (default 500): how long the check before an
///   upload body is read may wait on the database before it admits the
///   request unchecked (#6316).
/// * `STORAGE_DISK_WARN_PERCENT` (default 95) and
///   `STORAGE_DISK_BLOCK_PERCENT` (default 0, off): thresholds on how full
///   the filesystem under `STORAGE_PATH` (and `AK_UPLOAD_STAGING_DIR`) is
///   (#5191). At the warning threshold the backend logs and sets
///   `ak_storage_disk_state`; at the block threshold writes are refused with
///   `403 DISK_THRESHOLD_EXCEEDED` while reads keep working. Measured every
///   `STORAGE_DISK_CHECK_INTERVAL_SECS` (default 5); see
///   [`crate::services::quota::disk`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaSettings {
    /// `STORAGE_QUOTA_BYTES`; `0` = off.
    pub storage_quota_bytes: u64,
    /// `STORAGE_QUOTA_WARN_PERCENT`, clamped to 1..=100. Default 80.
    pub storage_warn_percent: u8,
    /// `TRANSFER_QUOTA_BYTES`; `0` = off.
    pub transfer_quota_bytes: u64,
    /// `TRANSFER_QUOTA_WARN_PERCENT`, clamped to 1..=100. Default 80.
    pub transfer_warn_percent: u8,
    /// `TRANSFER_QUOTA_GRACE_PERCENT`, clamped to 0..=1000. Default 0.
    pub transfer_grace_percent: u32,
    /// `QUOTA_HELP_URL`, kept only when it is an `http://` or `https://` URL.
    pub help_url: Option<String>,
    /// `QUOTA_PRECHECK_BUDGET_MS`. Default 500.
    pub precheck_budget_ms: u64,
    /// `STORAGE_DISK_WARN_PERCENT`, 0..=100; `0` = off. Default 95.
    pub disk_warn_percent: u8,
    /// `STORAGE_DISK_BLOCK_PERCENT`, 0..=100; `0` = off. Default 0.
    pub disk_block_percent: u8,
    /// `STORAGE_DISK_CHECK_INTERVAL_SECS`, at least 1. Default 5.
    pub disk_check_interval_secs: u64,
}

impl Default for QuotaSettings {
    fn default() -> Self {
        Self {
            storage_quota_bytes: 0,
            storage_warn_percent: 80,
            transfer_quota_bytes: 0,
            transfer_warn_percent: 80,
            transfer_grace_percent: 0,
            help_url: None,
            precheck_budget_ms: 500,
            disk_warn_percent: 95,
            disk_block_percent: 0,
            disk_check_interval_secs: 5,
        }
    }
}

impl QuotaSettings {
    fn from_env() -> Self {
        let d = Self::default();
        Self {
            storage_quota_bytes: env_parse("STORAGE_QUOTA_BYTES", d.storage_quota_bytes),
            storage_warn_percent: env_parse("STORAGE_QUOTA_WARN_PERCENT", d.storage_warn_percent)
                .clamp(1, 100),
            transfer_quota_bytes: env_parse("TRANSFER_QUOTA_BYTES", d.transfer_quota_bytes),
            transfer_warn_percent: env_parse(
                "TRANSFER_QUOTA_WARN_PERCENT",
                d.transfer_warn_percent,
            )
            .clamp(1, 100),
            transfer_grace_percent: env_parse(
                "TRANSFER_QUOTA_GRACE_PERCENT",
                d.transfer_grace_percent,
            )
            .min(1000),
            help_url: Self::parse_help_url(env::var("QUOTA_HELP_URL").ok().as_deref()),
            precheck_budget_ms: env_parse("QUOTA_PRECHECK_BUDGET_MS", d.precheck_budget_ms),
            disk_warn_percent: env_parse("STORAGE_DISK_WARN_PERCENT", d.disk_warn_percent).min(100),
            disk_block_percent: env_parse("STORAGE_DISK_BLOCK_PERCENT", d.disk_block_percent)
                .min(100),
            disk_check_interval_secs: env_parse(
                "STORAGE_DISK_CHECK_INTERVAL_SECS",
                d.disk_check_interval_secs,
            )
            .max(1),
        }
    }

    /// `QUOTA_HELP_URL` when it is a non-empty `http(s)` URL, else `None`.
    pub(crate) fn parse_help_url(raw: Option<&str>) -> Option<String> {
        let value = raw?.trim();
        if value.is_empty() {
            return None;
        }
        match url::Url::parse(value) {
            Ok(url) if matches!(url.scheme(), "http" | "https") => Some(value.to_string()),
            _ => {
                tracing::warn!("QUOTA_HELP_URL is not an http(s) URL; ignoring it");
                None
            }
        }
    }
}

/// Which upstream requests write an `UPSTREAM_FETCHED` audit row (#5286).
/// Env `AUDIT_UPSTREAM_FETCHES`: `off` (the default), `errors` (failed
/// requests only: `not_found`, `error`, `timeout`) or `all` (every request,
/// what an air-gapped deployment sets to inventory its seed window). An
/// unrecognised value falls back to `off`, like the other knobs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UpstreamFetchAuditMode {
    #[default]
    Off,
    Errors,
    All,
}

impl std::str::FromStr for UpstreamFetchAuditMode {
    type Err = ();

    fn from_str(value: &str) -> std::result::Result<Self, ()> {
        match value.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "errors" => Ok(Self::Errors),
            "all" => Ok(Self::All),
            _ => Err(()),
        }
    }
}

/// Application configuration
#[derive(Clone)]
pub struct Config {
    /// Database connection URL
    pub database_url: String,

    /// Server bind address (host:port)
    pub bind_address: String,

    /// Log level
    pub log_level: String,

    /// Deployment environment name (e.g. "development", "staging", "production")
    pub environment: String,

    /// Storage backend: one of `filesystem`, `s3`, `gcs`, or `azure`.
    /// Validated at startup by [`Config::validate_storage_backend`]; an
    /// unrecognized value is rejected rather than silently defaulted.
    pub storage_backend: String,

    /// Filesystem storage path (when storage_backend = "filesystem")
    pub storage_path: String,

    /// S3 bucket name (when storage_backend = "s3")
    pub s3_bucket: Option<String>,

    /// Dedicated S3 bucket for backup archives (`BACKUP_S3_BUCKET`).
    ///
    /// When set (and `storage_backend = "s3"`) the backup subsystem reads and
    /// writes backup archives to this bucket instead of the primary
    /// `s3_bucket`, so operators can apply a different lifecycle/retention
    /// policy to backups. When unset, backups continue to live in the primary
    /// storage bucket, so existing deployments are unaffected.
    pub backup_s3_bucket: Option<String>,

    /// GCS bucket name (when storage_backend = "gcs")
    pub gcs_bucket: Option<String>,

    /// S3 region
    pub s3_region: Option<String>,

    /// S3 endpoint URL (for MinIO or other S3-compatible services)
    pub s3_endpoint: Option<String>,

    /// JWT secret key for signing tokens
    pub jwt_secret: String,

    /// Validity window, in seconds, stamped onto every OpenPGP repository
    /// metadata signature as a `SignatureExpirationTime` subpacket (#1327).
    ///
    /// Defaults to 7 days, matching the cadence official Debian archives
    /// re-sign at. Set to `0` to emit no expiration subpacket at all
    /// (pre-1.8.0 behaviour). Values are clamped into
    /// `[MIN_SIGNATURE_EXPIRY_SECONDS, MAX_SIGNATURE_EXPIRY_SECONDS]` by
    /// [`crate::services::signing_service::signature_expiry_duration`].
    pub signature_expiry_seconds: u64,

    /// Rotation overlap window, in seconds (`SIGNING_KEY_ROTATION_OVERLAP_SECS`,
    /// #1329). For this long after a signing key is rotated, Debian/RPM
    /// metadata is signed by both the old and the new key and the public-key
    /// endpoints serve both, so clients that still trust only the old key keep
    /// verifying. Defaults to 14 days; `0` retires the old key immediately.
    pub signing_key_rotation_overlap_secs: u64,

    /// Replace legacy signing keys that are bound to Debian/RPM metadata
    /// signing but cannot produce OpenPGP signatures with fresh
    /// `key_type='gpg'` keys at startup (`SIGNING_AUTO_MIGRATE_LEGACY_KEYS`,
    /// #1331). Off by default: the startup scan then only WARNs.
    pub signing_auto_migrate_legacy_keys: bool,

    /// JWT token expiration in seconds (legacy, use jwt_access_token_expiry_minutes)
    pub jwt_expiration_secs: u64,

    /// JWT access token expiry in minutes
    pub jwt_access_token_expiry_minutes: i64,

    /// JWT refresh token expiry in days
    pub jwt_refresh_token_expiry_days: i64,

    /// OIDC issuer URL (optional)
    pub oidc_issuer: Option<String>,

    /// OIDC client ID (optional)
    pub oidc_client_id: Option<String>,

    /// OIDC client secret (optional)
    pub oidc_client_secret: Option<String>,

    /// LDAP server URL (optional)
    pub ldap_url: Option<String>,

    /// LDAP base DN (optional)
    pub ldap_base_dn: Option<String>,

    /// Legacy trivy server URL for filesystem / incus (rootfs) scanning
    /// (optional). Only consulted when `trivy_adapter_url` is UNSET: it makes
    /// `TrivyFsScanner` / `IncusScanner` spawn a bundled local `trivy` CLI
    /// (`--server <url>` then standalone), which requires the binary in the
    /// image. Deployments on the hardened CLI-free image should set
    /// `trivy_adapter_url` instead (#2363). NOT used for container image
    /// scanning.
    pub trivy_url: Option<String>,

    /// Scanner-adapter URL (optional), e.g. `http://trivy:8090` for the
    /// in-repo `docker/scanner-adapter`. When set it drives BOTH scan
    /// families over HTTP with no in-image trivy binary (#2059):
    /// * container *image* scans via the Harbor Pluggable Scanner API —
    ///   `ImageScanner`, fail-closed on any adapter error (#2088);
    /// * filesystem / incus scans via the adapter's filesystem endpoint
    ///   (#2363, adapter >= 1.2.0) — workspace prep stays local, the tarred
    ///   workspace is uploaded, and an unavailable adapter degrades those
    ///   scans to `not_applicable` (#2324) while grype still covers the
    ///   artifacts. Takes precedence over `trivy_url` for the fs/incus
    ///   scanners. The tarred-workspace upload budget is tunable via
    ///   `MAX_FS_SCAN_UPLOAD_BYTES` (default 64 GiB).
    pub trivy_adapter_url: Option<String>,

    /// Whether to register the Incus/LXC image scanner.
    ///
    /// Env var: `INCUS_SCANNER_ENABLED` (opt-out). Default: `true` (enabled).
    /// Set to `false` or `0` when the deployment does not accept Incus images;
    /// the scanner is then never constructed or consulted.
    pub incus_scanner_enabled: bool,

    /// Whether the Trivy filesystem scan ignores the dependencies a JAR's
    /// embedded build POM (`META-INF/maven/<g>/<a>/pom.xml`) only declares
    /// (#6233), as grype has since #5340.
    ///
    /// Env var: `TRIVY_IGNORE_EMBEDDED_POM_DECLARATIONS` (opt-in). Default:
    /// `false`, unchanged behaviour: Trivy grades every embedded build POM's
    /// declarations. `true` or `1` drops a build POM with a `pom.properties`
    /// beside it from the Trivy workspace, unless the archive bundles nested
    /// libraries, which removes false positives such as #6233's. Known gap
    /// when enabled: any shaded library whose own `META-INF/maven/**` was not
    /// carried into the jar is then flagged by neither engine (maven-shade
    /// embeds the original build POM, e.g. jackson-core's shaded
    /// fastdoubleparser).
    pub trivy_ignore_embedded_pom_declarations: bool,

    /// Lifetime, in seconds, of the short-lived per-repository pull token the
    /// scanner mints for private-image scans (#2093). Env
    /// `SCAN_TOKEN_TTL_SECONDS`, default 300. Kept intentionally short: the
    /// token only has to live long enough for the adapter / grype to complete
    /// the OCI pull, and a shorter window bounds the blast radius if one leaks
    /// (it is also single-repo-scoped via the `scan_pull_repo` claim).
    pub scan_token_ttl_seconds: u64,

    /// OpenSCAP wrapper URL for compliance scanning (optional)
    pub openscap_url: Option<String>,

    /// OpenSCAP XCCDF profile to evaluate (`OPENSCAP_PROFILE`). Default: CIS
    /// Level 1 - Server
    /// ([`crate::services::openscap_scanner::DEFAULT_OPENSCAP_PROFILE`]), which
    /// every shipped datastream defines. The old default,
    /// `content_profile_standard`, is in none of them (#6000). A profile no
    /// shipped datastream defines fails the scan with the list of profiles
    /// that exist; it is never silently replaced.
    pub openscap_profile: String,

    /// OpenSearch URL for search indexing (optional)
    pub opensearch_url: Option<String>,

    /// OpenSearch username for authentication (optional)
    pub opensearch_username: Option<String>,

    /// OpenSearch password for authentication (optional)
    pub opensearch_password: Option<String>,

    /// Allow invalid TLS certificates when connecting to OpenSearch (default: false)
    pub opensearch_allow_invalid_certs: bool,

    /// Prefix prepended to both OpenSearch index names (`artifacts`,
    /// `repositories`). Empty by default, which preserves the historical
    /// unprefixed names. Set this when more than one Artifact Keeper instance
    /// shares an OpenSearch cluster, so the instances do not read and write
    /// each other's documents (#3669). Env var: `OPENSEARCH_INDEX_PREFIX`.
    pub opensearch_index_prefix: String,

    /// Path for scan workspace shared with Trivy
    pub scan_workspace_path: String,

    /// Demo mode: blocks all write operations (POST/PUT/DELETE/PATCH) except auth
    pub demo_mode: bool,

    /// When true (default), unauthenticated requests are allowed to reach
    /// public repositories and other endpoints that explicitly opt in to
    /// optional auth. When false, every request that hits a route protected
    /// by `optional_auth_middleware` or `repo_visibility_middleware` must
    /// resolve a valid `AuthExtension`, otherwise the `guest_access_guard`
    /// returns 401. A small allowlist (login, refresh, setup status,
    /// /api/v1/system/config, health probes) is always permitted so users can
    /// authenticate and probes can run. The OCI Distribution *content* surface
    /// is NOT on it (#3854): `/v2` is gated like any other content-serving
    /// endpoint, and an anonymous `docker pull` of a `public` repository is
    /// refused while this is `false`. `/v2/token` is allowlisted as a
    /// credential-obtaining endpoint, and refuses to mint the anonymous pull
    /// token itself while this is `false`.
    pub guest_access_enabled: bool,

    /// True when `AK_GUEST_ACCESS_ENABLED` was set explicitly to `true`, `1`,
    /// `false` or `0` (#867). The env value then pins the effective setting
    /// and the runtime `security.guest_access_enabled` row in
    /// `system_settings` has no effect (break-glass, like `TOTP_POLICY`).
    /// Otherwise `guest_access_enabled` is only the default the stored row
    /// overrides; see `services::guest_access_policy`.
    pub guest_access_env_pinned: bool,

    /// When true, the unauthenticated `/health` (and `/healthz`) response
    /// includes operator-only detail: the exact git commit SHA (`commit`),
    /// the prerelease/`dirty` flag, and live connection-pool internals
    /// (`db_pool`: max/idle/active/size). These fields let an anonymous caller
    /// fingerprint the precise build and observe live pool pressure, so they
    /// default to OFF (#2226): the public probe stays minimal
    /// (status/version/checks), and the detail is surfaced only where an
    /// operator explicitly opts in via `EXPOSE_DETAILED_HEALTH=true`. Admins
    /// still get pool detail from the authenticated `/metrics` /memory-stats
    /// endpoints regardless of this flag.
    pub expose_detailed_health: bool,

    /// When true, `/readyz` answers 503 while OpenSearch is unhealthy (or not
    /// configured), naming it under `failing`. Default false: ready means
    /// "can serve artifacts" (database + migrations), and search status is
    /// only reported under `dependencies` (#4610). Set it where search is part
    /// of what a replica must provide before it takes traffic.
    pub readyz_require_search: bool,

    /// Optional operator-supplied instruction for retrieving the generated
    /// initial admin password, shown on the first-time-setup login screen. The
    /// default screen text assumes a Docker Compose deployment
    /// (`docker exec ... cat .../admin.password`), which is wrong for
    /// Kubernetes and packaged installs. When set, the web UI renders this
    /// string in place of the default instruction; when unset (the default),
    /// the existing built-in text is shown unchanged. Env `SETUP_PASSWORD_HINT`.
    pub setup_password_hint: Option<String>,

    /// When true, the gRPC server registers the tonic server-reflection
    /// service, which lets clients enumerate the full service catalog, every
    /// RPC method, and message schemas without authentication. Reflection is
    /// convenient for `grpcurl` exploration and the SBOM e2e tooling, but in
    /// production it hands an anonymous network peer a complete map of the API
    /// surface, so it defaults to OFF (#2226). Enable it in dev/CI via
    /// `GRPC_REFLECTION_ENABLED=true`. Data-plane RPCs remain protected by the
    /// JWT auth interceptor irrespective of this flag.
    pub grpc_reflection_enabled: bool,

    /// When true, the HTTP server mounts the Swagger UI (`/swagger-ui`) and
    /// the generated OpenAPI document (`/api/v1/openapi.json`). Both are
    /// unauthenticated and together publish the complete API surface map, so
    /// like gRPC reflection above they default to OFF and are mounted only on
    /// an explicit `ENABLE_SWAGGER=true` opt-in (#3489). The previous gate
    /// keyed off `ENVIRONMENT`, whose default is `development`, so every
    /// deployment that had not set `ENVIRONMENT=production` served them to
    /// anonymous callers.
    pub swagger_enabled: bool,
    /// Master gate for the WASM plugin runtime. This defaults to enabled for
    /// upstream compatibility; only an explicit `false`/`0` prevents runtime
    /// construction, startup loading, and plugin route registration.
    pub plugins_enabled: bool,

    /// Repository key of the hosted Terraform/OpenTofu repository that answers
    /// host-level service discovery (`GET /.well-known/terraform.json`).
    /// Terraform and OpenTofu discover a registry per *host*, so an address
    /// like `registry.example.com/ns/type` can only resolve to a repository
    /// when the host itself names one. Unset (the default) leaves that route
    /// answering 404, which is the behaviour before it existed; per-repository
    /// discovery under `/terraform/{repo}/.well-known/terraform.json` is
    /// unaffected either way. Env: `TERRAFORM_DEFAULT_REPO`.
    pub terraform_default_repo: Option<String>,

    /// Base URL a Terraform Remote fetches a GitHub-hosted module source from
    /// (#7310): an upstream location `git::https://github.com/<o>/<r>?ref=<ref>`
    /// is served from `<base>/<o>/<r>/tar.gz/<ref>` through the proxy cache, so
    /// `terraform init` keeps working when the registry or GitHub is down.
    /// Env `TERRAFORM_MODULE_CODELOAD_URL`, default
    /// `https://codeload.github.com`. Empty here (env set to an empty value or
    /// `off`) turns it off: GitHub sources are handed to the client.
    pub terraform_module_codeload_url: String,

    /// When true (the default), a WASM plugin may only be installed (via ZIP,
    /// Git, or reload) if it ships a detached Ed25519 signature
    /// (`plugin.wasm.sig`) over its raw WASM bytes that verifies against the
    /// operator-provisioned trusted public key (`plugins_trusted_pubkey`).
    /// This is a fail-closed supply-chain control: with signing required but no
    /// trusted key configured, every install is rejected. Set
    /// `PLUGINS_REQUIRE_SIGNED=false`/`0` to opt out for trusted/first-party
    /// or dev environments. Already-installed plugins loaded at startup are
    /// unaffected — only the install/reload ingress paths are gated.
    pub plugins_require_signed: bool,

    /// When true, a WASM plugin must also ship a release signature
    /// (`plugin.release.sig`), which covers `plugin.toml` together with the
    /// module; `plugin.wasm.sig`, which covers the module alone, is then not
    /// accepted. Off by default so plugins signed before release signatures
    /// existed keep installing and reloading. Has no effect when
    /// `plugins_require_signed` is false. Env:
    /// `PLUGINS_REQUIRE_SIGNED_MANIFEST`.
    pub plugins_require_signed_manifest: bool,

    /// Base64-encoded Ed25519 public key (32 raw bytes) used to verify plugin
    /// signatures. `None` when unset. Never exposed in API responses or logs.
    pub plugins_trusted_pubkey: Option<String>,

    /// Require CEP-27 conda attestations to *cryptographically verify* before
    /// they are accepted and stored (#4048).
    ///
    /// The pre-#4048 endpoint only checked the in-toto Statement's shape, which
    /// an attacker with write access to the channel could always satisfy — they
    /// control the package and therefore the digest that was supposedly binding
    /// the attestation to it. With this on, the upload must be a Sigstore
    /// bundle whose signature, Fulcio chain, Rekor inclusion proof and SET,
    /// certificate identity and OIDC issuer all verify.
    ///
    /// Fail-closed by default. Set `CONDA_ATTESTATION_REQUIRE_VERIFIED=false`/
    /// `0` to accept unverified attestations in a trusted/dev environment.
    pub conda_attestation_require_verified: bool,

    /// OIDC issuers a keyless CEP-27 bundle's certificate may name
    /// (`CONDA_ATTESTATION_ISSUERS`, comma list). Empty means the default,
    /// the GitHub Actions issuer.
    pub conda_attestation_issuers: Vec<String>,

    /// Certificate identity (SAN) patterns a keyless CEP-27 bundle must match
    /// (`CONDA_ATTESTATION_IDENTITIES`, comma list, `*` wildcard). Empty
    /// means any identity the issuer vouches for.
    pub conda_attestation_identities: Vec<String>,

    /// Public keys for key-based CEP-27 bundles
    /// (`CONDA_ATTESTATION_PUBLIC_KEYS`, comma list of PEM file paths or
    /// inline PEMs, each optionally `name=`-prefixed). See
    /// `services::curation::attestation_verify::policy`.
    pub conda_attestation_public_keys: Vec<String>,

    /// Peer instance name for mesh identification
    pub peer_instance_name: String,

    /// Public endpoint URL where this instance can be reached by peers
    pub peer_public_endpoint: String,

    /// API key for authenticating peer-to-peer requests
    pub peer_api_key: String,

    /// Dependency-Track API URL for vulnerability management (optional)
    pub dependency_track_url: Option<String>,

    /// Whether the Dependency-Track integration is enabled.
    ///
    /// This is the single source of truth for "is DT wired up?".
    /// Controlled by the `DEPENDENCY_TRACK_ENABLED` env var. When `false`
    /// (the default), no part of the backend will contact Dependency-Track:
    /// the service is not initialized, the periodic health monitor skips
    /// its probe, and the `/api/v1/system/config` endpoint reports it as
    /// disabled so the frontend can render a consistent "disabled" state
    /// instead of mixing "disabled" with "unavailable" messages
    /// (issues #1395 and #1480).
    pub dependency_track_enabled: bool,

    /// OpenTelemetry OTLP endpoint (optional, enables OTel when set).
    pub otel_exporter_otlp_endpoint: Option<String>,

    /// OpenTelemetry service name (default: "artifact-keeper").
    pub otel_service_name: String,

    /// Days a soft-deleted artifact stays in the trash, restorable through
    /// `POST /api/v1/admin/trash/{id}/restore`, before storage GC may reclaim
    /// its row and object (#2072). Env `GC_TRASH_RETENTION_DAYS`, default `0`:
    /// reclaimable on the next GC pass, exactly the behaviour before this
    /// setting existed, so an upgrade never silently stops reclaiming storage.
    /// Clamped to [0, 3650].
    pub gc_trash_retention_days: u32,

    /// Cron expression (6-field) for storage garbage collection (default: hourly).
    pub gc_schedule: String,

    /// Cron expression (6-field) for the deduplicated storage-stats refresher
    /// (#2056; default: every 4 hours). The refresher recomputes the
    /// materialized `repository_storage_stats` / `instance_storage_stats` so
    /// the storage API reads are O(1). It also runs right after each GC pass.
    pub storage_stats_schedule: String,

    /// Whether scheduled blob garbage collection is allowed to actually
    /// delete blobs (#1408). Defaults to `false`: blob deletion is the
    /// dangerous part of GC, so the scheduled pass runs in DRY-RUN mode
    /// (logs what it would reclaim, deletes nothing) unless an operator
    /// explicitly opts in with `BLOB_GC_ENABLED=true`. Even when enabled,
    /// the pass is still gated behind the `manifest_blob_refs` readiness
    /// check, so it never deletes while ref coverage is incomplete.
    pub blob_gc_enabled: bool,

    /// Whether the orphaned row-less Maven flat-object sweep is allowed to
    /// actually delete objects (#3431). Defaults to `false`, mirroring
    /// [`Self::blob_gc_enabled`]: the sweep's whole subject matter is objects
    /// the *catalog cannot see*, and on an instance migrated from another
    /// registry that absence is the EXPECTED state of legitimate legacy data —
    /// it is why the attribution table exists at all. Catalog absence alone is
    /// therefore not proof of garbage, so the sweep must not delete until an
    /// operator opts in with `MAVEN_FLAT_GC_ENABLED=true`. Unset, the sweep
    /// still runs and REPORTS what it would reclaim
    /// (`StorageGcResult::maven_flat_objects_gated`) but deletes nothing.
    /// Bias to leaking storage over losing data.
    pub maven_flat_gc_enabled: bool,

    /// Sweep-grace window (seconds) for the two-phase mark-and-sweep blob GC
    /// (#1660). A blob is first *marked* (`pending_delete_at`) in one pass and
    /// only physically *swept* (storage + row delete) in a later pass once it
    /// has stayed marked for at least this long AND is still orphan. The
    /// window gives a concurrent re-push time to resurrect a re-adopted blob
    /// (clear the marker under the push-path row lock) before its bytes are
    /// deleted, so no live blob is ever swept. Defaults to 3600 (1 hour); set
    /// `BLOB_GC_SWEEP_GRACE_SECS` to tune. `0` sweeps a marked blob on the
    /// next pass with no extra delay.
    pub blob_gc_sweep_grace_secs: u64,

    /// Minimum age (seconds) before an unreferenced OCI blob, or an OCI object
    /// recorded as a GC candidate by a repository delete, may be reclaimed
    /// (#2906). Shields an in-flight push whose blobs land before the manifest
    /// that references them. Env `BLOB_GC_MIN_AGE_SECS`, default 86400 (24
    /// hours, `storage_gc_service::MIN_BLOB_AGE_SECS`), clamped to
    /// [60 s, 7 days]; a value under one hour is logged as a warning at
    /// startup. Lowering it is for short-lived test deployments that need to
    /// observe blob mark-and-sweep end to end.
    pub blob_gc_min_age_secs: u64,

    /// How often (in seconds) the lifecycle scheduler checks for due policies.
    pub lifecycle_check_interval_secs: u64,

    /// Threshold (in seconds) before a `scan_results` row stuck in
    /// `status='running'` is considered orphaned by the janitor and
    /// transitioned to `failed`. Default 1800 (30 minutes); raise this above
    /// the slowest expected scan (issue #1015).
    pub stuck_scan_threshold_secs: u64,

    /// How often (in seconds) the stuck-scan janitor sweeps for orphaned
    /// `running` rows. Default 600 (10 minutes).
    pub stuck_scan_check_interval_secs: u64,

    /// Maximum rows the stuck-scan janitor reaps per tick.
    ///
    /// Operators with a large post-outage backlog can tune this up so the
    /// queue drains faster; environments with a small workload can tune
    /// it down so a single tick costs less. Clamped to `[1, 10_000]` at
    /// startup (see [`crate::services::scan_result_service::clamp_stuck_scan_reap_limit`]).
    /// Env var: `STUCK_SCAN_REAP_LIMIT`. Default: 1000. PR #1212 audit M1.
    pub stuck_scan_reap_limit: i64,

    /// Run proxy file scans and `POST /security/scan` from the durable Postgres
    /// queue rather than in this process (#5231's in-flight table and a spawned task).
    /// Env var: `SCAN_QUEUE_ENABLED`. Default: false.
    pub scan_queue_enabled: bool,

    /// Whether this instance drains the durable queue when it is enabled. A fleet
    /// sets it `false` on the API pods and runs a worker Deployment of the same image.
    /// Env var: `SCAN_WORKER_ENABLED`. Default: true.
    pub scan_worker_enabled: bool,

    /// Scan jobs this instance runs concurrently. `None` is 4, or
    /// `MAX_CONCURRENT_SCAN_EXTRACTIONS` if that is lower. Raise both together
    /// on worker pods.
    /// Env var: `SCAN_WORKER_CONCURRENCY`. Default: unset.
    pub scan_worker_concurrency: Option<usize>,

    /// Scanner-adapter URL for the scans this instance's queue worker runs, in
    /// place of `TRIVY_ADAPTER_URL` (#5946). Lets a worker pod use an adapter
    /// next to it while API pods keep the Service URL. Only read with the queue
    /// and the worker on; blank is unset.
    /// Env var: `SCAN_WORKER_TRIVY_ADAPTER_URL`. Default: unset.
    pub scan_worker_trivy_adapter_url: Option<String>,

    /// Most content digests queued per day for a rescan after a
    /// vulnerability-database update (#5947), at the lowest queue priority.
    /// `0` turns it off. Only read with the queue and the worker on.
    /// Env var: `SCAN_RESCAN_MAX_PER_DAY`. Default: 0 (off).
    pub scan_rescan_max_per_day: u64,

    /// Maximum upload size in bytes for artifact uploads.
    /// Defaults to 10 GB (10737418240 bytes). Set to 0 to disable the limit.
    pub max_upload_size_bytes: u64,

    /// Instance-wide storage and monthly download-transfer quotas; see
    /// [`QuotaSettings`]. Every quota is off unless its variable is set.
    pub quotas: QuotaSettings,

    /// When true, the built-in admin account can log in with local credentials
    /// even when SSO providers are configured. Intended as a break-glass
    /// recovery mechanism when SSO is misconfigured.
    pub allow_local_admin_login: bool,

    /// Opt-in strict SSO enforcement (#2018). When true, the verified-admin
    /// break-glass local login (issue #443) is disabled too, so a deployment
    /// that wants "SSO-only, no exceptions" locks out *all* local logins —
    /// including admin — while any SSO provider is enabled. Defaults to
    /// `false`, preserving the historical break-glass behaviour so existing
    /// deployments are unchanged. Env var: `SSO_DISABLE_ADMIN_BREAK_GLASS`.
    pub sso_disable_admin_break_glass: bool,

    /// Kill switch for the web UI's silent SSO auto-login (check-sso).
    ///
    /// When an OIDC provider is enabled, the web frontend attempts one
    /// invisible `prompt=none` authorization per browser session so a user
    /// with a live IdP session is signed in without clicking the SSO button,
    /// while anonymous visitors stay anonymous (the IdP answers
    /// `login_required` and the attempt ends silently). Operators who do not
    /// want the automatic attempt at all set `OIDC_SILENT_SSO=false` (or `0`):
    /// the flag is advertised to the frontend through
    /// `GET /api/v1/system/config` (`auth.silent_sso_enabled`) and the web UI
    /// then never initiates the silent flow. Defaults to `true`. Display-only
    /// on the server side: it gates no endpoint, so flipping it never locks
    /// anyone out.
    pub oidc_silent_sso_enabled: bool,

    /// Device Authorization Grant (RFC 8628) settings (#3461). Off unless
    /// `DEVICE_AUTH_ENABLED=true`; see [`DeviceAuthConfig`].
    pub device_auth: DeviceAuthConfig,

    /// Upstream timeouts and detached-fill limits of the proxy (#5220); see
    /// [`ProxyUpstreamSettings`].
    pub proxy_upstream: ProxyUpstreamSettings,

    /// Optional pin for the system-wide TOTP (2FA) enforcement policy (#2805).
    ///
    /// When set, this value overrides the `security.totp_policy` row in
    /// `system_settings` and the admin API refuses to change the policy. That
    /// makes `TOTP_POLICY=disabled` plus a restart an offline break-glass: an
    /// operator who cannot complete the enrollment exchange (for example because
    /// their web UI predates it) can turn enforcement off without needing a
    /// working login first.
    ///
    /// Env var: `TOTP_POLICY`. Accepted: `disabled`, `required_for_admins`,
    /// `required_for_all`. An unparseable value is ignored (with a warning) so a
    /// typo can neither lock the instance down nor silently disable enforcement
    /// that is already stored in the database.
    pub totp_policy: Option<crate::services::totp_policy::TotpPolicy>,

    /// Optional pin for the API token expiration policy (#3460).
    ///
    /// When `API_TOKEN_EXPIRATION_REQUIRED` is set to a boolean, the policy is
    /// built from the `API_TOKEN_EXPIRATION_*` env vars, overrides the
    /// `security.api_token_expiry_policy` row in `system_settings`, and the
    /// admin API refuses to change it. `API_TOKEN_EXPIRATION_REQUIRED=false`
    /// plus a restart is the offline break-glass. An unparseable or internally
    /// inconsistent pin is ignored (with a warning) so a typo can neither
    /// reject every token mint nor silently disable enforcement that is
    /// already stored in the database.
    pub api_token_expiry_policy: Option<crate::services::token_expiry_policy::ApiTokenExpiryPolicy>,

    /// Port for the unauthenticated Prometheus metrics-only listener.
    ///
    /// When set, a second TCP listener is started on this port serving only
    /// `GET /metrics` with no authentication. Intended for internal Prometheus
    /// scraping in environments where the scraper cannot present credentials.
    /// When absent (default), the secondary listener is not started and metrics
    /// remain accessible only via the authenticated `GET /api/v1/admin/metrics`
    /// endpoint.
    ///
    /// **Security note:** ensure this port is not reachable from untrusted
    /// networks (e.g. restrict via firewall or Kubernetes NetworkPolicy).
    pub metrics_port: Option<u16>,

    /// IP address the gRPC listener (`GRPC_PORT`) binds (#2161). Env
    /// `GRPC_BIND_IP`, default `0.0.0.0` (every interface). Set `127.0.0.1`
    /// (or `::1`) to keep the listener off the network, e.g. behind a
    /// service-mesh sidecar. An invalid value fails startup.
    pub grpc_bind_ip: std::net::IpAddr,

    /// IP address the unauthenticated metrics listener ([`Self::metrics_port`])
    /// binds (#2161). Env `METRICS_BIND_IP`, default `0.0.0.0`. An invalid
    /// value fails startup.
    pub metrics_bind_ip: std::net::IpAddr,

    /// Maximum number of connections in the PostgreSQL pool, per replica.
    /// Defaults to 50. Increase for higher concurrency, decrease for
    /// databases with restricted connection budgets (e.g., shared RDS).
    ///
    /// Size the whole fleet, not one replica (#4549):
    /// `(DATABASE_MAX_CONNECTIONS + DATABASE_PROBE_CONNECTIONS) × replicas`,
    /// plus the single-flight lock/wait connections held outside the pool
    /// (capped per replica by
    /// `PROXY_SINGLEFLIGHT_LOCK_MAX_CONNECTIONS`) + headroom for one
    /// rolling-update surge replica must stay below Postgres
    /// `max_connections`. The defaults give 3 × 50 = 150 against a stock
    /// server's 100; see the Database section of `.env.example`.
    pub database_max_connections: u32,

    /// Minimum number of idle connections kept in the PostgreSQL pool.
    /// Defaults to 5. Set to 0 to allow the pool to scale down completely.
    pub database_min_connections: u32,

    /// Timeout in seconds for acquiring a connection from the pool before
    /// returning an error. Defaults to 5. Kept short so that callers fail fast
    /// under sustained pool exhaustion instead of piling up; raise for batch
    /// workloads where waiting is preferable to retrying.
    pub database_acquire_timeout_secs: u64,

    /// Longest a request queues at the database admission gate for a slot
    /// (see `database_request_concurrency`) while every slot is held and the
    /// pool is busy (#4182). A request whose predicted wait (requests queued
    /// ahead x average slot hold time / slots) is longer is answered
    /// `503 POOL_EXHAUSTED` at once with a predicted `Retry-After`; one that
    /// queues and still gets no slot in time is answered the same. Env var:
    /// `DATABASE_REQUEST_ACQUIRE_WAIT_MS`. `None` (unset): the pool's own
    /// acquire timeout, `DATABASE_ACQUIRE_TIMEOUT_SECS x 1000`, so the gate
    /// sheds only where a queued acquire would have timed out anyway; see
    /// [`Config::database_request_wait_ms`]. `0` turns the gate off.
    pub database_request_acquire_wait_ms: Option<u64>,

    /// Connections in the separate pool that `/health` and `/readyz` read
    /// the database through, so a request pool saturated by a burst does not
    /// fail the readiness probe of a replica that is busy, not broken
    /// (#4182). Counts toward the connection budget on top of
    /// `database_max_connections`. Env var: `DATABASE_PROBE_CONNECTIONS`.
    /// Default 1. `0` makes the probes share the request pool (the behaviour
    /// before 1.13).
    pub database_probe_connections: u32,

    /// How many requests may be in their handler phase at once while the
    /// request pool is busy (#4182): past it, a request waits for an
    /// admission permit within `database_request_acquire_wait_ms` and is
    /// otherwise shed. Bounds how many requests compete for the pool's
    /// connections, so an admitted request's queries wait behind a bounded
    /// crowd instead of the whole burst. Sheds nothing while the pool has
    /// room. Env var: `DATABASE_REQUEST_CONCURRENCY`. Default four per pool
    /// connection (`None`: `4 × database_max_connections`, see
    /// [`Config::database_request_slots`]). `0` turns the gate off.
    pub database_request_concurrency: Option<usize>,

    /// Share of the admission slots (percent) that only requests presenting
    /// a credential (`Authorization`, `X-API-Key`, the session cookie, a
    /// `/t/<token>/` path) may take while the pool is busy (#6344), so an
    /// anonymous flood cannot shed authenticated clients. Env var:
    /// `DATABASE_REQUEST_CREDENTIALED_RESERVE_PERCENT`. Default 25; `0`
    /// turns the reserve off.
    pub database_request_credentialed_reserve_percent: u8,

    /// Share of the admission slots (percent) one client (best-effort client
    /// IP) may hold or wait for while another client is waiting (#6344);
    /// past it the client's next request is shed at once. A client alone on
    /// a busy pool is not limited. Env var:
    /// `DATABASE_REQUEST_CLIENT_SHARE_PERCENT`. Default 25; `0` turns the
    /// share off.
    pub database_request_client_share_percent: u8,

    /// Maximum number of bcrypt-bound auth operations (login,
    /// password verification, API-token verification) allowed to run
    /// concurrently across the process. Acts as a fast-fail load shed:
    /// when saturated, additional requests receive 503 Service Unavailable
    /// with `Retry-After` instead of queueing on the blocking-task pool
    /// and starving the rest of the API.
    ///
    /// Defaults to `max(8, 4 * num_cpus)`. Set to 0 to disable the limit
    /// (legacy behaviour, not recommended in production).
    pub auth_max_concurrency: usize,

    /// Router-wide in-flight request cap applied as the outermost application
    /// layer (defense-in-depth load-shed). When more than this many requests
    /// are being processed concurrently, excess requests are shed with 503
    /// rather than queueing — this keeps the accept loop responsive even if
    /// some other code path runs an unbounded CPU-bound (e.g. bcrypt /
    /// decompression) operation on a worker thread.
    ///
    /// Must be generous: well above the tokio worker count so it never throttles
    /// legitimate parallel CI auth/upload traffic. Env var:
    /// `GLOBAL_MAX_CONCURRENCY`. Default 512. Set to 0 to disable the layer.
    pub global_max_concurrency: usize,

    /// Router-wide request timeout in seconds applied as the outermost
    /// application layer (defense-in-depth). A request that runs longer than
    /// this is aborted with 503 so a single wedged/CPU-bound request cannot
    /// hold a worker indefinitely.
    ///
    /// Artifact **byte-transfer** routes are exempt (#3263): the timeout clock
    /// covers the time the client spends streaming the body, so applying it to
    /// uploads and downloads turns a duration cap into an effective size cap —
    /// a ~90 MB upload over a slow link was aborted mid-body and the client saw
    /// only a connection reset. See `api::routes::is_byte_transfer_path` for the
    /// exact route set; their size is still bounded by `MAX_UPLOAD_SIZE`, their
    /// concurrency by `GLOBAL_MAX_CONCURRENCY` and
    /// `UPLOAD_MAX_IN_FLIGHT_PER_PRINCIPAL`, and a stalled upload body by
    /// `UPLOAD_PROGRESS_WINDOW_SECS` (GHSA-9f9r-c4w8-rjv9).
    ///
    /// This value therefore only has to exceed the slowest legitimate
    /// *non-transfer* request. Env var: `GLOBAL_REQUEST_TIMEOUT_SECS`.
    /// Default 120. Set to 0 to disable the layer.
    pub global_request_timeout_secs: u64,
    /// How long a request waits for its proxy file scan to get a permit (#5231).
    /// Env var: `AK_PROXY_SCAN_QUEUE_WAIT_SECS`. Default 60, least 1.
    pub proxy_scan_queue_wait_secs: u64,

    /// How long, in seconds, an HTTP/1 connection may take to deliver a
    /// complete request head (request line plus headers) on the API and
    /// metrics listeners, measured from the first byte of the head (#4665).
    /// A client that connects and trickles header bytes is disconnected when
    /// it expires, and `ak_http_header_read_timeouts_total` is incremented,
    /// instead of holding a socket open for as long as it likes. Idle
    /// keep-alive connections are bounded separately by
    /// [`Config::http_keep_alive_timeout_secs`]. HTTP/2 connections are
    /// unaffected. Env var: `HTTP_HEADER_READ_TIMEOUT_SECS`. Default 10. Set
    /// to 0 to disable the timeout.
    pub http_header_read_timeout_secs: u64,

    /// How long, in seconds, an idle HTTP/1 keep-alive connection is held open
    /// waiting for the next request on the API and metrics listeners (#7509).
    /// Keep this above a reverse proxy's upstream idle timeout (ingress-nginx
    /// keeps connections for 60 s by default), so the proxy does not send a
    /// request just as the backend closes the connection. HTTP/2 connections
    /// are unaffected. Env var: `HTTP_KEEP_ALIVE_TIMEOUT_SECS`. Default 75. Set
    /// to 0 to disable the timeout.
    pub http_keep_alive_timeout_secs: u64,

    /// Accept-queue length requested for the API listener (#4647): how many
    /// completed TCP handshakes the kernel holds while the process has not
    /// yet accepted them. When it is full, Linux drops further SYNs, so a
    /// client's connect stalls and retries instead of reaching the HTTP
    /// load-shed that would answer 503 + `Retry-After`. Linux caps the value
    /// at `net.core.somaxconn`. Env var: `HTTP_LISTEN_BACKLOG`. Default 0,
    /// which keeps the OS maximum (`somaxconn` on Linux), the value the
    /// listener has always used.
    pub http_listen_backlog: u32,

    /// Progress window, in seconds, for artifact upload bodies on the
    /// byte-transfer routes that `global_request_timeout_secs` exempts
    /// (GHSA-9f9r-c4w8-rjv9). An upload body that delivers fewer than
    /// `upload_min_progress_bytes` during one window spent waiting for data is
    /// aborted with 408, so a stalled or trickling client cannot hold a global
    /// request permit indefinitely. Env var: `UPLOAD_PROGRESS_WINDOW_SECS`.
    /// Default 60. Set to 0 to disable the deadline.
    pub upload_progress_window_secs: u64,

    /// Bytes an upload body must deliver per `upload_progress_window_secs`.
    /// The default (16 KiB per 60 s, about 270 B/s) is far below any real
    /// link. Env var: `UPLOAD_MIN_PROGRESS_BYTES`. Default 16384.
    pub upload_min_progress_bytes: u64,

    /// Concurrent artifact uploads one principal (an authenticated user, or a
    /// client address for an anonymous caller) may have in flight on the
    /// byte-transfer routes; further ones get 429 with `Retry-After`, so one
    /// credential cannot hold the whole `global_max_concurrency` pool
    /// (GHSA-9f9r-c4w8-rjv9). Env var: `UPLOAD_MAX_IN_FLIGHT_PER_PRINCIPAL`.
    /// Default 64. Set to 0 to disable the cap.
    pub upload_max_in_flight_per_principal: usize,

    /// Idle timeout in seconds. Connections idle longer than this will be
    /// closed. Defaults to 600 (10 minutes).
    pub database_idle_timeout_secs: u64,

    /// Maximum lifetime in seconds for a pooled connection. Connections
    /// older than this are recycled even if still healthy. Defaults to
    /// 1800 (30 minutes). Useful when the database has a connection
    /// lifetime policy or when running behind a TCP load balancer with an
    /// idle disconnect.
    pub database_max_lifetime_secs: u64,

    /// Arm server-side TCP keepalives (15 s idle, 5 s interval, 3 probes) on
    /// every new pool connection with an `after_connect` `set_config` query
    /// (#4549), so Postgres reaps a force-killed pod's sessions in about 30 s.
    /// Defaults to `true`; `DATABASE_TCP_KEEPALIVES=false` (or `0`) skips the
    /// hook. A failure of that query is logged once and never fails the
    /// connection; a pooler in transaction mode may not carry the setting to
    /// the server session that ends up serving a query.
    pub database_tcp_keepalives: bool,

    /// Master on/off switch for HTTP rate limiting. When `false`, none of
    /// the per-IP / per-user rate-limit middleware layers are installed, so
    /// no request is ever limited (the limiter is bypassed entirely, not
    /// merely set very high). Intended for internal-only / VPN-gated
    /// deployments where the per-IP limiter provides little value but trips
    /// build tools that fan out many small requests (e.g. sbt/Coursier
    /// resolving plugins against the presign limiter). See #1602.
    /// Env var: `RATE_LIMIT_ENABLED` (opt-out). Default: `true` (enabled).
    pub rate_limit_enabled: bool,
    pub rate_limit_auth_per_window: u32,
    /// Per-IP requests per `rate_limit_window_secs` on the public SSO routes
    /// (`/api/v1/auth/sso/*`: provider list, OIDC and SAML login and
    /// callback, `/exchange`, `/complete`). A bucket of its own, so SSO
    /// sign-ins never spend the `/auth/refresh` budget. One browser sign-in
    /// costs about 4 or 5 requests; behind a NAT, or a proxy without
    /// `RATE_LIMIT_TRUSTED_PROXY_CIDRS`, every user shares one address.
    /// Env var: `RATE_LIMIT_SSO_PER_MIN`. Default: `RATE_LIMIT_AUTH_PER_MIN`
    /// (120).
    pub rate_limit_sso_per_window: u32,
    pub rate_limit_api_per_window: u32,
    /// Per-principal request cap for native package-format routes and the OCI
    /// registry, keyed by the authenticated user or API token owner. Anonymous
    /// callers are covered by [`Self::rate_limit_registry_per_ip_per_window`]
    /// instead. Deliberately generous by default so build fleets and CI caches
    /// keep working; tune it to bound one token's request rate. Env var:
    /// `RATE_LIMIT_REGISTRY_PER_MIN`. Default: 100000.
    pub rate_limit_registry_per_window: u32,
    /// Per-client-IP request cap for native package-format routes and the OCI
    /// registry. Anonymous callers are always charged against this bucket.
    /// Authenticated callers are charged against it only when
    /// `RATE_LIMIT_TRUSTED_PROXY_CIDRS` is configured, so a shared ingress or
    /// NAT without trusted proxy attribution does not collapse every caller
    /// into one IP bucket. Env var: `RATE_LIMIT_REGISTRY_PER_IP_PER_MIN`.
    /// Default: 50000.
    pub rate_limit_registry_per_ip_per_window: u32,
    pub rate_limit_search_per_window: u32,
    /// Per-IP requests-per-window cap on endpoints that mint presigned
    /// download URLs. Stricter than the API bucket because the presign
    /// path is O(1) memory per request: an attacker can issue many
    /// concurrent requests from a single host without backend memory
    /// pressure, but each minted URL becomes a separate egress out of
    /// the storage backend the attacker can drive in parallel. See
    /// #1053. Env var: `RATE_LIMIT_PRESIGN_PER_MIN`. Default: 30.
    pub rate_limit_presign_per_window: u32,
    /// Global backstop cap on unauthenticated login attempts per
    /// `rate_limit_window_secs`, shared across ALL `(username, source-IP)`
    /// keys. The login limiter partitions its budget per-`(username, ip)` so
    /// a junk flood against one identity/origin cannot lock out other
    /// accounts; this backstop bounds the total login volume (and therefore
    /// the size of the per-key map) so a username-cycling attacker cannot
    /// exhaust memory via unbounded distinct keys. Sized far above any
    /// legitimate concurrent-login volume so real users never reach it; it
    /// sheds rather than starves. Env var:
    /// `RATE_LIMIT_LOGIN_GLOBAL_PER_WINDOW`. Default: 8192.
    pub rate_limit_login_global_per_window: u32,
    /// Maximum login attempts per `(username, source-IP)` per
    /// `rate_limit_login_window_secs`. The login handler bcrypt-verifies the
    /// submitted password (cost-12, ~187ms) and does so even for locked
    /// accounts, so borrowing the loose general-auth budget lets a single
    /// client drive a burst of verifies that saturates CPU. This dedicated,
    /// tight per-key budget sheds the excess as 429 in the middleware layer,
    /// before the verifier runs. Sized for humans (automation uses tokens or
    /// `rate_limit_exempt_usernames`); logout/refresh/totp keep the looser
    /// `rate_limit_auth_per_window` budget. Env var:
    /// `RATE_LIMIT_LOGIN_PER_WINDOW`. Default: 10.
    pub rate_limit_login_per_window: u32,
    /// Window length for the login limiter, in seconds. Decoupled from
    /// `rate_limit_window_secs` (typically 60) so the login bucket can use a
    /// longer, lockout-style window (default 15 minutes). Env var:
    /// `RATE_LIMIT_LOGIN_WINDOW_SECS`. Default: 900.
    pub rate_limit_login_window_secs: u64,
    /// How many **failed** logins one source IP may accrue per
    /// `rate_limit_login_failed_per_ip_window_secs` before the login endpoint
    /// stops running its bcrypt timing pad for that IP (#3504).
    ///
    /// **This budget gates the pad, not the request.** It never returns 429
    /// and never refuses a login: past the budget the hashless rejection arms
    /// answer without bcrypt — so the timing side-channel returns for that IP
    /// until the window rolls — while any account that has a stored password
    /// hash is still verified normally. That is the trade: at most this many
    /// padded verifies per IP per window, without ever shedding a legitimate
    /// user — which a shedding cap could not do, since behind a reverse proxy
    /// without `rate_limit_trusted_proxy_cidrs` every user shares one source
    /// IP and shedding would deny the whole deployment.
    ///
    /// A successful login does **not** reset the bucket; the window expires on
    /// its own. Resetting would void the bound above, because on a shared
    /// egress ordinary logins would continuously refill an attacker's sweep
    /// budget. Being inside a spent bucket costs a legitimate user nothing.
    ///
    /// It exists because `rate_limit_login_per_window` is keyed
    /// per-`(username, IP)` — which is what keeps a flood against one identity
    /// from locking out others, and what leaves a caller who changes the
    /// username on every request with a fresh bucket each time. Env var:
    /// `RATE_LIMIT_LOGIN_FAILED_PER_IP_PER_WINDOW`. Default: 30. **0 disables
    /// the budget**, so the pad always runs.
    pub rate_limit_login_failed_per_ip_per_window: u32,
    /// Window length for the per-IP pad budget, in seconds. Env var:
    /// `RATE_LIMIT_LOGIN_FAILED_PER_IP_WINDOW_SECS`. Default: 300.
    pub rate_limit_login_failed_per_ip_window_secs: u64,
    /// Maximum self-password-change attempts per user per
    /// `rate_limit_password_change_window_secs`. Tighter than the global API
    /// bucket because `POST /users/:id/password` verifies the current
    /// password via bcrypt, so an attacker who already holds a victim's JWT
    /// can otherwise grind 100+ password guesses per minute against the
    /// account through this endpoint. See #1026. Env var:
    /// `RATE_LIMIT_PASSWORD_CHANGE_PER_WINDOW`. Default: 5.
    pub rate_limit_password_change_per_window: u32,
    /// Window length for the password-change limiter, in seconds. Decoupled
    /// from `rate_limit_window_secs` (which is typically 60) so the password
    /// bucket can use a longer, lockout-style window (default 15 minutes).
    /// Env var: `RATE_LIMIT_PASSWORD_CHANGE_WINDOW_SECS`. Default: 900.
    pub rate_limit_password_change_window_secs: u64,
    pub rate_limit_window_secs: u64,
    pub rate_limit_exempt_usernames: Vec<String>,
    pub rate_limit_exempt_service_accounts: bool,
    /// Comma-separated list of CIDR ranges whose source IPs bypass rate
    /// limiting. Intended for trusted internal callers (sidecar probes,
    /// service-mesh nodes, in-cluster CI runners). Applies to authed and
    /// unauthed requests alike. See #969.
    /// Env var: `RATE_LIMIT_TRUSTED_CIDRS`. Default: empty.
    /// Example: `10.0.0.0/8,fc00::/7,127.0.0.1/32`.
    pub rate_limit_trusted_cidrs: Vec<crate::api::middleware::rate_limit::CidrRange>,

    /// Comma-separated list of CIDR ranges identifying *trusted reverse
    /// proxies*. The `X-Forwarded-For` header is consulted to resolve the
    /// real client IP for rate-limit keying **only** when the immediate TCP
    /// peer (from `ConnectInfo`) falls within one of these ranges. When empty
    /// (the default), `X-Forwarded-For` is never trusted and keying always
    /// tracks the real TCP peer, so a spoofed/rotating `XFF` from an untrusted
    /// client cannot steer or multiply its rate-limit budget.
    ///
    /// This is distinct from `rate_limit_trusted_cidrs`, which exempts IPs
    /// from rate limiting entirely; this field only governs whether `XFF` is
    /// believed for client-IP resolution.
    ///
    /// Env var: `RATE_LIMIT_TRUSTED_PROXY_CIDRS`. Default: empty.
    /// Example (single reverse proxy on loopback): `127.0.0.0/8`.
    pub rate_limit_trusted_proxy_cidrs: Vec<crate::api::middleware::rate_limit::CidrRange>,

    /// When true, `X-Forwarded-For`-derived client IPs (resolved under the
    /// `rate_limit_trusted_proxy_cidrs` policy) may feed authorization —
    /// the permission `allowed_cidrs` conditions (#1849) — and auth-audit
    /// IP attribution. When false (the default, fail closed), those
    /// consumers treat the client IP as unknown whenever the request
    /// arrived through a trusted proxy: a proxy that does NOT append the
    /// downstream peer it observed leaves the XFF chain wholly attacker-
    /// controlled, and no static configuration can detect that at request
    /// time.
    ///
    /// Enable ONLY behind proxies confirmed to APPEND `X-Forwarded-For`
    /// (Caddy and ingress-nginx do; Envoy Gateway passes inbound XFF
    /// through unsanitized). Rate-limit keying is unaffected by this flag
    /// and keeps the existing resolution either way.
    ///
    /// Env var: `XFF_TRUSTED_FOR_AUTHZ`. Default: false.
    pub xff_trusted_for_authz: bool,

    /// Number of consecutive failed login attempts before a local account is
    /// locked. Set to 0 to disable account lockout. Default: 5.
    ///
    /// Also the number of consecutive wrong two-factor codes after which an
    /// account's second factor is refused (GHSA-xr4h-42j7-f7g9). That budget
    /// stays on at 0, with 5 codes, see `AuthService::totp_failure_threshold`.
    pub account_lockout_threshold: u32,

    /// Duration in minutes that a locked account remains locked before the
    /// user can try again. Default: 30. The second-factor lock lasts as long.
    pub account_lockout_duration_minutes: i64,

    /// When true, newly uploaded artifacts are held in quarantine until
    /// security scanning completes or the hold period expires. Repositories
    /// can override this via repository_config keys. Default: false.
    pub quarantine_enabled: bool,

    /// Default quarantine hold period in minutes. Repositories can override
    /// this via repository_config keys. Default: 60.
    pub quarantine_duration_minutes: i64,

    /// Number of previous passwords to remember per user. When a user changes
    /// their password, the new password is checked against the last N hashes
    /// and rejected if it matches any of them. Set to 0 to disable password
    /// history checking. Default: 0 (disabled).
    pub password_history_count: u32,

    /// Number of days after which a local user's password expires and must
    /// be changed. Set to 0 to disable password expiration. Default: 0.
    pub password_expiry_days: u32,

    /// Comma-separated list of day thresholds at which expiry warning emails
    /// are sent to local users. Only effective when `password_expiry_days` > 0
    /// and SMTP is configured. Default: "14,7,1".
    pub password_expiry_warning_days: Vec<u32>,

    /// How often (in seconds) the password expiry notification job runs.
    /// Default: 3600 (1 hour).
    pub password_expiry_check_interval_secs: u64,

    // -- Password policy (local users) --
    /// Minimum password length (default: 8).
    pub password_min_length: usize,

    /// Maximum password length (default: 128).
    pub password_max_length: usize,

    /// Require at least one uppercase letter (default: false).
    pub password_require_uppercase: bool,

    /// Require at least one lowercase letter (default: false).
    pub password_require_lowercase: bool,

    /// Require at least one digit (default: false).
    pub password_require_digit: bool,

    /// Require at least one special character (default: false).
    pub password_require_special: bool,

    /// Minimum zxcvbn strength score (0 = disabled, 1-4 = increasingly strict).
    /// When set to a value > 0, passwords are evaluated by the zxcvbn estimator
    /// and must meet or exceed the given score.
    pub password_min_strength: u8,

    /// When true, artifact downloads served from storage backends that support
    /// presigned URLs (S3, GCS, Azure) will return a 302 redirect to a
    /// presigned URL instead of proxying the bytes through the backend. This
    /// reduces bandwidth and CPU usage on the backend server. Default: false.
    pub presigned_downloads_enabled: bool,

    /// Expiry in seconds for presigned download URLs. Only used when
    /// `presigned_downloads_enabled` is true. Default: 300 (5 minutes).
    /// Read from `PRESIGNED_DOWNLOAD_EXPIRY_SECS`, else the deprecated
    /// `S3_PRESIGN_EXPIRY_SECS` (#6633).
    pub presigned_download_expiry_secs: u64,

    /// Verify a stored artifact's bytes against its recorded SHA-256 while
    /// downloads stream them (#3919, #4323; the generic route, virtual-member
    /// serves, the shared hosted fetch and Incus image downloads). An
    /// object up to `storage::verify::VERIFY_BEFORE_HEADERS_MAX_BYTES` is
    /// checked before the response starts (a mismatch is a 502); a larger one
    /// is hashed incrementally (one chunk held back) and aborted before its
    /// final bytes on a mismatch. Paths without a `Config` at hand read the
    /// same variable through `storage::verify::serve_verification_enabled`.
    /// Default: true. Set `DOWNLOAD_VERIFY_CHECKSUMS=false` to skip the
    /// per-download hash (integrity is then the client's responsibility).
    pub download_verify_checksums: bool,

    /// Interval between presigned OCI blob background integrity checks
    /// (#5217), in seconds. A presigned redirect cannot verify bytes inline,
    /// so a Remote blob is hashed in the background at most once per interval
    /// and repaired from upstream on mismatch. Default: 86400 (24h).
    pub oci_presign_repair_check_interval_secs: u64,

    /// Interval between scheduled storage scrub passes (#3910), in seconds.
    /// `0` (default) disables the scheduled scrub; the admin endpoint
    /// `POST /api/v1/admin/storage-scrub` works either way. Each pass is
    /// report-only and bounded by the two budgets below.
    pub storage_scrub_interval_secs: u64,
    /// Objects checked per scrub pass (default 500).
    pub storage_scrub_max_objects: u64,
    /// Bytes read per scrub pass (default 2 GiB).
    pub storage_scrub_max_bytes: u64,

    // -- Proxy pull-through cache cross-replica single-flight (#1609) --
    /// Enable the cross-replica single-flight coordinator for pull-through cache
    /// fills: a PostgreSQL advisory lock keyed on the cache key so exactly ONE
    /// replica cold-fetches a given object cluster-wide instead of up to N (which
    /// flaps the storage ETag under readers → `Stale file handle` / truncated
    /// `.sha1`, #1606). Opt-in HA feature (like `presigned_downloads_enabled`):
    /// default `false` keeps the unchanged per-process single-flight for
    /// single-replica installs. Multi-replica deployments should set
    /// `PROXY_SINGLEFLIGHT_ADVISORY_LOCKS_ENABLED=true`. A held lock connection is
    /// detached, so it sits outside the pool; `PROXY_SINGLEFLIGHT_LOCK_MAX_CONNECTIONS`
    /// caps how many exist at once (default `PROXY_SINGLEFLIGHT_MAX_LOCK_WAITERS` + 1).
    pub proxy_singleflight_advisory_locks_enabled: bool,

    /// Follower poll cadence (milliseconds) for the BUFFERED proxy path while
    /// the cluster leader fetches, when `proxy_singleflight_advisory_locks_enabled`
    /// is true. The streaming path does not poll (it blocks on the lock, see
    /// below). Default: 200.
    pub proxy_singleflight_lock_poll_interval_ms: u64,

    /// Upper bound (seconds) a follower waits for the leader's commit before
    /// falling back to its own bounded fetch, when advisory locks are enabled.
    /// On the streaming path (#4013) only one request per replica waits: that
    /// replica's in-process leader blocks on the advisory lock with this as its
    /// `lock_timeout`, and the cluster leader releases the lock after its cache
    /// publish, so the waiter wakes exactly when the object is readable and
    /// serves it (and its local followers) from cache. If the leader is still
    /// filling at the deadline the waiter fetches once for its replica, so a
    /// cold object costs 1 upstream fetch, or at most one per replica when the
    /// fill outlives this. Each waiting replica holds one database connection
    /// per cold key while it waits (the server drops a waiter whose client went
    /// away within about a second, PG 14+). Keep it BELOW the ingress / load
    /// balancer read timeout (nginx-ingress: 60 s): a client cut off first
    /// retries into a fresh wait, so the per-replica fallback never fires.
    /// Default: 65. Concurrent waits per replica are capped by
    /// `PROXY_SINGLEFLIGHT_MAX_LOCK_WAITERS` (default 32, read by
    /// `HydrationCoordinator::from_env`); past the cap a replica fetches at once.
    pub proxy_singleflight_lock_wait_timeout_secs: u64,

    // -- stale-if-error response marking (#4581) --
    /// Instance-wide default for the RFC 5861 `stale-if-error` grace window,
    /// in seconds: how long a cached body past its freshness TTL may still be
    /// served when the upstream is unreachable (5xx / timeout / transport).
    /// A repository may override it with
    /// `PUT /api/v1/repositories/{key}/stale-if-error-grace`; this value is
    /// used when no per-repository override is stored. Responses served under
    /// the grace are marked with `Warning: 110 - "Response is stale"` and
    /// `X-AK-Stale-Since` so clients and caches can tell a stale body from a
    /// fresh one. Clamped to `[0, STALE_IF_ERROR_GRACE_MAX_SECS]`; `0` disables
    /// serving stale bodies. Env `PROXY_STALE_IF_ERROR_GRACE_SECS`, default
    /// 3600.
    pub proxy_stale_if_error_grace_secs: i64,

    // -- upstream contact audit (#5286) --
    /// Which upstream requests the proxy records as `UPSTREAM_FETCHED` audit
    /// rows. Env `AUDIT_UPSTREAM_FETCHES`, default `off`; see
    /// [`UpstreamFetchAuditMode`].
    pub audit_upstream_fetches: UpstreamFetchAuditMode,

    // -- OCI virtual-resolution negative cache (#1424) --
    /// Freshness window in milliseconds for negative OCI virtual-resolution
    /// cache entries. Env `OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS`, default 5000,
    /// clamped to [`MAX_OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS`]. Set to 0 to
    /// disable negative-cache hits.
    pub oci_virtual_negative_cache_ttl_ms: u64,

    /// Maximum number of OCI virtual-resolution negative-cache entries. Env
    /// `OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES`, default 4096, clamped to
    /// [`MAX_OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES`]. Set to 0 to disable
    /// negative-cache inserts.
    pub oci_virtual_negative_cache_max_entries: usize,

    /// Freshness window in milliseconds for negative npm virtual-member
    /// resolution cache entries (#3951): a member whose upstream just
    /// definitively 404'd a package is not re-asked within this window.
    /// Env `NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS`, default 5000, clamped to
    /// [`MAX_NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS`]. Set to 0 to disable
    /// negative-cache hits.
    pub npm_virtual_negative_cache_ttl_ms: u64,

    /// Maximum number of npm virtual-member negative-cache entries. Env
    /// `NPM_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES`, default 4096, clamped to
    /// [`MAX_NPM_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES`]. Set to 0 to disable
    /// negative-cache inserts.
    pub npm_virtual_negative_cache_max_entries: usize,

    // -- SMTP (optional, notifications are disabled when smtp_host is None) --
    /// SMTP server hostname. When absent, email delivery is disabled and the
    /// SMTP service operates as a no-op.
    pub smtp_host: Option<String>,

    /// SMTP server port (default: 587).
    pub smtp_port: u16,

    /// SMTP username for authentication (optional).
    pub smtp_username: Option<String>,

    /// SMTP password for authentication (optional).
    pub smtp_password: Option<String>,

    /// Sender address used in the From header (default: "noreply@artifact-keeper.local").
    pub smtp_from_address: String,

    /// TLS mode for the SMTP connection: "starttls" (default, STARTTLS
    /// required), "starttls-opportunistic" (STARTTLS when the server offers
    /// it, plaintext otherwise), "tls" (implicit TLS), or "none".
    pub smtp_tls_mode: String,

    /// Extra CA certificate(s) trusted for the SMTP server's TLS certificate,
    /// added to the system trust store. Either a path to a PEM file or the
    /// PEM text itself. `SMTP_TLS_CA_CERT` wins; when it is unset the shared
    /// `CUSTOM_CA_CERT_PATH` (also used by the outbound HTTP clients) applies.
    pub smtp_tls_ca_cert: Option<String>,

    /// Where `smtp_tls_ca_cert` came from: `SMTP_TLS_CA_CERT` or
    /// `CUSTOM_CA_CERT_PATH`. Used for log and error messages only.
    pub smtp_tls_ca_cert_source: Option<&'static str>,

    /// Skip verification of the SMTP server's certificate and hostname
    /// (`SMTP_TLS_SKIP_VERIFY`, default false). Testing only: it lets anyone
    /// on the path read the SMTP credentials.
    pub smtp_tls_skip_verify: bool,

    // -- npm computed-packument cache (#2162) --
    /// Whether the npm computed-packument response cache (with
    /// stale-while-revalidate) is enabled. Applies to **remote and virtual**
    /// npm repositories only — local (hosted) packuments are a cheap DB read
    /// and are never cached, so local publishes stay read-your-writes across
    /// replicas. Defaults to `true`; only an explicit
    /// `NPM_PACKUMENT_CACHE_ENABLED=false`/`0` disables it.
    pub npm_packument_cache_enabled: bool,

    /// Fresh window in seconds for cached packument responses: entries
    /// younger than this serve directly with no revalidation. Env
    /// `NPM_PACKUMENT_CACHE_FRESH_TTL_SECS`, default 300 (aligned with the
    /// packument mutability policy in `cache_classifier`).
    pub npm_packument_cache_fresh_ttl_secs: u64,

    /// Stale window in seconds: entries older than the fresh TTL but younger
    /// than this serve immediately while a background task refreshes them;
    /// older entries are recomputed inline. Env
    /// `NPM_PACKUMENT_CACHE_STALE_MAX_SECS`, default 86400 (24 h).
    pub npm_packument_cache_stale_max_secs: u64,

    /// Redis URL selecting the shared packument-cache backend for
    /// multi-replica deployments (e.g. `redis://cache:6379/0`). When unset
    /// (the default) the cache is in-process. When set, Redis is read first
    /// and the in-process layer serves as a fallback whenever Redis errors,
    /// so a Redis outage degrades to per-replica caching instead of failing
    /// requests. Env `NPM_PACKUMENT_CACHE_REDIS_URL`.
    pub npm_packument_cache_redis_url: Option<String>,

    // -- npm attestation negative cache (#3764) --
    /// Whether proxied npm attestation `404`s are cached. `npm audit
    /// signatures` asks
    /// `/-/npm/v1/attestations/{pkg}@{ver}` once per resolved version and
    /// almost every version has no provenance attestation, so a CI fleet
    /// re-resolving the same dependency graph forwards the same handful of
    /// distinct questions to the upstream registry thousands of times a day.
    /// Applies to **remote and virtual** npm repositories, to the attestation
    /// endpoint only, and to negative answers only. Defaults to `true`; only
    /// an explicit `NPM_ATTESTATION_NEGATIVE_CACHE_ENABLED=false`/`0`
    /// disables it.
    pub npm_attestation_negative_cache_enabled: bool,

    /// How long a cached attestation `404` is served, in seconds. Env
    /// `NPM_ATTESTATION_NEGATIVE_CACHE_TTL_SECS`, default 3600 (1 h). npm
    /// forbids republishing a version, so against npm proper a longer window
    /// is sound; the default is an hour because this cache also fronts
    /// lazily-warming mirrors and has no eviction lever short of a restart.
    /// Raise it if you proxy npm directly; `0` disables the cache entirely.
    pub npm_attestation_negative_cache_ttl_secs: u64,

    // -- npm upstream replication feed (#2249) --
    /// Opt-in: subscribe to npm's public replication feed and proactively
    /// invalidate cached computed packuments when packages change upstream,
    /// so new releases become visible without waiting out the fresh window.
    /// Best-effort: the packument cache TTLs remain the staleness floor. One
    /// replica consumes cluster-wide (advisory lock). Env
    /// `NPM_UPSTREAM_FEED_ENABLED`, default `false`.
    pub npm_upstream_feed_enabled: bool,

    /// Endpoint of the npm replication feed. Env `NPM_UPSTREAM_FEED_URL`,
    /// default `https://replicate.npmjs.com/_changes`.
    pub npm_upstream_feed_url: String,

    /// Pause every scheduled job that contacts an upstream on its own
    /// (#5288; see `services::upstream_pause`). Env `UPSTREAM_JOBS_PAUSED`,
    /// default `false`. `true` pins the switch on; otherwise the
    /// `upstream_jobs_paused` runtime setting decides.
    pub upstream_jobs_paused: bool,
}

redacted_debug!(Config {
    redact database_url,
    show bind_address,
    show log_level,
    show environment,
    show storage_backend,
    show storage_path,
    show s3_bucket,
    show backup_s3_bucket,
    show gcs_bucket,
    show s3_region,
    show s3_endpoint,
    redact jwt_secret,
    show jwt_expiration_secs,
    show jwt_access_token_expiry_minutes,
    show jwt_refresh_token_expiry_days,
    show oidc_issuer,
    show oidc_client_id,
    redact_option oidc_client_secret,
    show ldap_url,
    show ldap_base_dn,
    show trivy_url,
    show trivy_adapter_url,
    show scan_worker_trivy_adapter_url,
    show scan_rescan_max_per_day,
    show incus_scanner_enabled,
    show trivy_ignore_embedded_pom_declarations,
    show scan_token_ttl_seconds,
    show openscap_url,
    show openscap_profile,
    show opensearch_url,
    show opensearch_username,
    redact_option opensearch_password,
    show opensearch_allow_invalid_certs,
    show opensearch_index_prefix,
    show scan_workspace_path,
    show demo_mode,
    show guest_access_enabled,
    show guest_access_env_pinned,
    show expose_detailed_health,
    show readyz_require_search,
    show setup_password_hint,
    show grpc_reflection_enabled,
    show swagger_enabled,
    show plugins_enabled,
    show terraform_default_repo,
    show terraform_module_codeload_url,
    show plugins_require_signed,
    show plugins_require_signed_manifest,
    redact_option plugins_trusted_pubkey,
    show conda_attestation_require_verified,
    show conda_attestation_issuers,
    show conda_attestation_identities,
    show conda_attestation_public_keys,
    show peer_instance_name,
    show peer_public_endpoint,
    redact peer_api_key,
    show dependency_track_url,
    show dependency_track_enabled,
    show otel_exporter_otlp_endpoint,
    show otel_service_name,
    show gc_trash_retention_days,
    show gc_schedule,
    show storage_stats_schedule,
    show blob_gc_enabled,
    show maven_flat_gc_enabled,
    show blob_gc_sweep_grace_secs,
    show blob_gc_min_age_secs,
    show lifecycle_check_interval_secs,
    show stuck_scan_threshold_secs,
    show stuck_scan_check_interval_secs,
    show stuck_scan_reap_limit,
    show max_upload_size_bytes,
    show quotas,
    show allow_local_admin_login,
    show sso_disable_admin_break_glass,
    show oidc_silent_sso_enabled,
    show device_auth,
    show proxy_upstream,
    show totp_policy,
    show api_token_expiry_policy,
    show metrics_port,
    show grpc_bind_ip,
    show metrics_bind_ip,
    show database_max_connections,
    show database_min_connections,
    show database_acquire_timeout_secs,
    show database_request_acquire_wait_ms,
    show database_probe_connections,
    show database_request_concurrency,
    show database_request_credentialed_reserve_percent,
    show database_request_client_share_percent,
    show database_idle_timeout_secs,
    show database_max_lifetime_secs,
    show database_tcp_keepalives,
    show auth_max_concurrency,
    show global_max_concurrency,
    show global_request_timeout_secs,
    show proxy_scan_queue_wait_secs,
    show http_header_read_timeout_secs,
    show http_keep_alive_timeout_secs,
    show http_listen_backlog,
    show upload_progress_window_secs,
    show upload_min_progress_bytes,
    show upload_max_in_flight_per_principal,
    show scan_queue_enabled,
    show scan_worker_enabled,
    show rate_limit_enabled,
    show rate_limit_auth_per_window,
    show rate_limit_sso_per_window,
    show rate_limit_api_per_window,
    show rate_limit_registry_per_window,
    show rate_limit_registry_per_ip_per_window,
    show rate_limit_search_per_window,
    show rate_limit_login_global_per_window,
    show rate_limit_login_per_window,
    show rate_limit_login_window_secs,
    show rate_limit_login_failed_per_ip_per_window,
    show rate_limit_login_failed_per_ip_window_secs,
    show rate_limit_password_change_per_window,
    show rate_limit_password_change_window_secs,
    show rate_limit_window_secs,
    show rate_limit_exempt_usernames,
    show rate_limit_exempt_service_accounts,
    show account_lockout_threshold,
    show account_lockout_duration_minutes,
    show quarantine_enabled,
    show quarantine_duration_minutes,
    show password_history_count,
    show password_expiry_days,
    show password_expiry_warning_days,
    show password_expiry_check_interval_secs,
    show password_min_length,
    show password_max_length,
    show password_require_uppercase,
    show password_require_lowercase,
    show password_require_digit,
    show password_require_special,
    show password_min_strength,
    show presigned_downloads_enabled,
    show presigned_download_expiry_secs,
    show download_verify_checksums,
    show oci_presign_repair_check_interval_secs,
    show storage_scrub_interval_secs,
    show storage_scrub_max_objects,
    show storage_scrub_max_bytes,
    show proxy_singleflight_advisory_locks_enabled,
    show proxy_singleflight_lock_poll_interval_ms,
    show proxy_singleflight_lock_wait_timeout_secs,
    show proxy_stale_if_error_grace_secs,
    show audit_upstream_fetches,
    show oci_virtual_negative_cache_ttl_ms,
    show oci_virtual_negative_cache_max_entries,
    show npm_virtual_negative_cache_ttl_ms,
    show npm_virtual_negative_cache_max_entries,
    show smtp_host,
    show smtp_port,
    show smtp_username,
    redact_option smtp_password,
    show smtp_from_address,
    show smtp_tls_mode,
    show smtp_tls_ca_cert_source,
    show smtp_tls_skip_verify,
    show npm_packument_cache_enabled,
    show npm_packument_cache_fresh_ttl_secs,
    show npm_packument_cache_stale_max_secs,
    redact_option npm_packument_cache_redis_url,
    show npm_attestation_negative_cache_enabled,
    show npm_attestation_negative_cache_ttl_secs,
    show npm_upstream_feed_enabled,
    redact npm_upstream_feed_url,
    show upstream_jobs_paused,
});

impl Default for Config {
    fn default() -> Self {
        Self {
            database_url: String::new(),
            bind_address: "0.0.0.0:8080".into(),
            log_level: "info".into(),
            environment: "development".into(),
            storage_backend: "filesystem".into(),
            storage_path: "/tmp/artifact-keeper-test".into(),
            s3_bucket: None,
            backup_s3_bucket: None,
            gcs_bucket: None,
            s3_region: None,
            s3_endpoint: None,
            jwt_secret: "test-secret-key-that-is-at-least-32-bytes".into(),
            signature_expiry_seconds:
                crate::services::signing_service::DEFAULT_SIGNATURE_EXPIRY_SECONDS,
            signing_key_rotation_overlap_secs:
                crate::services::signing_service::DEFAULT_ROTATION_OVERLAP_SECONDS,
            signing_auto_migrate_legacy_keys: false,
            jwt_expiration_secs: 86400,
            jwt_access_token_expiry_minutes: 30,
            jwt_refresh_token_expiry_days: 7,
            oidc_issuer: None,
            oidc_client_id: None,
            oidc_client_secret: None,
            ldap_url: None,
            ldap_base_dn: None,
            trivy_url: None,
            trivy_adapter_url: None,
            incus_scanner_enabled: true,
            trivy_ignore_embedded_pom_declarations: false,
            scan_token_ttl_seconds: 300,
            openscap_url: None,
            openscap_profile: crate::services::openscap_scanner::DEFAULT_OPENSCAP_PROFILE.into(),
            opensearch_url: None,
            opensearch_username: None,
            opensearch_password: None,
            opensearch_allow_invalid_certs: false,
            opensearch_index_prefix: String::new(),
            scan_workspace_path: "/tmp/scan-workspace".into(),
            demo_mode: false,
            guest_access_enabled: true,
            guest_access_env_pinned: false,
            expose_detailed_health: false,
            readyz_require_search: false,
            setup_password_hint: None,
            grpc_reflection_enabled: false,
            swagger_enabled: false,
            plugins_enabled: true,
            terraform_default_repo: None,
            terraform_module_codeload_url: DEFAULT_TERRAFORM_MODULE_CODELOAD_URL.into(),
            plugins_require_signed: true,
            plugins_require_signed_manifest: false,
            plugins_trusted_pubkey: None,
            conda_attestation_require_verified: true,
            conda_attestation_issuers: Vec::new(),
            conda_attestation_identities: Vec::new(),
            conda_attestation_public_keys: Vec::new(),
            peer_instance_name: "test-instance".into(),
            peer_public_endpoint: "http://localhost:8080".into(),
            peer_api_key: "test-peer-api-key".into(),

            dependency_track_url: None,
            dependency_track_enabled: false,
            otel_exporter_otlp_endpoint: None,
            otel_service_name: "artifact-keeper".into(),
            gc_trash_retention_days: 0,
            gc_schedule: "0 0 * * * *".into(),
            storage_stats_schedule: "0 0 */4 * * *".into(),
            blob_gc_enabled: false,
            maven_flat_gc_enabled: false,
            blob_gc_sweep_grace_secs: 3600,
            blob_gc_min_age_secs: crate::services::storage_gc_service::MIN_BLOB_AGE_SECS,
            lifecycle_check_interval_secs: 60,
            stuck_scan_threshold_secs: 1800,
            stuck_scan_check_interval_secs: 600,
            stuck_scan_reap_limit: 1000,
            scan_queue_enabled: false,
            scan_worker_enabled: true,
            scan_worker_concurrency: None,
            scan_worker_trivy_adapter_url: None,
            scan_rescan_max_per_day: 0,
            max_upload_size_bytes: 10_737_418_240,
            quotas: QuotaSettings::default(),
            allow_local_admin_login: false,
            sso_disable_admin_break_glass: false,
            oidc_silent_sso_enabled: true,
            device_auth: DeviceAuthConfig::default(),
            proxy_upstream: ProxyUpstreamSettings::default(),
            totp_policy: None,
            api_token_expiry_policy: None,
            metrics_port: None,
            grpc_bind_ip: DEFAULT_LISTENER_BIND_IP,
            metrics_bind_ip: DEFAULT_LISTENER_BIND_IP,
            database_max_connections: 50,
            database_min_connections: 5,
            database_acquire_timeout_secs: 5,
            database_request_acquire_wait_ms: None,
            database_probe_connections: 1,
            database_request_concurrency: None,
            database_request_credentialed_reserve_percent: 25,
            database_request_client_share_percent: 25,
            database_idle_timeout_secs: 600,
            database_max_lifetime_secs: 1800,
            database_tcp_keepalives: true,
            auth_max_concurrency: default_auth_max_concurrency(),
            global_max_concurrency: 512,
            global_request_timeout_secs: 120,
            proxy_scan_queue_wait_secs: 60,
            http_header_read_timeout_secs: DEFAULT_HTTP_HEADER_READ_TIMEOUT_SECS,
            http_keep_alive_timeout_secs: DEFAULT_HTTP_KEEP_ALIVE_TIMEOUT_SECS,
            http_listen_backlog: 0,
            upload_progress_window_secs: 60,
            upload_min_progress_bytes: 16 * 1024,
            upload_max_in_flight_per_principal: 64,
            rate_limit_enabled: true,
            rate_limit_auth_per_window: 120,
            rate_limit_sso_per_window: 120,
            rate_limit_api_per_window: 10000,
            rate_limit_registry_per_window: 100000,
            rate_limit_registry_per_ip_per_window: 50000,
            rate_limit_search_per_window: 300,
            rate_limit_presign_per_window: 30,
            rate_limit_login_global_per_window: 8192,
            rate_limit_login_per_window: 10,
            rate_limit_login_window_secs: 900,
            rate_limit_login_failed_per_ip_per_window: 30,
            rate_limit_login_failed_per_ip_window_secs: 300,
            rate_limit_password_change_per_window: 5,
            rate_limit_password_change_window_secs: 900,
            rate_limit_window_secs: 60,
            rate_limit_exempt_usernames: Vec::new(),
            rate_limit_exempt_service_accounts: false,
            rate_limit_trusted_cidrs: Vec::new(),
            rate_limit_trusted_proxy_cidrs: Vec::new(),
            xff_trusted_for_authz: false,
            account_lockout_threshold: 5,
            account_lockout_duration_minutes: 30,
            quarantine_enabled: false,
            quarantine_duration_minutes: 60,
            password_history_count: 0,
            password_expiry_days: 0,
            password_expiry_warning_days: vec![1, 7, 14],
            password_expiry_check_interval_secs: 3600,
            password_min_length: 8,
            password_max_length: 128,
            password_require_uppercase: false,
            password_require_lowercase: false,
            password_require_digit: false,
            password_require_special: false,
            password_min_strength: 0,
            presigned_downloads_enabled: false,
            presigned_download_expiry_secs: 300,
            download_verify_checksums: true,
            oci_presign_repair_check_interval_secs: 24 * 60 * 60,
            storage_scrub_interval_secs: 0,
            storage_scrub_max_objects: 500,
            storage_scrub_max_bytes: 2 << 30,
            proxy_singleflight_advisory_locks_enabled: false,
            proxy_singleflight_lock_poll_interval_ms: 200,
            proxy_singleflight_lock_wait_timeout_secs: 65,
            proxy_stale_if_error_grace_secs:
                crate::services::cache_classifier::STALE_IF_ERROR_GRACE_SECS,
            audit_upstream_fetches: UpstreamFetchAuditMode::Off,
            oci_virtual_negative_cache_ttl_ms: DEFAULT_OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS,
            oci_virtual_negative_cache_max_entries: DEFAULT_OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES,
            npm_virtual_negative_cache_ttl_ms: DEFAULT_NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS,
            npm_virtual_negative_cache_max_entries: DEFAULT_NPM_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES,
            smtp_host: None,
            smtp_port: 587,
            smtp_username: None,
            smtp_password: None,
            smtp_from_address: "noreply@artifact-keeper.local".into(),
            smtp_tls_mode: "starttls".into(),
            smtp_tls_ca_cert: None,
            smtp_tls_ca_cert_source: None,
            smtp_tls_skip_verify: false,
            npm_packument_cache_enabled: true,
            npm_packument_cache_fresh_ttl_secs:
                crate::services::npm_packument_cache::NPM_PACKUMENT_FRESH_TTL_DEFAULT_SECS,
            npm_packument_cache_stale_max_secs:
                crate::services::npm_packument_cache::NPM_PACKUMENT_STALE_MAX_DEFAULT_SECS,
            npm_packument_cache_redis_url: None,
            npm_attestation_negative_cache_enabled: true,
            npm_attestation_negative_cache_ttl_secs:
                crate::services::npm_attestation_cache::NPM_ATTESTATION_NEGATIVE_TTL_DEFAULT_SECS,
            npm_upstream_feed_enabled: false,
            npm_upstream_feed_url: crate::services::upstream_feed::NPM_REPLICATION_FEED_DEFAULT_URL
                .into(),
            upstream_jobs_paused: false,
        }
    }
}

impl Config {
    /// The database admission gate's wait budget in milliseconds (#4182):
    /// `DATABASE_REQUEST_ACQUIRE_WAIT_MS` when set, otherwise the pool's own
    /// acquire timeout, so the gate never sheds a request that would have got
    /// a connection on the pool before it timed out. `0`: gate off.
    pub fn database_request_wait_ms(&self) -> u64 {
        self.database_request_acquire_wait_ms
            .unwrap_or(self.database_acquire_timeout_secs.saturating_mul(1000))
    }

    /// Database admission slots (#4182): `DATABASE_REQUEST_CONCURRENCY` when
    /// set, otherwise four per pool connection, so a smaller or larger pool
    /// scales the gate with it.
    pub fn database_request_slots(&self) -> usize {
        self.database_request_concurrency
            .unwrap_or(4 * self.database_max_connections as usize)
    }

    /// The HTTP/1 header-read timeout to hand the server (#4665); `None`
    /// when `HTTP_HEADER_READ_TIMEOUT_SECS=0` turned it off.
    pub fn http_header_read_timeout(&self) -> Option<std::time::Duration> {
        (self.http_header_read_timeout_secs > 0)
            .then(|| std::time::Duration::from_secs(self.http_header_read_timeout_secs))
    }

    /// The HTTP/1 idle keep-alive timeout to hand the server (#7509); `None`
    /// when `HTTP_KEEP_ALIVE_TIMEOUT_SECS=0` turned it off.
    pub fn http_keep_alive_timeout(&self) -> Option<std::time::Duration> {
        (self.http_keep_alive_timeout_secs > 0)
            .then(|| std::time::Duration::from_secs(self.http_keep_alive_timeout_secs))
    }

    /// The explicit API-listener backlog, or `None` for the OS maximum
    /// (`HTTP_LISTEN_BACKLOG` unset or 0, #4647).
    pub fn http_listen_backlog(&self) -> Option<u32> {
        (self.http_listen_backlog > 0).then_some(self.http_listen_backlog)
    }

    /// Return a `Config` with sensible defaults for unit tests. Equivalent to
    /// `Config::default()` today, but kept as a named constructor so tests read
    /// clearly and any future test-specific tweaks live in one place.
    #[cfg(test)]
    pub fn test_config() -> Self {
        Self::default()
    }

    /// Load configuration from environment variables
    pub fn from_env() -> Result<Self> {
        let guest_access_pin = crate::services::guest_access_policy::parse_env_pin(
            env::var(crate::services::guest_access_policy::GUEST_ACCESS_ENV_VAR)
                .ok()
                .as_deref(),
        );
        let config = Self {
            database_url: secret_or_env("DATABASE_URL")
                .map_err(AppError::Config)?
                .ok_or_else(|| AppError::Config("DATABASE_URL not set".into()))?,
            bind_address: env::var("BIND_ADDRESS").unwrap_or_else(|_| "0.0.0.0:8080".into()),
            log_level: env::var("LOG_LEVEL").unwrap_or_else(|_| "info".into()),
            environment: env::var("ENVIRONMENT").unwrap_or_else(|_| "development".into()),
            storage_backend: env::var("STORAGE_BACKEND").unwrap_or_else(|_| "filesystem".into()),
            storage_path: env::var("STORAGE_PATH").unwrap_or_else(|_| {
                if cfg!(windows) {
                    r"C:\ProgramData\ArtifactKeeper\artifacts".into()
                } else {
                    "/var/lib/artifact-keeper/artifacts".into()
                }
            }),
            s3_bucket: env::var("S3_BUCKET").ok(),
            backup_s3_bucket: env::var("BACKUP_S3_BUCKET").ok(),
            gcs_bucket: env::var("GCS_BUCKET").ok(),
            s3_region: env::var("S3_REGION").ok(),
            s3_endpoint: env::var("S3_ENDPOINT").ok(),
            jwt_secret: secret_or_env("JWT_SECRET")
                .map_err(AppError::Config)?
                .ok_or_else(|| AppError::Config("JWT_SECRET not set".into()))?,
            signature_expiry_seconds: env_parse(
                "SIGNATURE_EXPIRY_SECONDS",
                crate::services::signing_service::DEFAULT_SIGNATURE_EXPIRY_SECONDS,
            ),
            signing_key_rotation_overlap_secs: env_parse(
                "SIGNING_KEY_ROTATION_OVERLAP_SECS",
                crate::services::signing_service::DEFAULT_ROTATION_OVERLAP_SECONDS,
            ),
            signing_auto_migrate_legacy_keys: parse_opt_in_flag(
                env::var("SIGNING_AUTO_MIGRATE_LEGACY_KEYS").ok().as_deref(),
            ),
            jwt_expiration_secs: env_parse("JWT_EXPIRATION_SECS", 86400),
            jwt_access_token_expiry_minutes: env_parse("JWT_ACCESS_TOKEN_EXPIRY_MINUTES", 30),
            jwt_refresh_token_expiry_days: env_parse("JWT_REFRESH_TOKEN_EXPIRY_DAYS", 7),
            oidc_issuer: env::var("OIDC_ISSUER").ok(),
            oidc_client_id: env::var("OIDC_CLIENT_ID").ok(),
            oidc_client_secret: secret_or_env("OIDC_CLIENT_SECRET").map_err(AppError::Config)?,

            ldap_url: env::var("LDAP_URL").ok(),
            ldap_base_dn: env::var("LDAP_BASE_DN").ok(),
            trivy_url: env::var("TRIVY_URL").ok(),
            // Treat an empty value as unset: deployment templates commonly
            // render `TRIVY_ADAPTER_URL=` (present-but-empty) when the feature
            // is off, and registering the image scanner with an empty URL would
            // make every image scan fail closed instead of not running at all.
            trivy_adapter_url: env::var("TRIVY_ADAPTER_URL").ok().filter(|s| !s.is_empty()),
            incus_scanner_enabled: parse_opt_out_flag(
                env::var("INCUS_SCANNER_ENABLED").ok().as_deref(),
            ),
            trivy_ignore_embedded_pom_declarations: parse_opt_in_flag(
                env::var("TRIVY_IGNORE_EMBEDDED_POM_DECLARATIONS")
                    .ok()
                    .as_deref(),
            ),
            scan_token_ttl_seconds: env_parse("SCAN_TOKEN_TTL_SECONDS", 300),
            openscap_url: env::var("OPENSCAP_URL").ok(),
            openscap_profile: env::var("OPENSCAP_PROFILE")
                .ok()
                .filter(|p| !p.trim().is_empty())
                .unwrap_or_else(|| {
                    crate::services::openscap_scanner::DEFAULT_OPENSCAP_PROFILE.into()
                }),
            opensearch_url: env::var("OPENSEARCH_URL").ok(),
            opensearch_username: env::var("OPENSEARCH_USERNAME").ok(),
            opensearch_password: secret_or_env("OPENSEARCH_PASSWORD").map_err(AppError::Config)?,

            opensearch_allow_invalid_certs: matches!(
                env::var("OPENSEARCH_ALLOW_INVALID_CERTS").as_deref(),
                Ok("true" | "1")
            ),
            opensearch_index_prefix: env::var("OPENSEARCH_INDEX_PREFIX").unwrap_or_default(),
            scan_workspace_path: env::var("SCAN_WORKSPACE_PATH").unwrap_or_else(|_| {
                if cfg!(windows) {
                    r"C:\ProgramData\ArtifactKeeper\scan-workspace".into()
                } else {
                    "/scan-workspace".into()
                }
            }),
            demo_mode: matches!(env::var("DEMO_MODE").as_deref(), Ok("true" | "1")),
            // Default to true for zero-impact upgrades; only "false"/"0" disables guests.
            // Any other value (including unset, garbage, or empty) keeps guests enabled.
            // One parse (#867): only `false`/`0` disable guests, as before; the
            // four explicit spellings also pin the runtime setting.
            guest_access_enabled: guest_access_pin.unwrap_or(true),
            guest_access_env_pinned: guest_access_pin.is_some(),
            storage_scrub_interval_secs: env_parse("STORAGE_SCRUB_INTERVAL_SECS", 0),
            storage_scrub_max_objects: env_parse("STORAGE_SCRUB_MAX_OBJECTS", 500),
            storage_scrub_max_bytes: env_parse("STORAGE_SCRUB_MAX_BYTES", 2 << 30),
            // Info-disclosure hardening (#2226): the public /health response
            // hides the git commit SHA and live db-pool internals unless an
            // operator explicitly opts in. Default OFF; only "true"/"1" enables.
            expose_detailed_health: parse_opt_in_flag(
                env::var("EXPOSE_DETAILED_HEALTH").ok().as_deref(),
            ),
            // #4610: OpenSearch gates /readyz only when an operator opts in.
            readyz_require_search: parse_opt_in_flag(
                env::var("READYZ_REQUIRE_SEARCH").ok().as_deref(),
            ),
            // Deployment-aware first-run instruction (#2802): the default
            // setup screen text assumes Docker Compose. Operators on
            // Kubernetes or packaged installs can override it here. Empty or
            // unset leaves the built-in default in place.
            setup_password_hint: env::var("SETUP_PASSWORD_HINT")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            // Info-disclosure hardening (#2226): gRPC server reflection exposes
            // the whole service catalog + schemas to unauthenticated peers, so
            // it is OFF unless explicitly enabled (dev/CI grpcurl tooling).
            grpc_reflection_enabled: parse_opt_in_flag(
                env::var("GRPC_REFLECTION_ENABLED").ok().as_deref(),
            ),
            // Same reasoning for the Swagger UI + OpenAPI document (#3489):
            // an unauthenticated map of every endpoint is opt-in only, and
            // `ENABLE_SWAGGER` is now the sole switch (`ENVIRONMENT` no
            // longer enables it).
            swagger_enabled: parse_opt_in_flag(env::var("ENABLE_SWAGGER").ok().as_deref()),
            // Compatibility-preserving outer gate for the WASM runtime. Only
            // an explicit negative disables plugins; unset/invalid values keep
            // the existing behavior.
            plugins_enabled: parse_opt_out_flag(env::var("PLUGINS_ENABLED").ok().as_deref()),
            terraform_default_repo: parse_optional_repo_key(
                env::var("TERRAFORM_DEFAULT_REPO").ok().as_deref(),
            ),
            terraform_module_codeload_url: parse_codeload_url(
                env::var("TERRAFORM_MODULE_CODELOAD_URL").ok().as_deref(),
            ),
            // Fail-closed supply-chain control: defaults to true so an
            // unsigned WASM plugin cannot be installed out of the box. Only an
            // explicit, recognized negative ("false"/"0", case/whitespace-
            // insensitive) opts out; unset/empty/garbage keeps it required.
            plugins_require_signed: parse_opt_out_flag(
                env::var("PLUGINS_REQUIRE_SIGNED").ok().as_deref(),
            ),
            plugins_require_signed_manifest: parse_opt_in_flag(
                env::var("PLUGINS_REQUIRE_SIGNED_MANIFEST").ok().as_deref(),
            ),
            plugins_trusted_pubkey: env::var("PLUGINS_TRUSTED_PUBKEY")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            // Fail-closed supply-chain control (#4048): defaults to true so a
            // conda attestation that does not cryptographically verify cannot
            // be stored. Only an explicit, recognized negative opts out.
            conda_attestation_require_verified: parse_opt_out_flag(
                env::var("CONDA_ATTESTATION_REQUIRE_VERIFIED")
                    .ok()
                    .as_deref(),
            ),
            conda_attestation_issuers: parse_comma_list_env("CONDA_ATTESTATION_ISSUERS"),
            conda_attestation_identities: parse_comma_list_env("CONDA_ATTESTATION_IDENTITIES"),
            conda_attestation_public_keys: parse_comma_list_env("CONDA_ATTESTATION_PUBLIC_KEYS"),
            peer_instance_name: env::var("PEER_INSTANCE_NAME")
                .unwrap_or_else(|_| "artifact-keeper-local".into()),
            peer_public_endpoint: env::var("PEER_PUBLIC_ENDPOINT")
                .unwrap_or_else(|_| "http://localhost:8080".into()),
            peer_api_key: secret_or_env("PEER_API_KEY")
                .map_err(AppError::Config)?
                .unwrap_or_else(|| {
                    let key = format!("{:032x}", rand::random::<u128>());
                    tracing::warn!(
                        "PEER_API_KEY not set, generated random key. \
                         Set PEER_API_KEY in your environment for stable peer authentication."
                    );
                    key
                }),
            dependency_track_url: env::var("DEPENDENCY_TRACK_URL").ok(),
            // Single source of truth for "DT is wired in". Defaults to false
            // when unset, so DT integration must be explicitly opted into.
            // Accepts "true" / "1" (case-insensitive); anything else (empty,
            // garbage, unset) keeps DT disabled.
            dependency_track_enabled: env::var("DEPENDENCY_TRACK_ENABLED")
                .map(|v| {
                    let v = v.trim().to_lowercase();
                    v == "true" || v == "1"
                })
                .unwrap_or(false),
            // An empty or blank value counts as unset, as in
            // `telemetry::init_tracing` (#4931).
            otel_exporter_otlp_endpoint: env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            otel_service_name: env::var("OTEL_SERVICE_NAME")
                .unwrap_or_else(|_| "artifact-keeper".into()),
            gc_trash_retention_days:
                crate::services::storage_gc_service::clamp_trash_retention_days(env_parse(
                    "GC_TRASH_RETENTION_DAYS",
                    0u32,
                )),
            gc_schedule: env::var("GC_SCHEDULE").unwrap_or_else(|_| "0 0 * * * *".into()),
            storage_stats_schedule: env::var("STORAGE_STATS_SCHEDULE")
                .unwrap_or_else(|_| "0 0 */4 * * *".into()),
            // Blob deletion is the dangerous half of GC. Defaults to false
            // so the scheduled pass dry-runs unless an operator opts in.
            // Accepts "true" / "1" (case-insensitive); anything else
            // (empty, garbage, unset) keeps live blob deletion disabled.
            blob_gc_enabled: parse_opt_in_flag(env::var("BLOB_GC_ENABLED").ok().as_deref()),
            // The Maven flat-object sweep deletes objects whose only catalog
            // record is their attribution row — including rows an operator
            // inserted by hand to repair a fail-closed 404. Same opt-in
            // discipline as blob GC: unset means report-only (#3431).
            maven_flat_gc_enabled: parse_opt_in_flag(
                env::var("MAVEN_FLAT_GC_ENABLED").ok().as_deref(),
            ),
            // Two-phase blob-GC sweep grace (#1660). Clamped to at most 7 days
            // so a fat-fingered enormous value can't silently disable the
            // sweep forever; `0` is allowed (sweep on the next pass).
            blob_gc_sweep_grace_secs: env_parse("BLOB_GC_SWEEP_GRACE_SECS", 3600u64)
                .min(7 * 24 * 60 * 60),
            blob_gc_min_age_secs: resolve_blob_gc_min_age_secs(env_parse(
                "BLOB_GC_MIN_AGE_SECS",
                crate::services::storage_gc_service::MIN_BLOB_AGE_SECS,
            )),
            lifecycle_check_interval_secs: env_parse("LIFECYCLE_CHECK_INTERVAL_SECS", 60),
            stuck_scan_threshold_secs: clamp_stuck_scan_threshold(env_parse(
                "STUCK_SCAN_THRESHOLD_SECS",
                1800,
            )),
            stuck_scan_check_interval_secs: clamp_stuck_scan_interval(env_parse(
                "STUCK_SCAN_CHECK_INTERVAL_SECS",
                600,
            )),
            stuck_scan_reap_limit:
                crate::services::scan_result_service::clamp_stuck_scan_reap_limit(env_parse(
                    "STUCK_SCAN_REAP_LIMIT",
                    1000,
                )),
            scan_queue_enabled: parse_opt_in_flag(env::var("SCAN_QUEUE_ENABLED").ok().as_deref()),
            scan_worker_enabled: parse_opt_out_flag(
                env::var("SCAN_WORKER_ENABLED").ok().as_deref(),
            ),
            scan_worker_concurrency: env::var("SCAN_WORKER_CONCURRENCY")
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
                .filter(|n| *n > 0),
            scan_worker_trivy_adapter_url: env::var("SCAN_WORKER_TRIVY_ADAPTER_URL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            scan_rescan_max_per_day: env_parse("SCAN_RESCAN_MAX_PER_DAY", 0_u64),
            max_upload_size_bytes: env_parse("MAX_UPLOAD_SIZE", 10_737_418_240_u64),
            quotas: QuotaSettings::from_env(),
            allow_local_admin_login: matches!(
                env::var("ALLOW_LOCAL_ADMIN_LOGIN").as_deref(),
                Ok("true" | "1")
            ),
            sso_disable_admin_break_glass: matches!(
                env::var("SSO_DISABLE_ADMIN_BREAK_GLASS").as_deref(),
                Ok("true" | "1")
            ),
            // Default-on kill switch: only an explicit "false"/"0" disables
            // the web UI's silent SSO attempt, so existing deployments get
            // the seamless sign-in without new configuration.
            oidc_silent_sso_enabled: !matches!(
                env::var("OIDC_SILENT_SSO").as_deref(),
                Ok("false" | "0")
            ),
            device_auth: DeviceAuthConfig::from_env(),
            proxy_upstream: ProxyUpstreamSettings::from_env(),
            totp_policy: parse_totp_policy_env(
                env::var(crate::services::totp_policy::TOTP_POLICY_ENV_VAR)
                    .ok()
                    .as_deref(),
            ),
            api_token_expiry_policy: {
                use crate::services::token_expiry_policy as tep;
                tep::ApiTokenExpiryPolicy::from_env_values(
                    env::var(tep::ENV_REQUIRED).ok().as_deref(),
                    env::var(tep::ENV_DAYS_MIN).ok().as_deref(),
                    env::var(tep::ENV_DAYS_MAX).ok().as_deref(),
                    env::var(tep::ENV_DAYS_DEFAULT).ok().as_deref(),
                    env::var(tep::ENV_INCLUDE_SERVICE_ACCOUNTS).ok().as_deref(),
                )
            },
            metrics_port: match env::var("METRICS_PORT") {
                Ok(val) => match val.parse::<u16>() {
                    Ok(port) => Some(port),
                    Err(_) => {
                        tracing::warn!(
                            value = %val,
                            "METRICS_PORT is set but could not be parsed as a valid port \
                             number; unauthenticated metrics listener is disabled"
                        );
                        None
                    }
                },
                Err(_) => None,
            },
            grpc_bind_ip: parse_bind_ip("GRPC_BIND_IP", env::var("GRPC_BIND_IP").ok().as_deref())?,
            metrics_bind_ip: parse_bind_ip(
                "METRICS_BIND_IP",
                env::var("METRICS_BIND_IP").ok().as_deref(),
            )?,
            database_max_connections: env_parse("DATABASE_MAX_CONNECTIONS", 50),
            database_min_connections: env_parse("DATABASE_MIN_CONNECTIONS", 5),
            database_acquire_timeout_secs: env_parse("DATABASE_ACQUIRE_TIMEOUT_SECS", 5),
            database_request_acquire_wait_ms: env::var("DATABASE_REQUEST_ACQUIRE_WAIT_MS")
                .ok()
                .and_then(|v| v.trim().parse().ok()),
            database_probe_connections: env_parse("DATABASE_PROBE_CONNECTIONS", 1),
            database_request_concurrency: env::var("DATABASE_REQUEST_CONCURRENCY")
                .ok()
                .and_then(|v| v.trim().parse().ok()),
            database_request_credentialed_reserve_percent: env_parse::<u8>(
                "DATABASE_REQUEST_CREDENTIALED_RESERVE_PERCENT",
                25,
            )
            .min(100),
            database_request_client_share_percent: env_parse::<u8>(
                "DATABASE_REQUEST_CLIENT_SHARE_PERCENT",
                25,
            )
            .min(100),
            database_idle_timeout_secs: env_parse("DATABASE_IDLE_TIMEOUT_SECS", 600),
            database_max_lifetime_secs: env_parse("DATABASE_MAX_LIFETIME_SECS", 1800),
            database_tcp_keepalives: database_tcp_keepalives_from_env(),
            auth_max_concurrency: env_parse("AUTH_MAX_CONCURRENCY", default_auth_max_concurrency()),
            global_max_concurrency: env_parse("GLOBAL_MAX_CONCURRENCY", 512_usize),
            global_request_timeout_secs: env_parse("GLOBAL_REQUEST_TIMEOUT_SECS", 120_u64),
            proxy_scan_queue_wait_secs: env_parse("AK_PROXY_SCAN_QUEUE_WAIT_SECS", 60_u64),
            http_header_read_timeout_secs: env_parse(
                "HTTP_HEADER_READ_TIMEOUT_SECS",
                DEFAULT_HTTP_HEADER_READ_TIMEOUT_SECS,
            ),
            http_keep_alive_timeout_secs: env_parse(
                "HTTP_KEEP_ALIVE_TIMEOUT_SECS",
                DEFAULT_HTTP_KEEP_ALIVE_TIMEOUT_SECS,
            ),
            http_listen_backlog: env_parse("HTTP_LISTEN_BACKLOG", 0_u32),
            upload_progress_window_secs: env_parse("UPLOAD_PROGRESS_WINDOW_SECS", 60_u64),
            upload_min_progress_bytes: env_parse("UPLOAD_MIN_PROGRESS_BYTES", 16_384_u64),
            upload_max_in_flight_per_principal: env_parse(
                "UPLOAD_MAX_IN_FLIGHT_PER_PRINCIPAL",
                64_usize,
            ),
            rate_limit_enabled: parse_opt_out_flag(env::var("RATE_LIMIT_ENABLED").ok().as_deref()),
            rate_limit_auth_per_window: env_parse("RATE_LIMIT_AUTH_PER_MIN", 120),
            rate_limit_sso_per_window: env_parse(
                "RATE_LIMIT_SSO_PER_MIN",
                env_parse("RATE_LIMIT_AUTH_PER_MIN", 120),
            ),
            rate_limit_api_per_window: env_parse("RATE_LIMIT_API_PER_MIN", 10000),
            rate_limit_registry_per_window: env_parse("RATE_LIMIT_REGISTRY_PER_MIN", 100000),
            rate_limit_registry_per_ip_per_window: env_parse(
                "RATE_LIMIT_REGISTRY_PER_IP_PER_MIN",
                50000,
            ),
            rate_limit_search_per_window: env_parse("RATE_LIMIT_SEARCH_PER_MIN", 300),
            rate_limit_presign_per_window: env_parse("RATE_LIMIT_PRESIGN_PER_MIN", 30),
            rate_limit_login_global_per_window: env_parse(
                "RATE_LIMIT_LOGIN_GLOBAL_PER_WINDOW",
                8192,
            ),
            rate_limit_login_per_window: env_parse("RATE_LIMIT_LOGIN_PER_WINDOW", 10),
            rate_limit_login_window_secs: env_parse("RATE_LIMIT_LOGIN_WINDOW_SECS", 900),
            rate_limit_login_failed_per_ip_per_window: env_parse(
                "RATE_LIMIT_LOGIN_FAILED_PER_IP_PER_WINDOW",
                30,
            ),
            rate_limit_login_failed_per_ip_window_secs: env_parse(
                "RATE_LIMIT_LOGIN_FAILED_PER_IP_WINDOW_SECS",
                300,
            ),
            rate_limit_password_change_per_window: env_parse(
                "RATE_LIMIT_PASSWORD_CHANGE_PER_WINDOW",
                5,
            ),
            rate_limit_password_change_window_secs: env_parse(
                "RATE_LIMIT_PASSWORD_CHANGE_WINDOW_SECS",
                900,
            ),
            rate_limit_window_secs: env_parse("RATE_LIMIT_WINDOW_SECS", 60),
            rate_limit_exempt_usernames: env::var("RATE_LIMIT_EXEMPT_USERNAMES")
                .ok()
                .map(|s| {
                    s.split(',')
                        .map(|u| u.trim().to_string())
                        .filter(|u| !u.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
            rate_limit_exempt_service_accounts: matches!(
                env::var("RATE_LIMIT_EXEMPT_SERVICE_ACCOUNTS").as_deref(),
                Ok("true" | "1")
            ),
            rate_limit_trusted_cidrs: parse_cidr_list_env("RATE_LIMIT_TRUSTED_CIDRS"),
            rate_limit_trusted_proxy_cidrs: parse_cidr_list_env("RATE_LIMIT_TRUSTED_PROXY_CIDRS"),
            xff_trusted_for_authz: matches!(
                env::var("XFF_TRUSTED_FOR_AUTHZ").as_deref(),
                Ok("true" | "1")
            ),
            account_lockout_threshold: env_parse("ACCOUNT_LOCKOUT_THRESHOLD", 5),
            account_lockout_duration_minutes: env_parse("ACCOUNT_LOCKOUT_DURATION_MINUTES", 30),
            quarantine_enabled: matches!(
                env::var("QUARANTINE_ENABLED").as_deref(),
                Ok("true" | "1")
            ),
            quarantine_duration_minutes: env_parse("QUARANTINE_DURATION_MINUTES", 60).max(1),
            password_history_count: env_parse::<u32>("PASSWORD_HISTORY_COUNT", 0).min(24),
            password_expiry_days: env_parse("PASSWORD_EXPIRY_DAYS", 0).min(3650),
            password_expiry_warning_days: {
                let raw =
                    env::var("PASSWORD_EXPIRY_WARNING_DAYS").unwrap_or_else(|_| "14,7,1".into());
                let mut days: Vec<u32> = raw
                    .split(',')
                    .filter_map(|s| s.trim().parse::<u32>().ok())
                    .filter(|&d| d > 0)
                    .collect();
                days.sort_unstable();
                days.dedup();
                days
            },
            password_expiry_check_interval_secs: env_parse(
                "PASSWORD_EXPIRY_CHECK_INTERVAL_SECS",
                3600,
            ),
            password_min_length: env_parse("PASSWORD_MIN_LENGTH", 8),
            password_max_length: env_parse("PASSWORD_MAX_LENGTH", 128),
            password_require_uppercase: matches!(
                env::var("PASSWORD_REQUIRE_UPPERCASE").as_deref(),
                Ok("true" | "1")
            ),
            password_require_lowercase: matches!(
                env::var("PASSWORD_REQUIRE_LOWERCASE").as_deref(),
                Ok("true" | "1")
            ),
            password_require_digit: matches!(
                env::var("PASSWORD_REQUIRE_DIGIT").as_deref(),
                Ok("true" | "1")
            ),
            password_require_special: matches!(
                env::var("PASSWORD_REQUIRE_SPECIAL").as_deref(),
                Ok("true" | "1")
            ),
            password_min_strength: {
                let raw = env_parse::<u8>("PASSWORD_MIN_STRENGTH", 0);
                raw.min(4)
            },
            presigned_downloads_enabled: matches!(
                env::var("PRESIGNED_DOWNLOADS_ENABLED").as_deref(),
                Ok("true" | "1")
            ),
            presigned_download_expiry_secs: presigned_download_expiry_from_env(),
            download_verify_checksums: !matches!(
                env::var("DOWNLOAD_VERIFY_CHECKSUMS").as_deref(),
                Ok("false" | "0")
            ),
            oci_presign_repair_check_interval_secs: env_parse(
                "OCI_PRESIGN_REPAIR_CHECK_INTERVAL_SECS",
                24 * 60 * 60,
            ),
            proxy_singleflight_advisory_locks_enabled: matches!(
                env::var("PROXY_SINGLEFLIGHT_ADVISORY_LOCKS_ENABLED").as_deref(),
                Ok("true" | "1")
            ),
            proxy_singleflight_lock_poll_interval_ms: env_parse(
                "PROXY_SINGLEFLIGHT_LOCK_POLL_INTERVAL_MS",
                200,
            ),
            proxy_singleflight_lock_wait_timeout_secs: env_parse(
                "PROXY_SINGLEFLIGHT_LOCK_WAIT_TIMEOUT_SECS",
                65,
            ),
            // Instance-wide default for the stale-if-error grace window (#4581).
            // Clamped to the documented `[0, MAX]` range so a negative or
            // absurd value can neither disable the bound silently by underflow
            // nor pin stale content forever. A repository may still override it
            // downward (including to 0) with the per-repository endpoint.
            proxy_stale_if_error_grace_secs: env_parse(
                "PROXY_STALE_IF_ERROR_GRACE_SECS",
                crate::services::cache_classifier::STALE_IF_ERROR_GRACE_SECS,
            )
            .clamp(
                0,
                crate::services::cache_classifier::STALE_IF_ERROR_GRACE_MAX_SECS,
            ),
            audit_upstream_fetches: env_parse(
                "AUDIT_UPSTREAM_FETCHES",
                UpstreamFetchAuditMode::Off,
            ),
            // Clamped like the other operator knobs (cf. `blob_gc_sweep_grace_secs`
            // above) so a fat-fingered enormous value can't pin a 404 on a
            // freshly published tag -- the resolver consults this cache ahead of
            // the local `oci_blobs`/`oci_tags` lookups -- or freeze the cache at
            // its cap, since the insert path only ever evicts past-TTL entries.
            // `0` is allowed and disables the cache.
            oci_virtual_negative_cache_ttl_ms: env_parse(
                "OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS",
                DEFAULT_OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS,
            )
            .min(MAX_OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS),
            oci_virtual_negative_cache_max_entries: env_parse(
                "OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES",
                DEFAULT_OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES,
            )
            .min(MAX_OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES),
            // Same clamp discipline as the OCI knobs above: an oversized TTL
            // would pin "member does not have the package" past the proxy
            // layer's own 45 s negative window (a package newly published
            // upstream would stay invisible), and an oversized cap would
            // unbound the cache's memory. `0` is allowed and disables it.
            npm_virtual_negative_cache_ttl_ms: env_parse(
                "NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS",
                DEFAULT_NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS,
            )
            .min(MAX_NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS),
            npm_virtual_negative_cache_max_entries: env_parse(
                "NPM_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES",
                DEFAULT_NPM_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES,
            )
            .min(MAX_NPM_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES),
            smtp_host: env::var("SMTP_HOST").ok().filter(|s| !s.is_empty()),
            smtp_port: env_parse("SMTP_PORT", 587),
            smtp_username: env::var("SMTP_USERNAME").ok().filter(|s| !s.is_empty()),
            smtp_password: secret_or_env("SMTP_PASSWORD")
                .map_err(AppError::Config)?
                .filter(|s| !s.is_empty()),

            smtp_from_address: env::var("SMTP_FROM_ADDRESS")
                .unwrap_or_else(|_| "noreply@artifact-keeper.local".into()),
            smtp_tls_mode: {
                let mode = env::var("SMTP_TLS_MODE")
                    .unwrap_or_else(|_| "starttls".into())
                    .to_lowercase();
                match mode.as_str() {
                    "starttls" | "starttls-opportunistic" | "tls" | "none" => mode,
                    _ => {
                        tracing::warn!(
                            value = %mode,
                            "SMTP_TLS_MODE has an unrecognized value, falling back to \"starttls\""
                        );
                        "starttls".into()
                    }
                }
            },
            smtp_tls_ca_cert: smtp_tls_ca_cert_from_env().map(|(v, _)| v),
            smtp_tls_ca_cert_source: smtp_tls_ca_cert_from_env().map(|(_, src)| src),
            smtp_tls_skip_verify: env::var("SMTP_TLS_SKIP_VERIFY")
                .map(|v| {
                    let v = v.trim().to_lowercase();
                    v == "true" || v == "1"
                })
                .unwrap_or(false),
            // On by default; only an explicit, recognized negative disables
            // the npm computed-packument cache (#2162).
            npm_packument_cache_enabled: parse_opt_out_flag(
                env::var("NPM_PACKUMENT_CACHE_ENABLED").ok().as_deref(),
            ),
            npm_packument_cache_fresh_ttl_secs: env_parse(
                "NPM_PACKUMENT_CACHE_FRESH_TTL_SECS",
                crate::services::npm_packument_cache::NPM_PACKUMENT_FRESH_TTL_DEFAULT_SECS,
            ),
            npm_packument_cache_stale_max_secs: env_parse(
                "NPM_PACKUMENT_CACHE_STALE_MAX_SECS",
                crate::services::npm_packument_cache::NPM_PACKUMENT_STALE_MAX_DEFAULT_SECS,
            ),
            // Treat an empty value as unset, mirroring TRIVY_ADAPTER_URL:
            // deployment templates commonly render the var present-but-empty
            // when the shared cache is off.
            npm_packument_cache_redis_url: env::var("NPM_PACKUMENT_CACHE_REDIS_URL")
                .ok()
                .filter(|s| !s.is_empty()),
            // On by default; only an explicit, recognized negative disables
            // the npm attestation negative cache (#3764).
            npm_attestation_negative_cache_enabled: parse_opt_out_flag(
                env::var("NPM_ATTESTATION_NEGATIVE_CACHE_ENABLED")
                    .ok()
                    .as_deref(),
            ),
            npm_attestation_negative_cache_ttl_secs: env_parse(
                "NPM_ATTESTATION_NEGATIVE_CACHE_TTL_SECS",
                crate::services::npm_attestation_cache::NPM_ATTESTATION_NEGATIVE_TTL_DEFAULT_SECS,
            ),
            // Off by default; only an explicit, recognized positive enables
            // the npm replication-feed consumer (#2249).
            npm_upstream_feed_enabled: parse_opt_in_flag(
                env::var("NPM_UPSTREAM_FEED_ENABLED").ok().as_deref(),
            ),
            npm_upstream_feed_url: env::var("NPM_UPSTREAM_FEED_URL")
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    crate::services::upstream_feed::NPM_REPLICATION_FEED_DEFAULT_URL.into()
                }),
            // Off by default; only an explicit `true`/`1` pauses (#5288).
            upstream_jobs_paused: parse_opt_in_flag(
                env::var("UPSTREAM_JOBS_PAUSED").ok().as_deref(),
            ),
        };

        config.validate_jwt_secret()?;
        config.validate_storage_backend()?;
        config.validate_storage_paths()?;

        Ok(config)
    }

    /// Validate that JWT_SECRET meets minimum security requirements.
    ///
    /// A weak, low-entropy, or placeholder signing secret makes every issued
    /// token forgeable, so it is rejected as a hard error in *every* environment
    /// — the process refuses to start rather than serve with a guessable key.
    /// There is intentionally no `ENVIRONMENT`-gated relaxation: dev and test
    /// must use a strong secret too (or construct `Config` directly, which skips
    /// this `from_env`-only check). Detection lives in the pure, unit-testable
    /// [`jwt_secret_strength_error`] helper.
    fn validate_jwt_secret(&self) -> Result<()> {
        if let Some(reason) = jwt_secret_strength_error(&self.jwt_secret) {
            return Err(AppError::Config(format!(
                "JWT_SECRET is unsuitable: {reason} \
                 Generate a secure random secret (e.g. `openssl rand -base64 48`; \
                 a 64-character hex secret from `openssl rand -hex 32` is also accepted)."
            )));
        }
        Ok(())
    }

    /// Validate that `STORAGE_BACKEND` names a recognized backend.
    ///
    /// An unrecognized value (a typo such as `gcs-prod`, or `s3 ` with a stray
    /// trailing space) must never reach runtime. `main.rs` selects the primary
    /// backend with a `match` whose catch-all arm silently falls back to the
    /// filesystem backend, so a typo boots green while the deployment believes
    /// it is running a cloud object store. Worse, [`backend_is_repo_isolated`]
    /// keys the #2504 cross-tenant isolation guards off this exact string, so a
    /// silent mismatch runs the wrong store with the wrong isolation semantics.
    /// Reject the misconfiguration at startup instead. This is a
    /// `from_env`-only check (like [`Config::validate_jwt_secret`]);
    /// constructing `Config` directly skips it. Detection lives in the pure,
    /// unit-testable [`storage_backend_error`] helper.
    ///
    /// [`backend_is_repo_isolated`]: crate::storage::backend_is_repo_isolated
    fn validate_storage_backend(&self) -> Result<()> {
        if let Some(message) = storage_backend_error(&self.storage_backend) {
            return Err(AppError::Config(message));
        }
        Ok(())
    }

    /// Validate that the filesystem storage paths are absolute.
    ///
    /// The `filesystem` backend uses `storage_path` (and the scanner uses
    /// `scan_workspace_path`) as a base directory that every blob/key is joined
    /// onto. A relative value resolves against the process working directory at
    /// runtime, so artifacts and scan workspaces silently land somewhere other
    /// than the intended location depending on where the process was launched.
    /// Reject such an operator misconfiguration at startup rather than serve
    /// from an unintended directory. Object stores (`s3`/`gcs`) treat
    /// `storage_path` as an object-key prefix that may be empty or relative, so
    /// the check applies only to the `filesystem` backend. This is a
    /// `from_env`-only check (like [`validate_jwt_secret`]); constructing
    /// `Config` directly skips it. Detection lives in the pure, unit-testable
    /// [`storage_path_error`] helper.
    fn validate_storage_paths(&self) -> Result<()> {
        if let Some(message) = storage_path_error(
            &self.storage_backend,
            &self.storage_path,
            &self.scan_workspace_path,
        ) {
            return Err(AppError::Config(message));
        }
        Ok(())
    }
}

/// Known throwaway / placeholder JWT secrets that must never reach production.
/// Kept lowercase; comparison is case-insensitive in `jwt_secret_warnings`.
const KNOWN_PLACEHOLDERS: &[&str] = &[
    "change-me-in-production-please",
    "change-this-in-production-use-at-least-32-bytes",
    "change-me",
    "changeme",
    "secret",
    "jwt-secret",
    "jwt_secret",
    "my-secret",
    "mysecret",
    // NB: well-known doc-example secrets (e.g. the jwt.io sample) are
    // intentionally NOT listed here as literals — the low-entropy heuristic
    // below already flags them, and listing them trips secret scanners.
    "supersecret",
    "super-secret",
    "test-secret",
    "testsecret",
    "dev-secret",
    "development",
    "password",
    "insecure",
    "todo",
    "placeholder",
];

/// Weak/guessable fragments that must never appear *anywhere inside* a signing
/// secret. Unlike [`KNOWN_PLACEHOLDERS`] (which match the whole value) these are
/// tested as case-insensitive substrings, so a long-enough secret that merely
/// embeds one of them — e.g. a CI/test value built from these words — is still
/// rejected. Kept lowercase; the caller lowercases the secret before matching.
const WEAK_SUBSTRINGS: &[&str] = &[
    "change-me",
    "change-this",
    "placeholder",
    "redteam",
    "test-secret",
    "secret-key",
    "your-secret",
    "your_jwt",
    "example",
    "insecure",
    "default",
];

/// A specific weakness detected in a JWT secret. Pure data so the detection
/// logic is unit-testable without touching the environment or a logger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JwtSecretWarning {
    /// Fewer than 32 characters.
    TooShort,
    /// Matches a well-known placeholder/throwaway value.
    KnownPlaceholder,
    /// Low entropy: under [`MIN_JWT_SECRET_ENTROPY_BITS`] estimated bits, or
    /// an obvious repeat/sequence.
    LowEntropy,
}

impl JwtSecretWarning {
    fn message(self) -> &'static str {
        match self {
            JwtSecretWarning::TooShort => "it is shorter than 32 characters.",
            JwtSecretWarning::KnownPlaceholder => "it is a known placeholder/default value.",
            JwtSecretWarning::LowEntropy => {
                "it has low entropy (under 128 estimated bits, or an obvious repeat or sequence)."
            }
        }
    }
}

/// Pure secret-strength check. Returns the list of weaknesses found, in a
/// stable order, or an empty vec for a strong secret. Shared by production
/// (hard-fail) and non-production (warn-only) paths so behavior matches.
pub(crate) fn jwt_secret_warnings(secret: &str) -> Vec<JwtSecretWarning> {
    let mut warnings = Vec::new();

    if secret.len() < 32 {
        warnings.push(JwtSecretWarning::TooShort);
    }

    let lower = secret.to_lowercase();
    if KNOWN_PLACEHOLDERS.contains(&lower.as_str())
        || WEAK_SUBSTRINGS.iter().any(|frag| lower.contains(frag))
    {
        warnings.push(JwtSecretWarning::KnownPlaceholder);
    }

    if is_low_entropy(secret) {
        warnings.push(JwtSecretWarning::LowEntropy);
    }

    warnings
}

/// Pure secret-strength gate. Returns `Some(reason)` describing the first
/// weakness found in `secret`, or `None` if the secret is strong enough to
/// sign tokens with. Thin wrapper over [`jwt_secret_warnings`] used by the
/// startup `from_env` check so callers get a single, ready-to-surface message.
pub(crate) fn jwt_secret_strength_error(secret: &str) -> Option<&'static str> {
    jwt_secret_warnings(secret).first().map(|w| w.message())
}

/// Storage backends recognized by `STORAGE_BACKEND`.
///
/// `filesystem` gives each repository a physically isolated key space;
/// `s3`, `gcs`, and `azure` are shared cloud object stores. These are exactly
/// the values `main.rs` builds a primary backend for — any other value is an
/// operator misconfiguration. Kept as a single source of truth so the validator
/// and its error message never drift from the set of backends the binary can
/// actually construct.
pub(crate) const SUPPORTED_STORAGE_BACKENDS: [&str; 4] = ["filesystem", "s3", "gcs", "azure"];

/// Pure validator for `STORAGE_BACKEND`. Returns `Some(message)` naming the
/// offending value and listing [`SUPPORTED_STORAGE_BACKENDS`] when the value is
/// not recognized, or `None` when it is one of the supported backends.
///
/// Used by the startup `from_env` check so an unrecognized value fails fast
/// instead of silently falling back to the filesystem backend (see
/// [`Config::validate_storage_backend`] for why that silent fallback is unsafe).
pub(crate) fn storage_backend_error(storage_backend: &str) -> Option<String> {
    if SUPPORTED_STORAGE_BACKENDS.contains(&storage_backend) {
        return None;
    }
    Some(format!(
        "STORAGE_BACKEND=`{storage_backend}` is not a recognized storage backend. \
         Supported values are: {}. An unrecognized value silently falls back to the \
         `filesystem` backend at startup, so the service would run the wrong store \
         while looking healthy and the #2504 cross-tenant isolation guards \
         (keyed off the backend name) would apply the wrong semantics; set \
         STORAGE_BACKEND to one of the supported values.",
        SUPPORTED_STORAGE_BACKENDS.join(", ")
    ))
}

/// Pure filesystem-storage path gate. Returns `Some(message)` describing the
/// first offending path (naming the env var and value), or `None` if the paths
/// are acceptable for the selected backend.
///
/// Only the `filesystem` backend uses `storage_path`/`scan_workspace_path` as
/// local base directories that keys are joined onto, so a relative value there
/// resolves against the process working directory at runtime. Object stores
/// (`s3`/`gcs`) treat `storage_path` as an object-key prefix that may be empty
/// or relative, so the check is skipped for them — gating only when the backend
/// is `filesystem`. Used by the startup `from_env` check so the caller gets a
/// single, ready-to-surface message; `Path::is_absolute` keeps the rule correct
/// on the running platform.
pub(crate) fn storage_path_error(
    storage_backend: &str,
    storage_path: &str,
    scan_workspace_path: &str,
) -> Option<String> {
    // Only the filesystem backend treats these as local base directories; this
    // mirrors the exact backend-selection match in StorageService.
    if storage_backend != "filesystem" {
        return None;
    }

    for (var, value) in [
        ("STORAGE_PATH", storage_path),
        ("SCAN_WORKSPACE_PATH", scan_workspace_path),
    ] {
        if !Path::new(value).is_absolute() {
            return Some(format!(
                "{var} must be an absolute path when STORAGE_BACKEND=filesystem, \
                 but got `{value}`. A relative path resolves against the process \
                 working directory at runtime, so artifacts would be stored in an \
                 unintended location; set it to an absolute path \
                 (e.g. /var/lib/artifact-keeper/artifacts)."
            ));
        }
    }

    None
}

/// Minimum estimated entropy, in bits, of a JWT signing secret.
///
/// 128 bits is what 32 hex characters (`openssl rand -hex 16`) carry, and is
/// far beyond brute force for an HMAC key. `openssl rand -hex 32` (256 bits)
/// and `openssl rand -base64 48` (384 bits) clear it comfortably.
const MIN_JWT_SECRET_ENTROPY_BITS: f64 = 128.0;

/// Heuristic low-entropy detector for JWT secrets.
///
/// Estimates the secret's entropy as `length × log2(alphabet)` (see
/// [`estimated_entropy_bits`]) and flags it below
/// [`MIN_JWT_SECRET_ENTROPY_BITS`]. Two structural patterns the estimate cannot
/// see are flagged as well: an obvious monotonic character sequence over the
/// whole string (e.g. "abcdefgh...", "12345678..."), and a short unit repeated
/// ("aaaa...", "abab...", "0123456789abcdef" four times), which carries no more
/// entropy than one copy of the unit and so is estimated over that unit alone.
///
/// Before #4211 this rejected any secret with fewer than 16 distinct
/// characters. A hex secret can have at most 16, and a random 64-character one
/// misses at least one hex digit about a quarter of the time, so roughly one in
/// four `openssl rand -hex 32` secrets stopped the backend from starting.
fn is_low_entropy(secret: &str) -> bool {
    let chars: Vec<char> = secret.chars().collect();
    if chars.is_empty() {
        return true;
    }

    // Obvious monotonic run over the whole string (ascending or descending by 1),
    // e.g. the lowercase alphabet immediately followed by the ten digits.
    let is_run = |step: i32| {
        chars
            .windows(2)
            .all(|w| (w[1] as i32 - w[0] as i32) == step)
    };
    if chars.len() >= 2 && (is_run(1) || is_run(-1)) {
        return true;
    }

    let unit = &chars[..repeating_unit_len(&chars)];
    estimated_entropy_bits(unit) < MIN_JWT_SECRET_ENTROPY_BITS
}

/// Length of the shortest unit whose repetition (at least twice, the last copy
/// possibly truncated) spells out `chars`, or `chars.len()` when there is none.
/// A single repeated character has unit length 1.
fn repeating_unit_len(chars: &[char]) -> usize {
    (1..=chars.len() / 2)
        .find(|&period| chars[period..].iter().zip(chars).all(|(a, b)| a == b))
        .unwrap_or(chars.len())
}

/// Estimated entropy of `chars`, in bits, assuming each character was drawn
/// uniformly and independently from the alphabet its character classes imply
/// ([`secret_alphabet_size`]): 4 bits per character for hex, 6 for base64 or
/// base64url, up to log2(95) for printable ASCII.
///
/// The class alone would over-credit a string drawn from a handful of symbols
/// that happen to fall in a large class (40 characters from "abcde" are all
/// hex digits). So when the number of distinct characters is under half of
/// what uniform draws from the class would be expected to show, the observed
/// distinct count is used as the alphabet instead. For genuinely random
/// secrets of 32+ characters that fallback fires with probability below 1e-9.
fn estimated_entropy_bits(chars: &[char]) -> f64 {
    let len = chars.len() as f64;
    let alphabet = secret_alphabet_size(chars) as f64;
    let distinct = chars.iter().collect::<std::collections::HashSet<_>>().len() as f64;
    let expected_distinct = alphabet * (1.0 - (1.0 - 1.0 / alphabet).powf(len));
    let effective = if distinct * 2.0 < expected_distinct {
        distinct
    } else {
        alphabet
    };
    len * effective.log2()
}

/// Size of the alphabet the characters of a secret were plausibly drawn from,
/// judged by the character classes it uses: 10 for decimal digits only, 16 for
/// hex only (either case), otherwise the sum of the classes present —
/// lowercase (26), uppercase (26), digits (10), plus 2 when the only other
/// characters are base64/base64url symbols (`+ / - _`, with `=` padding), or
/// 33 for any other punctuation or non-ASCII character. Base64 therefore
/// comes out at 64 and printable ASCII at 95.
fn secret_alphabet_size(chars: &[char]) -> usize {
    if chars.iter().all(char::is_ascii_digit) {
        return 10;
    }
    if chars.iter().all(char::is_ascii_hexdigit) {
        return 16;
    }

    let mut size = 0;
    if chars.iter().any(char::is_ascii_lowercase) {
        size += 26;
    }
    if chars.iter().any(char::is_ascii_uppercase) {
        size += 26;
    }
    if chars.iter().any(char::is_ascii_digit) {
        size += 10;
    }
    let mut symbols = chars
        .iter()
        .filter(|c| !c.is_ascii_alphanumeric())
        .peekable();
    if symbols.peek().is_some() {
        if symbols.all(|c| matches!(c, '+' | '/' | '-' | '_' | '=')) {
            size += 2;
        } else {
            size += 33;
        }
    }
    size
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {

    /// #4182: the admission slots follow the pool unless pinned.
    #[test]
    fn request_slots_default_to_four_per_pool_connection_4182() {
        let derived = Config {
            database_max_connections: 20,
            database_request_concurrency: None,
            ..Config::default()
        };
        assert_eq!(derived.database_request_slots(), 80);
        assert_eq!(Config::default().database_request_slots(), 200);
        let pinned = Config {
            database_request_concurrency: Some(7),
            ..derived.clone()
        };
        assert_eq!(pinned.database_request_slots(), 7);
        let off = Config {
            database_request_concurrency: Some(0),
            ..derived
        };
        assert_eq!(off.database_request_slots(), 0);
    }

    /// #4182: the gate's wait follows the pool's acquire timeout unless set.
    #[test]
    fn request_wait_defaults_to_the_acquire_timeout_4182() {
        assert_eq!(Config::default().database_request_wait_ms(), 5_000);
        let slower = Config {
            database_acquire_timeout_secs: 12,
            ..Config::default()
        };
        assert_eq!(slower.database_request_wait_ms(), 12_000);
        let pinned = Config {
            database_request_acquire_wait_ms: Some(500),
            ..slower.clone()
        };
        assert_eq!(pinned.database_request_wait_ms(), 500);
        let off = Config {
            database_request_acquire_wait_ms: Some(0),
            ..slower
        };
        assert_eq!(off.database_request_wait_ms(), 0);
    }

    use super::*;
    use std::sync::Mutex;

    // Retained for ordering stability between tests in THIS module that read
    // and write the same keys. It is no longer what keeps env changes from
    // escaping: as of #3191 `env` here is `super::test_env`, a thread-local
    // overlay, so nothing these tests write is visible to any other thread in
    // the first place. Removing this mutex would be a safe, separate cleanup.
    static ENV_MUTEX: Mutex<()> = Mutex::new(());

    // These tests point the sentinel `DATABASE_URL` at `127.0.0.1:1` — a port
    // nothing listens on, so a connect is refused instantly rather than
    // hanging against whatever squats on :5432.
    //
    // Before #3191 that sentinel was written to the process-global environment,
    // so any DB-backed test starting elsewhere in the suite could observe it
    // through `testing::require_db_url()` and fail with `Connection refused
    // (os error 111)`. ENV_MUTEX did not prevent that, because those tests
    // never took it. The thread-local overlay now confines the sentinel to the
    // thread that set it, which is what actually closes the race.
    /// Restore an env var to a previously captured value (or remove it if it
    /// was unset), so env-mutating tests do not leak state within this thread.
    fn restore_env(key: &str, saved: Option<String>) {
        match saved {
            Some(v) => env::set_var(key, v),
            None => env::remove_var(key),
        }
    }

    // -----------------------------------------------------------------------
    // parse_opt_in_flag (pure; blob GC opt-in, #1408)
    // -----------------------------------------------------------------------

    #[test]
    fn parse_opt_in_flag_truth_table() {
        // Affirmatives (case-insensitive, trimmed) enable.
        assert!(parse_opt_in_flag(Some("true")));
        assert!(parse_opt_in_flag(Some("TRUE")));
        assert!(parse_opt_in_flag(Some("  True  ")));
        assert!(parse_opt_in_flag(Some("1")));
        // Everything else — including unset — stays off. Safety-critical:
        // blob deletion must never enable by accident.
        assert!(!parse_opt_in_flag(None));
        assert!(!parse_opt_in_flag(Some("")));
        assert!(!parse_opt_in_flag(Some("false")));
        assert!(!parse_opt_in_flag(Some("0")));
        assert!(!parse_opt_in_flag(Some("yes")));
        assert!(!parse_opt_in_flag(Some("on")));
        assert!(!parse_opt_in_flag(Some("2")));
        assert!(!parse_opt_in_flag(Some("garbage")));
    }

    // -----------------------------------------------------------------------
    // parse_opt_out_flag (pure; RATE_LIMIT_ENABLED opt-out, #1602)
    // -----------------------------------------------------------------------

    #[test]
    fn parse_opt_out_flag_truth_table() {
        // Default ON: unset, empty, or any unrecognized value stays enabled.
        assert!(parse_opt_out_flag(None));
        assert!(parse_opt_out_flag(Some("")));
        assert!(parse_opt_out_flag(Some("true")));
        assert!(parse_opt_out_flag(Some("1")));
        assert!(parse_opt_out_flag(Some("yes")));
        assert!(parse_opt_out_flag(Some("garbage")));
        // Only explicit, recognized negatives (case/whitespace-insensitive)
        // turn it off.
        assert!(!parse_opt_out_flag(Some("false")));
        assert!(!parse_opt_out_flag(Some("FALSE")));
        assert!(!parse_opt_out_flag(Some("  False  ")));
        assert!(!parse_opt_out_flag(Some("0")));
    }

    #[test]
    fn test_config_incus_scanner_defaults_enabled_and_can_be_disabled() {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("INCUS_SCANNER_ENABLED").ok();
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);

        env::remove_var("INCUS_SCANNER_ENABLED");
        let default_config = Config::from_env().expect("config should load");
        env::set_var("INCUS_SCANNER_ENABLED", "false");
        let disabled_config = Config::from_env().expect("config should load");

        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("INCUS_SCANNER_ENABLED", saved_flag);

        assert!(
            default_config.incus_scanner_enabled,
            "the Incus scanner must remain enabled when the flag is unset"
        );
        assert!(
            !disabled_config.incus_scanner_enabled,
            "INCUS_SCANNER_ENABLED=false must disable Incus scanner construction"
        );
    }

    /// #6233: `TRIVY_IGNORE_EMBEDDED_POM_DECLARATIONS` is opt-in: off by
    /// default (today's behaviour), on only for an explicit `true`/`1`.
    #[test]
    fn test_config_trivy_ignore_embedded_pom_declarations_is_opt_in_6233() {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("TRIVY_IGNORE_EMBEDDED_POM_DECLARATIONS").ok();
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);

        env::remove_var("TRIVY_IGNORE_EMBEDDED_POM_DECLARATIONS");
        let default_config = Config::from_env().expect("config should load");
        env::set_var("TRIVY_IGNORE_EMBEDDED_POM_DECLARATIONS", "true");
        let enabled_config = Config::from_env().expect("config should load");

        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("TRIVY_IGNORE_EMBEDDED_POM_DECLARATIONS", saved_flag);

        assert!(!default_config.trivy_ignore_embedded_pom_declarations);
        assert!(!Config::default().trivy_ignore_embedded_pom_declarations);
        assert!(enabled_config.trivy_ignore_embedded_pom_declarations);
    }

    /// #5288: `UPSTREAM_JOBS_PAUSED` is opt-in; only `true`/`1` pauses the
    /// scheduled upstream jobs, so defaults are unchanged.
    #[test]
    fn test_config_upstream_jobs_paused_is_opt_in() {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let saved: Vec<(&str, Option<String>)> =
            ["DATABASE_URL", "JWT_SECRET", "UPSTREAM_JOBS_PAUSED"]
                .into_iter()
                .map(|k| (k, env::var(k).ok()))
                .collect();
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        let mut observed = Vec::new();
        for value in [None, Some("false"), Some("yes"), Some("TRUE"), Some("1")] {
            match value {
                Some(v) => env::set_var("UPSTREAM_JOBS_PAUSED", v),
                None => env::remove_var("UPSTREAM_JOBS_PAUSED"),
            }
            observed.push(Config::from_env().expect("config").upstream_jobs_paused);
        }
        for (key, value) in saved {
            restore_env(key, value);
        }
        assert_eq!(observed, vec![false, false, false, true, true]);
        assert!(!Config::default().upstream_jobs_paused);
    }

    #[test]
    fn test_config_rate_limit_enabled_by_default() {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("RATE_LIMIT_ENABLED").ok();
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::remove_var("RATE_LIMIT_ENABLED");
        let config = Config::from_env().expect("config should load");
        // Restore BEFORE asserting: a leaked `DATABASE_URL` outlives this
        // test and re-routes every later DB-gated test in the process from
        // "skip cleanly" to "connect to a bogus localhost database" (#2986).
        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("RATE_LIMIT_ENABLED", saved_flag);
        assert!(
            config.rate_limit_enabled,
            "rate limiting must be ON by default (#1602)"
        );
    }

    #[test]
    fn test_config_rate_limit_disabled_via_env() {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("RATE_LIMIT_ENABLED").ok();
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("RATE_LIMIT_ENABLED", "false");
        let config = Config::from_env().expect("config should load");
        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("RATE_LIMIT_ENABLED", saved_flag);
        assert!(
            !config.rate_limit_enabled,
            "RATE_LIMIT_ENABLED=false must disable rate limiting"
        );
    }

    #[test]
    fn test_config_login_rate_limit_env_override() {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("RATE_LIMIT_LOGIN_PER_WINDOW", "3");
        env::set_var("RATE_LIMIT_LOGIN_WINDOW_SECS", "600");
        let config = Config::from_env().expect("config should load");
        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        env::remove_var("RATE_LIMIT_LOGIN_PER_WINDOW");
        env::remove_var("RATE_LIMIT_LOGIN_WINDOW_SECS");
        assert_eq!(
            config.rate_limit_login_per_window, 3,
            "RATE_LIMIT_LOGIN_PER_WINDOW must override the per-key login budget"
        );
        assert_eq!(
            config.rate_limit_login_window_secs, 600,
            "RATE_LIMIT_LOGIN_WINDOW_SECS must override the login window length"
        );
    }

    #[test]
    fn test_config_registry_rate_limit_env_override() {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_principal = env::var("RATE_LIMIT_REGISTRY_PER_MIN").ok();
        let saved_ip = env::var("RATE_LIMIT_REGISTRY_PER_IP_PER_MIN").ok();
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("RATE_LIMIT_REGISTRY_PER_MIN", "17");
        env::set_var("RATE_LIMIT_REGISTRY_PER_IP_PER_MIN", "5");
        let config = Config::from_env().expect("config should load");
        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("RATE_LIMIT_REGISTRY_PER_MIN", saved_principal);
        restore_env("RATE_LIMIT_REGISTRY_PER_IP_PER_MIN", saved_ip);
        assert_eq!(config.rate_limit_registry_per_window, 17);
        assert_eq!(config.rate_limit_registry_per_ip_per_window, 5);
    }

    #[test]
    fn test_config_blob_gc_disabled_by_default() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("BLOB_GC_ENABLED").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::remove_var("BLOB_GC_ENABLED");

        let config = Config::from_env().unwrap();
        assert!(
            !config.blob_gc_enabled,
            "blob GC must default to disabled (dry-run) when BLOB_GC_ENABLED is unset"
        );

        env::set_var("BLOB_GC_ENABLED", "true");
        let config = Config::from_env().unwrap();
        assert!(
            config.blob_gc_enabled,
            "BLOB_GC_ENABLED=true must opt into live blob deletion"
        );

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_flag {
            env::set_var("BLOB_GC_ENABLED", v);
        } else {
            env::remove_var("BLOB_GC_ENABLED");
        }
    }

    /// #3431: the orphaned Maven flat-object sweep must be opt-in, exactly as
    /// blob deletion is. Its candidates are keys the catalog cannot see, which
    /// on a migrated instance is the expected state of legitimate legacy data,
    /// so "no anchors" is not proof of garbage without an operator saying so.
    #[test]
    fn test_config_maven_flat_gc_disabled_by_default() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("MAVEN_FLAT_GC_ENABLED").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::remove_var("MAVEN_FLAT_GC_ENABLED");

        let config = Config::from_env().unwrap();
        assert!(
            !config.maven_flat_gc_enabled,
            "Maven flat-object GC must default to report-only when \
             MAVEN_FLAT_GC_ENABLED is unset (#3431)"
        );

        // Only the recognized affirmatives opt in; garbage must not enable a
        // destructive sweep by accident.
        for value in ["false", "no", "", "yes-please"] {
            env::set_var("MAVEN_FLAT_GC_ENABLED", value);
            assert!(
                !Config::from_env().unwrap().maven_flat_gc_enabled,
                "MAVEN_FLAT_GC_ENABLED={value:?} must not enable deletion"
            );
        }

        env::set_var("MAVEN_FLAT_GC_ENABLED", "true");
        let config = Config::from_env().unwrap();
        assert!(
            config.maven_flat_gc_enabled,
            "MAVEN_FLAT_GC_ENABLED=true must opt into live flat-object deletion"
        );

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_flag {
            env::set_var("MAVEN_FLAT_GC_ENABLED", v);
        } else {
            env::remove_var("MAVEN_FLAT_GC_ENABLED");
        }
    }

    // -----------------------------------------------------------------------
    // Default / test_config
    // -----------------------------------------------------------------------

    #[test]
    fn test_default_produces_valid_config() {
        let config = Config::default();
        assert_eq!(config.bind_address, "0.0.0.0:8080");
        assert_eq!(config.storage_backend, "filesystem");
        assert_eq!(config.jwt_expiration_secs, 86400);
        assert_eq!(config.jwt_access_token_expiry_minutes, 30);
        assert_eq!(config.jwt_refresh_token_expiry_days, 7);
        assert!(!config.demo_mode);
        assert_eq!(config.database_max_connections, 50);
        assert_eq!(config.database_min_connections, 5);
        assert!(config.auth_max_concurrency >= 8);
        assert_eq!(config.rate_limit_api_per_window, 10000);
        assert_eq!(config.rate_limit_search_per_window, 300);
        // #1026: password-change limiter defaults must be strictly tighter
        // than the global API bucket so a victim-JWT bearer cannot grind
        // 100+ password guesses per minute through the bcrypt verifier.
        assert_eq!(config.rate_limit_password_change_per_window, 5);
        assert_eq!(config.rate_limit_password_change_window_secs, 900);
        // The login endpoint gets its own tight per-(username, IP) budget so a
        // failed-login burst sheds before the bcrypt verifier runs, rather than
        // borrowing the loose general-auth budget.
        assert_eq!(config.rate_limit_login_per_window, 10);
        assert_eq!(config.rate_limit_login_window_secs, 900);
        assert!(
            config.rate_limit_login_per_window < config.rate_limit_auth_per_window,
            "login budget must be strictly tighter than the general-auth budget"
        );
        assert!(
            (config.rate_limit_password_change_per_window as u64) * config.rate_limit_window_secs
                < (config.rate_limit_api_per_window as u64)
                    * config.rate_limit_password_change_window_secs,
            "password-change effective rate must be tighter than the API bucket"
        );
        assert_eq!(config.max_upload_size_bytes, 10_737_418_240);
        assert_eq!(config.smtp_port, 587);
        assert_eq!(config.smtp_tls_mode, "starttls");
    }

    // -----------------------------------------------------------------------
    // Global defense-in-depth backstop (concurrency limit + request timeout)
    // -----------------------------------------------------------------------

    #[test]
    fn test_global_backstop_defaults_are_generous() {
        let config = Config::default();
        // The concurrency cap must be well above the worker pool so it never
        // throttles legitimate parallel CI traffic, and the timeout must be
        // generous enough not to kill large uploads.
        assert_eq!(config.global_max_concurrency, 512);
        assert_eq!(config.global_request_timeout_secs, 120);
    }

    #[test]
    fn test_global_backstop_zero_disables_each_layer() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_conc = env::var("GLOBAL_MAX_CONCURRENCY").ok();
        let saved_to = env::var("GLOBAL_REQUEST_TIMEOUT_SECS").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("GLOBAL_MAX_CONCURRENCY", "0");
        env::set_var("GLOBAL_REQUEST_TIMEOUT_SECS", "0");

        let config = Config::from_env().expect("config should load");
        // 0 is the documented "disable this layer" sentinel for both.
        assert_eq!(config.global_max_concurrency, 0);
        assert_eq!(config.global_request_timeout_secs, 0);

        // Restore
        env::remove_var("GLOBAL_MAX_CONCURRENCY");
        env::remove_var("GLOBAL_REQUEST_TIMEOUT_SECS");
        if let Some(v) = saved_conc {
            env::set_var("GLOBAL_MAX_CONCURRENCY", v);
        }
        if let Some(v) = saved_to {
            env::set_var("GLOBAL_REQUEST_TIMEOUT_SECS", v);
        }
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        }
    }

    /// #4665: the header-read timeout defaults to 10 s, honours a custom
    /// #4647: `HTTP_LISTEN_BACKLOG` parses to an explicit accept-queue length;
    /// unset, 0 and garbage keep the OS maximum the listener always used.
    #[test]
    fn test_http_listen_backlog_parsing_4647() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved = env::var("HTTP_LISTEN_BACKLOG").ok();
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);

        let cases: [(Option<&str>, Option<u32>); 4] = [
            (None, None),
            (Some("2048"), Some(2048)),
            (Some("0"), None),
            (Some("lots"), None),
        ];
        for (raw, backlog) in cases {
            match raw {
                Some(v) => env::set_var("HTTP_LISTEN_BACKLOG", v),
                None => env::remove_var("HTTP_LISTEN_BACKLOG"),
            }
            let config = Config::from_env().expect("config should load");
            assert_eq!(config.http_listen_backlog(), backlog, "{raw:?}");
        }
        assert_eq!(Config::default().http_listen_backlog(), None);

        match saved {
            Some(v) => env::set_var("HTTP_LISTEN_BACKLOG", v),
            None => env::remove_var("HTTP_LISTEN_BACKLOG"),
        }
        match saved_db {
            Some(v) => env::set_var("DATABASE_URL", v),
            None => env::remove_var("DATABASE_URL"),
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        }
    }

    /// value, treats 0 as "off", and falls back to the default on garbage.
    #[test]
    fn test_http_header_read_timeout_parsing() {
        type Raw = Option<&'static str>;
        type Expected = (
            Raw,
            u64,
            Option<std::time::Duration>,
            Raw,
            u64,
            Option<std::time::Duration>,
        );
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_header = env::var("HTTP_HEADER_READ_TIMEOUT_SECS").ok();
        let saved_keep_alive = env::var("HTTP_KEEP_ALIVE_TIMEOUT_SECS").ok();
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);

        let cases: [Expected; 5] = [
            (
                None,
                10,
                Some(std::time::Duration::from_secs(10)),
                None,
                75,
                Some(std::time::Duration::from_secs(75)),
            ),
            (
                Some("3"),
                3,
                Some(std::time::Duration::from_secs(3)),
                Some("20"),
                20,
                Some(std::time::Duration::from_secs(20)),
            ),
            (Some("0"), 0, None, Some("0"), 0, None),
            (
                Some("ten"),
                10,
                Some(std::time::Duration::from_secs(10)),
                Some("seventy-five"),
                75,
                Some(std::time::Duration::from_secs(75)),
            ),
            (
                Some("5"),
                5,
                Some(std::time::Duration::from_secs(5)),
                Some("30"),
                30,
                Some(std::time::Duration::from_secs(30)),
            ),
        ];
        for (header_raw, header_secs, header_timeout, keep_raw, keep_secs, keep_timeout) in cases {
            match header_raw {
                Some(v) => env::set_var("HTTP_HEADER_READ_TIMEOUT_SECS", v),
                None => env::remove_var("HTTP_HEADER_READ_TIMEOUT_SECS"),
            }
            match keep_raw {
                Some(v) => env::set_var("HTTP_KEEP_ALIVE_TIMEOUT_SECS", v),
                None => env::remove_var("HTTP_KEEP_ALIVE_TIMEOUT_SECS"),
            }
            let config = Config::from_env().expect("config should load");
            assert_eq!(
                config.http_header_read_timeout_secs, header_secs,
                "{header_raw:?}"
            );
            assert_eq!(
                config.http_header_read_timeout(),
                header_timeout,
                "{header_raw:?}"
            );
            assert_eq!(
                config.http_keep_alive_timeout_secs, keep_secs,
                "{keep_raw:?}"
            );
            assert_eq!(
                config.http_keep_alive_timeout(),
                keep_timeout,
                "{keep_raw:?}"
            );
        }
        assert_eq!(
            Config::default().http_header_read_timeout_secs,
            DEFAULT_HTTP_HEADER_READ_TIMEOUT_SECS
        );
        assert_eq!(
            Config::default().http_keep_alive_timeout_secs,
            DEFAULT_HTTP_KEEP_ALIVE_TIMEOUT_SECS
        );

        match saved_header {
            Some(v) => env::set_var("HTTP_HEADER_READ_TIMEOUT_SECS", v),
            None => env::remove_var("HTTP_HEADER_READ_TIMEOUT_SECS"),
        }
        match saved_keep_alive {
            Some(v) => env::set_var("HTTP_KEEP_ALIVE_TIMEOUT_SECS", v),
            None => env::remove_var("HTTP_KEEP_ALIVE_TIMEOUT_SECS"),
        }
        match saved_db {
            Some(v) => env::set_var("DATABASE_URL", v),
            None => env::remove_var("DATABASE_URL"),
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        }
    }

    #[test]
    fn test_global_backstop_parses_custom_values() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_conc = env::var("GLOBAL_MAX_CONCURRENCY").ok();
        let saved_to = env::var("GLOBAL_REQUEST_TIMEOUT_SECS").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("GLOBAL_MAX_CONCURRENCY", "1024");
        env::set_var("GLOBAL_REQUEST_TIMEOUT_SECS", "300");

        let config = Config::from_env().expect("config should load");
        assert_eq!(config.global_max_concurrency, 1024);
        assert_eq!(config.global_request_timeout_secs, 300);

        env::remove_var("GLOBAL_MAX_CONCURRENCY");
        env::remove_var("GLOBAL_REQUEST_TIMEOUT_SECS");
        if let Some(v) = saved_conc {
            env::set_var("GLOBAL_MAX_CONCURRENCY", v);
        }
        if let Some(v) = saved_to {
            env::set_var("GLOBAL_REQUEST_TIMEOUT_SECS", v);
        }
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        }
    }

    #[test]
    fn test_test_config_returns_default() {
        let from_default = Config::default();
        let from_helper = Config::test_config();
        // Spot-check a few fields to confirm they are the same.
        assert_eq!(from_default.bind_address, from_helper.bind_address);
        assert_eq!(from_default.jwt_secret, from_helper.jwt_secret);
        assert_eq!(from_default.storage_backend, from_helper.storage_backend);
        assert_eq!(
            from_default.max_upload_size_bytes,
            from_helper.max_upload_size_bytes
        );
    }

    // -----------------------------------------------------------------------
    // env_parse
    // -----------------------------------------------------------------------

    #[test]
    fn test_env_parse_returns_default_when_var_not_set() {
        let _lock = ENV_MUTEX.lock().unwrap();
        // Use a unique key unlikely to be set
        env::remove_var("__TEST_ENV_PARSE_MISSING_12345__");
        let result: u64 = env_parse("__TEST_ENV_PARSE_MISSING_12345__", 42);
        assert_eq!(result, 42);
    }

    #[test]
    fn test_env_parse_parses_valid_value() {
        let _lock = ENV_MUTEX.lock().unwrap();
        env::set_var("__TEST_ENV_PARSE_VALID__", "100");
        let result: u64 = env_parse("__TEST_ENV_PARSE_VALID__", 42);
        assert_eq!(result, 100);
        env::remove_var("__TEST_ENV_PARSE_VALID__");
    }

    #[test]
    fn test_env_parse_returns_default_on_invalid_value() {
        let _lock = ENV_MUTEX.lock().unwrap();
        env::set_var("__TEST_ENV_PARSE_INVALID__", "not-a-number");
        let result: u64 = env_parse("__TEST_ENV_PARSE_INVALID__", 42);
        assert_eq!(result, 42);
        env::remove_var("__TEST_ENV_PARSE_INVALID__");
    }

    #[test]
    fn test_env_parse_bool() {
        let _lock = ENV_MUTEX.lock().unwrap();
        env::set_var("__TEST_ENV_PARSE_BOOL__", "true");
        let result: bool = env_parse("__TEST_ENV_PARSE_BOOL__", false);
        assert!(result);
        env::remove_var("__TEST_ENV_PARSE_BOOL__");
    }

    #[test]
    fn test_env_parse_i64() {
        let _lock = ENV_MUTEX.lock().unwrap();
        env::set_var("__TEST_ENV_PARSE_I64__", "-30");
        let result: i64 = env_parse("__TEST_ENV_PARSE_I64__", 7);
        assert_eq!(result, -30);
        env::remove_var("__TEST_ENV_PARSE_I64__");
    }

    #[test]
    fn test_env_parse_empty_string_falls_back_to_default() {
        let _lock = ENV_MUTEX.lock().unwrap();
        env::set_var("__TEST_ENV_PARSE_EMPTY__", "");
        // Empty string is not parseable as u64, so default is used
        let result: u64 = env_parse("__TEST_ENV_PARSE_EMPTY__", 99);
        assert_eq!(result, 99);
        env::remove_var("__TEST_ENV_PARSE_EMPTY__");
    }

    // -----------------------------------------------------------------------
    // Stuck-scan clamps (#1015 hardening)
    // -----------------------------------------------------------------------

    #[test]
    fn test_clamp_stuck_scan_threshold_below_floor_clamps_to_floor() {
        assert_eq!(
            clamp_stuck_scan_threshold(0),
            STUCK_SCAN_THRESHOLD_FLOOR_SECS
        );
        assert_eq!(
            clamp_stuck_scan_threshold(STUCK_SCAN_THRESHOLD_FLOOR_SECS - 1),
            STUCK_SCAN_THRESHOLD_FLOOR_SECS
        );
    }

    #[test]
    fn test_clamp_stuck_scan_threshold_at_or_above_floor_passes_through() {
        assert_eq!(
            clamp_stuck_scan_threshold(STUCK_SCAN_THRESHOLD_FLOOR_SECS),
            STUCK_SCAN_THRESHOLD_FLOOR_SECS
        );
        assert_eq!(clamp_stuck_scan_threshold(1800), 1800);
        assert_eq!(clamp_stuck_scan_threshold(86400), 86400);
    }

    #[test]
    fn test_clamp_stuck_scan_interval_below_floor_clamps_to_floor() {
        // The headline reason for the floor: tokio::time::interval(Duration::ZERO)
        // panics, which would silently kill the spawned scheduler task.
        assert_eq!(clamp_stuck_scan_interval(0), STUCK_SCAN_INTERVAL_FLOOR_SECS);
        assert_eq!(
            clamp_stuck_scan_interval(STUCK_SCAN_INTERVAL_FLOOR_SECS - 1),
            STUCK_SCAN_INTERVAL_FLOOR_SECS
        );
    }

    #[test]
    fn test_clamp_stuck_scan_interval_at_or_above_floor_passes_through() {
        assert_eq!(
            clamp_stuck_scan_interval(STUCK_SCAN_INTERVAL_FLOOR_SECS),
            STUCK_SCAN_INTERVAL_FLOOR_SECS
        );
        assert_eq!(clamp_stuck_scan_interval(600), 600);
    }

    // -----------------------------------------------------------------------
    // secret_or_env / secret_env_present (#4142)
    // -----------------------------------------------------------------------

    /// Write `contents` to a fresh temp file and hand its path to `f`.
    fn with_secret_file(contents: &str, f: impl FnOnce(&str)) {
        let file = tempfile::NamedTempFile::new().expect("temp file");
        std::io::Write::write_all(&mut file.as_file(), contents.as_bytes())
            .expect("write secret file");
        f(file.path().to_str().expect("utf-8 temp path"));
    }

    #[test]
    fn secret_or_env_direct_value_wins_over_file() {
        with_secret_file("from-file", |path| {
            env::set_var("TEST_SECRET_4142", "from-env");
            env::set_var("TEST_SECRET_4142_FILE", path);
            assert_eq!(
                secret_or_env("TEST_SECRET_4142").unwrap().as_deref(),
                Some("from-env")
            );
        });
    }

    #[test]
    fn secret_or_env_falls_back_to_file_and_trims_newline() {
        with_secret_file("s3cr3t\n", |path| {
            env::remove_var("TEST_SECRET_4142");
            env::set_var("TEST_SECRET_4142_FILE", path);
            assert_eq!(
                secret_or_env("TEST_SECRET_4142").unwrap().as_deref(),
                Some("s3cr3t")
            );
        });
    }

    #[test]
    fn secret_or_env_blank_direct_value_falls_back_to_file() {
        with_secret_file("from-file", |path| {
            env::set_var("TEST_SECRET_4142", "   ");
            env::set_var("TEST_SECRET_4142_FILE", path);
            assert_eq!(
                secret_or_env("TEST_SECRET_4142").unwrap().as_deref(),
                Some("from-file")
            );
        });
    }

    #[test]
    fn secret_or_env_unset_returns_none() {
        env::remove_var("TEST_SECRET_4142");
        env::remove_var("TEST_SECRET_4142_FILE");
        assert_eq!(secret_or_env("TEST_SECRET_4142").unwrap(), None);
    }

    #[test]
    fn secret_or_env_empty_file_path_treated_as_unset() {
        env::set_var("TEST_SECRET_4142", "");
        env::set_var("TEST_SECRET_4142_FILE", "");
        // Empty direct value with no usable file path: legacy behaviour
        // preserved (Some("")).
        assert_eq!(
            secret_or_env("TEST_SECRET_4142").unwrap().as_deref(),
            Some("")
        );
    }

    #[test]
    fn secret_or_env_missing_file_is_hard_error() {
        env::remove_var("TEST_SECRET_4142");
        env::set_var("TEST_SECRET_4142_FILE", "/nonexistent/secret-4142");
        let err = secret_or_env("TEST_SECRET_4142").unwrap_err();
        assert!(err.contains("TEST_SECRET_4142_FILE"));
        assert!(err.contains("/nonexistent/secret-4142"));
    }

    #[test]
    fn secret_or_env_empty_file_is_hard_error() {
        with_secret_file("   \n", |path| {
            env::remove_var("TEST_SECRET_4142");
            env::set_var("TEST_SECRET_4142_FILE", path);
            let err = secret_or_env("TEST_SECRET_4142").unwrap_err();
            assert!(err.contains("TEST_SECRET_4142_FILE"));
            assert!(err.contains("empty"));
        });
    }

    /// #4819: the placeholder older images baked into `DATABASE_URL` must not
    /// shadow `DATABASE_URL_FILE`; a real `DATABASE_URL` still wins over the
    /// file (#4775 precedence), and the placeholder alone reads as unset, so
    /// startup says "DATABASE_URL not set" instead of failing to parse it.
    #[test]
    fn secret_or_env_database_url_placeholder_yields_to_file_4819() {
        let file_url = "postgresql://u:p@db:5432/from_file";
        with_secret_file(&format!("{file_url}\n"), |path| {
            env::set_var("DATABASE_URL", LEGACY_DATABASE_URL_PLACEHOLDER);
            env::set_var("DATABASE_URL_FILE", path);
            assert_eq!(
                secret_or_env("DATABASE_URL").unwrap().as_deref(),
                Some(file_url)
            );

            env::set_var("DATABASE_URL", "postgresql://u:p@db:5432/direct");
            assert_eq!(
                secret_or_env("DATABASE_URL").unwrap().as_deref(),
                Some("postgresql://u:p@db:5432/direct")
            );
        });

        env::set_var("DATABASE_URL", LEGACY_DATABASE_URL_PLACEHOLDER);
        env::remove_var("DATABASE_URL_FILE");
        assert_eq!(secret_or_env("DATABASE_URL").unwrap(), None);
    }

    /// The placeholder is special for `DATABASE_URL` only.
    #[test]
    fn secret_or_env_placeholder_is_a_plain_value_for_other_settings() {
        with_secret_file("from-file", |path| {
            env::set_var("TEST_SECRET_4142", LEGACY_DATABASE_URL_PLACEHOLDER);
            env::set_var("TEST_SECRET_4142_FILE", path);
            assert_eq!(
                secret_or_env("TEST_SECRET_4142").unwrap().as_deref(),
                Some(LEGACY_DATABASE_URL_PLACEHOLDER)
            );
        });
    }

    /// #4819: the shipped images must not bake a `DATABASE_URL` into their
    /// environment at all; an image-level value is a direct value and would
    /// win over `DATABASE_URL_FILE`.
    #[test]
    fn backend_images_do_not_bake_database_url_4819() {
        for (name, dockerfile) in [
            (
                "Dockerfile.backend",
                include_str!("../../docker/Dockerfile.backend"),
            ),
            (
                "Dockerfile.backend.alpine",
                include_str!("../../docker/Dockerfile.backend.alpine"),
            ),
        ] {
            let baked = dockerfile.lines().map(str::trim_start).any(|l| {
                !l.starts_with('#')
                    && (l.starts_with("DATABASE_URL=") || l.starts_with("ENV DATABASE_URL"))
            });
            assert!(!baked, "{name} sets DATABASE_URL in the image environment");
        }
    }

    /// #5130: the shipped backend image runs on UBI 9/glibc, whose malloc
    /// keeps freed memory in per-thread arenas. A proxy-only mirror serving
    /// bursts of concurrent Maven downloads grew RSS from 77 MiB to 3919 MiB,
    /// stayed flat while idle, and was OOM-killed at its 4 GiB limit. The
    /// image therefore builds the backend with jemalloc, whose decay returns
    /// freed pages instead of holding every arena warm.
    ///
    /// Both compiling stages declare `ARG CARGO_FEATURES`, and the cook and
    /// the build must agree or the cooked dependencies are not reused. Pin
    /// every declaration, and pin the workflow's explicit build arg: its
    /// value overrides the Dockerfile default, so dropping it would ship the
    /// system allocator again while the Dockerfile still looked fixed.
    #[test]
    fn backend_image_builds_with_jemalloc_5130() {
        let dockerfile = include_str!("../../docker/Dockerfile.backend");
        let values: Vec<&str> = dockerfile
            .lines()
            .map(str::trim)
            .filter_map(|line| line.strip_prefix("ARG CARGO_FEATURES="))
            .map(|value| value.trim_matches('"'))
            .collect();
        assert_eq!(
            values.len(),
            2,
            "docker/Dockerfile.backend must declare ARG CARGO_FEATURES in \
             both the deps and builder stages, found {values:?}"
        );
        assert!(
            values.iter().all(|features| *features == "jemalloc"),
            "docker/Dockerfile.backend must build with jemalloc (#5130); \
             found CARGO_FEATURES={values:?}. glibc's malloc retains freed \
             proxy-download buffers per thread, so bursts against a Maven \
             remote grow RSS until the container is OOM-killed and do not \
             release it while idle. See \
             docs/operations/backend-memory-allocator.md."
        );
        assert!(
            dockerfile
                .matches(r#"--features "$CARGO_FEATURES""#)
                .count()
                >= 2,
            "docker/Dockerfile.backend declares CARGO_FEATURES but no longer \
             passes it to both cargo invocations; the jemalloc feature would \
             not reach the binary (#5130)"
        );
        // jemalloc takes its page size from the build host and refuses to
        // start on a kernel with larger pages, so the arm64 image, built on
        // 4 KiB-page runners, must build it for 64 KiB pages in both stages.
        assert_eq!(
            dockerfile
                .matches(r#"if [ "$(uname -m)" = aarch64 ]; then export JEMALLOC_SYS_WITH_LG_PAGE=16; fi"#)
                .count(),
            2,
            "docker/Dockerfile.backend must build jemalloc for 64 KiB pages on \
             aarch64 in both the deps and builder stages, or the arm64 image \
             aborts at startup on a 64 KiB-page kernel (#5130)"
        );

        let workflow = include_str!("../../.github/workflows/docker-publish.yml");
        let backend_job = workflow
            .split_once("\n  build-backend:\n")
            .and_then(|(_, rest)| rest.split_once("\n  build-openscap:\n"))
            .map(|(backend, _)| backend)
            .expect("docker-publish.yml must define build-backend before build-openscap");
        assert!(
            backend_job.contains("CARGO_FEATURES=jemalloc"),
            "docker-publish.yml's build-backend job must pass \
             CARGO_FEATURES=jemalloc (#5130). Its build args override the \
             Dockerfile default, so omitting it publishes a glibc-malloc \
             image that retains freed proxy-download memory."
        );
    }

    /// #5130: the published container is not the only way the backend is
    /// deployed. The Linux binaries attached to a release are built from the
    /// same tree and used to keep glibc's malloc, so a tarball deployment
    /// still had the retaining allocator. Pin `release-binaries.yml` too, it
    /// builds the assets.
    #[test]
    fn release_binaries_build_with_jemalloc_5130() {
        let workflow = include_str!("../../.github/workflows/release-binaries.yml");
        let features: Vec<&str> = workflow
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("{\"name\": \"artifact-keeper-"))
            .collect();
        assert_eq!(
            features
                .iter()
                .filter(|line| {
                    line.contains("-unknown-linux-gnu\"")
                        && line.contains("\"features\": \"vendored-openssl,jemalloc\"}")
                })
                .count(),
            2,
            "release-binaries.yml must build both Linux release targets with jemalloc \
             (#5130); found {features:?}"
        );
        assert_eq!(
            features
                .iter()
                .filter(|line| {
                    !line.contains("linux") && line.contains("\"features\": \"vendored-openssl\"}")
                })
                .count(),
            3,
            "release-binaries.yml must leave the macOS and Windows release targets on \
             their platform allocator (#5130); found {features:?}"
        );
        assert!(
            workflow.contains("--features ${{ matrix.features }}"),
            "release-binaries.yml declares per-target features but no longer passes them \
             to cargo, so the Linux tarball would ship glibc malloc again \
             (#5130)"
        );
        assert!(
            workflow.contains("JEMALLOC_SYS_WITH_LG_PAGE=16"),
            "release-binaries.yml must build the aarch64 Linux jemalloc for 64 KiB pages, \
             or the tarball aborts on a 64 KiB-page kernel (#5130)"
        );
        assert!(
            workflow.contains("CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc"),
            "release-binaries.yml must set the aarch64 C compiler for the cross-built \
             jemalloc (#5130)"
        );
    }

    /// #6218: with `codegen-units = 1` the 1.12 backend does not fit the
    /// 7 GiB macos-latest runner, which pages for most of the build and took
    /// 145-167 min per macOS leg. release-binaries.yml must raise the unit count on
    /// macOS only. Linux and Windows keep the profile's 1.
    #[test]
    fn release_macos_legs_raise_codegen_units_6218() {
        let step = "      - name: Use 16 codegen units on the 7 GiB macOS runners\n        \
                    if: runner.os == 'macOS'\n        \
                    run: echo \"CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16\" >> \"$GITHUB_ENV\"\n";
        let workflow = include_str!("../../.github/workflows/release-binaries.yml");
        assert!(
            workflow.contains(step),
            "release-binaries.yml must set CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 on \
             macOS only, in the step named \"Use 16 codegen units on the 7 GiB \
             macOS runners\" (#6218)"
        );
        assert_eq!(
            workflow
                .matches("CARGO_PROFILE_RELEASE_CODEGEN_UNITS")
                .count(),
            1,
            "release-binaries.yml must set CARGO_PROFILE_RELEASE_CODEGEN_UNITS exactly \
             once, in the macOS-only step (#6218)"
        );
    }

    /// Lines of a workflow that restore a build cache or route rustc
    /// through a compiler cache (#6178), comments skipped. A setup action's
    /// explicit `cache: false` turns its cache off, so it passes.
    fn build_cache_lines(workflow: &str) -> Vec<&str> {
        const MARKERS: [&str; 7] = [
            "Swatinem/rust-cache",
            "actions/cache",
            "cache-from",
            "cache-to",
            "shared-key",
            "sccache",
            "RUSTC_WRAPPER",
        ];
        workflow
            .lines()
            .filter(|line| {
                let t = line.trim_start();
                if t.starts_with('#') {
                    return false;
                }
                let setup_cache = t.strip_prefix("cache:").is_some_and(|value| {
                    let value = value.split('#').next().unwrap_or_default().trim();
                    value.trim_matches(|c| c == '\'' || c == '"') != "false"
                });
                setup_cache
                    || t.starts_with("cache-dependency-path:")
                    || MARKERS.iter().any(|marker| line.contains(marker))
            })
            .collect()
    }

    /// #6178: release.yml restores no build cache. It used to restore a
    /// `cli-<target>` rust-cache saved in main's scope and link it into the
    /// binaries it signs, but any job on main, and any build script it
    /// compiles, can write any key in that scope, and keys are
    /// first-writer-wins. Every release build compiles from source. The ban
    /// covers every job of release.yml and of release-binaries.yml, which
    /// compiles for it, so a cache can't come back through another job.
    #[test]
    fn release_restores_no_build_cache_6178() {
        for (name, workflow) in [
            (
                "release.yml",
                include_str!("../../.github/workflows/release.yml"),
            ),
            (
                "release-binaries.yml",
                include_str!("../../.github/workflows/release-binaries.yml"),
            ),
        ] {
            let found = build_cache_lines(workflow);
            assert!(
                found.is_empty(),
                "{name} must not restore a build cache or use a compiler \
                 cache: a cache in main's scope can be written by any job on \
                 main and would be linked into the signed binaries (#6178). \
                 Found: {found:?}"
            );
        }
    }

    /// #6763: the #6178 check also catches a compiler cache (sccache through
    /// `RUSTC_WRAPPER`), and lets a setup action's `cache: false` through.
    #[test]
    fn release_restores_no_build_cache_markers_6763() {
        for line in [
            "      - uses: mozilla-actions/sccache-action@abc",
            "      RUSTC_WRAPPER: sccache",
            "          CARGO_BUILD_RUSTC_WRAPPER: /usr/bin/ccache",
            "          cache: true",
            "          cache: npm",
            "          cache-dependency-path: go.sum",
            "      - uses: actions/cache/restore@abc",
        ] {
            assert_eq!(build_cache_lines(line), [line], "missed: {line}");
        }
        for line in [
            "          cache: false",
            "          cache: 'false'",
            "          cache: \"false\" # off on purpose",
            "      # RUSTC_WRAPPER: sccache",
        ] {
            assert!(build_cache_lines(line).is_empty(), "flagged: {line}");
        }
    }

    /// #6765: a `docker login` run script takes the token and the actor from
    /// step `env:`, never from `${{ }}`. Expanding them writes the secret into
    /// the rendered script and puts `github.actor` into shell text (zizmor
    /// `template-injection`).
    #[test]
    fn docker_login_steps_take_no_template_expressions_6765() {
        for (name, workflow) in [
            ("ci.yml", include_str!("../../.github/workflows/ci.yml")),
            (
                "scheduled-tests.yml",
                include_str!("../../.github/workflows/scheduled-tests.yml"),
            ),
        ] {
            let logins: Vec<&str> = workflow
                .lines()
                .filter(|line| !line.trim_start().starts_with('#'))
                .filter(|line| line.contains("docker login"))
                .collect();
            assert!(
                !logins.is_empty(),
                "{name} has no `docker login` line, this test lost its subject"
            );
            for line in logins {
                assert!(
                    !line.contains("${{"),
                    "{name} expands an expression into a docker login script, \
                     pass it through env (#6765): {line}"
                );
            }
        }
    }

    /// #6193: a release.yml job with no `timeout-minutes` inherits GitHub's
    /// 6-hour default, so a hung cross-build or poll holds the release for
    /// hours before anything turns red. Every job must state its own
    /// ceiling. A reusable-workflow call (`uses:`) cannot take one, so its
    /// called jobs carry their own.
    #[test]
    fn release_jobs_declare_timeouts_6193() {
        let workflow = include_str!("../../.github/workflows/release.yml");
        let (_, jobs) = workflow
            .split_once("\njobs:\n")
            .expect("release.yml must have a top-level jobs: map");
        let mut job_names = Vec::new();
        let mut missing = Vec::new();
        let mut current: Option<(&str, bool)> = None;
        for line in jobs.lines() {
            if !line.starts_with(' ') && !line.is_empty() && !line.starts_with('#') {
                break; // the next top-level key ends the jobs map
            }
            let header = line
                .strip_prefix("  ")
                .filter(|rest| !rest.starts_with(' ') && !rest.starts_with('#'))
                .and_then(|rest| rest.strip_suffix(':'));
            if let Some(name) = header {
                if let Some((prev, false)) = current {
                    missing.push(prev);
                }
                job_names.push(name);
                current = Some((name, false));
            } else if line.starts_with("    timeout-minutes:") || line.starts_with("    uses:") {
                if let Some((_, bounded)) = current.as_mut() {
                    *bounded = true;
                }
            }
        }
        if let Some((prev, false)) = current {
            missing.push(prev);
        }
        assert!(
            job_names.contains(&"build-binaries") && job_names.contains(&"release"),
            "release.yml job parsing found {job_names:?}; the test no longer \
             sees the jobs it is meant to bound"
        );
        assert!(
            missing.is_empty(),
            "release.yml jobs without timeout-minutes (#6193): {missing:?}. \
             Size one from recent run durations, about 2-3x the slowest \
             observed, with a `# p100 ...` comment."
        );
    }

    #[test]
    fn secret_env_present_checks_both_forms() {
        env::remove_var("TEST_SECRET_4142");
        env::remove_var("TEST_SECRET_4142_FILE");
        assert!(!secret_env_present("TEST_SECRET_4142"));

        // A blank direct value still counts as set, matching the `.is_ok()`
        // presence checks this replaces (the store builder passes a blank
        // secret through unchanged, so presence must not disagree with it).
        env::set_var("TEST_SECRET_4142", "");
        assert!(secret_env_present("TEST_SECRET_4142"));

        env::remove_var("TEST_SECRET_4142");
        env::set_var("TEST_SECRET_4142_FILE", "/nonexistent/path");
        assert!(secret_env_present("TEST_SECRET_4142"));

        // An empty file path is unset, like any other empty `_FILE`.
        env::set_var("TEST_SECRET_4142_FILE", "");
        assert!(!secret_env_present("TEST_SECRET_4142"));
    }

    // -----------------------------------------------------------------------
    // Config::from_env
    // -----------------------------------------------------------------------

    #[test]
    fn test_config_from_env_missing_database_url_errors() {
        let _lock = ENV_MUTEX.lock().unwrap();
        // Save and remove required vars
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        env::remove_var("DATABASE_URL");
        env::set_var("JWT_SECRET", STRONG_SECRET);

        let result = Config::from_env();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("DATABASE_URL"));

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
    }

    #[test]
    fn test_config_from_env_missing_jwt_secret_errors() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/test");
        env::remove_var("JWT_SECRET");

        let result = Config::from_env();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("JWT_SECRET"));

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        }
    }

    #[test]
    fn test_config_from_env_secrets_from_file_4142() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_db_file = env::var("DATABASE_URL_FILE").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_jwt_file = env::var("JWT_SECRET_FILE").ok();
        let saved_oidc = env::var("OIDC_CLIENT_SECRET").ok();
        let saved_oidc_file = env::var("OIDC_CLIENT_SECRET_FILE").ok();

        let db_file = tempfile::NamedTempFile::new().expect("temp file");
        std::io::Write::write_all(&mut db_file.as_file(), b"postgresql://127.0.0.1:1/testdb\n")
            .expect("write db url");
        let jwt_file = tempfile::NamedTempFile::new().expect("temp file");
        std::io::Write::write_all(&mut jwt_file.as_file(), STRONG_SECRET.as_bytes())
            .expect("write jwt secret");
        let oidc_file = tempfile::NamedTempFile::new().expect("temp file");
        std::io::Write::write_all(&mut oidc_file.as_file(), b"oidc-secret-from-file\n")
            .expect("write oidc secret");

        env::remove_var("DATABASE_URL");
        env::remove_var("JWT_SECRET");
        env::remove_var("OIDC_CLIENT_SECRET");
        env::set_var(
            "DATABASE_URL_FILE",
            db_file.path().to_str().expect("utf-8 path"),
        );
        env::set_var(
            "JWT_SECRET_FILE",
            jwt_file.path().to_str().expect("utf-8 path"),
        );
        env::set_var(
            "OIDC_CLIENT_SECRET_FILE",
            oidc_file.path().to_str().expect("utf-8 path"),
        );

        let config = Config::from_env().expect("Config should load secrets from _FILE vars");
        assert_eq!(config.database_url, "postgresql://127.0.0.1:1/testdb");
        assert_eq!(config.jwt_secret, STRONG_SECRET);
        assert_eq!(
            config.oidc_client_secret.as_deref(),
            Some("oidc-secret-from-file")
        );

        restore_env("DATABASE_URL", saved_db);
        restore_env("DATABASE_URL_FILE", saved_db_file);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("JWT_SECRET_FILE", saved_jwt_file);
        restore_env("OIDC_CLIENT_SECRET", saved_oidc);
        restore_env("OIDC_CLIENT_SECRET_FILE", saved_oidc_file);
    }

    #[test]
    fn test_config_from_env_unreadable_secret_file_is_hard_error_4142() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_db_file = env::var("DATABASE_URL_FILE").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();

        env::remove_var("DATABASE_URL");
        env::set_var("DATABASE_URL_FILE", "/nonexistent/db-secret-4142");
        env::set_var("JWT_SECRET", STRONG_SECRET);

        let err = Config::from_env().unwrap_err().to_string();
        assert!(err.contains("DATABASE_URL_FILE"), "got: {err}");

        restore_env("DATABASE_URL", saved_db);
        restore_env("DATABASE_URL_FILE", saved_db_file);
        restore_env("JWT_SECRET", saved_jwt);
    }

    #[test]
    fn test_config_from_env_defaults() {
        let _lock = ENV_MUTEX.lock().unwrap();
        // Save existing env vars
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_bind = env::var("BIND_ADDRESS").ok();
        let saved_log = env::var("LOG_LEVEL").ok();
        let saved_storage = env::var("STORAGE_BACKEND").ok();
        let saved_demo = env::var("DEMO_MODE").ok();

        // Set only required vars
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);

        // Remove optional vars to test defaults
        env::remove_var("BIND_ADDRESS");
        env::remove_var("LOG_LEVEL");
        env::remove_var("STORAGE_BACKEND");
        env::remove_var("DEMO_MODE");
        env::remove_var("RATE_LIMIT_AUTH_PER_MIN");
        env::remove_var("RATE_LIMIT_API_PER_MIN");
        env::remove_var("RATE_LIMIT_SEARCH_PER_MIN");
        env::remove_var("RATE_LIMIT_WINDOW_SECS");
        env::remove_var("PASSWORD_EXPIRY_WARNING_DAYS");
        env::remove_var("PASSWORD_EXPIRY_CHECK_INTERVAL_SECS");

        let config = Config::from_env().expect("Config should load with required vars");

        assert_eq!(config.database_url, "postgresql://127.0.0.1:1/testdb");
        assert_eq!(config.jwt_secret, STRONG_SECRET);
        assert_eq!(config.bind_address, "0.0.0.0:8080");
        assert_eq!(config.log_level, "info");
        assert_eq!(config.storage_backend, "filesystem");
        assert_eq!(config.jwt_expiration_secs, 86400);
        assert_eq!(config.jwt_access_token_expiry_minutes, 30);
        assert_eq!(config.jwt_refresh_token_expiry_days, 7);
        assert!(!config.demo_mode);
        if cfg!(windows) {
            assert_eq!(
                config.scan_workspace_path,
                r"C:\ProgramData\ArtifactKeeper\scan-workspace"
            );
        } else {
            assert_eq!(config.scan_workspace_path, "/scan-workspace");
        }
        assert_eq!(config.peer_instance_name, "artifact-keeper-local");
        assert_eq!(config.peer_public_endpoint, "http://localhost:8080");
        assert_eq!(config.max_upload_size_bytes, 10_737_418_240);

        // Database pool defaults (#678, raised for perf bundle #991/#1088)
        assert_eq!(config.database_max_connections, 50);
        assert_eq!(config.database_min_connections, 5);
        assert_eq!(config.database_acquire_timeout_secs, 5);
        assert_eq!(config.database_idle_timeout_secs, 600);
        assert_eq!(config.database_max_lifetime_secs, 1800);
        assert!(config.auth_max_concurrency >= 8);

        // Password expiration defaults (#679)
        assert_eq!(config.password_expiry_days, 0);
        assert_eq!(config.password_expiry_warning_days, vec![1, 7, 14]);
        assert_eq!(config.password_expiry_check_interval_secs, 3600);

        // Rate limit defaults (#692)
        assert_eq!(config.rate_limit_auth_per_window, 120);
        assert_eq!(config.rate_limit_api_per_window, 10000);
        assert_eq!(config.rate_limit_search_per_window, 300);
        assert_eq!(config.rate_limit_window_secs, 60);

        // npm computed-packument cache defaults (#2162): enabled out of the
        // box on the in-process backend (no Redis URL).
        assert!(config.npm_packument_cache_enabled);
        assert_eq!(config.npm_packument_cache_fresh_ttl_secs, 300);
        assert_eq!(config.npm_packument_cache_stale_max_secs, 86_400);
        assert_eq!(config.npm_packument_cache_redis_url, None);

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_bind {
            env::set_var("BIND_ADDRESS", v);
        }
        if let Some(v) = saved_log {
            env::set_var("LOG_LEVEL", v);
        }
        if let Some(v) = saved_storage {
            env::set_var("STORAGE_BACKEND", v);
        }
        if let Some(v) = saved_demo {
            env::set_var("DEMO_MODE", v);
        }
    }

    // -----------------------------------------------------------------------
    // Database pool configuration (#678)
    // -----------------------------------------------------------------------

    #[test]
    fn test_config_database_pool_env_overrides() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_max = env::var("DATABASE_MAX_CONNECTIONS").ok();
        let saved_min = env::var("DATABASE_MIN_CONNECTIONS").ok();
        let saved_acq = env::var("DATABASE_ACQUIRE_TIMEOUT_SECS").ok();
        let saved_idle = env::var("DATABASE_IDLE_TIMEOUT_SECS").ok();
        let saved_life = env::var("DATABASE_MAX_LIFETIME_SECS").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("DATABASE_MAX_CONNECTIONS", "50");
        env::set_var("DATABASE_MIN_CONNECTIONS", "10");
        env::set_var("DATABASE_ACQUIRE_TIMEOUT_SECS", "15");
        env::set_var("DATABASE_IDLE_TIMEOUT_SECS", "300");
        env::set_var("DATABASE_MAX_LIFETIME_SECS", "900");

        let config = Config::from_env().expect("Config should load");

        assert_eq!(config.database_max_connections, 50);
        assert_eq!(config.database_min_connections, 10);
        assert_eq!(config.database_acquire_timeout_secs, 15);
        assert_eq!(config.database_idle_timeout_secs, 300);
        assert_eq!(config.database_max_lifetime_secs, 900);

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        for (k, v) in [
            ("DATABASE_MAX_CONNECTIONS", saved_max),
            ("DATABASE_MIN_CONNECTIONS", saved_min),
            ("DATABASE_ACQUIRE_TIMEOUT_SECS", saved_acq),
            ("DATABASE_IDLE_TIMEOUT_SECS", saved_idle),
            ("DATABASE_MAX_LIFETIME_SECS", saved_life),
        ] {
            match v {
                Some(val) => env::set_var(k, val),
                None => env::remove_var(k),
            }
        }
    }

    #[test]
    fn test_config_database_pool_invalid_value_falls_back_to_default() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_max = env::var("DATABASE_MAX_CONNECTIONS").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("DATABASE_MAX_CONNECTIONS", "not-a-number");

        let config = Config::from_env().expect("Config should load even with invalid pool setting");

        // env_parse falls back to the default when the value cannot be parsed
        assert_eq!(config.database_max_connections, 50);

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_max {
            env::set_var("DATABASE_MAX_CONNECTIONS", v);
        } else {
            env::remove_var("DATABASE_MAX_CONNECTIONS");
        }
    }

    #[test]
    fn test_config_demo_mode_true() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_demo = env::var("DEMO_MODE").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("DEMO_MODE", "true");

        let config = Config::from_env().unwrap();
        assert!(config.demo_mode);

        // Also test "1"
        env::set_var("DEMO_MODE", "1");
        let config = Config::from_env().unwrap();
        assert!(config.demo_mode);

        // Test "false" is not demo mode
        env::set_var("DEMO_MODE", "false");
        let config = Config::from_env().unwrap();
        assert!(!config.demo_mode);

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_demo {
            env::set_var("DEMO_MODE", v);
        } else {
            env::remove_var("DEMO_MODE");
        }
    }

    #[test]
    fn test_config_guest_access_enabled_default_true() {
        // Issue #850: zero-impact upgrades. When the env var is unset the
        // server must keep behaving exactly as it did before, which means
        // anonymous (guest) access stays enabled.
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("AK_GUEST_ACCESS_ENABLED").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::remove_var("AK_GUEST_ACCESS_ENABLED");

        let config = Config::from_env().unwrap();
        assert!(config.guest_access_enabled);
        assert!(!config.guest_access_env_pinned, "unset never pins (#867)");

        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_flag {
            env::set_var("AK_GUEST_ACCESS_ENABLED", v);
        } else {
            env::remove_var("AK_GUEST_ACCESS_ENABLED");
        }
    }

    #[test]
    fn test_config_setup_password_hint() {
        // Issue #2802: the first-run password retrieval hint is opt-in. Unset
        // (and blank/whitespace-only) values must leave it as None so the web
        // UI keeps its built-in default text; a real value is trimmed and
        // passed through verbatim.
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_hint = env::var("SETUP_PASSWORD_HINT").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);

        // Unset -> None (default behavior unchanged).
        env::remove_var("SETUP_PASSWORD_HINT");
        assert_eq!(Config::from_env().unwrap().setup_password_hint, None);

        // Blank / whitespace-only -> None.
        env::set_var("SETUP_PASSWORD_HINT", "   ");
        assert_eq!(Config::from_env().unwrap().setup_password_hint, None);

        // Real value -> Some, trimmed.
        env::set_var(
            "SETUP_PASSWORD_HINT",
            "  kubectl exec deploy/artifact-keeper -- cat /data/storage/admin.password  ",
        );
        assert_eq!(
            Config::from_env().unwrap().setup_password_hint.as_deref(),
            Some("kubectl exec deploy/artifact-keeper -- cat /data/storage/admin.password"),
        );

        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_hint {
            env::set_var("SETUP_PASSWORD_HINT", v);
        } else {
            env::remove_var("SETUP_PASSWORD_HINT");
        }
    }

    #[test]
    fn test_config_guest_access_enabled_explicit_values() {
        // Verify that "false" and "0" disable guest access, while anything
        // else (including "true", "1", garbage, and empty string) keeps it
        // enabled. The "fail open" behaviour on garbage values is intentional
        // so a typo in deployment does not lock administrators out without
        // warning.
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("AK_GUEST_ACCESS_ENABLED").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);

        env::set_var("AK_GUEST_ACCESS_ENABLED", "false");
        assert!(!Config::from_env().unwrap().guest_access_enabled);

        env::set_var("AK_GUEST_ACCESS_ENABLED", "0");
        assert!(!Config::from_env().unwrap().guest_access_enabled);

        env::set_var("AK_GUEST_ACCESS_ENABLED", "true");
        assert!(Config::from_env().unwrap().guest_access_enabled);

        env::set_var("AK_GUEST_ACCESS_ENABLED", "1");
        assert!(Config::from_env().unwrap().guest_access_enabled);

        env::set_var("AK_GUEST_ACCESS_ENABLED", "yes");
        assert!(Config::from_env().unwrap().guest_access_enabled);

        env::set_var("AK_GUEST_ACCESS_ENABLED", "");
        assert!(Config::from_env().unwrap().guest_access_enabled);

        // #867: only the four explicit spellings pin the runtime setting;
        // garbage and empty leave it to the admin-managed stored value.
        for (raw, pinned) in [
            ("false", true),
            ("0", true),
            ("true", true),
            ("1", true),
            ("yes", false),
            ("", false),
        ] {
            env::set_var("AK_GUEST_ACCESS_ENABLED", raw);
            assert_eq!(
                Config::from_env().unwrap().guest_access_env_pinned,
                pinned,
                "{raw:?}"
            );
        }

        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_flag {
            env::set_var("AK_GUEST_ACCESS_ENABLED", v);
        } else {
            env::remove_var("AK_GUEST_ACCESS_ENABLED");
        }
    }

    #[test]
    fn test_config_default_guest_access_enabled() {
        // The Config::default() helper returns guest_access_enabled = true,
        // which is what test_config() relies on.
        let config = Config::default();
        assert!(config.guest_access_enabled);
    }

    #[test]
    fn test_config_expose_detailed_health_default_false() {
        // Info-disclosure hardening (#2226): the public /health response must
        // hide commit SHA + db-pool internals unless explicitly opted in, so
        // the flag defaults to false when the env var is unset.
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("EXPOSE_DETAILED_HEALTH").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::remove_var("EXPOSE_DETAILED_HEALTH");

        assert!(!Config::from_env().unwrap().expose_detailed_health);

        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("EXPOSE_DETAILED_HEALTH", saved_flag);
    }

    #[test]
    fn test_config_expose_detailed_health_explicit_values() {
        // Only an explicit, recognized affirmative enables the detail; garbage,
        // empty, and "false"/"0" all keep it off (safe-by-default opt-in).
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("EXPOSE_DETAILED_HEALTH").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);

        env::set_var("EXPOSE_DETAILED_HEALTH", "true");
        assert!(Config::from_env().unwrap().expose_detailed_health);
        env::set_var("EXPOSE_DETAILED_HEALTH", "1");
        assert!(Config::from_env().unwrap().expose_detailed_health);
        env::set_var("EXPOSE_DETAILED_HEALTH", "false");
        assert!(!Config::from_env().unwrap().expose_detailed_health);
        env::set_var("EXPOSE_DETAILED_HEALTH", "0");
        assert!(!Config::from_env().unwrap().expose_detailed_health);
        env::set_var("EXPOSE_DETAILED_HEALTH", "yes");
        assert!(!Config::from_env().unwrap().expose_detailed_health);
        env::set_var("EXPOSE_DETAILED_HEALTH", "");
        assert!(!Config::from_env().unwrap().expose_detailed_health);

        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("EXPOSE_DETAILED_HEALTH", saved_flag);
    }

    #[test]
    fn test_config_grpc_reflection_enabled_default_false() {
        // Info-disclosure hardening (#2226): gRPC reflection is off by default
        // so an anonymous peer cannot enumerate the service catalog in prod.
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("GRPC_REFLECTION_ENABLED").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::remove_var("GRPC_REFLECTION_ENABLED");

        assert!(!Config::from_env().unwrap().grpc_reflection_enabled);

        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("GRPC_REFLECTION_ENABLED", saved_flag);
    }

    #[test]
    fn test_config_grpc_reflection_enabled_explicit_values() {
        // Only "true"/"1" enable reflection; everything else keeps it disabled.
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("GRPC_REFLECTION_ENABLED").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);

        env::set_var("GRPC_REFLECTION_ENABLED", "true");
        assert!(Config::from_env().unwrap().grpc_reflection_enabled);
        env::set_var("GRPC_REFLECTION_ENABLED", "1");
        assert!(Config::from_env().unwrap().grpc_reflection_enabled);
        env::set_var("GRPC_REFLECTION_ENABLED", "false");
        assert!(!Config::from_env().unwrap().grpc_reflection_enabled);
        env::set_var("GRPC_REFLECTION_ENABLED", "0");
        assert!(!Config::from_env().unwrap().grpc_reflection_enabled);
        env::set_var("GRPC_REFLECTION_ENABLED", "garbage");
        assert!(!Config::from_env().unwrap().grpc_reflection_enabled);

        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("GRPC_REFLECTION_ENABLED", saved_flag);
    }

    #[test]
    fn test_config_swagger_enabled_default_false_even_in_development() {
        // #3489: Swagger UI + the OpenAPI document are unauthenticated, so
        // they must stay off unless explicitly enabled. The old gate keyed off
        // ENVIRONMENT (default `development`), which shipped the full API
        // surface map to anonymous callers on any deployment that had not set
        // ENVIRONMENT=production. ENVIRONMENT must no longer enable them.
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("ENABLE_SWAGGER").ok();
        let saved_env = env::var("ENVIRONMENT").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::remove_var("ENABLE_SWAGGER");

        env::remove_var("ENVIRONMENT");
        assert!(!Config::from_env().unwrap().swagger_enabled);
        env::set_var("ENVIRONMENT", "development");
        assert!(!Config::from_env().unwrap().swagger_enabled);

        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("ENABLE_SWAGGER", saved_flag);
        restore_env("ENVIRONMENT", saved_env);
    }

    #[test]
    fn test_parse_optional_repo_key() {
        assert_eq!(parse_optional_repo_key(None), None);
        assert_eq!(parse_optional_repo_key(Some("")), None);
        assert_eq!(parse_optional_repo_key(Some("  \t ")), None);
        assert_eq!(
            parse_optional_repo_key(Some("  tf-hosted ")),
            Some("tf-hosted".to_string())
        );
    }

    /// #7310: unset keeps codeload on, empty or `off` turns it off
    #[test]
    fn terraform_module_codeload_url_off_switch_7310() {
        assert_eq!(
            parse_codeload_url(None),
            DEFAULT_TERRAFORM_MODULE_CODELOAD_URL
        );
        for off in ["", "  ", "off", "OFF", " Off "] {
            assert_eq!(parse_codeload_url(Some(off)), "", "{off:?}");
        }
        assert_eq!(
            parse_codeload_url(Some(" https://ghe.example/codeload ")),
            "https://ghe.example/codeload"
        );
    }

    #[test]
    fn test_config_terraform_default_repo_from_env() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_repo = env::var("TERRAFORM_DEFAULT_REPO").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);

        env::remove_var("TERRAFORM_DEFAULT_REPO");
        assert_eq!(Config::from_env().unwrap().terraform_default_repo, None);
        env::set_var("TERRAFORM_DEFAULT_REPO", "   ");
        assert_eq!(Config::from_env().unwrap().terraform_default_repo, None);
        env::set_var("TERRAFORM_DEFAULT_REPO", " tf-hosted ");
        assert_eq!(
            Config::from_env()
                .unwrap()
                .terraform_default_repo
                .as_deref(),
            Some("tf-hosted")
        );

        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("TERRAFORM_DEFAULT_REPO", saved_repo);
    }

    #[test]
    fn test_config_swagger_enabled_explicit_values() {
        // Only "true"/"1" enable Swagger; everything else — including the
        // bare `ENABLE_SWAGGER=false` that the old presence-only check
        // treated as "enabled" — keeps it off.
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("ENABLE_SWAGGER").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);

        env::set_var("ENABLE_SWAGGER", "true");
        assert!(Config::from_env().unwrap().swagger_enabled);
        env::set_var("ENABLE_SWAGGER", "1");
        assert!(Config::from_env().unwrap().swagger_enabled);
        env::set_var("ENABLE_SWAGGER", "false");
        assert!(!Config::from_env().unwrap().swagger_enabled);
        env::set_var("ENABLE_SWAGGER", "0");
        assert!(!Config::from_env().unwrap().swagger_enabled);
        env::set_var("ENABLE_SWAGGER", "garbage");
        assert!(!Config::from_env().unwrap().swagger_enabled);
        env::set_var("ENABLE_SWAGGER", "");
        assert!(!Config::from_env().unwrap().swagger_enabled);

        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("ENABLE_SWAGGER", saved_flag);
    }

    #[test]
    fn test_config_default_new_disclosure_flags_off() {
        // Config::default() (used by tests + non-env construction) must also
        // keep the hardening flags off so the safe posture is the baseline.
        let config = Config::default();
        assert!(!config.expose_detailed_health);
        assert!(!config.grpc_reflection_enabled);
        assert!(!config.swagger_enabled);
    }

    #[test]
    fn test_config_plugins_enabled_default_true() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("PLUGINS_ENABLED").ok();

        env::set_var("DATABASE_URL", "postgresql://localhost/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::remove_var("PLUGINS_ENABLED");

        assert!(Config::from_env().unwrap().plugins_enabled);

        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("PLUGINS_ENABLED", saved_flag);
    }

    #[test]
    fn test_config_plugins_enabled_explicit_values() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("PLUGINS_ENABLED").ok();

        env::set_var("DATABASE_URL", "postgresql://localhost/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);

        for value in ["false", "FALSE", "  false  ", "0"] {
            env::set_var("PLUGINS_ENABLED", value);
            assert!(!Config::from_env().unwrap().plugins_enabled);
        }
        for value in ["true", "1", "garbage", ""] {
            env::set_var("PLUGINS_ENABLED", value);
            assert!(Config::from_env().unwrap().plugins_enabled);
        }

        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("PLUGINS_ENABLED", saved_flag);
    }

    #[test]
    fn test_config_plugins_require_signed_default_true() {
        // Fail-closed: when PLUGINS_REQUIRE_SIGNED is unset, plugin signature
        // verification is required so an unsigned WASM cannot be installed.
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("PLUGINS_REQUIRE_SIGNED").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::remove_var("PLUGINS_REQUIRE_SIGNED");

        assert!(Config::from_env().unwrap().plugins_require_signed);

        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("PLUGINS_REQUIRE_SIGNED", saved_flag);
    }

    #[test]
    fn test_config_conda_attestation_require_verified_default_true() {
        // Fail-closed (#4048): when CONDA_ATTESTATION_REQUIRE_VERIFIED is
        // unset, a CEP-27 attestation must cryptographically verify before it
        // is accepted — shape-checking alone is what the issue was filed about.
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("CONDA_ATTESTATION_REQUIRE_VERIFIED").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::remove_var("CONDA_ATTESTATION_REQUIRE_VERIFIED");

        assert!(
            Config::from_env()
                .unwrap()
                .conda_attestation_require_verified
        );
        assert!(Config::default().conda_attestation_require_verified);

        // Only an explicit, recognized negative opts out; garbage and empty
        // keep it required.
        for (value, expected) in [
            ("false", false),
            ("0", false),
            ("true", true),
            ("1", true),
            ("garbage", true),
            ("", true),
        ] {
            env::set_var("CONDA_ATTESTATION_REQUIRE_VERIFIED", value);
            assert_eq!(
                Config::from_env()
                    .unwrap()
                    .conda_attestation_require_verified,
                expected,
                "CONDA_ATTESTATION_REQUIRE_VERIFIED={value:?}"
            );
        }

        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("CONDA_ATTESTATION_REQUIRE_VERIFIED", saved_flag);
    }

    #[test]
    fn test_config_plugins_require_signed_explicit_values() {
        // Only an explicit, recognized negative disables the requirement;
        // garbage/empty/affirmative all keep it required (fail-closed).
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("PLUGINS_REQUIRE_SIGNED").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);

        env::set_var("PLUGINS_REQUIRE_SIGNED", "false");
        assert!(!Config::from_env().unwrap().plugins_require_signed);

        env::set_var("PLUGINS_REQUIRE_SIGNED", "0");
        assert!(!Config::from_env().unwrap().plugins_require_signed);

        env::set_var("PLUGINS_REQUIRE_SIGNED", "true");
        assert!(Config::from_env().unwrap().plugins_require_signed);

        env::set_var("PLUGINS_REQUIRE_SIGNED", "1");
        assert!(Config::from_env().unwrap().plugins_require_signed);

        env::set_var("PLUGINS_REQUIRE_SIGNED", "garbage");
        assert!(Config::from_env().unwrap().plugins_require_signed);

        env::set_var("PLUGINS_REQUIRE_SIGNED", "");
        assert!(Config::from_env().unwrap().plugins_require_signed);

        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("PLUGINS_REQUIRE_SIGNED", saved_flag);
    }

    #[test]
    fn test_config_plugins_trusted_pubkey() {
        // Unset -> None; set non-empty -> Some(trimmed); empty/whitespace -> None.
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_key = env::var("PLUGINS_TRUSTED_PUBKEY").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);

        env::remove_var("PLUGINS_TRUSTED_PUBKEY");
        assert_eq!(Config::from_env().unwrap().plugins_trusted_pubkey, None);

        env::set_var("PLUGINS_TRUSTED_PUBKEY", "  abc123==  ");
        assert_eq!(
            Config::from_env()
                .unwrap()
                .plugins_trusted_pubkey
                .as_deref(),
            Some("abc123==")
        );

        env::set_var("PLUGINS_TRUSTED_PUBKEY", "   ");
        assert_eq!(Config::from_env().unwrap().plugins_trusted_pubkey, None);

        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("PLUGINS_TRUSTED_PUBKEY", saved_key);
    }

    /// #2805: the `TOTP_POLICY` pin. Pure, so it needs no environment
    /// manipulation and no `ENV_MUTEX`.
    #[test]
    fn test_parse_totp_policy_env() {
        use crate::services::totp_policy::TotpPolicy;

        // Unset => no pin; the stored setting governs.
        assert_eq!(parse_totp_policy_env(None), None);

        assert_eq!(
            parse_totp_policy_env(Some("required_for_admins")),
            Some(TotpPolicy::RequiredForAdmins)
        );
        assert_eq!(
            parse_totp_policy_env(Some(" REQUIRED_FOR_ALL ")),
            Some(TotpPolicy::RequiredForAll)
        );
        // Pinning to `disabled` is the documented offline break-glass, so it
        // must be a real pin — not "unset".
        assert_eq!(
            parse_totp_policy_env(Some("disabled")),
            Some(TotpPolicy::Disabled)
        );

        // A typo must not silently read as either extreme: no pin, and the
        // stored setting keeps governing.
        assert_eq!(parse_totp_policy_env(Some("requird_for_all")), None);
        assert_eq!(parse_totp_policy_env(Some("true")), None);
        assert_eq!(parse_totp_policy_env(Some("")), None);
    }

    #[test]
    fn test_config_allow_local_admin_login() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("ALLOW_LOCAL_ADMIN_LOGIN").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);

        // Default is false
        env::remove_var("ALLOW_LOCAL_ADMIN_LOGIN");
        let config = Config::from_env().unwrap();
        assert!(!config.allow_local_admin_login);

        // "true" enables it
        env::set_var("ALLOW_LOCAL_ADMIN_LOGIN", "true");
        let config = Config::from_env().unwrap();
        assert!(config.allow_local_admin_login);

        // "1" also enables it
        env::set_var("ALLOW_LOCAL_ADMIN_LOGIN", "1");
        let config = Config::from_env().unwrap();
        assert!(config.allow_local_admin_login);

        // "false" does not enable it
        env::set_var("ALLOW_LOCAL_ADMIN_LOGIN", "false");
        let config = Config::from_env().unwrap();
        assert!(!config.allow_local_admin_login);

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_flag {
            env::set_var("ALLOW_LOCAL_ADMIN_LOGIN", v);
        } else {
            env::remove_var("ALLOW_LOCAL_ADMIN_LOGIN");
        }
    }

    #[test]
    fn test_config_sso_disable_admin_break_glass() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("SSO_DISABLE_ADMIN_BREAK_GLASS").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);

        // Default is false: the admin break-glass stays enabled (#2018).
        env::remove_var("SSO_DISABLE_ADMIN_BREAK_GLASS");
        let config = Config::from_env().unwrap();
        assert!(!config.sso_disable_admin_break_glass);

        // "true" opts into strict SSO-only enforcement.
        env::set_var("SSO_DISABLE_ADMIN_BREAK_GLASS", "true");
        let config = Config::from_env().unwrap();
        assert!(config.sso_disable_admin_break_glass);

        // "1" also opts in.
        env::set_var("SSO_DISABLE_ADMIN_BREAK_GLASS", "1");
        let config = Config::from_env().unwrap();
        assert!(config.sso_disable_admin_break_glass);

        // Any other value leaves the break-glass enabled.
        env::set_var("SSO_DISABLE_ADMIN_BREAK_GLASS", "false");
        let config = Config::from_env().unwrap();
        assert!(!config.sso_disable_admin_break_glass);

        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("SSO_DISABLE_ADMIN_BREAK_GLASS", saved_flag);
    }

    #[test]
    fn test_config_oidc_silent_sso_kill_switch() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_flag = env::var("OIDC_SILENT_SSO").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);

        // Default is ON: existing deployments get silent SSO without new
        // configuration.
        env::remove_var("OIDC_SILENT_SSO");
        let config = Config::from_env().unwrap();
        assert!(config.oidc_silent_sso_enabled);

        // "false" and "0" are the explicit kill switch.
        env::set_var("OIDC_SILENT_SSO", "false");
        let config = Config::from_env().unwrap();
        assert!(!config.oidc_silent_sso_enabled);

        env::set_var("OIDC_SILENT_SSO", "0");
        let config = Config::from_env().unwrap();
        assert!(!config.oidc_silent_sso_enabled);

        // Any other value (including a typo) leaves the feature enabled, so a
        // misspelled opt-out is visible rather than silently flipping an
        // unrelated default.
        env::set_var("OIDC_SILENT_SSO", "true");
        let config = Config::from_env().unwrap();
        assert!(config.oidc_silent_sso_enabled);

        restore_env("DATABASE_URL", saved_db);
        restore_env("JWT_SECRET", saved_jwt);
        restore_env("OIDC_SILENT_SSO", saved_flag);
    }

    #[test]
    fn test_device_auth_config_defaults_off_and_clamps() {
        let _lock = ENV_MUTEX.lock().unwrap();
        const KEYS: &[&str] = &[
            "DEVICE_AUTH_ENABLED",
            "DEVICE_AUTH_CODE_TTL_SECS",
            "DEVICE_AUTH_POLL_INTERVAL_SECS",
            "DEVICE_AUTH_CODE_REQUESTS_PER_WINDOW",
            "DEVICE_AUTH_MAX_FAILED_ATTEMPTS_PER_USER",
            "DEVICE_AUTH_MAX_FAILED_ATTEMPTS_PER_IP",
            "DEVICE_AUTH_FAILED_ATTEMPT_WINDOW_SECS",
        ];
        let saved: Vec<Option<String>> = KEYS.iter().map(|k| env::var(k).ok()).collect();

        // Unset: the grant is off and every knob has its documented default.
        for key in KEYS {
            env::remove_var(key);
        }
        assert_eq!(DeviceAuthConfig::from_env(), DeviceAuthConfig::default());
        assert!(!DeviceAuthConfig::default().enabled);

        // Only an explicit true/1 turns it on; a typo leaves it off.
        env::set_var("DEVICE_AUTH_ENABLED", "yes");
        assert!(!DeviceAuthConfig::from_env().enabled);
        env::set_var("DEVICE_AUTH_ENABLED", "1");
        assert!(DeviceAuthConfig::from_env().enabled);

        // Out-of-range values are clamped rather than honoured, so a code can
        // neither live forever nor be polled with no interval.
        env::set_var("DEVICE_AUTH_CODE_TTL_SECS", "999999");
        env::set_var("DEVICE_AUTH_POLL_INTERVAL_SECS", "0");
        env::set_var("DEVICE_AUTH_CODE_REQUESTS_PER_WINDOW", "0");
        env::set_var("DEVICE_AUTH_MAX_FAILED_ATTEMPTS_PER_USER", "100000");
        env::set_var("DEVICE_AUTH_MAX_FAILED_ATTEMPTS_PER_IP", "0");
        env::set_var("DEVICE_AUTH_FAILED_ATTEMPT_WINDOW_SECS", "1");
        let config = DeviceAuthConfig::from_env();
        assert_eq!(config.code_ttl_secs, 1800);
        assert_eq!(config.poll_interval_secs, 1);
        assert_eq!(config.code_requests_per_window, 1);
        assert_eq!(config.max_failed_attempts_per_user, 100);
        assert_eq!(config.max_failed_attempts_per_ip, 1);
        assert_eq!(config.failed_attempt_window_secs, 60);

        for (key, value) in KEYS.iter().zip(saved) {
            restore_env(key, value);
        }
    }

    #[test]
    fn test_proxy_upstream_settings_defaults_parse_and_clamp() {
        let _lock = ENV_MUTEX.lock().unwrap();
        const KEYS: &[&str] = &[
            "PROXY_UPSTREAM_CONNECT_TIMEOUT_SECS",
            "PROXY_UPSTREAM_READ_TIMEOUT_SECS",
            "PROXY_UPSTREAM_FETCH_DEADLINE_SECS",
            "PROXY_UPSTREAM_MAX_DETACHED_FILLS",
            "PROXY_UPSTREAM_FINISH_FILL_ON_DISCONNECT",
            "PROXY_UPSTREAM_STREAM_DEADLINE_SECS",
        ];
        let saved: Vec<Option<String>> = KEYS.iter().map(|k| env::var(k).ok()).collect();

        for key in KEYS {
            env::remove_var(key);
        }
        let defaults = ProxyUpstreamSettings::from_env();
        assert_eq!(defaults, ProxyUpstreamSettings::default());
        assert_eq!(defaults.connect(), std::time::Duration::from_secs(10));
        assert_eq!(defaults.read(), std::time::Duration::from_secs(60));
        assert_eq!(
            defaults.fetch_deadline(),
            std::time::Duration::from_secs(600)
        );
        assert_eq!(defaults.max_detached_fills, 16);
        // #6400: both opt-ins keep the earlier behaviour by default.
        assert!(defaults.finish_fill_on_disconnect);
        assert_eq!(defaults.stream_deadline(), None);

        env::set_var("PROXY_UPSTREAM_CONNECT_TIMEOUT_SECS", "5");
        env::set_var("PROXY_UPSTREAM_READ_TIMEOUT_SECS", "30");
        env::set_var("PROXY_UPSTREAM_FETCH_DEADLINE_SECS", "45");
        env::set_var("PROXY_UPSTREAM_MAX_DETACHED_FILLS", "0");
        let set = ProxyUpstreamSettings::from_env();
        assert_eq!(
            (
                set.connect_secs,
                set.read_secs,
                set.fetch_deadline_secs,
                set.max_detached_fills
            ),
            (5, 30, 45, 0)
        );

        env::set_var("PROXY_UPSTREAM_FINISH_FILL_ON_DISCONNECT", "false");
        env::set_var("PROXY_UPSTREAM_STREAM_DEADLINE_SECS", "900");
        let opted = ProxyUpstreamSettings::from_env();
        assert!(!opted.finish_fill_on_disconnect);
        assert_eq!(
            opted.stream_deadline(),
            Some(std::time::Duration::from_secs(900))
        );
        env::set_var("PROXY_UPSTREAM_FINISH_FILL_ON_DISCONNECT", "maybe");
        env::set_var("PROXY_UPSTREAM_STREAM_DEADLINE_SECS", "99999999");
        let odd = ProxyUpstreamSettings::from_env();
        assert!(odd.finish_fill_on_disconnect, "only false/0 turns it off");
        assert_eq!(odd.stream_deadline_secs, 604_800);

        // Zero would disable a timeout outright and a huge value would pin a
        // stalled connection; both are clamped. Garbage keeps the default.
        env::set_var("PROXY_UPSTREAM_CONNECT_TIMEOUT_SECS", "0");
        env::set_var("PROXY_UPSTREAM_READ_TIMEOUT_SECS", "999999");
        env::set_var("PROXY_UPSTREAM_FETCH_DEADLINE_SECS", "soon");
        env::set_var("PROXY_UPSTREAM_MAX_DETACHED_FILLS", "100000");
        let clamped = ProxyUpstreamSettings::from_env();
        assert_eq!(clamped.connect_secs, 1);
        assert_eq!(clamped.read_secs, 3600);
        assert_eq!(clamped.fetch_deadline_secs, 600);
        assert_eq!(clamped.max_detached_fills, 1024);

        for (key, value) in KEYS.iter().zip(saved) {
            restore_env(key, value);
        }
    }

    #[test]
    fn test_config_custom_jwt_expiry() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_exp = env::var("JWT_EXPIRATION_SECS").ok();
        let saved_access = env::var("JWT_ACCESS_TOKEN_EXPIRY_MINUTES").ok();
        let saved_refresh = env::var("JWT_REFRESH_TOKEN_EXPIRY_DAYS").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("JWT_EXPIRATION_SECS", "3600");
        env::set_var("JWT_ACCESS_TOKEN_EXPIRY_MINUTES", "15");
        env::set_var("JWT_REFRESH_TOKEN_EXPIRY_DAYS", "14");

        let config = Config::from_env().unwrap();
        assert_eq!(config.jwt_expiration_secs, 3600);
        assert_eq!(config.jwt_access_token_expiry_minutes, 15);
        assert_eq!(config.jwt_refresh_token_expiry_days, 14);

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_exp {
            env::set_var("JWT_EXPIRATION_SECS", v);
        } else {
            env::remove_var("JWT_EXPIRATION_SECS");
        }
        if let Some(v) = saved_access {
            env::set_var("JWT_ACCESS_TOKEN_EXPIRY_MINUTES", v);
        } else {
            env::remove_var("JWT_ACCESS_TOKEN_EXPIRY_MINUTES");
        }
        if let Some(v) = saved_refresh {
            env::set_var("JWT_REFRESH_TOKEN_EXPIRY_DAYS", v);
        } else {
            env::remove_var("JWT_REFRESH_TOKEN_EXPIRY_DAYS");
        }
    }

    #[test]
    fn test_config_gc_schedule_default() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_gc = env::var("GC_SCHEDULE").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::remove_var("GC_SCHEDULE");

        let config = Config::from_env().unwrap();
        assert_eq!(config.gc_schedule, "0 0 * * * *");

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_gc {
            env::set_var("GC_SCHEDULE", v);
        }
    }

    #[test]
    fn test_config_gc_schedule_custom() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_gc = env::var("GC_SCHEDULE").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("GC_SCHEDULE", "0 30 2 * * *");

        let config = Config::from_env().unwrap();
        assert_eq!(config.gc_schedule, "0 30 2 * * *");

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_gc {
            env::set_var("GC_SCHEDULE", v);
        } else {
            env::remove_var("GC_SCHEDULE");
        }
    }

    #[test]
    fn test_config_lifecycle_check_interval_default() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_lc = env::var("LIFECYCLE_CHECK_INTERVAL_SECS").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::remove_var("LIFECYCLE_CHECK_INTERVAL_SECS");

        let config = Config::from_env().unwrap();
        assert_eq!(config.lifecycle_check_interval_secs, 60);

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_lc {
            env::set_var("LIFECYCLE_CHECK_INTERVAL_SECS", v);
        }
    }

    #[test]
    fn test_config_lifecycle_check_interval_custom() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_lc = env::var("LIFECYCLE_CHECK_INTERVAL_SECS").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("LIFECYCLE_CHECK_INTERVAL_SECS", "300");

        let config = Config::from_env().unwrap();
        assert_eq!(config.lifecycle_check_interval_secs, 300);

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_lc {
            env::set_var("LIFECYCLE_CHECK_INTERVAL_SECS", v);
        } else {
            env::remove_var("LIFECYCLE_CHECK_INTERVAL_SECS");
        }
    }

    #[test]
    fn test_config_optional_s3_fields() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_bucket = env::var("S3_BUCKET").ok();
        let saved_region = env::var("S3_REGION").ok();
        let saved_endpoint = env::var("S3_ENDPOINT").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("S3_BUCKET", "my-bucket");
        env::set_var("S3_REGION", "us-east-1");
        env::set_var("S3_ENDPOINT", "http://minio:9000");

        let config = Config::from_env().unwrap();
        assert_eq!(config.s3_bucket.as_deref(), Some("my-bucket"));
        assert_eq!(config.s3_region.as_deref(), Some("us-east-1"));
        assert_eq!(config.s3_endpoint.as_deref(), Some("http://minio:9000"));

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_bucket {
            env::set_var("S3_BUCKET", v);
        } else {
            env::remove_var("S3_BUCKET");
        }
        if let Some(v) = saved_region {
            env::set_var("S3_REGION", v);
        } else {
            env::remove_var("S3_REGION");
        }
        if let Some(v) = saved_endpoint {
            env::set_var("S3_ENDPOINT", v);
        } else {
            env::remove_var("S3_ENDPOINT");
        }
    }

    #[test]
    fn test_config_backup_s3_bucket_env() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_backup_bucket = env::var("BACKUP_S3_BUCKET").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);

        // Unset => None (default behavior, backups reuse the primary bucket).
        env::remove_var("BACKUP_S3_BUCKET");
        let config = Config::from_env().unwrap();
        assert_eq!(config.backup_s3_bucket, None);

        // Set => surfaced on the config so the backup subsystem can route to it.
        env::set_var("BACKUP_S3_BUCKET", "ak-backups-cold");
        let config = Config::from_env().unwrap();
        assert_eq!(config.backup_s3_bucket.as_deref(), Some("ak-backups-cold"));

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_backup_bucket {
            env::set_var("BACKUP_S3_BUCKET", v);
        } else {
            env::remove_var("BACKUP_S3_BUCKET");
        }
    }

    #[test]
    fn test_config_max_upload_size_default() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_max = env::var("MAX_UPLOAD_SIZE").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::remove_var("MAX_UPLOAD_SIZE");

        let config = Config::from_env().unwrap();
        assert_eq!(config.max_upload_size_bytes, 10_737_418_240); // 10 GB

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_max {
            env::set_var("MAX_UPLOAD_SIZE", v);
        }
    }

    #[test]
    fn test_config_max_upload_size_custom() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_max = env::var("MAX_UPLOAD_SIZE").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("MAX_UPLOAD_SIZE", "1073741824"); // 1 GB

        let config = Config::from_env().unwrap();
        assert_eq!(config.max_upload_size_bytes, 1_073_741_824);

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_max {
            env::set_var("MAX_UPLOAD_SIZE", v);
        } else {
            env::remove_var("MAX_UPLOAD_SIZE");
        }
    }

    // -----------------------------------------------------------------------
    // BLOB_GC_MIN_AGE_SECS (#2906)
    // -----------------------------------------------------------------------

    #[test]
    fn test_config_blob_gc_min_age_from_env() {
        use crate::services::storage_gc_service::MIN_BLOB_AGE_SECS;
        let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        let cases: [(Option<&str>, u64); 6] = [
            (None, MIN_BLOB_AGE_SECS),
            (Some("garbage"), MIN_BLOB_AGE_SECS),
            (Some("120"), 120),
            (Some("3600"), 3600),
            (Some("1"), 60),
            (Some("99999999"), 7 * 24 * 60 * 60),
        ];
        for (raw, want) in cases {
            match raw {
                Some(v) => env::set_var("BLOB_GC_MIN_AGE_SECS", v),
                None => env::remove_var("BLOB_GC_MIN_AGE_SECS"),
            }
            let config = Config::from_env().expect("config should load");
            assert_eq!(
                config.blob_gc_min_age_secs, want,
                "BLOB_GC_MIN_AGE_SECS={raw:?}"
            );
        }
        env::remove_var("BLOB_GC_MIN_AGE_SECS");
        assert_eq!(Config::default().blob_gc_min_age_secs, MIN_BLOB_AGE_SECS);
    }

    // -----------------------------------------------------------------------
    // GRPC_BIND_IP / METRICS_BIND_IP (#2161)
    // -----------------------------------------------------------------------

    #[test]
    fn parse_bind_ip_defaults_to_every_interface_when_unset_or_blank() {
        for raw in [None, Some(""), Some("   ")] {
            assert_eq!(
                parse_bind_ip("GRPC_BIND_IP", raw).unwrap(),
                DEFAULT_LISTENER_BIND_IP,
                "{raw:?} must keep the historical 0.0.0.0 bind"
            );
        }
    }

    #[test]
    fn parse_bind_ip_accepts_ipv4_and_ipv6_literals() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let cases: [(&str, IpAddr); 5] = [
            ("127.0.0.1", IpAddr::V4(Ipv4Addr::LOCALHOST)),
            (" 10.1.2.3 ", IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
            ("::1", IpAddr::V6(Ipv6Addr::LOCALHOST)),
            ("[::1]", IpAddr::V6(Ipv6Addr::LOCALHOST)),
            ("::", IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
        ];
        for (raw, want) in cases {
            assert_eq!(parse_bind_ip("METRICS_BIND_IP", Some(raw)).unwrap(), want);
        }
    }

    #[test]
    fn parse_bind_ip_rejects_garbage_ports_and_hostnames() {
        for raw in [
            "localhost",
            "127.0.0.1:9090",
            "[::1]:9090",
            "999.0.0.1",
            "[::1",
        ] {
            let err = parse_bind_ip("GRPC_BIND_IP", Some(raw))
                .expect_err(&format!("{raw:?} must be rejected"));
            let msg = err.to_string();
            assert!(msg.contains("GRPC_BIND_IP"), "error names the var: {msg}");
        }
    }

    #[test]
    fn test_config_listener_bind_ips_from_env() {
        let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::remove_var("GRPC_BIND_IP");
        env::remove_var("METRICS_BIND_IP");

        let config = Config::from_env().expect("defaults load");
        assert_eq!(config.grpc_bind_ip, DEFAULT_LISTENER_BIND_IP);
        assert_eq!(config.metrics_bind_ip, DEFAULT_LISTENER_BIND_IP);

        env::set_var("GRPC_BIND_IP", "127.0.0.1");
        env::set_var("METRICS_BIND_IP", "::1");
        let config = Config::from_env().expect("valid bind IPs load");
        assert_eq!(config.grpc_bind_ip.to_string(), "127.0.0.1");
        assert_eq!(config.metrics_bind_ip.to_string(), "::1");
        assert_eq!(
            std::net::SocketAddr::new(config.metrics_bind_ip, 9091).to_string(),
            "[::1]:9091",
            "an IPv6 bind IP must combine with the port without manual brackets"
        );

        // An invalid value fails startup instead of silently binding 0.0.0.0.
        env::set_var("METRICS_BIND_IP", "not-an-ip");
        assert!(Config::from_env().is_err());
        env::set_var("METRICS_BIND_IP", "::1");
        env::set_var("GRPC_BIND_IP", "127.0.0.1:9090");
        assert!(Config::from_env().is_err());

        env::remove_var("GRPC_BIND_IP");
        env::remove_var("METRICS_BIND_IP");
    }

    #[test]
    fn test_config_metrics_port_unset_is_none() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_port = env::var("METRICS_PORT").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::remove_var("METRICS_PORT");

        let config = Config::from_env().unwrap();
        assert!(config.metrics_port.is_none());

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_port {
            env::set_var("METRICS_PORT", v);
        }
    }

    #[test]
    fn test_config_metrics_port_set() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_port = env::var("METRICS_PORT").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("METRICS_PORT", "9091");

        let config = Config::from_env().unwrap();
        assert_eq!(config.metrics_port, Some(9091));

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_port {
            env::set_var("METRICS_PORT", v);
        } else {
            env::remove_var("METRICS_PORT");
        }
    }

    #[test]
    fn test_config_metrics_port_invalid_is_none() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_port = env::var("METRICS_PORT").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("METRICS_PORT", "not-a-port");

        let config = Config::from_env().unwrap();
        assert!(config.metrics_port.is_none());

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_port {
            env::set_var("METRICS_PORT", v);
        } else {
            env::remove_var("METRICS_PORT");
        }
    }

    #[test]
    fn test_config_max_upload_size_zero_disables() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_max = env::var("MAX_UPLOAD_SIZE").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("MAX_UPLOAD_SIZE", "0");

        let config = Config::from_env().unwrap();
        assert_eq!(config.max_upload_size_bytes, 0);

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        if let Some(v) = saved_max {
            env::set_var("MAX_UPLOAD_SIZE", v);
        } else {
            env::remove_var("MAX_UPLOAD_SIZE");
        }
    }

    // -----------------------------------------------------------------------
    // PASSWORD_HISTORY_COUNT
    // -----------------------------------------------------------------------

    #[test]
    fn test_password_history_count_default_zero() {
        let _lock = ENV_MUTEX.lock().unwrap();
        env::remove_var("PASSWORD_HISTORY_COUNT");
        let result: u32 = env_parse("PASSWORD_HISTORY_COUNT", 0);
        assert_eq!(result, 0);
    }

    #[test]
    fn test_password_history_count_parsed() {
        let _lock = ENV_MUTEX.lock().unwrap();
        env::set_var("PASSWORD_HISTORY_COUNT", "12");
        let result: u32 = env_parse("PASSWORD_HISTORY_COUNT", 0);
        assert_eq!(result, 12);
        env::remove_var("PASSWORD_HISTORY_COUNT");
    }

    #[test]
    fn test_password_history_count_invalid_falls_back() {
        let _lock = ENV_MUTEX.lock().unwrap();
        env::set_var("PASSWORD_HISTORY_COUNT", "not-a-number");
        let result: u32 = env_parse("PASSWORD_HISTORY_COUNT", 0);
        assert_eq!(result, 0);
        env::remove_var("PASSWORD_HISTORY_COUNT");
    }

    #[test]
    fn test_password_history_count_clamped_to_max_24() {
        let _lock = ENV_MUTEX.lock().unwrap();
        env::set_var("PASSWORD_HISTORY_COUNT", "100");
        let result: u32 = env_parse::<u32>("PASSWORD_HISTORY_COUNT", 0).min(24);
        assert_eq!(result, 24);
        env::remove_var("PASSWORD_HISTORY_COUNT");
    }

    #[test]
    fn test_password_history_count_at_max_not_clamped() {
        let _lock = ENV_MUTEX.lock().unwrap();
        env::set_var("PASSWORD_HISTORY_COUNT", "24");
        let result: u32 = env_parse::<u32>("PASSWORD_HISTORY_COUNT", 0).min(24);
        assert_eq!(result, 24);
        env::remove_var("PASSWORD_HISTORY_COUNT");
    }

    #[test]
    fn test_password_history_count_below_max_not_clamped() {
        let _lock = ENV_MUTEX.lock().unwrap();
        env::set_var("PASSWORD_HISTORY_COUNT", "10");
        let result: u32 = env_parse::<u32>("PASSWORD_HISTORY_COUNT", 0).min(24);
        assert_eq!(result, 10);
        env::remove_var("PASSWORD_HISTORY_COUNT");
    }

    // ── presigned downloads config tests ──────────────────────────────

    #[test]
    fn test_presigned_downloads_disabled_by_default() {
        let _lock = ENV_MUTEX.lock().unwrap();
        env::remove_var("PRESIGNED_DOWNLOADS_ENABLED");
        let enabled = matches!(
            env::var("PRESIGNED_DOWNLOADS_ENABLED").as_deref(),
            Ok("true" | "1")
        );
        assert!(!enabled);
    }

    #[test]
    fn test_presigned_downloads_enabled_true() {
        let _lock = ENV_MUTEX.lock().unwrap();
        env::set_var("PRESIGNED_DOWNLOADS_ENABLED", "true");
        let enabled = matches!(
            env::var("PRESIGNED_DOWNLOADS_ENABLED").as_deref(),
            Ok("true" | "1")
        );
        assert!(enabled);
        env::remove_var("PRESIGNED_DOWNLOADS_ENABLED");
    }

    #[test]
    fn test_presigned_downloads_enabled_one() {
        let _lock = ENV_MUTEX.lock().unwrap();
        env::set_var("PRESIGNED_DOWNLOADS_ENABLED", "1");
        let enabled = matches!(
            env::var("PRESIGNED_DOWNLOADS_ENABLED").as_deref(),
            Ok("true" | "1")
        );
        assert!(enabled);
        env::remove_var("PRESIGNED_DOWNLOADS_ENABLED");
    }

    #[test]
    fn test_presigned_download_expiry_default() {
        let _lock = ENV_MUTEX.lock().unwrap();
        env::remove_var("PRESIGNED_DOWNLOAD_EXPIRY_SECS");
        let expiry: u64 = env_parse("PRESIGNED_DOWNLOAD_EXPIRY_SECS", 300);
        assert_eq!(expiry, 300);
    }

    // ── proxy cross-replica single-flight config tests (#1609) ────────────

    #[test]
    fn test_proxy_singleflight_advisory_locks_disabled_by_default() {
        let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::remove_var("PROXY_SINGLEFLIGHT_ADVISORY_LOCKS_ENABLED");
        env::remove_var("PROXY_SINGLEFLIGHT_LOCK_POLL_INTERVAL_MS");
        env::remove_var("PROXY_SINGLEFLIGHT_LOCK_WAIT_TIMEOUT_SECS");
        let config = Config::from_env().expect("config should load");
        assert!(!config.proxy_singleflight_advisory_locks_enabled);
        assert_eq!(config.proxy_singleflight_lock_poll_interval_ms, 200);
        assert_eq!(config.proxy_singleflight_lock_wait_timeout_secs, 65);
    }

    #[test]
    fn test_proxy_singleflight_advisory_locks_opt_in() {
        let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("PROXY_SINGLEFLIGHT_ADVISORY_LOCKS_ENABLED", "true");
        env::set_var("PROXY_SINGLEFLIGHT_LOCK_POLL_INTERVAL_MS", "125");
        env::set_var("PROXY_SINGLEFLIGHT_LOCK_WAIT_TIMEOUT_SECS", "42");
        let config = Config::from_env().expect("config should load");
        assert!(config.proxy_singleflight_advisory_locks_enabled);
        assert_eq!(config.proxy_singleflight_lock_poll_interval_ms, 125);
        assert_eq!(config.proxy_singleflight_lock_wait_timeout_secs, 42);
        env::remove_var("PROXY_SINGLEFLIGHT_ADVISORY_LOCKS_ENABLED");
        env::remove_var("PROXY_SINGLEFLIGHT_LOCK_POLL_INTERVAL_MS");
        env::remove_var("PROXY_SINGLEFLIGHT_LOCK_WAIT_TIMEOUT_SECS");
    }

    #[test]
    fn test_oci_virtual_negative_cache_defaults() {
        let config = Config::default();
        assert_eq!(config.oci_virtual_negative_cache_ttl_ms, 5_000);
        assert_eq!(config.oci_virtual_negative_cache_max_entries, 4096);
    }

    #[test]
    fn test_oci_virtual_negative_cache_config_from_env() {
        let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS", "1234");
        env::set_var("OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES", "17");

        let config = Config::from_env().expect("config should load");

        assert_eq!(config.oci_virtual_negative_cache_ttl_ms, 1234);
        assert_eq!(config.oci_virtual_negative_cache_max_entries, 17);

        env::remove_var("OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS");
        env::remove_var("OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES");
    }

    #[test]
    fn test_oci_virtual_negative_cache_invalid_values_fall_back_to_defaults() {
        let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS", "invalid");
        env::set_var("OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES", "-1");

        let config = Config::from_env().expect("config should load");

        assert_eq!(
            config.oci_virtual_negative_cache_ttl_ms,
            DEFAULT_OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS
        );
        assert_eq!(
            config.oci_virtual_negative_cache_max_entries,
            DEFAULT_OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES
        );

        env::remove_var("OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS");
        env::remove_var("OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES");
    }

    #[test]
    fn test_oci_virtual_negative_cache_explicit_zero_is_preserved() {
        let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS", "0");
        env::set_var("OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES", "0");

        let config = Config::from_env().expect("config should load");

        assert_eq!(config.oci_virtual_negative_cache_ttl_ms, 0);
        assert_eq!(config.oci_virtual_negative_cache_max_entries, 0);

        env::remove_var("OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS");
        env::remove_var("OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES");
    }

    #[test]
    fn test_oci_virtual_negative_cache_enormous_values_are_clamped() {
        let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        // An hour-long TTL would hold a 404 on a freshly published tag for the
        // whole hour, and at the cap the insert path (which only evicts
        // past-TTL entries) would refuse every further insert for just as long.
        env::set_var("OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS", "3600000");
        env::set_var("OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES", "100000000");

        let config = Config::from_env().expect("config should load");

        assert_eq!(
            config.oci_virtual_negative_cache_ttl_ms,
            MAX_OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS
        );
        assert_eq!(
            config.oci_virtual_negative_cache_max_entries,
            MAX_OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES
        );

        env::remove_var("OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS");
        env::remove_var("OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES");
    }

    #[test]
    fn test_oci_virtual_negative_cache_ttl_ceiling_tracks_proxy_negative_window() {
        // The virtual resolver's negative cache records "no member resolved
        // this key", which a throttled or broken member produces as well as a
        // real 404; the proxy layer's negative cache records only a definitive
        // upstream 404. The weaker negative must never outlive the stronger
        // one, so the ceiling is that window, not a free-standing number. If
        // `NEGATIVE_CACHE_TTL_SECS` moves, this moves with it on purpose.
        assert_eq!(
            MAX_OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS,
            crate::services::cache_classifier::NEGATIVE_CACHE_TTL_SECS as u64 * 1_000
        );
    }

    #[test]
    fn test_npm_virtual_negative_cache_defaults() {
        let config = Config::default();
        assert_eq!(config.npm_virtual_negative_cache_ttl_ms, 5_000);
        assert_eq!(config.npm_virtual_negative_cache_max_entries, 4096);
    }

    #[test]
    fn test_npm_virtual_negative_cache_config_from_env() {
        let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS", "1234");
        env::set_var("NPM_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES", "17");

        let config = Config::from_env().expect("config should load");

        assert_eq!(config.npm_virtual_negative_cache_ttl_ms, 1234);
        assert_eq!(config.npm_virtual_negative_cache_max_entries, 17);

        env::remove_var("NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS");
        env::remove_var("NPM_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES");
    }

    #[test]
    fn test_npm_virtual_negative_cache_enormous_values_are_clamped() {
        let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS", "3600000");
        env::set_var("NPM_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES", "100000000");

        let config = Config::from_env().expect("config should load");

        assert_eq!(
            config.npm_virtual_negative_cache_ttl_ms,
            MAX_NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS
        );
        assert_eq!(
            config.npm_virtual_negative_cache_max_entries,
            MAX_NPM_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES
        );

        env::remove_var("NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS");
        env::remove_var("NPM_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES");
    }

    #[test]
    fn test_npm_virtual_negative_cache_ttl_ceiling_tracks_proxy_negative_window() {
        // The member walk's negative entry records "this member did not have
        // the package" — weaker than the proxy layer's status-gated 404 — so
        // its ceiling must stay tied to that window (#3951).
        assert_eq!(
            MAX_NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS,
            crate::services::cache_classifier::NEGATIVE_CACHE_TTL_SECS as u64 * 1_000
        );
    }

    #[test]
    fn test_presigned_download_expiry_custom() {
        let _lock = ENV_MUTEX.lock().unwrap();
        env::set_var("PRESIGNED_DOWNLOAD_EXPIRY_SECS", "600");
        let expiry: u64 = env_parse("PRESIGNED_DOWNLOAD_EXPIRY_SECS", 300);
        assert_eq!(expiry, 600);
        env::remove_var("PRESIGNED_DOWNLOAD_EXPIRY_SECS");
    }

    /// #6633: `S3_PRESIGN_EXPIRY_SECS` was parsed and logged but never used;
    /// every URL was signed for `PRESIGNED_DOWNLOAD_EXPIRY_SECS` (default 300).
    #[test]
    fn test_s3_presign_expiry_secs_sets_presigned_ttl_6633() {
        let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::remove_var("PRESIGNED_DOWNLOAD_EXPIRY_SECS");
        env::set_var("S3_PRESIGN_EXPIRY_SECS", "900");
        let config = Config::from_env().expect("config should load");
        assert_eq!(config.presigned_download_expiry_secs, 900);

        // The current name wins over the deprecated one.
        env::set_var("PRESIGNED_DOWNLOAD_EXPIRY_SECS", "120");
        let config = Config::from_env().expect("config should load");
        assert_eq!(config.presigned_download_expiry_secs, 120);

        env::remove_var("PRESIGNED_DOWNLOAD_EXPIRY_SECS");
        env::remove_var("S3_PRESIGN_EXPIRY_SECS");
        let config = Config::from_env().expect("config should load");
        assert_eq!(config.presigned_download_expiry_secs, 300);
    }

    #[test]
    fn test_s3_presign_expiry_deprecation_message_6633() {
        assert_eq!(s3_presign_expiry_deprecation(None, None), None);
        assert_eq!(s3_presign_expiry_deprecation(Some(60), None), None);
        let renamed = s3_presign_expiry_deprecation(None, Some("900")).unwrap();
        assert!(
            renamed.contains("PRESIGNED_DOWNLOAD_EXPIRY_SECS=900"),
            "{renamed}"
        );
        let ignored = s3_presign_expiry_deprecation(Some(60), Some("900")).unwrap();
        assert!(ignored.contains("ignored because"), "{ignored}");
        let bad = s3_presign_expiry_deprecation(None, Some("1h")).unwrap();
        assert!(bad.contains("not a number"), "{bad}");
        assert!(!bad.contains("PRESIGNED_DOWNLOAD_EXPIRY_SECS=1h"), "{bad}");
    }

    /// Review of #6653: the TTL and the warning must agree when a value does
    /// not parse. An unparseable current name falls back to the legacy value,
    /// and the warning then says to rename, not "ignored".
    #[test]
    fn test_presigned_expiry_precedence_matches_warning_6633() {
        let cases: [(Option<&str>, Option<&str>, u64); 6] = [
            (None, None, 300),
            (Some("120"), None, 120),
            (None, Some("900"), 900),
            (Some("120"), Some("900"), 120),
            (Some("5m"), Some("900"), 900),
            (None, Some("1h"), 300),
        ];
        for (current_raw, legacy_raw, want) in cases {
            let current = parse_expiry_secs(current_raw);
            let ttl = resolve_presigned_download_expiry(current, parse_expiry_secs(legacy_raw));
            assert_eq!(ttl, want, "{current_raw:?} {legacy_raw:?}");
            if let Some(msg) = s3_presign_expiry_deprecation(current, legacy_raw) {
                let legacy_used =
                    ttl != DEFAULT_PRESIGNED_DOWNLOAD_EXPIRY_SECS && current.is_none();
                assert_eq!(
                    msg.contains("rename it to"),
                    legacy_used,
                    "{current_raw:?} {legacy_raw:?}: {msg}"
                );
            }
        }
    }

    /// #6633: setting only one of the two redirect switches leaves redirects
    /// off, and the startup line has to say so and name the missing one.
    #[test]
    fn test_presigned_redirect_startup_message_6633() {
        let (warn, msg) = presigned_redirect_startup_message(true, "s3", true, 900);
        assert!(!warn);
        assert!(
            msg.contains("redirects on") && msg.contains("900s"),
            "{msg}"
        );

        let (_, msg) = presigned_redirect_startup_message(true, "s3", true, 1_000_000);
        assert!(
            msg.contains("604800s") && msg.contains("capped at 7 days"),
            "{msg}"
        );

        let (warn, msg) = presigned_redirect_startup_message(false, "s3", true, 900);
        assert!(warn);
        assert!(
            msg.contains("redirects off") && msg.contains("PRESIGNED_DOWNLOADS_ENABLED=true"),
            "{msg}"
        );

        let (warn, msg) = presigned_redirect_startup_message(true, "s3", false, 900);
        assert!(warn);
        assert!(
            msg.contains("redirects off") && msg.contains("S3_REDIRECT_DOWNLOADS=true"),
            "{msg}"
        );

        let (warn, msg) = presigned_redirect_startup_message(true, "azure", false, 300);
        assert!(warn);
        assert!(msg.contains("AZURE_REDIRECT_DOWNLOADS=true"), "{msg}");

        let (warn, msg) = presigned_redirect_startup_message(false, "filesystem", false, 300);
        assert!(!warn);
        assert!(msg.contains("redirects off"), "{msg}");
    }

    // -----------------------------------------------------------------------
    // Rate limit defaults (#692)
    // -----------------------------------------------------------------------

    #[test]
    fn test_config_rate_limit_api_default_is_10000() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_rate = env::var("RATE_LIMIT_API_PER_MIN").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::remove_var("RATE_LIMIT_API_PER_MIN");

        let config = Config::from_env().expect("Config should load");
        assert_eq!(
            config.rate_limit_api_per_window, 10000,
            "Default API rate limit should be 10000 after #692 fix"
        );

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        match saved_rate {
            Some(v) => env::set_var("RATE_LIMIT_API_PER_MIN", v),
            None => env::remove_var("RATE_LIMIT_API_PER_MIN"),
        }
    }

    #[test]
    fn test_config_rate_limit_api_env_override() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_rate = env::var("RATE_LIMIT_API_PER_MIN").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("RATE_LIMIT_API_PER_MIN", "25000");

        let config = Config::from_env().expect("Config should load");
        assert_eq!(config.rate_limit_api_per_window, 25000);

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        match saved_rate {
            Some(v) => env::set_var("RATE_LIMIT_API_PER_MIN", v),
            None => env::remove_var("RATE_LIMIT_API_PER_MIN"),
        }
    }

    // -----------------------------------------------------------------------
    // Password expiry notification config (#679)
    // -----------------------------------------------------------------------

    #[test]
    fn test_config_password_expiry_warning_days_custom() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_warn = env::var("PASSWORD_EXPIRY_WARNING_DAYS").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("PASSWORD_EXPIRY_WARNING_DAYS", "30,14,7,3,1");

        let config = Config::from_env().unwrap();
        // Should be sorted and deduped
        assert_eq!(config.password_expiry_warning_days, vec![1, 3, 7, 14, 30]);

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        match saved_warn {
            Some(v) => env::set_var("PASSWORD_EXPIRY_WARNING_DAYS", v),
            None => env::remove_var("PASSWORD_EXPIRY_WARNING_DAYS"),
        }
    }

    #[test]
    fn test_config_password_expiry_warning_days_dedup_and_sort() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_warn = env::var("PASSWORD_EXPIRY_WARNING_DAYS").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("PASSWORD_EXPIRY_WARNING_DAYS", "7,7,3,14,3");

        let config = Config::from_env().unwrap();
        // Duplicates removed and sorted
        assert_eq!(config.password_expiry_warning_days, vec![3, 7, 14]);

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        match saved_warn {
            Some(v) => env::set_var("PASSWORD_EXPIRY_WARNING_DAYS", v),
            None => env::remove_var("PASSWORD_EXPIRY_WARNING_DAYS"),
        }
    }

    #[test]
    fn test_config_password_expiry_warning_days_filters_zero() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_warn = env::var("PASSWORD_EXPIRY_WARNING_DAYS").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("PASSWORD_EXPIRY_WARNING_DAYS", "0,7,0,1");

        let config = Config::from_env().unwrap();
        // Zeros filtered out
        assert_eq!(config.password_expiry_warning_days, vec![1, 7]);

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        match saved_warn {
            Some(v) => env::set_var("PASSWORD_EXPIRY_WARNING_DAYS", v),
            None => env::remove_var("PASSWORD_EXPIRY_WARNING_DAYS"),
        }
    }

    #[test]
    fn test_config_password_expiry_warning_days_ignores_invalid() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_warn = env::var("PASSWORD_EXPIRY_WARNING_DAYS").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("PASSWORD_EXPIRY_WARNING_DAYS", "abc,7,,1,xyz");

        let config = Config::from_env().unwrap();
        // Non-numeric values filtered by parse, empty strings ignored
        assert_eq!(config.password_expiry_warning_days, vec![1, 7]);

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        match saved_warn {
            Some(v) => env::set_var("PASSWORD_EXPIRY_WARNING_DAYS", v),
            None => env::remove_var("PASSWORD_EXPIRY_WARNING_DAYS"),
        }
    }

    #[test]
    fn test_config_password_expiry_check_interval_custom() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_interval = env::var("PASSWORD_EXPIRY_CHECK_INTERVAL_SECS").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("PASSWORD_EXPIRY_CHECK_INTERVAL_SECS", "1800");

        let config = Config::from_env().unwrap();
        assert_eq!(config.password_expiry_check_interval_secs, 1800);

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        match saved_interval {
            Some(v) => env::set_var("PASSWORD_EXPIRY_CHECK_INTERVAL_SECS", v),
            None => env::remove_var("PASSWORD_EXPIRY_CHECK_INTERVAL_SECS"),
        }
    }

    // -----------------------------------------------------------------------
    // rate_limit_search_per_window env var override (#829)
    // -----------------------------------------------------------------------

    #[test]
    fn test_config_rate_limit_search_per_window_env_override() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_search = env::var("RATE_LIMIT_SEARCH_PER_MIN").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("RATE_LIMIT_SEARCH_PER_MIN", "500");

        let config = Config::from_env().unwrap();
        assert_eq!(config.rate_limit_search_per_window, 500);

        // Restore
        if let Some(v) = saved_db {
            env::set_var("DATABASE_URL", v);
        } else {
            env::remove_var("DATABASE_URL");
        }
        if let Some(v) = saved_jwt {
            env::set_var("JWT_SECRET", v);
        } else {
            env::remove_var("JWT_SECRET");
        }
        match saved_search {
            Some(v) => env::set_var("RATE_LIMIT_SEARCH_PER_MIN", v),
            None => env::remove_var("RATE_LIMIT_SEARCH_PER_MIN"),
        }
    }

    // -----------------------------------------------------------------------
    // dependency_track_enabled (issues #1395, #1480)
    //
    // Disabling Dependency-Track must be a single, authoritative kill
    // switch read from `DEPENDENCY_TRACK_ENABLED`. These tests pin the
    // parse behaviour: any value other than `true`/`1` (case-insensitive,
    // whitespace trimmed) keeps the integration off, regardless of
    // whether a stale `DEPENDENCY_TRACK_URL` is configured.
    // -----------------------------------------------------------------------

    /// Helper to set env, run a closure, and restore prior state. Keeps
    /// the env-mutated tests below from leaking state into other tests.
    fn with_dt_env<F: FnOnce()>(value: Option<&str>, f: F) {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_dt = env::var("DEPENDENCY_TRACK_ENABLED").ok();
        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        match value {
            Some(v) => env::set_var("DEPENDENCY_TRACK_ENABLED", v),
            None => env::remove_var("DEPENDENCY_TRACK_ENABLED"),
        }
        f();
        match saved_db {
            Some(v) => env::set_var("DATABASE_URL", v),
            None => env::remove_var("DATABASE_URL"),
        }
        match saved_jwt {
            Some(v) => env::set_var("JWT_SECRET", v),
            None => env::remove_var("JWT_SECRET"),
        }
        match saved_dt {
            Some(v) => env::set_var("DEPENDENCY_TRACK_ENABLED", v),
            None => env::remove_var("DEPENDENCY_TRACK_ENABLED"),
        }
    }

    #[test]
    fn test_dt_enabled_defaults_false_when_unset() {
        with_dt_env(None, || {
            let cfg = Config::from_env().unwrap();
            assert!(!cfg.dependency_track_enabled);
        });
    }

    #[test]
    fn test_dt_enabled_default_in_struct_default_is_false() {
        let cfg = Config::default();
        assert!(!cfg.dependency_track_enabled);
    }

    #[test]
    fn test_dt_enabled_explicit_true() {
        with_dt_env(Some("true"), || {
            let cfg = Config::from_env().unwrap();
            assert!(cfg.dependency_track_enabled);
        });
    }

    #[test]
    fn test_dt_enabled_explicit_one() {
        with_dt_env(Some("1"), || {
            let cfg = Config::from_env().unwrap();
            assert!(cfg.dependency_track_enabled);
        });
    }

    #[test]
    fn test_dt_enabled_case_insensitive_true() {
        with_dt_env(Some("TRUE"), || {
            let cfg = Config::from_env().unwrap();
            assert!(cfg.dependency_track_enabled);
        });
    }

    #[test]
    fn test_dt_enabled_with_whitespace() {
        with_dt_env(Some("  true  "), || {
            let cfg = Config::from_env().unwrap();
            assert!(cfg.dependency_track_enabled);
        });
    }

    #[test]
    fn test_dt_enabled_explicit_false() {
        with_dt_env(Some("false"), || {
            let cfg = Config::from_env().unwrap();
            assert!(!cfg.dependency_track_enabled);
        });
    }

    #[test]
    fn test_dt_enabled_empty_string_is_disabled() {
        with_dt_env(Some(""), || {
            let cfg = Config::from_env().unwrap();
            assert!(!cfg.dependency_track_enabled);
        });
    }

    #[test]
    fn test_dt_enabled_garbage_is_disabled() {
        with_dt_env(Some("yes"), || {
            let cfg = Config::from_env().unwrap();
            assert!(!cfg.dependency_track_enabled);
        });
        with_dt_env(Some("on"), || {
            let cfg = Config::from_env().unwrap();
            assert!(!cfg.dependency_track_enabled);
        });
    }

    /// Regression for #1395: a stale `DEPENDENCY_TRACK_URL` must not flip
    /// the enabled flag on its own. The flag is independent of URL
    /// presence.
    #[test]
    fn test_dt_enabled_independent_of_url() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_db = env::var("DATABASE_URL").ok();
        let saved_jwt = env::var("JWT_SECRET").ok();
        let saved_dt = env::var("DEPENDENCY_TRACK_ENABLED").ok();
        let saved_url = env::var("DEPENDENCY_TRACK_URL").ok();

        env::set_var("DATABASE_URL", "postgresql://127.0.0.1:1/testdb");
        env::set_var("JWT_SECRET", STRONG_SECRET);
        env::set_var("DEPENDENCY_TRACK_URL", "http://dt.example.com:8081");
        env::remove_var("DEPENDENCY_TRACK_ENABLED");

        let cfg = Config::from_env().unwrap();
        assert_eq!(
            cfg.dependency_track_url.as_deref(),
            Some("http://dt.example.com:8081")
        );
        assert!(
            !cfg.dependency_track_enabled,
            "URL set without ENABLED=true must leave integration disabled (issue #1395)"
        );

        // Restore
        match saved_db {
            Some(v) => env::set_var("DATABASE_URL", v),
            None => env::remove_var("DATABASE_URL"),
        }
        match saved_jwt {
            Some(v) => env::set_var("JWT_SECRET", v),
            None => env::remove_var("JWT_SECRET"),
        }
        match saved_dt {
            Some(v) => env::set_var("DEPENDENCY_TRACK_ENABLED", v),
            None => env::remove_var("DEPENDENCY_TRACK_ENABLED"),
        }
        match saved_url {
            Some(v) => env::set_var("DEPENDENCY_TRACK_URL", v),
            None => env::remove_var("DEPENDENCY_TRACK_URL"),
        }
    }

    // -----------------------------------------------------------------------
    // jwt_secret_warnings / jwt_secret_strength_error (pure; secret-strength
    // detection used by the unconditional startup hard-fail in every environment)
    // -----------------------------------------------------------------------

    /// A long, varied, non-sequential secret is strong and yields no warnings.
    /// Deliberately a readable passphrase (not a credential-shaped literal) so
    /// secret scanners do not flag this test fixture. It contains none of the
    /// denied weak substrings and has well over 16 distinct characters.
    const STRONG_SECRET: &str = "robust-passphrase-with-many-varied-glyphs-2468";

    #[test]
    fn jwt_warnings_strong_secret_is_clean() {
        assert!(
            jwt_secret_warnings(STRONG_SECRET).is_empty(),
            "a strong random secret must produce no warnings"
        );
    }

    #[test]
    fn jwt_warnings_too_short() {
        // A short (<32) value flags TooShort. Use a readable, non-credential-
        // shaped literal so secret scanners do not flag this test fixture.
        let secret = "short-passphrase-not-secret"; // 27 chars
        let w = jwt_secret_warnings(secret);
        assert!(w.contains(&JwtSecretWarning::TooShort));
        assert!(!w.contains(&JwtSecretWarning::KnownPlaceholder));
    }

    #[test]
    fn jwt_warnings_known_placeholder_case_insensitive() {
        assert!(jwt_secret_warnings("change-me-in-production-please")
            .contains(&JwtSecretWarning::KnownPlaceholder));
        assert!(
            jwt_secret_warnings("ChangeMe").contains(&JwtSecretWarning::KnownPlaceholder),
            "placeholder match must be case-insensitive"
        );
        assert!(
            jwt_secret_warnings("SECRET").contains(&JwtSecretWarning::KnownPlaceholder),
            "extended placeholder list must include common throwaways"
        );
    }

    #[test]
    fn jwt_warnings_low_entropy_repeated_char() {
        // 40 identical chars: long enough, but 1 distinct char -> low entropy.
        let secret = "a".repeat(40);
        let w = jwt_secret_warnings(&secret);
        assert!(w.contains(&JwtSecretWarning::LowEntropy));
        assert!(
            !w.contains(&JwtSecretWarning::TooShort),
            "40 chars is not too short"
        );
    }

    #[test]
    fn jwt_warnings_low_entropy_sequential() {
        // A single ascending run of 40 ASCII chars: 40 distinct characters and
        // long enough, but every step is +1 -> an obvious pattern -> low entropy.
        let secret: String = (b' '..=b'G').map(|b| b as char).collect();
        assert_eq!(secret.len(), 40);
        assert!(jwt_secret_warnings(&secret).contains(&JwtSecretWarning::LowEntropy));
    }

    #[test]
    fn jwt_warnings_short_placeholder_stacks() {
        // "secret" is short, a known placeholder, AND low entropy: all three.
        let w = jwt_secret_warnings("secret");
        assert!(w.contains(&JwtSecretWarning::TooShort));
        assert!(w.contains(&JwtSecretWarning::KnownPlaceholder));
        assert!(w.contains(&JwtSecretWarning::LowEntropy));
    }

    #[test]
    fn validate_jwt_secret_production_rejects_weak() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_env = env::var("ENVIRONMENT").ok();
        env::set_var("ENVIRONMENT", "production");

        let mut config = Config::test_config();
        config.jwt_secret = "secret".into();
        let result = config.validate_jwt_secret();
        assert!(result.is_err(), "production must reject a weak secret");
        assert!(result.unwrap_err().to_string().contains("JWT_SECRET"));

        match saved_env {
            Some(v) => env::set_var("ENVIRONMENT", v),
            None => env::remove_var("ENVIRONMENT"),
        }
    }

    #[test]
    fn validate_jwt_secret_production_accepts_strong() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_env = env::var("ENVIRONMENT").ok();
        env::set_var("ENVIRONMENT", "production");

        let mut config = Config::test_config();
        config.jwt_secret = STRONG_SECRET.into();
        assert!(
            config.validate_jwt_secret().is_ok(),
            "production must accept a strong secret"
        );

        match saved_env {
            Some(v) => env::set_var("ENVIRONMENT", v),
            None => env::remove_var("ENVIRONMENT"),
        }
    }

    #[test]
    fn validate_jwt_secret_rejects_weak_regardless_of_environment() {
        // A weak secret must be a hard error even outside production: there is
        // no ENVIRONMENT-gated relaxation anymore, so dev/test startup via
        // from_env refuses a guessable signing key just like production.
        let _lock = ENV_MUTEX.lock().unwrap();
        let saved_env = env::var("ENVIRONMENT").ok();
        env::set_var("ENVIRONMENT", "development");

        let mut config = Config::test_config();
        config.jwt_secret = "secret".into();
        let result = config.validate_jwt_secret();
        assert!(
            result.is_err(),
            "a weak secret must be rejected even in development"
        );
        assert!(result.unwrap_err().to_string().contains("JWT_SECRET"));

        match saved_env {
            Some(v) => env::set_var("ENVIRONMENT", v),
            None => env::remove_var("ENVIRONMENT"),
        }
    }

    // -----------------------------------------------------------------------
    // jwt_secret_strength_error (pure first-weakness gate used at startup)
    // -----------------------------------------------------------------------

    #[test]
    fn strength_error_rejects_exploit_secret() {
        // The low-entropy, human-readable rig secret embeds "redteam",
        // "test-secret" and "secret-key" — it must be rejected on the weak
        // substring rule, not merely warned about.
        assert!(jwt_secret_strength_error("redteam-test-secret-key-32-bytes-long").is_some());
    }

    #[test]
    fn strength_error_rejects_short_secret() {
        assert!(jwt_secret_strength_error("short-passphrase-not-here").is_some());
    }

    #[test]
    fn strength_error_rejects_low_distinct_secret() {
        // 36 identical chars: long enough, but a single distinct character.
        assert!(jwt_secret_strength_error(&"a".repeat(36)).is_some());
    }

    #[test]
    fn strength_error_rejects_placeholders_and_substrings() {
        for weak in [
            "change-me-in-production-please",
            "change-this-in-production-use-at-least-32-bytes",
            "please-change-me-before-any-real-deployment-now",
            "my-app-default-signing-passphrase-for-tokens",
            "an-example-passphrase-with-plenty-of-distinct",
        ] {
            assert!(
                jwt_secret_strength_error(weak).is_some(),
                "expected `{weak}` to be rejected"
            );
        }
    }

    #[test]
    fn strength_error_accepts_strong_secret() {
        // High-entropy, 32+ chars, >=16 distinct, and NO denied substring.
        assert!(jwt_secret_strength_error(STRONG_SECRET).is_none());
    }

    // -----------------------------------------------------------------------
    // Entropy estimate (#4211): hex secrets are 4 bits/char, not "too few
    // distinct characters"
    // -----------------------------------------------------------------------

    /// Seeded RNG so the generated secrets are identical on every run.
    fn seeded_rng() -> rand08::rngs::StdRng {
        use rand08::SeedableRng;
        rand08::rngs::StdRng::seed_from_u64(4211)
    }

    /// Equivalent of Python's `secrets.token_hex(n_bytes)` /
    /// `openssl rand -hex n_bytes`.
    fn token_hex(rng: &mut rand08::rngs::StdRng, n_bytes: usize) -> String {
        use rand08::RngCore;
        let mut bytes = vec![0u8; n_bytes];
        rng.fill_bytes(&mut bytes);
        hex::encode(bytes)
    }

    #[test]
    fn hex_secret_missing_a_digit_is_accepted() {
        // The #4211 deployment: 64 hex chars with only 15 distinct. Take a
        // random 64-char hex secret and replace every '0' with '1' so exactly
        // the digit 0 is absent, whatever the draw.
        let mut rng = seeded_rng();
        let secret = token_hex(&mut rng, 32).replace('0', "1");
        assert_eq!(secret.len(), 64);
        assert!(!secret.contains('0'));
        let distinct = secret.chars().collect::<std::collections::HashSet<_>>();
        assert!(distinct.len() < 16, "fixture must miss a hex digit");
        assert!(
            jwt_secret_warnings(&secret).is_empty(),
            "a 64-char hex secret missing one digit must be accepted: {secret}"
        );
    }

    #[test]
    fn hex_secret_of_128_bits_is_accepted() {
        let mut rng = seeded_rng();
        let secret = token_hex(&mut rng, 16);
        assert_eq!(secret.len(), 32);
        assert!(jwt_secret_warnings(&secret).is_empty(), "{secret}");
    }

    #[test]
    fn hex_secret_of_31_chars_is_too_short() {
        let mut rng = seeded_rng();
        let mut secret = token_hex(&mut rng, 16);
        secret.pop();
        assert_eq!(secret.len(), 31);
        assert!(jwt_secret_warnings(&secret).contains(&JwtSecretWarning::TooShort));
        assert!(jwt_secret_strength_error(&secret).is_some());
    }

    #[test]
    fn random_hex_secrets_are_never_rejected() {
        // Under the old distinct-count rule about 23% of these were refused.
        let mut rng = seeded_rng();
        let rejected: Vec<String> = (0..2_000)
            .map(|_| token_hex(&mut rng, 32))
            .filter(|secret| jwt_secret_strength_error(secret).is_some())
            .collect();
        assert!(
            rejected.is_empty(),
            "{} of 2000 random 64-char hex secrets rejected, e.g. {:?}",
            rejected.len(),
            rejected.first()
        );
    }

    #[test]
    fn base64_secret_of_48_random_bytes_is_accepted() {
        use base64::Engine;
        use rand08::RngCore;
        let mut rng = seeded_rng();
        for _ in 0..200 {
            let mut bytes = [0u8; 48];
            rng.fill_bytes(&mut bytes);
            for secret in [
                base64::engine::general_purpose::STANDARD.encode(bytes),
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes),
            ] {
                assert!(jwt_secret_strength_error(&secret).is_none(), "{secret}");
            }
        }
    }

    #[test]
    fn repeated_units_are_low_entropy() {
        for weak in [
            "a".repeat(36),
            "ab".repeat(20),
            "abc".repeat(14),
            "k3x9".repeat(10),
            // 16 distinct hex digits, but a period of 16: 64 bits at most.
            "0123456789abcdef".repeat(4),
            // A repeat whose last copy is truncated is still a repeat.
            "Zq8-Lm2_Wx".repeat(4)[..37].to_string(),
        ] {
            assert!(
                jwt_secret_warnings(&weak).contains(&JwtSecretWarning::LowEntropy),
                "expected `{weak}` to be flagged low-entropy"
            );
        }
    }

    #[test]
    fn few_symbols_from_a_large_class_are_low_entropy() {
        // 40 characters drawn from 5 letters are ~93 bits whether or not the
        // letters happen to be hex digits; the class must not over-credit them.
        use rand08::seq::SliceRandom;
        let mut rng = seeded_rng();
        for letters in [b"abcde", b"vwxyz", b"QRSTU"] {
            let secret: String = (0..40)
                .map(|_| *letters.choose(&mut rng).unwrap() as char)
                .collect();
            assert_eq!(repeating_unit_len(&secret.chars().collect::<Vec<_>>()), 40);
            assert!(
                jwt_secret_warnings(&secret).contains(&JwtSecretWarning::LowEntropy),
                "expected `{secret}` to be flagged low-entropy"
            );
        }
    }

    #[test]
    fn alphabet_size_by_character_class() {
        let size = |s: &str| secret_alphabet_size(&s.chars().collect::<Vec<_>>());
        assert_eq!(size("0123456789"), 10);
        assert_eq!(size("deadBEEF0123"), 16);
        assert_eq!(size("abcxyz"), 26);
        assert_eq!(size("aZ09+/=="), 64);
        assert_eq!(size("aZ09-_"), 64);
        assert_eq!(size("aZ09!"), 95);
    }

    #[test]
    fn validate_jwt_secret_error_recommends_base64_and_mentions_hex() {
        let mut config = Config::test_config();
        config.jwt_secret = "ab".repeat(20);
        let message = config.validate_jwt_secret().unwrap_err().to_string();
        assert!(message.contains("openssl rand -base64 48"), "{message}");
        assert!(message.contains("openssl rand -hex 32"), "{message}");
    }

    // -----------------------------------------------------------------------
    // storage_path_error (pure; filesystem absolute-path gate, #2025)
    // -----------------------------------------------------------------------

    #[test]
    fn storage_path_error_rejects_relative_storage_path() {
        // A relative STORAGE_PATH on the filesystem backend resolves against the
        // process CWD at runtime — must be rejected, naming the var and value.
        for value in ["data/artifacts", "./data"] {
            let err = storage_path_error("filesystem", value, "/scan-workspace")
                .expect("relative storage_path must be rejected");
            assert!(err.contains("STORAGE_PATH"), "message names the var: {err}");
            assert!(err.contains(value), "message names the value: {err}");
        }
    }

    #[test]
    fn storage_path_error_accepts_absolute_paths() {
        assert!(storage_path_error(
            "filesystem",
            "/var/lib/artifact-keeper/artifacts",
            "/scan-workspace",
        )
        .is_none());
    }

    #[test]
    fn storage_path_error_rejects_relative_scan_workspace_path() {
        // storage_path is fine; the scanner workspace path is relative.
        let err = storage_path_error(
            "filesystem",
            "/var/lib/artifact-keeper/artifacts",
            "scan-workspace",
        )
        .expect("relative scan_workspace_path must be rejected");
        assert!(
            err.contains("SCAN_WORKSPACE_PATH"),
            "message names the var: {err}"
        );
        assert!(
            err.contains("scan-workspace"),
            "message names the value: {err}"
        );
    }

    #[test]
    fn storage_path_error_skips_object_store_backends() {
        // Object stores treat storage_path as an object-key prefix that may be
        // empty or relative; the local absolute-path rule must not apply.
        assert!(storage_path_error("s3", "artifact-keeper", "").is_none());
        assert!(storage_path_error("s3", "", "").is_none());
        assert!(storage_path_error("gcs", "some/prefix", "").is_none());
    }

    // -- storage_backend_error (#2669) ---------------------------------------

    #[test]
    fn storage_backend_error_accepts_every_supported_backend() {
        // Each recognized backend must validate cleanly (no error).
        for backend in SUPPORTED_STORAGE_BACKENDS {
            assert!(
                storage_backend_error(backend).is_none(),
                "supported backend `{backend}` should validate"
            );
        }
    }

    #[test]
    fn storage_backend_error_rejects_typo_and_names_value_and_supported_set() {
        // Regression for #2669: an unrecognized value (here a typo) must be an
        // error rather than silently defaulting to filesystem. Before the fix
        // this string was accepted verbatim and main.rs's catch-all arm ran the
        // filesystem backend under the wrong isolation semantics.
        let message = storage_backend_error("gcs-prod").expect("a typo backend must be rejected");
        assert!(
            message.contains("gcs-prod"),
            "message should name the offending value: {message}"
        );
        // The message must list the supported set so the operator can fix it.
        for backend in SUPPORTED_STORAGE_BACKENDS {
            assert!(
                message.contains(backend),
                "message should list supported backend `{backend}`: {message}"
            );
        }
    }

    #[test]
    fn storage_backend_error_rejects_whitespace_padded_value() {
        // `s3 ` (trailing space) is the classic env-var typo: it is NOT `s3`,
        // so it must be rejected rather than silently falling back.
        assert!(storage_backend_error("s3 ").is_some());
        assert!(storage_backend_error(" s3").is_some());
        assert!(storage_backend_error("S3").is_some());
        assert!(storage_backend_error("").is_some());
    }

    /// Extract the text of a top-level `services.<name>` block (a 2-space
    /// indented key) from a compose file, up to the next sibling service or
    /// 2-space-indented line. Comment lines are stripped so assertions match
    /// live configuration, not documentation. Test-only, minimal parser.
    fn compose_service_block(compose: &str, name: &str) -> String {
        let mut out = String::new();
        let mut in_block = false;
        let key = format!("{name}:");
        for line in compose.lines() {
            let is_service_key = line.starts_with("  ")
                && !line.starts_with("   ")
                && line.trim_start().starts_with(&key);
            if is_service_key {
                in_block = true;
                continue;
            }
            if in_block {
                let boundary =
                    line.starts_with("  ") && !line.starts_with("   ") && !line.trim().is_empty();
                if boundary {
                    break;
                }
                if line.trim_start().starts_with('#') {
                    continue;
                }
                out.push_str(line);
                out.push('\n');
            }
        }
        out
    }

    /// Read a compose file relative to the repo root, panicking with the path
    /// on failure so a missing/renamed file fails loudly instead of silently
    /// passing an empty-string check. Test-only.
    fn read_compose(repo_root: &std::path::Path, file_name: &str) -> String {
        let compose_path = repo_root.join(file_name);
        std::fs::read_to_string(&compose_path)
            .unwrap_or_else(|e| panic!("read {}: {e}", compose_path.display()))
    }

    /// List every top-level `docker-compose*.yml` file at the repo root. Used
    /// so the regression guard below automatically covers any compose file
    /// added in future, instead of a hardcoded list that can silently miss
    /// one the way `docker-compose.local-dev.yml` was missed after #2126.
    /// Test-only.
    fn discover_compose_files(repo_root: &std::path::Path) -> Vec<String> {
        let mut files: Vec<String> = std::fs::read_dir(repo_root)
            .expect("read repo root")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("docker-compose") && name.ends_with(".yml"))
            .collect();
        files.sort();
        files
    }

    /// Regression guard for #2084: the hardened runtime image (#2059) ships no
    /// `/bin/sh`, so no compose service that runs that image may be launched
    /// through a shell. On `main` the `backend` service used
    /// `entrypoint: ["/bin/sh","-c", <wait-for-DT-key>]` and `dtrack-init` ran
    /// the backend image via `/bin/sh`; both broke `docker compose up` with
    /// `exec: "/bin/sh": no such file or directory`.
    ///
    /// #2126 fixed this in `docker-compose.yml` only. `docker-compose.local-
    /// dev.yml` carried an independent copy of the `dtrack-init` service that
    /// pulled the same hardened `ghcr.io/.../artifact-keeper-backend` image
    /// and drifted back into the identical broken pattern because nothing
    /// checked it. Rather than hardcode that one other file, every
    /// `docker-compose*.yml` at the repo root is scanned for a `dtrack-init`
    /// service, so a future compose file can't reintroduce this silently.
    ///
    /// `docker-compose.yml`'s `backend` service additionally may never use a
    /// shell entrypoint: unlike every other compose file's `backend`/`backend-
    /// peer-*` services (which either build their own shell-bearing dev image
    /// or run the hardened image with no entrypoint override), it is the only
    /// one this repo has ever wrapped in `/bin/sh -c`.
    #[test]
    fn shipped_compose_does_not_run_hardened_image_through_a_shell() {
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("backend crate has a parent directory (repo root)");

        let compose_files = discover_compose_files(repo_root);
        assert!(
            compose_files.iter().any(|f| f == "docker-compose.yml")
                && compose_files
                    .iter()
                    .any(|f| f == "docker-compose.local-dev.yml"),
            "expected to discover both docker-compose.yml and \
             docker-compose.local-dev.yml among the repo's compose files, \
             found: {compose_files:?}"
        );

        for file_name in &compose_files {
            let compose = read_compose(repo_root, file_name);
            let dtrack_init = compose_service_block(&compose, "dtrack-init");
            if dtrack_init.is_empty() {
                continue;
            }
            assert!(
                !dtrack_init.contains("artifact-keeper-backend"),
                "dtrack-init in {file_name} must not run the shell-less backend \
                 image (#2084). Offending block:\n{dtrack_init}"
            );
        }

        let prod_compose = read_compose(repo_root, "docker-compose.yml");
        let backend = compose_service_block(&prod_compose, "backend");
        assert!(
            !backend.is_empty(),
            "backend service not found in docker-compose.yml"
        );
        assert!(
            !backend.contains("/bin/sh") && !backend.contains("/bin/bash"),
            "backend service must not use a shell entrypoint; the runtime image \
             has no shell (#2059/#2084). Offending block:\n{backend}"
        );
    }

    /// Regression guard for #6160: the shipped and local-dev compose files
    /// list the backend environment explicitly, so an opt-in switch documented
    /// in `.env.example` has to be forwarded by name. `LDAP_BASIC_AUTH_PASSTHROUGH`
    /// was missing, which made setting it in `.env` a no-op for the container
    /// and left Maven uploads with a directory password at 401.
    #[test]
    fn compose_backend_forwards_ldap_basic_auth_passthrough() {
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("backend crate has a parent directory (repo root)");

        for file_name in ["docker-compose.yml", "docker-compose.local-dev.yml"] {
            let compose = read_compose(repo_root, file_name);
            let backend = compose_service_block(&compose, "backend");
            assert!(
                !backend.is_empty(),
                "backend service not found in {file_name}"
            );
            assert!(
                backend.contains("LDAP_BASIC_AUTH_PASSTHROUGH:"),
                "{file_name}'s backend service must forward LDAP_BASIC_AUTH_PASSTHROUGH \
                 from .env (#6160). Offending block:\n{backend}"
            );
        }
    }

    /// GHSA-r287-7f6f-qxxf: `development` drops `Secure` from the session
    /// cookies and widens credentialed CORS, so neither the shipped compose
    /// file nor a copied `.env.example` may select it for the operator.
    #[test]
    fn compose_and_env_example_do_not_default_to_development() {
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("backend crate has a parent directory (repo root)");

        let compose = read_compose(repo_root, "docker-compose.yml");
        let backend = compose_service_block(&compose, "backend");
        let has_line = |text: &str, wanted: &str| text.lines().any(|l| l.trim() == wanted);
        assert!(
            has_line(&backend, "ENVIRONMENT: ${ENVIRONMENT:-production}"),
            "docker-compose.yml's backend must default ENVIRONMENT to production"
        );
        assert!(
            has_line(&backend, "AK_ENFORCE_HTTPS: ${AK_ENFORCE_HTTPS:-false}"),
            "docker-compose.yml's backend must forward AK_ENFORCE_HTTPS from .env"
        );

        let env_example =
            std::fs::read_to_string(repo_root.join(".env.example")).expect("read .env.example");
        assert!(
            has_line(&env_example, "ENVIRONMENT=production"),
            ".env.example must set ENVIRONMENT=production"
        );
    }

    // -----------------------------------------------------------------------
    // #2099: publishing workflows must not cancel themselves
    // -----------------------------------------------------------------------

    /// List every workflow file under `.github/workflows`. Scanned rather than
    /// hardcoded for the same reason `discover_compose_files` is: the compose
    /// guard only caught `docker-compose.local-dev.yml` because it stopped
    /// naming one file. Test-only.
    fn discover_workflow_files(repo_root: &std::path::Path) -> Vec<String> {
        let mut files: Vec<String> = std::fs::read_dir(repo_root.join(".github/workflows"))
            .expect("read .github/workflows")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".yml") || name.ends_with(".yaml"))
            .collect();
        files.sort();
        files
    }

    /// Markers that a workflow's product is a *published container image*
    /// rather than a pass/fail verdict. `push: true` is `docker/build-push-
    /// action` actually pushing; `imagetools create` and `docker push` are the
    /// manifest-list and raw-push paths. A workflow matching any of these has
    /// side effects a cancellation leaves half-applied.
    ///
    /// Pure so the classification is unit-testable without touching the repo.
    fn workflow_publishes_images(workflow: &str) -> bool {
        workflow
            .lines()
            // Ignore comments: `docker-publish.yml` *describes* `imagetools
            // create` in prose right above the step that runs it, and a
            // comment is not a publish.
            .filter(|line| !line.trim_start().starts_with('#'))
            .any(|line| {
                let l = line.trim();
                l.starts_with("push: true")
                    || l.contains("imagetools create")
                    || l.contains("docker push")
            })
    }

    /// Extract the value of the top-level `concurrency:` block's
    /// `cancel-in-progress:` key, if the workflow has one. Returns `None` when
    /// the workflow declares no top-level `concurrency` (which is safe — no
    /// concurrency block means GitHub never cancels).
    ///
    /// Only the top-level block counts: a `concurrency` nested under a job is
    /// indented and is not what supersedes a whole run. Pure/test-only.
    fn workflow_cancel_in_progress(workflow: &str) -> Option<String> {
        let mut in_block = false;
        for line in workflow.lines() {
            if line.starts_with("concurrency:") {
                in_block = true;
                continue;
            }
            if in_block {
                // A new top-level key ends the block.
                if !line.starts_with(' ') && !line.trim().is_empty() {
                    break;
                }
                if let Some(rest) = line.trim().strip_prefix("cancel-in-progress:") {
                    return Some(rest.trim().to_string());
                }
            }
        }
        None
    }

    /// Regression guard for #2099.
    ///
    /// `docker-publish.yml` cancelled superseded branch pushes. Its arm64 legs
    /// run on fast GitHub-hosted runners while its amd64 legs run on the capped
    /// self-hosted pool, so a burst of merges to main killed the amd64 builds
    /// mid-flight and the multi-arch manifest jobs — the only jobs that move
    /// the `:dev`/`:main` floating tags — never ran. Floating tags silently
    /// stayed on a stale digest and downstream image-reference gates broke.
    ///
    /// The rule this encodes: a workflow whose product is a *published image*
    /// may not cancel itself, because a cancelled publish is not a re-runnable
    /// verdict, it is a registry left inconsistent. Every workflow is scanned
    /// rather than just the one #2099 was reported against, so a future
    /// publishing workflow cannot reintroduce this the way
    /// `docker-compose.local-dev.yml` reintroduced #2126.
    #[test]
    fn image_publishing_workflows_never_cancel_in_progress() {
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("backend crate has a parent directory (repo root)");

        let workflows = discover_workflow_files(repo_root);
        assert!(
            workflows.iter().any(|f| f == "docker-publish.yml"),
            "expected to discover docker-publish.yml among the repo's \
             workflows, found: {workflows:?}"
        );

        let mut publishers = Vec::new();
        for file_name in &workflows {
            let path = repo_root.join(".github/workflows").join(file_name);
            let workflow = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));

            if !workflow_publishes_images(&workflow) {
                continue;
            }
            publishers.push(file_name.clone());

            if let Some(value) = workflow_cancel_in_progress(&workflow) {
                assert_eq!(
                    value, "false",
                    "{file_name} publishes container images, so its top-level \
                     `cancel-in-progress` must be the literal `false` (#2099). \
                     An expression is not good enough: the one this guard was \
                     written for evaluated to true on exactly the branch \
                     pushes that publish the floating tags. Found: {value}"
                );
            }
        }

        assert!(
            publishers.iter().any(|f| f == "docker-publish.yml"),
            "docker-publish.yml must be classified as an image publisher, \
             otherwise this guard silently checks nothing. Classified: \
             {publishers:?}"
        );
    }

    #[test]
    fn workflow_publishes_images_detects_each_push_form() {
        assert!(workflow_publishes_images("      push: true\n"));
        assert!(workflow_publishes_images(
            "        docker buildx imagetools create -t x y\n"
        ));
        assert!(workflow_publishes_images("        docker push foo:bar\n"));
    }

    #[test]
    fn workflow_publishes_images_ignores_comments_and_non_publishers() {
        // Prose describing the publish step is not a publish.
        assert!(!workflow_publishes_images(
            "      # docker buildx imagetools create re-points tags\n"
        ));
        assert!(!workflow_publishes_images("      push: false\n"));
        assert!(!workflow_publishes_images(
            "jobs:\n  test:\n    steps:\n      - run: cargo test\n"
        ));
    }

    #[test]
    fn workflow_cancel_in_progress_reads_only_the_top_level_block() {
        let wf = "name: x\nconcurrency:\n  group: g\n  cancel-in-progress: false\n\njobs:\n";
        assert_eq!(
            workflow_cancel_in_progress(wf),
            Some("false".to_string()),
            "top-level cancel-in-progress should be read"
        );

        // A job-level concurrency block must not be mistaken for the run-level
        // one; only the run-level block supersedes a whole run.
        let job_level =
            "name: x\njobs:\n  build:\n    concurrency:\n      cancel-in-progress: true\n";
        assert_eq!(workflow_cancel_in_progress(job_level), None);

        // No concurrency block at all is safe — nothing cancels.
        assert_eq!(
            workflow_cancel_in_progress("name: x\njobs:\n  a: {}\n"),
            None
        );
    }

    #[test]
    fn workflow_cancel_in_progress_returns_expressions_verbatim() {
        // The pre-#2099 shape: an expression that evaluates true on branch
        // pushes. The guard must surface it rather than treat it as absent.
        let wf =
            "concurrency:\n  group: g\n  cancel-in-progress: ${{ github.event_name == 'push' }}\n";
        assert_eq!(
            workflow_cancel_in_progress(wf),
            Some("${{ github.event_name == 'push' }}".to_string())
        );
    }

    /// List every `docker/Dockerfile*` in the repo. Same rationale as
    /// [`discover_compose_files`]: the guard below must cover any Dockerfile
    /// added in future rather than a hardcoded pair that silently misses one.
    /// Test-only.
    fn discover_dockerfiles(repo_root: &std::path::Path) -> Vec<String> {
        let mut files: Vec<String> = std::fs::read_dir(repo_root.join("docker"))
            .expect("read docker/ directory")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("Dockerfile"))
            .collect();
        files.sort();
        files
    }

    /// Extract every `ghcr.io/anchore/grype:<tag>` reference in `content` —
    /// i.e. every place a PREBUILT upstream grype binary would be pulled in.
    /// Since #3352 the expected answer is "none anywhere"; the extractor is
    /// kept so the failure message can name the tag that came back.
    /// Test-only.
    fn prebuilt_grype_pins(content: &str) -> Vec<String> {
        const PREFIX: &str = "ghcr.io/anchore/grype:";
        let mut pins = Vec::new();
        for (idx, _) in content.match_indices(PREFIX) {
            let tag: String = content[idx + PREFIX.len()..]
                .chars()
                .take_while(|c| !c.is_whitespace())
                .collect();
            if !tag.is_empty() {
                pins.push(tag);
            }
        }
        pins
    }

    /// Value of a Dockerfile `ARG <name>=<value>` declaration, if present.
    /// Only the defaulted form is recognised, which is the form that actually
    /// pins something: a bare `ARG NAME` carries no value to compare.
    /// Test-only.
    fn dockerfile_arg(content: &str, name: &str) -> Option<String> {
        content.lines().find_map(|line| {
            let rest = line.trim().strip_prefix("ARG ")?;
            let (key, value) = rest.split_once('=')?;
            (key.trim() == name).then(|| value.trim().trim_matches('"').to_string())
        })
    }

    /// True if `content` builds grype from upstream source rather than copying
    /// a released binary. Keyed on the clone URL because that is the line that
    /// makes it a source build; the stage name is incidental. Test-only.
    fn builds_grype_from_source(content: &str) -> bool {
        content.contains("github.com/anchore/grype.git")
    }

    /// Suppression tokens that are LIVE in a `.trivyignore` — a bare
    /// `CVE-…`/`GHSA-…` at the start of a line. Mirrors `suppression_tokens`
    /// in `scripts/ci/release-preflight.sh`, so a `# RETIRED:` tombstone is
    /// deliberately NOT a live token. Test-only.
    fn live_suppression_tokens(content: &str) -> Vec<String> {
        content
            .lines()
            .map(str::trim_end)
            .filter(|line| line.starts_with("CVE-") || line.starts_with("GHSA-"))
            .map(str::to_string)
            .collect()
    }

    /// The Go stdlib CVEs that failing `Security Scan` runs reported against
    /// `usr/local/bin/grype`, all fixed in go1.26.6 (#3352). Kept as data so
    /// the guard below can state exactly what must never come back as a
    /// suppression. Test-only.
    const GRYPE_STDLIB_CVES_FIXED_BY_TOOLCHAIN: &[&str] = &[
        // The six that were unsuppressed and actually blocking publication.
        "CVE-2026-33818", // encoding/asn1  DoS via recursion in Unmarshal
        "CVE-2026-56853", // net/http       DoS on unencrypted connections
        "CVE-2026-56858", // html/template  XSS via pathological input
        "CVE-2026-56859", // encoding/xml   DoS via recursion depth
        "CVE-2026-56860", // net/url        DoS via quadratic path complexity
        "CVE-2026-56862", // crypto/tls     indefinite KeyUpdate
        // The seven older stdlib tokens #3352 retired from .trivyignore.
        "CVE-2026-27145",
        "CVE-2026-39821",
        "CVE-2026-39822",
        "CVE-2026-42504",
        "CVE-2026-42505",
        "CVE-2026-42507",
        "CVE-2026-46600",
    ];

    #[test]
    fn prebuilt_grype_pins_extracts_tag_and_ignores_source_builds() {
        assert_eq!(
            prebuilt_grype_pins("FROM ghcr.io/anchore/grype:v0.117.0 AS grype-bin\n"),
            vec!["v0.117.0".to_string()]
        );
        // The source-build form must not read as a prebuilt pin, otherwise the
        // guard below would fire on the very thing it is asking for.
        assert!(prebuilt_grype_pins(
            "RUN git clone --branch v0.117.0 https://github.com/anchore/grype.git .\n"
        )
        .is_empty());
    }

    #[test]
    fn dockerfile_arg_reads_defaulted_args_only() {
        let content = "FROM golang:1.26-alpine\nARG GRYPE_VERSION=0.117.0\nARG TARGETARCH\n";
        assert_eq!(
            dockerfile_arg(content, "GRYPE_VERSION"),
            Some("0.117.0".to_string())
        );
        // Declared-but-unset: nothing is pinned, so there is nothing to report.
        assert_eq!(dockerfile_arg(content, "TARGETARCH"), None);
        assert_eq!(dockerfile_arg(content, "NOT_PRESENT"), None);
    }

    #[test]
    fn live_suppression_tokens_ignores_retired_tombstones() {
        let content =
            "# RETIRED: CVE-2026-46600 (2026-08-16, #3352)\nCVE-2026-34040\n# CVE-2026-1\n";
        assert_eq!(
            live_suppression_tokens(content),
            vec!["CVE-2026-34040".to_string()]
        );
    }

    #[test]
    fn builds_grype_from_source_detects_the_clone() {
        assert!(builds_grype_from_source(
            "RUN git clone --depth 1 https://github.com/anchore/grype.git .\n"
        ));
        assert!(!builds_grype_from_source(
            "FROM ghcr.io/anchore/grype:v0.117.0 AS grype-bin\n"
        ));
    }

    /// Regression guard for the bundled-grype drift class (#2881 / #3262 /
    /// #3352).
    ///
    /// The backend images vendor the `grype` CLI, and that single Go binary is
    /// the sole source of the repo's residual CRITICAL/HIGH container
    /// findings. Until #3352 it was copied out of `ghcr.io/anchore/grype`,
    /// which made every Go STDLIB advisory unfixable here — a stdlib CVE is a
    /// property of the toolchain Anchore compiled with, so bumping the grype
    /// tag does nothing, and the only lever left was a `.trivyignore` entry.
    /// Six such CVEs failed `Security Scan` on five consecutive runs on `main`
    /// and on `release/1.7.x`, publishing no images and blocking both a
    /// `v1.7.5` security tag and `v1.8.0`.
    ///
    /// So the prebuilt binary must not come back. Every `docker/Dockerfile*`
    /// is scanned rather than the two known today, for the reason CLAUDE.md
    /// gives from #2126/#2059: fix one, forget the other, and the images
    /// disagree about what they ship.
    #[test]
    fn no_dockerfile_pulls_a_prebuilt_grype_binary() {
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("backend crate has a parent directory (repo root)");

        let dockerfiles = discover_dockerfiles(repo_root);
        assert!(
            dockerfiles.iter().any(|f| f == "Dockerfile.backend")
                && dockerfiles.iter().any(|f| f == "Dockerfile.backend.alpine"),
            "expected to discover both Dockerfile.backend and \
             Dockerfile.backend.alpine, found: {dockerfiles:?}"
        );

        let mut offenders: Vec<(String, String)> = Vec::new();
        for file_name in &dockerfiles {
            let path = repo_root.join("docker").join(file_name);
            let content = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            for tag in prebuilt_grype_pins(&content) {
                offenders.push((file_name.clone(), tag));
            }
        }

        assert!(
            offenders.is_empty(),
            "these Dockerfiles pull a PREBUILT grype binary from \
             ghcr.io/anchore/grype: {offenders:?}. Since #3352 grype is built \
             from source with a patched Go toolchain, because a Go stdlib CVE \
             in the upstream binary cannot be fixed by bumping the grype tag — \
             it is the compiler, not the tool. Reverting to the prebuilt image \
             re-opens the exact failure that blocked v1.7.5 and v1.8.0."
        );
    }

    /// The source build has to be pinned the SAME WAY in every image, and the
    /// `.trivyignore` rationale has to describe the version actually shipped.
    ///
    /// Version-agnostic on purpose: it asserts agreement, not a specific tag,
    /// so a legitimate grype bump stays a small edit in each Dockerfile plus
    /// the `.trivyignore` header. The commit is checked alongside the version
    /// because a tag is mutable and the commit is what makes the pin mean
    /// something; the Dockerfiles assert the two agree at build time.
    #[test]
    fn grype_source_build_is_pinned_consistently_across_images() {
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("backend crate has a parent directory (repo root)");

        // (file, version, commit, go floor, [x/crypto floor]) per Dockerfile
        // that builds grype. Override ARGs, when there are any, are part of
        // the pin: two images built from the same grype tag with different
        // overrides ship different binaries, and .trivyignore describes only
        // one of them (#3465 drifted exactly this way before it was retired).
        // The grpc override ARGs left this list with the override itself when
        // v0.120.1 made it redundant (#3698), and the x/net ones the same way
        // when v0.121.3 did (#5565). A future override adds its ARGs back here.
        let mut builds: Vec<(String, String, String, String, [String; 1])> = Vec::new();
        for file_name in discover_dockerfiles(repo_root) {
            let path = repo_root.join("docker").join(&file_name);
            let content = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            if !builds_grype_from_source(&content) {
                continue;
            }
            let arg = |name: &str| {
                dockerfile_arg(&content, name).unwrap_or_else(|| {
                    panic!(
                        "{file_name} builds grype from source but declares no \
                         `ARG {name}=<value>`. The pin is what makes the build \
                         reproducible and auditable (#3352)."
                    )
                })
            };
            builds.push((
                file_name.clone(),
                arg("GRYPE_VERSION"),
                arg("GRYPE_COMMIT"),
                arg("GO_MIN_PATCH"),
                [arg("XCRYPTO_MIN")],
            ));
        }

        assert!(
            builds.len() >= 2,
            "expected at least Dockerfile.backend and Dockerfile.backend.alpine \
             to build grype from source, found: {builds:?}"
        );

        let (_, version, commit, go_min, overrides) = builds[0].clone();
        for (file_name, v, c, g, o) in &builds {
            assert_eq!(
                (v, c, g, o),
                (&version, &commit, &go_min, &overrides),
                "grype source-build pin drift in {file_name}: it builds \
                 v{v} @ {c} on go>={g} (overrides {o:?}) while another \
                 Dockerfile builds v{version} @ {commit} on go>={go_min} \
                 (overrides {overrides:?}). Every image must ship the \
                 same grype build, otherwise .trivyignore's rationale \
                 describes a binary only some images carry. All: {builds:?}"
            );
        }

        let trivyignore_path = repo_root.join(".trivyignore");
        let trivyignore = std::fs::read_to_string(&trivyignore_path)
            .unwrap_or_else(|e| panic!("read {}: {e}", trivyignore_path.display()));
        assert!(
            trivyignore.contains(version.as_str()),
            ".trivyignore does not mention the grype version {version} the \
             images build. Its remaining grype suppressions are justified \
             per-version, so a bump must update the rationale there too \
             (#3262/#3352)."
        );
    }

    /// The six CVEs that blocked publication — and the seven older stdlib
    /// tokens #3352 retired — must never be suppressed again.
    ///
    /// This is the guard that keeps #3352 from being undone the cheap way.
    /// Every one of these is fixed by the Go toolchain the Dockerfiles build
    /// on, so the correct response to a recurrence is to raise `GO_MIN_PATCH`,
    /// not to add a line to `.trivyignore`. A tombstone (`# RETIRED: <token>`)
    /// is fine and expected — the release-preflight gate reads those — but a
    /// live token is a regression to the treadmill this issue removed.
    #[test]
    fn toolchain_fixed_grype_stdlib_cves_are_not_suppressed() {
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("backend crate has a parent directory (repo root)");
        let trivyignore_path = repo_root.join(".trivyignore");
        let trivyignore = std::fs::read_to_string(&trivyignore_path)
            .unwrap_or_else(|e| panic!("read {}: {e}", trivyignore_path.display()));

        let live = live_suppression_tokens(&trivyignore);
        let resurrected: Vec<&&str> = GRYPE_STDLIB_CVES_FIXED_BY_TOOLCHAIN
            .iter()
            .filter(|cve| live.iter().any(|token| token == *cve))
            .collect();

        assert!(
            resurrected.is_empty(),
            ".trivyignore suppresses Go stdlib CVEs that the grype source \
             build already fixes: {resurrected:?}. These are compiled-with \
             CVEs — raise GO_MIN_PATCH in docker/Dockerfile.backend and \
             docker/Dockerfile.backend.alpine so the binary stops carrying the \
             vulnerable stdlib, rather than suppressing the finding (#3352). \
             A `# RETIRED:` tombstone for these is fine; a live token is not."
        );
    }

    /// A Dockerfile's backslash-continued lines joined into logical lines, so a
    /// multi-line `RUN` is one string. Test-only.
    fn dockerfile_logical_lines(content: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut current = String::new();
        for raw in content.lines() {
            let line = raw.trim();
            if line.starts_with('#') && current.is_empty() {
                continue;
            }
            if let Some(head) = line.strip_suffix('\\') {
                current.push_str(head.trim_end());
                current.push(' ');
            } else {
                current.push_str(line);
                out.push(std::mem::take(&mut current));
            }
        }
        if !current.is_empty() {
            out.push(current);
        }
        out
    }

    /// The single `RUN` that provisions the runtime user's directories, found
    /// by the `chown -R 1001:0` that is its signature. Returned as one logical
    /// line. Test-only.
    fn dockerfile_user_provisioning_run(content: &str) -> Option<String> {
        dockerfile_logical_lines(content)
            .into_iter()
            .find(|line| line.starts_with("RUN ") && line.contains("chown -R 1001:0"))
    }

    /// Absolute paths handed to the `&&`-separated command whose leading tokens
    /// are `verb` (e.g. `["chmod", "-R", "g=rwX"]`) inside one logical line,
    /// with the build-time `/mnt/rootfs` prefix stripped so the result is
    /// in-image paths. Test-only.
    fn shell_command_paths(logical_line: &str, verb: &[&str]) -> Vec<String> {
        let mut paths = Vec::new();
        for segment in logical_line.trim_start_matches("RUN ").split("&&") {
            let tokens: Vec<&str> = segment.split_whitespace().collect();
            if tokens.len() <= verb.len() || !tokens.starts_with(verb) {
                continue;
            }
            for token in &tokens[verb.len()..] {
                if !token.starts_with('/') {
                    continue;
                }
                let path = token
                    .strip_prefix("/mnt/rootfs")
                    .filter(|p| !p.is_empty())
                    .unwrap_or(token);
                paths.push(path.trim_end_matches('/').to_string());
            }
        }
        paths
    }

    /// True when `path` is `root` or lives underneath it — i.e. when a
    /// `chmod -R`/`chown -R` on `root` reaches it. Test-only.
    fn is_covered_by(path: &str, roots: &[String]) -> bool {
        roots
            .iter()
            .any(|root| path == root || path.starts_with(&format!("{root}/")))
    }

    /// The last `FROM` line's image reference, i.e. the base the RUNTIME stage
    /// is built on. `--platform=` flags are skipped. Test-only.
    fn dockerfile_runtime_base(content: &str) -> Option<String> {
        content
            .lines()
            .filter_map(|line| line.trim().strip_prefix("FROM "))
            .map(|rest| {
                rest.split_whitespace()
                    .find(|token| !token.starts_with("--"))
                    .unwrap_or_default()
                    .to_string()
            })
            .next_back()
    }

    /// The last `USER` directive in a Dockerfile, i.e. the identity the runtime
    /// image actually runs as. Test-only.
    fn dockerfile_final_user(content: &str) -> Option<String> {
        content
            .lines()
            .filter_map(|line| line.trim().strip_prefix("USER "))
            .map(|u| u.trim().to_string())
            .next_back()
    }

    /// OpenShift's default `restricted-v2` SCC ignores the image's `USER` and
    /// runs the process as a RANDOM high UID that is a member of GID 0. So a
    /// cluster-deployable image must (a) declare a numeric non-root `USER` (the
    /// platform confirms it is not UID 0), (b) give THAT UID GID 0 as its
    /// primary group, (c) make every writable path group-writable
    /// (`chmod g=rwX`) — owning it `1001:0` is not enough because the default
    /// 0755 denies group write, so the arbitrary UID gets EACCES — and (d)
    /// setgid those directories so the tree survives OpenShift handing the
    /// namespace a different UID later.
    ///
    /// Every `docker/Dockerfile*` is classified into exactly one bucket. A new
    /// Dockerfile added later fails this test until it is placed in one, which
    /// is the point: it forces a decision rather than silently escaping the
    /// guard (the #2126/#2059 drift CLAUDE.md warns about).
    ///
    /// The assertions are deliberately NOT whole-file substring searches. The
    /// first version of this guard asserted `content.contains("g=rwX")`, which
    /// passed a mutation that collapsed the chmod down to a single directory
    /// AND added a new writable directory with no chmod at all — precisely the
    /// regression the guard exists to catch. It also asserted
    /// `contains(":1001:0:")` without ever checking that 1001 was the UID in
    /// the `USER` directive, and `contains("registry.access.redhat.com/ubi9")`
    /// against the whole file, which a golang/alpine builder stage satisfies
    /// even if the RUNTIME stage is switched to Alpine. So: the base check
    /// reads the last `FROM`, the passwd check is cross-referenced against
    /// `USER`, and the permission check compares the SET of directories
    /// created against the SET made group-writable.
    #[test]
    fn openshift_runtime_images_are_arbitrary_uid_compatible() {
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("backend crate has a parent directory (repo root)");

        // Images that must run under restricted-v2 as an arbitrary UID.
        const OPENSHIFT_RUNTIME: &[&str] = &["Dockerfile.backend", "Dockerfile.openscap"];
        // Directories the provisioning RUN creates that must stay OUT of the
        // group-writable set. /usr/local/bin is load-bearing, not incidental:
        // the openscap image runs `python3 /usr/local/bin/openscap-wrapper.py`,
        // which puts that directory at `sys.path[0]`. Group-writable, any GID-0
        // process could drop a `json.py` there and own the scanner.
        const NEVER_GROUP_WRITABLE: &[&str] = &["/usr/local/bin"];
        // Trees a `chmod -R` must never reach, whether or not they are created
        // by the provisioning RUN. Bounds the blast radius rather than only
        // mandating the mechanism.
        const OFF_LIMITS: &[&str] = &["/", "/etc", "/usr", "/usr/bin", "/bin", "/licenses"];

        // Images deliberately outside the OpenShift contract.
        //
        // These reasons are load-bearing prose, not filler: each states what is
        // actually wrong with the image, so that reading this list tells you
        // what a Phase 2 would have to change. An earlier revision said only
        // "non-UBI Alpine variant; Phase 2 UBI + GID 0 conversion pending" for
        // the two Alpine images, which is true and misleading in the same
        // breath — it frames a functional blocker as a packaging preference.
        // UBI is a container-certification requirement; the thing that
        // actually breaks under restricted-v2 is the GID.
        const EXCLUDED: &[(&str, &str)] = &[
            (
                "Dockerfile.backend.alpine",
                "NOT arbitrary-UID compatible: `adduser -u 1001` gives primary \
                 GID 1001 and the tree is chowned 1001:1001, so an arbitrary \
                 UID in GID 0 gets EACCES on /data and the caches. Anyone \
                 selecting this variant cannot deploy it on OpenShift. Also \
                 non-UBI, which blocks certification independently. Phase 2 \
                 (#3434) rebases it on UBI with a GID-0 user",
            ),
            (
                "Dockerfile.scanner-adapter",
                "NOT arbitrary-UID compatible, and it is a deployed cluster \
                 workload (published by docker-publish.yml; the backend reaches \
                 it via TRIVY_ADAPTER_URL for every container-image scan). \
                 `adduser -D -u 1001 scanner` gives primary GID 1001 and \
                 /home/scanner is chowned scanner:scanner at 0755, so under \
                 restricted-v2 trivy gets EACCES writing its DB to \
                 SCANNER_TRIVY_CACHE_DIR and the pod fails its readiness probe. \
                 CONSEQUENCE: with this image excluded the STACK is not yet \
                 OpenShift-deployable end to end, only the backend and openscap \
                 pods are. Phase 2 (#3434)",
            ),
            (
                "Dockerfile.backend.dev",
                "hot-reload development image, not a cluster workload",
            ),
            (
                "Dockerfile.redteam",
                "security-testing image, intentionally runs as root; never deployed",
            ),
        ];

        let discovered = discover_dockerfiles(repo_root);
        let classified: std::collections::HashSet<&str> = OPENSHIFT_RUNTIME
            .iter()
            .copied()
            .chain(EXCLUDED.iter().map(|(f, _)| *f))
            .collect();
        let unclassified: Vec<&String> = discovered
            .iter()
            .filter(|f| !classified.contains(f.as_str()))
            .collect();
        assert!(
            unclassified.is_empty(),
            "these Dockerfiles are neither in OPENSHIFT_RUNTIME nor EXCLUDED: \
             {unclassified:?}. Classify each: if it is a cluster workload it \
             must be arbitrary-UID compatible and go in OPENSHIFT_RUNTIME; \
             otherwise add it to EXCLUDED with a reason."
        );

        for file_name in OPENSHIFT_RUNTIME {
            let path = repo_root.join("docker").join(file_name);
            let content = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));

            let user = dockerfile_final_user(&content).unwrap_or_else(|| {
                panic!("{file_name} declares no USER; restricted-v2 needs a numeric non-root user")
            });
            assert!(
                user.chars().all(|c| c.is_ascii_digit()) && user != "0",
                "{file_name} runs as USER `{user}`; restricted-v2 needs a \
                 numeric non-root UID (a named user resolves to an unknown UID)"
            );

            // Cross-checked against USER, not a free-floating ":1001:0:".
            let passwd_entry = format!(":x:{user}:0:");
            assert!(
                content.contains(&passwd_entry),
                "{file_name} runs as USER {user} but has no `{passwd_entry}` \
                 passwd entry, so UID {user} does not have GID 0 as its primary \
                 group. An arbitrary OpenShift UID is a member of GID 0 and \
                 nothing else, so GID 0 is the only ownership it can reach"
            );

            // The RUNTIME stage's base, not any builder stage's.
            let base = dockerfile_runtime_base(&content)
                .unwrap_or_else(|| panic!("{file_name} has no FROM line"));
            assert!(
                base.starts_with("registry.access.redhat.com/ubi9"),
                "{file_name}'s runtime stage is built on `{base}`, not a Red Hat \
                 UBI9 base. Builder stages may use anything; the stage that \
                 ships is what container certification looks at"
            );

            let run = dockerfile_user_provisioning_run(&content).unwrap_or_else(|| {
                panic!(
                    "{file_name} has no RUN containing `chown -R 1001:0`; this \
                     guard locates the directory-provisioning step by that \
                     signature and cannot check anything without it"
                )
            });
            let created = shell_command_paths(&run, &["mkdir", "-p"]);
            let chowned = shell_command_paths(&run, &["chown", "-R", "1001:0"]);
            let group_writable = shell_command_paths(&run, &["chmod", "-R", "g=rwX"]);
            assert!(
                !created.is_empty() && !group_writable.is_empty(),
                "{file_name}: could not parse the provisioning RUN \
                 (created={created:?}, group_writable={group_writable:?})"
            );

            for dir in &created {
                if NEVER_GROUP_WRITABLE.contains(&dir.as_str()) {
                    assert!(
                        !is_covered_by(dir, &group_writable),
                        "{file_name} makes {dir} group-writable. It is created \
                         deliberately WITHOUT group write: a GID-0 process that \
                         can write there can shadow an executable or a Python \
                         module the scanner imports"
                    );
                    continue;
                }
                assert!(
                    is_covered_by(dir, &group_writable),
                    "{file_name} creates {dir} but no `chmod -R g=rwX` reaches \
                     it (group-writable roots: {group_writable:?}). Under \
                     restricted-v2 it is mode 0755 and the arbitrary UID gets \
                     EACCES on it. Either add it to the chmod list or, if it \
                     must not be writable, add it to NEVER_GROUP_WRITABLE here"
                );
                assert!(
                    is_covered_by(dir, &chowned),
                    "{file_name} creates {dir} but no `chown -R 1001:0` reaches \
                     it (chowned roots: {chowned:?}); group permissions on a \
                     directory the runtime group does not own buy nothing"
                );
            }

            for off_limits in OFF_LIMITS {
                assert!(
                    !is_covered_by(off_limits, &group_writable),
                    "{file_name} makes {off_limits} group-writable via \
                     {group_writable:?}. A `chmod -R` over a system tree hands \
                     every GID-0 process write access to binaries and config"
                );
            }

            // setgid, directories only. `chmod -R g=rwXs` would set the bit on
            // plain files too (verified on coreutils 9.4: files land 02664,
            // executables 02775), which is a group-privilege escalation
            // primitive and a certification finding, so the guard requires the
            // `find -type d` form specifically.
            let setgid_step = run
                .split("&&")
                .find(|segment| segment.contains("chmod g+s"))
                .unwrap_or_else(|| {
                    panic!(
                        "{file_name} never setgids its writable directories. \
                         Without it, a PVC populated by one arbitrary UID is \
                         left group-owned by whatever GID that process had when \
                         OpenShift allocates the namespace a different UID"
                    )
                });
            assert!(
                setgid_step.contains("-type d"),
                "{file_name} applies `chmod g+s` without `-type d`: {setgid_step}. \
                 The setgid bit belongs on directories only"
            );
            let setgid_roots = shell_command_paths(&run, &["find"]);
            for dir in &group_writable {
                assert!(
                    is_covered_by(dir, &setgid_roots),
                    "{file_name} makes {dir} group-writable but does not setgid \
                     it (setgid roots: {setgid_roots:?})"
                );
            }
        }
    }

    /// The guard above is only worth having if it FAILS on the mutations that
    /// motivated rewriting it. Each case is a real diff someone could write.
    #[test]
    fn arbitrary_uid_guard_helpers_catch_the_mutations_the_substring_version_missed() {
        // Mutation 1: collapse the chmod list to one directory and add a new
        // writable directory with no chmod. The old whole-file
        // `contains("g=rwX")` passed this.
        let mutated = "RUN mkdir -p /mnt/rootfs/app \\\n\
                       /mnt/rootfs/data \\\n\
                       /mnt/rootfs/shared && \\\n\
                       chown -R 1001:0 /mnt/rootfs/app /mnt/rootfs/data /mnt/rootfs/shared && \\\n\
                       chmod -R g=rwX /mnt/rootfs/shared\n";
        assert!(mutated.contains("g=rwX"), "the old assertion passes this");
        let run = dockerfile_user_provisioning_run(mutated).expect("provisioning RUN");
        let created = shell_command_paths(&run, &["mkdir", "-p"]);
        let group_writable = shell_command_paths(&run, &["chmod", "-R", "g=rwX"]);
        assert_eq!(created, vec!["/app", "/data", "/shared"]);
        assert_eq!(group_writable, vec!["/shared"]);
        assert!(
            !is_covered_by("/app", &group_writable) && !is_covered_by("/data", &group_writable),
            "the set comparison must catch the dropped directories"
        );
        // A `chmod -R` on a parent does cover its children.
        assert!(is_covered_by("/data/storage", &["/data".to_string()]));
        assert!(!is_covered_by("/database", &["/data".to_string()]));

        // Mutation 2: runtime stage switched to Alpine while UBI builder stages
        // remain. The old whole-file substring search passed this.
        let switched = "FROM registry.access.redhat.com/ubi9/ubi:9.8 AS builder\n\
                        FROM alpine:3.23 AS runtime\nUSER 1001\n";
        assert!(switched.contains("registry.access.redhat.com/ubi9"));
        assert_eq!(
            dockerfile_runtime_base(switched),
            Some("alpine:3.23".into())
        );
        assert_eq!(
            dockerfile_runtime_base("FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS b\n"),
            Some("golang:1.27-alpine".into())
        );

        // Mutation 3: USER moved off the UID the passwd entry grants GID 0 to.
        // The old `contains(":1001:0:")` passed this.
        let drifted = "RUN echo 'a:x:1001:0:x:/home/a:/sbin/nologin' >> /etc/passwd\nUSER 1002\n";
        assert!(drifted.contains(":1001:0:"));
        let user = dockerfile_final_user(drifted).expect("USER");
        assert_eq!(user, "1002");
        assert!(
            !drifted.contains(&format!(":x:{user}:0:")),
            "cross-referencing USER against the passwd entry must catch the drift"
        );
    }

    #[test]
    fn dockerfile_final_user_takes_the_last_directive() {
        // Multi-stage: only the final stage's USER is the runtime identity.
        let content = "FROM ubi9 AS build\nUSER root\nFROM ubi9\nUSER 1001\n";
        assert_eq!(dockerfile_final_user(content), Some("1001".to_string()));
        assert_eq!(dockerfile_final_user("FROM scratch\n"), None);
    }
}
