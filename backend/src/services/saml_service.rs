//! SAML 2.0 authentication service.
//!
//! Provides authentication via SAML Identity Providers (IdPs) like
//! Okta, Azure AD, ADFS, Shibboleth, etc.

use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::Arc;

use crate::services::http_client::ReloadableClient as Client;
use quick_xml::escape::{resolve_predefined_entity, unescape};
use quick_xml::events::Event;
use quick_xml::Reader;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::config::Config;
use crate::error::{AppError, Result};
use crate::models::user::{AuthProvider, User};
use crate::services::federated_email::{resolve_federated_email, SAML_NO_EMAIL_DOMAIN};

/// The SAML 2.0 transient NameID format URI (SAML 2.0 Core §8.3.8).
///
/// A transient NameID "SHOULD be treated as an opaque and temporary value by
/// the relying party" — it is a per-session handle, not a stable identifier,
/// so it can never serve as `users.external_id` (see `extract_user_info`).
const TRANSIENT_NAME_ID_FORMAT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";

/// SAML configuration
#[derive(Clone)]
pub struct SamlConfig {
    /// SAML IdP metadata URL
    pub idp_metadata_url: Option<String>,
    /// SAML IdP SSO URL (if not using metadata)
    pub idp_sso_url: String,
    /// SAML IdP issuer/entity ID
    pub idp_issuer: String,
    /// IdP certificate (PEM format) for signature verification
    pub idp_certificate: Option<String>,
    /// Service Provider entity ID
    pub sp_entity_id: String,
    /// Assertion Consumer Service (ACS) URL
    pub acs_url: String,
    /// The absolute ACS URL, `Some` only when a trusted absolute base is
    /// available (`AK_EXTERNAL_URL` is set).
    ///
    /// The bearer `Recipient` (`<SubjectConfirmationData>`) is always
    /// required. With `Some` it must equal this URL; with `None` its path
    /// must be this provider's ACS path ([`Self::acs_url`]), since the host
    /// cannot be checked against trusted configuration. The Response
    /// `Destination` is checked against this URL only when both are present.
    pub sp_acs_url: Option<String>,
    /// Attribute containing username
    pub username_attr: String,
    /// Attribute containing email
    pub email_attr: String,
    /// Attribute containing display name
    pub display_name_attr: String,
    /// Attribute containing groups
    pub groups_attr: String,
    /// Group name for admin role
    pub admin_group: Option<String>,
    /// Sign authentication requests
    pub sign_requests: bool,
    /// Stored provider setting kept for compatibility. It does not change
    /// signature checking: every Response must carry a valid signature by
    /// `idp_certificate` over the consumed assertion or over the Response
    /// document element that contains it, whatever this is set to
    /// (GHSA-f7q7-mc6v-49rg, GHSA-xrrx-v8ph-qf6h).
    pub require_signed_assertions: bool,
}

redacted_debug!(SamlConfig {
    show idp_metadata_url,
    show idp_sso_url,
    show idp_issuer,
    redact_option idp_certificate,
    show sp_entity_id,
    show acs_url,
    show sp_acs_url,
    show username_attr,
    show email_attr,
    show display_name_attr,
    show groups_attr,
    show admin_group,
    show sign_requests,
    show require_signed_assertions,
});

impl SamlConfig {
    /// Create SAML config from environment variables
    pub fn from_env() -> Option<Self> {
        let idp_sso_url = std::env::var("SAML_IDP_SSO_URL").ok()?;
        let idp_issuer = std::env::var("SAML_IDP_ISSUER").ok()?;

        Some(Self {
            idp_metadata_url: std::env::var("SAML_IDP_METADATA_URL").ok(),
            idp_sso_url,
            idp_issuer,
            idp_certificate: std::env::var("SAML_IDP_CERTIFICATE").ok(),
            sp_entity_id: std::env::var("SAML_SP_ENTITY_ID")
                .unwrap_or_else(|_| "artifact-keeper".to_string()),
            acs_url: std::env::var("SAML_ACS_URL")
                .unwrap_or_else(|_| "http://localhost:8080/auth/saml/acs".to_string()),
            // Env-driven SAML config predates the DB-backed trusted-URL
            // plumbing; leave the binding check disabled for this path.
            sp_acs_url: None,
            username_attr: std::env::var("SAML_USERNAME_ATTR")
                .unwrap_or_else(|_| "NameID".to_string()),
            email_attr: std::env::var("SAML_EMAIL_ATTR").unwrap_or_else(|_| "email".to_string()),
            display_name_attr: std::env::var("SAML_DISPLAY_NAME_ATTR")
                .unwrap_or_else(|_| "displayName".to_string()),
            groups_attr: std::env::var("SAML_GROUPS_ATTR").unwrap_or_else(|_| "groups".to_string()),
            admin_group: std::env::var("SAML_ADMIN_GROUP").ok(),
            sign_requests: std::env::var("SAML_SIGN_REQUESTS")
                .map(|v| v == "true" || v == "1")
                .unwrap_or(false),
            require_signed_assertions: std::env::var("SAML_REQUIRE_SIGNED_ASSERTIONS")
                .map(|v| v == "true" || v == "1")
                .unwrap_or(true),
        })
    }
}

/// SAML user information extracted from assertion
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamlUserInfo {
    /// NameID from SAML response
    pub name_id: String,
    /// NameID format
    pub name_id_format: Option<String>,
    /// Session index
    pub session_index: Option<String>,
    /// Username
    pub username: String,
    /// Email address
    pub email: String,
    /// Display name
    pub display_name: Option<String>,
    /// Group memberships
    pub groups: Vec<String>,
    /// All attributes from assertion
    pub attributes: HashMap<String, Vec<String>>,
}

/// SAML AuthnRequest parameters
#[derive(Debug, Clone, Serialize)]
pub struct SamlAuthnRequest {
    /// URL to redirect to
    pub redirect_url: String,
    /// Request ID for tracking
    pub request_id: String,
    /// Relay state (for callback)
    pub relay_state: String,
}

/// Parsed SAML Response
#[derive(Debug, Clone)]
pub struct SamlResponse {
    /// Response ID
    pub id: String,
    /// In response to (request ID)
    pub in_response_to: Option<String>,
    /// `Destination` attribute on the `<Response>` element — the ACS URL the
    /// IdP asserts it delivered this response to. Bound against the SP's own
    /// ACS URL on the callback (defense-in-depth against response
    /// redirection). `None` when the IdP omits it.
    pub destination: Option<String>,
    /// Issuer (IdP entity ID)
    pub issuer: String,
    /// Status code
    pub status_code: String,
    /// Status message
    pub status_message: Option<String>,
    /// The first second-level `<StatusCode>` (the IdP's sub-status, such as
    /// `NoPassive` under `Responder`). Shown in the login failure message
    /// for diagnostics only; no decision is made on it.
    pub status_detail: Option<String>,
    /// Assertion data
    pub assertion: Option<SamlAssertion>,
}

/// Parsed SAML Assertion
#[derive(Debug, Clone)]
pub struct SamlAssertion {
    /// Assertion ID
    pub id: String,
    /// Issuer
    pub issuer: String,
    /// Subject NameID
    pub name_id: String,
    /// NameID format
    pub name_id_format: Option<String>,
    /// The bearer `<SubjectConfirmationData>` elements of the assertion's
    /// own `<Subject>`, in document order. One of them must bind the
    /// assertion to the request being completed, to this ACS URL and to a
    /// time window (GHSA-rppm-2gv9-j7rr).
    pub bearer_confirmations: Vec<BearerConfirmation>,
    /// Session index
    pub session_index: Option<String>,
    /// Not before timestamp
    pub not_before: Option<String>,
    /// Not on or after timestamp
    pub not_on_or_after: Option<String>,
    /// Audience restrictions
    pub audiences: Vec<String>,
    /// Attributes
    pub attributes: HashMap<String, Vec<String>>,
}

/// One bearer `<SubjectConfirmationData>` of an assertion: the values that
/// tie the assertion to the AuthnRequest it answers, the ACS URL it was
/// issued for and how long it may be used (SAML 2.0 Web SSO profile,
/// section 4.1.4.2). All of them sit inside the signed assertion.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BearerConfirmation {
    /// `InResponseTo`: the id of the AuthnRequest the assertion answers.
    pub in_response_to: Option<String>,
    /// `Recipient`: the ACS URL the assertion was issued for.
    pub recipient: Option<String>,
    /// `NotBefore`, if the IdP set one.
    pub not_before: Option<String>,
    /// `NotOnOrAfter`: the end of the window in which it may be presented.
    pub not_on_or_after: Option<String>,
}

/// `Method` of a bearer `<SubjectConfirmation>` (SAML 2.0 Profiles 3.3).
const BEARER_CONFIRMATION_METHOD: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

/// Helper to extract a named XML attribute value from a quick_xml element's attributes.
/// Returns `None` if the attribute is not present.
fn get_xml_attr(e: &quick_xml::events::BytesStart<'_>, attr_name: &str) -> Option<String> {
    e.attributes().flatten().find_map(|attr| {
        let key: &str = attr.key.as_ref();
        if key == attr_name {
            Some(attr.value.to_string())
        } else {
            None
        }
    })
}

/// Collects all XML attributes from a quick_xml element into key-value pairs.
fn collect_xml_attrs(e: &quick_xml::events::BytesStart<'_>) -> Vec<(String, String)> {
    e.attributes()
        .flatten()
        .map(|attr| {
            let key = attr.key.as_ref().to_string();
            let value = attr.value.to_string();
            (key, value)
        })
        .collect()
}

/// The raw bytes of a quick-xml text, reference or CDATA event.
fn event_bytes<T: AsRef<[u8]> + ?Sized>(content: &T) -> &[u8] {
    content.as_ref()
}

/// XML 1.0 section 2.11 end-of-line handling: a literal CR LF or lone CR
/// is read as LF. The signature verifier's parser does the same, so the
/// signed (canonical) text never contains a literal CR.
fn normalize_line_endings(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// Decode an attribute value as written in the document (`get_xml_attr`
/// and `collect_xml_attrs` return it raw) into the value an XML parser
/// reads: line endings and literal tabs and newlines become spaces
/// (XML 1.0 section 3.3.3), then the five predefined entities and numeric
/// character references are resolved. Any other entity is an error.
fn decode_xml_attr_value(raw: &str) -> std::result::Result<String, String> {
    let blanks: String = normalize_line_endings(raw)
        .chars()
        .map(|c| if c == '\t' || c == '\n' { ' ' } else { c })
        .collect();
    unescape(&blanks)
        .map(|v| v.into_owned())
        .map_err(|e| format!("attribute value {raw:?}: {e}"))
}

/// Compare two ACS URLs for the SAML `Destination`/`Recipient` binding
/// checks, treating a single trailing slash as insignificant so that
/// `https://sp.example.com/acs` and `https://sp.example.com/acs/` are
/// considered equal. The comparison is otherwise exact (scheme, host, port
/// and path all matter) — this is a security check, not a display
/// normalization.
fn acs_urls_match(expected: &str, asserted: &str) -> bool {
    expected.trim_end_matches('/') == asserted.trim_end_matches('/')
}

/// The path of an ACS URL, absolute (`http`/`https`) or a bare absolute
/// path, with no query or fragment. `None` for anything else.
fn acs_url_path(url: &str) -> Option<String> {
    if url.starts_with('/') && !url.starts_with("//") {
        return (!url.contains(['?', '#'])).then(|| url.to_string());
    }
    let parsed = url::Url::parse(url).ok()?;
    let plain = matches!(parsed.scheme(), "http" | "https")
        && parsed.query().is_none()
        && parsed.fragment().is_none();
    plain.then(|| parsed.path().to_string())
}

/// `Recipient` check when no trusted absolute ACS URL is configured
/// (`AK_EXTERNAL_URL` unset): the path of the asserted URL must be this
/// provider's ACS path, or end with it after a `/` (a reverse proxy that
/// serves AK under a path prefix). The host cannot be checked, because the
/// only other source for it is the request being checked.
fn acs_paths_match(acs_url: &str, asserted: &str) -> bool {
    let (Some(expected), Some(got)) = (acs_url_path(acs_url), acs_url_path(asserted)) else {
        return false;
    };
    let expected = expected.trim_end_matches('/');
    let got = got.trim_end_matches('/');
    expected.starts_with('/') && (got == expected || got.ends_with(expected))
}

/// A SAML time value (`xs:dateTime`, UTC). A value with no zone is read as
/// UTC. Anything else is an error, so a time that cannot be read refuses
/// the Response instead of skipping the check (GHSA-rppm-2gv9-j7rr).
fn parse_saml_time(value: &str, what: &str) -> Result<chrono::DateTime<chrono::Utc>> {
    let value = value.trim();
    chrono::DateTime::parse_from_rfc3339(value)
        .map(|t| t.with_timezone(&chrono::Utc))
        .or_else(|_| {
            chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f")
                .map(|t| t.and_utc())
        })
        .map_err(|_| {
            AppError::Authentication(format!("SAML {what} is not a valid time: {value:?}"))
        })
}

/// Decide whether the assertion AK will actually consume is cryptographically
/// covered by a verified XML-DSig signature — the core defense against XML
/// Signature Wrapping (XSW).
///
/// `signed_ids` is the set of `ID` strings whose digest `bergshamra` actually
/// verified on the `VerifyResult::Valid` path, restricted to references that
/// resolve to the document element or to an `<Assertion>` directly inside it
/// (see [`signed_ids_at_trusted_positions`]). We accept the consumed assertion
/// when either:
///   * the signature directly covers the assertion element (`assertion_id` is
///     signed): assertion-level signing; or
///   * the signature covers the document element `<Response>` (`response_id`
///     is signed): the Response-level signing that ADFS / Azure AD emit.
///
/// Both forms are legitimate, so we must not collapse to assertion-only signing
/// or we would break those IdPs. An empty `signed_ids` (nothing verified)
/// always returns `false`, so an unsigned or unbound assertion can never be
/// consumed. The parser reads `response_id` only from the document element and
/// accepts the assertion only as its direct child, and `bergshamra` rejects
/// documents with duplicate IDs on the `Valid` path, so either ID names the
/// element the parser read.
fn consumed_assertion_is_signed(
    assertion_id: &str,
    response_id: &str,
    signed_ids: &HashSet<String>,
) -> bool {
    signed_ids.contains(assertion_id) || signed_ids.contains(response_id)
}

const SAML_PROTOCOL_NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const SAML_ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";

/// The IDs a verified signature covers, as used by
/// [`consumed_assertion_is_signed`]: each digest-verified `<Reference>` whose
/// target is either the document element, when that is a SAML protocol
/// `<Response>` (Response-level signing), or a SAML `<Assertion>` that is a
/// direct child of it (assertion-level signing). A reference to any other
/// element, such as a `<Response>` nested inside the document, vouches for
/// nothing (GHSA-xrrx-v8ph-qf6h).
///
/// The positions come from `bergshamra`'s own tree: `references` carry the
/// node each reference resolved to in the tree `bergshamra::verify` parsed
/// from `xml`, and parsing the same `xml` again with the same parser gives
/// the same node ids. The target's `ID` attribute must also equal the
/// reference, so a mismatch between the two trees refuses rather than
/// accepts.
fn signed_ids_at_trusted_positions(
    xml: &str,
    references: &[bergshamra::VerifiedReference],
) -> Result<HashSet<String>> {
    let doc = bergshamra::xml::uppsala::parse(xml)
        .map_err(|e| AppError::Authentication(format!("SAML response could not be parsed: {e}")))?;
    let root = doc
        .document_element()
        .filter(|&root| {
            doc.element(root)
                .is_some_and(|el| el.matches_name_ns(SAML_PROTOCOL_NS, "Response"))
        })
        .ok_or_else(|| {
            AppError::Authentication(
                "SAML response refused: the document element is not a SAML Response".into(),
            )
        })?;

    let mut signed_ids = HashSet::new();
    for reference in references.iter().filter(|r| r.digest_verified) {
        let id = reference.uri.strip_prefix('#').unwrap_or(&reference.uri);
        if id.is_empty() || id.starts_with("cid:") {
            continue;
        }
        let Some(node) = reference.resolved_node else {
            continue;
        };
        let Some(element) = doc.element(node) else {
            continue;
        };
        let trusted_position = node == root
            || (doc.parent(node) == Some(root)
                && element.matches_name_ns(SAML_ASSERTION_NS, "Assertion"));
        if trusted_position && element.get_attribute("ID") == Some(id) {
            signed_ids.insert(id.to_string());
        }
    }
    Ok(signed_ids)
}

/// Clock difference allowed between the IdP and AK on every SAML time
/// check. Several IdPs set `NotBefore` to the issue instant, so without an
/// allowance an AK clock even a second behind the IdP refuses every login.
/// The replay protection does not depend on time: it comes from the
/// single-use pending request and the replay cache.
const SAML_CLOCK_SKEW: chrono::Duration = chrono::Duration::seconds(120);

/// Start of a refusal by the `Conditions` time checks.
const CONDITIONS_REFUSAL: &str = "SAML assertion refused: ";

/// Start of a refusal by the bearer confirmation checks.
const BINDING_REFUSAL: &str = "SAML assertion is not bound to this sign-in: ";

/// Refuses a `NotBefore` that is still more than [`SAML_CLOCK_SKEW`] ahead.
/// `refusal` starts the message; an unreadable value is refused as such.
fn check_not_before(
    value: &str,
    what: &str,
    now: chrono::DateTime<chrono::Utc>,
    refusal: &str,
) -> Result<()> {
    let bound = parse_saml_time(value, what)?;
    if now + SAML_CLOCK_SKEW < bound {
        return Err(AppError::Authentication(format!(
            "{refusal}{what} is not yet valid ({what} {}, server time {}, allowed clock skew \
             {} s)",
            bound.to_rfc3339(),
            now.to_rfc3339(),
            SAML_CLOCK_SKEW.num_seconds()
        )));
    }
    Ok(())
}

/// Refuses a `NotOnOrAfter` that passed more than [`SAML_CLOCK_SKEW`] ago,
/// and returns it. `refusal` starts the message.
fn check_not_on_or_after(
    value: &str,
    what: &str,
    now: chrono::DateTime<chrono::Utc>,
    refusal: &str,
) -> Result<chrono::DateTime<chrono::Utc>> {
    let bound = parse_saml_time(value, what)?;
    if now - SAML_CLOCK_SKEW >= bound {
        return Err(AppError::Authentication(format!(
            "{refusal}{what} has expired ({what} {}, server time {}, allowed clock skew {} s)",
            bound.to_rfc3339(),
            now.to_rfc3339(),
            SAML_CLOCK_SKEW.num_seconds()
        )));
    }
    Ok(bound)
}

/// The longest a replay-cache row is kept. An accepted assertion is bound to
/// a pending sign-in request, which is single use and expires within
/// minutes, so once that request is gone the assertion cannot be used again
/// even without a row. The cap only stops a far-future `NotOnOrAfter` from
/// keeping rows for years.
const CONSUMED_ASSERTION_MAX_RETENTION: chrono::Duration = chrono::Duration::hours(24);

/// Expired rows [`record_consumed_assertion`] removes on each sign-in, so the
/// table stays small even where the periodic cleanup job is turned off
/// (`SSO_SESSION_CLEANUP_INTERVAL_SECS=0`).
const CONSUMED_ASSERTION_PRUNE_PER_SIGN_IN: i64 = 100;

/// Deletes up to `limit` expired replay-cache rows. Rows another transaction
/// holds are skipped, so concurrent pruners never wait on each other.
const PRUNE_CONSUMED_ASSERTIONS_SQL: &str =
    "DELETE FROM saml_consumed_assertions WHERE (issuer, assertion_id) IN ( \
         SELECT issuer, assertion_id FROM saml_consumed_assertions \
         WHERE expires_at < NOW() LIMIT $1 FOR UPDATE SKIP LOCKED)";

/// Per-sign-in housekeeping: remove a bounded batch of expired replay-cache
/// rows, outside the sign-in transaction. A failure is only logged; it never
/// fails the sign-in.
async fn prune_consumed_assertions_best_effort(db: &PgPool) {
    if let Err(e) = sqlx::query(PRUNE_CONSUMED_ASSERTIONS_SQL)
        .bind(CONSUMED_ASSERTION_PRUNE_PER_SIGN_IN)
        .execute(db)
        .await
    {
        tracing::warn!(error = %e, "Failed to prune used SAML assertions; continuing");
    }
}

/// Record that the assertion `assertion_id` from the IdP `issuer` has been
/// accepted, and refuse it if it already was (GHSA-rppm-2gv9-j7rr). Runs in
/// the transaction that consumes the pending request, so of two concurrent
/// submissions only one can insert the row and the other is refused. The row
/// lives in the database, so every replica sees it, until `usable_until`
/// (capped at [`CONSUMED_ASSERTION_MAX_RETENTION`]) plus
/// [`SAML_CLOCK_SKEW`], so it outlives the window the assertion is accepted
/// in.
async fn record_consumed_assertion(
    conn: &mut sqlx::PgConnection,
    issuer: &str,
    assertion_id: &str,
    usable_until: chrono::DateTime<chrono::Utc>,
) -> Result<()> {
    if assertion_id.is_empty() {
        return Err(AppError::Authentication(
            "SAML assertion has no ID, so its single use cannot be enforced".into(),
        ));
    }
    let expires_at =
        usable_until.min(chrono::Utc::now() + CONSUMED_ASSERTION_MAX_RETENTION) + SAML_CLOCK_SKEW;
    let recorded = sqlx::query(
        "INSERT INTO saml_consumed_assertions (issuer, assertion_id, expires_at) \
         VALUES ($1, $2, $3) ON CONFLICT (issuer, assertion_id) DO NOTHING",
    )
    .bind(issuer)
    .bind(assertion_id)
    .bind(expires_at)
    .execute(&mut *conn)
    .await
    .map_err(|e| AppError::Internal(format!("Failed to record SAML assertion use: {e}")))?
    .rows_affected();
    if recorded == 0 {
        return Err(AppError::Authentication(
            "SAML assertion has already been used".into(),
        ));
    }
    Ok(())
}

/// Remove replay-cache rows of assertions that have expired, in batches of
/// `batch_size`, until none are left or `lost` is cancelled. Run with the
/// SSO session cleanup. Returns the rows deleted.
pub async fn cleanup_expired_consumed_assertions(
    db: &PgPool,
    batch_size: i64,
    lost: Option<&tokio_util::sync::CancellationToken>,
) -> Result<u64> {
    let batch_size = batch_size.max(1);
    let mut deleted = 0;
    while !lost.is_some_and(|t| t.is_cancelled()) {
        let batch = sqlx::query(PRUNE_CONSUMED_ASSERTIONS_SQL)
            .bind(batch_size)
            .execute(db)
            .await
            .map_err(|e| {
                AppError::Internal(format!("Failed to clean up used SAML assertions: {e}"))
            })?
            .rows_affected();
        deleted += batch;
        if batch < batch_size as u64 {
            break;
        }
    }
    Ok(deleted)
}

/// Mutable state used while walking a SAML response XML document.
struct SamlResponseParser {
    response: SamlResponse,
    assertion: SamlAssertion,
    current_element: String,
    /// Local names of the elements that are open, outermost first. Its
    /// length is the depth of the next element. Response-level fields are
    /// read only at fixed positions under the document element, so an
    /// element of the same name anywhere else (inside `<Extensions>`, a
    /// nested `<Response>`, a non-Response wrapper) is never read.
    open_elements: Vec<String>,
    /// First structural rule the document broke (see `check_structure`).
    /// The whole Response is refused when this is set.
    structure_error: Option<String>,
    document_element_seen: bool,
    in_assertion: bool,
    /// `Method` of the open `<SubjectConfirmation>` of the assertion's own
    /// `<Subject>`, while it is open.
    subject_confirmation_method: Option<String>,
    /// Depth of the current `<ds:Signature>` subtree. The enveloped signature is
    /// a CHILD of `<saml:Assertion>`, but the enveloped-signature transform
    /// removes the entire `<ds:Signature>` element before the digest is computed,
    /// so nothing inside it is covered by the signature. A depth counter (not a
    /// bool) keeps nested/decoy `<Signature>` elements from underflowing the
    /// guard. Claim harvesting is suppressed while this is `> 0` so an attacker
    /// cannot splice a claim into an unsigned `<ds:Object>` and have it consumed.
    in_signature_depth: u32,
    current_attr_name: Option<String>,
    current_attr_values: Vec<String>,
    /// Number of `<saml:Assertion>` elements seen. AK only ever consumes a
    /// single assertion (`response.assertion: Option<..>`, last-wins), so a
    /// Response carrying more than one is rejected at parse time. This removes
    /// the "second assertion to smuggle" precondition for XML Signature
    /// Wrapping before any signature check runs.
    assertion_count: usize,
    /// Text accumulated for the current leaf element, committed on its `End`.
    /// Accumulating (rather than last-wins on each `Text` event) canonicalises
    /// a signed value an attacker split across two text nodes with an
    /// intervening comment — `foo<!--c-->bar` yields `foobar`, matching the
    /// exclusive-c14n#(no-comments) view under which the signature was verified.
    /// Entity and character references and CDATA sections are separate
    /// events and are decoded into the same accumulator, so the committed
    /// value is the text the signature covers.
    current_text: String,
    /// First reference the parser refused to decode (an entity other than
    /// the five predefined ones, or an invalid character reference). The
    /// whole Response is rejected when this is set.
    invalid_reference: Option<String>,
}

impl SamlResponseParser {
    fn new() -> Self {
        Self {
            response: SamlResponse {
                id: String::new(),
                in_response_to: None,
                destination: None,
                issuer: String::new(),
                status_code: String::new(),
                status_message: None,
                status_detail: None,
                assertion: None,
            },
            assertion: SamlAssertion {
                id: String::new(),
                issuer: String::new(),
                name_id: String::new(),
                name_id_format: None,
                session_index: None,
                not_before: None,
                bearer_confirmations: Vec::new(),
                not_on_or_after: None,
                audiences: Vec::new(),
                attributes: HashMap::new(),
            },
            current_element: String::new(),
            open_elements: Vec::new(),
            structure_error: None,
            document_element_seen: false,
            in_assertion: false,
            subject_confirmation_method: None,
            in_signature_depth: 0,
            current_attr_name: None,
            current_attr_values: Vec::new(),
            assertion_count: 0,
            current_text: String::new(),
            invalid_reference: None,
        }
    }

    /// Handle an `Event::Start` element.
    fn handle_start(&mut self, e: &quick_xml::events::BytesStart<'_>) {
        let name = e.local_name().as_ref().to_string();
        self.current_element = name.clone();
        // Start of a new element: reset the leaf-text accumulator so each
        // element's text is committed fresh on its own `End`.
        self.current_text.clear();

        // Enter a `<ds:Signature>` subtree (namespace-agnostic local name). The
        // signature transform strips this element before the digest, so anything
        // inside it is unsigned and must not be harvested as a claim. Tracked
        // regardless of `in_assertion` — guarding a response-level Signature too
        // is harmless.
        if name == "Signature" {
            self.in_signature_depth += 1;
        }

        self.check_structure(&name);
        let depth = self.open_elements.len();
        let top_status_code = self.is_top_level_status_child(&name, "StatusCode");
        let sub_status_code = self.is_sub_status_code(&name);
        let subject_confirmation = self.is_subject_confirmation(&name);
        let confirmation_data = self.is_subject_confirmation_data(&name);
        self.open_elements.push(name.clone());

        match name.as_str() {
            "Response" if depth == 0 => self.handle_response_start(e),
            "Assertion" => self.handle_assertion_start(e),
            "StatusCode" if top_status_code => self.handle_status_code(e),
            "StatusCode" if sub_status_code => self.handle_sub_status_code(e),
            "NameID" => self.handle_name_id_start(e),
            "Conditions" => self.handle_conditions_start(e),
            "AuthnStatement" => self.handle_authn_statement(e),
            "Attribute" => self.handle_attribute_start(e),
            "SubjectConfirmation" if subject_confirmation => {
                self.handle_subject_confirmation_start(e)
            }
            "SubjectConfirmationData" if confirmation_data => {
                self.handle_subject_confirmation_data(e)
            }
            _ => {}
        }
    }

    /// Handle an `Event::Empty` (self-closing) element.
    fn handle_empty(&mut self, e: &quick_xml::events::BytesStart<'_>) {
        let name = e.local_name().as_ref().to_string();
        self.check_structure(&name);
        match name.as_str() {
            "Response" if self.open_elements.is_empty() => self.handle_response_start(e),
            "StatusCode" if self.is_top_level_status_child(&name, "StatusCode") => {
                self.handle_status_code(e)
            }
            "StatusCode" if self.is_sub_status_code(&name) => self.handle_sub_status_code(e),
            "AuthnStatement" => self.handle_authn_statement(e),
            // `<SubjectConfirmationData>` is very commonly emitted self-closing.
            "SubjectConfirmationData" if self.is_subject_confirmation_data(&name) => {
                self.handle_subject_confirmation_data(e)
            }
            _ => {}
        }
    }

    /// Handle an `Event::Text` node.
    fn handle_text(&mut self, e: &quick_xml::events::BytesText<'_>) {
        let raw: &str = e;
        let text = unescape(raw)
            .map(|c| c.to_string())
            .unwrap_or_else(|_| raw.to_string());

        // Whitespace is kept: it is part of the signed value when it sits
        // between two references (`a &amp; b`), and the reader no longer
        // trims each fragment.
        //
        // Accumulate rather than commit here: a comment splitting a signed value
        // into two text nodes (`foo<!--c-->bar`) arrives as two `Text` events
        // with no intervening `Start`, so both segments concatenate into the
        // canonical value. The accumulated text is committed on the element's
        // `End`. Comments are `Event::Comment` and never reach this method.
        self.current_text.push_str(&normalize_line_endings(&text));
    }

    /// Handle an `Event::GeneralRef` (`&amp;`, `&#233;`, ...). quick-xml
    /// reports every reference in element text as its own event; it is
    /// part of the element's value, so it is decoded into the accumulator.
    /// Only the five predefined entities and character references are
    /// resolved. A Response may not declare entities (see the `DocType`
    /// arm in `parse_saml_response`), so any other name is refused rather
    /// than skipped.
    fn handle_general_ref(&mut self, e: &quick_xml::events::BytesRef<'_>) {
        let name = String::from_utf8_lossy(event_bytes(&**e)).into_owned();
        match e.resolve_char_ref() {
            Ok(Some(c)) => self.current_text.push(c),
            Ok(None) => match resolve_predefined_entity(&name) {
                Some(value) => self.current_text.push_str(value),
                None => self.refuse_reference(format!("&{name};")),
            },
            Err(err) => self.refuse_reference(format!("&{name}; ({err})")),
        }
    }

    /// Handle an `Event::CData` section: literal text, part of the value.
    fn handle_cdata(&mut self, e: &quick_xml::events::BytesCData<'_>) {
        let text = String::from_utf8_lossy(event_bytes(&**e));
        self.current_text.push_str(&normalize_line_endings(&text));
    }

    fn refuse_reference(&mut self, detail: String) {
        if self.invalid_reference.is_none() {
            self.invalid_reference = Some(detail);
        }
    }

    /// A decoded attribute value (see `decode_xml_attr_value`).
    fn attr(&mut self, e: &quick_xml::events::BytesStart<'_>, name: &str) -> Option<String> {
        let raw = get_xml_attr(e, name)?;
        match decode_xml_attr_value(&raw) {
            Ok(value) => Some(value),
            Err(detail) => {
                self.refuse_reference(detail);
                None
            }
        }
    }

    /// All attributes of `e` with decoded values.
    fn attrs(&mut self, e: &quick_xml::events::BytesStart<'_>) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for (key, raw) in collect_xml_attrs(e) {
            match decode_xml_attr_value(&raw) {
                Ok(value) => out.push((key, value)),
                Err(detail) => self.refuse_reference(detail),
            }
        }
        out
    }

    /// Take the accumulated text of the element that just ended. Text that
    /// is only whitespace (the indentation around child elements) is not a
    /// value.
    fn take_text(&mut self) -> Option<String> {
        let text = std::mem::take(&mut self.current_text);
        if text.trim().is_empty() {
            None
        } else {
            Some(text)
        }
    }

    /// Handle an `Event::End` element.
    fn handle_end(&mut self, e: &quick_xml::events::BytesEnd<'_>) {
        let name = e.local_name().as_ref().to_string();
        // After the pop, `open_elements` holds the ancestors of the element
        // that just ended.
        self.open_elements.pop();
        match name.as_str() {
            "Assertion" => {
                self.in_assertion = false;
                self.response.assertion = Some(self.assertion.clone());
            }
            "SubjectConfirmation" => self.subject_confirmation_method = None,
            // Leave the `<ds:Signature>` subtree (namespace-agnostic local name).
            // `saturating_sub` keeps a stray/decoy `</Signature>` from underflowing
            // the guard below `0`.
            "Signature" => {
                self.in_signature_depth = self.in_signature_depth.saturating_sub(1);
            }
            // Text commits happen here (on `End`) from the accumulator. Every
            // assertion-scoped claim is gated on `self.claims_active()` so a claim
            // element spliced outside the verified `<Assertion>` subtree (e.g. a
            // sibling of `<Assertion>` under `<Response>`) — or inside the
            // transform-removed `<ds:Signature>` subtree — is never consumed.
            "Issuer" => {
                let text = std::mem::take(&mut self.current_text);
                self.handle_issuer_text(text);
            }
            "NameID" => {
                if let Some(text) = self.take_text().filter(|_| self.claims_active()) {
                    self.assertion.name_id = text;
                }
            }
            "Audience" => {
                if let Some(text) = self.take_text().filter(|_| self.claims_active()) {
                    self.assertion.audiences.push(text);
                }
            }
            "AttributeValue" => {
                if let Some(text) = self.take_text().filter(|_| self.claims_active()) {
                    self.current_attr_values.push(text);
                }
            }
            "StatusMessage" => {
                let top_level = self.is_top_level_status_child(&name, "StatusMessage");
                if let Some(text) = self.take_text().filter(|_| top_level) {
                    self.response.status_message = Some(text);
                }
            }
            "Attribute" => {
                if let Some(attr_name) = self.current_attr_name.take() {
                    if self.claims_active() {
                        self.assertion
                            .attributes
                            .insert(attr_name, self.current_attr_values.clone());
                    }
                }
                self.current_attr_values.clear();
            }
            _ => {}
        }
    }

    /// Structural rules that tie what the parser reads to what a
    /// Response-level signature covers (GHSA-xrrx-v8ph-qf6h): the document
    /// element is a `<Response>`, no other element is named `Response`, and
    /// the `<Assertion>` is a direct child of the document element. Called
    /// with the local name of each element as it opens, before it is pushed.
    fn check_structure(&mut self, name: &str) {
        let depth = self.open_elements.len();
        let second_root = depth == 0 && std::mem::replace(&mut self.document_element_seen, true);
        let error = match name {
            _ if second_root => Some("the document has more than one top-level element"),
            "Response" if depth > 0 => Some("a Response element is nested inside the document"),
            _ if depth == 0 && name != "Response" => {
                Some("the document element is not a SAML Response")
            }
            "Assertion" if depth != 1 => {
                Some("the Assertion is not a direct child of the Response element")
            }
            _ => None,
        };
        if let Some(error) = error {
            if self.structure_error.is_none() {
                self.structure_error = Some(error.to_string());
            }
        }
    }

    /// Whether an element named `name` (opening, or just closed and popped)
    /// is the Response's own `<Status>/<{child}>`: the document element's
    /// `<Status>` child is its parent, so a second-level `StatusCode` or a
    /// `Status` anywhere else is not read.
    fn is_top_level_status_child(&self, name: &str, child: &str) -> bool {
        name == child && self.open_elements.len() == 2 && self.open_elements[1] == "Status"
    }

    /// Whether an opening `StatusCode` is the second-level one nested in
    /// the Response's own top-level `<Status>/<StatusCode>`.
    fn is_sub_status_code(&self, name: &str) -> bool {
        name == "StatusCode"
            && self.open_elements.len() == 3
            && self.open_elements[1] == "Status"
            && self.open_elements[2] == "StatusCode"
    }

    /// Whether an opening `SubjectConfirmation` is a child of the
    /// assertion's own `<Subject>` (Response/Assertion/Subject).
    fn is_subject_confirmation(&self, name: &str) -> bool {
        name == "SubjectConfirmation"
            && self.open_elements.len() == 3
            && self.open_elements[1] == "Assertion"
            && self.open_elements[2] == "Subject"
    }

    /// Whether an opening `SubjectConfirmationData` is the child of such a
    /// `<SubjectConfirmation>`.
    fn is_subject_confirmation_data(&self, name: &str) -> bool {
        name == "SubjectConfirmationData"
            && self.open_elements.len() == 4
            && self.open_elements[1] == "Assertion"
            && self.open_elements[2] == "Subject"
            && self.open_elements[3] == "SubjectConfirmation"
    }

    // -- Element-specific handlers --

    fn handle_response_start(&mut self, e: &quick_xml::events::BytesStart<'_>) {
        for (key, value) in self.attrs(e) {
            match key.as_str() {
                "ID" => self.response.id = value,
                "InResponseTo" => self.response.in_response_to = Some(value),
                "Destination" => self.response.destination = Some(value),
                _ => {}
            }
        }
    }

    /// A claim may be consumed only inside the signed `<Assertion>` subtree AND
    /// outside any `<ds:Signature>` subtree. The enveloped signature (a child of
    /// the assertion) is transform-removed before the digest, so its contents are
    /// unsigned even though `in_assertion` is still true there — this excludes an
    /// in-`<ds:Signature>` `<ds:Object>` claim-injection path.
    fn claims_active(&self) -> bool {
        self.in_assertion && self.in_signature_depth == 0
    }

    fn handle_subject_confirmation_start(&mut self, e: &quick_xml::events::BytesStart<'_>) {
        if self.claims_active() {
            self.subject_confirmation_method = self.attr(e, "Method");
        }
    }

    /// A bearer `<SubjectConfirmationData>` of the assertion's own subject:
    /// its `InResponseTo`, `Recipient`, `NotBefore` and `NotOnOrAfter` are
    /// checked in `SamlService::validate_bearer_confirmation`. Data under a
    /// confirmation of another method is not read.
    fn handle_subject_confirmation_data(&mut self, e: &quick_xml::events::BytesStart<'_>) {
        if !self.claims_active()
            || self.subject_confirmation_method.as_deref() != Some(BEARER_CONFIRMATION_METHOD)
        {
            return;
        }
        let mut confirmation = BearerConfirmation::default();
        for (key, value) in self.attrs(e) {
            match key.as_str() {
                "InResponseTo" => confirmation.in_response_to = Some(value),
                "Recipient" => confirmation.recipient = Some(value),
                "NotBefore" => confirmation.not_before = Some(value),
                "NotOnOrAfter" => confirmation.not_on_or_after = Some(value),
                _ => {}
            }
        }
        self.assertion.bearer_confirmations.push(confirmation);
    }

    fn handle_assertion_start(&mut self, e: &quick_xml::events::BytesStart<'_>) {
        self.in_assertion = true;
        self.assertion_count += 1;
        if let Some(id) = self.attr(e, "ID") {
            self.assertion.id = id;
        }
    }

    fn handle_status_code(&mut self, e: &quick_xml::events::BytesStart<'_>) {
        if let Some(value) = self.attr(e, "Value") {
            self.response.status_code = value;
        }
    }

    /// Diagnostics only: kept for the failure message, never decided on.
    fn handle_sub_status_code(&mut self, e: &quick_xml::events::BytesStart<'_>) {
        if self.response.status_detail.is_none() {
            self.response.status_detail = self.attr(e, "Value");
        }
    }

    fn handle_name_id_start(&mut self, e: &quick_xml::events::BytesStart<'_>) {
        if self.claims_active() {
            if let Some(format) = self.attr(e, "Format") {
                self.assertion.name_id_format = Some(format);
            }
        }
    }

    fn handle_conditions_start(&mut self, e: &quick_xml::events::BytesStart<'_>) {
        if self.claims_active() {
            for (key, value) in self.attrs(e) {
                match key.as_str() {
                    "NotBefore" => self.assertion.not_before = Some(value),
                    "NotOnOrAfter" => self.assertion.not_on_or_after = Some(value),
                    _ => {}
                }
            }
        }
    }

    fn handle_authn_statement(&mut self, e: &quick_xml::events::BytesStart<'_>) {
        if self.claims_active() {
            if let Some(session_index) = self.attr(e, "SessionIndex") {
                self.assertion.session_index = Some(session_index);
            }
        }
    }

    fn handle_attribute_start(&mut self, e: &quick_xml::events::BytesStart<'_>) {
        if self.claims_active() {
            if let Some(name) = self.attr(e, "Name") {
                self.current_attr_name = Some(name);
                self.current_attr_values.clear();
            }
        }
    }

    /// Called on `</Issuer>`, after the pop. Only the Response's own
    /// `<Issuer>` (a direct child of the document element) and the
    /// assertion's own `<Issuer>` (a direct child of the assertion) are read.
    fn handle_issuer_text(&mut self, text: String) {
        match self.open_elements.len() {
            1 => self.response.issuer = text,
            2 if self.in_assertion => self.assertion.issuer = text,
            _ => {}
        }
    }

    /// Consume the parser and return the finished `SamlResponse`.
    fn finish(self) -> SamlResponse {
        self.response
    }
}

/// SAML authentication service
pub struct SamlService {
    db: PgPool,
    config: SamlConfig,
    /// The stored SAML configuration this service serves. A Response is
    /// only accepted for a pending request started at this configuration;
    /// without one, no Response is accepted.
    provider_id: Option<Uuid>,
    #[allow(dead_code)]
    http_client: Client,
}

impl SamlService {
    /// Create a new SAML service
    pub fn new(db: PgPool, _app_config: Arc<Config>) -> Result<Self> {
        let config = SamlConfig::from_env()
            .ok_or_else(|| AppError::Config("SAML configuration not set".into()))?;

        Ok(Self {
            db,
            config,
            provider_id: None,
            http_client: crate::services::http_client::reloadable_default_client(),
        })
    }

    /// Create SAML service from database-stored config
    #[allow(clippy::too_many_arguments)]
    pub fn from_db_config(
        db: PgPool,
        provider_id: Uuid,
        entity_id: &str,
        sso_url: &str,
        _slo_url: Option<&str>,
        certificate: Option<&str>,
        sp_entity_id: &str,
        acs_url: &str,
        expected_acs: Option<&str>,
        _name_id_format: &str,
        attribute_mapping: &serde_json::Value,
        sign_requests: bool,
        require_signed_assertions: bool,
        admin_group: Option<&str>,
    ) -> Self {
        let attr = |key, default| -> String {
            attribute_mapping
                .get(key)
                .and_then(|v| v.as_str())
                .unwrap_or(default)
                .to_string()
        };
        let username_attr = attr("username", "NameID");
        let email_attr = attr("email", "email");
        let display_name_attr = attr("display_name", "displayName");
        let groups_attr = attr("groups", "groups");

        let config = SamlConfig {
            idp_metadata_url: None,
            idp_sso_url: sso_url.to_string(),
            idp_issuer: entity_id.to_string(),
            idp_certificate: certificate.map(String::from),
            sp_entity_id: sp_entity_id.to_string(),
            acs_url: acs_url.to_string(),
            sp_acs_url: expected_acs.map(String::from),
            username_attr,
            email_attr,
            display_name_attr,
            groups_attr,
            admin_group: admin_group.map(String::from),
            sign_requests,
            require_signed_assertions,
        };
        Self {
            db,
            config,
            provider_id: Some(provider_id),
            http_client: crate::services::http_client::reloadable_default_client(),
        }
    }

    /// Create SAML service from explicit config
    pub fn with_config(db: PgPool, config: SamlConfig) -> Self {
        Self {
            db,
            config,
            provider_id: None,
            http_client: crate::services::http_client::reloadable_default_client(),
        }
    }

    /// The same service, bound to the stored configuration `provider_id`.
    pub fn for_provider(mut self, provider_id: Uuid) -> Self {
        self.provider_id = Some(provider_id);
        self
    }

    /// Generate SAML AuthnRequest and return redirect URL
    pub fn create_authn_request(&self) -> Result<SamlAuthnRequest> {
        self.create_authn_request_with_id_prefix("_id")
    }

    /// [`Self::create_authn_request`] with the AuthnRequest id starting with
    /// `id_prefix` (an `xs:ID`, so it must start with a letter or `_`). A
    /// command-line login (#5486) uses `sso_binding::CLI_SAML_REQUEST_PREFIX`.
    pub fn create_authn_request_with_id_prefix(&self, id_prefix: &str) -> Result<SamlAuthnRequest> {
        let request_id = format!("{id_prefix}{}", Uuid::new_v4());
        let relay_state = Uuid::new_v4().to_string();
        let issue_instant = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();

        // Build AuthnRequest XML
        let authn_request = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<samlp:AuthnRequest
    xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
    ID="{request_id}"
    Version="2.0"
    IssueInstant="{issue_instant}"
    Destination="{destination}"
    AssertionConsumerServiceURL="{acs_url}"
    ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">
    <saml:Issuer>{sp_entity_id}</saml:Issuer>
    <samlp:NameIDPolicy
        Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
        AllowCreate="true"/>
</samlp:AuthnRequest>"#,
            request_id = request_id,
            issue_instant = issue_instant,
            destination = self.config.idp_sso_url,
            acs_url = self.config.acs_url,
            sp_entity_id = self.config.sp_entity_id,
        );

        // HTTP-Redirect binding (SAML 2.0 Bindings §3.4.4.1): DEFLATE, then
        // base64, then URL-encode. IdPs that enforce the DEFLATE step, such as
        // Entra ID (AADSTS750055), reject the bare XML (#4475).
        let encoded_request = base64_encode(&deflate_raw(authn_request.as_bytes())?);
        let url_encoded_request = urlencoding::encode(&encoded_request);
        let url_encoded_relay_state = urlencoding::encode(&relay_state);

        // Build redirect URL
        let redirect_url = format!(
            "{}?SAMLRequest={}&RelayState={}",
            self.config.idp_sso_url, url_encoded_request, url_encoded_relay_state
        );

        Ok(SamlAuthnRequest {
            redirect_url,
            request_id,
            relay_state,
        })
    }

    /// Process SAML Response and extract user information
    pub async fn authenticate(&self, saml_response_b64: &str) -> Result<SamlUserInfo> {
        self.authenticate_request(saml_response_b64)
            .await
            .map(|(user, _)| user)
    }

    /// [`Self::authenticate`], also returning the AuthnRequest id the response
    /// answered (its validated, now consumed `InResponseTo`), which the ACS
    /// binds the sign-in's exchange code to (#5486).
    pub async fn authenticate_request(
        &self,
        saml_response_b64: &str,
    ) -> Result<(SamlUserInfo, String)> {
        // Decode base64 response
        let decoded = base64_decode(saml_response_b64).map_err(|e| {
            AppError::Authentication(format!("Failed to decode SAML response: {}", e))
        })?;

        let xml_string = String::from_utf8(decoded).map_err(|e| {
            AppError::Authentication(format!("Invalid UTF-8 in SAML response: {}", e))
        })?;

        // Parse SAML response
        let response = self.parse_saml_response(&xml_string)?;

        // Validate response (including XML signature verification)
        self.validate_response(&response, &xml_string)?;

        // Enforce InResponseTo: AK only ever issues SP-initiated AuthnRequests,
        // each of which persisted its request_id as a single-use SSO session
        // (see `create_sso_session_with_state`). The response MUST carry a
        // matching `InResponseTo` and that session MUST still exist, not be
        // expired, and belong to this provider. It is consumed below by
        // `consume_sso_session_for_provider`, in the same transaction that
        // records the assertion, so the request is single use and an
        // unsolicited IdP-initiated assertion (no InResponseTo, or an unknown
        // one) is rejected.
        let request_id = response.in_response_to.as_deref().ok_or_else(|| {
            AppError::Authentication(
                "SAML response is missing InResponseTo; unsolicited (IdP-initiated) \
                 responses are not accepted"
                    .to_string(),
            )
        })?;
        let provider_id = self.provider_id.ok_or_else(|| {
            AppError::Authentication(
                "SAML response refused: no stored provider configuration to bind it to".into(),
            )
        })?;
        let assertion = response
            .assertion
            .ok_or_else(|| AppError::Authentication("No assertion in SAML response".into()))?;

        // The Response's `InResponseTo` is outside the signature when only
        // the assertion is signed, so the signed assertion must name the same
        // request itself (GHSA-rppm-2gv9-j7rr).
        let usable_until =
            self.validate_bearer_confirmation(&assertion, request_id, chrono::Utc::now())?;

        // Checked before anything is consumed, so a Response this provider
        // cannot use (an empty NameID) does not use up the request.
        let user_info = self.extract_user_info(&assertion)?;

        prune_consumed_assertions_best_effort(&self.db).await;

        // One transaction: the assertion is recorded as used (once, on every
        // replica) and the pending request, which must have been started at
        // this provider, is consumed. Either both happen or neither, and of
        // two concurrent submissions only one commits.
        let mut tx = self.db.begin().await.map_err(|e| {
            AppError::Internal(format!("Failed to start the SAML sign-in transaction: {e}"))
        })?;
        record_consumed_assertion(
            &mut tx,
            &self.config.idp_issuer,
            &assertion.id,
            usable_until,
        )
        .await?;
        crate::services::auth_config_service::AuthConfigService::consume_sso_session_for_provider(
            &mut *tx,
            request_id,
            "saml",
            provider_id,
        )
        .await
        .map_err(|e| match e {
            // No matching row, or an expired one: a 401. A database failure
            // passes through as itself.
            AppError::Authentication(_) => AppError::Authentication(
                "SAML response InResponseTo does not match a pending authentication request \
                 (unknown, already used, expired, or started at another provider)"
                    .to_string(),
            ),
            other => other,
        })?;
        tx.commit().await.map_err(|e| {
            AppError::Internal(format!(
                "Failed to commit the SAML sign-in transaction: {e}"
            ))
        })?;

        tracing::info!(
            name_id = %user_info.name_id,
            username = %user_info.username,
            "SAML authentication successful"
        );

        Ok((user_info, request_id.to_string()))
    }

    /// Parse SAML Response XML
    fn parse_saml_response(&self, xml: &str) -> Result<SamlResponse> {
        let mut reader = Reader::from_str(xml);
        // No trimming: whitespace next to a reference is part of the value,
        // and quick-xml would trim each fragment between references.
        reader.config_mut().trim_text(false);

        let mut parser = SamlResponseParser::new();
        let mut buf = Vec::new();

        loop {
            match reader.read_event_into(&mut buf) {
                Ok(Event::Start(ref e)) => parser.handle_start(e),
                Ok(Event::Empty(ref e)) => parser.handle_empty(e),
                Ok(Event::Text(ref e)) => parser.handle_text(e),
                Ok(Event::GeneralRef(ref e)) => parser.handle_general_ref(e),
                Ok(Event::CData(ref e)) => parser.handle_cdata(e),
                Ok(Event::End(ref e)) => parser.handle_end(e),
                // A DTD could declare entities or default attributes that the
                // signature verifier's parser applies and this one does not,
                // so the two would read different documents. SAML messages
                // carry none; refuse it before anything else is read.
                Ok(Event::DocType(_)) => {
                    return Err(AppError::Authentication(
                        "SAML response contains a DOCTYPE declaration, which is not accepted"
                            .to_string(),
                    ));
                }
                Ok(Event::Eof) => break,
                Err(e) => {
                    return Err(AppError::Authentication(format!(
                        "Failed to parse SAML response: {}",
                        e
                    )));
                }
                _ => {}
            }
            buf.clear();
        }

        if let Some(detail) = parser.invalid_reference {
            return Err(AppError::Authentication(format!(
                "SAML response uses an XML reference that is not accepted: {detail}"
            )));
        }

        // A Response-level signature covers the document element, so the
        // values the Response is judged on must come from that element and
        // the assertion consumed must sit directly inside it
        // (GHSA-xrrx-v8ph-qf6h).
        if let Some(detail) = parser.structure_error {
            return Err(AppError::Authentication(format!(
                "SAML response structure is not accepted: {detail}"
            )));
        }

        // Structural XML Signature Wrapping (XSW) defense: reject any Response
        // carrying more than one `<saml:Assertion>`. AK only ever consumes a
        // single assertion, and the parser is last-wins, so a second assertion
        // exists only to smuggle attacker-controlled claims (e.g. an admin
        // group) past a signature that covers a different, benign assertion.
        // Enforced at parse time, before any signature check runs.
        if parser.assertion_count > 1 {
            return Err(AppError::Authentication(format!(
                "SAML response contains {} assertions; only a single assertion is \
                 supported (multi-assertion responses are rejected to prevent XML \
                 signature wrapping)",
                parser.assertion_count
            )));
        }

        Ok(parser.finish())
    }

    /// Validate SAML response, including XML digital signature verification
    fn validate_response(&self, response: &SamlResponse, xml: &str) -> Result<()> {
        self.validate_response_claims(response)?;
        self.verify_response_signature(response, xml)
    }

    /// The checks on what the Response says (status, issuer, `Destination`,
    /// `Recipient`, audience, validity window). They mean nothing unless
    /// [`Self::verify_response_signature`] also passes.
    fn validate_response_claims(&self, response: &SamlResponse) -> Result<()> {
        // Check status code
        if !response.status_code.ends_with(":Success") {
            let message = response
                .status_message
                .clone()
                .unwrap_or_else(|| format!("SAML authentication failed: {}", response.status_code));
            // The IdP's sub-status, for diagnostics only.
            let message = match &response.status_detail {
                Some(detail) => format!("{message} ({detail})"),
                None => message,
            };
            return Err(AppError::Authentication(message));
        }

        // Validate issuer
        if response.issuer != self.config.idp_issuer {
            return Err(AppError::Authentication(format!(
                "Invalid issuer: expected {}, got {}",
                self.config.idp_issuer, response.issuer
            )));
        }

        // Bind the IdP-asserted delivery target (`Destination` on the
        // `<Response>`) to the SP's own ACS URL. Only enforced when the SP
        // has a trusted ACS URL to compare against (AK_EXTERNAL_URL set) AND
        // the IdP actually asserted a Destination — permissive IdPs that omit
        // it, and deployments without a trusted external URL, are unaffected.
        // This is defense-in-depth against response redirection: an assertion
        // minted for a different SP endpoint should not be replayed here.
        if let Some(expected_acs) = &self.config.sp_acs_url {
            if let Some(destination) = &response.destination {
                if !acs_urls_match(expected_acs, destination) {
                    return Err(AppError::Authentication(format!(
                        "SAML Response Destination does not match this SP's ACS URL: \
                         expected {expected_acs}, got {destination}"
                    )));
                }
            }
        }

        // Validate assertion if present. The bearer `<SubjectConfirmationData>`
        // (`InResponseTo`, `Recipient`, its own window) is checked in
        // `validate_bearer_confirmation`, against the request being completed.
        if let Some(assertion) = &response.assertion {
            // Check audience restriction
            if !assertion.audiences.is_empty() {
                let valid_audience = assertion
                    .audiences
                    .iter()
                    .any(|a| a == &self.config.sp_entity_id);
                if !valid_audience {
                    return Err(AppError::Authentication(
                        "SP entity ID not in audience restriction".into(),
                    ));
                }
            }

            // Check time validity. A value that is present but cannot be
            // read refuses the Response (GHSA-rppm-2gv9-j7rr).
            let now = chrono::Utc::now();

            if let Some(not_before) = &assertion.not_before {
                check_not_before(not_before, "Conditions NotBefore", now, CONDITIONS_REFUSAL)?;
            }

            if let Some(not_on_or_after) = &assertion.not_on_or_after {
                check_not_on_or_after(
                    not_on_or_after,
                    "Conditions NotOnOrAfter",
                    now,
                    CONDITIONS_REFUSAL,
                )?;
            }
        }

        Ok(())
    }

    /// Bind the consumed assertion to this sign-in (GHSA-rppm-2gv9-j7rr). A
    /// signed assertion is only accepted when one of its bearer
    /// `<SubjectConfirmationData>` elements (SAML 2.0 Web SSO profile,
    /// section 4.1.4.2), all inside the signature:
    ///   * has `InResponseTo` equal to `request_id`, the pending AuthnRequest
    ///     this Response is completing. A captured assertion cannot be
    ///     wrapped in a new Response for another request;
    ///   * has a `Recipient` that is this provider's ACS URL (see
    ///     [`Self::recipient_matches_acs`]);
    ///   * has a `NotOnOrAfter` that has not passed, and a `NotBefore`, if
    ///     any, that has.
    ///
    /// Returns when the assertion stops being usable: the earlier of that
    /// `NotOnOrAfter` and the `Conditions` one. The replay cache keeps the
    /// assertion id until then.
    fn validate_bearer_confirmation(
        &self,
        assertion: &SamlAssertion,
        request_id: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<chrono::DateTime<chrono::Utc>> {
        let mut first_error = None;
        for confirmation in &assertion.bearer_confirmations {
            match self.check_bearer_confirmation(confirmation, request_id, now) {
                Ok(confirmation_expiry) => {
                    let expiry = match &assertion.not_on_or_after {
                        Some(value) => confirmation_expiry
                            .min(parse_saml_time(value, "Conditions NotOnOrAfter")?),
                        None => confirmation_expiry,
                    };
                    return Ok(expiry);
                }
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        Err(first_error.unwrap_or_else(|| {
            AppError::Authentication(
                "SAML assertion has no bearer SubjectConfirmationData, so it cannot be bound \
                 to this sign-in"
                    .into(),
            )
        }))
    }

    /// One bearer confirmation, as described on
    /// [`Self::validate_bearer_confirmation`]. Returns its `NotOnOrAfter`.
    fn check_bearer_confirmation(
        &self,
        confirmation: &BearerConfirmation,
        request_id: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<chrono::DateTime<chrono::Utc>> {
        let refuse = |detail: String| {
            Err(AppError::Authentication(format!(
                "{BINDING_REFUSAL}{detail}"
            )))
        };
        match confirmation.in_response_to.as_deref() {
            Some(value) if value == request_id => {}
            Some(_) => return refuse("it answers a different authentication request".into()),
            None => return refuse("SubjectConfirmationData has no InResponseTo".into()),
        }
        match confirmation.recipient.as_deref() {
            Some(recipient) if self.recipient_matches_acs(recipient) => {}
            Some(recipient) => {
                return refuse(format!(
                    "Recipient {recipient} is not this provider's ACS URL ({})",
                    self.config
                        .sp_acs_url
                        .as_deref()
                        .unwrap_or(&self.config.acs_url)
                ))
            }
            None => return refuse("SubjectConfirmationData has no Recipient".into()),
        }
        let Some(not_on_or_after) = confirmation.not_on_or_after.as_deref() else {
            return refuse("SubjectConfirmationData has no NotOnOrAfter".into());
        };
        let expiry = check_not_on_or_after(
            not_on_or_after,
            "SubjectConfirmationData NotOnOrAfter",
            now,
            BINDING_REFUSAL,
        )?;
        if let Some(not_before) = confirmation.not_before.as_deref() {
            check_not_before(
                not_before,
                "SubjectConfirmationData NotBefore",
                now,
                BINDING_REFUSAL,
            )?;
        }
        Ok(expiry)
    }

    /// Whether a bearer `Recipient` is this provider's ACS URL. With a
    /// trusted absolute ACS URL (`AK_EXTERNAL_URL` set) the whole URL must
    /// match. Without one only the path can be checked: the host would have
    /// to come from the request's own headers, which whoever sends the
    /// Response controls, so it would prove nothing. The path still names
    /// this provider, so an assertion issued for another provider or another
    /// endpoint is refused.
    fn recipient_matches_acs(&self, recipient: &str) -> bool {
        match &self.config.sp_acs_url {
            Some(expected) => acs_urls_match(expected, recipient),
            None => acs_paths_match(&self.config.acs_url, recipient),
        }
    }

    /// Verify the XML digital signature with the configured IdP certificate.
    ///
    /// A Response is only accepted when a valid signature by the IdP key
    /// covers the assertion that will be consumed, either directly
    /// (assertion-level signing) or through the document element `<Response>`
    /// that contains it as a direct child (response-level signing). A
    /// signature over any other element, including a `<Response>` nested in
    /// the document, does not count (GHSA-xrrx-v8ph-qf6h). A Response with no signature, or no
    /// certificate to check it against, is always refused.
    /// `require_signed_assertions` does not relax this: both of its values
    /// get the same check (GHSA-f7q7-mc6v-49rg).
    fn verify_response_signature(&self, response: &SamlResponse, xml: &str) -> Result<()> {
        let idp_cert_pem = self
            .config
            .idp_certificate
            .as_deref()
            .filter(|pem| !pem.trim().is_empty())
            .ok_or_else(|| {
                AppError::Authentication(
                    "SAML response refused: no IdP certificate is configured to verify its \
                     signature"
                        .into(),
                )
            })?;

        let key =
            bergshamra::keys::loader::load_x509_cert_pem(idp_cert_pem.as_bytes()).map_err(|e| {
                AppError::Authentication(format!("Failed to parse IdP certificate: {}", e))
            })?;

        let mut keys_manager = bergshamra::KeysManager::new();
        keys_manager.add_key(key);

        let mut ctx = bergshamra::DsigContext::new(keys_manager);
        ctx.strict_verification = true;
        ctx.trusted_keys_only = true;

        match bergshamra::verify(&ctx, xml) {
            Ok(bergshamra::VerifyResult::Valid { references, .. }) => {
                // The signature is cryptographically valid, but that alone
                // does not say *which* element it covers. Build the set of
                // IDs whose digest was actually verified, keeping only
                // references that resolve to the document element or to an
                // `<Assertion>` directly inside it, and require the
                // assertion AK will consume to be among them (or the
                // document element, for Response-level signers). Without
                // this, an XSW attacker can present a valid signature over a
                // benign or nested element while the parser consumes a
                // different, unsigned assertion (GHSA-xrrx-v8ph-qf6h).
                let signed_ids = signed_ids_at_trusted_positions(xml, &references)?;

                let assertion_id = response
                    .assertion
                    .as_ref()
                    .map(|a| a.id.as_str())
                    .unwrap_or("");
                if !consumed_assertion_is_signed(assertion_id, &response.id, &signed_ids) {
                    return Err(AppError::Authentication(
                        "SAML signature does not cover the consumed assertion \
                         (possible XML signature wrapping)"
                            .into(),
                    ));
                }
                tracing::debug!(
                    "SAML response signature verified and bound to the consumed assertion"
                );
                Ok(())
            }
            Ok(bergshamra::VerifyResult::Invalid { reason }) => Err(AppError::Authentication(
                format!("SAML signature verification failed: {}", reason),
            )),
            Err(e) => Err(AppError::Authentication(format!(
                "SAML signature verification error: {}",
                e
            ))),
        }
    }

    /// Extract user information from assertion
    fn extract_user_info(&self, assertion: &SamlAssertion) -> Result<SamlUserInfo> {
        // The NameID is the account key: `get_or_create_user` stores it in
        // `users.external_id` and looks accounts up by it. An empty (or
        // missing, or whitespace-only — the parser trims text nodes) NameID
        // therefore is not "a user with no identifier", it is THE SAME
        // lookup key for every such assertion: the first login provisions a
        // row with `external_id = ''` and every later empty-NameID login —
        // any other person at the same IdP — silently resolves to that row
        // (#3204). Reject at the parse boundary, before any identity is
        // derived from the assertion.
        if assertion.name_id.trim().is_empty() {
            return Err(AppError::Authentication(
                "SAML assertion has an empty or missing NameID. The NameID is the \
                 federated account key, so an empty value cannot identify a user; \
                 configure the IdP to release a stable NameID (persistent or \
                 emailAddress format)"
                    .into(),
            ));
        }

        // A transient-format NameID is, per SAML 2.0 Core §8.3.8, "an
        // identifier with transient semantics and SHOULD be treated as an
        // opaque and temporary value by the relying party". A temporary
        // per-session value cannot key the durable `users.external_id` row:
        // at best every login provisions a fresh orphan account, and reuse of
        // a handle across its validity windows resolves to whichever user
        // happened to log in under it first. Reject it with a configuration
        // error instead of provisioning garbage. Absent/unspecified formats
        // stay accepted: §8.3.1 leaves their interpretation "to individual
        // implementations", and AK's own AuthnRequest NameIDPolicy requests
        // the unspecified format.
        if assertion.name_id_format.as_deref() == Some(TRANSIENT_NAME_ID_FORMAT) {
            return Err(AppError::Authentication(
                "SAML assertion NameID uses the transient format \
                 (urn:oasis:names:tc:SAML:2.0:nameid-format:transient), which is a \
                 temporary per-session value (SAML 2.0 Core §8.3.8) and cannot be \
                 used as a stable account identifier; configure the IdP to release \
                 a persistent or emailAddress NameID"
                    .into(),
            ));
        }

        // Get username from configured attribute or NameID
        let username = if self.config.username_attr == "NameID" {
            assertion.name_id.clone()
        } else {
            assertion
                .attributes
                .get(&self.config.username_attr)
                .and_then(|v| v.first())
                .cloned()
                .unwrap_or_else(|| assertion.name_id.clone())
        };

        // Get email.
        //
        // When the IdP asserts no email attribute we must still store
        // something: `users.email` is `VARCHAR(255) UNIQUE NOT NULL`
        // (`migrations/001_users.sql:8`). The placeholder used to be
        // `{username}@unknown`, which was wrong twice over (#3167):
        //
        //  * It keyed on `username` — the value read off the assertion
        //    *before* `get_or_create_user` runs it through
        //    `generate_unique_username`. Two NameIDs whose username attribute
        //    matched were stored as `alice` and `alice_1`, but both derived
        //    `alice@unknown`, so the second provisioning died on
        //    `users_email_key`. `username` is also attacker-influenced at any
        //    IdP that lets a user set the attribute it is read from, which
        //    makes a username-keyed placeholder targetable rather than merely
        //    unlucky.
        //  * `unknown` is a resolvable TLD, so the address could collide with
        //    a real mailbox.
        //
        // Key on the NameID instead. It is the SAML subject, and it is already
        // what `get_or_create_user` stores in `users.external_id` and looks
        // the account up by — so the synthetic address is unique and stable in
        // exactly the same cases the account row itself is, and no more.
        let email = resolve_federated_email(
            assertion
                .attributes
                .get(&self.config.email_attr)
                .and_then(|v| v.first())
                .map(String::as_str),
            &assertion.name_id,
            SAML_NO_EMAIL_DOMAIN,
        );

        // Get display name
        let display_name = assertion
            .attributes
            .get(&self.config.display_name_attr)
            .and_then(|v| v.first())
            .cloned();

        // Get groups
        let groups = assertion
            .attributes
            .get(&self.config.groups_attr)
            .cloned()
            .unwrap_or_default();

        Ok(SamlUserInfo {
            name_id: assertion.name_id.clone(),
            name_id_format: assertion.name_id_format.clone(),
            session_index: assertion.session_index.clone(),
            username,
            email,
            display_name,
            groups,
            attributes: assertion.attributes.clone(),
        })
    }

    /// Get or create a user from SAML information
    pub async fn get_or_create_user(&self, saml_user: &SamlUserInfo) -> Result<User> {
        // Defense in depth for #3204: `extract_user_info` already rejects an
        // empty NameID at the parse boundary, but this method is `pub` and is
        // the layer where the collapse would actually happen — an empty
        // `external_id` matches (or provisions) the SAME row for every caller,
        // merging distinct federated identities into one account. Never let an
        // empty key reach the lookup.
        if saml_user.name_id.trim().is_empty() {
            return Err(AppError::Authentication(
                "refusing to resolve a SAML user with an empty NameID: the NameID \
                 is the account key (users.external_id), and an empty key would \
                 collapse distinct federated identities into a single account"
                    .into(),
            ));
        }

        // Check if user already exists by external_id (NameID)
        let existing_user = sqlx::query_as!(
            User,
            r#"
            SELECT
                id, username, email, password_hash, display_name,
                auth_provider as "auth_provider: AuthProvider",
                external_id, is_admin, is_active, is_service_account, must_change_password,
                totp_secret, totp_enabled, totp_backup_codes, totp_verified_at,
                failed_login_attempts, locked_until, last_failed_login_at,
                password_changed_at, last_login_at, created_at, updated_at
            FROM users
            WHERE external_id = $1 AND auth_provider = 'saml'
            "#,
            saml_user.name_id
        )
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        if let Some(mut user) = existing_user {
            // Update user info from SAML
            let is_admin = self.is_admin_from_groups(&saml_user.groups);

            sqlx::query!(
                r#"
                UPDATE users
                SET email = $1, display_name = $2, is_admin = $3,
                    last_login_at = NOW(), updated_at = NOW()
                WHERE id = $4
                  AND (
                    email IS DISTINCT FROM $1
                    OR display_name IS DISTINCT FROM $2
                    OR is_admin IS DISTINCT FROM $3
                    OR last_login_at IS NULL
                    OR last_login_at < NOW() - INTERVAL '5 minutes'
                  )
                "#,
                saml_user.email,
                saml_user.display_name,
                is_admin,
                user.id
            )
            .execute(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

            user.email = saml_user.email.clone();
            user.display_name = saml_user.display_name.clone();
            user.is_admin = is_admin;

            return Ok(user);
        }

        // Create new user from SAML
        let user_id = Uuid::new_v4();
        let is_admin = self.is_admin_from_groups(&saml_user.groups);

        // Generate unique username if conflict exists
        let username = self.generate_unique_username(&saml_user.username).await?;

        let user = sqlx::query_as!(
            User,
            r#"
            INSERT INTO users (id, username, email, display_name, auth_provider, external_id, is_admin, is_active, is_service_account)
            VALUES ($1, $2, $3, $4, 'saml', $5, $6, true, false)
            RETURNING
                id, username, email, password_hash, display_name,
                auth_provider as "auth_provider: AuthProvider",
                external_id, is_admin, is_active, is_service_account, must_change_password,
                totp_secret, totp_enabled, totp_backup_codes, totp_verified_at,
                failed_login_attempts, locked_until, last_failed_login_at,
                password_changed_at, last_login_at, created_at, updated_at
            "#,
            user_id,
            username,
            saml_user.email,
            saml_user.display_name,
            saml_user.name_id,
            is_admin
        )
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        tracing::info!(
            user_id = %user.id,
            username = %user.username,
            name_id = %saml_user.name_id,
            "Created new user from SAML"
        );

        Ok(user)
    }

    /// Generate unique username if conflict exists
    async fn generate_unique_username(&self, base_username: &str) -> Result<String> {
        let mut username = base_username.to_string();
        let mut suffix = 1;

        loop {
            let exists = sqlx::query_scalar!(
                "SELECT EXISTS(SELECT 1 FROM users WHERE username = $1)",
                username
            )
            .fetch_one(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
            .unwrap_or(false);

            if !exists {
                return Ok(username);
            }

            username = format!("{}_{}", base_username, suffix);
            suffix += 1;

            if suffix > 100 {
                return Err(AppError::Internal(
                    "Failed to generate unique username".into(),
                ));
            }
        }
    }

    /// Check if user is admin based on group memberships
    fn is_admin_from_groups(&self, groups: &[String]) -> bool {
        if let Some(admin_group) = &self.config.admin_group {
            groups
                .iter()
                .any(|g| g.to_lowercase() == admin_group.to_lowercase())
        } else {
            false
        }
    }

    /// Extract group memberships for role mapping
    pub fn extract_groups(&self, saml_user: &SamlUserInfo) -> Vec<String> {
        saml_user.groups.clone()
    }

    /// Map SAML groups to application roles
    pub fn map_groups_to_roles(&self, groups: &[String]) -> Vec<String> {
        let mut roles = vec!["user".to_string()];

        if self.is_admin_from_groups(groups) {
            roles.push("admin".to_string());
        }

        // Additional role mappings from environment
        // SAML_GROUP_ROLE_MAP=Developers:developer;Admins:admin
        if let Ok(mappings) = std::env::var("SAML_GROUP_ROLE_MAP") {
            for mapping in mappings.split(';') {
                if let Some((group, role)) = mapping.split_once(':') {
                    if groups
                        .iter()
                        .any(|g| g.to_lowercase() == group.to_lowercase())
                    {
                        roles.push(role.to_string());
                    }
                }
            }
        }

        roles.sort();
        roles.dedup();
        roles
    }

    /// Check if SAML is configured
    pub fn is_configured(&self) -> bool {
        !self.config.idp_sso_url.is_empty() && !self.config.idp_issuer.is_empty()
    }

    /// Get the IdP SSO URL
    pub fn idp_sso_url(&self) -> &str {
        &self.config.idp_sso_url
    }

    /// Get the SP entity ID
    pub fn sp_entity_id(&self) -> &str {
        &self.config.sp_entity_id
    }

    /// Get the ACS URL
    pub fn acs_url(&self) -> &str {
        &self.config.acs_url
    }
}

/// Raw DEFLATE (RFC 1951, no zlib or gzip header), the encoding the SAML
/// HTTP-Redirect binding requires for `SAMLRequest`.
fn deflate_raw(input: &[u8]) -> Result<Vec<u8>> {
    use std::io::Write;

    let to_error =
        |e: std::io::Error| AppError::Internal(format!("Failed to DEFLATE SAML message: {e}"));
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(input).map_err(to_error)?;
    encoder.finish().map_err(to_error)
}

/// Base64 encode bytes
fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let mut output = String::new();
    let mut buffer: u32 = 0;
    let mut bits_collected = 0;

    for &byte in input {
        buffer = (buffer << 8) | (byte as u32);
        bits_collected += 8;

        while bits_collected >= 6 {
            bits_collected -= 6;
            let index = ((buffer >> bits_collected) & 0x3F) as usize;
            output.push(ALPHABET[index] as char);
        }
    }

    if bits_collected > 0 {
        buffer <<= 6 - bits_collected;
        let index = (buffer & 0x3F) as usize;
        output.push(ALPHABET[index] as char);
    }

    // Add padding
    while !output.len().is_multiple_of(4) {
        output.push('=');
    }

    output
}

/// Base64 decode string
fn base64_decode(input: &str) -> std::result::Result<Vec<u8>, String> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let mut output = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits_collected = 0;

    for byte in input.bytes() {
        if byte == b'=' {
            break;
        }

        // Skip whitespace
        if byte.is_ascii_whitespace() {
            continue;
        }

        let value = ALPHABET
            .iter()
            .position(|&c| c == byte)
            .ok_or_else(|| format!("Invalid base64 character: {}", byte as char))?;

        buffer = (buffer << 6) | (value as u32);
        bits_collected += 6;

        if bits_collected >= 8 {
            bits_collected -= 8;
            output.push(((buffer >> bits_collected) & 0xFF) as u8);
        }
    }

    Ok(output)
}

/// URL encoding for SAML request
mod urlencoding {
    pub fn encode(input: &str) -> String {
        let mut result = String::new();
        for byte in input.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    result.push(byte as char);
                }
                _ => {
                    result.push_str(&format!("%{:02X}", byte));
                }
            }
        }
        result
    }
}

/// Run-time test IdP keys and XML-DSig signing for SAML tests here and in
/// the SSO handler tests (GHSA-f7q7-mc6v-49rg, GHSA-xrrx-v8ph-qf6h).
#[cfg(test)]
pub(crate) mod test_signing {
    /// A test IdP: a P-256 signing key (PKCS#8 PEM) and its self-signed
    /// certificate PEM. Generated at run time so no key is checked in.
    pub(crate) struct TestIdp {
        pub(crate) cert_pem: String,
        pub(crate) key_pem: String,
    }

    pub(crate) fn generate_test_idp(common_name: &str) -> TestIdp {
        let key = rcgen::KeyPair::generate().expect("generate IdP key");
        let mut params = rcgen::CertificateParams::new(vec!["idp.example.com".to_string()])
            .expect("certificate params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, common_name);
        let cert = params.self_signed(&key).expect("self-sign IdP certificate");
        TestIdp {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        }
    }

    /// The IdP whose certificate the signed-response tests configure.
    pub(crate) fn test_idp() -> &'static TestIdp {
        static IDP: std::sync::OnceLock<TestIdp> = std::sync::OnceLock::new();
        IDP.get_or_init(|| generate_test_idp("saml unit test IdP"))
    }

    /// An enveloped XML-DSig template over the element with `ID=reference_id`.
    pub(crate) fn signature_template(reference_id: &str) -> String {
        format!(
            r##"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/><ds:Reference URI="#{reference_id}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue></ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue></ds:SignatureValue></ds:Signature>"##
        )
    }

    pub(crate) fn sign_with_key(key_pem: &str, template_xml: &str) -> String {
        let key = bergshamra::keys::loader::load_ec_p256_private_pem(key_pem.as_bytes())
            .expect("load signing key");
        let mut keys_manager = bergshamra::KeysManager::new();
        keys_manager.add_key(key);
        let ctx = bergshamra::DsigContext::new(keys_manager);
        bergshamra::sign(&ctx, template_xml).expect("sign SAML document")
    }
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::test_signing::*;
    use super::*;

    // =======================================================================
    // base64_encode tests
    // =======================================================================

    #[test]
    fn test_base64_encode() {
        assert_eq!(base64_encode(b"Hello"), "SGVsbG8=");
        assert_eq!(base64_encode(b"Hello World"), "SGVsbG8gV29ybGQ=");
    }

    #[test]
    fn test_base64_encode_empty() {
        assert_eq!(base64_encode(b""), "");
    }

    #[test]
    fn test_base64_encode_single_byte() {
        assert_eq!(base64_encode(b"a"), "YQ==");
    }

    #[test]
    fn test_base64_encode_two_bytes() {
        assert_eq!(base64_encode(b"ab"), "YWI=");
    }

    #[test]
    fn test_base64_encode_three_bytes() {
        // Three bytes => no padding needed
        assert_eq!(base64_encode(b"abc"), "YWJj");
    }

    #[test]
    fn test_base64_encode_padding_alignment() {
        // 4 bytes => 1 byte padding remainder
        assert_eq!(base64_encode(b"abcd"), "YWJjZA==");
        // 5 bytes
        assert_eq!(base64_encode(b"abcde"), "YWJjZGU=");
        // 6 bytes => no padding
        assert_eq!(base64_encode(b"abcdef"), "YWJjZGVm");
    }

    #[test]
    fn test_base64_encode_binary_data() {
        let data: Vec<u8> = (0..=255).collect();
        let encoded = base64_encode(&data);
        // Should not panic, and should produce valid base64
        assert!(!encoded.is_empty());
        assert_eq!(encoded.len() % 4, 0); // Base64 output length is multiple of 4
    }

    #[test]
    fn test_base64_encode_xml_content() {
        // Typical SAML usage: encoding XML
        let xml = r#"<?xml version="1.0"?><samlp:AuthnRequest/>"#;
        let encoded = base64_encode(xml.as_bytes());
        assert!(!encoded.is_empty());
        // Verify round-trip
        let decoded = base64_decode(&encoded).unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), xml);
    }

    // =======================================================================
    // base64_decode tests
    // =======================================================================

    #[test]
    fn test_base64_decode() {
        let decoded = base64_decode("SGVsbG8=").unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "Hello");

        let decoded = base64_decode("SGVsbG8gV29ybGQ=").unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "Hello World");
    }

    #[test]
    fn test_base64_decode_empty() {
        let decoded = base64_decode("").unwrap();
        assert!(decoded.is_empty());
    }

    #[test]
    fn test_base64_decode_no_padding() {
        let decoded = base64_decode("YWJj").unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "abc");
    }

    #[test]
    fn test_base64_decode_single_padding() {
        let decoded = base64_decode("YWJjZGU=").unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "abcde");
    }

    #[test]
    fn test_base64_decode_double_padding() {
        let decoded = base64_decode("YQ==").unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "a");
    }

    #[test]
    fn test_base64_decode_ignores_whitespace() {
        let decoded = base64_decode("SGVs\nbG8=").unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "Hello");

        let decoded = base64_decode("SGVs bG8=").unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "Hello");

        let decoded = base64_decode("SGVs\r\nbG8=").unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "Hello");
    }

    #[test]
    fn test_base64_decode_invalid_character() {
        let result = base64_decode("SGVs!G8=");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Invalid base64 character"));
    }

    #[test]
    fn test_base64_roundtrip() {
        let test_strings = vec![
            "",
            "a",
            "ab",
            "abc",
            "test string with spaces",
            "special chars: <>&\"'",
            "unicode: hello world",
        ];

        for s in test_strings {
            let encoded = base64_encode(s.as_bytes());
            let decoded = base64_decode(&encoded).unwrap();
            assert_eq!(
                String::from_utf8(decoded).unwrap(),
                s,
                "Round-trip failed for: {:?}",
                s
            );
        }
    }

    // =======================================================================
    // urlencoding tests
    // =======================================================================

    #[test]
    fn test_urlencoding() {
        assert_eq!(urlencoding::encode("hello"), "hello");
        assert_eq!(urlencoding::encode("hello world"), "hello%20world");
        assert_eq!(urlencoding::encode("a+b=c"), "a%2Bb%3Dc");
    }

    #[test]
    fn test_urlencoding_empty() {
        assert_eq!(urlencoding::encode(""), "");
    }

    #[test]
    fn test_urlencoding_unreserved_chars_preserved() {
        // RFC 3986 unreserved characters: A-Z, a-z, 0-9, -, _, ., ~
        assert_eq!(
            urlencoding::encode(
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~"
            ),
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~"
        );
    }

    #[test]
    fn test_urlencoding_special_chars() {
        assert_eq!(urlencoding::encode("/"), "%2F");
        assert_eq!(urlencoding::encode("?"), "%3F");
        assert_eq!(urlencoding::encode("&"), "%26");
        assert_eq!(urlencoding::encode("="), "%3D");
        assert_eq!(urlencoding::encode("#"), "%23");
        assert_eq!(urlencoding::encode("@"), "%40");
    }

    #[test]
    fn test_urlencoding_base64_output() {
        // Typical SAML usage: URL-encoding a base64 string
        let b64 = "SGVsbG8gV29ybGQ=";
        let encoded = urlencoding::encode(b64);
        // + should be encoded, = should be encoded
        assert!(encoded.contains("%3D")); // = is encoded
                                          // Letters and numbers should be preserved
        assert!(encoded.contains("SGVsbG8"));
    }

    #[test]
    fn test_urlencoding_percent_encoding_format() {
        // Verify uppercase hex output
        let encoded = urlencoding::encode(" ");
        assert_eq!(encoded, "%20");

        let encoded = urlencoding::encode("\n");
        assert_eq!(encoded, "%0A");
    }

    // =======================================================================
    // SamlConfig tests
    // =======================================================================

    #[test]
    fn test_saml_config_defaults() {
        // Set minimal env vars for test
        // SAFETY: Test-only, single-threaded access to env vars
        unsafe {
            std::env::set_var("SAML_IDP_SSO_URL", "https://idp.example.com/sso");
            std::env::set_var("SAML_IDP_ISSUER", "https://idp.example.com");
        }

        let config = SamlConfig::from_env();
        assert!(config.is_some());
        let config = config.unwrap();
        assert_eq!(config.idp_sso_url, "https://idp.example.com/sso");
        assert_eq!(config.sp_entity_id, "artifact-keeper");
        assert_eq!(config.username_attr, "NameID");
        assert_eq!(config.email_attr, "email");
        assert_eq!(config.display_name_attr, "displayName");
        assert_eq!(config.groups_attr, "groups");
        assert!(!config.sign_requests);
        assert!(config.require_signed_assertions);
        assert!(config.admin_group.is_none());

        // Clean up
        unsafe {
            std::env::remove_var("SAML_IDP_SSO_URL");
            std::env::remove_var("SAML_IDP_ISSUER");
        }
    }

    #[tokio::test]
    async fn test_saml_config_returns_none_without_required_vars() {
        // Ensure neither var is set
        // SAFETY: Test-only, single-threaded access to env vars
        unsafe {
            std::env::remove_var("SAML_IDP_SSO_URL");
            std::env::remove_var("SAML_IDP_ISSUER");
        }

        let config = SamlConfig::from_env();
        assert!(config.is_none());
    }

    // =======================================================================
    // SAML response XML parsing tests
    // =======================================================================

    fn make_test_saml_config() -> SamlConfig {
        SamlConfig {
            idp_metadata_url: None,
            idp_sso_url: "https://idp.example.com/sso".to_string(),
            idp_issuer: "https://idp.example.com".to_string(),
            idp_certificate: None,
            sp_entity_id: "artifact-keeper".to_string(),
            acs_url: "http://localhost:8080/auth/saml/acs".to_string(),
            sp_acs_url: None,
            username_attr: "NameID".to_string(),
            email_attr: "email".to_string(),
            display_name_attr: "displayName".to_string(),
            groups_attr: "groups".to_string(),
            admin_group: Some("Admins".to_string()),
            sign_requests: false,
            require_signed_assertions: false,
        }
    }

    fn make_test_saml_service() -> SamlService {
        let config = make_test_saml_config();
        SamlService::with_config(
            PgPool::connect_lazy("postgres://invalid:invalid@localhost/invalid").unwrap(),
            config,
        )
    }

    fn sample_saml_response_xml() -> String {
        r#"<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                ID="_response123"
                InResponseTo="_request456"
                Version="2.0">
    <saml:Issuer>https://idp.example.com</saml:Issuer>
    <samlp:Status>
        <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
    </samlp:Status>
    <saml:Assertion ID="_assertion789" Version="2.0">
        <saml:Issuer>https://idp.example.com</saml:Issuer>
        <saml:Subject>
            <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">john.doe@example.com</saml:NameID>
        </saml:Subject>
        <saml:Conditions NotBefore="2020-01-01T00:00:00Z" NotOnOrAfter="2099-12-31T23:59:59Z">
            <saml:AudienceRestriction>
                <saml:Audience>artifact-keeper</saml:Audience>
            </saml:AudienceRestriction>
        </saml:Conditions>
        <saml:AuthnStatement SessionIndex="session_abc123"/>
        <saml:AttributeStatement>
            <saml:Attribute Name="email">
                <saml:AttributeValue>john.doe@example.com</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="displayName">
                <saml:AttributeValue>John Doe</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="groups">
                <saml:AttributeValue>Developers</saml:AttributeValue>
                <saml:AttributeValue>Admins</saml:AttributeValue>
            </saml:Attribute>
        </saml:AttributeStatement>
    </saml:Assertion>
</samlp:Response>"#
            .to_string()
    }

    #[tokio::test]
    async fn test_parse_saml_response_basic() {
        let service = make_test_saml_service();
        let xml = sample_saml_response_xml();

        let response = service.parse_saml_response(&xml).unwrap();

        assert_eq!(response.id, "_response123");
        assert_eq!(response.in_response_to, Some("_request456".to_string()));
        assert_eq!(response.issuer, "https://idp.example.com");
        assert!(response.status_code.ends_with(":Success"));
    }

    /// Regression guard for RUSTSEC-2026-0194: quick-xml 0.39's start-tag
    /// duplicate-attribute check compared every attribute against all previous
    /// ones (O(N^2)), so a SAML `<Response>` carrying thousands of attributes
    /// could pin a CPU core (HIGH DoS). quick-xml >= 0.41 makes this check
    /// linear. Each attribute below has a unique name so the full duplicate
    /// scan runs (unique names never short-circuit on a duplicate error),
    /// exercising exactly the quadratic path. We assert the parse completes
    /// well within a generous bound rather than hanging; on the fixed parser
    /// it returns near-instantly.
    #[tokio::test]
    async fn test_parse_saml_response_many_attributes_is_bounded() {
        use std::time::{Duration, Instant};

        let service = make_test_saml_service();

        let attrs = (0..8000)
            .map(|i| format!("a{i}=\"x\""))
            .collect::<Vec<_>>()
            .join(" ");
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                ID="_response123" {attrs}>
    <saml:Issuer>https://idp.example.com</saml:Issuer>
</samlp:Response>"#
        );

        let start = Instant::now();
        // We only care that parsing terminates promptly; the concrete result is
        // covered by the other parser tests.
        let _ = service.parse_saml_response(&xml);
        let elapsed = start.elapsed();

        assert!(
            elapsed < Duration::from_secs(5),
            "parse_saml_response took {elapsed:?} for an attribute-heavy SAML \
             response; the O(N^2) quick-xml duplicate-attribute DoS \
             (RUSTSEC-2026-0194) may have regressed"
        );
    }

    #[tokio::test]
    async fn test_parse_saml_response_assertion_fields() {
        let service = make_test_saml_service();
        let xml = sample_saml_response_xml();

        let response = service.parse_saml_response(&xml).unwrap();
        let assertion = response.assertion.as_ref().unwrap();

        assert_eq!(assertion.id, "_assertion789");
        assert_eq!(assertion.issuer, "https://idp.example.com");
        assert_eq!(assertion.name_id, "john.doe@example.com");
        assert_eq!(
            assertion.name_id_format.as_deref(),
            Some("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")
        );
        // Self-closing AuthnStatement elements are now correctly handled in Event::Empty
        assert_eq!(assertion.session_index, Some("session_abc123".to_string()));
    }

    #[tokio::test]
    async fn test_parse_saml_response_conditions() {
        let service = make_test_saml_service();
        let xml = sample_saml_response_xml();

        let response = service.parse_saml_response(&xml).unwrap();
        let assertion = response.assertion.as_ref().unwrap();

        assert_eq!(
            assertion.not_before.as_deref(),
            Some("2020-01-01T00:00:00Z")
        );
        assert_eq!(
            assertion.not_on_or_after.as_deref(),
            Some("2099-12-31T23:59:59Z")
        );
        assert_eq!(assertion.audiences, vec!["artifact-keeper"]);
    }

    #[tokio::test]
    async fn test_parse_saml_response_attributes() {
        let service = make_test_saml_service();
        let xml = sample_saml_response_xml();

        let response = service.parse_saml_response(&xml).unwrap();
        let assertion = response.assertion.as_ref().unwrap();

        assert_eq!(
            assertion.attributes.get("email"),
            Some(&vec!["john.doe@example.com".to_string()])
        );
        assert_eq!(
            assertion.attributes.get("displayName"),
            Some(&vec!["John Doe".to_string()])
        );

        let groups = assertion.attributes.get("groups").unwrap();
        assert_eq!(groups.len(), 2);
        assert!(groups.contains(&"Developers".to_string()));
        assert!(groups.contains(&"Admins".to_string()));
    }

    #[tokio::test]
    async fn test_parse_saml_response_no_assertion() {
        let service = make_test_saml_service();
        let xml = r#"<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                ID="_resp1" Version="2.0">
    <saml:Issuer>https://idp.example.com</saml:Issuer>
    <samlp:Status>
        <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Requester"/>
        <samlp:StatusMessage>Authentication failed</samlp:StatusMessage>
    </samlp:Status>
</samlp:Response>"#;

        let response = service.parse_saml_response(xml).unwrap();
        assert!(response.assertion.is_none());
        assert!(response.status_code.ends_with(":Requester"));
        assert_eq!(
            response.status_message.as_deref(),
            Some("Authentication failed")
        );
    }

    #[tokio::test]
    async fn test_parse_saml_response_empty_status_code() {
        let service = make_test_saml_service();
        let xml = r#"<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                ID="_resp1" Version="2.0">
    <saml:Issuer>https://idp.example.com</saml:Issuer>
    <samlp:Status>
        <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
    </samlp:Status>
</samlp:Response>"#;

        let response = service.parse_saml_response(xml).unwrap();
        assert_eq!(response.id, "_resp1");
        assert!(response.status_code.contains("Success"));
    }

    // =======================================================================
    // XML Signature Wrapping (XSW) structural defense (#2449)
    // =======================================================================

    /// A `<Response>` carrying a single `<Assertion>` parses successfully and
    /// that assertion is the one consumed.
    #[tokio::test]
    async fn test_parse_saml_response_single_assertion_ok() {
        let service = make_test_saml_service();
        let xml = sample_saml_response_xml();

        let response = service.parse_saml_response(&xml).unwrap();
        let assertion = response.assertion.expect("single assertion consumed");
        assert_eq!(assertion.id, "_assertion789");
    }

    /// A `<Response>` carrying more than one `<Assertion>` is rejected at parse
    /// time (the XSW precondition: a second, unsigned assertion smuggled in to
    /// be consumed in place of the signed one). AK only ever consumes a single
    /// assertion, so this is safe and unconditional.
    #[tokio::test]
    async fn test_parse_saml_response_rejects_multiple_assertions() {
        let service = make_test_saml_service();
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                ID="_resp_multi" Version="2.0">
    <saml:Issuer>https://idp.example.com</saml:Issuer>
    <samlp:Status>
        <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
    </samlp:Status>
    <saml:Assertion ID="_signed_benign" Version="2.0">
        <saml:Issuer>https://idp.example.com</saml:Issuer>
        <saml:Subject>
            <saml:NameID>benign@example.com</saml:NameID>
        </saml:Subject>
        <saml:AttributeStatement>
            <saml:Attribute Name="groups">
                <saml:AttributeValue>Developers</saml:AttributeValue>
            </saml:Attribute>
        </saml:AttributeStatement>
    </saml:Assertion>
    <saml:Assertion ID="_unsigned_evil" Version="2.0">
        <saml:Issuer>https://idp.example.com</saml:Issuer>
        <saml:Subject>
            <saml:NameID>attacker@example.com</saml:NameID>
        </saml:Subject>
        <saml:AttributeStatement>
            <saml:Attribute Name="groups">
                <saml:AttributeValue>ak-admins</saml:AttributeValue>
            </saml:Attribute>
        </saml:AttributeStatement>
    </saml:Assertion>
</samlp:Response>"#;

        let result = service.parse_saml_response(xml);
        assert!(
            result.is_err(),
            "a multi-assertion response must be rejected at parse time"
        );
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("single assertion") || err.contains("2 assertions"),
            "rejection must name the multi-assertion cause, got: {err}"
        );
    }

    /// A duplicate-ID variant (two assertions sharing the signed ID) is also a
    /// multi-assertion response, so it is rejected by the same structural check
    /// (defense-in-depth ahead of bergshamra's own duplicate-ID rejection).
    #[tokio::test]
    async fn test_parse_saml_response_rejects_duplicate_id_assertions() {
        let service = make_test_saml_service();
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                ID="_resp_dup" Version="2.0">
    <saml:Issuer>https://idp.example.com</saml:Issuer>
    <samlp:Status>
        <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
    </samlp:Status>
    <saml:Assertion ID="_shared" Version="2.0">
        <saml:Issuer>https://idp.example.com</saml:Issuer>
        <saml:Subject><saml:NameID>benign@example.com</saml:NameID></saml:Subject>
    </saml:Assertion>
    <saml:Assertion ID="_shared" Version="2.0">
        <saml:Issuer>https://idp.example.com</saml:Issuer>
        <saml:Subject><saml:NameID>attacker@example.com</saml:NameID></saml:Subject>
    </saml:Assertion>
</samlp:Response>"#;

        assert!(
            service.parse_saml_response(xml).is_err(),
            "a duplicate-ID (two-assertion) response must be rejected at parse time"
        );
    }

    /// The pure signature-binding helper: the consumed assertion is accepted
    /// only when its ID (assertion-level signing) or the Response ID
    /// (Response-level signing) is in the verified set.
    #[test]
    fn test_consumed_assertion_is_signed_assertion_level() {
        let signed: HashSet<String> = ["_assertion789".to_string()].into_iter().collect();
        assert!(consumed_assertion_is_signed(
            "_assertion789",
            "_resp1",
            &signed
        ));
    }

    #[test]
    fn test_consumed_assertion_is_signed_response_level() {
        // ADFS / Azure AD sign the enclosing <Response>, not the assertion.
        let signed: HashSet<String> = ["_resp1".to_string()].into_iter().collect();
        assert!(consumed_assertion_is_signed(
            "_assertion789",
            "_resp1",
            &signed
        ));
    }

    #[test]
    fn test_consumed_assertion_is_signed_neither_covered() {
        // The signature covers some *other* element (classic XSW) → reject.
        let signed: HashSet<String> = ["_some_other_elem".to_string()].into_iter().collect();
        assert!(!consumed_assertion_is_signed(
            "_assertion789",
            "_resp1",
            &signed
        ));
    }

    #[test]
    fn test_consumed_assertion_is_signed_empty_set() {
        // Nothing verified (e.g. all references were empty/cid:) → reject.
        let signed: HashSet<String> = HashSet::new();
        assert!(!consumed_assertion_is_signed(
            "_assertion789",
            "_resp1",
            &signed
        ));
    }

    #[test]
    fn test_consumed_assertion_is_signed_empty_ids_never_match() {
        // Empty/cid: URIs are excluded from `signed_ids` upstream, so an empty
        // assertion/response id can never be satisfied by a stray empty entry.
        let signed: HashSet<String> = ["_assertion789".to_string()].into_iter().collect();
        assert!(!consumed_assertion_is_signed("", "", &signed));
    }

    // =======================================================================
    // validate_response tests
    // =======================================================================

    #[tokio::test]
    async fn test_validate_response_success() {
        let service = make_test_saml_service();
        let xml = sample_saml_response_xml();
        let response = service.parse_saml_response(&xml).unwrap();

        let result = service.validate_response_claims(&response);
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_validate_response_failed_status() {
        let service = make_test_saml_service();
        let response = SamlResponse {
            id: "_resp1".to_string(),
            in_response_to: None,
            destination: None,
            issuer: "https://idp.example.com".to_string(),
            status_code: "urn:oasis:names:tc:SAML:2.0:status:Requester".to_string(),
            status_message: Some("Auth failed".to_string()),
            status_detail: None,
            assertion: None,
        };

        let result = service.validate_response_claims(&response);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("Auth failed"));
    }

    #[tokio::test]
    async fn test_validate_response_wrong_issuer() {
        let service = make_test_saml_service();
        let response = SamlResponse {
            id: "_resp1".to_string(),
            in_response_to: None,
            destination: None,
            issuer: "https://evil-idp.example.com".to_string(),
            status_code: "urn:oasis:names:tc:SAML:2.0:status:Success".to_string(),
            status_message: None,
            status_detail: None,
            assertion: None,
        };

        let result = service.validate_response_claims(&response);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("Invalid issuer"));
    }

    #[tokio::test]
    async fn test_validate_response_wrong_audience() {
        let service = make_test_saml_service();
        let response = SamlResponse {
            id: "_resp1".to_string(),
            in_response_to: None,
            destination: None,
            issuer: "https://idp.example.com".to_string(),
            status_code: "urn:oasis:names:tc:SAML:2.0:status:Success".to_string(),
            status_message: None,
            status_detail: None,
            assertion: Some(SamlAssertion {
                id: "_a1".to_string(),
                issuer: "https://idp.example.com".to_string(),
                name_id: "user@example.com".to_string(),
                name_id_format: None,
                session_index: None,
                not_before: None,
                bearer_confirmations: Vec::new(),
                not_on_or_after: None,
                audiences: vec!["wrong-sp-entity-id".to_string()],
                attributes: HashMap::new(),
            }),
        };

        let result = service.validate_response_claims(&response);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("audience restriction"));
    }

    #[tokio::test]
    async fn test_validate_response_empty_audience_passes() {
        let service = make_test_saml_service();
        let response = SamlResponse {
            id: "_resp1".to_string(),
            in_response_to: None,
            destination: None,
            issuer: "https://idp.example.com".to_string(),
            status_code: "urn:oasis:names:tc:SAML:2.0:status:Success".to_string(),
            status_message: None,
            status_detail: None,
            assertion: Some(SamlAssertion {
                id: "_a1".to_string(),
                issuer: "https://idp.example.com".to_string(),
                name_id: "user@example.com".to_string(),
                name_id_format: None,
                session_index: None,
                not_before: None,
                bearer_confirmations: Vec::new(),
                not_on_or_after: None,
                audiences: vec![],
                attributes: HashMap::new(),
            }),
        };

        // Empty audiences list means no restriction to check
        let result = service.validate_response_claims(&response);
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_validate_response_expired_assertion() {
        let service = make_test_saml_service();
        let response = SamlResponse {
            id: "_resp1".to_string(),
            in_response_to: None,
            destination: None,
            issuer: "https://idp.example.com".to_string(),
            status_code: "urn:oasis:names:tc:SAML:2.0:status:Success".to_string(),
            status_message: None,
            status_detail: None,
            assertion: Some(SamlAssertion {
                id: "_a1".to_string(),
                issuer: "https://idp.example.com".to_string(),
                name_id: "user@example.com".to_string(),
                name_id_format: None,
                session_index: None,
                not_before: None,
                bearer_confirmations: Vec::new(),
                not_on_or_after: Some("2020-01-01T00:00:00Z".to_string()),
                audiences: vec!["artifact-keeper".to_string()],
                attributes: HashMap::new(),
            }),
        };

        let result = service.validate_response_claims(&response);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("expired"));
    }

    #[tokio::test]
    async fn test_validate_response_not_yet_valid() {
        let service = make_test_saml_service();
        let response = SamlResponse {
            id: "_resp1".to_string(),
            in_response_to: None,
            destination: None,
            issuer: "https://idp.example.com".to_string(),
            status_code: "urn:oasis:names:tc:SAML:2.0:status:Success".to_string(),
            status_message: None,
            status_detail: None,
            assertion: Some(SamlAssertion {
                id: "_a1".to_string(),
                issuer: "https://idp.example.com".to_string(),
                name_id: "user@example.com".to_string(),
                name_id_format: None,
                session_index: None,
                not_before: Some("2099-01-01T00:00:00Z".to_string()),
                bearer_confirmations: Vec::new(),
                not_on_or_after: None,
                audiences: vec!["artifact-keeper".to_string()],
                attributes: HashMap::new(),
            }),
        };

        let result = service.validate_response_claims(&response);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("not yet valid"));
    }

    #[tokio::test]
    async fn test_validate_response_correct_audience_among_many() {
        let service = make_test_saml_service();
        let response = SamlResponse {
            id: "_resp1".to_string(),
            in_response_to: None,
            destination: None,
            issuer: "https://idp.example.com".to_string(),
            status_code: "urn:oasis:names:tc:SAML:2.0:status:Success".to_string(),
            status_message: None,
            status_detail: None,
            assertion: Some(SamlAssertion {
                id: "_a1".to_string(),
                issuer: "https://idp.example.com".to_string(),
                name_id: "user@example.com".to_string(),
                name_id_format: None,
                session_index: None,
                not_before: None,
                bearer_confirmations: Vec::new(),
                not_on_or_after: None,
                audiences: vec![
                    "other-sp".to_string(),
                    "artifact-keeper".to_string(),
                    "another-sp".to_string(),
                ],
                attributes: HashMap::new(),
            }),
        };

        let result = service.validate_response_claims(&response);
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_validate_response_failed_status_without_message() {
        let service = make_test_saml_service();
        let response = SamlResponse {
            id: "_resp1".to_string(),
            in_response_to: None,
            destination: None,
            issuer: "https://idp.example.com".to_string(),
            status_code: "urn:oasis:names:tc:SAML:2.0:status:Responder".to_string(),
            status_message: None,
            status_detail: None,
            assertion: None,
        };

        let result = service.validate_response_claims(&response);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        // Should include the status code in the default message
        assert!(err.contains("Responder"));
    }

    // =======================================================================
    // Signature verification tests
    // =======================================================================

    #[tokio::test]
    async fn test_validate_response_rejects_missing_cert_when_required() {
        let mut config = make_test_saml_config();
        config.require_signed_assertions = true;
        config.idp_certificate = None;
        let service = SamlService::with_config(
            PgPool::connect_lazy("postgres://invalid:invalid@localhost/invalid").unwrap(),
            config,
        );
        let response = SamlResponse {
            id: "_resp1".to_string(),
            in_response_to: None,
            destination: None,
            issuer: "https://idp.example.com".to_string(),
            status_code: "urn:oasis:names:tc:SAML:2.0:status:Success".to_string(),
            status_message: None,
            status_detail: None,
            assertion: None,
        };

        let result = service.validate_response(&response, "");
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("no IdP certificate"));
    }

    #[tokio::test]
    async fn test_validate_response_rejects_missing_cert_when_not_required() {
        // Without a certificate nothing can be verified, so the Response is
        // refused whatever `require_signed_assertions` says.
        for certificate in [None, Some(String::new()), Some("  \n".to_string())] {
            let mut config = make_test_saml_config();
            config.require_signed_assertions = false;
            config.idp_certificate = certificate.clone();
            let service = SamlService::with_config(
                PgPool::connect_lazy("postgres://invalid:invalid@localhost/invalid").unwrap(),
                config,
            );
            let xml = sample_saml_response_xml();
            let response = service.parse_saml_response(&xml).unwrap();

            let err = service
                .validate_response(&response, &xml)
                .expect_err("a Response must be refused when no IdP certificate is configured");
            assert!(
                err.to_string().contains("no IdP certificate"),
                "certificate {certificate:?}: {err}"
            );
        }
    }

    // =======================================================================
    // extract_user_info tests
    // =======================================================================

    #[tokio::test]
    async fn test_extract_user_info_basic() {
        let service = make_test_saml_service();
        let assertion = SamlAssertion {
            id: "_a1".to_string(),
            issuer: "https://idp.example.com".to_string(),
            name_id: "john@example.com".to_string(),
            name_id_format: Some(
                "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".to_string(),
            ),
            session_index: Some("session_123".to_string()),
            not_before: None,
            bearer_confirmations: Vec::new(),
            not_on_or_after: None,
            audiences: vec![],
            attributes: {
                let mut attrs = HashMap::new();
                attrs.insert("email".to_string(), vec!["john@example.com".to_string()]);
                attrs.insert("displayName".to_string(), vec!["John Doe".to_string()]);
                attrs.insert(
                    "groups".to_string(),
                    vec!["Developers".to_string(), "Admins".to_string()],
                );
                attrs
            },
        };

        let user_info = service.extract_user_info(&assertion).unwrap();

        // username_attr is "NameID", so username comes from name_id
        assert_eq!(user_info.username, "john@example.com");
        assert_eq!(user_info.email, "john@example.com");
        assert_eq!(user_info.display_name, Some("John Doe".to_string()));
        assert_eq!(user_info.groups, vec!["Developers", "Admins"]);
        assert_eq!(user_info.name_id, "john@example.com");
        assert_eq!(user_info.session_index, Some("session_123".to_string()));
    }

    #[tokio::test]
    async fn test_extract_user_info_custom_username_attr() {
        let mut config = make_test_saml_config();
        config.username_attr = "uid".to_string();

        let service = SamlService {
            db: PgPool::connect_lazy("postgres://invalid:invalid@localhost/invalid").unwrap(),
            config,
            provider_id: None,
            http_client: Client::new(),
        };

        let assertion = SamlAssertion {
            id: "_a1".to_string(),
            issuer: "https://idp.example.com".to_string(),
            name_id: "john@example.com".to_string(),
            name_id_format: None,
            session_index: None,
            not_before: None,
            bearer_confirmations: Vec::new(),
            not_on_or_after: None,
            audiences: vec![],
            attributes: {
                let mut attrs = HashMap::new();
                attrs.insert("uid".to_string(), vec!["jdoe".to_string()]);
                attrs.insert("email".to_string(), vec!["john@example.com".to_string()]);
                attrs
            },
        };

        let user_info = service.extract_user_info(&assertion).unwrap();
        assert_eq!(user_info.username, "jdoe");
    }

    #[tokio::test]
    async fn test_extract_user_info_missing_username_attr_falls_back_to_name_id() {
        let mut config = make_test_saml_config();
        config.username_attr = "nonexistent".to_string();

        let service = SamlService {
            db: PgPool::connect_lazy("postgres://invalid:invalid@localhost/invalid").unwrap(),
            config,
            provider_id: None,
            http_client: Client::new(),
        };

        let assertion = SamlAssertion {
            id: "_a1".to_string(),
            issuer: "https://idp.example.com".to_string(),
            name_id: "fallback-user".to_string(),
            name_id_format: None,
            session_index: None,
            not_before: None,
            bearer_confirmations: Vec::new(),
            not_on_or_after: None,
            audiences: vec![],
            attributes: HashMap::new(),
        };

        let user_info = service.extract_user_info(&assertion).unwrap();
        assert_eq!(user_info.username, "fallback-user");
    }

    #[tokio::test]
    async fn test_extract_user_info_missing_email_generates_default() {
        let service = make_test_saml_service();
        let assertion = SamlAssertion {
            id: "_a1".to_string(),
            issuer: "https://idp.example.com".to_string(),
            name_id: "jdoe".to_string(),
            name_id_format: None,
            session_index: None,
            not_before: None,
            bearer_confirmations: Vec::new(),
            not_on_or_after: None,
            audiences: vec![],
            attributes: HashMap::new(),
        };

        let user_info = service.extract_user_info(&assertion).unwrap();

        // This test used to pin the literal `jdoe@unknown` — it asserted the
        // #3167 bug rather than a requirement, which is a large part of why
        // the bug survived. What actually matters about the placeholder is
        // that it is derived from the NameID, non-empty, and non-routable; the
        // collision and stability properties are pinned by the dedicated
        // #3167 tests at the end of this module.
        assert!(!user_info.email.trim().is_empty());
        assert!(
            user_info.email.starts_with("jdoe."),
            "placeholder should stay recognizable to an operator reading the \
             users table: {}",
            user_info.email
        );
        assert!(
            user_info.email.ends_with("@no-email.saml.invalid"),
            "placeholder must sit in an RFC 2606 reserved domain, not the old \
             resolvable `@unknown`: {}",
            user_info.email
        );
    }

    #[tokio::test]
    async fn test_extract_user_info_missing_display_name() {
        let service = make_test_saml_service();
        let assertion = SamlAssertion {
            id: "_a1".to_string(),
            issuer: "https://idp.example.com".to_string(),
            name_id: "jdoe".to_string(),
            name_id_format: None,
            session_index: None,
            not_before: None,
            bearer_confirmations: Vec::new(),
            not_on_or_after: None,
            audiences: vec![],
            attributes: HashMap::new(),
        };

        let user_info = service.extract_user_info(&assertion).unwrap();
        assert!(user_info.display_name.is_none());
    }

    #[tokio::test]
    async fn test_extract_user_info_empty_groups() {
        let service = make_test_saml_service();
        let assertion = SamlAssertion {
            id: "_a1".to_string(),
            issuer: "https://idp.example.com".to_string(),
            name_id: "jdoe".to_string(),
            name_id_format: None,
            session_index: None,
            not_before: None,
            bearer_confirmations: Vec::new(),
            not_on_or_after: None,
            audiences: vec![],
            attributes: HashMap::new(),
        };

        let user_info = service.extract_user_info(&assertion).unwrap();
        assert!(user_info.groups.is_empty());
    }

    #[tokio::test]
    async fn test_extract_user_info_preserves_all_attributes() {
        let service = make_test_saml_service();
        let mut attrs = HashMap::new();
        attrs.insert("email".to_string(), vec!["a@b.com".to_string()]);
        attrs.insert(
            "custom_attr".to_string(),
            vec!["value1".to_string(), "value2".to_string()],
        );

        let assertion = SamlAssertion {
            id: "_a1".to_string(),
            issuer: "https://idp.example.com".to_string(),
            name_id: "jdoe".to_string(),
            name_id_format: None,
            session_index: None,
            not_before: None,
            bearer_confirmations: Vec::new(),
            not_on_or_after: None,
            audiences: vec![],
            attributes: attrs,
        };

        let user_info = service.extract_user_info(&assertion).unwrap();
        assert_eq!(user_info.attributes.len(), 2);
        assert_eq!(
            user_info.attributes.get("custom_attr").unwrap(),
            &vec!["value1".to_string(), "value2".to_string()]
        );
    }

    // =======================================================================
    // is_admin_from_groups tests
    // =======================================================================

    #[tokio::test]
    async fn test_is_admin_from_groups_matching() {
        let service = make_test_saml_service();
        let groups = vec!["Developers".to_string(), "Admins".to_string()];
        assert!(service.is_admin_from_groups(&groups));
    }

    #[tokio::test]
    async fn test_is_admin_from_groups_case_insensitive() {
        let service = make_test_saml_service();
        let groups = vec!["admins".to_string()];
        assert!(service.is_admin_from_groups(&groups));

        let groups = vec!["ADMINS".to_string()];
        assert!(service.is_admin_from_groups(&groups));
    }

    #[tokio::test]
    async fn test_is_admin_from_groups_not_matching() {
        let service = make_test_saml_service();
        let groups = vec!["Developers".to_string(), "Users".to_string()];
        assert!(!service.is_admin_from_groups(&groups));
    }

    #[tokio::test]
    async fn test_is_admin_from_groups_empty() {
        let service = make_test_saml_service();
        let groups: Vec<String> = vec![];
        assert!(!service.is_admin_from_groups(&groups));
    }

    #[tokio::test]
    async fn test_is_admin_from_groups_no_admin_group_configured() {
        let mut config = make_test_saml_config();
        config.admin_group = None;

        let service = SamlService {
            db: PgPool::connect_lazy("postgres://invalid:invalid@localhost/invalid").unwrap(),
            config,
            provider_id: None,
            http_client: Client::new(),
        };

        let groups = vec!["Admins".to_string(), "SuperAdmins".to_string()];
        assert!(!service.is_admin_from_groups(&groups));
    }

    // =======================================================================
    // map_groups_to_roles tests
    // =======================================================================

    #[tokio::test]
    async fn test_map_groups_to_roles_basic_user() {
        // Clear the env var to avoid interference
        // SAFETY: Test-only, single-threaded access to env vars
        unsafe { std::env::remove_var("SAML_GROUP_ROLE_MAP") };

        let service = make_test_saml_service();
        let groups = vec!["Developers".to_string()];
        let roles = service.map_groups_to_roles(&groups);

        assert!(roles.contains(&"user".to_string()));
        assert!(!roles.contains(&"admin".to_string()));
    }

    #[tokio::test]
    async fn test_map_groups_to_roles_admin() {
        unsafe { std::env::remove_var("SAML_GROUP_ROLE_MAP") };

        let service = make_test_saml_service();
        let groups = vec!["Admins".to_string()];
        let roles = service.map_groups_to_roles(&groups);

        assert!(roles.contains(&"user".to_string()));
        assert!(roles.contains(&"admin".to_string()));
    }

    #[tokio::test]
    async fn test_map_groups_to_roles_deduplication() {
        unsafe { std::env::remove_var("SAML_GROUP_ROLE_MAP") };

        let service = make_test_saml_service();
        let groups = vec!["Admins".to_string()];
        let roles = service.map_groups_to_roles(&groups);

        // Should not have duplicate entries
        let mut unique_roles = roles.clone();
        unique_roles.sort();
        unique_roles.dedup();
        assert_eq!(roles.len(), unique_roles.len());
    }

    #[tokio::test]
    async fn test_map_groups_to_roles_sorted() {
        unsafe { std::env::remove_var("SAML_GROUP_ROLE_MAP") };

        let service = make_test_saml_service();
        let groups = vec!["Admins".to_string()];
        let roles = service.map_groups_to_roles(&groups);

        let mut sorted = roles.clone();
        sorted.sort();
        assert_eq!(roles, sorted);
    }

    // =======================================================================
    // extract_groups tests
    // =======================================================================

    #[tokio::test]
    async fn test_extract_groups() {
        let service = make_test_saml_service();
        let saml_user = SamlUserInfo {
            name_id: "jdoe".to_string(),
            name_id_format: None,
            session_index: None,
            username: "jdoe".to_string(),
            email: "jdoe@example.com".to_string(),
            display_name: None,
            groups: vec!["Group1".to_string(), "Group2".to_string()],
            attributes: HashMap::new(),
        };

        let groups = service.extract_groups(&saml_user);
        assert_eq!(groups, vec!["Group1", "Group2"]);
    }

    // =======================================================================
    // is_configured tests
    // =======================================================================

    #[tokio::test]
    async fn test_is_configured_true() {
        let service = make_test_saml_service();
        assert!(service.is_configured());
    }

    #[tokio::test]
    async fn test_is_configured_empty_sso_url() {
        let mut config = make_test_saml_config();
        config.idp_sso_url = String::new();

        let service = SamlService {
            db: PgPool::connect_lazy("postgres://invalid:invalid@localhost/invalid").unwrap(),
            config,
            provider_id: None,
            http_client: Client::new(),
        };

        assert!(!service.is_configured());
    }

    #[tokio::test]
    async fn test_is_configured_empty_issuer() {
        let mut config = make_test_saml_config();
        config.idp_issuer = String::new();

        let service = SamlService {
            db: PgPool::connect_lazy("postgres://invalid:invalid@localhost/invalid").unwrap(),
            config,
            provider_id: None,
            http_client: Client::new(),
        };

        assert!(!service.is_configured());
    }

    // =======================================================================
    // Accessor method tests
    // =======================================================================

    #[tokio::test]
    async fn test_idp_sso_url_accessor() {
        let service = make_test_saml_service();
        assert_eq!(service.idp_sso_url(), "https://idp.example.com/sso");
    }

    #[tokio::test]
    async fn test_sp_entity_id_accessor() {
        let service = make_test_saml_service();
        assert_eq!(service.sp_entity_id(), "artifact-keeper");
    }

    #[tokio::test]
    async fn test_acs_url_accessor() {
        let service = make_test_saml_service();
        assert_eq!(service.acs_url(), "http://localhost:8080/auth/saml/acs");
    }

    // =======================================================================
    // create_authn_request tests
    // =======================================================================

    #[tokio::test]
    async fn test_create_authn_request_format() {
        let service = make_test_saml_service();
        let request = service.create_authn_request().unwrap();

        // Request ID should start with _id
        assert!(request.request_id.starts_with("_id"));

        // Relay state should be a valid UUID
        let _uuid = Uuid::parse_str(&request.relay_state).unwrap();

        // Redirect URL should contain the IdP SSO URL
        assert!(request
            .redirect_url
            .starts_with("https://idp.example.com/sso?"));

        // Should contain SAMLRequest parameter
        assert!(request.redirect_url.contains("SAMLRequest="));

        // Should contain RelayState parameter
        assert!(request.redirect_url.contains("RelayState="));
    }

    #[tokio::test]
    async fn test_create_authn_request_is_deflate_encoded() {
        // #4475: the HTTP-Redirect binding requires SAMLRequest to be raw
        // DEFLATE before base64; Entra ID rejects bare XML (AADSTS750055).
        use std::io::Read;

        let service = make_test_saml_service();
        let request = service.create_authn_request().unwrap();
        let url = url::Url::parse(&request.redirect_url).unwrap();
        let saml_request = url
            .query_pairs()
            .find(|(key, _)| key == "SAMLRequest")
            .map(|(_, value)| value.into_owned())
            .expect("SAMLRequest parameter");

        let compressed = base64_decode(&saml_request).unwrap();
        assert!(
            !compressed.starts_with(b"<"),
            "SAMLRequest must not be bare XML"
        );
        let mut xml = String::new();
        flate2::read::DeflateDecoder::new(compressed.as_slice())
            .read_to_string(&mut xml)
            .expect("SAMLRequest must inflate as raw DEFLATE");

        assert!(xml.contains("<samlp:AuthnRequest"));
        assert!(xml.contains(&format!(r#"ID="{}""#, request.request_id)));
        assert!(xml.contains(&format!(
            r#"AssertionConsumerServiceURL="{}""#,
            service.acs_url()
        )));
    }

    #[test]
    fn test_deflate_raw_round_trips() {
        use std::io::Read;

        let input = b"<samlp:AuthnRequest ID=\"_id1\"/>".repeat(20);
        let compressed = deflate_raw(&input).unwrap();
        assert!(compressed.len() < input.len());

        let mut inflated = Vec::new();
        flate2::read::DeflateDecoder::new(compressed.as_slice())
            .read_to_end(&mut inflated)
            .unwrap();
        assert_eq!(inflated, input);
    }

    // =======================================================================
    // SamlUserInfo serialization tests
    // =======================================================================

    #[test]
    fn test_saml_user_info_serialization_roundtrip() {
        let user_info = SamlUserInfo {
            name_id: "jdoe@example.com".to_string(),
            name_id_format: Some(
                "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".to_string(),
            ),
            session_index: Some("session_abc".to_string()),
            username: "jdoe".to_string(),
            email: "jdoe@example.com".to_string(),
            display_name: Some("John Doe".to_string()),
            groups: vec!["Developers".to_string(), "Admins".to_string()],
            attributes: {
                let mut attrs = HashMap::new();
                attrs.insert("email".to_string(), vec!["jdoe@example.com".to_string()]);
                attrs
            },
        };

        let json = serde_json::to_string(&user_info).unwrap();
        let parsed: SamlUserInfo = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed.name_id, user_info.name_id);
        assert_eq!(parsed.username, user_info.username);
        assert_eq!(parsed.email, user_info.email);
        assert_eq!(parsed.display_name, user_info.display_name);
        assert_eq!(parsed.groups, user_info.groups);
    }

    // =======================================================================
    // from_db_config tests
    // =======================================================================

    #[tokio::test]
    async fn test_from_db_config_attribute_mapping() {
        let attr_mapping = serde_json::json!({
            "username": "uid",
            "email": "mail",
            "display_name": "cn",
            "groups": "memberOf"
        });

        let service = SamlService::from_db_config(
            PgPool::connect_lazy("postgres://invalid:invalid@localhost/invalid").unwrap(),
            Uuid::nil(),
            "https://idp.example.com",
            "https://idp.example.com/sso",
            Some("https://idp.example.com/slo"),
            Some("-----BEGIN CERTIFICATE-----\nMIIC..."),
            "artifact-keeper",
            "http://localhost:8080/auth/saml/acs",
            None,
            "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
            &attr_mapping,
            false,
            true,
            Some("AdminGroup"),
        );

        assert_eq!(service.config.username_attr, "uid");
        assert_eq!(service.config.email_attr, "mail");
        assert_eq!(service.config.display_name_attr, "cn");
        assert_eq!(service.config.groups_attr, "memberOf");
        assert_eq!(service.config.idp_issuer, "https://idp.example.com");
        assert_eq!(service.config.idp_sso_url, "https://idp.example.com/sso");
        assert!(!service.config.sign_requests);
        assert!(service.config.require_signed_assertions);
        assert_eq!(service.config.admin_group, Some("AdminGroup".to_string()));
    }

    #[tokio::test]
    async fn test_from_db_config_defaults_for_missing_attrs() {
        let attr_mapping = serde_json::json!({});

        let service = SamlService::from_db_config(
            PgPool::connect_lazy("postgres://invalid:invalid@localhost/invalid").unwrap(),
            Uuid::nil(),
            "https://idp.example.com",
            "https://idp.example.com/sso",
            None,
            None,
            "sp",
            "http://localhost/acs",
            None,
            "unspecified",
            &attr_mapping,
            false,
            false,
            None,
        );

        assert_eq!(service.config.username_attr, "NameID");
        assert_eq!(service.config.email_attr, "email");
        assert_eq!(service.config.display_name_attr, "displayName");
        assert_eq!(service.config.groups_attr, "groups");
        assert!(service.config.admin_group.is_none());
        assert!(service.config.idp_certificate.is_none());
    }

    // =======================================================================
    // Full SAML response parsing + validation + extraction integration test
    // =======================================================================

    #[tokio::test]
    async fn test_full_saml_flow_parse_validate_extract() {
        let service = make_test_saml_service();
        let xml = sample_saml_response_xml();

        // Parse
        let response = service.parse_saml_response(&xml).unwrap();

        // Validate
        service.validate_response_claims(&response).unwrap();

        // Extract
        let assertion = response.assertion.unwrap();
        let user_info = service.extract_user_info(&assertion).unwrap();

        assert_eq!(user_info.username, "john.doe@example.com");
        assert_eq!(user_info.email, "john.doe@example.com");
        assert_eq!(user_info.display_name, Some("John Doe".to_string()));
        assert!(user_info.groups.contains(&"Admins".to_string()));
        assert!(user_info.groups.contains(&"Developers".to_string()));

        // Admin check
        assert!(service.is_admin_from_groups(&user_info.groups));
    }

    // =======================================================================
    // Edge case: StatusCode as self-closing element
    // =======================================================================

    #[tokio::test]
    async fn test_parse_saml_response_self_closing_status_code() {
        let service = make_test_saml_service();
        let xml = r#"<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                ID="_resp1" Version="2.0">
    <saml:Issuer>https://idp.example.com</saml:Issuer>
    <samlp:Status>
        <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
    </samlp:Status>
</samlp:Response>"#;

        let response = service.parse_saml_response(xml).unwrap();
        assert!(response.status_code.ends_with(":Success"));
    }

    // =======================================================================
    // get_xml_attr tests
    // =======================================================================

    #[test]
    fn test_get_xml_attr_present() {
        use quick_xml::events::BytesStart;

        let elem = BytesStart::from_content(r#"Element ID="_abc" Version="2.0""#, 7);
        assert_eq!(get_xml_attr(&elem, "ID"), Some("_abc".to_string()));
        assert_eq!(get_xml_attr(&elem, "Version"), Some("2.0".to_string()));
    }

    #[test]
    fn test_get_xml_attr_missing() {
        use quick_xml::events::BytesStart;

        let elem = BytesStart::from_content(r#"Element ID="_abc""#, 7);
        assert_eq!(get_xml_attr(&elem, "Version"), None);
        assert_eq!(get_xml_attr(&elem, "NotHere"), None);
    }

    #[test]
    fn test_get_xml_attr_no_attributes() {
        use quick_xml::events::BytesStart;

        let elem = BytesStart::from_content("Element", 7);
        assert_eq!(get_xml_attr(&elem, "ID"), None);
    }

    #[test]
    fn test_get_xml_attr_value_with_special_chars() {
        use quick_xml::events::BytesStart;

        let elem = BytesStart::from_content(
            r#"StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success""#,
            10,
        );
        assert_eq!(
            get_xml_attr(&elem, "Value"),
            Some("urn:oasis:names:tc:SAML:2.0:status:Success".to_string())
        );
    }

    #[test]
    fn test_get_xml_attr_empty_value() {
        use quick_xml::events::BytesStart;

        let elem = BytesStart::from_content(r#"Element Name="""#, 7);
        assert_eq!(get_xml_attr(&elem, "Name"), Some(String::new()));
    }

    // =======================================================================
    // collect_xml_attrs tests
    // =======================================================================

    #[test]
    fn test_collect_xml_attrs_multiple() {
        use quick_xml::events::BytesStart;

        let elem = BytesStart::from_content(
            r#"Response ID="_resp1" InResponseTo="_req1" Version="2.0""#,
            8,
        );
        let attrs = collect_xml_attrs(&elem);

        assert_eq!(attrs.len(), 3);
        assert!(attrs.contains(&("ID".to_string(), "_resp1".to_string())));
        assert!(attrs.contains(&("InResponseTo".to_string(), "_req1".to_string())));
        assert!(attrs.contains(&("Version".to_string(), "2.0".to_string())));
    }

    #[test]
    fn test_collect_xml_attrs_single() {
        use quick_xml::events::BytesStart;

        let elem = BytesStart::from_content(r#"Assertion ID="_a1""#, 9);
        let attrs = collect_xml_attrs(&elem);

        assert_eq!(attrs.len(), 1);
        assert_eq!(attrs[0], ("ID".to_string(), "_a1".to_string()));
    }

    #[test]
    fn test_collect_xml_attrs_none() {
        use quick_xml::events::BytesStart;

        let elem = BytesStart::from_content("Issuer", 6);
        let attrs = collect_xml_attrs(&elem);

        assert!(attrs.is_empty());
    }

    #[test]
    fn test_collect_xml_attrs_preserves_order() {
        use quick_xml::events::BytesStart;

        let elem = BytesStart::from_content(
            r#"Conditions NotBefore="2020-01-01T00:00:00Z" NotOnOrAfter="2099-12-31T23:59:59Z""#,
            10,
        );
        let attrs = collect_xml_attrs(&elem);

        assert_eq!(attrs.len(), 2);
        assert_eq!(attrs[0].0, "NotBefore");
        assert_eq!(attrs[0].1, "2020-01-01T00:00:00Z");
        assert_eq!(attrs[1].0, "NotOnOrAfter");
        assert_eq!(attrs[1].1, "2099-12-31T23:59:59Z");
    }

    // =======================================================================
    // SamlResponseParser tests
    // =======================================================================

    /// Drive a SamlResponseParser through an XML string and return the result.
    fn parse_xml_fragment(xml: &str) -> SamlResponse {
        use quick_xml::events::Event;
        use quick_xml::Reader;

        let mut reader = Reader::from_str(xml);
        reader.config_mut().trim_text(false);

        let mut parser = SamlResponseParser::new();
        let mut buf = Vec::new();

        loop {
            match reader.read_event_into(&mut buf) {
                Ok(Event::Start(ref e)) => parser.handle_start(e),
                Ok(Event::Empty(ref e)) => parser.handle_empty(e),
                Ok(Event::Text(ref e)) => parser.handle_text(e),
                Ok(Event::GeneralRef(ref e)) => parser.handle_general_ref(e),
                Ok(Event::CData(ref e)) => parser.handle_cdata(e),
                Ok(Event::End(ref e)) => parser.handle_end(e),
                Ok(Event::Eof) => break,
                Err(e) => panic!("XML parse error: {}", e),
                _ => {}
            }
            buf.clear();
        }

        parser.finish()
    }

    #[test]
    fn test_parser_new_defaults() {
        let parser = SamlResponseParser::new();
        let response = parser.finish();

        assert!(response.id.is_empty());
        assert!(response.in_response_to.is_none());
        assert!(response.issuer.is_empty());
        assert!(response.status_code.is_empty());
        assert!(response.status_message.is_none());
        assert!(response.assertion.is_none());
    }

    #[test]
    fn test_parser_response_element() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     ID="_resp42" InResponseTo="_req99" Version="2.0">
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);

        assert_eq!(response.id, "_resp42");
        assert_eq!(response.in_response_to, Some("_req99".to_string()));
    }

    #[test]
    fn test_parser_response_without_in_response_to() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     ID="_resp42" Version="2.0">
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);

        assert_eq!(response.id, "_resp42");
        assert!(response.in_response_to.is_none());
    }

    #[test]
    fn test_parser_issuer_outside_assertion() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     ID="_r1" Version="2.0">
            <saml:Issuer>https://idp.test.com</saml:Issuer>
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);

        assert_eq!(response.issuer, "https://idp.test.com");
    }

    #[test]
    fn test_parser_issuer_inside_assertion() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     ID="_r1" Version="2.0">
            <saml:Issuer>https://response-issuer.com</saml:Issuer>
            <saml:Assertion ID="_a1" Version="2.0">
                <saml:Issuer>https://assertion-issuer.com</saml:Issuer>
            </saml:Assertion>
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);

        // Response-level issuer
        assert_eq!(response.issuer, "https://response-issuer.com");
        // Assertion-level issuer
        let assertion = response.assertion.as_ref().unwrap();
        assert_eq!(assertion.issuer, "https://assertion-issuer.com");
    }

    #[test]
    fn test_parser_status_code_self_closing() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     ID="_r1" Version="2.0">
            <samlp:Status>
                <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
            </samlp:Status>
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);

        assert!(response.status_code.ends_with(":Success"));
    }

    #[test]
    fn test_parser_status_message() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     ID="_r1" Version="2.0">
            <samlp:Status>
                <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Requester"/>
                <samlp:StatusMessage>Invalid request</samlp:StatusMessage>
            </samlp:Status>
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);

        assert!(response.status_code.ends_with(":Requester"));
        assert_eq!(response.status_message.as_deref(), Some("Invalid request"));
    }

    #[test]
    fn test_parser_name_id_with_format() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     ID="_r1" Version="2.0">
            <saml:Assertion ID="_a1" Version="2.0">
                <saml:Subject>
                    <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">alice@example.com</saml:NameID>
                </saml:Subject>
            </saml:Assertion>
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);
        let assertion = response.assertion.as_ref().unwrap();

        assert_eq!(assertion.name_id, "alice@example.com");
        assert_eq!(
            assertion.name_id_format.as_deref(),
            Some("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")
        );
    }

    #[test]
    fn test_parser_conditions() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     ID="_r1" Version="2.0">
            <saml:Assertion ID="_a1" Version="2.0">
                <saml:Conditions NotBefore="2025-01-01T00:00:00Z" NotOnOrAfter="2025-12-31T23:59:59Z">
                    <saml:AudienceRestriction>
                        <saml:Audience>my-sp</saml:Audience>
                        <saml:Audience>other-sp</saml:Audience>
                    </saml:AudienceRestriction>
                </saml:Conditions>
            </saml:Assertion>
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);
        let assertion = response.assertion.as_ref().unwrap();

        assert_eq!(
            assertion.not_before.as_deref(),
            Some("2025-01-01T00:00:00Z")
        );
        assert_eq!(
            assertion.not_on_or_after.as_deref(),
            Some("2025-12-31T23:59:59Z")
        );
        assert_eq!(assertion.audiences.len(), 2);
        assert!(assertion.audiences.contains(&"my-sp".to_string()));
        assert!(assertion.audiences.contains(&"other-sp".to_string()));
    }

    #[test]
    fn test_parser_authn_statement_session_index() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     ID="_r1" Version="2.0">
            <saml:Assertion ID="_a1" Version="2.0">
                <saml:AuthnStatement SessionIndex="idx_42"/>
            </saml:Assertion>
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);
        let assertion = response.assertion.as_ref().unwrap();

        assert_eq!(assertion.session_index, Some("idx_42".to_string()));
    }

    #[test]
    fn test_parser_attributes_single_value() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     ID="_r1" Version="2.0">
            <saml:Assertion ID="_a1" Version="2.0">
                <saml:AttributeStatement>
                    <saml:Attribute Name="email">
                        <saml:AttributeValue>bob@example.com</saml:AttributeValue>
                    </saml:Attribute>
                </saml:AttributeStatement>
            </saml:Assertion>
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);
        let assertion = response.assertion.as_ref().unwrap();

        assert_eq!(
            assertion.attributes.get("email"),
            Some(&vec!["bob@example.com".to_string()])
        );
    }

    #[test]
    fn test_parser_attributes_multi_value() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     ID="_r1" Version="2.0">
            <saml:Assertion ID="_a1" Version="2.0">
                <saml:AttributeStatement>
                    <saml:Attribute Name="roles">
                        <saml:AttributeValue>admin</saml:AttributeValue>
                        <saml:AttributeValue>editor</saml:AttributeValue>
                        <saml:AttributeValue>viewer</saml:AttributeValue>
                    </saml:Attribute>
                </saml:AttributeStatement>
            </saml:Assertion>
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);
        let assertion = response.assertion.as_ref().unwrap();

        let roles = assertion.attributes.get("roles").unwrap();
        assert_eq!(roles.len(), 3);
        assert_eq!(roles[0], "admin");
        assert_eq!(roles[1], "editor");
        assert_eq!(roles[2], "viewer");
    }

    #[test]
    fn test_parser_multiple_attributes() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     ID="_r1" Version="2.0">
            <saml:Assertion ID="_a1" Version="2.0">
                <saml:AttributeStatement>
                    <saml:Attribute Name="email">
                        <saml:AttributeValue>user@test.com</saml:AttributeValue>
                    </saml:Attribute>
                    <saml:Attribute Name="displayName">
                        <saml:AttributeValue>Test User</saml:AttributeValue>
                    </saml:Attribute>
                    <saml:Attribute Name="groups">
                        <saml:AttributeValue>Engineering</saml:AttributeValue>
                        <saml:AttributeValue>Platform</saml:AttributeValue>
                    </saml:Attribute>
                </saml:AttributeStatement>
            </saml:Assertion>
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);
        let assertion = response.assertion.as_ref().unwrap();

        assert_eq!(assertion.attributes.len(), 3);
        assert_eq!(
            assertion.attributes.get("email"),
            Some(&vec!["user@test.com".to_string()])
        );
        assert_eq!(
            assertion.attributes.get("displayName"),
            Some(&vec!["Test User".to_string()])
        );
        let groups = assertion.attributes.get("groups").unwrap();
        assert_eq!(groups, &vec!["Engineering", "Platform"]);
    }

    #[test]
    fn test_parser_no_assertion() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     ID="_r1" Version="2.0">
            <saml:Issuer>https://idp.example.com</saml:Issuer>
            <samlp:Status>
                <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Requester"/>
            </samlp:Status>
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);

        assert_eq!(response.id, "_r1");
        assert_eq!(response.issuer, "https://idp.example.com");
        assert!(response.assertion.is_none());
    }

    #[test]
    fn test_parser_full_response() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                ID="_full_resp" InResponseTo="_orig_req" Version="2.0">
    <saml:Issuer>https://idp.full-test.com</saml:Issuer>
    <samlp:Status>
        <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
    </samlp:Status>
    <saml:Assertion ID="_full_assertion" Version="2.0">
        <saml:Issuer>https://idp.full-test.com</saml:Issuer>
        <saml:Subject>
            <saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">user123</saml:NameID>
        </saml:Subject>
        <saml:Conditions NotBefore="2020-01-01T00:00:00Z" NotOnOrAfter="2099-01-01T00:00:00Z">
            <saml:AudienceRestriction>
                <saml:Audience>test-sp</saml:Audience>
            </saml:AudienceRestriction>
        </saml:Conditions>
        <saml:AuthnStatement SessionIndex="session_full"/>
        <saml:AttributeStatement>
            <saml:Attribute Name="email">
                <saml:AttributeValue>user123@full-test.com</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="groups">
                <saml:AttributeValue>TeamA</saml:AttributeValue>
                <saml:AttributeValue>TeamB</saml:AttributeValue>
            </saml:Attribute>
        </saml:AttributeStatement>
    </saml:Assertion>
</samlp:Response>"#;

        let response = parse_xml_fragment(xml);

        // Response-level fields
        assert_eq!(response.id, "_full_resp");
        assert_eq!(response.in_response_to, Some("_orig_req".to_string()));
        assert_eq!(response.issuer, "https://idp.full-test.com");
        assert!(response.status_code.ends_with(":Success"));

        // Assertion-level fields
        let assertion = response.assertion.as_ref().unwrap();
        assert_eq!(assertion.id, "_full_assertion");
        assert_eq!(assertion.issuer, "https://idp.full-test.com");
        assert_eq!(assertion.name_id, "user123");
        assert_eq!(
            assertion.name_id_format.as_deref(),
            Some("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent")
        );
        assert_eq!(assertion.session_index, Some("session_full".to_string()));
        assert_eq!(
            assertion.not_before.as_deref(),
            Some("2020-01-01T00:00:00Z")
        );
        assert_eq!(
            assertion.not_on_or_after.as_deref(),
            Some("2099-01-01T00:00:00Z")
        );
        assert_eq!(assertion.audiences, vec!["test-sp"]);
        assert_eq!(
            assertion.attributes.get("email"),
            Some(&vec!["user123@full-test.com".to_string()])
        );
        let groups = assertion.attributes.get("groups").unwrap();
        assert_eq!(groups, &vec!["TeamA", "TeamB"]);
    }

    #[test]
    fn test_parser_handle_empty_for_status_code() {
        // Verify handle_empty correctly processes self-closing StatusCode
        use quick_xml::events::BytesStart;

        let mut parser = SamlResponseParser::new();
        // The Response's own status: `<Response><Status><StatusCode/>`.
        parser.handle_start(&BytesStart::from_content("Response", 8));
        parser.handle_start(&BytesStart::from_content("Status", 6));

        let elem = BytesStart::from_content(
            r#"StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success""#,
            10,
        );
        parser.handle_empty(&elem);

        let response = parser.finish();
        assert!(response.status_code.ends_with(":Success"));
    }

    #[test]
    fn test_parser_handle_empty_for_authn_statement() {
        // AuthnStatement is often self-closing
        use quick_xml::events::BytesStart;

        let mut parser = SamlResponseParser::new();
        // Must set in_assertion for session_index to be stored
        parser.in_assertion = true;

        let elem = BytesStart::from_content(r#"AuthnStatement SessionIndex="sess_99""#, 14);
        parser.handle_empty(&elem);

        let response = parser.finish();
        // session_index is stored on the assertion struct, not the response
        // We need to check the internal assertion field
        // Since finish() returns only the response (assertion not yet attached),
        // check that it didn't panic and the status wasn't affected
        assert!(response.status_code.is_empty());
    }

    #[test]
    fn test_parser_handle_empty_ignores_unknown() {
        use quick_xml::events::BytesStart;

        let mut parser = SamlResponseParser::new();

        let elem = BytesStart::from_content(r#"UnknownElement foo="bar""#, 14);
        parser.handle_empty(&elem);

        // Should not panic or change state
        let response = parser.finish();
        assert!(response.id.is_empty());
    }

    #[test]
    fn test_parser_handle_text_ignores_whitespace() {
        use quick_xml::events::BytesText;

        let mut parser = SamlResponseParser::new();
        parser.current_element = "Issuer".to_string();

        let text = BytesText::new("   ");
        parser.handle_text(&text);

        // Whitespace-only text should be ignored
        let response = parser.finish();
        assert!(response.issuer.is_empty());
    }

    #[test]
    fn test_parser_handle_end_attribute_collects_values() {
        use quick_xml::events::{BytesEnd, BytesStart};

        let mut parser = SamlResponseParser::new();
        parser.in_assertion = true;

        // Simulate starting an Attribute element
        let start = BytesStart::from_content(r#"Attribute Name="groups""#, 9);
        parser.handle_start(&start);

        // Simulate two `<AttributeValue>` children: each value is accumulated
        // between its Start and End and committed on End.
        let av_start = BytesStart::from_content("AttributeValue", 14);
        let av_end = BytesEnd::new("AttributeValue");
        parser.handle_start(&av_start);
        parser.handle_text(&quick_xml::events::BytesText::new("GroupA"));
        parser.handle_end(&av_end);
        parser.handle_start(&av_start);
        parser.handle_text(&quick_xml::events::BytesText::new("GroupB"));
        parser.handle_end(&av_end);

        // Close the Attribute element
        let end = BytesEnd::new("Attribute");
        parser.handle_end(&end);

        // Close the Assertion to finalize
        let end_assertion = BytesEnd::new("Assertion");
        parser.handle_end(&end_assertion);

        let response = parser.finish();
        let assertion = response.assertion.as_ref().unwrap();
        let groups = assertion.attributes.get("groups").unwrap();
        assert_eq!(groups, &vec!["GroupA", "GroupB"]);
    }

    #[test]
    fn test_parser_handle_end_assertion_produces_assertion() {
        use quick_xml::events::{BytesEnd, BytesStart};

        let mut parser = SamlResponseParser::new();

        // Start the assertion
        let start = BytesStart::from_content(r#"Assertion ID="_test_end""#, 9);
        parser.handle_start(&start);
        assert!(parser.in_assertion);

        // End the assertion
        let end = BytesEnd::new("Assertion");
        parser.handle_end(&end);
        assert!(!parser.in_assertion);

        let response = parser.finish();
        assert!(response.assertion.is_some());
        assert_eq!(response.assertion.as_ref().unwrap().id, "_test_end");
    }

    // --- Subtree-scoping (claims confined to the verified `<Assertion>`) ---

    /// A `<saml:Attribute Name="groups">` spliced as a sibling of the assertion
    /// (BEFORE it, directly under `<Response>`) must not be consumed: it is not
    /// within the assertion the signature covers.
    #[test]
    fn test_parser_attribute_before_assertion_not_consumed() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     ID="_r1" Version="2.0">
            <saml:Attribute Name="groups">
                <saml:AttributeValue>ak-admins</saml:AttributeValue>
            </saml:Attribute>
            <saml:Assertion ID="_a1" Version="2.0">
                <saml:Subject>
                    <saml:NameID>alice@example.com</saml:NameID>
                </saml:Subject>
            </saml:Assertion>
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);
        let assertion = response.assertion.as_ref().unwrap();
        assert!(
            !assertion.attributes.contains_key("groups"),
            "attribute spliced before the assertion must not be consumed"
        );
        assert_eq!(assertion.name_id, "alice@example.com");
    }

    /// Control: the same splice AFTER the assertion (still a `<Response>` child)
    /// is likewise outside the assertion subtree and must not be consumed.
    #[test]
    fn test_parser_attribute_after_assertion_not_consumed() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     ID="_r1" Version="2.0">
            <saml:Assertion ID="_a1" Version="2.0">
                <saml:Subject>
                    <saml:NameID>alice@example.com</saml:NameID>
                </saml:Subject>
            </saml:Assertion>
            <saml:Attribute Name="groups">
                <saml:AttributeValue>ak-admins</saml:AttributeValue>
            </saml:Attribute>
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);
        let assertion = response.assertion.as_ref().unwrap();
        assert!(
            !assertion.attributes.contains_key("groups"),
            "attribute spliced after the assertion must not be consumed"
        );
    }

    /// A `<saml:NameID>` under `<Response>` before the assertion must not win
    /// over the assertion's own NameID.
    #[test]
    fn test_parser_name_id_before_assertion_ignored() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     ID="_r1" Version="2.0">
            <saml:NameID>attacker@evil.com</saml:NameID>
            <saml:Assertion ID="_a1" Version="2.0">
                <saml:Subject>
                    <saml:NameID>victim@example.com</saml:NameID>
                </saml:Subject>
            </saml:Assertion>
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);
        let assertion = response.assertion.as_ref().unwrap();
        assert_eq!(assertion.name_id, "victim@example.com");
    }

    // --- Comment-split signed values canonicalise by concatenation ---

    /// A comment splitting the NameID text (`foo<!--x-->bar`) yields the whole
    /// value `foobar`, matching the exclusive-c14n#(no-comments) signed view.
    #[test]
    fn test_parser_name_id_comment_split_concatenates() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     ID="_r1" Version="2.0">
            <saml:Assertion ID="_a1" Version="2.0">
                <saml:Subject>
                    <saml:NameID>foo<!--x-->bar</saml:NameID>
                </saml:Subject>
            </saml:Assertion>
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);
        let assertion = response.assertion.as_ref().unwrap();
        assert_eq!(assertion.name_id, "foobar");
    }

    /// The same for an `<AttributeValue>`: `ak-<!--x-->admins` is the single
    /// value `ak-admins`, not the trailing `admins` segment.
    #[test]
    fn test_parser_attribute_value_comment_split_concatenates() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     ID="_r1" Version="2.0">
            <saml:Assertion ID="_a1" Version="2.0">
                <saml:AttributeStatement>
                    <saml:Attribute Name="groups">
                        <saml:AttributeValue>ak-<!--x-->admins</saml:AttributeValue>
                    </saml:Attribute>
                </saml:AttributeStatement>
            </saml:Assertion>
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);
        let assertion = response.assertion.as_ref().unwrap();
        let groups = assertion.attributes.get("groups").unwrap();
        assert_eq!(groups, &vec!["ak-admins".to_string()]);
    }

    /// Sanity: NameID and a groups attribute genuinely inside the assertion are
    /// still recorded (subtree scoping does not drop legitimate claims).
    #[test]
    fn test_parser_in_assertion_claims_still_recorded() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     ID="_r1" Version="2.0">
            <saml:Assertion ID="_a1" Version="2.0">
                <saml:Subject>
                    <saml:NameID>alice@example.com</saml:NameID>
                </saml:Subject>
                <saml:AttributeStatement>
                    <saml:Attribute Name="groups">
                        <saml:AttributeValue>developers</saml:AttributeValue>
                        <saml:AttributeValue>ak-admins</saml:AttributeValue>
                    </saml:Attribute>
                </saml:AttributeStatement>
            </saml:Assertion>
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);
        let assertion = response.assertion.as_ref().unwrap();
        assert_eq!(assertion.name_id, "alice@example.com");
        let groups = assertion.attributes.get("groups").unwrap();
        assert_eq!(
            groups,
            &vec!["developers".to_string(), "ak-admins".to_string()]
        );
    }

    /// The enveloped `<ds:Signature>` is a CHILD of `<saml:Assertion>`, but the
    /// signature transform removes it before the digest — so anything spliced into
    /// a `<ds:Object>` inside it is unsigned. A `groups` attribute injected there
    /// must NOT be harvested as a claim even though it is nominally "in assertion".
    #[test]
    fn test_parser_attribute_in_ds_signature_object_not_consumed() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
                                     ID="_r1" Version="2.0">
            <saml:Assertion ID="_a1" Version="2.0">
                <ds:Signature>
                    <ds:SignedInfo/>
                    <ds:SignatureValue>abc</ds:SignatureValue>
                    <ds:Object>
                        <saml:AttributeStatement>
                            <saml:Attribute Name="groups">
                                <saml:AttributeValue>ak-admins</saml:AttributeValue>
                            </saml:Attribute>
                        </saml:AttributeStatement>
                    </ds:Object>
                </ds:Signature>
                <saml:Subject>
                    <saml:NameID>alice@example.com</saml:NameID>
                </saml:Subject>
            </saml:Assertion>
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);
        let assertion = response.assertion.as_ref().unwrap();
        // The injected in-Signature groups attribute is NOT consumed.
        assert!(!assertion.attributes.contains_key("groups"));
        // The genuine, out-of-Signature NameID is still recorded.
        assert_eq!(assertion.name_id, "alice@example.com");
    }

    /// A `<saml:NameID>` spliced inside the `<ds:Signature>` subtree is ignored;
    /// the assertion's own NameID (outside the Signature) is what is recorded.
    #[test]
    fn test_parser_nameid_in_ds_signature_not_consumed() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
                                     ID="_r1" Version="2.0">
            <saml:Assertion ID="_a1" Version="2.0">
                <ds:Signature>
                    <ds:Object>
                        <saml:Subject>
                            <saml:NameID>attacker@evil.com</saml:NameID>
                        </saml:Subject>
                    </ds:Object>
                </ds:Signature>
                <saml:Subject>
                    <saml:NameID>alice@example.com</saml:NameID>
                </saml:Subject>
            </saml:Assertion>
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);
        let assertion = response.assertion.as_ref().unwrap();
        assert_eq!(assertion.name_id, "alice@example.com");
    }

    /// The depth counter decrements on `</ds:Signature>`: a claim placed AFTER the
    /// Signature closes, but still inside the assertion, IS consumed (proves the
    /// guard does not over-suppress legitimate post-Signature claims).
    #[test]
    fn test_parser_claims_after_signature_end_still_consumed() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
                                     ID="_r1" Version="2.0">
            <saml:Assertion ID="_a1" Version="2.0">
                <ds:Signature>
                    <ds:SignedInfo/>
                    <ds:SignatureValue>abc</ds:SignatureValue>
                </ds:Signature>
                <saml:Subject>
                    <saml:NameID>alice@example.com</saml:NameID>
                </saml:Subject>
                <saml:AttributeStatement>
                    <saml:Attribute Name="groups">
                        <saml:AttributeValue>ak-admins</saml:AttributeValue>
                    </saml:Attribute>
                </saml:AttributeStatement>
            </saml:Assertion>
        </samlp:Response>"#;

        let response = parse_xml_fragment(xml);
        let assertion = response.assertion.as_ref().unwrap();
        assert_eq!(assertion.name_id, "alice@example.com");
        let groups = assertion.attributes.get("groups").unwrap();
        assert_eq!(groups, &vec!["ak-admins".to_string()]);
    }

    #[test]
    fn test_saml_config_debug_redacts_certificate() {
        let config = SamlConfig {
            idp_metadata_url: Some("https://idp.example.com/metadata".to_string()),
            idp_sso_url: "https://idp.example.com/sso".to_string(),
            idp_issuer: "https://idp.example.com".to_string(),
            idp_certificate: Some("-----BEGIN CERTIFICATE-----\nMIIC8jCCAdqgAwI...".to_string()),
            sp_entity_id: "https://registry.example.com".to_string(),
            acs_url: "https://registry.example.com/api/v1/auth/saml/callback".to_string(),
            sp_acs_url: None,
            username_attr: "NameID".to_string(),
            email_attr: "email".to_string(),
            display_name_attr: "displayName".to_string(),
            groups_attr: "groups".to_string(),
            admin_group: Some("registry-admins".to_string()),
            sign_requests: false,
            require_signed_assertions: true,
        };
        let debug = format!("{:?}", config);
        assert!(debug.contains("idp.example.com"));
        assert!(debug.contains("registry.example.com"));
        assert!(!debug.contains("BEGIN CERTIFICATE"));
        assert!(!debug.contains("MIIC8jCCAdqgAwI"));
        assert!(debug.contains("[REDACTED]"));
    }

    // =======================================================================
    // #2096: SAML response-binding validation
    //   - Destination / Recipient extraction + enforcement (defense-in-depth)
    //   - InResponseTo single-use consumption (replay + unsolicited rejection)
    // =======================================================================

    fn make_saml_service_with_expected_acs(expected: Option<&str>) -> SamlService {
        let mut config = make_test_saml_config();
        config.sp_acs_url = expected.map(String::from);
        SamlService::with_config(
            PgPool::connect_lazy("postgres://invalid:invalid@localhost/invalid").unwrap(),
            config,
        )
    }

    /// An otherwise-valid parsed response (Success status, correct issuer,
    /// empty audience; the signature is checked separately) carrying the
    /// given `Destination`, and one bearer confirmation for request `_req`
    /// with the given `Recipient`, so the binding checks are the only
    /// variable under test.
    fn binding_test_response(destination: Option<&str>, recipient: Option<&str>) -> SamlResponse {
        SamlResponse {
            id: "_resp".to_string(),
            in_response_to: Some("_req".to_string()),
            destination: destination.map(String::from),
            issuer: "https://idp.example.com".to_string(),
            status_code: "urn:oasis:names:tc:SAML:2.0:status:Success".to_string(),
            status_message: None,
            status_detail: None,
            assertion: Some(SamlAssertion {
                id: "_a".to_string(),
                issuer: "https://idp.example.com".to_string(),
                name_id: "user@example.com".to_string(),
                name_id_format: None,
                bearer_confirmations: vec![bearer("_req", recipient)],
                session_index: None,
                not_before: None,
                not_on_or_after: None,
                audiences: Vec::new(),
                attributes: HashMap::new(),
            }),
        }
    }

    /// A bearer confirmation for `request_id`, valid until 2099.
    fn bearer(request_id: &str, recipient: Option<&str>) -> BearerConfirmation {
        BearerConfirmation {
            in_response_to: Some(request_id.to_string()),
            recipient: recipient.map(String::from),
            not_before: None,
            not_on_or_after: Some("2099-12-31T23:59:59Z".to_string()),
        }
    }

    /// `validate_bearer_confirmation` of `response`'s assertion for `_req`.
    fn bearer_check(
        service: &SamlService,
        response: &SamlResponse,
    ) -> Result<chrono::DateTime<chrono::Utc>> {
        service.validate_bearer_confirmation(
            response.assertion.as_ref().expect("assertion"),
            "_req",
            chrono::Utc::now(),
        )
    }

    #[test]
    fn test_acs_urls_match_normalizes_single_trailing_slash() {
        assert!(acs_urls_match(
            "https://sp.example.com/acs",
            "https://sp.example.com/acs/"
        ));
        assert!(acs_urls_match(
            "https://sp.example.com/acs/",
            "https://sp.example.com/acs"
        ));
        assert!(acs_urls_match(
            "https://sp.example.com/acs",
            "https://sp.example.com/acs"
        ));
        // Different host / path must NOT match — this is a security check.
        assert!(!acs_urls_match(
            "https://sp.example.com/acs",
            "https://evil.example.com/acs"
        ));
        assert!(!acs_urls_match(
            "https://sp.example.com/acs",
            "https://sp.example.com/other"
        ));
    }

    #[tokio::test]
    async fn test_validate_response_rejects_destination_mismatch() {
        let service = make_saml_service_with_expected_acs(Some("https://sp.example.com/acs"));
        let response = binding_test_response(Some("https://evil.example.com/acs"), None);
        let err = service
            .validate_response_claims(&response)
            .unwrap_err()
            .to_string();
        assert!(err.contains("Destination"), "got: {err}");
    }

    #[tokio::test]
    async fn test_bearer_confirmation_rejects_recipient_mismatch() {
        let service = make_saml_service_with_expected_acs(Some("https://sp.example.com/acs"));
        let response = binding_test_response(
            Some("https://sp.example.com/acs"),
            Some("https://evil.example.com/acs"),
        );
        assert!(service.validate_response_claims(&response).is_ok());
        let err = bearer_check(&service, &response).unwrap_err().to_string();
        assert!(err.contains("Recipient"), "got: {err}");
    }

    #[tokio::test]
    async fn test_validate_response_accepts_matching_destination_and_recipient() {
        let service = make_saml_service_with_expected_acs(Some("https://sp.example.com/acs"));
        // Trailing slash on one side must not break the match.
        let response = binding_test_response(
            Some("https://sp.example.com/acs/"),
            Some("https://sp.example.com/acs"),
        );
        assert!(service.validate_response_claims(&response).is_ok());
        assert!(bearer_check(&service, &response).is_ok());
    }

    /// `Destination` is on the Response, outside the signature when only the
    /// assertion is signed, and stays optional. The bearer `Recipient` is
    /// inside the signature and is required (GHSA-rppm-2gv9-j7rr).
    #[tokio::test]
    async fn test_destination_optional_but_bearer_recipient_required() {
        let service = make_saml_service_with_expected_acs(Some("https://sp.example.com/acs"));
        let response = binding_test_response(None, None);
        assert!(service.validate_response_claims(&response).is_ok());
        let err = bearer_check(&service, &response).unwrap_err().to_string();
        assert!(err.contains("has no Recipient"), "got: {err}");
    }

    /// Without a trusted absolute ACS URL (`AK_EXTERNAL_URL` unset) the
    /// `Recipient` path must be this provider's ACS path, possibly under a
    /// proxy prefix; the host is not known from trusted configuration and is
    /// not compared.
    #[tokio::test]
    async fn test_bearer_recipient_path_bound_when_no_expected_acs() {
        let mut config = make_test_saml_config();
        config.acs_url = "/api/v1/auth/sso/saml/provider-a/acs".to_string();
        let service = SamlService::with_config(
            PgPool::connect_lazy("postgres://invalid:invalid@localhost/invalid").unwrap(),
            config,
        );
        for accepted in [
            "https://sp.example.com/api/v1/auth/sso/saml/provider-a/acs",
            "http://localhost:8080/api/v1/auth/sso/saml/provider-a/acs/",
            "/api/v1/auth/sso/saml/provider-a/acs",
            "https://example.com/ak/api/v1/auth/sso/saml/provider-a/acs",
        ] {
            let response = binding_test_response(None, Some(accepted));
            assert!(bearer_check(&service, &response).is_ok(), "{accepted}");
        }
        for refused in [
            "https://sp.example.com/api/v1/auth/sso/saml/provider-b/acs",
            "https://sp.example.com/api/v1/auth/sso/saml/xprovider-a/acs",
            "https://sp.example.com/api/v1/auth/sso/saml/provider-a/acs/x",
            "https://sp.example.com/api/v1/auth/sso/saml/provider-a/acs?x=1",
            "https://sp.example.com/api/v1/auth/sso/saml/provider-a/acs#f",
            "ftp://sp.example.com/api/v1/auth/sso/saml/provider-a/acs",
            "//sp.example.com/api/v1/auth/sso/saml/provider-a/acs",
            "api/v1/auth/sso/saml/provider-a/acs",
            "",
        ] {
            let response = binding_test_response(None, Some(refused));
            let err = bearer_check(&service, &response).unwrap_err().to_string();
            assert!(err.contains("Recipient"), "{refused}: {err}");
        }
    }

    /// Every rule of the bearer confirmation, one at a time.
    #[tokio::test]
    async fn test_bearer_confirmation_rules() {
        let service = make_saml_service_with_expected_acs(Some("https://sp.example.com/acs"));
        let acs = Some("https://sp.example.com/acs");
        let cases: Vec<(&str, BearerConfirmation, &str)> = vec![
            (
                "other request",
                bearer("_other", acs),
                "different authentication request",
            ),
            (
                "no InResponseTo",
                BearerConfirmation {
                    in_response_to: None,
                    ..bearer("_req", acs)
                },
                "has no InResponseTo",
            ),
            (
                "no NotOnOrAfter",
                BearerConfirmation {
                    not_on_or_after: None,
                    ..bearer("_req", acs)
                },
                "has no NotOnOrAfter",
            ),
            (
                "expired",
                BearerConfirmation {
                    not_on_or_after: Some("2020-01-01T00:00:00Z".to_string()),
                    ..bearer("_req", acs)
                },
                "has expired",
            ),
            (
                "unreadable NotOnOrAfter",
                BearerConfirmation {
                    not_on_or_after: Some("tomorrow".to_string()),
                    ..bearer("_req", acs)
                },
                "not a valid time",
            ),
            (
                "NotBefore in the future",
                BearerConfirmation {
                    not_before: Some("2099-01-01T00:00:00Z".to_string()),
                    ..bearer("_req", acs)
                },
                "not yet valid",
            ),
            (
                "unreadable NotBefore",
                BearerConfirmation {
                    not_before: Some("soon".to_string()),
                    ..bearer("_req", acs)
                },
                "not a valid time",
            ),
        ];
        for (case, confirmation, expected) in cases {
            let mut response = binding_test_response(None, None);
            response.assertion.as_mut().unwrap().bearer_confirmations = vec![confirmation];
            let err = bearer_check(&service, &response)
                .expect_err(case)
                .to_string();
            assert!(err.contains(expected), "{case}: {err}");
        }

        // No bearer confirmation at all.
        let mut response = binding_test_response(None, None);
        response
            .assertion
            .as_mut()
            .unwrap()
            .bearer_confirmations
            .clear();
        let err = bearer_check(&service, &response).unwrap_err().to_string();
        assert!(err.contains("no bearer SubjectConfirmationData"), "{err}");

        // One good confirmation among bad ones is enough, and the first
        // failure is what a refusal reports.
        let mut response = binding_test_response(None, None);
        response.assertion.as_mut().unwrap().bearer_confirmations =
            vec![bearer("_other", acs), bearer("_req", acs)];
        assert!(bearer_check(&service, &response).is_ok());
    }

    /// The assertion stays usable until the earlier of the two
    /// `NotOnOrAfter` values, which is how long the replay cache keeps it.
    #[tokio::test]
    async fn test_bearer_confirmation_usable_until_earlier_expiry() {
        let service = make_saml_service_with_expected_acs(Some("https://sp.example.com/acs"));
        let mut response = binding_test_response(None, Some("https://sp.example.com/acs"));
        let assertion = response.assertion.as_mut().unwrap();
        assertion.bearer_confirmations[0].not_on_or_after = Some("2098-01-01T00:00:00Z".into());
        assertion.not_on_or_after = Some("2097-01-01T00:00:00Z".into());
        let until = bearer_check(&service, &response).expect("valid");
        assert_eq!(until.to_rfc3339(), "2097-01-01T00:00:00+00:00");

        let assertion = response.assertion.as_mut().unwrap();
        assertion.not_on_or_after = None;
        let until = bearer_check(&service, &response).expect("valid");
        assert_eq!(until.to_rfc3339(), "2098-01-01T00:00:00+00:00");
    }

    /// All four SAML time checks allow 120 s of clock skew between the IdP
    /// and AK: a bound just inside the allowance is accepted, one just
    /// outside is refused, and the refusal names the bound, the server time
    /// and the allowance so clock drift can be told apart from replay.
    #[tokio::test]
    async fn test_saml_times_allow_clock_skew() {
        let service = make_saml_service_with_expected_acs(Some("https://sp.example.com/acs"));
        let acs = Some("https://sp.example.com/acs");
        let at = |secs: i64| {
            (chrono::Utc::now() + chrono::Duration::seconds(secs))
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string()
        };
        let refused = |err: String, what: &str| {
            assert!(err.contains(what), "{err}");
            assert!(err.contains("server time"), "{err}");
            assert!(err.contains("clock skew 120 s"), "{err}");
        };

        // Conditions NotBefore: the IdP clock is ahead of AK.
        for (secs, accepted) in [(100, true), (140, false)] {
            let mut response = binding_test_response(None, acs);
            response.assertion.as_mut().unwrap().not_before = Some(at(secs));
            match service.validate_response_claims(&response) {
                Ok(()) => assert!(accepted, "Conditions NotBefore now+{secs}s accepted"),
                Err(e) if !accepted => refused(e.to_string(), "not yet valid"),
                Err(e) => panic!("Conditions NotBefore now+{secs}s refused: {e}"),
            }
        }
        // Conditions NotOnOrAfter: AK's clock is ahead of the IdP.
        for (secs, accepted) in [(-100, true), (-140, false)] {
            let mut response = binding_test_response(None, acs);
            response.assertion.as_mut().unwrap().not_on_or_after = Some(at(secs));
            match service.validate_response_claims(&response) {
                Ok(()) => assert!(accepted, "Conditions NotOnOrAfter now{secs}s accepted"),
                Err(e) if !accepted => refused(e.to_string(), "has expired"),
                Err(e) => panic!("Conditions NotOnOrAfter now{secs}s refused: {e}"),
            }
        }
        // SubjectConfirmationData NotBefore.
        for (secs, accepted) in [(100, true), (140, false)] {
            let mut response = binding_test_response(None, None);
            response.assertion.as_mut().unwrap().bearer_confirmations = vec![BearerConfirmation {
                not_before: Some(at(secs)),
                ..bearer("_req", acs)
            }];
            match bearer_check(&service, &response) {
                Ok(_) => assert!(accepted, "SCD NotBefore now+{secs}s accepted"),
                Err(e) if !accepted => refused(e.to_string(), "not yet valid"),
                Err(e) => panic!("SCD NotBefore now+{secs}s refused: {e}"),
            }
        }
        // SubjectConfirmationData NotOnOrAfter.
        for (secs, accepted) in [(-100, true), (-140, false)] {
            let mut response = binding_test_response(None, None);
            response.assertion.as_mut().unwrap().bearer_confirmations = vec![BearerConfirmation {
                not_on_or_after: Some(at(secs)),
                ..bearer("_req", acs)
            }];
            match bearer_check(&service, &response) {
                Ok(_) => assert!(accepted, "SCD NotOnOrAfter now{secs}s accepted"),
                Err(e) if !accepted => refused(e.to_string(), "has expired"),
                Err(e) => panic!("SCD NotOnOrAfter now{secs}s refused: {e}"),
            }
        }
    }

    /// A `Conditions` time that is present but cannot be read refuses the
    /// Response; it is no longer skipped (GHSA-rppm-2gv9-j7rr). A value with
    /// fractional seconds or without a zone is read as UTC.
    #[tokio::test]
    async fn test_conditions_times_fail_closed_when_unreadable() {
        let service = make_saml_service_with_expected_acs(None);
        for (not_before, not_on_or_after) in [
            (Some("yesterday"), None),
            (None, Some("2099-13-45T00:00:00Z")),
            (None, Some("")),
        ] {
            let mut response = binding_test_response(None, None);
            let assertion = response.assertion.as_mut().unwrap();
            assertion.not_before = not_before.map(String::from);
            assertion.not_on_or_after = not_on_or_after.map(String::from);
            let err = service
                .validate_response_claims(&response)
                .expect_err("unreadable time refused")
                .to_string();
            assert!(err.contains("not a valid time"), "{err}");
        }
        let mut response = binding_test_response(None, None);
        let assertion = response.assertion.as_mut().unwrap();
        assertion.not_before = Some("2020-01-01T00:00:00.123Z".into());
        assertion.not_on_or_after = Some("2099-12-31T23:59:59".into());
        assert!(service.validate_response_claims(&response).is_ok());
    }

    /// The parser reads bearer confirmation data only from a bearer
    /// `<SubjectConfirmation>` of the assertion's own `<Subject>`.
    #[tokio::test]
    async fn test_parser_reads_only_bearer_confirmations_of_the_subject() {
        let service = make_test_saml_service();
        let confirmation = |method: &str, irt: &str| {
            format!(
                r#"<saml:SubjectConfirmation Method="{method}"><saml:SubjectConfirmationData InResponseTo="{irt}" Recipient="{TEST_ACS_URL}" NotOnOrAfter="2099-12-31T23:59:59Z"/></saml:SubjectConfirmation>"#
            )
        };
        let holder = confirmation("urn:oasis:names:tc:SAML:2.0:cm:holder-of-key", "_hok");
        let bearer_one = confirmation(BEARER_CONFIRMATION_METHOD, "_one");
        let xml = sample_saml_response_xml().replace(
            "</saml:NameID>\n        </saml:Subject>",
            &format!(
                "</saml:NameID>{holder}{bearer_one}</saml:Subject><saml:Advice>{}</saml:Advice>",
                confirmation(BEARER_CONFIRMATION_METHOD, "_advice")
            ),
        );
        assert!(xml.contains("_advice"), "fixture guard");
        let assertion = service
            .parse_saml_response(&xml)
            .expect("parse")
            .assertion
            .expect("assertion");
        let ids: Vec<_> = assertion
            .bearer_confirmations
            .iter()
            .map(|c| c.in_response_to.clone().unwrap_or_default())
            .collect();
        assert_eq!(ids, vec!["_one".to_string()]);
    }

    #[tokio::test]
    async fn test_parser_extracts_destination_and_recipient() {
        let service = make_test_saml_service();
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                ID="_response123"
                InResponseTo="_request456"
                Destination="https://sp.example.com/api/v1/auth/sso/saml/x/acs"
                Version="2.0">
    <saml:Issuer>https://idp.example.com</saml:Issuer>
    <samlp:Status>
        <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
    </samlp:Status>
    <saml:Assertion ID="_assertion789" Version="2.0">
        <saml:Issuer>https://idp.example.com</saml:Issuer>
        <saml:Subject>
            <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">john.doe@example.com</saml:NameID>
            <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
                <saml:SubjectConfirmationData Recipient="https://sp.example.com/api/v1/auth/sso/saml/x/acs" NotOnOrAfter="2099-12-31T23:59:59Z"/>
            </saml:SubjectConfirmation>
        </saml:Subject>
    </saml:Assertion>
</samlp:Response>"#;
        let response = service.parse_saml_response(xml).unwrap();
        assert_eq!(
            response.destination.as_deref(),
            Some("https://sp.example.com/api/v1/auth/sso/saml/x/acs")
        );
        let assertion = response.assertion.expect("assertion present");
        assert_eq!(
            assertion.bearer_confirmations,
            vec![BearerConfirmation {
                recipient: Some("https://sp.example.com/api/v1/auth/sso/saml/x/acs".to_string()),
                not_on_or_after: Some("2099-12-31T23:59:59Z".to_string()),
                ..Default::default()
            }]
        );
    }

    /// Build an otherwise-valid SAML response XML string, optionally carrying
    /// an `InResponseTo` attribute. Success status, correct issuer + audience,
    /// unsigned (tests sign it with `sign_assertion` when they need to).
    fn valid_saml_response_xml(in_response_to: Option<&str>) -> String {
        let irt_attr = in_response_to
            .map(|v| format!(r#" InResponseTo="{v}""#))
            .unwrap_or_default();
        // A fresh assertion ID each time: an accepted assertion stays in the
        // replay cache until it expires.
        let assertion_id = format!("_a{}", Uuid::new_v4().simple());
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                ID="_response123"{irt_attr}
                Version="2.0">
    <saml:Issuer>https://idp.example.com</saml:Issuer>
    <samlp:Status>
        <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
    </samlp:Status>
    <saml:Assertion ID="{assertion_id}" Version="2.0">
        <saml:Issuer>https://idp.example.com</saml:Issuer>
        <saml:Subject>
            <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">john.doe@example.com</saml:NameID>
            <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
                <saml:SubjectConfirmationData{irt_attr} Recipient="{TEST_ACS_URL}" NotOnOrAfter="2099-12-31T23:59:59Z"/>
            </saml:SubjectConfirmation>
        </saml:Subject>
        <saml:Conditions NotBefore="2020-01-01T00:00:00Z" NotOnOrAfter="2099-12-31T23:59:59Z">
            <saml:AudienceRestriction>
                <saml:Audience>artifact-keeper</saml:Audience>
            </saml:AudienceRestriction>
        </saml:Conditions>
    </saml:Assertion>
</samlp:Response>"#
        )
    }

    fn make_db_saml_service(pool: PgPool) -> SamlService {
        // sp_acs_url None so these tests isolate the InResponseTo machinery.
        let mut config = make_test_saml_config();
        config.idp_certificate = Some(test_idp().cert_pem.clone());
        SamlService::with_config(pool, config).for_provider(TEST_PROVIDER_ID)
    }

    /// The stored configuration the DB-backed test services serve.
    const TEST_PROVIDER_ID: Uuid = Uuid::from_u128(0x5a41_0000_0000_4000_8000_0000_0000_0001);

    /// The ACS URL of [`make_test_saml_config`].
    const TEST_ACS_URL: &str = "http://localhost:8080/auth/saml/acs";

    /// A pending SAML request started at [`TEST_PROVIDER_ID`]; returns its id.
    async fn pending_request(pool: &PgPool) -> String {
        let request_id = format!("_id{}", Uuid::new_v4());
        crate::services::auth_config_service::AuthConfigService::create_sso_session_with_state(
            pool,
            "saml",
            TEST_PROVIDER_ID,
            &request_id,
        )
        .await
        .expect("create sso session with state");
        request_id
    }

    // =======================================================================
    // Signed test Responses (GHSA-f7q7-mc6v-49rg)
    // =======================================================================

    /// Put a signature template for the first `<{tag} ...>` element of `xml`
    /// right after that element's `<saml:Issuer>`, referencing its `ID`.
    fn with_signature_template(xml: &str, tag: &str) -> String {
        let start = xml.find(&format!("<{tag} ")).expect("element present");
        let id_start = start + xml[start..].find("ID=\"").expect("ID attribute") + 4;
        let id_end = id_start + xml[id_start..].find('"').expect("closing quote");
        let issuer_close = "</saml:Issuer>";
        let insert_at =
            start + xml[start..].find(issuer_close).expect("Issuer") + issuer_close.len();
        format!(
            "{}{}{}",
            &xml[..insert_at],
            signature_template(&xml[id_start..id_end]),
            &xml[insert_at..]
        )
    }

    /// `xml` with its assertion signed by the test IdP.
    fn sign_assertion(xml: &str) -> String {
        sign_with_key(
            &test_idp().key_pem,
            &with_signature_template(xml, "saml:Assertion"),
        )
    }

    /// `xml` with its Response element signed by the test IdP (the assertion
    /// itself carries no signature).
    fn sign_response(xml: &str) -> String {
        sign_with_key(
            &test_idp().key_pem,
            &with_signature_template(xml, "samlp:Response"),
        )
    }

    /// A service with the test IdP certificate and the given flag value.
    fn service_with_certificate(require_signed_assertions: bool) -> SamlService {
        let mut config = make_test_saml_config();
        config.idp_certificate = Some(test_idp().cert_pem.clone());
        config.require_signed_assertions = require_signed_assertions;
        SamlService::with_config(
            PgPool::connect_lazy("postgres://invalid:invalid@localhost/invalid").unwrap(),
            config,
        )
    }

    /// Parse and fully validate `xml` (claims and signature) with `service`.
    fn parse_and_validate(service: &SamlService, xml: &str) -> Result<()> {
        let response = service.parse_saml_response(xml)?;
        service.validate_response(&response, xml)
    }

    #[tokio::test]
    async fn signed_assertion_accepted_with_either_flag_value() {
        let xml = sign_assertion(&sample_saml_response_xml());
        for flag in [true, false] {
            parse_and_validate(&service_with_certificate(flag), &xml).unwrap_or_else(|e| {
                panic!("signed assertion, require_signed_assertions={flag}: {e}")
            });
        }
    }

    #[tokio::test]
    async fn signed_response_with_unsigned_assertion_accepted_with_either_flag_value() {
        // Response-level signing (the whole Response, assertion included, is
        // covered by one signature) is what several IdPs emit.
        let xml = sign_response(&sample_saml_response_xml());
        assert_eq!(xml.matches("<ds:Signature ").count(), 1);
        for flag in [true, false] {
            parse_and_validate(&service_with_certificate(flag), &xml).unwrap_or_else(|e| {
                panic!("signed Response, require_signed_assertions={flag}: {e}")
            });
        }
    }

    #[tokio::test]
    async fn unsigned_response_refused_with_either_flag_value() {
        let xml = sample_saml_response_xml();
        assert!(!xml.contains("Signature"));
        for flag in [true, false] {
            let err = parse_and_validate(&service_with_certificate(flag), &xml)
                .expect_err("an unsigned Response must be refused");
            assert!(
                err.to_string().contains("Signature"),
                "require_signed_assertions={flag}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn response_signed_by_another_key_refused() {
        let other = generate_test_idp("another IdP");
        let template = with_signature_template(&sample_saml_response_xml(), "saml:Assertion");
        let xml = sign_with_key(&other.key_pem, &template);
        for flag in [true, false] {
            let err = parse_and_validate(&service_with_certificate(flag), &xml)
                .expect_err("a signature by a key other than the IdP's must be refused");
            assert!(
                err.to_string().contains("signature verification"),
                "require_signed_assertions={flag}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn assertion_changed_after_signing_refused() {
        let xml = sign_assertion(&sample_saml_response_xml())
            .replace("john.doe@example.com", "someone.else@example.com");
        for flag in [true, false] {
            let err = parse_and_validate(&service_with_certificate(flag), &xml)
                .expect_err("a modified signed assertion must be refused");
            assert!(
                err.to_string().contains("SAML signature verification"),
                "require_signed_assertions={flag}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn signed_assertion_plus_unsigned_injected_assertion_refused() {
        // The signed assertion is moved into `<samlp:Extensions>` and an
        // unsigned one takes its place as the Response's child: the
        // assertion the parser would consume is not the signed one. It is
        // refused for its position, whatever the assertion count.
        let signed = sign_assertion(&sample_saml_response_xml());
        let (start, end) = assertion_span(&signed);
        let xml = format!(
            "{}<samlp:Extensions>{}</samlp:Extensions>{}{}",
            &signed[..start],
            &signed[start..end],
            unsigned_admin_assertion(),
            &signed[end..]
        );
        for flag in [true, false] {
            let err = parse_and_validate(&service_with_certificate(flag), &xml)
                .expect_err("an unsigned assertion next to a moved signed one must be refused");
            assert!(
                err.to_string()
                    .contains("the Assertion is not a direct child of the Response element"),
                "require_signed_assertions={flag}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn signature_over_another_element_refused() {
        // A valid IdP signature that covers an element other than the
        // Response or the consumed assertion does not vouch for the assertion.
        let ext = format!(
            r#"<samlp:Extensions ID="_ext1"><saml:Issuer>https://idp.example.com</saml:Issuer>{}</samlp:Extensions>"#,
            signature_template("_ext1")
        );
        let xml = sample_saml_response_xml().replacen(
            "</saml:Issuer>",
            &format!("</saml:Issuer>{ext}"),
            1,
        );
        let xml = sign_with_key(&test_idp().key_pem, &xml);
        for flag in [true, false] {
            let err = parse_and_validate(&service_with_certificate(flag), &xml)
                .expect_err("a signature that does not cover the assertion must be refused");
            assert!(
                err.to_string()
                    .contains("does not cover the consumed assertion"),
                "require_signed_assertions={flag}: {err}"
            );
        }
    }

    // =======================================================================
    // Signature position (GHSA-xrrx-v8ph-qf6h)
    // =======================================================================

    const NESTED_ERROR_ID: &str = "_errresp";
    const FORGED_NAME_ID: &str = "forged-admin@example.com";
    const SAML_NS_ATTRS: &str = r#"xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion""#;
    const SUCCESS_STATUS: &str = r#"<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>"#;

    /// Drop the XML declaration the signer may put in front, so a signed
    /// element can be embedded in another document verbatim.
    fn without_xml_declaration(xml: String) -> String {
        match xml.find("?>") {
            Some(end) if xml.starts_with("<?xml") => xml[end + 2..].trim_start().to_string(),
            _ => xml,
        }
    }

    /// An error Response (Responder / NoPassive, no assertion) answering
    /// `request_id`, signed at Response level by the test IdP on its own.
    fn idp_signed_error_response(request_id: &str) -> String {
        let template = format!(
            r#"<samlp:Response {SAML_NS_ATTRS} ID="{NESTED_ERROR_ID}" InResponseTo="{request_id}" Version="2.0" IssueInstant="2026-12-18T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer>{sig}<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:NoPassive"/></samlp:StatusCode></samlp:Status></samlp:Response>"#,
            sig = signature_template(NESTED_ERROR_ID)
        );
        without_xml_declaration(sign_with_key(&test_idp().key_pem, &template))
    }

    /// Byte range of the `<saml:Assertion>` element in `xml`.
    fn assertion_span(xml: &str) -> (usize, usize) {
        let start = xml.find("<saml:Assertion ").expect("assertion");
        let close = "</saml:Assertion>";
        (start, xml.find(close).expect("assertion end") + close.len())
    }

    /// The sample assertion, unsigned, for `FORGED_NAME_ID` in the Admins group.
    fn unsigned_admin_assertion() -> String {
        let sample = sample_saml_response_xml();
        let (start, end) = assertion_span(&sample);
        sample[start..end]
            .replace("_assertion789", "_forged")
            .replace("john.doe@example.com", FORGED_NAME_ID)
    }

    /// A document holding an IdP-signed error Response for `request_id`, a
    /// Success status and an unsigned assertion, in one of three layouts.
    fn nested_error_response_document(layout: &str, request_id: &str) -> String {
        let inner = idp_signed_error_response(request_id);
        let issuer = "<saml:Issuer>https://idp.example.com</saml:Issuer>";
        let assertion = unsigned_admin_assertion();
        match layout {
            "first-child" => format!(
                r#"<samlp:Response {SAML_NS_ATTRS} ID="_outer" Version="2.0">{inner}{issuer}{SUCCESS_STATUS}{assertion}</samlp:Response>"#
            ),
            "extensions" => format!(
                r#"<samlp:Response {SAML_NS_ATTRS} Version="2.0">{issuer}<samlp:Extensions>{inner}</samlp:Extensions>{SUCCESS_STATUS}{assertion}</samlp:Response>"#
            ),
            "non-response-root" => format!(
                r#"<x:Wrapper xmlns:x="urn:example:wrapper" {SAML_NS_ATTRS}>{inner}{issuer}{SUCCESS_STATUS}{assertion}</x:Wrapper>"#
            ),
            other => panic!("unknown layout {other}"),
        }
    }

    const NESTED_LAYOUTS: [&str; 3] = ["first-child", "extensions", "non-response-root"];

    /// The nested document is refused for both flag values, and for the
    /// structure, not for a later check it might happen to fail.
    fn assert_nested_error_response_refused(layout: &str) {
        let xml = nested_error_response_document(layout, "_request456");
        for flag in [true, false] {
            let err = parse_and_validate(&service_with_certificate(flag), &xml)
                .expect_err("a nested signed Response must not vouch for the assertion");
            assert!(
                err.to_string()
                    .contains("SAML response structure is not accepted"),
                "{layout}, require_signed_assertions={flag}: {err}"
            );
        }
    }

    fn verified_references(xml: &str) -> Vec<bergshamra::VerifiedReference> {
        let key = bergshamra::keys::loader::load_x509_cert_pem(test_idp().cert_pem.as_bytes())
            .expect("certificate");
        let mut keys_manager = bergshamra::KeysManager::new();
        keys_manager.add_key(key);
        let mut ctx = bergshamra::DsigContext::new(keys_manager);
        ctx.strict_verification = true;
        ctx.trusted_keys_only = true;
        match bergshamra::verify(&ctx, xml).expect("verify runs") {
            bergshamra::VerifyResult::Valid { references, .. } => references,
            bergshamra::VerifyResult::Invalid { reason } => panic!("invalid: {reason}"),
        }
    }

    #[tokio::test]
    async fn signed_error_response_alone_verifies_and_is_refused_for_its_status() {
        // The control for the nested tests: the embedded Response really is
        // validly signed by the IdP key, and on its own it is refused only
        // because it reports an error.
        let xml = idp_signed_error_response("_request456");
        let signed: Vec<_> = verified_references(&xml)
            .into_iter()
            .map(|r| r.uri)
            .collect();
        assert_eq!(signed, vec![format!("#{NESTED_ERROR_ID}")]);
        let err = parse_and_validate(&service_with_certificate(true), &xml)
            .expect_err("an error Response is refused");
        assert!(err.to_string().contains("status:Responder"), "{err}");
        assert!(
            err.to_string()
                .contains("(urn:oasis:names:tc:SAML:2.0:status:NoPassive)"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn nested_signed_error_response_does_not_vouch_for_sibling_assertion() {
        assert_nested_error_response_refused("first-child");
    }

    #[tokio::test]
    async fn nested_signed_error_response_in_extensions_does_not_vouch_for_sibling_assertion() {
        assert_nested_error_response_refused("extensions");
    }

    #[tokio::test]
    async fn non_response_root_with_signed_error_response_does_not_vouch_for_assertion() {
        assert_nested_error_response_refused("non-response-root");
    }

    #[tokio::test]
    async fn signature_over_nested_response_is_not_at_a_trusted_position() {
        // The signature check on its own, without the parser's structure
        // rules: a valid reference to a nested Response binds nothing, and a
        // document whose element is not a Response is refused outright.
        let xml = nested_error_response_document("first-child", "_request456");
        let ids = signed_ids_at_trusted_positions(&xml, &verified_references(&xml))
            .expect("the document element is a Response");
        assert!(ids.is_empty(), "{ids:?}");

        let xml = nested_error_response_document("non-response-root", "_request456");
        let err = signed_ids_at_trusted_positions(&xml, &verified_references(&xml))
            .expect_err("a non-Response document element is refused");
        assert!(err.to_string().contains("not a SAML Response"), "{err}");
    }

    #[tokio::test]
    async fn signature_positions_of_assertion_and_response_signing_are_trusted() {
        let xml = sign_assertion(&sample_saml_response_xml());
        let ids = signed_ids_at_trusted_positions(&xml, &verified_references(&xml)).unwrap();
        assert_eq!(ids, HashSet::from(["_assertion789".to_string()]));

        let xml = sign_response(&sample_saml_response_xml());
        let ids = signed_ids_at_trusted_positions(&xml, &verified_references(&xml)).unwrap();
        assert_eq!(ids, HashSet::from(["_response123".to_string()]));
    }

    #[tokio::test]
    async fn parser_reads_status_and_issuer_only_from_the_document_element() {
        // A second-level StatusCode (the sub-status) and an Issuer or
        // StatusMessage below another element are not the Response's own.
        let xml = format!(
            r#"<samlp:Response {SAML_NS_ATTRS} ID="_r1"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Extensions><saml:Issuer>https://evil.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/><samlp:StatusMessage>nested</samlp:StatusMessage></samlp:Status></samlp:Extensions><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:StatusCode></samlp:Status></samlp:Response>"#
        );
        let response = make_test_saml_service()
            .parse_saml_response(&xml)
            .expect("parses");
        assert_eq!(response.id, "_r1");
        assert_eq!(response.issuer, "https://idp.example.com");
        assert_eq!(
            response.status_code,
            "urn:oasis:names:tc:SAML:2.0:status:Responder"
        );
        assert!(response.status_message.is_none());
    }

    #[tokio::test]
    async fn parser_refuses_misplaced_response_and_assertion_elements() {
        let assertion = unsigned_admin_assertion();
        let cases = [
            (
                format!(
                    r#"<samlp:Response {SAML_NS_ATTRS}><saml:Advice>{assertion}</saml:Advice></samlp:Response>"#
                ),
                "not a direct child",
            ),
            (
                format!(
                    r#"<samlp:Response {SAML_NS_ATTRS}><samlp:Response ID="_inner"/>{assertion}</samlp:Response>"#
                ),
                "nested inside the document",
            ),
            (
                format!(
                    r#"<x:Wrapper xmlns:x="urn:example:wrapper" {SAML_NS_ATTRS}>{assertion}</x:Wrapper>"#
                ),
                "not a SAML Response",
            ),
            (
                format!(
                    r#"<samlp:Response {SAML_NS_ATTRS} ID="_a"/><samlp:Response {SAML_NS_ATTRS} ID="_b"/>"#
                ),
                "more than one top-level element",
            ),
        ];
        for (xml, reason) in cases {
            let err = make_test_saml_service()
                .parse_saml_response(&xml)
                .expect_err("misplaced element refused");
            assert!(err.to_string().contains(reason), "{reason}: {err}");
        }
    }

    /// Response shapes as common IdPs emit them: prefixes, namespace
    /// declarations and where the signature goes. `{response_sig}` and
    /// `{assertion_sig}` mark where each signature template goes.
    fn idp_response_shape(idp: &str) -> String {
        // Every one of them sends a bearer SubjectConfirmationData naming the
        // request, the ACS URL and a NotOnOrAfter.
        let subject = |p: &str| {
            format!(
                r#"<{p}Subject><{p}NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">john.doe@example.com</{p}NameID><{p}SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><{p}SubjectConfirmationData InResponseTo="_request456" NotOnOrAfter="2099-12-31T23:59:59Z" Recipient="{TEST_ACS_URL}"/></{p}SubjectConfirmation></{p}Subject><{p}Conditions NotBefore="2020-01-01T00:00:00Z" NotOnOrAfter="2099-12-31T23:59:59Z"><{p}AudienceRestriction><{p}Audience>artifact-keeper</{p}Audience></{p}AudienceRestriction></{p}Conditions><{p}AttributeStatement><{p}Attribute Name="groups"><{p}AttributeValue>Developers</{p}AttributeValue></{p}Attribute></{p}AttributeStatement>"#
            )
        };
        let p = "urn:oasis:names:tc:SAML:2.0:protocol";
        let a = "urn:oasis:names:tc:SAML:2.0:assertion";
        let success = "urn:oasis:names:tc:SAML:2.0:status:Success";
        match idp {
            // Okta: saml2p / saml2 prefixes, namespaces declared again on
            // the children.
            "okta" => format!(
                r#"<?xml version="1.0" encoding="UTF-8"?><saml2p:Response xmlns:saml2p="{p}" ID="_okta_r" InResponseTo="_request456" Version="2.0"><saml2:Issuer xmlns:saml2="{a}">https://idp.example.com</saml2:Issuer>{{response_sig}}<saml2p:Status xmlns:saml2p="{p}"><saml2p:StatusCode Value="{success}"/></saml2p:Status><saml2:Assertion xmlns:saml2="{a}" ID="_okta_a" Version="2.0"><saml2:Issuer>https://idp.example.com</saml2:Issuer>{{assertion_sig}}{}</saml2:Assertion></saml2p:Response>"#,
                subject("saml2:")
            ),
            // Entra ID and ADFS: unprefixed assertion elements in a default
            // namespace, the Response Issuer declares its own namespace.
            "entra" => format!(
                r#"<samlp:Response xmlns:samlp="{p}" ID="_entra_r" Version="2.0" InResponseTo="_request456"><Issuer xmlns="{a}">https://idp.example.com</Issuer>{{response_sig}}<samlp:Status><samlp:StatusCode Value="{success}"/></samlp:Status><Assertion xmlns="{a}" ID="_entra_a" Version="2.0"><Issuer>https://idp.example.com</Issuer>{{assertion_sig}}{}</Assertion></samlp:Response>"#,
                subject("")
            ),
            // Keycloak: both prefixes on the Response, the assertion
            // declares the assertion namespace as its default as well.
            "keycloak" => format!(
                r#"<samlp:Response xmlns:samlp="{p}" xmlns:saml="{a}" ID="_kc_r" InResponseTo="_request456" Version="2.0"><saml:Issuer>https://idp.example.com</saml:Issuer>{{response_sig}}<samlp:Status><samlp:StatusCode Value="{success}"/></samlp:Status><saml:Assertion xmlns="{a}" ID="_kc_a" Version="2.0"><saml:Issuer>https://idp.example.com</saml:Issuer>{{assertion_sig}}{}</saml:Assertion></samlp:Response>"#,
                subject("saml:")
            ),
            // Pretty-printed, as Shibboleth, ADFS and PingFederate send it: an
            // XML declaration and a comment before the document element, a
            // comment after it, a Success status carrying a sub-status, and
            // two AttributeStatements.
            "indented" => r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- issued by the test IdP -->
<saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"
                 ID="_ind_r" InResponseTo="_request456" Version="2.0">
    <saml2:Issuer xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion">https://idp.example.com</saml2:Issuer>
    {response_sig}
    <saml2p:Status>
        <saml2p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success">
            <saml2p:StatusCode Value="urn:example:status:detail"/>
        </saml2p:StatusCode>
    </saml2p:Status>
    <saml2:Assertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="_ind_a" Version="2.0">
        <saml2:Issuer>https://idp.example.com</saml2:Issuer>
        {assertion_sig}
        <saml2:Subject>
            <saml2:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">john.doe@example.com</saml2:NameID>
            <saml2:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
                <saml2:SubjectConfirmationData InResponseTo="_request456"
                                               NotOnOrAfter="2099-12-31T23:59:59Z"
                                               Recipient="http://localhost:8080/auth/saml/acs"/>
            </saml2:SubjectConfirmation>
        </saml2:Subject>
        <saml2:Conditions NotBefore="2020-01-01T00:00:00Z" NotOnOrAfter="2099-12-31T23:59:59Z">
            <saml2:AudienceRestriction>
                <saml2:Audience>artifact-keeper</saml2:Audience>
            </saml2:AudienceRestriction>
        </saml2:Conditions>
        <saml2:AttributeStatement>
            <saml2:Attribute Name="groups">
                <saml2:AttributeValue>Developers</saml2:AttributeValue>
            </saml2:Attribute>
        </saml2:AttributeStatement>
        <saml2:AttributeStatement>
            <saml2:Attribute Name="email">
                <saml2:AttributeValue>john.doe@example.com</saml2:AttributeValue>
            </saml2:Attribute>
        </saml2:AttributeStatement>
    </saml2:Assertion>
</saml2p:Response>
<!-- end -->
"#
            .to_string(),
            other => panic!("unknown IdP shape {other}"),
        }
    }

    /// Sign `shape` the way an IdP would: the assertion first (its digest
    /// does not cover the Response's signature position), then the Response.
    fn sign_idp_shape(shape: &str, response_id: &str, assertion_id: &str, mode: &str) -> String {
        let key = &test_idp().key_pem;
        let (sign_response, sign_assertion) = match mode {
            "assertion" => (false, true),
            "response" => (true, false),
            _ => (true, true),
        };
        let mut xml = shape.to_string();
        if sign_assertion {
            xml = sign_with_key(
                key,
                &xml.replace("{assertion_sig}", &signature_template(assertion_id)),
            );
        }
        xml = xml.replace("{assertion_sig}", "");
        if sign_response {
            xml = sign_with_key(
                key,
                &xml.replace("{response_sig}", &signature_template(response_id)),
            );
        }
        xml.replace("{response_sig}", "")
    }

    #[tokio::test]
    async fn common_idp_response_shapes_accepted_with_any_signing_mode() {
        let mut failures = Vec::new();
        for (idp, response_id, assertion_id) in [
            ("okta", "_okta_r", "_okta_a"),
            ("entra", "_entra_r", "_entra_a"),
            ("keycloak", "_kc_r", "_kc_a"),
            ("indented", "_ind_r", "_ind_a"),
        ] {
            for mode in ["assertion", "response", "both"] {
                let xml = sign_idp_shape(&idp_response_shape(idp), response_id, assertion_id, mode);
                assert_eq!(
                    xml.matches("SignatureValue>").count(),
                    if mode == "both" { 4 } else { 2 },
                    "{idp} {mode}: {xml}"
                );
                for flag in [true, false] {
                    let service = service_with_certificate(flag);
                    match service.parse_saml_response(&xml).and_then(|response| {
                        service.validate_response(&response, &xml)?;
                        service.validate_bearer_confirmation(
                            response.assertion.as_ref().expect("assertion"),
                            "_request456",
                            chrono::Utc::now(),
                        )?;
                        Ok(response)
                    }) {
                        Ok(response) => {
                            let assertion = response.assertion.expect("assertion");
                            assert_eq!(assertion.name_id, "john.doe@example.com");
                            assert_eq!(
                                response.status_code,
                                "urn:oasis:names:tc:SAML:2.0:status:Success"
                            );
                            assert_eq!(
                                assertion.attributes.get("groups"),
                                Some(&vec!["Developers".to_string()])
                            );
                            if idp == "indented" {
                                assert_eq!(
                                    response.status_detail.as_deref(),
                                    Some("urn:example:status:detail")
                                );
                                assert_eq!(
                                    assertion.attributes.get("email"),
                                    Some(&vec!["john.doe@example.com".to_string()])
                                );
                            }
                        }
                        Err(e) => failures.push(format!("{idp} {mode} flag={flag}: {e}")),
                    }
                }
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// DB level, through `authenticate_request` (the call `saml_acs` makes):
    /// each IdP shape, in each signing mode, signs in for its own pending
    /// request, and the same Response does not sign in a second time.
    #[tokio::test]
    async fn common_idp_response_shapes_log_in_through_authenticate_request() {
        use crate::api::handlers::test_db_helpers as db_helpers;
        let Some(pool) = db_helpers::try_pool().await else {
            return;
        };
        let service = make_db_saml_service(pool.clone());
        let mut failures = Vec::new();
        for (idp, response_id, assertion_id) in [
            ("okta", "_okta_r", "_okta_a"),
            ("entra", "_entra_r", "_entra_a"),
            ("keycloak", "_kc_r", "_kc_a"),
            ("indented", "_ind_r", "_ind_a"),
        ] {
            for mode in ["assertion", "response", "both"] {
                let request_id = pending_request(&pool).await;
                let unique_assertion = format!("{assertion_id}{}", Uuid::new_v4().simple());
                let shape = idp_response_shape(idp)
                    .replace("_request456", &request_id)
                    .replace(assertion_id, &unique_assertion);
                let xml = sign_idp_shape(&shape, response_id, &unique_assertion, mode);
                let b64 = base64_encode(xml.as_bytes());
                match service.authenticate_request(&b64).await {
                    Ok((user, consumed)) => {
                        assert_eq!(user.name_id, "john.doe@example.com");
                        assert_eq!(consumed, request_id);
                    }
                    Err(e) => failures.push(format!("{idp} {mode}: {e}")),
                }
                if service.authenticate_request(&b64).await.is_ok() {
                    failures.push(format!("{idp} {mode}: accepted a second time"));
                }
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[tokio::test]
    async fn signed_assertion_under_a_non_saml_response_root_refused_by_signature_position() {
        // The root's local name is `Response`, so the parser's structure
        // rules (local names only) accept it; only the namespace-aware
        // position check in the signature step refuses it, although the
        // assertion itself is genuinely signed.
        let xml = sign_assertion(&sample_saml_response_xml())
            .replace(
                "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\"",
                "<x:Response xmlns:x=\"urn:example\" xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\"",
            )
            .replace("</samlp:Response>", "</x:Response>");
        assert!(xml.contains("<x:Response"), "{xml}");
        for flag in [true, false] {
            let service = service_with_certificate(flag);
            service
                .parse_saml_response(&xml)
                .expect("the parser accepts the structure");
            let err = parse_and_validate(&service, &xml)
                .expect_err("a non-SAML document element must be refused");
            assert!(
                err.to_string()
                    .contains("the document element is not a SAML Response"),
                "require_signed_assertions={flag}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn empty_prefix_assertion_next_to_a_signed_one_refused() {
        // quick-xml reads `<:Assertion>` as an `Assertion`, uppsala as a
        // different, unprefixed name: the parser counts two assertions.
        let signed = sign_assertion(&sample_saml_response_xml());
        let (start, _) = assertion_span(&signed);
        let forged = unsigned_admin_assertion()
            .replace("<saml:Assertion ", "<:Assertion ")
            .replace("</saml:Assertion>", "</:Assertion>");
        let xml = format!("{}{forged}{}", &signed[..start], &signed[start..]);
        for flag in [true, false] {
            let err = parse_and_validate(&service_with_certificate(flag), &xml)
                .expect_err("a second, empty-prefix assertion must be refused");
            assert!(
                err.to_string().contains("contains 2 assertions"),
                "require_signed_assertions={flag}: {err}"
            );
        }
    }

    /// DB level, through `authenticate_request` (the call `saml_acs` makes):
    /// every layout is refused for both flag values, the pending request is
    /// not used up, and a genuine signed Response for it then logs in.
    #[tokio::test]
    async fn nested_signed_error_response_does_not_log_in_via_authenticate_request() {
        use crate::api::handlers::test_db_helpers as db_helpers;
        let Some(pool) = db_helpers::try_pool().await else {
            return;
        };
        for layout in NESTED_LAYOUTS {
            for flag in [true, false] {
                let request_id = format!("_id{}", Uuid::new_v4());
                crate::services::auth_config_service::AuthConfigService::create_sso_session_with_state(
                    &pool,
                    "saml",
                    TEST_PROVIDER_ID,
                    &request_id,
                )
                .await
                .expect("create sso session with state");
                let xml = nested_error_response_document(layout, &request_id);
                let mut config = make_test_saml_config();
                config.idp_certificate = Some(test_idp().cert_pem.clone());
                config.require_signed_assertions = flag;
                let service =
                    SamlService::with_config(pool.clone(), config).for_provider(TEST_PROVIDER_ID);
                let err = service
                    .authenticate_request(&base64_encode(xml.as_bytes()))
                    .await
                    .expect_err("the nested document must not log in");
                assert!(
                    err.to_string()
                        .contains("SAML response structure is not accepted"),
                    "{layout}, require_signed_assertions={flag}: {err}"
                );

                let genuine = sign_assertion(&valid_saml_response_xml(Some(&request_id)));
                let (user, consumed) = service
                    .authenticate_request(&base64_encode(genuine.as_bytes()))
                    .await
                    .expect("the pending request is still usable");
                assert_eq!(user.name_id, "john.doe@example.com");
                assert_eq!(consumed, request_id);
            }
        }
    }

    #[tokio::test]
    async fn unsigned_response_refused_when_idp_certificate_configured() {
        use crate::api::handlers::test_db_helpers as db_helpers;
        let Some(pool) = db_helpers::try_pool().await else {
            return;
        };

        // A pending AuthnRequest, so InResponseTo is satisfied.
        let request_id = format!("_id{}", Uuid::new_v4());
        crate::services::auth_config_service::AuthConfigService::create_sso_session_with_state(
            &pool,
            "saml",
            TEST_PROVIDER_ID,
            &request_id,
        )
        .await
        .expect("create sso session with state");

        let xml = valid_saml_response_xml(Some(&request_id));
        assert!(
            !xml.contains("Signature"),
            "the response carries no signature"
        );
        let b64 = base64_encode(xml.as_bytes());

        for flag in [true, false] {
            let mut config = make_test_saml_config();
            config.idp_certificate = Some(test_idp().cert_pem.clone());
            config.require_signed_assertions = flag;
            let service =
                SamlService::with_config(pool.clone(), config).for_provider(TEST_PROVIDER_ID);
            let err = service
                .authenticate_request(&b64)
                .await
                .expect_err("an unsigned Response must be refused");
            assert!(
                err.to_string().contains("Signature"),
                "require_signed_assertions={flag}: {err}"
            );
        }

        // The refused Response did not use up the pending request: the same
        // Response, signed, still logs in.
        let service = make_db_saml_service(pool.clone());
        let user = service
            .authenticate(&base64_encode(sign_assertion(&xml).as_bytes()))
            .await
            .expect("the signed Response authenticates");
        assert_eq!(user.name_id, "john.doe@example.com");
    }

    #[tokio::test]
    async fn test_authenticate_consumes_matching_in_response_to_and_rejects_replay() {
        use crate::api::handlers::test_db_helpers as db_helpers;
        let Some(pool) = db_helpers::try_pool().await else {
            return;
        };
        let provider_id = TEST_PROVIDER_ID;
        let request_id = format!("_id{}", Uuid::new_v4());
        crate::services::auth_config_service::AuthConfigService::create_sso_session_with_state(
            &pool,
            "saml",
            provider_id,
            &request_id,
        )
        .await
        .expect("create sso session with state");

        let service = make_db_saml_service(pool.clone());
        let b64 =
            base64_encode(sign_assertion(&valid_saml_response_xml(Some(&request_id))).as_bytes());

        // First delivery of the response consumes the pending request.
        let user = service.authenticate(&b64).await.expect("authenticate ok");
        assert_eq!(user.name_id, "john.doe@example.com");

        // Replaying the exact same response must fail: the session is gone.
        let replay = service.authenticate(&b64).await;
        assert!(replay.is_err(), "captured response replay must be rejected");
    }

    /// An assertion valid until 2099 is kept in the replay cache for at
    /// most a day: by then its pending request is long gone.
    #[tokio::test]
    async fn replay_cache_row_kept_at_most_a_day() {
        use crate::api::handlers::test_db_helpers as db_helpers;
        let Some(pool) = db_helpers::try_pool().await else {
            return;
        };
        let request_id = pending_request(&pool).await;
        let xml = sign_assertion(&valid_saml_response_xml(Some(&request_id)));
        assert!(xml.contains("NotOnOrAfter=\"2099-12-31T23:59:59Z\""));
        let assertion_id = xml
            .split("<saml:Assertion ID=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .expect("assertion ID")
            .to_string();
        make_db_saml_service(pool.clone())
            .authenticate(&base64_encode(xml.as_bytes()))
            .await
            .expect("signs in");
        let expires_at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
            "SELECT expires_at FROM saml_consumed_assertions \
             WHERE issuer = 'https://idp.example.com' AND assertion_id = $1",
        )
        .bind(&assertion_id)
        .fetch_one(&pool)
        .await
        .expect("recorded");
        let cap = chrono::Utc::now() + chrono::Duration::hours(24) + chrono::Duration::seconds(120);
        assert!(expires_at <= cap, "{expires_at} beyond {cap}");
        assert!(
            expires_at > cap - chrono::Duration::minutes(5),
            "{expires_at}"
        );
    }

    /// The replay-cache row outlives the window in which the assertion is
    /// accepted: its expiry plus the clock-skew allowance.
    #[tokio::test]
    async fn replay_cache_row_outlives_the_skewed_window() {
        use crate::api::handlers::test_db_helpers as db_helpers;
        let Some(pool) = db_helpers::try_pool().await else {
            return;
        };
        let request_id = pending_request(&pool).await;
        let until = chrono::Utc::now() + chrono::Duration::seconds(60);
        let until_text = until.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let xml =
            valid_saml_response_xml(Some(&request_id)).replace("2099-12-31T23:59:59Z", &until_text);
        assert!(!xml.contains("2099"), "fixture guard");
        let xml = sign_assertion(&xml);
        let assertion_id = xml
            .split("<saml:Assertion ID=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .expect("assertion ID")
            .to_string();
        make_db_saml_service(pool.clone())
            .authenticate(&base64_encode(xml.as_bytes()))
            .await
            .expect("signs in");
        let expires_at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
            "SELECT expires_at FROM saml_consumed_assertions \
             WHERE issuer = 'https://idp.example.com' AND assertion_id = $1",
        )
        .bind(&assertion_id)
        .fetch_one(&pool)
        .await
        .expect("recorded");
        let expected =
            parse_saml_time(&until_text, "test").unwrap() + chrono::Duration::seconds(120);
        assert_eq!(expires_at, expected, "row kept until NotOnOrAfter + skew");
    }

    #[tokio::test]
    async fn test_authenticate_rejects_unknown_in_response_to() {
        use crate::api::handlers::test_db_helpers as db_helpers;
        let Some(pool) = db_helpers::try_pool().await else {
            return;
        };
        let service = make_db_saml_service(pool.clone());
        // No session was ever created for this request id.
        let b64 = base64_encode(
            sign_assertion(&valid_saml_response_xml(Some("_id-never-issued-0000"))).as_bytes(),
        );
        let result = service.authenticate(&b64).await;
        assert!(
            result.is_err(),
            "response with an unknown InResponseTo must be rejected"
        );
    }

    #[tokio::test]
    async fn test_authenticate_rejects_absent_in_response_to() {
        use crate::api::handlers::test_db_helpers as db_helpers;
        let Some(pool) = db_helpers::try_pool().await else {
            return;
        };
        let service = make_db_saml_service(pool.clone());
        // Unsolicited (IdP-initiated) response: no InResponseTo at all.
        let b64 = base64_encode(sign_assertion(&valid_saml_response_xml(None)).as_bytes());
        let result = service.authenticate(&b64).await;
        assert!(
            result.is_err(),
            "unsolicited response without InResponseTo must be rejected"
        );
    }

    #[tokio::test]
    async fn test_create_sso_session_with_state_round_trips_and_consumes() {
        use crate::api::handlers::test_db_helpers as db_helpers;
        let Some(pool) = db_helpers::try_pool().await else {
            return;
        };
        let provider_id = Uuid::new_v4();
        let request_id = format!("_id{}", Uuid::new_v4());
        let session =
            crate::services::auth_config_service::AuthConfigService::create_sso_session_with_state(
                &pool,
                "saml",
                provider_id,
                &request_id,
            )
            .await
            .expect("create session with state");
        assert_eq!(session.state, request_id);
        assert_eq!(session.provider_id, provider_id);

        // Consume once -> ok.
        let consumed =
            crate::services::auth_config_service::AuthConfigService::validate_sso_session(
                &pool,
                &request_id,
            )
            .await
            .expect("first consume ok");
        assert_eq!(consumed.state, request_id);

        // Consume again -> the row is gone (single-use).
        let again = crate::services::auth_config_service::AuthConfigService::validate_sso_session(
            &pool,
            &request_id,
        )
        .await;
        assert!(again.is_err(), "state must be single-use");
    }

    // =======================================================================
    // #3167: placeholder address for an assertion with no email attribute
    //
    // `users.email` is VARCHAR(255) UNIQUE NOT NULL
    // (migrations/001_users.sql:8). The old placeholder was
    // `format!("{}@unknown", username)`, built from the username read off the
    // assertion -- i.e. BEFORE `get_or_create_user` runs it through
    // `generate_unique_username`. Two NameIDs whose username attribute
    // matched therefore got distinct usernames but the identical placeholder
    // address, and the second provisioning died on `users_email_key`.
    // =======================================================================

    /// A service whose username comes from an attribute rather than the NameID.
    ///
    /// This is load-bearing for the tests below. With the default
    /// `username_attr = "NameID"` the username *is* the NameID, so every
    /// fixture would co-vary and a username-keyed derivation would satisfy the
    /// whole suite -- which is exactly how the OIDC twin (#3161) came to ship
    /// with nine tests its own bug could pass. Reading the username from `uid`
    /// forces subject and username apart, so these tests can actually tell the
    /// two derivations apart.
    fn saml_service_keyed_on_uid() -> SamlService {
        let mut config = make_test_saml_config();
        config.username_attr = "uid".to_string();
        SamlService::with_config(
            PgPool::connect_lazy("postgres://invalid:invalid@localhost/invalid").unwrap(),
            config,
        )
    }

    /// Build an assertion carrying only the attributes these tests care about.
    fn assertion_with(name_id: &str, uid: &str, email: Option<&str>) -> SamlAssertion {
        let mut attributes = HashMap::new();
        attributes.insert("uid".to_string(), vec![uid.to_string()]);
        if let Some(email) = email {
            attributes.insert("email".to_string(), vec![email.to_string()]);
        }
        SamlAssertion {
            id: "_assertion".to_string(),
            issuer: "https://idp.example.com".to_string(),
            name_id: name_id.to_string(),
            name_id_format: None,
            bearer_confirmations: Vec::new(),
            session_index: None,
            not_before: None,
            not_on_or_after: None,
            audiences: Vec::new(),
            attributes,
        }
    }

    fn user_info(name_id: &str, uid: &str, email: Option<&str>) -> SamlUserInfo {
        saml_service_keyed_on_uid()
            .extract_user_info(&assertion_with(name_id, uid, email))
            .expect("assertion yields user info")
    }

    /// The #3167 shape exactly: two people in one directory whose username
    /// attribute happens to match, distinct NameIDs, neither assertion
    /// carrying an email attribute.
    #[tokio::test]
    async fn two_name_ids_sharing_a_username_attribute_get_distinct_emails() {
        let first = user_info("urn:idp:nameid:alice-0001", "alice", None);
        let second = user_info("urn:idp:nameid:alice-0002", "alice", None);

        assert_eq!(
            first.username, second.username,
            "fixture guard: both assertions must present the SAME username \
             attribute, or this test is not exercising the collision"
        );
        assert_ne!(
            first.name_id, second.name_id,
            "fixture guard: the two identities must differ by NameID"
        );

        assert!(!first.email.trim().is_empty(), "must store something");
        assert_ne!(
            first.email, second.email,
            "two distinct NameIDs must never derive the same placeholder \
             address: users.email is UNIQUE NOT NULL, so the second user's \
             INSERT dies on users_email_key and the login fails outright"
        );
    }

    /// The derivation must key on the NameID, not on the username.
    ///
    /// Covers the converse of the test above: keep the subject fixed and let
    /// the username attribute change, as it does whenever the directory
    /// renames someone. A username-keyed derivation hands that user a brand
    /// new address, and since re-login writes `email` back to the row, the
    /// address would churn on every rename.
    ///
    /// Taken together the two tests pin the key: substituting the username
    /// fails this one, and substituting anything per-login fails the
    /// stability test below.
    #[tokio::test]
    async fn derivation_keys_on_name_id_not_username() {
        let before = user_info("urn:idp:nameid:stable-0007", "old_uid", None).email;
        let after = user_info("urn:idp:nameid:stable-0007", "new_uid", None).email;

        assert_eq!(
            before, after,
            "one NameID must keep one address even when the username \
             attribute changes between logins"
        );
        assert!(
            !before.contains("old_uid") && !before.contains("new_uid"),
            "the address must not embed the username attribute at all: it is \
             self-settable at any IdP that maps it from a user-editable \
             directory field, which would make the collision targetable \
             rather than merely unlucky -- got {}",
            before
        );
    }

    /// Re-login writes `email` back to the row (see `get_or_create_user`). An
    /// unstable value would rewrite the user on every login, and on the
    /// provisioning path would mint a new account each time -- orphaning that
    /// user's uploads, quota and permissions.
    #[tokio::test]
    async fn same_name_id_gets_the_same_address_across_logins() {
        let first = user_info("urn:idp:nameid:frank-0006", "frank", None).email;
        let second = user_info("urn:idp:nameid:frank-0006", "frank", None).email;

        assert!(!first.trim().is_empty());
        assert_eq!(first, second);
    }

    /// Positive control: the fix must not disturb IdPs that DO assert email.
    #[tokio::test]
    async fn provider_supplied_email_attribute_is_stored_verbatim() {
        let user = user_info(
            "urn:idp:nameid:carol-0003",
            "carol",
            Some("carol@example.com"),
        );
        assert_eq!(user.email, "carol@example.com");
    }

    /// Some IdPs assert the attribute with an empty value rather than omitting
    /// it. That collides exactly the same way a missing one does.
    #[tokio::test]
    async fn blank_email_attribute_is_treated_as_missing() {
        let blank = user_info("urn:idp:nameid:dave-0004", "dave", Some("   "));
        let absent = user_info("urn:idp:nameid:erin-0005", "erin", None);

        assert!(!blank.email.trim().is_empty());
        assert_ne!(blank.email, absent.email);
        assert_eq!(
            blank.email,
            user_info("urn:idp:nameid:dave-0004", "dave", None).email,
            "a blank attribute must fall back to the same address the absent \
             case derives for that NameID"
        );
    }

    /// A NameID is opaque: IdPs emit long, non-ASCII, punctuation-heavy
    /// values, and transient formats emit URL-ish ones.
    #[tokio::test]
    async fn synthetic_address_fits_the_column_and_is_non_routable() {
        let hostile = format!("{}@evil.example/ unicode-\u{fc}\u{ef}", "x".repeat(400));
        let email = user_info(&hostile, "hostile", None).email;

        assert!(
            email.len() <= 255,
            "must fit users.email VARCHAR(255), got {} chars: {}",
            email.len(),
            email
        );
        assert_eq!(email.matches('@').count(), 1, "exactly one @: {}", email);
        assert!(
            email.ends_with("@no-email.saml.invalid"),
            "must land in a reserved, never-resolving domain rather than the \
             old resolvable `@unknown`: {}",
            email
        );
    }

    /// Sanitizing the NameID is lossy; the digest of the raw value is what
    /// keeps distinct subjects mapped to distinct addresses.
    #[tokio::test]
    async fn name_ids_that_sanitize_alike_still_differ() {
        assert_ne!(
            user_info("a b", "u1", None).email,
            user_info("a/b", "u2", None).email
        );
    }

    /// The default deployment reads the username straight off the NameID. The
    /// fix must hold there too -- and there the old code looks correct, which
    /// is why the bug survived review.
    #[tokio::test]
    async fn default_name_id_username_config_still_gets_distinct_addresses() {
        let svc = make_test_saml_service();
        let one = svc
            .extract_user_info(&assertion_with("urn:idp:nameid:g-1", "ignored", None))
            .expect("user info");
        let two = svc
            .extract_user_info(&assertion_with("urn:idp:nameid:g-2", "ignored", None))
            .expect("user info");

        assert_eq!(one.username, "urn:idp:nameid:g-1", "fixture guard");
        assert_ne!(one.email, two.email);
    }

    /// End-to-end against a real database, the shape from the issue: two SAML
    /// identities that collide on the username attribute and assert no email
    /// both provision.
    ///
    /// Before the fix the second `get_or_create_user` failed with
    ///   duplicate key value violates unique constraint "users_email_key"
    /// DB-backed; no-ops without `DATABASE_URL`.
    #[tokio::test]
    async fn two_saml_users_sharing_a_username_attribute_both_provision() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let mut config = make_test_saml_config();
        config.username_attr = "uid".to_string();
        let svc = SamlService::with_config(pool.clone(), config);

        // Namespaced per run so concurrent/repeat runs cannot collide with
        // each other -- and so cleanup below can never touch a real user.
        let run = Uuid::new_v4();
        let shared_uid = format!("collide_{}", run.simple());

        let mut created = Vec::new();
        for n in 1..=2 {
            let info = svc
                .extract_user_info(&assertion_with(
                    &format!("urn:idp:nameid:{}-{}", run.simple(), n),
                    &shared_uid,
                    None,
                ))
                .expect("user info");
            assert_eq!(info.username, shared_uid, "fixture guard: same username");

            match svc.get_or_create_user(&info).await {
                Ok(user) => created.push(user),
                Err(e) => {
                    for user in &created {
                        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user.id)
                            .execute(&pool)
                            .await;
                    }
                    panic!(
                        "provisioning SAML user {} of 2 with no email attribute failed: {}",
                        n, e
                    );
                }
            }
        }

        // The usernames diverge exactly as the issue describes...
        assert_ne!(created[0].id, created[1].id);
        assert_ne!(
            created[0].username, created[1].username,
            "generate_unique_username must have suffixed the second user"
        );
        // ...and the addresses must diverge with them, which is the fix.
        assert_ne!(created[0].email, created[1].email);

        for user in &created {
            sqlx::query!("DELETE FROM users WHERE id = $1", user.id)
                .execute(&pool)
                .await
                .unwrap();
        }
    }

    // =======================================================================
    // #3204: an empty NameID must never become the account key
    // =======================================================================

    /// An empty or whitespace-only NameID is rejected at the parse boundary
    /// (`extract_user_info`), before any identity is derived. The positive
    /// control in the same fixture proves a normal assertion still extracts —
    /// a "fix" that rejected every assertion would fail here too.
    #[tokio::test]
    async fn empty_name_id_rejected_at_extraction() {
        let svc = make_test_saml_service();

        for bad in ["", "   ", "\t\n"] {
            let result = svc.extract_user_info(&assertion_with(bad, "eve", None));
            let err = result.expect_err(&format!(
                "an assertion whose NameID is {bad:?} must be rejected: it would \
                 become external_id = '' and collapse identities"
            ));
            assert!(
                err.to_string().contains("NameID"),
                "rejection must name the NameID so operators can act on it: {err}"
            );
        }

        // Positive control: the same fixture with a real NameID extracts fine.
        let ok = svc
            .extract_user_info(&assertion_with("urn:idp:nameid:real-user", "eve", None))
            .expect("a normal assertion must still extract");
        assert_eq!(ok.name_id, "urn:idp:nameid:real-user");
    }

    /// The three XML shapes that all left `name_id` as `""` in the parsed
    /// assertion — element absent, element empty, element self-closing — must
    /// each fail extraction. Parsed through the real parser so the guard sees
    /// exactly what a live response produces.
    #[tokio::test]
    async fn empty_name_id_xml_shapes_all_rejected() {
        let svc = make_test_saml_service();
        let real = r#"<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">john.doe@example.com</saml:NameID>"#;
        let base = valid_saml_response_xml(Some("_req"));
        assert!(base.contains(real), "fixture guard: NameID line present");

        for (shape, replacement) in [
            ("empty element", "<saml:NameID></saml:NameID>"),
            ("self-closing element", "<saml:NameID/>"),
            ("whitespace only", "<saml:NameID>   </saml:NameID>"),
            ("element absent", ""),
        ] {
            let xml = base.replace(real, replacement);
            let assertion = svc
                .parse_saml_response(&xml)
                .expect("response parses")
                .assertion
                .expect("assertion present");
            assert!(
                assertion.name_id.trim().is_empty(),
                "fixture guard ({shape}): parser must yield an empty name_id, \
                 or this variant is not exercising the bug"
            );
            assert!(
                svc.extract_user_info(&assertion).is_err(),
                "{shape}: an assertion with no usable NameID must not extract"
            );
        }

        // Positive control: the unmodified response still extracts.
        let assertion = svc
            .parse_saml_response(&base)
            .expect("response parses")
            .assertion
            .expect("assertion present");
        let info = svc
            .extract_user_info(&assertion)
            .expect("the unmodified fixture must still extract");
        assert_eq!(info.name_id, "john.doe@example.com");
    }

    /// A transient-format NameID is "an opaque and temporary value"
    /// (SAML 2.0 Core §8.3.8) — a per-session handle that cannot key the
    /// durable `users.external_id` row. It must be rejected with an error
    /// naming the format. Persistent (§8.3.7), emailAddress, and absent
    /// formats (§8.3.1 leaves unspecified "to individual implementations",
    /// and AK's own NameIDPolicy requests unspecified) all stay accepted.
    #[tokio::test]
    async fn transient_name_id_format_rejected_stable_formats_accepted() {
        let svc = make_test_saml_service();

        let with_format = |format: Option<&str>| SamlAssertion {
            name_id_format: format.map(String::from),
            ..assertion_with("urn:idp:nameid:someone", "someone", None)
        };

        let err = svc
            .extract_user_info(&with_format(Some(
                "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
            )))
            .expect_err("a transient NameID is not a stable account identifier");
        assert!(
            err.to_string().contains("transient"),
            "rejection must name the transient format: {err}"
        );

        // Positive controls: every stable format still extracts.
        for ok_format in [
            Some("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"),
            Some("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"),
            Some("urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"),
            None,
        ] {
            svc.extract_user_info(&with_format(ok_format))
                .unwrap_or_else(|e| panic!("format {ok_format:?} must extract: {e}"));
        }
    }

    /// The lookup-layer guard: `get_or_create_user` is `pub` and is where the
    /// collapse physically happens (`WHERE external_id = $1`), so it must
    /// refuse an empty key even when handed a `SamlUserInfo` that bypassed
    /// `extract_user_info`. Before the fix this test provisioned a row with
    /// `external_id = ''` and a second empty-NameID "user" resolved to the
    /// SAME row — identity collapse. DB-backed; no-ops without DATABASE_URL.
    #[tokio::test]
    async fn empty_name_id_never_reaches_the_external_id_lookup() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let svc = SamlService::with_config(pool.clone(), make_test_saml_config());
        let run = Uuid::new_v4().simple().to_string();

        let info_with = |name_id: &str, tag: &str| SamlUserInfo {
            name_id: name_id.to_string(),
            name_id_format: None,
            session_index: None,
            username: format!("nameid3204_{run}_{tag}"),
            email: format!("nameid3204_{run}_{tag}@no-email.saml.invalid"),
            display_name: None,
            groups: Vec::new(),
            attributes: HashMap::new(),
        };

        // Two DIFFERENT people whose assertions both lost their NameID.
        let first = svc.get_or_create_user(&info_with("", "first")).await;
        let second = svc.get_or_create_user(&info_with("  ", "second")).await;

        // Cleanup before asserting, in case the guard is absent and rows were
        // created (scoped to this run's username prefix, never a real user).
        sqlx::query!(
            "DELETE FROM users WHERE auth_provider = 'saml' AND username LIKE $1",
            format!("nameid3204\\_{}\\_%", run)
        )
        .execute(&pool)
        .await
        .unwrap();

        assert!(
            first.is_err(),
            "an empty NameID must never be used as external_id: the first such \
             login provisions the '' row every later empty-NameID login resolves to"
        );
        assert!(
            second.is_err(),
            "a whitespace-only NameID is the same empty key and must be rejected"
        );

        // Positive control: two DISTINCT NameIDs provision two DISTINCT
        // accounts — a guard that simply rejected everything fails here.
        let alice = svc
            .get_or_create_user(&info_with(&format!("urn:idp:nameid:{run}-a"), "alice"))
            .await
            .expect("a real NameID must still provision");
        let bob = svc
            .get_or_create_user(&info_with(&format!("urn:idp:nameid:{run}-b"), "bob"))
            .await
            .expect("a second, distinct NameID must still provision");
        let collapsed = alice.id == bob.id;

        for id in [alice.id, bob.id] {
            let _ = sqlx::query!("DELETE FROM users WHERE id = $1", id)
                .execute(&pool)
                .await;
        }

        assert!(
            !collapsed,
            "distinct NameIDs must resolve to distinct accounts"
        );
    }

    /// End to end through the real login path (`authenticate`): a response
    /// whose assertion carries an empty NameID must fail after the
    /// InResponseTo session is validated — proving the rejection comes from
    /// the NameID guard, not from session machinery — and a normal response
    /// on a second session must still succeed. DB-backed.
    #[tokio::test]
    async fn authenticate_rejects_empty_name_id_end_to_end() {
        use crate::api::handlers::test_db_helpers as db_helpers;
        let Some(pool) = db_helpers::try_pool().await else {
            return;
        };
        let service = make_db_saml_service(pool.clone());
        let real = r#"<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">john.doe@example.com</saml:NameID>"#;

        // Attack arm: valid session, empty NameID.
        let request_id = format!("_id{}", Uuid::new_v4());
        crate::services::auth_config_service::AuthConfigService::create_sso_session_with_state(
            &pool,
            "saml",
            TEST_PROVIDER_ID,
            &request_id,
        )
        .await
        .expect("create sso session");
        let xml =
            valid_saml_response_xml(Some(&request_id)).replace(real, "<saml:NameID></saml:NameID>");
        assert!(!xml.contains("john.doe"), "fixture guard: NameID emptied");
        let err = service
            .authenticate(&base64_encode(sign_assertion(&xml).as_bytes()))
            .await
            .expect_err("an assertion with an empty NameID must not authenticate");
        assert!(
            err.to_string().contains("NameID"),
            "failure must be the NameID guard, not session machinery: {err}"
        );
        // The NameID is checked before anything is consumed, so the request
        // is still pending.
        let still_pending: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM sso_sessions WHERE state = $1")
                .bind(&request_id)
                .fetch_one(&pool)
                .await
                .expect("count");
        assert_eq!(
            still_pending, 1,
            "an empty NameID used up the pending request"
        );

        // Positive control: a normal response on a fresh session still logs in.
        let request_id2 = format!("_id{}", Uuid::new_v4());
        crate::services::auth_config_service::AuthConfigService::create_sso_session_with_state(
            &pool,
            "saml",
            TEST_PROVIDER_ID,
            &request_id2,
        )
        .await
        .expect("create second sso session");
        let ok = service
            .authenticate(&base64_encode(
                sign_assertion(&valid_saml_response_xml(Some(&request_id2))).as_bytes(),
            ))
            .await
            .expect("a normal federated login must still succeed");
        assert_eq!(ok.name_id, "john.doe@example.com");
    }

    // =======================================================================
    // Escaped text and attribute values (GHSA-cp5x-hq47-4mg3)
    // =======================================================================

    /// A Response whose NameID, groups, email and StatusMessage are spelled
    /// with entity references, character references and CDATA. The values
    /// in the comments are what an XML parser (and the c14n view the
    /// signature is verified over) reads.
    fn escaped_values_response_xml() -> String {
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                ID="_resp1" InResponseTo="_req&amp;1"
                Destination="https://sp.example.com/acs?a=1&amp;b=2">
    <saml:Issuer>https://idp.example.com/?x=1&amp;y=2</saml:Issuer>
    <samlp:Status>
        <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
        <samlp:StatusMessage>Caf&#233; &amp; <![CDATA[<b>]]> ok</samlp:StatusMessage>
    </samlp:Status>
    <saml:Assertion ID="_a1" Version="2.0">
        <saml:Subject>
            <saml:NameID>j&amp;smith&lt;x&gt;&apos;o&quot;-caf&#xE9;@corp.example</saml:NameID>
            <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
                <saml:SubjectConfirmationData InResponseTo="_req&amp;1" Recipient="https://sp.example.com/acs?a=1&amp;b=2"/>
            </saml:SubjectConfirmation>
        </saml:Subject>
        <saml:AttributeStatement>
            <saml:Attribute Name="groups">
                <saml:AttributeValue>R&amp;D Admins</saml:AttributeValue>
                <saml:AttributeValue>a &amp; b</saml:AttributeValue>
                <saml:AttributeValue><![CDATA[x<y & z]]></saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="e&#109;ail">
                <saml:AttributeValue>o&apos;neil@corp.example</saml:AttributeValue>
            </saml:Attribute>
        </saml:AttributeStatement>
    </saml:Assertion>
</samlp:Response>"#
            .to_string()
    }

    #[tokio::test]
    async fn test_parse_saml_response_text_keeps_entity_and_character_references() {
        let service = make_test_saml_service();
        let response = service
            .parse_saml_response(&escaped_values_response_xml())
            .expect("a response using only predefined references must parse");
        let assertion = response.assertion.expect("assertion");

        // The NameID is the account key: every reference must decode to its
        // character, so `j&smith` and `jsmith` stay distinct identities.
        assert_eq!(assertion.name_id, "j&smith<x>'o\"-caf\u{e9}@corp.example");
        assert_eq!(
            assertion.attributes.get("groups"),
            Some(&vec![
                "R&D Admins".to_string(),
                "a & b".to_string(),
                "x<y & z".to_string(),
            ]),
            "group values keep references, the blanks around them and CDATA"
        );
        assert_eq!(
            assertion.attributes.get("email"),
            Some(&vec!["o'neil@corp.example".to_string()]),
            "attribute names and values are both decoded"
        );
        assert_eq!(response.issuer, "https://idp.example.com/?x=1&y=2");
        assert_eq!(
            response.status_message.as_deref(),
            Some("Caf\u{e9} & <b> ok")
        );
    }

    #[tokio::test]
    async fn test_parse_saml_response_attribute_values_are_decoded() {
        let service = make_test_saml_service();
        let response = service
            .parse_saml_response(&escaped_values_response_xml())
            .expect("parse");
        assert_eq!(response.in_response_to.as_deref(), Some("_req&1"));
        assert_eq!(
            response.destination.as_deref(),
            Some("https://sp.example.com/acs?a=1&b=2")
        );
        assert_eq!(
            response.assertion.expect("assertion").bearer_confirmations,
            vec![BearerConfirmation {
                in_response_to: Some("_req&1".to_string()),
                recipient: Some("https://sp.example.com/acs?a=1&b=2".to_string()),
                ..Default::default()
            }]
        );
    }

    #[tokio::test]
    async fn test_parse_saml_response_text_line_endings_match_xml_parsing() {
        // A literal CR LF in element text is read as LF by any XML parser
        // (XML 1.0 section 2.11); a character reference keeps its CR.
        let service = make_test_saml_service();
        let xml = "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
                   xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">\
                   <saml:Assertion ID=\"_a1\"><saml:Subject>\
                   <saml:NameID>a\r\nb&#13;c</saml:NameID>\
                   </saml:Subject></saml:Assertion></samlp:Response>";
        let response = service.parse_saml_response(xml).expect("parse");
        assert_eq!(response.assertion.expect("assertion").name_id, "a\nb\rc");
    }

    #[tokio::test]
    async fn test_parse_saml_response_rejects_undeclared_entity_reference() {
        let service = make_test_saml_service();
        for (label, xml) in [
            (
                "text",
                escaped_values_response_xml().replace("R&amp;D", "R&custom;D"),
            ),
            (
                "attribute",
                escaped_values_response_xml().replace("_req&amp;1", "_req&custom;1"),
            ),
        ] {
            let err = service
                .parse_saml_response(&xml)
                .expect_err("an entity other than the five predefined ones must be refused");
            assert!(
                err.to_string().contains("custom"),
                "{label}: error names the reference: {err}"
            );
        }
    }

    #[tokio::test]
    async fn test_parse_saml_response_rejects_document_type_declaration() {
        // SAML messages carry no DTD. One could declare entities or default
        // attributes that the signature verifier's parser applies and this
        // parser does not, so the two would read different documents.
        let service = make_test_saml_service();
        let xml = format!(
            "<!DOCTYPE samlp:Response [<!ENTITY who \"admin\">]>{}",
            escaped_values_response_xml().replace("R&amp;D Admins", "&who;")
        );
        let err = service
            .parse_saml_response(&xml)
            .expect_err("a Response with a DOCTYPE must be refused");
        assert!(err.to_string().contains("DOCTYPE"), "{err}");
    }

    // =======================================================================
    // GHSA-rppm-2gv9-j7rr: a captured, IdP-signed assertion wrapped in a new
    // Response for another pending request. Self-contained so the same block
    // runs on the code before the fix.
    // =======================================================================
    mod saml_assertion_replay {
        use super::*;
        use crate::api::handlers::test_db_helpers as db_helpers;
        use crate::services::auth_config_service::AuthConfigService;

        const ACS: &str = "https://ak.example.com/api/v1/auth/sso/saml/x/acs";
        const ACS_PATH: &str = "/api/v1/auth/sso/saml/x/acs";
        const VICTIM: &str = "victim-admin@example.com";
        const NS: &str = r#"xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion""#;
        const SUCCESS: &str = r#"<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>"#;
        /// The stored configuration these services serve.
        const PROVIDER: Uuid = Uuid::from_u128(0x5a41_0000_0000_4000_8000_0000_0000_0002);

        fn sign(template: &str) -> String {
            let signed = sign_with_key(&test_idp().key_pem, template);
            match signed.find("<samlp:Response") {
                Some(i) => signed[i..].to_string(),
                None => signed,
            }
        }

        fn ts(offset_minutes: i64) -> String {
            (chrono::Utc::now() + chrono::Duration::minutes(offset_minutes))
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string()
        }

        /// What a real IdP sends for the victim's request `v`: Destination,
        /// a bearer SubjectConfirmationData with InResponseTo, Recipient and
        /// NotOnOrAfter, Conditions with a short window and the SP audience.
        /// `mode` is "assertion" (assertion-level signature only, the ADFS
        /// and Entra ID default), "response" or "both", signed the way an
        /// IdP does it: assertion first, then the Response. A fresh assertion
        /// ID every time.
        fn victim_response(v: &str, mode: &str) -> String {
            let (now, later) = (ts(-1), ts(5));
            let assertion_id = format!("_victim{}", Uuid::new_v4().simple());
            let shape = format!(
                r#"<samlp:Response {NS} ID="_victimresp" InResponseTo="{v}" Destination="{ACS}" Version="2.0" IssueInstant="{now}"><saml:Issuer>https://idp.example.com</saml:Issuer>{{response_sig}}{SUCCESS}<saml:Assertion ID="{assertion_id}" Version="2.0" IssueInstant="{now}"><saml:Issuer>https://idp.example.com</saml:Issuer>{{assertion_sig}}<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{VICTIM}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{v}" Recipient="{ACS}" NotOnOrAfter="{later}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{now}" NotOnOrAfter="{later}"><saml:AudienceRestriction><saml:Audience>artifact-keeper</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{now}" SessionIndex="_victim_session"/><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>{VICTIM}</saml:AttributeValue></saml:Attribute><saml:Attribute Name="groups"><saml:AttributeValue>Admins</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>"#
            );
            let mut xml = shape;
            if mode == "assertion" || mode == "both" {
                xml = sign(&xml.replace("{assertion_sig}", &signature_template(&assertion_id)));
            }
            xml = xml.replace("{assertion_sig}", "");
            if mode == "response" || mode == "both" {
                xml = sign(&xml.replace("{response_sig}", &signature_template("_victimresp")));
            }
            xml.replace("{response_sig}", "")
        }

        /// The assertion, cut byte for byte out of the victim's Response.
        fn cut_assertion(victim_xml: &str) -> String {
            let start = victim_xml
                .find("<saml:Assertion ")
                .expect("assertion start");
            let end = victim_xml.find("</saml:Assertion>").expect("assertion end")
                + "</saml:Assertion>".len();
            victim_xml[start..end].to_string()
        }

        /// A new, unsigned Response for request `r`, holding `assertion`.
        fn rewrap(assertion: &str, r: &str) -> String {
            format!(
                r#"<samlp:Response {NS} ID="_attackerresp" InResponseTo="{r}" Destination="{ACS}" Version="2.0" IssueInstant="{now}"><saml:Issuer>https://idp.example.com</saml:Issuer>{SUCCESS}{assertion}</samlp:Response>"#,
                now = ts(0)
            )
        }

        /// A service for [`PROVIDER`]; `acs` is the trusted absolute ACS URL
        /// (`AK_EXTERNAL_URL` set) or `None`.
        fn service(pool: PgPool, flag: bool, acs: Option<&str>) -> SamlService {
            let mut config = make_test_saml_config();
            config.idp_certificate = Some(test_idp().cert_pem.clone());
            config.require_signed_assertions = flag;
            config.acs_url = ACS_PATH.to_string();
            config.sp_acs_url = acs.map(str::to_string);
            SamlService::with_config(pool, config).for_provider(PROVIDER)
        }

        async fn pending(pool: &PgPool, provider_type: &str, provider_id: Uuid) -> String {
            let id = format!("_id{}", Uuid::new_v4());
            AuthConfigService::create_sso_session_with_state(pool, provider_type, provider_id, &id)
                .await
                .expect("create pending request");
            id
        }

        async fn is_pending(pool: &PgPool, state: &str) -> bool {
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM sso_sessions WHERE state = $1")
                .bind(state)
                .fetch_one(pool)
                .await
                .expect("count")
                == 1
        }

        async fn submit(svc: &SamlService, xml: &str) -> Result<(SamlUserInfo, String)> {
            svc.authenticate_request(&base64_encode(xml.as_bytes()))
                .await
        }

        fn show(r: &Result<(SamlUserInfo, String)>) -> String {
            match r {
                Ok((u, consumed)) => format!("logged in as {} for {consumed}", u.name_id),
                Err(e) => format!("refused: {e}"),
            }
        }

        const ACS_VARIANTS: [Option<&str>; 2] = [None, Some(ACS)];

        /// The victim's genuine login for V works; the same signed assertion
        /// wrapped in a new Response for the attacker's request R is refused
        /// and leaves R pending. A tampered copy is refused too, so the
        /// signature check is live.
        #[tokio::test]
        async fn rewrapped_signed_assertion_does_not_log_in() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let mut insecure = Vec::new();
            for acs in ACS_VARIANTS {
                for flag in [true, false] {
                    let svc = service(pool.clone(), flag, acs);
                    let v = pending(&pool, "saml", PROVIDER).await;
                    let r = pending(&pool, "saml", PROVIDER).await;
                    let victim = victim_response(&v, "assertion");
                    assert_eq!(victim.matches("SignatureValue>").count(), 2, "{victim}");

                    let (user, consumed) = submit(&svc, &victim)
                        .await
                        .expect("the victim's genuine Response logs in");
                    assert_eq!(user.name_id, VICTIM);
                    assert_eq!(consumed, v);
                    assert!(!is_pending(&pool, &v).await, "V consumed");

                    let tampered = rewrap(
                        &cut_assertion(&victim).replace(VICTIM, "attacker@example.com"),
                        &r,
                    );
                    assert!(submit(&svc, &tampered).await.is_err(), "tampered copy");

                    let res = submit(&svc, &rewrap(&cut_assertion(&victim), &r)).await;
                    match &res {
                        Ok(_) => insecure.push(format!("acs={acs:?} flag={flag}: {}", show(&res))),
                        Err(e) => assert!(
                            e.to_string().contains("not bound to this sign-in"),
                            "acs={acs:?} flag={flag}: {e}"
                        ),
                    }
                    if !is_pending(&pool, &r).await {
                        insecure.push(format!("acs={acs:?} flag={flag}: R was used up"));
                    }
                }
            }
            assert!(insecure.is_empty(), "{insecure:#?}");
        }

        /// The attacker intercepts the victim's Response, so V is never used:
        /// the re-wrap for R is refused, and the victim's own Response still
        /// logs in afterwards.
        #[tokio::test]
        async fn rewrapped_signed_assertion_without_victim_login_does_not_log_in() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let mut insecure = Vec::new();
            for acs in ACS_VARIANTS {
                let svc = service(pool.clone(), true, acs);
                let v = pending(&pool, "saml", PROVIDER).await;
                let r = pending(&pool, "saml", PROVIDER).await;
                let victim = victim_response(&v, "assertion");
                let res = submit(&svc, &rewrap(&cut_assertion(&victim), &r)).await;
                if res.is_ok() {
                    insecure.push(format!("acs={acs:?}: {}", show(&res)));
                }
                let later = submit(&svc, &victim).await;
                assert!(
                    later.is_ok(),
                    "acs={acs:?}: victim afterwards: {}",
                    show(&later)
                );
            }
            assert!(insecure.is_empty(), "{insecure:#?}");
        }

        /// Single use beyond the pending request: (a) the genuine Response
        /// sent again; (b) the same assertion re-wrapped for R1 and R2; (c)
        /// the IdP signs Response and assertion and the Response signature is
        /// dropped; (d) Response-only signing, the unsigned assertion
        /// re-wrapped. (e) the same assertion ID from the same IdP is refused
        /// even for its own, fresh request.
        #[tokio::test]
        async fn signed_assertion_replay_cache_and_signing_modes() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = service(pool.clone(), true, Some(ACS));
            let mut insecure = Vec::new();

            // (a)
            let v = pending(&pool, "saml", PROVIDER).await;
            let victim = victim_response(&v, "assertion");
            assert!(submit(&svc, &victim).await.is_ok(), "genuine Response");
            let again = submit(&svc, &victim).await;
            if again.is_ok() {
                insecure.push(format!("(a) sent again: {}", show(&again)));
            }

            // (b)
            let (r1, r2) = (
                pending(&pool, "saml", PROVIDER).await,
                pending(&pool, "saml", PROVIDER).await,
            );
            for r in [&r1, &r2] {
                let res = submit(&svc, &rewrap(&cut_assertion(&victim), r)).await;
                if res.is_ok() {
                    insecure.push(format!("(b) re-wrapped for {r}: {}", show(&res)));
                }
            }

            // (c)
            let v = pending(&pool, "saml", PROVIDER).await;
            let both = victim_response(&v, "both");
            assert_eq!(both.matches("SignatureValue>").count(), 4, "{both}");
            assert!(
                submit(&svc, &both).await.is_ok(),
                "genuine both-signed Response"
            );
            let r = pending(&pool, "saml", PROVIDER).await;
            let res = submit(&svc, &rewrap(&cut_assertion(&both), &r)).await;
            if res.is_ok() {
                insecure.push(format!("(c) both-signed, re-wrapped: {}", show(&res)));
            }

            // (d)
            let v = pending(&pool, "saml", PROVIDER).await;
            let resp_only = victim_response(&v, "response");
            assert!(
                submit(&svc, &resp_only).await.is_ok(),
                "genuine Response-signed"
            );
            let r = pending(&pool, "saml", PROVIDER).await;
            let res = submit(&svc, &rewrap(&cut_assertion(&resp_only), &r)).await;
            if res.is_ok() {
                insecure.push(format!("(d) Response-signed, re-wrapped: {}", show(&res)));
            }

            // (e) the IdP is made to answer a second request with an
            // assertion ID it already used.
            let v1 = pending(&pool, "saml", PROVIDER).await;
            let first = victim_response(&v1, "assertion");
            let used_id = first
                .split("<saml:Assertion ID=\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .expect("assertion ID")
                .to_string();
            assert!(submit(&svc, &first).await.is_ok(), "first use");
            let v2 = pending(&pool, "saml", PROVIDER).await;
            let fresh = victim_response(&v2, "assertion");
            let fresh_id = fresh
                .split("<saml:Assertion ID=\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .expect("assertion ID")
                .to_string();
            let reused =
                sign(&cut_unsigned_for_resign(&fresh, &fresh_id).replace(&fresh_id, &used_id));
            let res = submit(&svc, &reused).await;
            match &res {
                Ok(_) => insecure.push(format!("(e) reused assertion ID: {}", show(&res))),
                Err(e) => assert!(e.to_string().contains("already been used"), "(e): {e}"),
            }
            if !is_pending(&pool, &v2).await {
                insecure.push("(e) V2 was used up".to_string());
            }

            assert!(insecure.is_empty(), "{insecure:#?}");
        }

        /// The same genuine Response submitted twice at once: exactly one
        /// submission signs in. The assertion record and the pending request
        /// are taken in one transaction, so the loser is refused whichever
        /// step it reaches first.
        #[tokio::test]
        async fn concurrent_double_submission_signs_in_once() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            for mode in ["assertion", "response", "both"] {
                for _ in 0..5 {
                    let (one, two) = (
                        service(pool.clone(), true, Some(ACS)),
                        service(pool.clone(), true, Some(ACS)),
                    );
                    let v = pending(&pool, "saml", PROVIDER).await;
                    let xml = victim_response(&v, mode);
                    let (a, b) = tokio::join!(submit(&one, &xml), submit(&two, &xml));
                    let wins = [&a, &b].iter().filter(|r| r.is_ok()).count();
                    assert_eq!(wins, 1, "{mode}: {} | {}", show(&a), show(&b));
                    assert!(!is_pending(&pool, &v).await, "{mode}: V consumed");
                }
            }
        }

        /// A refused sign-in (the pending request belongs to another
        /// provider) rolls back: the assertion is not recorded, so the
        /// IdP's Response for a request of this provider still works after.
        #[tokio::test]
        async fn refused_sign_in_does_not_record_the_assertion() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = service(pool.clone(), true, Some(ACS));
            let foreign = pending(&pool, "saml", Uuid::new_v4()).await;
            let xml = victim_response(&foreign, "assertion");
            let id = xml
                .split("<saml:Assertion ID=\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .expect("assertion ID")
                .to_string();
            let err = submit(&svc, &xml)
                .await
                .expect_err("foreign request refused")
                .to_string();
            assert!(
                err.contains("started at another provider"),
                "refused by the provider-bound consume, after the insert: {err}"
            );
            let recorded: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM saml_consumed_assertions WHERE assertion_id = $1",
            )
            .bind(&id)
            .fetch_one(&pool)
            .await
            .expect("count");
            assert_eq!(recorded, 0, "a refused sign-in left the assertion recorded");
        }

        /// Pruning expired replay-cache rows is housekeeping: a row that
        /// another transaction holds locked (a concurrent sign-in or the
        /// cleanup job) must not make a sign-in wait.
        #[tokio::test]
        async fn sign_in_does_not_wait_on_locked_expired_cache_rows() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let issuer = format!("https://locked-{}.example.com", Uuid::new_v4().simple());
            sqlx::query(
                "INSERT INTO saml_consumed_assertions (issuer, assertion_id, expires_at) \
                 VALUES ($1, '_old', NOW() - INTERVAL '1 hour')",
            )
            .bind(&issuer)
            .execute(&pool)
            .await
            .expect("expired row");
            let mut holder = pool.begin().await.expect("begin");
            sqlx::query("SELECT 1 FROM saml_consumed_assertions WHERE issuer = $1 FOR UPDATE")
                .bind(&issuer)
                .execute(&mut *holder)
                .await
                .expect("lock the expired row");

            let svc = service(pool.clone(), true, Some(ACS));
            let v = pending(&pool, "saml", PROVIDER).await;
            let xml = victim_response(&v, "assertion");
            let outcome =
                tokio::time::timeout(std::time::Duration::from_secs(10), submit(&svc, &xml)).await;
            holder.rollback().await.expect("rollback");
            sqlx::query("DELETE FROM saml_consumed_assertions WHERE issuer = $1")
                .bind(&issuer)
                .execute(&pool)
                .await
                .expect("clean up");
            let result = outcome.expect("sign-in waited on a locked expired cache row");
            assert!(result.is_ok(), "{}", show(&result));
        }

        /// `signed` with its assertion signature replaced by an empty
        /// template over `assertion_id`, ready to be signed again.
        fn cut_unsigned_for_resign(signed: &str, assertion_id: &str) -> String {
            let start = signed.find("<ds:Signature").expect("signature start");
            let end =
                signed.find("</ds:Signature>").expect("signature end") + "</ds:Signature>".len();
            format!(
                "{}{}{}",
                &signed[..start],
                signature_template(assertion_id),
                &signed[end..]
            )
        }

        /// A pending state created by another provider is neither accepted
        /// nor used up: another SAML configuration's request, and an OIDC
        /// login's state.
        #[tokio::test]
        async fn foreign_provider_pending_state_is_not_consumed_by_saml_acs() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let svc = service(pool.clone(), true, Some(ACS));
            let mut insecure = Vec::new();

            let other_saml = pending(&pool, "saml", Uuid::new_v4()).await;
            let res = submit(&svc, &victim_response(&other_saml, "both")).await;
            if res.is_ok() {
                insecure.push(format!(
                    "another SAML configuration's request: {}",
                    show(&res)
                ));
            }
            if !is_pending(&pool, &other_saml).await {
                insecure.push("another SAML configuration's request was used up".to_string());
            }

            let oidc = AuthConfigService::create_sso_session_with_pkce(
                &pool,
                "oidc",
                PROVIDER,
                Some("pkce-verifier".to_string()),
            )
            .await
            .expect("oidc session");
            let res = submit(&svc, &victim_response(&oidc.state, "both")).await;
            if res.is_ok() {
                insecure.push(format!("an OIDC login's state: {}", show(&res)));
            }
            if !is_pending(&pool, &oidc.state).await {
                insecure.push("the OIDC login's state was used up".to_string());
            }
            assert!(insecure.is_empty(), "{insecure:#?}");
        }
    }
}
