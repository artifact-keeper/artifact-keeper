//! Audit logging service.
//!
//! Tracks all significant actions in the system for compliance and debugging.

use sqlx::PgPool;
use std::net::IpAddr;
use uuid::Uuid;

use crate::error::{AppError, Result};
use crate::services::audit_export::{self, Outcome};

/// Audit action types
#[derive(Debug, Clone, Copy)]
pub enum AuditAction {
    // Authentication
    Login,
    Logout,
    LoginFailed,
    PasswordChanged,
    ApiTokenCreated,
    ApiTokenRevoked,

    // User management
    UserCreated,
    UserUpdated,
    UserDeleted,
    UserDisabled,
    RoleAssigned,
    RoleRevoked,

    // Repository management
    RepositoryCreated,
    RepositoryUpdated,
    RepositoryDeleted,
    RepositoryPermissionChanged,

    // Artifact operations
    ArtifactUploaded,
    ArtifactDownloaded,
    ArtifactDeleted,
    ArtifactMetadataUpdated,
    /// A soft-deleted artifact was restored from the trash (#2072).
    ArtifactRestored,
    /// A trashed artifact was permanently deleted before storage GC reached it.
    ArtifactPurged,

    // System operations
    BackupStarted,
    BackupCompleted,
    BackupFailed,
    RestoreStarted,
    RestoreCompleted,
    RestoreFailed,
    /// A restore left out access-granting rows of archived users that exist
    /// here only as another account with the same username
    /// (GHSA-mchp-g5mw-mfrx).
    RestoreIdentityRowsSkipped,

    // Peer instances
    PeerRegistered,
    PeerUnregistered,
    PeerSyncStarted,
    PeerSyncCompleted,

    // Configuration
    SettingChanged,
    PluginInstalled,
    PluginUninstalled,
    PluginEnabled,
    PluginDisabled,

    // Email subscriptions (#1170)
    EmailSubscriptionCreated,
    EmailSubscriptionDeleted,

    // SBOM operations (#1156). The SBOM endpoints emit audit trail entries
    // tied to the underlying artifact so SOC 2 / EU CRA auditors can answer
    // "who generated or fetched this attestation, and when?". `SbomRead`
    // covers both `GET /sbom/:id` and `GET /sbom/by-artifact/:artifact_id`.
    SbomGenerated,
    SbomRead,

    // Scanning / janitors
    ScanReaped,

    // Auth-event audit completeness (#386 / #1617 Phase 1). Appended at the
    // END of the enum so the additive change has no effect on the ordering of
    // existing variants and minimizes merge-conflict surface with other
    // in-flight audit-taxonomy work.
    TotpEnabled,
    TotpDisabled,
    SessionsInvalidated,
    /// A login was diverted into forced TOTP enrollment by the 2FA enforcement
    /// policy (#2805): the password was correct but no session was issued.
    TotpEnrollmentRequired,
    /// An administrator changed the system-wide 2FA enforcement policy (#2805).
    TotpPolicyChanged,
    ApiTokenPolicyChanged,

    // Age gate
    AgeGateQueued,
    AgeGateApproved,
    AgeGateRejected,
    AgeGateReopened,
    /// An instance administrator's decision locked an age-gate policy or
    /// review against relaxation by the repository's own admins (#4238).
    AgeGateLockSet,
    /// An instance administrator released such a lock: handed a policy back
    /// to the repository's admins, or reopened a review (#4238).
    AgeGateLockReleased,

    // Authorization decisions (#2366 functional audit log). Recorded when an
    // authenticated principal is refused a privileged operation (e.g. a
    // non-admin reaching an admin-only route) so the audit trail captures
    // denials, not just successful state changes. Appended at the END of the
    // enum to keep the additive change conflict-free with in-flight taxonomy
    // work.
    PermissionDenied,

    // Curation/RPM manual sync trigger (#2357). Recorded when an authorized
    // principal manually triggers an upstream metadata sync for a repository
    // via `POST /curation/repos/{key}/sync`, capturing who initiated an
    // outbound sync and when. Appended at the END of the enum to keep the
    // additive change conflict-free with in-flight taxonomy work.
    CurationSyncTriggered,

    // Curated RPM snapshot publish (#2358 — RPM Phase-3). `CurationVersionCreated`
    // is recorded when an authorized principal freezes the approved curation set
    // into a new immutable `repository_version`; `CurationVersionPublished` when
    // that version's signed repodata is generated and served under `/rpm/{key}/@N/`.
    // Both capture repo_key + version_number + package_count only (no upstream
    // secrets). Appended at the END of the enum to keep the additive change
    // conflict-free with in-flight taxonomy work.
    CurationVersionCreated,
    CurationVersionPublished,

    // Proxy scan verdict invalidation (#3244). Recorded when an instance
    // admin deletes the stored `proxy_scan_results` row(s) for a content
    // digest via `DELETE /admin/proxy-scan-verdicts/{digest}`, forcing
    // re-assessment on the next pull. The verdict store is global across
    // repos/tenants, so the trail must capture who discarded which blocking
    // state. Appended at the END of the enum to keep the additive change
    // conflict-free with in-flight taxonomy work.
    ProxyScanVerdictDeleted,

    // CI OIDC group binding reconciled on a mapping write (#4117, #4235
    // review). Recorded when an admin's create/update of an identity mapping
    // changed its service account's group memberships, so a grant or a
    // revocation made through a binding is reviewable after the fact.
    // Appended at the END of the enum to keep the additive change
    // conflict-free with in-flight taxonomy work.
    CiOidcGroupBindingReconciled,

    // Storage integrity (#3910). Recorded when an admin runs the storage
    // scrub, with the run's mode, scope, and counts. Appended at the END of
    // the enum to keep the additive change conflict-free.
    StorageScrubRun,
    /// An admin reconciled a repository's stored objects with its artifact
    /// rows (#1570), registering ghost objects.
    StorageReindexRun,
    /// A repository admin set, changed or removed the package allowlist of a
    /// virtual conda channel (#4576). Appended at the END of the enum.
    RepositoryAllowlistChanged,

    // Core privileged actions (#4710). Each records the acting principal, the
    // target, and the before/after that matters; never a secret, token, key
    // material or webhook secret value. Appended at the END of the enum.
    /// An admin released an artifact (or a held proxy-cache entry) from
    /// quarantine.
    QuarantineReleased,
    /// An admin rejected a quarantined artifact.
    QuarantineRejected,
    /// An admin approved a promotion request; the promotion was executed.
    PromotionApprovalGranted,
    /// An admin rejected a promotion request.
    PromotionApprovalDenied,
    /// An artifact was promoted from a staging repository to a release one.
    ArtifactPromoted,
    /// A promotion was refused by the quality gate, the promotion policy or a
    /// promotion rule.
    PromotionRefused,
    /// A principal rejected an artifact in a staging repository.
    PromotionRejected,
    /// A fine-grained permission rule was created, updated or deleted.
    PermissionRuleCreated,
    PermissionRuleUpdated,
    PermissionRuleDeleted,
    /// An SSO (OIDC, LDAP or SAML) provider configuration changed.
    SsoProviderCreated,
    SsoProviderUpdated,
    SsoProviderDeleted,
    SsoProviderEnabled,
    SsoProviderDisabled,
    /// A signing key was rotated (a successor generated) or revoked.
    SigningKeyRotated,
    SigningKeyRevoked,
    /// An out-of-band issuer signature over a signing key was verified and
    /// recorded (#4282). A cryptographic check, not a trust-anchor decision.
    SigningKeyTrustAttested,
    /// An outbound webhook was created, updated (enabled / disabled), deleted,
    /// or had its signing secret rotated.
    WebhookCreated,
    WebhookUpdated,
    WebhookDeleted,
    WebhookSecretRotated,
    /// A peer sync policy was created, updated (including enable / disable)
    /// or deleted.
    SyncPolicyCreated,
    SyncPolicyUpdated,
    SyncPolicyDeleted,

    // Conda channel lifecycle (#4709). Appended at the END of the enum.
    /// An administrator withdrew a hosted conda package
    /// (`DELETE /conda/{key}/{subdir}/{file}`): permanent hold plus a CEP-6
    /// channel notice.
    CondaPackageWithdrawn,
    /// A CEP-27 attestation uploaded for a package verified and was stored.
    AttestationVerified,
    /// A CEP-27 attestation uploaded for a package did not verify: refused,
    /// or (under the explicit `CONDA_ATTESTATION_REQUIRE_VERIFIED=false`
    /// opt-out) stored with its failed verification record.
    AttestationRejected,
    /// A lockfile was ingested as a stored environment (new or replaced).
    EnvironmentRegistered,
    /// A stored environment was deleted.
    EnvironmentDeleted,

    // Detection gaps (#4677). Appended at the END of the enum.
    /// A login (`POST /api/v1/auth/login`) or OCI credential exchange
    /// (`/v2/token`) was refused 429 by a login rate limiter. Recorded at most
    /// once per source IP per limiter window so a flood cannot turn the
    /// limiter into an audit-table DoS.
    LoginRateLimited,
    /// An external scanner's findings were ingested
    /// (`POST /api/v1/security/findings/external`): a new completed scan row
    /// that every gate and the repository score read, including any `MAL-*`
    /// finding classed `malicious`.
    ExternalFindingsIngested,
    // Device Authorization Grant (RFC 8628, #3461). Token issuance itself is
    // recorded as `Login` (auth_method `device_flow`), like every other path
    // that starts a new session family; these cover the rest of the flow. No
    // variant ever carries the device code or the user code. Appended at the
    // END of the enum to keep the additive change conflict-free with in-flight
    // taxonomy work.
    /// An unauthenticated client started a device authorization.
    DeviceCodeIssued,
    /// A signed-in user approved a device authorization.
    DeviceAuthorizationApproved,
    /// A signed-in user denied a device authorization.
    DeviceAuthorizationDenied,
    /// A verify/approve/deny attempt was refused: wrong or expired user code,
    /// a non-interactive credential, or the failed-attempt throttle.
    DeviceAuthorizationFailed,
    /// A token request presented a device code that was already redeemed
    /// (replay) or whose approver can no longer be issued tokens.
    DeviceTokenRejected,
    /// An approved device authorization expired without being redeemed.
    DeviceAuthorizationExpired,
    /// An admin ran the source-free Debian package backfill (#4740),
    /// re-registering imported `.deb` rows from their stored control members.
    DebianBackfillRun,
    /// The scan-on-proxy gate refused a proxied download with `403
    /// scan_blocked` (#4777). Aggregated per (digest or path, principal, repository, refusal reason)
    /// per minute so a CI loop retrying a blocked pull writes at most two
    /// rows a minute per replica; see [`record_proxy_scan_blocked`].
    ProxyScanBlocked,
    /// A proxy-cache seed job of a Remote repository finished (#5284): one
    /// summary row per job with its inventory counts.
    CacheSeeded,
    /// The proxy sent a request to an upstream (#5286): one row per request
    /// actually sent, never for a cache hit. Off unless
    /// `AUDIT_UPSTREAM_FETCHES` is `errors` or `all`; see
    /// [`crate::services::upstream_fetch_audit`].
    UpstreamFetched,
    /// An administrator accepted a finding: a decision about an advisory in a
    /// component of specific bytes (#5153).
    FindingAcknowledged,
    /// An acknowledgement was revoked. One row per decision the revoke reached.
    FindingAcknowledgementRevoked,
    /// A promotion copied an acknowledgement into the target repository. The
    /// actor is the promoter; the decision stays that of its original author.
    FindingAcknowledgementCarried,
    /// A promotion left an acknowledgement behind, because the promoter could not
    /// acknowledge in the target. The finding is open there.
    FindingAcknowledgementNotCarried,
    /// An acknowledgement reached its expiry and stopped applying.
    FindingAcknowledgementExpired,
    /// An MCP server publish pinned one `packages[]` entry to an artifact or
    /// image digest in a backing repository (#5253). One row per entry.
    McpPackagePinned,
    /// An OCI tag an MCP server version pinned moved to another digest. The
    /// version keeps serving the pinned digest (#5253).
    McpPinDriftDetected,
    /// The MCP registry API refused to hand a held server version to a
    /// client (#5253). Sampled per (version, caller) per minute.
    McpServerDownloadRefused,
    /// A server version was published to a hosted MCP registry, or ingested from upstream into a Remote one. (#5253).
    McpServerPublished,
    /// A server version's registry status (active, deprecated, deleted) changed. (#5253).
    McpServerStatusChanged,
    /// A Remote MCP registry approved a server name (or a name@version pin) for serving. (#5253).
    McpServerApproved,
    /// A Remote MCP registry blocked a server name (or a name@version pin). (#5253).
    McpServerRejected,
    /// An MCP approval was revoked back to review (an admin reopened it, or content drift re-queued it). (#5253).
    McpServerReopened,
    /// An upstream entry changed content under an already ingested name@version. (#5253).
    McpServerContentDrift,
    /// A peer replication stored an MCP server name that differs only in letter case from a name the registry already recorded. (#5435).
    McpNameCaseTwinReplicated,
    /// An MCP serve gate could not be evaluated and the surface answered 503 (fail closed). (#5253).
    McpGateUnavailable,
    /// A capability snapshot (tools/resources/prompts) was recorded for a server version. (#5253).
    McpCapabilitiesIngested,
    /// A new capability snapshot differs from the previous one for the same server version. (#5253).
    McpToolsDrift,
    /// A namespace-conditioned MCP publish grant was created or widened. (#5253).
    McpNamespaceGranted,
    /// A namespace-conditioned MCP publish grant was removed or narrowed. (#5253).
    McpNamespaceRevoked,
    /// An admin-initiated DNS/HTTP namespace proof verified. (#5253).
    McpNamespaceProofVerified,
    /// An admin-initiated DNS/HTTP namespace proof did not verify. (#5253).
    McpNamespaceProofFailed,
    /// An administrator replaced a server version's document (PUT admin edit). (#5253).
    McpServerEdited,
    /// A server version was soft-deleted (DELETE), leaving a tombstone. (#5253).
    McpServerDeleted,
    /// An administrator purged a deleted server version: its server.json and
    /// bundles went to the trash, releasing its pins; the tombstone stays. (#5368).
    McpServerPurged,
    /// A Remote MCP registry finished an upstream sync run. (#5253).
    McpMirrorSynced,
    /// An MCPB bundle's signature did not verify and the upload was refused. (#5253).
    McpBundleSignatureRejected,
    /// An administrator applied a config-as-code document (#5292). One
    /// summary row per `mode=apply`; each write it made also records its own
    /// per-repository row.
    ConfigImported,
    // Group administration (#5653). Appended at the END of the enum. A group
    // grants its members every permission rule held by the group, so its
    // membership is a privilege change and is audited like a role grant.
    /// A group was created.
    GroupCreated,
    /// A group's name or description changed.
    GroupUpdated,
    /// A group was deleted (its memberships and grants cascade).
    GroupDeleted,
    /// Users were added to a group. One row per request, listing the users
    /// whose membership was new.
    GroupMembersAdded,
    /// Users were removed from a group. One row per request, listing the
    /// users whose membership existed.
    GroupMembersRemoved,
    /// A CI build record was deleted. Records only, the artifacts it names
    /// are not touched
    BuildDeleted,
}

impl AuditAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuditAction::Login => "LOGIN",
            AuditAction::Logout => "LOGOUT",
            AuditAction::LoginFailed => "LOGIN_FAILED",
            AuditAction::PasswordChanged => "PASSWORD_CHANGED",
            AuditAction::ApiTokenCreated => "API_TOKEN_CREATED",
            AuditAction::ApiTokenRevoked => "API_TOKEN_REVOKED",
            AuditAction::UserCreated => "USER_CREATED",
            AuditAction::UserUpdated => "USER_UPDATED",
            AuditAction::UserDeleted => "USER_DELETED",
            AuditAction::UserDisabled => "USER_DISABLED",
            AuditAction::RoleAssigned => "ROLE_ASSIGNED",
            AuditAction::RoleRevoked => "ROLE_REVOKED",
            AuditAction::RepositoryCreated => "REPOSITORY_CREATED",
            AuditAction::RepositoryUpdated => "REPOSITORY_UPDATED",
            AuditAction::RepositoryDeleted => "REPOSITORY_DELETED",
            AuditAction::RepositoryPermissionChanged => "REPOSITORY_PERMISSION_CHANGED",
            AuditAction::ArtifactUploaded => "ARTIFACT_UPLOADED",
            AuditAction::ArtifactDownloaded => "ARTIFACT_DOWNLOADED",
            AuditAction::ArtifactDeleted => "ARTIFACT_DELETED",
            AuditAction::ArtifactMetadataUpdated => "ARTIFACT_METADATA_UPDATED",
            AuditAction::ArtifactRestored => "ARTIFACT_RESTORED",
            AuditAction::ArtifactPurged => "ARTIFACT_PURGED",
            AuditAction::BackupStarted => "BACKUP_STARTED",
            AuditAction::BackupCompleted => "BACKUP_COMPLETED",
            AuditAction::BackupFailed => "BACKUP_FAILED",
            AuditAction::RestoreStarted => "RESTORE_STARTED",
            AuditAction::RestoreCompleted => "RESTORE_COMPLETED",
            AuditAction::RestoreFailed => "RESTORE_FAILED",
            AuditAction::RestoreIdentityRowsSkipped => "RESTORE_IDENTITY_ROWS_SKIPPED",
            AuditAction::PeerRegistered => "PEER_REGISTERED",
            AuditAction::PeerUnregistered => "PEER_UNREGISTERED",
            AuditAction::PeerSyncStarted => "PEER_SYNC_STARTED",
            AuditAction::PeerSyncCompleted => "PEER_SYNC_COMPLETED",
            AuditAction::SettingChanged => "SETTING_CHANGED",
            AuditAction::PluginInstalled => "PLUGIN_INSTALLED",
            AuditAction::PluginUninstalled => "PLUGIN_UNINSTALLED",
            AuditAction::PluginEnabled => "PLUGIN_ENABLED",
            AuditAction::PluginDisabled => "PLUGIN_DISABLED",
            AuditAction::EmailSubscriptionCreated => "EMAIL_SUBSCRIPTION_CREATED",
            AuditAction::EmailSubscriptionDeleted => "EMAIL_SUBSCRIPTION_DELETED",
            AuditAction::SbomGenerated => "SBOM_GENERATED",
            AuditAction::SbomRead => "SBOM_READ",
            AuditAction::ScanReaped => "SCAN_REAPED",
            AuditAction::TotpEnabled => "TOTP_ENABLED",
            AuditAction::TotpDisabled => "TOTP_DISABLED",
            AuditAction::SessionsInvalidated => "SESSIONS_INVALIDATED",
            AuditAction::TotpEnrollmentRequired => "TOTP_ENROLLMENT_REQUIRED",
            AuditAction::TotpPolicyChanged => "TOTP_POLICY_CHANGED",
            AuditAction::ApiTokenPolicyChanged => "API_TOKEN_POLICY_CHANGED",
            AuditAction::AgeGateQueued => "AGE_GATE_QUEUED",
            AuditAction::AgeGateApproved => "AGE_GATE_APPROVED",
            AuditAction::AgeGateRejected => "AGE_GATE_REJECTED",
            AuditAction::AgeGateReopened => "AGE_GATE_REOPENED",
            AuditAction::AgeGateLockSet => "AGE_GATE_LOCK_SET",
            AuditAction::AgeGateLockReleased => "AGE_GATE_LOCK_RELEASED",
            AuditAction::PermissionDenied => "PERMISSION_DENIED",
            AuditAction::CurationSyncTriggered => "CURATION_SYNC_TRIGGERED",
            AuditAction::CurationVersionCreated => "CURATION_VERSION_CREATED",
            AuditAction::CurationVersionPublished => "CURATION_VERSION_PUBLISHED",
            AuditAction::ProxyScanVerdictDeleted => "PROXY_SCAN_VERDICT_DELETED",
            AuditAction::CiOidcGroupBindingReconciled => "CI_OIDC_GROUP_BINDING_RECONCILED",
            AuditAction::StorageScrubRun => "STORAGE_SCRUB_RUN",
            AuditAction::StorageReindexRun => "STORAGE_REINDEX_RUN",
            AuditAction::RepositoryAllowlistChanged => "REPOSITORY_ALLOWLIST_CHANGED",
            AuditAction::FindingAcknowledged => "FINDING_ACKNOWLEDGED",
            AuditAction::FindingAcknowledgementRevoked => "FINDING_ACKNOWLEDGEMENT_REVOKED",
            AuditAction::FindingAcknowledgementCarried => "FINDING_ACKNOWLEDGEMENT_CARRIED",
            AuditAction::FindingAcknowledgementNotCarried => "FINDING_ACKNOWLEDGEMENT_NOT_CARRIED",
            AuditAction::FindingAcknowledgementExpired => "FINDING_ACKNOWLEDGEMENT_EXPIRED",
            AuditAction::QuarantineReleased => "QUARANTINE_RELEASED",
            AuditAction::QuarantineRejected => "QUARANTINE_REJECTED",
            AuditAction::PromotionApprovalGranted => "PROMOTION_APPROVAL_GRANTED",
            AuditAction::PromotionApprovalDenied => "PROMOTION_APPROVAL_DENIED",
            AuditAction::ArtifactPromoted => "ARTIFACT_PROMOTED",
            AuditAction::PromotionRefused => "PROMOTION_REFUSED",
            AuditAction::PromotionRejected => "PROMOTION_REJECTED",
            AuditAction::PermissionRuleCreated => "PERMISSION_RULE_CREATED",
            AuditAction::PermissionRuleUpdated => "PERMISSION_RULE_UPDATED",
            AuditAction::PermissionRuleDeleted => "PERMISSION_RULE_DELETED",
            AuditAction::SsoProviderCreated => "SSO_PROVIDER_CREATED",
            AuditAction::SsoProviderUpdated => "SSO_PROVIDER_UPDATED",
            AuditAction::SsoProviderDeleted => "SSO_PROVIDER_DELETED",
            AuditAction::SsoProviderEnabled => "SSO_PROVIDER_ENABLED",
            AuditAction::SsoProviderDisabled => "SSO_PROVIDER_DISABLED",
            AuditAction::SigningKeyRotated => "SIGNING_KEY_ROTATED",
            AuditAction::SigningKeyRevoked => "SIGNING_KEY_REVOKED",
            AuditAction::SigningKeyTrustAttested => "SIGNING_KEY_TRUST_ATTESTED",
            AuditAction::WebhookCreated => "WEBHOOK_CREATED",
            AuditAction::WebhookUpdated => "WEBHOOK_UPDATED",
            AuditAction::WebhookDeleted => "WEBHOOK_DELETED",
            AuditAction::WebhookSecretRotated => "WEBHOOK_SECRET_ROTATED",
            AuditAction::SyncPolicyCreated => "SYNC_POLICY_CREATED",
            AuditAction::SyncPolicyUpdated => "SYNC_POLICY_UPDATED",
            AuditAction::SyncPolicyDeleted => "SYNC_POLICY_DELETED",
            AuditAction::CondaPackageWithdrawn => "CONDA_PACKAGE_WITHDRAWN",
            AuditAction::AttestationVerified => "ATTESTATION_VERIFIED",
            AuditAction::AttestationRejected => "ATTESTATION_REJECTED",
            AuditAction::EnvironmentRegistered => "ENVIRONMENT_REGISTERED",
            AuditAction::EnvironmentDeleted => "ENVIRONMENT_DELETED",
            AuditAction::LoginRateLimited => "LOGIN_RATE_LIMITED",
            AuditAction::ExternalFindingsIngested => "EXTERNAL_FINDINGS_INGESTED",
            AuditAction::DeviceCodeIssued => "DEVICE_CODE_ISSUED",
            AuditAction::DeviceAuthorizationApproved => "DEVICE_AUTHORIZATION_APPROVED",
            AuditAction::DeviceAuthorizationDenied => "DEVICE_AUTHORIZATION_DENIED",
            AuditAction::DeviceAuthorizationFailed => "DEVICE_AUTHORIZATION_FAILED",
            AuditAction::DeviceTokenRejected => "DEVICE_TOKEN_REJECTED",
            AuditAction::DeviceAuthorizationExpired => "DEVICE_AUTHORIZATION_EXPIRED",
            AuditAction::DebianBackfillRun => "DEBIAN_BACKFILL_RUN",
            AuditAction::ProxyScanBlocked => "PROXY_SCAN_BLOCKED",
            AuditAction::McpPackagePinned => "MCP_PACKAGE_PINNED",
            AuditAction::McpPinDriftDetected => "MCP_PIN_DRIFT_DETECTED",
            AuditAction::McpServerDownloadRefused => "MCP_SERVER_DOWNLOAD_REFUSED",
            AuditAction::McpServerPublished => "MCP_SERVER_PUBLISHED",
            AuditAction::McpServerStatusChanged => "MCP_SERVER_STATUS_CHANGED",
            AuditAction::McpServerApproved => "MCP_SERVER_APPROVED",
            AuditAction::McpServerRejected => "MCP_SERVER_REJECTED",
            AuditAction::McpServerReopened => "MCP_SERVER_REOPENED",
            AuditAction::McpServerContentDrift => "MCP_SERVER_CONTENT_DRIFT",
            AuditAction::McpNameCaseTwinReplicated => "MCP_NAME_CASE_TWIN_REPLICATED",
            AuditAction::McpGateUnavailable => "MCP_GATE_UNAVAILABLE",
            AuditAction::McpCapabilitiesIngested => "MCP_CAPABILITIES_INGESTED",
            AuditAction::McpToolsDrift => "MCP_TOOLS_DRIFT",
            AuditAction::McpNamespaceGranted => "MCP_NAMESPACE_GRANTED",
            AuditAction::McpNamespaceRevoked => "MCP_NAMESPACE_REVOKED",
            AuditAction::McpNamespaceProofVerified => "MCP_NAMESPACE_PROOF_VERIFIED",
            AuditAction::McpNamespaceProofFailed => "MCP_NAMESPACE_PROOF_FAILED",
            AuditAction::McpServerEdited => "MCP_SERVER_EDITED",
            AuditAction::McpServerDeleted => "MCP_SERVER_DELETED",
            AuditAction::McpServerPurged => "MCP_SERVER_PURGED",
            AuditAction::McpMirrorSynced => "MCP_MIRROR_SYNCED",
            AuditAction::McpBundleSignatureRejected => "MCP_BUNDLE_SIGNATURE_REJECTED",
            AuditAction::CacheSeeded => "CACHE_SEEDED",
            AuditAction::UpstreamFetched => "UPSTREAM_FETCHED",
            AuditAction::ConfigImported => "CONFIG_IMPORTED",
            AuditAction::GroupCreated => "GROUP_CREATED",
            AuditAction::GroupUpdated => "GROUP_UPDATED",
            AuditAction::GroupDeleted => "GROUP_DELETED",
            AuditAction::GroupMembersAdded => "GROUP_MEMBERS_ADDED",
            AuditAction::GroupMembersRemoved => "GROUP_MEMBERS_REMOVED",
            AuditAction::BuildDeleted => "BUILD_DELETED",
        }
    }
}

/// Resource types for audit logging
#[derive(Debug, Clone, Copy)]
pub enum ResourceType {
    User,
    Repository,
    Artifact,
    Role,
    ApiToken,
    PeerInstance,
    Backup,
    Setting,
    Plugin,
    ScanResult,
    // #4710
    PromotionApproval,
    PermissionRule,
    SsoProvider,
    SigningKey,
    Webhook,
    SyncPolicy,
    /// A stored environment (ingested lockfile graph, #4054 / #4709).
    Environment,
    /// A user group (#5653).
    Group,
    /// A CI build record (`/api/v1/builds`)
    Build,
}

impl ResourceType {
    pub fn as_str(&self) -> &'static str {
        match self {
            ResourceType::User => "user",
            ResourceType::Repository => "repository",
            ResourceType::Artifact => "artifact",
            ResourceType::Role => "role",
            ResourceType::ApiToken => "api_token",
            ResourceType::PeerInstance => "peer_instance",
            ResourceType::Backup => "backup",
            ResourceType::Setting => "setting",
            ResourceType::Plugin => "plugin",
            ResourceType::ScanResult => "scan_result",
            ResourceType::PromotionApproval => "promotion_approval",
            ResourceType::PermissionRule => "permission_rule",
            ResourceType::SsoProvider => "sso_provider",
            ResourceType::SigningKey => "signing_key",
            ResourceType::Webhook => "webhook",
            ResourceType::SyncPolicy => "sync_policy",
            ResourceType::Environment => "environment",
            ResourceType::Group => "group",
            ResourceType::Build => "build",
        }
    }
}

/// Audit log entry builder
pub struct AuditEntry {
    /// Client-minted event id (#2413). Passed explicitly to the INSERT so the
    /// exported stream record and the DB row share one id — the SIEM ↔
    /// admin-API join key — and so a record can be emitted even when the row
    /// write fails.
    event_id: Uuid,
    user_id: Option<Uuid>,
    action: AuditAction,
    resource_type: ResourceType,
    resource_id: Option<Uuid>,
    /// Best-effort resource name for the export envelope (#2413); never stored
    /// in the DB row.
    resource_name: Option<String>,
    details: Option<serde_json::Value>,
    ip_address: Option<IpAddr>,
    correlation_id: String,
    /// Best-effort actor display name for the export envelope (#2413); populated
    /// where the handler already has it, never via a query-time join. Not stored
    /// in the DB row (the admin API joins `users` at query time, #2392).
    actor_name: Option<String>,
    /// Optional explicit outcome for the export envelope (#2413). When unset the
    /// outcome is derived from the action name. Not stored in the DB row.
    outcome_override: Option<Outcome>,
    /// Export-envelope actor-id override (#2413) for entries whose DB `user_id`
    /// deliberately records a different principal (the subject-keyed password /
    /// session events). Not stored in the DB row.
    actor_id_override: Option<Uuid>,
}

/// Central sanitation for the free-form compatibility payload: the anti-spoof
/// `actor` strip, normalization of legacy scalar payloads, and recursive
/// redaction of known secret-bearing keys — the last line of defense before a
/// `details` value reaches the DB row or the export stream. Size-bounding of
/// the exported copy lives in [`crate::services::audit_export`]; the DB row
/// always keeps the full (sanitized) payload.
const AUDIT_LABEL_MAX_BYTES: usize = 4096;
const AUDIT_REDACTED_VALUE: &str = "[REDACTED]";

fn clamp_audit_label(value: impl Into<String>) -> String {
    let mut value = value.into();
    if value.len() <= AUDIT_LABEL_MAX_BYTES {
        return value;
    }
    let mut end = AUDIT_LABEL_MAX_BYTES;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value.truncate(end);
    value
}

fn audit_detail_key_is_sensitive(key: &str) -> bool {
    let normalized = key.trim().to_ascii_lowercase().replace('-', "_");
    matches!(
        normalized.as_str(),
        "authorization"
            | "proxy_authorization"
            | "cookie"
            | "set_cookie"
            | "password"
            | "password_hash"
            | "current_password"
            | "new_password"
            | "old_password"
            | "secret"
            | "client_secret"
            | "credential"
            | "credentials"
            | "token"
            | "access_token"
            | "refresh_token"
            | "id_token"
            | "totp_token"
            | "totp_secret"
            | "api_key"
            | "private_key"
            | "saml_response"
            | "upstream_password"
            // A per-repository egress proxy URL may embed `user:pass@`
            // userinfo, so the whole value is credential material (#2469).
            // The API only ever hands out the redacted form, but an audit
            // payload must not be able to carry the raw one either.
            | "proxy_url"
            | "egress_proxy_url"
    )
}

/// Keys whose value is a repository upstream URL. Unlike a proxy URL the URL
/// itself is useful audit context, so only its embedded userinfo is stripped
/// (#4452), through the same helper the repository API renders it with.
fn audit_detail_key_is_upstream_url(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().replace('-', "_").as_str(),
        "upstream_url" | "index_upstream_url"
    )
}

fn redact_audit_detail_secrets(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                if audit_detail_key_is_sensitive(key) {
                    *child = serde_json::Value::String(AUDIT_REDACTED_VALUE.to_owned());
                } else if let (true, serde_json::Value::String(url)) =
                    (audit_detail_key_is_upstream_url(key), &*child)
                {
                    *child = serde_json::Value::String(
                        crate::services::proxy_service::strip_url_userinfo(url).0,
                    );
                } else {
                    redact_audit_detail_secrets(child);
                }
            }
        }
        serde_json::Value::Array(values) => {
            for child in values {
                redact_audit_detail_secrets(child);
            }
        }
        _ => {}
    }
}

fn sanitize_audit_details(mut details: serde_json::Value) -> serde_json::Value {
    if let serde_json::Value::Object(map) = &mut details {
        if map.remove("actor").is_some() {
            tracing::error!(
                "AuditEntry::details received an 'actor' key from a caller; \
                 stripping to prevent system-actor spoofing. Use \
                 AuditEntry::system_actor() for system-initiated entries."
            );
        }
    }

    // The published envelope permits `details` as object|null. Preserve legacy
    // scalar/array payloads under a stable object key instead of emitting a
    // schema-invalid record.
    if !details.is_object() && !details.is_null() {
        details = serde_json::json!({ "value": details });
    }

    redact_audit_detail_secrets(&mut details);
    details
}

impl AuditEntry {
    /// Start building an audit entry.
    ///
    /// The correlation ID defaults to the in-flight request's correlation ID
    /// (#2414) — the value `correlation_id_middleware` resolved from
    /// `X-Correlation-ID` / `traceparent` (or generated), stamped on the
    /// request span, and echoes to the caller — so every event emitted while
    /// handling one request shares the ID an operator can join against
    /// request logs and traces. Outside a request scope (background jobs,
    /// startup, detached tasks) a fresh UUID is generated, preserving the
    /// previous behavior; jobs that emit several related events should group
    /// them under one explicit [`AuditEntry::correlation`] value per logical
    /// operation.
    ///
    /// The client IP likewise defaults to the in-flight request's VERIFIED
    /// client IP (#4762), the address [`AuditEntry::with_request_client_ip`]
    /// resolves (#3888/#4681): the TCP peer, or a forwarded address only
    /// under `XFF_TRUSTED_FOR_AUTHZ` behind a trusted proxy. Every writer
    /// that builds its entry while handling a request records the same
    /// address, whether or not it opts in. Outside a request scope, or when
    /// the address is not verified, it stays `None` (`NULL` in the row);
    /// [`AuditEntry::ip`] still overrides it.
    pub fn new(action: AuditAction, resource_type: ResourceType) -> Self {
        Self {
            event_id: Uuid::new_v4(),
            user_id: None,
            action,
            resource_type,
            resource_id: None,
            resource_name: None,
            details: None,
            ip_address: crate::api::middleware::client_ip::current_verified_client_ip(),
            correlation_id: crate::api::middleware::tracing::current_correlation_id()
                .map(crate::api::middleware::tracing::CorrelationId::into_string)
                .unwrap_or_else(|| Uuid::new_v4().to_string()),
            actor_name: None,
            outcome_override: None,
            actor_id_override: None,
        }
    }

    /// Start an entry attributed to the authenticated request principal
    /// (#4710): `user_id`, the actor display name, and the verified client IP
    /// when one is in scope. The shared shape for admin-initiated state
    /// changes, so every such emitter records its actor the same way.
    pub fn for_principal(
        action: AuditAction,
        resource_type: ResourceType,
        auth: &crate::api::middleware::auth::AuthExtension,
    ) -> Self {
        Self::new(action, resource_type)
            .user(auth.user_id)
            .actor_name(auth.username.clone())
            .with_request_client_ip()
    }

    pub fn user(mut self, user_id: Uuid) -> Self {
        self.user_id = Some(user_id);
        self
    }

    pub fn resource(mut self, resource_id: Uuid) -> Self {
        self.resource_id = Some(resource_id);
        self
    }

    /// Attach an arbitrary JSON payload to this audit entry's `details` column.
    ///
    /// Reserved key: `details.actor`. System-initiated audit emitters use this
    /// to advertise themselves to SIEM filters (e.g. `"system:stuck_scan_janitor"`
    /// in #1063). To prevent an attacker who controls part of a caller's
    /// `details` payload from spoofing a system actor in the audit stream
    /// (PR #1212 audit, finding H1), we enforce the contract here rather than
    /// trusting every caller: any `"actor"` key present in the supplied
    /// `Object` is stripped before storage and the strip is logged at error
    /// level so the offending call site is visible in production logs.
    /// System emitters that legitimately need to set `details.actor` must
    /// call [`AuditEntry::system_actor`] after `.details(...)`; that
    /// method bypasses the user-input path and is the only sanctioned way
    /// to populate the field.
    pub fn details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(sanitize_audit_details(details));
        self
    }

    /// Set `details.actor` to a fixed system-actor label.
    ///
    /// System-initiated emitters (background janitors, periodic schedulers,
    /// internal reconciliation jobs) advertise themselves in the audit
    /// stream via `details.actor` so SIEM rules can distinguish them from
    /// human-initiated state changes keyed off `user_id`. This setter
    /// bypasses the user-input strip in [`AuditEntry::details`] and is the
    /// only sanctioned path for writing the reserved key. The supplied
    /// label is taken from a static / build-time string in the caller, not
    /// from request input.
    ///
    /// If `.details(...)` was not called first, this seeds an Object with just
    /// the actor key. Legacy scalar/array payloads have already been normalized
    /// under `details.value`, so they remain intact when this label is added.
    pub fn system_actor(mut self, label: &'static str) -> Self {
        let mut map = match self.details.take() {
            Some(serde_json::Value::Object(map)) => map,
            _ => serde_json::Map::new(),
        };
        map.insert(
            "actor".to_string(),
            serde_json::Value::String(label.to_string()),
        );
        self.details = Some(serde_json::Value::Object(map));
        self
    }

    pub fn ip(mut self, ip_address: IpAddr) -> Self {
        self.ip_address = Some(ip_address);
        self
    }

    /// Attach the in-flight request's VERIFIED client IP, resolved by
    /// `client_ip_context_middleware` (#3888): the kernel-verified TCP
    /// peer, or an `X-Forwarded-For`-derived address ONLY under the
    /// operator's `XFF_TRUSTED_FOR_AUTHZ` assertion. Outside a
    /// request scope — background jobs, startup, detached tasks — or when
    /// the address could not be verified (unresolvable, or behind a
    /// trusted proxy without the assertion), the entry keeps
    /// `ip_address: NULL`: the audit row records an honest "unknown",
    /// never a sentinel and never an unverifiable attacker-supplied
    /// address. Authentication emitters call this so login/logout/refresh
    /// events carry the address the credential was presented from.
    pub fn with_request_client_ip(mut self) -> Self {
        if let Some(ip) = crate::api::middleware::client_ip::current_verified_client_ip() {
            self.ip_address = Some(ip);
        }
        self
    }

    /// Attach a best-effort actor display name for the export envelope (#2413).
    ///
    /// Populate this where the handler already has the acting principal's name
    /// in hand (login, token, repository, role handlers). It is emitted as
    /// `actor.name` in the audit stream and is NOT written to the DB row — the
    /// admin API still joins `users` at query time (#2392). Absent, `actor.name`
    /// serializes to `null`.
    pub fn actor_name(mut self, name: impl Into<String>) -> Self {
        self.actor_name = Some(clamp_audit_label(name));
        self
    }

    /// Attach a best-effort resource name for the export envelope (#2413).
    ///
    /// Emitted as `resource.name` in the audit stream; not stored in the DB row.
    pub fn resource_name(mut self, name: impl Into<String>) -> Self {
        self.resource_name = Some(clamp_audit_label(name));
        self
    }

    /// Override the exported outcome (#2413). Unset, the outcome is derived from
    /// the action name ([`AuditAction::outcome`](crate::services::audit_export)).
    /// For future emitters that record one action with variable outcomes.
    pub fn outcome(mut self, outcome: Outcome) -> Self {
        self.outcome_override = Some(outcome);
        self
    }

    /// Override the export envelope's `actor.id` (#2413) where the DB row's
    /// `user_id` deliberately records a different principal — the subject-keyed
    /// password / session events, whose column semantics predate the export and
    /// must not change underneath existing consumers. Envelope-only: the DB
    /// row, the admin API, and its `user_id` filter are unaffected. Unset,
    /// `actor.id` is `user_id`.
    pub fn actor_id(mut self, actor_id: Uuid) -> Self {
        self.actor_id_override = Some(actor_id);
        self
    }

    /// Attach a typed detail payload (#2413), serialized into the existing
    /// `details` column through the same anti-spoof sanitization as
    /// [`AuditEntry::details`]. The typed structs in
    /// [`crate::services::audit_export`] anchor the published JSON Schema for
    /// the representative security-lifecycle events.
    ///
    /// A serialization failure (not expected for the plain detail structs)
    /// leaves `details` unchanged and logs at error level rather than dropping
    /// the whole audit entry.
    pub fn details_typed<T: serde::Serialize>(self, payload: T) -> Self {
        match serde_json::to_value(payload) {
            Ok(value) => self.details(value),
            Err(e) => {
                tracing::error!(error = %e, "failed to serialize typed audit details; leaving details unset");
                self
            }
        }
    }

    /// Override the correlation ID (#2414: a string — caller-supplied header
    /// values and W3C trace IDs are not UUIDs). Background jobs use this to
    /// group all events of one logical operation under one generated value.
    /// Clamped to `CORRELATION_ID_MAX_BYTES` like every other correlation
    /// path — copying only the bounded prefix — so no builder input can
    /// violate the audit_log length CHECK and fail the (fire-and-forget)
    /// audit write.
    pub fn correlation(mut self, correlation_id: impl AsRef<str>) -> Self {
        self.correlation_id =
            crate::api::middleware::tracing::clamp_correlation_value(correlation_id.as_ref())
                .to_owned();
        self
    }

    // -----------------------------------------------------------------------
    // crate-internal accessors so batched-INSERT call sites (e.g. the
    // stuck-scan janitor in `scan_result_service`, PR #1212 audit M1) can
    // read the post-sanitization fields off a builder without going
    // through the per-row `log()` path. Read-only by design: the only way
    // to construct the underlying values is the public builder API.
    // -----------------------------------------------------------------------

    pub(crate) fn user_id(&self) -> Option<Uuid> {
        self.user_id
    }

    pub(crate) fn action(&self) -> AuditAction {
        self.action
    }

    pub(crate) fn resource_type(&self) -> ResourceType {
        self.resource_type
    }

    pub(crate) fn resource_id(&self) -> Option<Uuid> {
        self.resource_id
    }

    pub(crate) fn details_ref(&self) -> Option<&serde_json::Value> {
        self.details.as_ref()
    }

    pub(crate) fn ip_address(&self) -> Option<IpAddr> {
        self.ip_address
    }

    pub(crate) fn correlation_id(&self) -> &str {
        &self.correlation_id
    }

    /// The client-minted event id (#2413), shared with the DB row.
    pub(crate) fn event_id(&self) -> Uuid {
        self.event_id
    }

    /// Best-effort actor display name for the export envelope (#2413).
    /// Named `_ref` to avoid colliding with the [`AuditEntry::actor_name`]
    /// builder setter of the same base name.
    pub(crate) fn actor_name_ref(&self) -> Option<&str> {
        self.actor_name.as_deref()
    }

    /// Best-effort resource name for the export envelope (#2413).
    /// Named `_ref` to avoid colliding with the [`AuditEntry::resource_name`]
    /// builder setter of the same base name.
    pub(crate) fn resource_name_ref(&self) -> Option<&str> {
        self.resource_name.as_deref()
    }

    /// Explicit outcome override for the export envelope (#2413), if set.
    pub(crate) fn outcome_override(&self) -> Option<Outcome> {
        self.outcome_override
    }

    /// Export-envelope actor-id override (#2413), if set. Named `_override` to
    /// avoid colliding with the [`AuditEntry::actor_id`] builder setter.
    pub(crate) fn actor_id_override(&self) -> Option<Uuid> {
        self.actor_id_override
    }
}

/// Audit service
pub struct AuditService {
    db: PgPool,
}

impl AuditService {
    pub fn new(db: PgPool) -> Self {
        Self { db }
    }

    /// Log an audit entry.
    ///
    /// Emits the structured export record (#2413) to the audit stream BEFORE
    /// the row INSERT and regardless of its outcome: the stdout stream is the
    /// SIEM-availability story, so a DB outage (or the fire-and-forget swallow
    /// path) must not also lose the SIEM copy. The `id` is minted client-side
    /// ([`AuditEntry::new`]) and passed explicitly to the INSERT so the exported
    /// record and the DB row share one id. When the stream is off (the default)
    /// the emit is a cheap no-op — the export record is never even constructed,
    /// so existing deployments pay one sink check and nothing more.
    ///
    /// Runtime (non-macro) query so the #2414 `correlation_id` type change
    /// (UUID -> TEXT) needs no offline `.sqlx` prepare, matching the pattern
    /// [`AuditService::query`] already uses; the #2413 change only adds the `id`
    /// column to this INSERT's column list.
    pub async fn log(&self, entry: AuditEntry) -> Result<Uuid> {
        audit_export::emit_entry(&entry);
        let id = entry.event_id;
        self.insert_row(&entry)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(id)
    }

    /// Single-row `audit_log` INSERT — the shared statement behind
    /// [`AuditService::log`] and the per-row fallback in
    /// [`AuditService::log_batch`]. Does NOT emit the export record (callers
    /// emit exactly once, before any insert attempt).
    async fn insert_row(&self, entry: &AuditEntry) -> sqlx::Result<()> {
        sqlx::query(
            r#"
            INSERT INTO audit_log (id, user_id, action, resource_type, resource_id, details, ip_address, correlation_id)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            "#,
        )
        .bind(entry.event_id)
        .bind(entry.user_id)
        .bind(entry.action.as_str())
        .bind(entry.resource_type.as_str())
        .bind(entry.resource_id)
        .bind(&entry.details)
        .bind(entry.ip_address.map(|ip| ip.to_string()))
        .bind(&entry.correlation_id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    /// Log a batch of audit entries with one multi-row INSERT (#2522).
    ///
    /// Used by the bounded download-event dispatcher's flush workers so a
    /// burst of `ARTIFACT_DOWNLOADED` events costs one round-trip instead of
    /// one per event. Semantics match [`AuditService::log`] per entry: the
    /// structured export record is emitted BEFORE the INSERT and regardless of
    /// its outcome (the stdout stream must not lose the SIEM copy to a DB
    /// outage), and ids are the client-minted `event_id`s. Parallel-array
    /// UNNEST, runtime (non-macro) query — same shape as `webhook_producer`'s
    /// batch insert — so no offline `.sqlx` prepare is needed.
    ///
    /// Batching must not amplify loss: if Postgres rejects the multi-row
    /// statement, every entry is retried individually so one bad row can only
    /// lose itself, never its co-batched neighbors. Returns the number of
    /// entries that could not be persisted even via the fallback (0 on the
    /// happy path); failures are warn-logged, matching the best-effort
    /// download-audit contract.
    pub async fn log_batch(&self, entries: Vec<AuditEntry>) -> usize {
        if entries.is_empty() {
            return 0;
        }
        for entry in &entries {
            audit_export::emit_entry(entry);
        }

        match self.insert_batch_rows(&entries).await {
            Ok(()) => 0,
            Err(batch_err) => {
                tracing::warn!(
                    rows = entries.len(),
                    error = %batch_err,
                    "audit_log batch INSERT failed; retrying rows individually"
                );
                let mut lost = 0usize;
                for entry in &entries {
                    if let Err(e) = self.insert_row(entry).await {
                        tracing::warn!(event_id = %entry.event_id, error = %e, "audit log row write failed; ignored (best-effort)");
                        lost += 1;
                    }
                }
                lost
            }
        }
    }

    /// The batched multi-row INSERT behind [`AuditService::log_batch`].
    async fn insert_batch_rows(&self, entries: &[AuditEntry]) -> sqlx::Result<()> {
        Self::insert_batch_rows_on(&self.db, entries).await
    }

    /// [`AuditService::log_batch`]'s INSERT on a caller's executor, so the
    /// rows commit or roll back with the caller's transaction (#6469: a
    /// lifecycle sweep writes a page's audit rows in the transaction that
    /// records the page as done). Unlike `log_batch` it neither emits the
    /// export records nor retries row by row: the caller emits
    /// [`audit_export::emit_entry`] once the transaction commits, and treats
    /// an error as "the page is not done".
    pub(crate) async fn insert_batch_rows_on<'e, E>(
        executor: E,
        entries: &[AuditEntry],
    ) -> sqlx::Result<()>
    where
        E: sqlx::PgExecutor<'e>,
    {
        if entries.is_empty() {
            return Ok(());
        }
        let n = entries.len();
        let mut ids: Vec<Uuid> = Vec::with_capacity(n);
        let mut user_ids: Vec<Option<Uuid>> = Vec::with_capacity(n);
        let mut actions: Vec<&'static str> = Vec::with_capacity(n);
        let mut resource_types: Vec<&'static str> = Vec::with_capacity(n);
        let mut resource_ids: Vec<Option<Uuid>> = Vec::with_capacity(n);
        let mut details: Vec<Option<&serde_json::Value>> = Vec::with_capacity(n);
        let mut ip_addresses: Vec<Option<String>> = Vec::with_capacity(n);
        let mut correlation_ids: Vec<&str> = Vec::with_capacity(n);
        for entry in entries {
            ids.push(entry.event_id);
            user_ids.push(entry.user_id);
            actions.push(entry.action.as_str());
            resource_types.push(entry.resource_type.as_str());
            resource_ids.push(entry.resource_id);
            details.push(entry.details.as_ref());
            ip_addresses.push(entry.ip_address.map(|ip| ip.to_string()));
            correlation_ids.push(&entry.correlation_id);
        }

        sqlx::query(
            r#"
            INSERT INTO audit_log
                (id, user_id, action, resource_type, resource_id, details, ip_address, correlation_id)
            SELECT * FROM UNNEST(
                $1::uuid[], $2::uuid[], $3::text[], $4::text[],
                $5::uuid[], $6::jsonb[], $7::text[], $8::text[])
                AS t(id, user_id, action, resource_type, resource_id, details, ip_address, correlation_id)
            "#,
        )
        .bind(ids)
        .bind(user_ids)
        .bind(actions)
        .bind(resource_types)
        .bind(resource_ids)
        .bind(details)
        .bind(ip_addresses)
        .bind(correlation_ids)
        .execute(executor)
        .await?;
        Ok(())
    }

    /// Query audit logs, with each row joined to its actor's username (#2392).
    ///
    /// A `LEFT JOIN` on `users` embeds `actor_username` without ever dropping
    /// an audit row: system events (`user_id` NULL) and events whose acting
    /// user has since been deleted come back with `actor_username = None`.
    /// `correlation_id` is an exact-match filter (#2414) served by
    /// `idx_audit_log_correlation`. Runtime (non-macro) queries so no offline
    /// `.sqlx` prepare is needed.
    #[allow(clippy::too_many_arguments)]
    pub async fn query(
        &self,
        user_id: Option<Uuid>,
        action: Option<&str>,
        resource_type: Option<&str>,
        resource_id: Option<Uuid>,
        correlation_id: Option<&str>,
        from: Option<chrono::DateTime<chrono::Utc>>,
        to: Option<chrono::DateTime<chrono::Utc>>,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<AuditLogEntryWithActor>, i64)> {
        let entries = sqlx::query_as::<_, AuditLogEntryWithActor>(
            r#"
            SELECT
                a.id, a.user_id, a.action, a.resource_type, a.resource_id,
                a.details, a.ip_address, a.correlation_id, a.created_at,
                u.username AS actor_username
            FROM audit_log a
            LEFT JOIN users u ON u.id = a.user_id
            WHERE ($1::uuid IS NULL OR a.user_id = $1)
              AND ($2::text IS NULL OR a.action = $2)
              AND ($3::text IS NULL OR a.resource_type = $3)
              AND ($4::uuid IS NULL OR a.resource_id = $4)
              AND ($5::text IS NULL OR a.correlation_id = $5)
              AND ($6::timestamptz IS NULL OR a.created_at >= $6)
              AND ($7::timestamptz IS NULL OR a.created_at <= $7)
            ORDER BY a.created_at DESC
            OFFSET $8
            LIMIT $9
            "#,
        )
        .bind(user_id)
        .bind(action)
        .bind(resource_type)
        .bind(resource_id)
        .bind(correlation_id)
        .bind(from)
        .bind(to)
        .bind(offset)
        .bind(limit)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let total: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM audit_log
            WHERE ($1::uuid IS NULL OR user_id = $1)
              AND ($2::text IS NULL OR action = $2)
              AND ($3::text IS NULL OR resource_type = $3)
              AND ($4::uuid IS NULL OR resource_id = $4)
              AND ($5::text IS NULL OR correlation_id = $5)
              AND ($6::timestamptz IS NULL OR created_at >= $6)
              AND ($7::timestamptz IS NULL OR created_at <= $7)
            "#,
        )
        .bind(user_id)
        .bind(action)
        .bind(resource_type)
        .bind(resource_id)
        .bind(correlation_id)
        .bind(from)
        .bind(to)
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok((entries, total))
    }

    /// Get audit logs for a specific resource.
    ///
    /// Runtime (non-macro) query so the #2414 `correlation_id` type change
    /// needs no offline `.sqlx` prepare.
    pub async fn get_resource_history(
        &self,
        resource_type: ResourceType,
        resource_id: Uuid,
        limit: i64,
    ) -> Result<Vec<AuditLogEntry>> {
        let entries = sqlx::query_as::<_, AuditLogEntry>(
            r#"
            SELECT
                id, user_id, action, resource_type, resource_id,
                details, ip_address, correlation_id, created_at
            FROM audit_log
            WHERE resource_type = $1 AND resource_id = $2
            ORDER BY created_at DESC
            LIMIT $3
            "#,
        )
        .bind(resource_type.as_str())
        .bind(resource_id)
        .bind(limit)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(entries)
    }

    /// Get audit logs by correlation ID (for tracking related actions).
    ///
    /// `correlation_id` is a string (#2414): caller-supplied header values,
    /// W3C trace IDs, or generated UUIDs. Runtime (non-macro) query so the
    /// type change needs no offline `.sqlx` prepare.
    pub async fn get_by_correlation(&self, correlation_id: &str) -> Result<Vec<AuditLogEntry>> {
        let entries = sqlx::query_as::<_, AuditLogEntry>(
            r#"
            SELECT
                id, user_id, action, resource_type, resource_id,
                details, ip_address, correlation_id, created_at
            FROM audit_log
            WHERE correlation_id = $1
            ORDER BY created_at
            "#,
        )
        .bind(correlation_id)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(entries)
    }

    /// Clean up old audit logs
    pub async fn cleanup(&self, retention_days: i32) -> Result<u64> {
        let result = sqlx::query!(
            "DELETE FROM audit_log WHERE created_at < NOW() - make_interval(days => $1)",
            retention_days
        )
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(result.rows_affected())
    }
}

/// Top-level keys whose values differ between two JSON snapshots of the same
/// object (#4710), sorted, ignoring the bookkeeping timestamps. Lets an
/// `*_UPDATED` row say WHAT changed without copying whole configurations into
/// the trail. Both snapshots must already be secret-free (API response
/// shapes, which expose `has_secret`-style flags, never the secret).
pub fn changed_fields(before: &serde_json::Value, after: &serde_json::Value) -> Vec<String> {
    const IGNORED: [&str; 2] = ["created_at", "updated_at"];
    let (Some(before), Some(after)) = (before.as_object(), after.as_object()) else {
        return Vec::new();
    };
    let mut keys: Vec<String> = before
        .keys()
        .chain(after.keys())
        .filter(|k| !IGNORED.contains(&k.as_str()))
        .filter(|k| before.get(*k) != after.get(*k))
        .cloned()
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

/// Fire-and-forget audit write for auth-event and token-lifecycle emitters
/// (#1617 Phase 1: auth-event audit completeness).
///
/// A write failure is swallowed — logged at `warn`, never propagated — so an
/// audit-table outage can never fail the originating request. Logins and token
/// mint/revoke MUST succeed even when audit is unavailable; the audit trail is
/// a side effect, never a gate. Mirrors the `audit_auth` fire-and-forget
/// contract already used on the local-password login path.
pub async fn audit_fire_and_forget(db: PgPool, entry: AuditEntry) {
    // Actually fire-and-forget (#2522): spawn a detached task so the caller
    // returns WITHOUT awaiting the audit INSERT. On the download hot path this
    // write previously blocked the byte stream on the catalog pool; the emitter
    // must return immediately while the trail is still eventually written. A
    // failure stays swallowed — logged at `warn`, never propagated — so an
    // audit-table outage can never fail (or slow) the originating request.
    tokio::spawn(async move {
        if let Err(e) = AuditService::new(db).log(entry).await {
            tracing::warn!(error = %e, "audit log write failed; ignored (fire-and-forget)");
        }
    });
}

/// Fire-and-forget `PermissionDenied` audit for a HANDLER-level admin gate
/// (#2321 G-AUDIT).
///
/// Handlers that enforce `require_admin()` themselves (rather than riding
/// `admin_middleware`) must still record the RBAC-deny the same way the
/// middleware does (`admin_middleware`, #2366): an authenticated non-admin
/// reaching an admin-only surface is exactly the decision an auditor wants
/// logged. Records only the attempted `path`/`method` + a fixed reason, never
/// any credential material, and is fire-and-forget so an audit-table outage can
/// never turn a clean 403 into a 500.
pub async fn audit_admin_permission_denied(
    db: PgPool,
    user_id: uuid::Uuid,
    resource_type: ResourceType,
    path: &str,
    method: &str,
) {
    let entry = AuditEntry::new(AuditAction::PermissionDenied, resource_type)
        .user(user_id)
        .resource(user_id)
        .details_typed(audit_export::details::AuthDetails::permission_denied(
            path,
            method,
            "admin_privileges_required",
        ));
    audit_fire_and_forget(db, entry).await;
}

/// Handler-level admin gate that ALSO records the RBAC-deny (#2321 G3/G4/G5 +
/// G-AUDIT). Returns `Ok(())` for admins; for a non-admin, emits the
/// fire-and-forget `PermissionDenied` audit (via
/// [`audit_admin_permission_denied`]) and returns `AppError::Authorization`
/// (403) with the same message `AuthExtension::require_admin` uses. Factored so
/// each admin-only handler is a single call, keeping the deny-and-audit logic in
/// one place instead of copy-pasting the block per handler (jscpd dedup).
pub async fn enforce_admin_audited(
    is_admin: bool,
    db: PgPool,
    user_id: uuid::Uuid,
    resource_type: ResourceType,
    path: &str,
    method: &str,
) -> crate::error::Result<()> {
    if is_admin {
        return Ok(());
    }
    audit_admin_permission_denied(db, user_id, resource_type, path, method).await;
    Err(crate::error::AppError::Authorization(
        "Admin access required".to_string(),
    ))
}

/// Build the `details` JSON for a federated (SSO) login audit event.
///
/// `provider` is a stable label (`"oidc"` | `"saml"` | `"ldap"`) recorded so
/// SOC 2 / EU CRA auditors can attribute enterprise-auth events per provider.
/// Any object keys in `extra` (e.g. the attempted username on a failure) are
/// merged in; a non-object `extra` is ignored. Pure so it is unit-testable
/// without a database.
pub fn federated_login_details(provider: &str, extra: serde_json::Value) -> serde_json::Value {
    let mut details = serde_json::json!({
        "provider": provider,
        "auth_method": "federated",
    });
    if let (serde_json::Value::Object(base), serde_json::Value::Object(more)) =
        (&mut details, extra)
    {
        base.extend(more);
    }
    details
}

/// Build an audit entry for an API-token lifecycle event (mint or revoke)
/// (#1617 Phase 1).
///
/// Records the acting principal (`actor`), the token id as the resource, and
/// the token id/name/surface in `details`. The token SECRET is NEVER included.
/// `surface` labels the endpoint family (`"user"`, `"profile"`, `"repo"`,
/// `"service_account"`) for SIEM attribution. Pure builder — unit-testable.
pub fn api_token_audit_entry(
    action: AuditAction,
    actor: Uuid,
    token_id: Uuid,
    token_name: Option<&str>,
    surface: &str,
) -> AuditEntry {
    // Typed payload (#2413): `TokenDetails` has no secret field, so the token
    // secret cannot leak into the audit stream by construction, and the shape is
    // pinned by the published schema.
    AuditEntry::new(action, ResourceType::ApiToken)
        .user(actor)
        .resource(token_id)
        .details_typed(audit_export::details::TokenDetails::new(
            token_id, token_name, surface,
        ))
}

/// Build the `API_TOKEN_REVOKED` audit entry for a token revoked because a
/// token it was minted with was revoked (GHSA-756c-4f93-5cmr). `actor` is
/// the principal whose request revoked the root (`None` for the background
/// sweep, which has no requester), the token is the resource, and `owner`
/// goes in the details, since the actor is often not the owner (an
/// administrator, or the root's owner when the child belongs to someone
/// else). Same secret-free-by-construction invariant as
/// [`api_token_audit_entry`].
pub fn api_token_cascade_audit_entry(
    actor: Option<Uuid>,
    token_id: Uuid,
    owner: Uuid,
    surface: &str,
) -> AuditEntry {
    let entry = AuditEntry::new(AuditAction::ApiTokenRevoked, ResourceType::ApiToken)
        .resource(token_id)
        .details_typed(
            audit_export::details::TokenDetails::new(token_id, None, surface).with_owner(owner),
        );
    match actor {
        Some(actor) => entry.user(actor),
        None => entry,
    }
}

/// Build the `API_TOKEN_CREATED` audit entry for a mint, recording the stamped
/// expiry and whether the instance token expiration policy shaped it (#3460),
/// so tokens created under an enforced policy are traceable for compliance.
/// Same secret-free-by-construction invariant as [`api_token_audit_entry`].
pub fn api_token_mint_audit_entry(
    actor: Uuid,
    token_id: Uuid,
    token_name: Option<&str>,
    surface: &str,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
    policy_applied: bool,
) -> AuditEntry {
    AuditEntry::new(AuditAction::ApiTokenCreated, ResourceType::ApiToken)
        .user(actor)
        .resource(token_id)
        .details_typed(
            audit_export::details::TokenDetails::new(token_id, token_name, surface)
                .with_expiry(expires_at, policy_applied),
        )
}

/// Build an audit entry for a self-service or admin password change (#386 /
/// #1617 Phase 1).
///
/// `subject` is the user whose password changed (recorded as `user_id` and the
/// resource — the established column semantics, unchanged by #2413). `actor` is
/// the principal that performed the change; it equals `subject` on a
/// self-change and is the acting admin on an admin reset. It is recorded under
/// `details.actor_id` (not the reserved `actor` key, which
/// [`AuditEntry::details`] strips as an anti-spoof measure) and exported as the
/// envelope's `actor.id` via the envelope-only [`AuditEntry::actor_id`]
/// override. The plaintext password and any hash are NEVER included. Pure
/// builder — unit-testable without a database.
pub fn password_change_audit_entry(subject: Uuid, actor: Uuid, by_admin: bool) -> AuditEntry {
    AuditEntry::new(AuditAction::PasswordChanged, ResourceType::User)
        .user(subject)
        .actor_id(actor)
        .resource(subject)
        .details(serde_json::json!({
            "actor_id": actor.to_string(),
            "by_admin": by_admin,
        }))
}

/// Build an audit entry for a TOTP enable/disable — a self-service
/// credential-posture change (#386). `action` is [`AuditAction::TotpEnabled`]
/// or [`AuditAction::TotpDisabled`]; `subject` is the user whose 2FA changed.
/// Pure builder — unit-testable without a database.
pub fn totp_audit_entry(action: AuditAction, subject: Uuid) -> AuditEntry {
    AuditEntry::new(action, ResourceType::User)
        .user(subject)
        .resource(subject)
}

/// Build the `TOTP_DISABLED` audit entry for an administrator resetting another
/// user's 2FA (#7669). Same columns as [`totp_audit_entry`], plus the acting
/// administrator, recorded as in [`password_change_audit_entry`].
pub fn totp_reset_audit_entry(subject: Uuid, actor: Uuid) -> AuditEntry {
    totp_audit_entry(AuditAction::TotpDisabled, subject)
        .actor_id(actor)
        .details(serde_json::json!({
            "actor_id": actor.to_string(),
            "by_admin": true,
        }))
}

/// Build an audit entry for a mass session / refresh-token invalidation (#386).
///
/// `subject` is the user whose sessions were invalidated (recorded as
/// `user_id` and the resource — the established column semantics, unchanged by
/// #2413); `actor` is the principal that triggered it (equals `subject` on a
/// self-service change, the acting admin otherwise), recorded under
/// `details.actor_id` and exported as the envelope's `actor.id` via the
/// envelope-only [`AuditEntry::actor_id`] override. `trigger` is a stable
/// static label (`"totp_enable"` | `"totp_disable"` | `"password_change"` |
/// `"password_reset"` | `"force_password_change"` | `"totp_reset"`). Pure
/// builder.
pub fn sessions_invalidated_audit_entry(subject: Uuid, actor: Uuid, trigger: &str) -> AuditEntry {
    AuditEntry::new(AuditAction::SessionsInvalidated, ResourceType::User)
        .user(subject)
        .actor_id(actor)
        .resource(subject)
        .details(serde_json::json!({
            "actor_id": actor.to_string(),
            "trigger": trigger,
        }))
}

/// Audit log entry from database
#[derive(Debug, sqlx::FromRow)]
pub struct AuditLogEntry {
    pub id: Uuid,
    pub user_id: Option<Uuid>,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<Uuid>,
    pub details: Option<serde_json::Value>,
    pub ip_address: Option<String>,
    pub correlation_id: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// Audit log entry joined with the actor's username (#2392).
///
/// Returned by [`AuditService::query`] so the admin audit endpoint can render
/// actors without a client-side join against `/admin/users`. `actor_username`
/// is `None` for system events (no `user_id`) and for events whose acting
/// user has since been deleted (`audit_log.user_id` is `ON DELETE SET NULL`);
/// the row itself is always preserved.
#[derive(Debug, sqlx::FromRow)]
pub struct AuditLogEntryWithActor {
    pub id: Uuid,
    pub user_id: Option<Uuid>,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<Uuid>,
    pub details: Option<serde_json::Value>,
    pub ip_address: Option<String>,
    pub correlation_id: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub actor_username: Option<String>,
}

/// Helper macro for logging audit events
#[macro_export]
macro_rules! audit_log {
    ($service:expr, $action:expr, $resource_type:expr) => {
        $service.log(AuditEntry::new($action, $resource_type))
    };
    ($service:expr, $action:expr, $resource_type:expr, $user_id:expr) => {
        $service.log(AuditEntry::new($action, $resource_type).user($user_id))
    };
    ($service:expr, $action:expr, $resource_type:expr, $user_id:expr, $resource_id:expr) => {
        $service.log(
            AuditEntry::new($action, $resource_type)
                .user($user_id)
                .resource($resource_id),
        )
    };
}

// ---------------------------------------------------------------------------
// PROXY_SCAN_BLOCKED (#4777): one audit trail entry per refused proxied pull,
// aggregated so a client retrying a blocked pull cannot flood the table.
// ---------------------------------------------------------------------------

/// The aggregation window for `PROXY_SCAN_BLOCKED`.
pub const PROXY_SCAN_BLOCK_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

/// Upper bound on the (digest or path, principal, repository, refusal reason) keys the aggregator
/// tracks. Past it, expired windows are dropped first; if none have expired
/// the new key is still recorded (a row is never lost to the bound), it just
/// is not aggregated.
const PROXY_SCAN_BLOCK_MAX_KEYS: usize = 10_000;

/// `PROXY_SCAN_BLOCKED` writes that may run at once on this replica (#4987).
/// Each write holds a pool connection for two statements (the context read
/// and the insert); repeats from one caller are coalesced by the aggregator,
/// but many distinct callers each start a write, and without a bound a burst
/// of them could take the pool the pulls themselves need.
const PROXY_SCAN_BLOCK_WRITE_CONCURRENCY: usize = 4;

/// `PROXY_SCAN_BLOCKED` writes that may be pending (waiting for a permit or
/// running) on this replica (#4987). Past it a row is dropped and the drop
/// is logged, so a flood of distinct callers cannot grow the backlog without
/// bound either. The 403 itself is never affected.
const PROXY_SCAN_BLOCK_WRITE_BACKLOG: usize = 10_000;

/// What one refused pull should write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlockAdmission {
    /// First block of this key in a window: write a row now (`attempts: 1`).
    /// `closed_repeats` is the repeat count of the expired window this block
    /// replaced when its summary row had not been written yet; the caller
    /// writes that summary too, so no repeat is lost or counted twice.
    Write { closed_repeats: u64 },
    /// A repeat inside the window: count it. `flush_window` is the window's
    /// start for the first repeat, whose caller schedules the window's
    /// summary row for when the window closes; `None` for later repeats.
    Suppress {
        flush_window: Option<std::time::Instant>,
    },
}

#[derive(Debug, Clone, Copy)]
struct BlockWindow {
    started: std::time::Instant,
    suppressed: u64,
}

type BlockKey = (String, String, Uuid, Option<&'static str>);

/// Per-replica aggregation state for `PROXY_SCAN_BLOCKED`, keyed by
/// (digest or path, principal, repository, refusal reason). Pure apart from the clock it is given.
#[derive(Debug, Default)]
pub(crate) struct BlockAggregator {
    windows: std::collections::HashMap<BlockKey, BlockWindow>,
}

impl BlockAggregator {
    pub(crate) fn admit(&mut self, key: BlockKey, now: std::time::Instant) -> BlockAdmission {
        let mut closed_repeats = 0;
        if let Some(w) = self.windows.get_mut(&key) {
            if now.duration_since(w.started) < PROXY_SCAN_BLOCK_WINDOW {
                w.suppressed += 1;
                return BlockAdmission::Suppress {
                    flush_window: (w.suppressed == 1).then_some(w.started),
                };
            }
            // The window closed but its summary has not been taken yet: this
            // block takes it over (the pending flush then finds a newer
            // window and writes nothing).
            closed_repeats = w.suppressed;
        }
        if self.windows.len() >= PROXY_SCAN_BLOCK_MAX_KEYS {
            // Drop closed windows that owe no summary. One that does is
            // removed by its own flush within a window, so the map stays
            // bounded.
            self.windows.retain(|_, w| {
                now.duration_since(w.started) < PROXY_SCAN_BLOCK_WINDOW || w.suppressed > 0
            });
        }
        if self.windows.len() < PROXY_SCAN_BLOCK_MAX_KEYS || self.windows.contains_key(&key) {
            self.windows.insert(
                key,
                BlockWindow {
                    started: now,
                    suppressed: 0,
                },
            );
        }
        BlockAdmission::Write { closed_repeats }
    }

    /// Close the window that started at `started`: the repeats it absorbed,
    /// for its summary row. The key is forgotten, so the next block starts a
    /// new window with a fresh row. A newer window under the same key (a
    /// block that arrived after `started`'s window closed and took its
    /// count over) is left alone and yields 0.
    pub(crate) fn take_suppressed(&mut self, key: &BlockKey, started: std::time::Instant) -> u64 {
        match self.windows.get(key) {
            Some(w) if w.started == started => {
                self.windows.remove(key).map(|w| w.suppressed).unwrap_or(0)
            }
            _ => 0,
        }
    }
}

fn block_write_permits() -> &'static tokio::sync::Semaphore {
    static PERMITS: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    PERMITS.get_or_init(|| tokio::sync::Semaphore::new(PROXY_SCAN_BLOCK_WRITE_CONCURRENCY))
}

static BLOCK_WRITES_PENDING: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static BLOCK_WRITES_DROPPED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Run `write` once a permit of `permits` is free, unless `pending` already
/// counts `backlog` writes, in which case `write` is dropped and `false` is
/// returned. `pending` counts the writes waiting for a permit and the ones
/// running.
async fn bounded_write<F: std::future::Future<Output = ()>>(
    permits: &tokio::sync::Semaphore,
    pending: &std::sync::atomic::AtomicUsize,
    backlog: usize,
    write: F,
) -> bool {
    use std::sync::atomic::Ordering;
    if pending.fetch_add(1, Ordering::AcqRel) >= backlog {
        pending.fetch_sub(1, Ordering::AcqRel);
        return false;
    }
    let permit = permits.acquire().await.ok();
    write.await;
    drop(permit);
    pending.fetch_sub(1, Ordering::AcqRel);
    true
}

/// [`write_proxy_scan_blocked`] under the replica's write limit
/// ([`PROXY_SCAN_BLOCK_WRITE_CONCURRENCY`], [`PROXY_SCAN_BLOCK_WRITE_BACKLOG`]).
async fn write_proxy_scan_blocked_bounded(
    db: &PgPool,
    event: &ProxyScanBlockEvent,
    principal: &BlockPrincipal,
    attempts: u64,
    aggregated: bool,
) {
    let written = bounded_write(
        block_write_permits(),
        &BLOCK_WRITES_PENDING,
        PROXY_SCAN_BLOCK_WRITE_BACKLOG,
        write_proxy_scan_blocked(db, event, principal, attempts, aggregated),
    )
    .await;
    if !written {
        let dropped = BLOCK_WRITES_DROPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        // Logged at 1, 2, 4, 8, ... drops so a flood does not flood the log.
        if dropped.is_power_of_two() {
            tracing::warn!(
                repository_id = %event.repository_id, digest = ?event.checksum_sha256,
                attempts, dropped_total = dropped,
                backlog = PROXY_SCAN_BLOCK_WRITE_BACKLOG,
                "PROXY_SCAN_BLOCKED audit backlog is full; dropping the entry"
            );
        }
    }
}

fn block_aggregator() -> &'static std::sync::Mutex<BlockAggregator> {
    static AGG: std::sync::OnceLock<std::sync::Mutex<BlockAggregator>> = std::sync::OnceLock::new();
    AGG.get_or_init(Default::default)
}

/// One refused proxied pull, as the gate saw it.
#[derive(Debug, Clone)]
pub struct ProxyScanBlockEvent {
    pub license_reason: Option<&'static str>,
    pub repository_id: Uuid,
    /// The requested file as the gate named it in the 403 body.
    pub path: String,
    /// Over-cap objects are refused before a digest is available.
    pub checksum_sha256: Option<String>,
}

impl ProxyScanBlockEvent {
    fn aggregation_key(&self, principal: String) -> BlockKey {
        let identity = self
            .checksum_sha256
            .clone()
            .unwrap_or_else(|| format!("path:{}", self.path));
        (identity, principal, self.repository_id, self.license_reason)
    }
}

/// The request principal of the in-flight request, for attribution: the
/// username the auth middleware recorded (`None` for an anonymous pull) and
/// the authorization-grade client IP. Captured before any detached task,
/// which would not inherit the request's task-locals.
///
/// Shared with the `UPSTREAM_FETCHED` recorder (#5286), which attributes an
/// upstream request to the client request that caused it the same way.
#[derive(Debug, Clone)]
pub(crate) struct BlockPrincipal {
    pub(crate) username: Option<String>,
    /// The API token the request authenticated with (#4987); `None` for a
    /// session, Basic password, anonymous or other non-token principal.
    pub(crate) api_token_id: Option<Uuid>,
    pub(crate) ip: Option<IpAddr>,
    pub(crate) correlation_id: Option<String>,
}

impl BlockPrincipal {
    pub(crate) fn current() -> Self {
        Self {
            username: crate::api::middleware::request_span::recorded_user(),
            api_token_id: crate::api::middleware::request_span::recorded_api_token(),
            ip: crate::api::middleware::client_ip::current_verified_client_ip(),
            correlation_id: crate::api::middleware::tracing::current_correlation_id()
                .map(crate::api::middleware::tracing::CorrelationId::into_string),
        }
    }

    /// The aggregation key's principal: the username (and the API token, so
    /// two tokens of one user are told apart, #4987), or for an anonymous
    /// pull the client address (one CI runner's loop is one key).
    fn key(&self) -> String {
        match (&self.username, self.ip) {
            (Some(u), _) => match self.api_token_id {
                Some(token) => format!("user:{u}:token:{token}"),
                None => format!("user:{u}"),
            },
            (None, Some(ip)) => format!("anonymous:{ip}"),
            (None, None) => "anonymous".to_string(),
        }
    }
}

/// Record a `PROXY_SCAN_BLOCKED` audit entry for a refused proxied pull
/// (#4777), aggregated per (digest or path, principal, repository, refusal reason) per
/// [`PROXY_SCAN_BLOCK_WINDOW`] on this replica.
///
/// The first block of a key in a window writes a row at once (`attempts: 1`).
/// Repeats inside the window are counted, and one summary row with their
/// count (`attempts: n`, `aggregated: true`) is written when the window
/// closes. A client retrying a blocked pull in a loop therefore writes at most
/// two rows a minute per replica, however fast it retries.
///
/// Fire and forget: the write runs detached so the 403 is never delayed, and
/// a failed write is logged, never surfaced to the client. Must be called on
/// the request's own task so the principal can be read.
pub fn record_proxy_scan_blocked(db: &PgPool, event: ProxyScanBlockEvent) {
    let principal = BlockPrincipal::current();
    let key = event.aggregation_key(principal.key());
    let admission = match block_aggregator().lock() {
        Ok(mut agg) => agg.admit(key.clone(), std::time::Instant::now()),
        Err(poisoned) => poisoned
            .into_inner()
            .admit(key.clone(), std::time::Instant::now()),
    };
    let db = db.clone();
    match admission {
        BlockAdmission::Write { closed_repeats } => {
            tokio::spawn(async move {
                if closed_repeats > 0 {
                    write_proxy_scan_blocked_bounded(&db, &event, &principal, closed_repeats, true)
                        .await;
                }
                write_proxy_scan_blocked_bounded(&db, &event, &principal, 1, false).await;
            });
        }
        BlockAdmission::Suppress {
            flush_window: Some(started),
        } => {
            tokio::spawn(async move {
                // Flush when the window closes, not a full window after its
                // first repeat: a block arriving in between would otherwise
                // start a new window under the same key.
                tokio::time::sleep_until(tokio::time::Instant::from_std(
                    started + PROXY_SCAN_BLOCK_WINDOW,
                ))
                .await;
                let repeats = match block_aggregator().lock() {
                    Ok(mut agg) => agg.take_suppressed(&key, started),
                    Err(poisoned) => poisoned.into_inner().take_suppressed(&key, started),
                };
                if repeats > 0 {
                    write_proxy_scan_blocked_bounded(&db, &event, &principal, repeats, true).await;
                }
            });
        }
        BlockAdmission::Suppress { flush_window: None } => {}
    }
}

async fn write_proxy_scan_blocked(
    db: &PgPool,
    event: &ProxyScanBlockEvent,
    principal: &BlockPrincipal,
    attempts: u64,
    aggregated: bool,
) {
    #[derive(sqlx::FromRow)]
    struct Context {
        repository_key: Option<String>,
        user_id: Option<Uuid>,
        verdict: Option<String>,
        max_severity: Option<String>,
        findings_count: Option<i32>,
        scanned_at: Option<chrono::DateTime<chrono::Utc>>,
    }
    let ctx: Option<Context> = sqlx::query_as(
        r#"
        SELECT (SELECT key FROM repositories WHERE id = $1) AS repository_key,
               (SELECT id FROM users WHERE username = $2 LIMIT 1) AS user_id,
               psr.verdict, psr.max_severity, psr.findings_count, psr.scanned_at
          FROM (SELECT 1) one
          LEFT JOIN proxy_scan_results psr
            ON psr.checksum_sha256 = $3 AND psr.scan_type = $4
        "#,
    )
    .bind(event.repository_id)
    .bind(principal.username.as_deref())
    .bind(&event.checksum_sha256)
    .bind(crate::api::handlers::proxy_helpers::PROXY_SCAN_TYPE)
    .fetch_optional(db)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!(error = %e, "PROXY_SCAN_BLOCKED context lookup failed; recording without it");
        None
    });
    let ctx = ctx.unwrap_or(Context {
        repository_key: None,
        user_id: None,
        verdict: None,
        max_severity: None,
        findings_count: None,
        scanned_at: None,
    });
    let details = serde_json::json!({
        "repository": ctx.repository_key,
        "repository_id": event.repository_id,
        "path": event.path,
        "checksum_sha256": event.checksum_sha256,
        "verdict": if event.license_reason.is_some() { "license_blocked" } else { ctx.verdict.as_deref().unwrap_or("vulnerable") },
        "license_reason": event.license_reason,
        "max_severity": crate::services::proxy_scan_service::shown_severity(ctx.max_severity),
        "findings_count": ctx.findings_count,
        "scanned_at": ctx.scanned_at,
        "principal": principal.username,
        "api_token_id": principal.api_token_id,
        "anonymous": principal.username.is_none(),
        "attempts": attempts,
        "aggregated": aggregated,
        "window_seconds": PROXY_SCAN_BLOCK_WINDOW.as_secs(),
    });
    let mut entry = AuditEntry::new(AuditAction::ProxyScanBlocked, ResourceType::Repository)
        .resource(event.repository_id)
        .details(details);
    if let Some(name) = ctx.repository_key {
        entry = entry.resource_name(name);
    }
    if let Some(user_id) = ctx.user_id {
        entry = entry.user(user_id);
    }
    if let Some(username) = principal.username.clone() {
        entry = entry.actor_name(username);
    }
    // The detached task does not inherit the request's task-locals, so the
    // address and correlation id captured on the request are set explicitly.
    if let Some(ip) = principal.ip {
        entry = entry.ip(ip);
    }
    if let Some(cid) = principal.correlation_id.as_deref() {
        entry = entry.correlation(cid);
    }
    if let Err(e) = AuditService::new(db.clone()).log(entry).await {
        tracing::warn!(
            repository_id = %event.repository_id, digest = ?event.checksum_sha256, error = %e,
            "failed to record the PROXY_SCAN_BLOCKED audit entry"
        );
    }
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod proxy_scan_blocked_4777_tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn key(digest: &str, who: &str) -> BlockKey {
        (digest.to_string(), who.to_string(), Uuid::nil(), None)
    }

    #[test]
    fn separate_license_reasons_and_oversized_paths_get_distinct_windows() {
        let mut event = ProxyScanBlockEvent {
            license_reason: None,
            repository_id: Uuid::new_v4(),
            path: "one.gem".into(),
            checksum_sha256: Some("a".repeat(64)),
        };
        let mut agg = BlockAggregator::default();
        let now = Instant::now();
        let mut admit =
            |e: &ProxyScanBlockEvent| agg.admit(e.aggregation_key("user:ci".into()), now);
        let write = BlockAdmission::Write { closed_repeats: 0 };
        assert_eq!(admit(&event), write);
        event.license_reason = Some("denied");
        assert_eq!(admit(&event), write);
        assert!(matches!(admit(&event), BlockAdmission::Suppress { .. }));
        event.license_reason = Some("unknown");
        assert_eq!(admit(&event), write);
        event.checksum_sha256 = None;
        assert_eq!(admit(&event), write);
        event.path = "two.gem".into();
        assert_eq!(admit(&event), write);
    }

    /// A retry loop inside one window writes one row now and schedules one
    /// summary; a new window writes again. Another digest or principal is
    /// its own key.
    #[test]
    fn aggregation_writes_once_per_window_and_counts_repeats() {
        let mut agg = BlockAggregator::default();
        let t0 = Instant::now();
        let write = BlockAdmission::Write { closed_repeats: 0 };
        let k = key("d1", "user:ci");
        assert_eq!(agg.admit(k.clone(), t0), write);
        assert_eq!(
            agg.admit(k.clone(), t0 + Duration::from_secs(1)),
            BlockAdmission::Suppress {
                flush_window: Some(t0)
            }
        );
        for i in 2..50 {
            assert_eq!(
                agg.admit(k.clone(), t0 + Duration::from_millis(1000 + i)),
                BlockAdmission::Suppress { flush_window: None }
            );
        }
        assert_eq!(agg.admit(key("d2", "user:ci"), t0), write);
        assert_eq!(agg.admit(key("d1", "user:other"), t0), write);
        assert_eq!(agg.take_suppressed(&k, t0), 49);
        assert_eq!(
            agg.take_suppressed(&k, t0),
            0,
            "a closed window is forgotten"
        );
        assert_eq!(agg.admit(k.clone(), t0 + Duration::from_secs(61)), write);
        // An expired window that owes no summary also restarts.
        let k3 = key("d3", "anonymous:10.0.0.1");
        assert_eq!(agg.admit(k3.clone(), t0), write);
        assert_eq!(agg.admit(k3, t0 + PROXY_SCAN_BLOCK_WINDOW), write);
    }

    /// A block that arrives after a window closed but before its flush ran
    /// takes the closed window's count over (the caller writes its summary),
    /// and the late flush writes nothing: every repeat is reported exactly
    /// once, under a continuous retry loop too.
    #[test]
    fn a_block_after_the_window_closes_carries_its_unflushed_count() {
        let mut agg = BlockAggregator::default();
        let t0 = Instant::now();
        let k = key("d1", "user:ci");
        assert_eq!(
            agg.admit(k.clone(), t0),
            BlockAdmission::Write { closed_repeats: 0 }
        );
        for i in 1..=10 {
            agg.admit(k.clone(), t0 + Duration::from_secs(i));
        }
        let t1 = t0 + PROXY_SCAN_BLOCK_WINDOW + Duration::from_millis(5);
        assert_eq!(
            agg.admit(k.clone(), t1),
            BlockAdmission::Write { closed_repeats: 10 },
            "the closed window's 10 repeats are handed to this block"
        );
        assert_eq!(
            agg.take_suppressed(&k, t0),
            0,
            "the late flush of the closed window writes nothing"
        );
        agg.admit(k.clone(), t1 + Duration::from_secs(1));
        assert_eq!(
            agg.take_suppressed(&k, t1),
            1,
            "the new window keeps its own count"
        );
    }

    /// At the key bound, a closed window that still owes its summary is
    /// kept for its flush; one that owes nothing is dropped.
    #[test]
    fn the_key_bound_keeps_windows_that_owe_a_summary() {
        let mut agg = BlockAggregator::default();
        let t0 = Instant::now();
        for i in 0..PROXY_SCAN_BLOCK_MAX_KEYS {
            agg.admit(key(&format!("d{i}"), "user:ci"), t0);
        }
        let owes = key("d0", "user:ci");
        agg.admit(owes.clone(), t0 + Duration::from_secs(1));
        let later = t0 + PROXY_SCAN_BLOCK_WINDOW + Duration::from_secs(1);
        agg.admit(key("fresh", "user:ci"), later);
        assert_eq!(
            agg.windows.len(),
            2,
            "only the owing window and the new key"
        );
        assert_eq!(agg.take_suppressed(&owes, t0), 1);
    }

    #[test]
    fn principal_key_prefers_the_username_then_the_address() {
        let p = |u: Option<&str>, ip: Option<&str>| BlockPrincipal {
            username: u.map(str::to_string),
            api_token_id: None,
            ip: ip.map(|s| s.parse().unwrap()),
            correlation_id: None,
        };
        assert_eq!(p(Some("ci"), Some("10.0.0.1")).key(), "user:ci");
        assert_eq!(p(None, Some("10.0.0.1")).key(), "anonymous:10.0.0.1");
        assert_eq!(p(None, None).key(), "anonymous");
    }

    /// #4987: two API tokens of one user are separate keys, so the summary
    /// row of one never absorbs the other's refusals.
    #[test]
    fn principal_key_tells_two_tokens_of_one_user_apart() {
        let token = |id: Option<Uuid>| BlockPrincipal {
            username: Some("ci".to_string()),
            api_token_id: id,
            ip: None,
            correlation_id: None,
        };
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        assert_ne!(token(Some(a)).key(), token(Some(b)).key());
        assert_ne!(token(Some(a)).key(), token(None).key());
        assert_eq!(token(None).key(), "user:ci");
    }

    /// #4987: the principal reads the token id the auth path recorded on the
    /// request.
    #[tokio::test]
    async fn principal_carries_the_recorded_api_token() {
        use crate::api::middleware::request_span as rs;
        let id = Uuid::new_v4();
        let p = rs::with_request_span(tracing::Span::none(), async {
            rs::record_user("ci");
            rs::record_api_token(id);
            BlockPrincipal::current()
        })
        .await;
        assert_eq!(p.username.as_deref(), Some("ci"));
        assert_eq!(p.api_token_id, Some(id));
    }

    /// #4987: refused-pull audit writes run at most `permits` at a time, and
    /// past the backlog a write is dropped instead of queued.
    #[tokio::test]
    async fn bounded_write_caps_concurrency_and_backlog() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let permits = Arc::new(tokio::sync::Semaphore::new(2));
        let pending = Arc::new(AtomicUsize::new(0));
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..20 {
            let (permits, pending, running, peak) = (
                permits.clone(),
                pending.clone(),
                running.clone(),
                peak.clone(),
            );
            tasks.push(tokio::spawn(async move {
                bounded_write(&permits, &pending, 100, async {
                    let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    running.fetch_sub(1, Ordering::SeqCst);
                })
                .await
            }));
        }
        for t in tasks {
            assert!(t.await.unwrap(), "under the backlog every write runs");
        }
        assert!(peak.load(Ordering::SeqCst) <= 2, "peak {peak:?}");
        assert_eq!(pending.load(Ordering::SeqCst), 0);

        // A full backlog drops the write without running it.
        let closed = tokio::sync::Semaphore::new(0);
        let full = AtomicUsize::new(3);
        let ran = AtomicUsize::new(0);
        let written = bounded_write(&closed, &full, 3, async {
            ran.fetch_add(1, Ordering::SeqCst);
        })
        .await;
        assert!(!written);
        assert_eq!(ran.load(Ordering::SeqCst), 0);
        assert_eq!(
            full.load(Ordering::SeqCst),
            3,
            "a dropped write is not counted"
        );
    }

    /// #4987: the row names the API token the refused pull authenticated with.
    #[tokio::test]
    async fn the_audit_row_records_the_api_token_id() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        let token = Uuid::new_v4();
        let event = ProxyScanBlockEvent {
            license_reason: None,
            repository_id: repo_id,
            path: "left-pad-1.0.0.tgz".to_string(),
            checksum_sha256: Some(format!("{:064x}", Uuid::new_v4().as_u128())),
        };
        let principal = |api_token_id| BlockPrincipal {
            username: None,
            api_token_id,
            ip: None,
            correlation_id: None,
        };
        write_proxy_scan_blocked(&pool, &event, &principal(Some(token)), 1, false).await;
        let with_token = tdh::audit_row_eventually(&pool, repo_id, "PROXY_SCAN_BLOCKED").await;
        let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        write_proxy_scan_blocked(&pool, &event, &principal(None), 1, false).await;
        let without = tdh::audit_row_eventually(&pool, repo_id, "PROXY_SCAN_BLOCKED").await;
        let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(dir);

        assert_eq!(with_token.details["api_token_id"], token.to_string());
        assert!(without.details["api_token_id"].is_null());
    }

    #[test]
    fn action_string_is_stable() {
        assert_eq!(AuditAction::ProxyScanBlocked.as_str(), "PROXY_SCAN_BLOCKED");
        assert!(AuditAction::ProxyScanBlocked.as_str().len() <= 100);
        assert_eq!(AuditAction::UpstreamFetched.as_str(), "UPSTREAM_FETCHED");
        assert_eq!(AuditAction::ConfigImported.as_str(), "CONFIG_IMPORTED");
        assert_eq!(AuditAction::GroupCreated.as_str(), "GROUP_CREATED");
        assert_eq!(AuditAction::GroupUpdated.as_str(), "GROUP_UPDATED");
        assert_eq!(AuditAction::GroupDeleted.as_str(), "GROUP_DELETED");
        assert_eq!(
            AuditAction::GroupMembersAdded.as_str(),
            "GROUP_MEMBERS_ADDED"
        );
        assert_eq!(
            AuditAction::GroupMembersRemoved.as_str(),
            "GROUP_MEMBERS_REMOVED"
        );
        assert_eq!(AuditAction::BuildDeleted.as_str(), "BUILD_DELETED");
    }

    /// #5253: the MCP registry vocabulary is a published contract
    /// (`docs/audit-events.md`).
    #[test]
    fn mcp_action_names_and_outcomes() {
        use crate::services::audit_export::Outcome;
        for (action, name, outcome) in [
            (
                AuditAction::McpPackagePinned,
                "MCP_PACKAGE_PINNED",
                Outcome::Success,
            ),
            (
                AuditAction::McpPinDriftDetected,
                "MCP_PIN_DRIFT_DETECTED",
                Outcome::Success,
            ),
            (
                AuditAction::McpServerDownloadRefused,
                "MCP_SERVER_DOWNLOAD_REFUSED",
                Outcome::Denied,
            ),
            (
                AuditAction::McpServerPublished,
                "MCP_SERVER_PUBLISHED",
                Outcome::Success,
            ),
            (
                AuditAction::McpServerStatusChanged,
                "MCP_SERVER_STATUS_CHANGED",
                Outcome::Success,
            ),
            (
                AuditAction::McpServerApproved,
                "MCP_SERVER_APPROVED",
                Outcome::Success,
            ),
            (
                AuditAction::McpServerRejected,
                "MCP_SERVER_REJECTED",
                Outcome::Denied,
            ),
            (
                AuditAction::McpServerReopened,
                "MCP_SERVER_REOPENED",
                Outcome::Success,
            ),
            (
                AuditAction::McpServerContentDrift,
                "MCP_SERVER_CONTENT_DRIFT",
                Outcome::Success,
            ),
            (
                AuditAction::McpGateUnavailable,
                "MCP_GATE_UNAVAILABLE",
                Outcome::Failure,
            ),
            (
                AuditAction::McpNameCaseTwinReplicated,
                "MCP_NAME_CASE_TWIN_REPLICATED",
                Outcome::Success,
            ),
            (
                AuditAction::McpCapabilitiesIngested,
                "MCP_CAPABILITIES_INGESTED",
                Outcome::Success,
            ),
            (
                AuditAction::McpToolsDrift,
                "MCP_TOOLS_DRIFT",
                Outcome::Success,
            ),
            (
                AuditAction::McpNamespaceGranted,
                "MCP_NAMESPACE_GRANTED",
                Outcome::Success,
            ),
            (
                AuditAction::McpNamespaceRevoked,
                "MCP_NAMESPACE_REVOKED",
                Outcome::Success,
            ),
            (
                AuditAction::McpNamespaceProofVerified,
                "MCP_NAMESPACE_PROOF_VERIFIED",
                Outcome::Success,
            ),
            (
                AuditAction::McpNamespaceProofFailed,
                "MCP_NAMESPACE_PROOF_FAILED",
                Outcome::Failure,
            ),
            (
                AuditAction::McpServerEdited,
                "MCP_SERVER_EDITED",
                Outcome::Success,
            ),
            (
                AuditAction::McpServerDeleted,
                "MCP_SERVER_DELETED",
                Outcome::Success,
            ),
            (
                AuditAction::McpServerPurged,
                "MCP_SERVER_PURGED",
                Outcome::Success,
            ),
            (
                AuditAction::McpMirrorSynced,
                "MCP_MIRROR_SYNCED",
                Outcome::Success,
            ),
            (
                AuditAction::McpBundleSignatureRejected,
                "MCP_BUNDLE_SIGNATURE_REJECTED",
                Outcome::Denied,
            ),
        ] {
            assert_eq!(action.as_str(), name);
            assert_eq!(action.outcome(), outcome);
        }
    }
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    // -----------------------------------------------------------------------
    // AuditAction::as_str
    // -----------------------------------------------------------------------

    #[test]
    fn test_audit_action_as_str_authentication() {
        assert_eq!(AuditAction::Login.as_str(), "LOGIN");
        assert_eq!(AuditAction::Logout.as_str(), "LOGOUT");
        assert_eq!(AuditAction::LoginFailed.as_str(), "LOGIN_FAILED");
        assert_eq!(AuditAction::PasswordChanged.as_str(), "PASSWORD_CHANGED");
        assert_eq!(AuditAction::ApiTokenCreated.as_str(), "API_TOKEN_CREATED");
        assert_eq!(AuditAction::ApiTokenRevoked.as_str(), "API_TOKEN_REVOKED");
    }

    #[test]
    fn test_audit_action_as_str_user_management() {
        assert_eq!(AuditAction::UserCreated.as_str(), "USER_CREATED");
        assert_eq!(AuditAction::UserUpdated.as_str(), "USER_UPDATED");
        assert_eq!(AuditAction::UserDeleted.as_str(), "USER_DELETED");
        assert_eq!(AuditAction::UserDisabled.as_str(), "USER_DISABLED");
        assert_eq!(AuditAction::RoleAssigned.as_str(), "ROLE_ASSIGNED");
        assert_eq!(AuditAction::RoleRevoked.as_str(), "ROLE_REVOKED");
    }

    #[test]
    fn test_audit_action_as_str_repository() {
        assert_eq!(
            AuditAction::RepositoryCreated.as_str(),
            "REPOSITORY_CREATED"
        );
        assert_eq!(
            AuditAction::RepositoryUpdated.as_str(),
            "REPOSITORY_UPDATED"
        );
        assert_eq!(
            AuditAction::RepositoryDeleted.as_str(),
            "REPOSITORY_DELETED"
        );
        assert_eq!(
            AuditAction::RepositoryPermissionChanged.as_str(),
            "REPOSITORY_PERMISSION_CHANGED"
        );
    }

    #[test]
    fn test_audit_action_as_str_artifact() {
        assert_eq!(AuditAction::ArtifactUploaded.as_str(), "ARTIFACT_UPLOADED");
        assert_eq!(
            AuditAction::ArtifactDownloaded.as_str(),
            "ARTIFACT_DOWNLOADED"
        );
        assert_eq!(AuditAction::ArtifactDeleted.as_str(), "ARTIFACT_DELETED");
        assert_eq!(
            AuditAction::ArtifactMetadataUpdated.as_str(),
            "ARTIFACT_METADATA_UPDATED"
        );
        assert_eq!(AuditAction::ArtifactRestored.as_str(), "ARTIFACT_RESTORED");
        assert_eq!(AuditAction::ArtifactPurged.as_str(), "ARTIFACT_PURGED");
    }

    #[test]
    fn test_audit_action_as_str_system() {
        assert_eq!(AuditAction::BackupStarted.as_str(), "BACKUP_STARTED");
        assert_eq!(AuditAction::BackupCompleted.as_str(), "BACKUP_COMPLETED");
        assert_eq!(AuditAction::BackupFailed.as_str(), "BACKUP_FAILED");
        assert_eq!(AuditAction::RestoreStarted.as_str(), "RESTORE_STARTED");
        assert_eq!(AuditAction::RestoreCompleted.as_str(), "RESTORE_COMPLETED");
        assert_eq!(AuditAction::RestoreFailed.as_str(), "RESTORE_FAILED");
        assert_eq!(
            AuditAction::RestoreIdentityRowsSkipped.as_str(),
            "RESTORE_IDENTITY_ROWS_SKIPPED"
        );
    }

    #[test]
    fn test_audit_action_as_str_peer() {
        assert_eq!(AuditAction::PeerRegistered.as_str(), "PEER_REGISTERED");
        assert_eq!(AuditAction::PeerUnregistered.as_str(), "PEER_UNREGISTERED");
        assert_eq!(AuditAction::PeerSyncStarted.as_str(), "PEER_SYNC_STARTED");
        assert_eq!(
            AuditAction::PeerSyncCompleted.as_str(),
            "PEER_SYNC_COMPLETED"
        );
    }

    #[test]
    fn test_audit_action_as_str_configuration() {
        assert_eq!(AuditAction::SettingChanged.as_str(), "SETTING_CHANGED");
        assert_eq!(AuditAction::PluginInstalled.as_str(), "PLUGIN_INSTALLED");
        assert_eq!(
            AuditAction::PluginUninstalled.as_str(),
            "PLUGIN_UNINSTALLED"
        );
        assert_eq!(AuditAction::PluginEnabled.as_str(), "PLUGIN_ENABLED");
        assert_eq!(AuditAction::PluginDisabled.as_str(), "PLUGIN_DISABLED");
        assert_eq!(
            AuditAction::EmailSubscriptionCreated.as_str(),
            "EMAIL_SUBSCRIPTION_CREATED"
        );
        assert_eq!(
            AuditAction::EmailSubscriptionDeleted.as_str(),
            "EMAIL_SUBSCRIPTION_DELETED"
        );
        assert_eq!(AuditAction::SbomGenerated.as_str(), "SBOM_GENERATED");
        assert_eq!(AuditAction::SbomRead.as_str(), "SBOM_READ");
    }

    #[test]
    fn test_audit_action_as_str_scanning() {
        assert_eq!(AuditAction::ScanReaped.as_str(), "SCAN_REAPED");
    }

    #[test]
    fn test_audit_action_as_str_permission_denied() {
        // #2366: authorization-denial event.
        assert_eq!(AuditAction::PermissionDenied.as_str(), "PERMISSION_DENIED");
    }

    #[test]
    fn test_audit_action_as_str_conda_lifecycle() {
        // #4709: conda withdraw, attestation outcomes, environment lifecycle.
        assert_eq!(
            AuditAction::CondaPackageWithdrawn.as_str(),
            "CONDA_PACKAGE_WITHDRAWN"
        );
        assert_eq!(
            AuditAction::AttestationVerified.as_str(),
            "ATTESTATION_VERIFIED"
        );
        assert_eq!(
            AuditAction::AttestationRejected.as_str(),
            "ATTESTATION_REJECTED"
        );
        assert_eq!(
            AuditAction::EnvironmentRegistered.as_str(),
            "ENVIRONMENT_REGISTERED"
        );
        assert_eq!(
            AuditAction::EnvironmentDeleted.as_str(),
            "ENVIRONMENT_DELETED"
        );
    }

    #[test]
    fn test_audit_action_as_str_detection_gaps() {
        // #4677: rate-limited logins and external findings ingest.
        assert_eq!(AuditAction::LoginRateLimited.as_str(), "LOGIN_RATE_LIMITED");
        assert_eq!(
            AuditAction::ExternalFindingsIngested.as_str(),
            "EXTERNAL_FINDINGS_INGESTED"
        );
    }

    // -----------------------------------------------------------------------
    // ResourceType::as_str
    // -----------------------------------------------------------------------

    #[test]
    fn test_resource_type_as_str_all_variants() {
        assert_eq!(ResourceType::User.as_str(), "user");
        assert_eq!(ResourceType::Repository.as_str(), "repository");
        assert_eq!(ResourceType::Artifact.as_str(), "artifact");
        assert_eq!(ResourceType::Role.as_str(), "role");
        assert_eq!(ResourceType::ApiToken.as_str(), "api_token");
        assert_eq!(ResourceType::PeerInstance.as_str(), "peer_instance");
        assert_eq!(ResourceType::Backup.as_str(), "backup");
        assert_eq!(ResourceType::Setting.as_str(), "setting");
        assert_eq!(ResourceType::Plugin.as_str(), "plugin");
        assert_eq!(ResourceType::ScanResult.as_str(), "scan_result");
        assert_eq!(
            ResourceType::PromotionApproval.as_str(),
            "promotion_approval"
        );
        assert_eq!(ResourceType::PermissionRule.as_str(), "permission_rule");
        assert_eq!(ResourceType::SsoProvider.as_str(), "sso_provider");
        assert_eq!(ResourceType::SigningKey.as_str(), "signing_key");
        assert_eq!(ResourceType::Webhook.as_str(), "webhook");
        assert_eq!(ResourceType::SyncPolicy.as_str(), "sync_policy");
        assert_eq!(ResourceType::Environment.as_str(), "environment");
        assert_eq!(ResourceType::Group.as_str(), "group");
        assert_eq!(ResourceType::Build.as_str(), "build");
    }

    /// #4710: the core privileged-action vocabulary. The names are a published
    /// contract (`docs/audit-events.md`, SIEM rules key on them), so pin every
    /// one together with its export outcome.
    #[test]
    fn test_core_privileged_action_names_and_outcomes() {
        use crate::services::audit_export::Outcome;
        let cases = [
            (
                AuditAction::FindingAcknowledged,
                "FINDING_ACKNOWLEDGED",
                Outcome::Success,
            ),
            (
                AuditAction::FindingAcknowledgementRevoked,
                "FINDING_ACKNOWLEDGEMENT_REVOKED",
                Outcome::Success,
            ),
            (
                AuditAction::FindingAcknowledgementCarried,
                "FINDING_ACKNOWLEDGEMENT_CARRIED",
                Outcome::Success,
            ),
            (
                AuditAction::FindingAcknowledgementNotCarried,
                "FINDING_ACKNOWLEDGEMENT_NOT_CARRIED",
                Outcome::Success,
            ),
            (
                AuditAction::FindingAcknowledgementExpired,
                "FINDING_ACKNOWLEDGEMENT_EXPIRED",
                Outcome::Success,
            ),
            (
                AuditAction::QuarantineReleased,
                "QUARANTINE_RELEASED",
                Outcome::Success,
            ),
            (AuditAction::CacheSeeded, "CACHE_SEEDED", Outcome::Success),
            (
                AuditAction::QuarantineRejected,
                "QUARANTINE_REJECTED",
                Outcome::Success,
            ),
            (
                AuditAction::PromotionApprovalGranted,
                "PROMOTION_APPROVAL_GRANTED",
                Outcome::Success,
            ),
            (
                AuditAction::PromotionApprovalDenied,
                "PROMOTION_APPROVAL_DENIED",
                Outcome::Denied,
            ),
            (
                AuditAction::ArtifactPromoted,
                "ARTIFACT_PROMOTED",
                Outcome::Success,
            ),
            (
                AuditAction::PromotionRefused,
                "PROMOTION_REFUSED",
                Outcome::Denied,
            ),
            (
                AuditAction::PromotionRejected,
                "PROMOTION_REJECTED",
                Outcome::Success,
            ),
            (
                AuditAction::PermissionRuleCreated,
                "PERMISSION_RULE_CREATED",
                Outcome::Success,
            ),
            (
                AuditAction::PermissionRuleUpdated,
                "PERMISSION_RULE_UPDATED",
                Outcome::Success,
            ),
            (
                AuditAction::PermissionRuleDeleted,
                "PERMISSION_RULE_DELETED",
                Outcome::Success,
            ),
            (
                AuditAction::SsoProviderCreated,
                "SSO_PROVIDER_CREATED",
                Outcome::Success,
            ),
            (
                AuditAction::SsoProviderUpdated,
                "SSO_PROVIDER_UPDATED",
                Outcome::Success,
            ),
            (
                AuditAction::SsoProviderDeleted,
                "SSO_PROVIDER_DELETED",
                Outcome::Success,
            ),
            (
                AuditAction::SsoProviderEnabled,
                "SSO_PROVIDER_ENABLED",
                Outcome::Success,
            ),
            (
                AuditAction::SsoProviderDisabled,
                "SSO_PROVIDER_DISABLED",
                Outcome::Success,
            ),
            (
                AuditAction::SigningKeyRotated,
                "SIGNING_KEY_ROTATED",
                Outcome::Success,
            ),
            (
                AuditAction::SigningKeyRevoked,
                "SIGNING_KEY_REVOKED",
                Outcome::Success,
            ),
            (
                AuditAction::SigningKeyTrustAttested,
                "SIGNING_KEY_TRUST_ATTESTED",
                Outcome::Success,
            ),
            (
                AuditAction::WebhookCreated,
                "WEBHOOK_CREATED",
                Outcome::Success,
            ),
            (
                AuditAction::WebhookUpdated,
                "WEBHOOK_UPDATED",
                Outcome::Success,
            ),
            (
                AuditAction::WebhookDeleted,
                "WEBHOOK_DELETED",
                Outcome::Success,
            ),
            (
                AuditAction::WebhookSecretRotated,
                "WEBHOOK_SECRET_ROTATED",
                Outcome::Success,
            ),
            (
                AuditAction::SyncPolicyCreated,
                "SYNC_POLICY_CREATED",
                Outcome::Success,
            ),
            (
                AuditAction::SyncPolicyUpdated,
                "SYNC_POLICY_UPDATED",
                Outcome::Success,
            ),
            (
                AuditAction::SyncPolicyDeleted,
                "SYNC_POLICY_DELETED",
                Outcome::Success,
            ),
        ];
        for (action, name, outcome) in cases {
            assert_eq!(action.as_str(), name);
            assert_eq!(action.outcome(), outcome, "{name}");
        }
    }

    #[test]
    fn test_for_principal_records_actor() {
        let auth = crate::api::handlers::test_db_helpers::make_auth(Uuid::new_v4(), "alice");
        let entry =
            AuditEntry::for_principal(AuditAction::WebhookCreated, ResourceType::Webhook, &auth);
        assert_eq!(entry.user_id(), Some(auth.user_id));
        assert_eq!(entry.actor_name_ref(), Some("alice"));
        assert_eq!(entry.resource_type().as_str(), "webhook");
    }

    #[test]
    fn test_changed_fields_lists_differing_keys_only() {
        let before = serde_json::json!({
            "name": "a", "is_enabled": true, "has_secret": true,
            "updated_at": "t1", "created_at": "t0", "gone": 1
        });
        let after = serde_json::json!({
            "name": "b", "is_enabled": true, "has_secret": true,
            "updated_at": "t2", "created_at": "t0", "added": 2
        });
        assert_eq!(
            changed_fields(&before, &after),
            vec!["added", "gone", "name"]
        );
        assert!(changed_fields(&before, &before).is_empty());
        assert!(changed_fields(&serde_json::json!(1), &after).is_empty());
    }

    // -----------------------------------------------------------------------
    // AuditEntry builder
    // -----------------------------------------------------------------------

    #[test]
    fn test_audit_entry_new_defaults() {
        let entry = AuditEntry::new(AuditAction::Login, ResourceType::User);
        assert!(entry.user_id.is_none());
        assert!(entry.resource_id.is_none());
        assert!(entry.details.is_none());
        assert!(entry.ip_address.is_none());
        // Outside a request scope the correlation_id falls back to a
        // generated UUID (#2414 preserves the pre-existing behavior here).
        assert!(Uuid::parse_str(&entry.correlation_id).is_ok());
    }

    /// #2414: inside a correlation scope (what `correlation_id_middleware`
    /// establishes per request), `new()` inherits the scoped ID instead of
    /// generating one.
    #[tokio::test]
    async fn test_audit_entry_new_inherits_scoped_correlation() {
        use crate::api::middleware::tracing::{with_correlation_scope, CorrelationId};
        let entry = with_correlation_scope(CorrelationId::new("scoped-audit-correlation"), async {
            AuditEntry::new(AuditAction::Login, ResourceType::User)
        })
        .await;
        assert_eq!(entry.correlation_id, "scoped-audit-correlation");
    }

    #[test]
    fn test_audit_entry_builder_user() {
        let user_id = Uuid::new_v4();
        let entry = AuditEntry::new(AuditAction::Login, ResourceType::User).user(user_id);
        assert_eq!(entry.user_id, Some(user_id));
    }

    #[test]
    fn test_audit_entry_builder_resource() {
        let resource_id = Uuid::new_v4();
        let entry = AuditEntry::new(AuditAction::ArtifactUploaded, ResourceType::Artifact)
            .resource(resource_id);
        assert_eq!(entry.resource_id, Some(resource_id));
    }

    #[test]
    fn test_audit_entry_builder_details() {
        let details = serde_json::json!({"key": "value", "count": 42});
        let entry = AuditEntry::new(AuditAction::SettingChanged, ResourceType::Setting)
            .details(details.clone());
        assert_eq!(entry.details, Some(details));
    }

    // -----------------------------------------------------------------------
    // PR #1212 audit, finding H1: `details(...)` strips user-supplied
    // `actor` so a future call site that forwards partially user-controlled
    // JSON cannot spoof a system actor in the audit stream. `system_actor()`
    // is the only sanctioned writer of the reserved key.
    // -----------------------------------------------------------------------

    #[test]
    fn test_audit_entry_details_strips_user_supplied_actor_key() {
        let supplied = serde_json::json!({
            "actor": "system:fake_janitor",
            "subscription_id": "abc-123",
        });
        let entry =
            AuditEntry::new(AuditAction::SettingChanged, ResourceType::Setting).details(supplied);
        let details = entry.details.expect("details populated");
        let obj = details
            .as_object()
            .expect("details remains an Object after strip");
        assert!(
            !obj.contains_key("actor"),
            "details(...) must strip user-supplied actor; H1 enforcement"
        );
        assert_eq!(
            obj.get("subscription_id"),
            Some(&serde_json::Value::String("abc-123".to_string())),
            "other keys must round-trip after the strip"
        );
    }

    #[test]
    fn test_audit_entry_details_wraps_non_object_values() {
        // The envelope contract requires an object/null details value.
        let entry = AuditEntry::new(AuditAction::SettingChanged, ResourceType::Setting)
            .details(serde_json::json!("a scalar string"));
        assert_eq!(entry.details.unwrap()["value"], "a scalar string");
    }

    #[test]
    fn test_audit_entry_details_recursively_redacts_secret_keys() {
        let entry = AuditEntry::new(AuditAction::SettingChanged, ResourceType::Setting).details(
            serde_json::json!({
                "password": "hunter2",
                "nested": {
                    "Authorization": "Bearer secret",
                    "token_name": "safe metadata"
                },
                "items": [{"client-secret": "secret-value"}]
            }),
        );
        let details = entry.details.unwrap();
        assert_eq!(details["password"], AUDIT_REDACTED_VALUE);
        assert_eq!(details["nested"]["Authorization"], AUDIT_REDACTED_VALUE);
        assert_eq!(details["nested"]["token_name"], "safe metadata");
        assert_eq!(details["items"][0]["client-secret"], AUDIT_REDACTED_VALUE);
    }

    #[test]
    fn test_audit_entry_details_strips_upstream_url_userinfo() {
        // #4452: an upstream URL keeps its host/path as audit context but
        // never its embedded credentials, at any nesting depth.
        let entry = AuditEntry::new(AuditAction::RepositoryUpdated, ResourceType::Repository)
            .details(serde_json::json!({
                "upstream_url": "https://alice:s3cret@registry.example.com/simple",
                "repo": {"Index-Upstream-Url": "https://tok@index.example.com/"},
                "upstream_url_count": 3
            }));
        let details = entry.details.unwrap();
        assert_eq!(
            details["upstream_url"],
            "https://registry.example.com/simple"
        );
        assert_eq!(
            details["repo"]["Index-Upstream-Url"],
            "https://index.example.com/"
        );
        // A non-string value under a non-URL key is left alone.
        assert_eq!(details["upstream_url_count"], 3);
    }

    #[test]
    fn test_audit_entry_details_keeps_oversized_payload_for_the_db_row() {
        // Size-bounding applies only to the exported copy (see audit_export's
        // `bounded_details_for_export`); the stored details must never lose
        // data to an export concern.
        let big = "x".repeat(70_000);
        let entry = AuditEntry::new(AuditAction::SettingChanged, ResourceType::Setting)
            .details(serde_json::json!({"value": big}));
        let details = entry.details.unwrap();
        assert_eq!(details["value"].as_str().unwrap().len(), 70_000);
    }

    #[test]
    fn test_audit_entry_details_strips_actor_even_when_only_key() {
        let entry = AuditEntry::new(AuditAction::SettingChanged, ResourceType::Setting)
            .details(serde_json::json!({"actor": "system:fake"}));
        let obj = entry
            .details
            .as_ref()
            .and_then(|v| v.as_object())
            .expect("details remains an Object after strip");
        assert!(obj.is_empty());
    }

    #[test]
    fn test_audit_entry_system_actor_sets_actor_key() {
        let entry = AuditEntry::new(AuditAction::ScanReaped, ResourceType::ScanResult)
            .details(serde_json::json!({"reason": "stuck_running_janitor"}))
            .system_actor("system:stuck_scan_janitor");
        let obj = entry
            .details
            .as_ref()
            .and_then(|v| v.as_object())
            .expect("details Object after system_actor");
        assert_eq!(
            obj.get("actor"),
            Some(&serde_json::Value::String(
                "system:stuck_scan_janitor".to_string()
            ))
        );
        assert_eq!(
            obj.get("reason"),
            Some(&serde_json::Value::String(
                "stuck_running_janitor".to_string()
            ))
        );
    }

    #[test]
    fn test_audit_entry_system_actor_seeds_object_when_no_details_set() {
        // `system_actor()` without a prior `.details(...)` still produces a
        // valid Object with just the actor; callers that have no payload
        // (e.g. heartbeat-style audit entries) get a clean shape.
        let entry = AuditEntry::new(AuditAction::ScanReaped, ResourceType::ScanResult)
            .system_actor("system:stuck_scan_janitor");
        let obj = entry
            .details
            .as_ref()
            .and_then(|v| v.as_object())
            .expect("details Object seeded by system_actor");
        assert_eq!(obj.len(), 1);
        assert_eq!(
            obj.get("actor"),
            Some(&serde_json::Value::String(
                "system:stuck_scan_janitor".to_string()
            ))
        );
    }

    #[test]
    fn test_audit_entry_system_actor_overrides_stripped_actor() {
        // A user-supplied `actor` is stripped in `.details(...)`; the
        // janitor's subsequent `.system_actor()` is the only path that
        // can write the reserved key. Composed in order, the final value
        // is exactly what `system_actor` set.
        let entry = AuditEntry::new(AuditAction::ScanReaped, ResourceType::ScanResult)
            .details(serde_json::json!({
                "actor": "spoofed:attacker",
                "reason": "stuck_running_janitor",
            }))
            .system_actor("system:stuck_scan_janitor");
        let obj = entry
            .details
            .as_ref()
            .and_then(|v| v.as_object())
            .expect("details Object");
        assert_eq!(
            obj.get("actor"),
            Some(&serde_json::Value::String(
                "system:stuck_scan_janitor".to_string()
            ))
        );
    }

    #[test]
    fn test_audit_entry_system_actor_preserves_wrapped_scalar_details() {
        let entry = AuditEntry::new(AuditAction::ScanReaped, ResourceType::ScanResult)
            .details(serde_json::json!("scalar"))
            .system_actor("system:stuck_scan_janitor");
        let obj = entry
            .details
            .as_ref()
            .and_then(|v| v.as_object())
            .expect("details normalized to Object");
        assert_eq!(obj.len(), 2);
        assert_eq!(obj.get("value"), Some(&serde_json::json!("scalar")));
        assert_eq!(
            obj.get("actor"),
            Some(&serde_json::Value::String(
                "system:stuck_scan_janitor".to_string()
            ))
        );
    }

    #[tokio::test]
    async fn test_with_request_client_ip_picks_up_scoped_request_ip() {
        // #3888: inside a request scope (what client_ip_context_middleware
        // establishes) the entry carries the resolved client IP.
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
        let entry = crate::api::middleware::client_ip::with_client_ip_scope(Some(ip), async {
            AuditEntry::new(AuditAction::Login, ResourceType::User).with_request_client_ip()
        })
        .await;
        assert_eq!(entry.ip_address, Some(ip));
    }

    #[tokio::test]
    async fn test_with_request_client_ip_outside_scope_keeps_none() {
        // Background jobs / detached tasks have no request IP; the entry must
        // record NULL rather than a sentinel or a stale address.
        let entry =
            AuditEntry::new(AuditAction::Login, ResourceType::User).with_request_client_ip();
        assert!(entry.ip_address.is_none());
    }

    #[tokio::test]
    async fn with_request_client_ip_records_null_when_verified_ip_is_unknown() {
        // A best-effort (XFF-derived, unverifiable) address with NO
        // verified grade — the topology behind a trusted proxy without
        // XFF_TRUSTED_FOR_AUTHZ — must NOT be attributed in the audit row:
        // NULL is the honest record.
        let best = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 33));
        let entry =
            crate::api::middleware::client_ip::with_client_ip_context(Some(best), None, async {
                AuditEntry::new(AuditAction::Login, ResourceType::User).with_request_client_ip()
            })
            .await;
        assert_eq!(entry.ip_address, None);

        // And the verified grade, when present, is the one attributed.
        let verified = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
        let entry = crate::api::middleware::client_ip::with_client_ip_context(
            Some(best),
            Some(verified),
            async {
                AuditEntry::new(AuditAction::Login, ResourceType::User).with_request_client_ip()
            },
        )
        .await;
        assert_eq!(entry.ip_address, Some(verified));
    }

    #[tokio::test]
    async fn new_entry_defaults_to_the_verified_request_client_ip_4762() {
        // #4762: a writer that never opts in still records the verified
        // client IP of the request it runs in; only the verified grade is
        // used, and an explicit `.ip(..)` still wins.
        use crate::api::middleware::client_ip::with_client_ip_context;
        let best = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 33));
        let verified = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 62));
        let entry = with_client_ip_context(Some(best), Some(verified), async {
            AuditEntry::new(AuditAction::RepositoryCreated, ResourceType::Repository)
        })
        .await;
        assert_eq!(entry.ip_address, Some(verified));

        let entry = with_client_ip_context(Some(best), None, async {
            AuditEntry::new(AuditAction::UserCreated, ResourceType::User)
        })
        .await;
        assert_eq!(
            entry.ip_address, None,
            "an unverified address is never recorded"
        );

        let explicit = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let entry = with_client_ip_context(Some(best), Some(verified), async {
            AuditEntry::new(AuditAction::UserCreated, ResourceType::User).ip(explicit)
        })
        .await;
        assert_eq!(entry.ip_address, Some(explicit));
    }

    #[test]
    fn test_audit_entry_builder_ip_v4() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100));
        let entry = AuditEntry::new(AuditAction::Login, ResourceType::User).ip(ip);
        assert_eq!(entry.ip_address, Some(ip));
    }

    #[test]
    fn test_audit_entry_builder_ip_v6() {
        let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let entry = AuditEntry::new(AuditAction::Login, ResourceType::User).ip(ip);
        assert_eq!(entry.ip_address, Some(ip));
    }

    #[test]
    fn test_audit_entry_builder_correlation() {
        // #2414: correlation IDs are strings — caller-supplied header values
        // and W3C trace IDs, not just UUIDs.
        let entry = AuditEntry::new(AuditAction::BackupStarted, ResourceType::Backup)
            .correlation("caller-supplied-correlation");
        assert_eq!(entry.correlation_id, "caller-supplied-correlation");
    }

    #[test]
    fn test_audit_entry_builder_full_chain() {
        let user_id = Uuid::new_v4();
        let resource_id = Uuid::new_v4();
        let correlation_id = "full-chain-correlation".to_string();
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let details = serde_json::json!({"action": "test"});

        let entry = AuditEntry::new(AuditAction::ArtifactDeleted, ResourceType::Artifact)
            .user(user_id)
            .resource(resource_id)
            .details(details.clone())
            .ip(ip)
            .correlation(correlation_id.clone());

        assert_eq!(entry.user_id, Some(user_id));
        assert_eq!(entry.resource_id, Some(resource_id));
        assert_eq!(entry.details, Some(details));
        assert_eq!(entry.ip_address, Some(ip));
        assert_eq!(entry.correlation_id, correlation_id);
    }

    // -----------------------------------------------------------------------
    // #2413: export-envelope builder fields (event_id, actor_name,
    // resource_name, outcome override, typed details).
    // -----------------------------------------------------------------------

    #[test]
    fn test_audit_entry_mints_unique_event_id() {
        let a = AuditEntry::new(AuditAction::Login, ResourceType::User);
        let b = AuditEntry::new(AuditAction::Login, ResourceType::User);
        assert!(!a.event_id().is_nil());
        assert_ne!(a.event_id(), b.event_id(), "each entry gets a fresh id");
    }

    #[test]
    fn test_audit_entry_actor_and_resource_name_builders() {
        let entry = AuditEntry::new(AuditAction::RepositoryCreated, ResourceType::Repository)
            .actor_name("alice")
            .resource_name("maven-releases");
        assert_eq!(entry.actor_name_ref(), Some("alice"));
        assert_eq!(entry.resource_name_ref(), Some("maven-releases"));
    }

    #[test]
    fn test_audit_entry_labels_are_bounded_on_utf8_boundary() {
        let oversized = "é".repeat(AUDIT_LABEL_MAX_BYTES);
        let entry = AuditEntry::new(AuditAction::RepositoryCreated, ResourceType::Repository)
            .actor_name(&oversized)
            .resource_name(&oversized);
        for value in [
            entry.actor_name_ref().unwrap(),
            entry.resource_name_ref().unwrap(),
        ] {
            assert!(value.len() <= AUDIT_LABEL_MAX_BYTES);
            assert!(value.is_char_boundary(value.len()));
        }
    }

    #[test]
    fn test_audit_entry_outcome_override_builder() {
        let entry =
            AuditEntry::new(AuditAction::Login, ResourceType::User).outcome(Outcome::Failure);
        assert_eq!(entry.outcome_override(), Some(Outcome::Failure));
        // Unset by default.
        let plain = AuditEntry::new(AuditAction::Login, ResourceType::User);
        assert_eq!(plain.outcome_override(), None);
    }

    #[test]
    fn test_audit_entry_details_typed_serializes_and_sanitizes() {
        #[derive(serde::Serialize)]
        struct Payload {
            key: &'static str,
            actor: &'static str,
        }
        // The typed path routes through `details(...)`, so the reserved `actor`
        // key is still stripped (anti-spoof).
        let entry = AuditEntry::new(AuditAction::SettingChanged, ResourceType::Setting)
            .details_typed(Payload {
                key: "maven-releases",
                actor: "spoof",
            });
        let details = entry.details_ref().expect("details present");
        let obj = details.as_object().unwrap();
        assert_eq!(obj.get("key").unwrap(), "maven-releases");
        assert!(!obj.contains_key("actor"), "typed details still sanitized");
    }

    // -----------------------------------------------------------------------
    // AuditAction Debug trait
    // -----------------------------------------------------------------------

    #[test]
    fn test_audit_action_debug() {
        let debug_str = format!("{:?}", AuditAction::Login);
        assert_eq!(debug_str, "Login");
    }

    #[test]
    fn test_resource_type_debug() {
        let debug_str = format!("{:?}", ResourceType::Artifact);
        assert_eq!(debug_str, "Artifact");
    }

    // -----------------------------------------------------------------------
    // AuditLogEntry struct construction
    // -----------------------------------------------------------------------

    #[test]
    fn test_audit_log_entry_construction() {
        let entry = AuditLogEntry {
            id: Uuid::new_v4(),
            user_id: Some(Uuid::new_v4()),
            action: "LOGIN".to_string(),
            resource_type: "user".to_string(),
            resource_id: Some(Uuid::new_v4()),
            details: Some(serde_json::json!({"ip": "127.0.0.1"})),
            ip_address: Some("127.0.0.1".to_string()),
            correlation_id: Uuid::new_v4().to_string(),
            created_at: chrono::Utc::now(),
        };
        assert_eq!(entry.action, "LOGIN");
        assert_eq!(entry.resource_type, "user");
        assert!(entry.user_id.is_some());
        assert!(entry.ip_address.is_some());
    }

    #[test]
    fn test_audit_log_entry_optional_fields_none() {
        let entry = AuditLogEntry {
            id: Uuid::new_v4(),
            user_id: None,
            action: "BACKUP_STARTED".to_string(),
            resource_type: "backup".to_string(),
            resource_id: None,
            details: None,
            ip_address: None,
            correlation_id: Uuid::new_v4().to_string(),
            created_at: chrono::Utc::now(),
        };
        assert!(entry.user_id.is_none());
        assert!(entry.resource_id.is_none());
        assert!(entry.details.is_none());
        assert!(entry.ip_address.is_none());
    }

    // -----------------------------------------------------------------------
    // AuditAction Clone + Copy
    // -----------------------------------------------------------------------

    #[test]
    fn test_audit_action_clone_copy() {
        let action = AuditAction::Login;
        let cloned = action;
        assert_eq!(action.as_str(), cloned.as_str());
    }

    #[test]
    fn test_resource_type_clone_copy() {
        let rt = ResourceType::Artifact;
        let cloned = rt;
        assert_eq!(rt.as_str(), cloned.as_str());
    }

    // -----------------------------------------------------------------------
    // #1617 Phase 1: auth-event audit helpers
    // -----------------------------------------------------------------------

    #[test]
    fn test_federated_login_details_marks_provider_and_method() {
        let details = federated_login_details("oidc", serde_json::json!({}));
        assert_eq!(details["provider"], "oidc");
        assert_eq!(details["auth_method"], "federated");
    }

    #[test]
    fn test_federated_login_details_merges_extra_object() {
        let details = federated_login_details("ldap", serde_json::json!({ "username": "alice" }));
        assert_eq!(details["provider"], "ldap");
        assert_eq!(details["username"], "alice");
    }

    #[test]
    fn test_federated_login_details_ignores_non_object_extra() {
        // A non-object `extra` must not clobber the base object.
        let details = federated_login_details("saml", serde_json::json!("nope"));
        assert_eq!(details["provider"], "saml");
        assert_eq!(details["auth_method"], "federated");
    }

    #[test]
    fn test_api_token_audit_entry_created_shape() {
        let actor = Uuid::new_v4();
        let token_id = Uuid::new_v4();
        let entry = api_token_audit_entry(
            AuditAction::ApiTokenCreated,
            actor,
            token_id,
            Some("ci-token"),
            "profile",
        );
        assert_eq!(entry.user_id(), Some(actor));
        assert_eq!(entry.resource_id(), Some(token_id));
        assert_eq!(entry.action().as_str(), "API_TOKEN_CREATED");
        assert_eq!(entry.resource_type().as_str(), "api_token");
        let details = entry.details_ref().expect("details present");
        assert_eq!(details["token_id"], token_id.to_string());
        assert_eq!(details["token_name"], "ci-token");
        assert_eq!(details["surface"], "profile");
    }

    #[test]
    fn test_api_token_audit_entry_revoked_without_name() {
        let actor = Uuid::new_v4();
        let token_id = Uuid::new_v4();
        let entry = api_token_audit_entry(
            AuditAction::ApiTokenRevoked,
            actor,
            token_id,
            None,
            "service_account",
        );
        assert_eq!(entry.action().as_str(), "API_TOKEN_REVOKED");
        let details = entry.details_ref().expect("details present");
        // A missing name serializes to JSON null, never the secret.
        assert!(details["token_name"].is_null());
        assert_eq!(details["surface"], "service_account");
    }

    #[test]
    fn test_api_token_audit_entry_never_carries_secret_key() {
        let entry = api_token_audit_entry(
            AuditAction::ApiTokenCreated,
            Uuid::new_v4(),
            Uuid::new_v4(),
            Some("t"),
            "user",
        );
        let details = entry.details_ref().expect("details present");
        let obj = details.as_object().expect("details is object");
        assert!(!obj.contains_key("token"));
        assert!(!obj.contains_key("secret"));
    }

    // -----------------------------------------------------------------------
    // #386 (#1617 Phase 1): auth-event audit completeness — new action
    // variants + pure builder helpers.
    // -----------------------------------------------------------------------

    #[test]
    fn test_audit_action_as_str_auth_event_completeness() {
        assert_eq!(AuditAction::TotpEnabled.as_str(), "TOTP_ENABLED");
        assert_eq!(AuditAction::TotpDisabled.as_str(), "TOTP_DISABLED");
        assert_eq!(
            AuditAction::SessionsInvalidated.as_str(),
            "SESSIONS_INVALIDATED"
        );
    }

    #[test]
    fn test_password_change_audit_entry_self_shape() {
        let subject = Uuid::new_v4();
        let entry = password_change_audit_entry(subject, subject, false);
        assert_eq!(entry.user_id(), Some(subject));
        assert_eq!(entry.resource_id(), Some(subject));
        assert_eq!(entry.action().as_str(), "PASSWORD_CHANGED");
        assert_eq!(entry.resource_type().as_str(), "user");
        let details = entry.details_ref().expect("details present");
        assert_eq!(details["actor_id"], subject.to_string());
        assert_eq!(details["by_admin"], false);
        let obj = details.as_object().expect("details is object");
        // The audit entry must never carry the password, a hash, or the
        // reserved (stripped) `actor` key.
        assert!(!obj.contains_key("password"));
        assert!(!obj.contains_key("hash"));
        assert!(!obj.contains_key("password_hash"));
        assert!(!obj.contains_key("actor"));
    }

    #[test]
    fn test_password_change_audit_entry_admin_records_distinct_actor() {
        let subject = Uuid::new_v4();
        let actor = Uuid::new_v4();
        let entry = password_change_audit_entry(subject, actor, true);
        // DB column semantics unchanged by #2413: `user_id` stays the subject;
        // the initiator rides the envelope-only override and details.actor_id.
        assert_eq!(entry.user_id(), Some(subject));
        assert_eq!(entry.actor_id_override(), Some(actor));
        let details = entry.details_ref().expect("details present");
        assert_eq!(details["actor_id"], actor.to_string());
        assert_eq!(details["by_admin"], true);
    }

    #[test]
    fn test_totp_audit_entry_enable_shape() {
        let subject = Uuid::new_v4();
        let entry = totp_audit_entry(AuditAction::TotpEnabled, subject);
        assert_eq!(entry.action().as_str(), "TOTP_ENABLED");
        assert_eq!(entry.resource_type().as_str(), "user");
        assert_eq!(entry.user_id(), Some(subject));
        assert_eq!(entry.resource_id(), Some(subject));
    }

    #[test]
    fn test_totp_audit_entry_disable_shape() {
        let subject = Uuid::new_v4();
        let entry = totp_audit_entry(AuditAction::TotpDisabled, subject);
        assert_eq!(entry.action().as_str(), "TOTP_DISABLED");
        assert_eq!(entry.user_id(), Some(subject));
        assert_eq!(entry.resource_id(), Some(subject));
    }

    #[test]
    fn test_totp_reset_audit_entry_names_the_admin_7669() {
        let subject = Uuid::new_v4();
        let actor = Uuid::new_v4();
        let entry = totp_reset_audit_entry(subject, actor);
        assert_eq!(entry.action().as_str(), "TOTP_DISABLED");
        assert_eq!(entry.user_id(), Some(subject));
        assert_eq!(entry.resource_id(), Some(subject));
        assert_eq!(entry.actor_id_override(), Some(actor));
        let details = entry.details_ref().expect("details present");
        assert_eq!(details["actor_id"], actor.to_string());
        assert_eq!(details["by_admin"], true);
    }

    #[test]
    fn test_sessions_invalidated_audit_entry_shape_and_trigger_roundtrip() {
        let subject = Uuid::new_v4();
        let actor = Uuid::new_v4();
        let entry = sessions_invalidated_audit_entry(subject, actor, "password_change");
        assert_eq!(entry.action().as_str(), "SESSIONS_INVALIDATED");
        assert_eq!(entry.resource_type().as_str(), "user");
        // DB column semantics unchanged by #2413 (see password-change test).
        assert_eq!(entry.user_id(), Some(subject));
        assert_eq!(entry.actor_id_override(), Some(actor));
        assert_eq!(entry.resource_id(), Some(subject));
        let details = entry.details_ref().expect("details present");
        assert_eq!(details["actor_id"], actor.to_string());
        assert_eq!(details["trigger"], "password_change");
        // Reserved key must not survive into the stored payload.
        assert!(!details.as_object().expect("object").contains_key("actor"));
    }

    // -----------------------------------------------------------------------
    // #2366: emit -> query round-trip against a real database. Skips cleanly
    // when `DATABASE_URL` is unset (the CI coverage job seeds Postgres, so it
    // is exercised there). Uses `user_id = None` to avoid the users FK.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_log_then_query_roundtrip_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let service = AuditService::new(pool);

        // A unique resource id keys this test's rows so parallel test processes
        // never see each other's events.
        let resource_id = Uuid::new_v4();
        let entry = AuditEntry::new(AuditAction::RepositoryCreated, ResourceType::Repository)
            .resource(resource_id)
            .details(serde_json::json!({ "key": "audit-roundtrip-test" }));
        let id = service.log(entry).await.expect("log succeeds");
        assert!(!id.is_nil());

        // Query by the unique resource id: exactly our row comes back, with the
        // action, resource type/id, and a populated timestamp.
        let (rows, total) = service
            .query(
                None,
                None,
                Some("repository"),
                Some(resource_id),
                None,
                None,
                None,
                0,
                50,
            )
            .await
            .expect("query succeeds");
        assert_eq!(total, 1, "exactly one event for the unique resource id");
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.action, "REPOSITORY_CREATED");
        assert_eq!(row.resource_type, "repository");
        assert_eq!(row.resource_id, Some(resource_id));
        assert_eq!(row.details.as_ref().unwrap()["key"], "audit-roundtrip-test");
        // No acting user on this event -> no embedded actor username (#2392).
        assert_eq!(row.actor_username, None);

        // A non-matching action filter excludes the row (filter is applied).
        let (rows2, total2) = service
            .query(
                None,
                Some("LOGIN"),
                None,
                Some(resource_id),
                None,
                None,
                None,
                0,
                50,
            )
            .await
            .expect("query succeeds");
        assert_eq!(total2, 0);
        assert!(rows2.is_empty());

        // Cleanup our row so the table does not accrete across test runs.
        // Runtime (non-macro) query so no offline `.sqlx` prepare is needed.
        let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
            .bind(resource_id)
            .execute(&service.db)
            .await;
    }

    // -----------------------------------------------------------------------
    // #2413: the exported stream record shares the DB row's id (the SIEM ↔
    // admin-API join key) and is emitted even when the DB write fails.
    // -----------------------------------------------------------------------

    /// The emitted record's `event_id` equals the `audit_log` row id, so a SIEM
    /// can join a stream event back to `GET /api/v1/admin/audit`. Requires a DB.
    #[tokio::test]
    async fn test_log_emits_record_sharing_event_id_with_db_row() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::audit_export::test_sink;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (buffer, _guard) = test_sink::install();
        let service = AuditService::new(pool);

        let resource_id = Uuid::new_v4();
        let corr = format!("emit-join-{}", Uuid::new_v4());
        let entry = AuditEntry::new(AuditAction::RepositoryDeleted, ResourceType::Repository)
            .resource(resource_id)
            .correlation(&corr)
            .actor_name("bob");
        let id = service.log(entry).await.expect("log succeeds");

        let mine: Vec<_> = buffer
            .records()
            .into_iter()
            .filter(|r| r["correlation_id"] == corr)
            .collect();
        assert_eq!(mine.len(), 1, "exactly one stream record for this event");
        assert_eq!(mine[0]["event_id"], id.to_string());
        assert_eq!(mine[0]["actor"]["name"], "bob");

        // The DB row carries the same id the record advertised.
        let (rows, _) = service
            .query(
                None,
                None,
                Some("repository"),
                Some(resource_id),
                None,
                None,
                None,
                0,
                10,
            )
            .await
            .expect("query succeeds");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, id);

        let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
            .bind(resource_id)
            .execute(&service.db)
            .await;
    }

    /// A DB-write failure must not also lose the SIEM copy: emission happens
    /// before the INSERT, so an unreachable pool still yields the stream record.
    /// Needs no database (the pool is lazy and never connects).
    #[tokio::test]
    async fn test_log_emits_record_even_when_db_write_fails() {
        use crate::services::audit_export::test_sink;
        use sqlx::postgres::PgPoolOptions;

        let (buffer, _guard) = test_sink::install();
        // Lazy pool to an unreachable address: connect_lazy never blocks; the
        // execute() inside log() is what fails.
        let pool = PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(250))
            .connect_lazy("postgres://u:p@127.0.0.1:1/none")
            .expect("lazy pool builds");
        let service = AuditService::new(pool);

        let corr = format!("db-down-{}", Uuid::new_v4());
        let entry =
            AuditEntry::new(AuditAction::LoginFailed, ResourceType::User).correlation(&corr);
        let event_id = entry.event_id();
        let result = service.log(entry).await;
        assert!(result.is_err(), "write fails against an unreachable pool");

        let mine: Vec<_> = buffer
            .records()
            .into_iter()
            .filter(|r| r["correlation_id"] == corr)
            .collect();
        assert_eq!(mine.len(), 1, "record emitted despite DB failure");
        assert_eq!(mine[0]["event_id"], event_id.to_string());
        assert_eq!(mine[0]["outcome"], "failure");
    }

    // -----------------------------------------------------------------------
    // #2392: the query embeds the actor's username via LEFT JOIN users —
    // present for a known user, NULL for system events, and NULL (row kept)
    // once the acting user is deleted.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_query_embeds_actor_username_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let service = AuditService::new(pool.clone());

        // Two events under one unique resource id: one by the known user, one
        // with no actor (system-style event).
        let resource_id = Uuid::new_v4();
        service
            .log(
                AuditEntry::new(AuditAction::RepositoryUpdated, ResourceType::Repository)
                    .user(user_id)
                    .resource(resource_id),
            )
            .await
            .expect("log user-actor event");
        service
            .log(
                AuditEntry::new(AuditAction::RepositoryCreated, ResourceType::Repository)
                    .resource(resource_id),
            )
            .await
            .expect("log system event");

        let (rows, total) = service
            .query(None, None, None, Some(resource_id), None, None, None, 0, 50)
            .await
            .expect("query succeeds");
        assert_eq!(total, 2);
        let user_row = rows
            .iter()
            .find(|r| r.user_id == Some(user_id))
            .expect("user-actor row present");
        assert_eq!(
            user_row.actor_username.as_deref(),
            Some(username.as_str()),
            "known actor's username is embedded"
        );
        let system_row = rows
            .iter()
            .find(|r| r.user_id.is_none())
            .expect("system row present");
        assert_eq!(system_row.actor_username, None, "system actor has no name");

        // Delete the acting user: the audit rows must survive (FK is
        // ON DELETE SET NULL) with the username now unresolvable -> NULL.
        tdh::cleanup_user(&pool, user_id).await;
        let (rows_after, total_after) = service
            .query(None, None, None, Some(resource_id), None, None, None, 0, 50)
            .await
            .expect("query after actor deletion succeeds");
        assert_eq!(total_after, 2, "rows survive actor deletion");
        assert!(
            rows_after.iter().all(|r| r.actor_username.is_none()),
            "deleted actor resolves to NULL username"
        );

        let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
            .bind(resource_id)
            .execute(&service.db)
            .await;
    }

    // -----------------------------------------------------------------------
    // #2414: end-to-end request → audit-row correlation contract. A request
    // carrying `X-Correlation-ID` is driven through the real
    // `correlation_id_middleware` into a handler that logs audit entries the
    // way production emitters do; the STORED rows must carry the caller's
    // exact value (which is a string, not a UUID) and all rows from one
    // request must share it.
    // -----------------------------------------------------------------------

    /// Logs two audit entries tagged with the test's unique resource id,
    /// mirroring a production handler that audits twice in one request.
    async fn double_audit_handler(
        axum::extract::State((pool, resource_id)): axum::extract::State<(PgPool, Uuid)>,
    ) -> &'static str {
        let service = AuditService::new(pool);
        service
            .log(
                AuditEntry::new(AuditAction::RepositoryCreated, ResourceType::Repository)
                    .resource(resource_id),
            )
            .await
            .expect("first audit write succeeds");
        service
            .log(
                AuditEntry::new(AuditAction::RepositoryUpdated, ResourceType::Repository)
                    .resource(resource_id),
            )
            .await
            .expect("second audit write succeeds");
        "ok"
    }

    /// Fetches the stored correlation values for the test's rows as text.
    /// The `::text` cast reads identically whether the column is the legacy
    /// UUID type or the #2414 TEXT type, so this test compiles and runs
    /// against both schemas — red before the fix, green after.
    async fn stored_correlations(pool: &PgPool, resource_id: Uuid) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT correlation_id::text FROM audit_log \
             WHERE resource_id = $1 ORDER BY created_at, id",
        )
        .bind(resource_id)
        .fetch_all(pool)
        .await
        .expect("read stored correlation ids")
    }

    #[tokio::test]
    async fn request_correlation_id_round_trips_into_stored_audit_rows_db() {
        use crate::api::middleware::tracing::{correlation_id_middleware, CORRELATION_ID_HEADER};
        use axum::{body::Body, http::Request, middleware, routing::post, Router};
        use tower::ServiceExt;

        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let resource_id = Uuid::new_v4();
        let app = Router::new()
            .route("/audited-op", post(double_audit_handler))
            .with_state((pool.clone(), resource_id))
            .layer(middleware::from_fn(correlation_id_middleware));

        let supplied = format!("audit-correlation-test-{}", resource_id.as_simple());
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/audited-op")
                    .header(CORRELATION_ID_HEADER, &supplied)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("audited request");
        assert_eq!(response.status(), axum::http::StatusCode::OK);

        let stored = stored_correlations(&pool, resource_id).await;
        assert_eq!(stored.len(), 2, "both audit writes must land");
        assert!(
            stored.iter().all(|c| *c == supplied),
            "stored audit rows must preserve the caller-supplied correlation ID \
             (#2414); got {stored:?}, want {supplied:?}"
        );

        let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
            .bind(resource_id)
            .execute(&pool)
            .await;
    }

    /// #2414: the query correlation filter and `get_by_correlation` retrieve
    /// exactly the rows sharing a (string) correlation ID.
    #[tokio::test]
    async fn test_query_filters_by_correlation_id_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let service = AuditService::new(pool);

        let resource_id = Uuid::new_v4();
        let wanted = format!("corr-a-{}", resource_id.as_simple());
        let other = format!("corr-b-{}", resource_id.as_simple());
        for (action, correlation) in [
            (AuditAction::RepositoryCreated, &wanted),
            (AuditAction::RepositoryUpdated, &wanted),
            (AuditAction::RepositoryDeleted, &other),
        ] {
            service
                .log(
                    AuditEntry::new(action, ResourceType::Repository)
                        .resource(resource_id)
                        .correlation(correlation.clone()),
                )
                .await
                .expect("log succeeds");
        }

        // The admin-endpoint filter path: only rows with the exact
        // correlation ID come back, and the COUNT agrees.
        let (rows, total) = service
            .query(
                None,
                None,
                None,
                Some(resource_id),
                Some(&wanted),
                None,
                None,
                0,
                50,
            )
            .await
            .expect("query succeeds");
        assert_eq!(total, 2);
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.correlation_id == wanted));

        // get_by_correlation joins the same rows, oldest-first.
        let related = service
            .get_by_correlation(&wanted)
            .await
            .expect("get_by_correlation succeeds");
        let ours: Vec<_> = related
            .iter()
            .filter(|r| r.resource_id == Some(resource_id))
            .collect();
        assert_eq!(ours.len(), 2);
        assert_eq!(ours[0].action, "REPOSITORY_CREATED");
        assert_eq!(ours[1].action, "REPOSITORY_UPDATED");

        // get_resource_history returns all three rows for the resource with
        // their stored (string) correlation IDs intact.
        let history = service
            .get_resource_history(ResourceType::Repository, resource_id, 10)
            .await
            .expect("get_resource_history succeeds");
        assert_eq!(history.len(), 3);
        assert!(history
            .iter()
            .all(|r| r.correlation_id == wanted || r.correlation_id == other));

        let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
            .bind(resource_id)
            .execute(&service.db)
            .await;
    }

    /// #2414 hardening: the 256-byte cap. A value exactly at the cap
    /// round-trips unchanged; an oversized `.correlation()` input is clamped
    /// to the cap before it reaches the database, so no builder input can
    /// trip the `audit_log_correlation_id_len` CHECK and fail the
    /// (fire-and-forget) audit write.
    #[test]
    fn test_audit_entry_correlation_clamps_oversized_values() {
        use crate::api::middleware::tracing::CORRELATION_ID_MAX_BYTES;
        let oversized = "c".repeat(CORRELATION_ID_MAX_BYTES + 50);
        let entry = AuditEntry::new(AuditAction::BackupStarted, ResourceType::Backup)
            .correlation(oversized.clone());
        assert_eq!(entry.correlation_id.len(), CORRELATION_ID_MAX_BYTES);
        assert_eq!(entry.correlation_id, oversized[..CORRELATION_ID_MAX_BYTES]);
    }

    #[tokio::test]
    async fn test_correlation_id_at_the_cap_round_trips_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::api::middleware::tracing::CORRELATION_ID_MAX_BYTES;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let service = AuditService::new(pool);

        let resource_id = Uuid::new_v4();
        // Unique suffix keys the value to this test run; padded out to
        // exactly the 256-byte cap, the largest value the middleware can
        // ever hand the audit layer and the largest the DB CHECK admits.
        let mut at_cap = format!("cap-{}", resource_id.as_simple());
        at_cap.push_str(&"p".repeat(CORRELATION_ID_MAX_BYTES - at_cap.len()));
        assert_eq!(at_cap.len(), CORRELATION_ID_MAX_BYTES);

        service
            .log(
                AuditEntry::new(AuditAction::RepositoryCreated, ResourceType::Repository)
                    .resource(resource_id)
                    .correlation(at_cap.clone()),
            )
            .await
            .expect("a cap-length correlation ID must not fail the audit write");

        let related = service
            .get_by_correlation(&at_cap)
            .await
            .expect("get_by_correlation succeeds");
        assert_eq!(related.len(), 1);
        assert_eq!(related[0].resource_id, Some(resource_id));
        assert_eq!(related[0].correlation_id, at_cap);

        let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
            .bind(resource_id)
            .execute(&service.db)
            .await;
    }

    // -- #2522 audit_fire_and_forget is now truly non-blocking -----------------

    /// The emitter must SPAWN the audit INSERT (not await it) so a caller on the
    /// download hot path returns without blocking on the catalog pool, while the
    /// trail is still eventually written. Poll with a bounded retry to account
    /// for the detached task's async timing.
    #[tokio::test]
    async fn test_audit_fire_and_forget_eventually_writes_row() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let resource_id = Uuid::new_v4();
        let entry = AuditEntry::new(AuditAction::ArtifactDownloaded, ResourceType::Artifact)
            .resource(resource_id);

        // Returns immediately: the write is spawned, not awaited.
        audit_fire_and_forget(pool.clone(), entry).await;

        let mut count = 0i64;
        for _ in 0..50 {
            count = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM audit_log WHERE resource_id = $1",
            )
            .bind(resource_id)
            .fetch_one(&pool)
            .await
            .expect("count audit_log rows");
            if count >= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(
            count, 1,
            "spawned fire-and-forget audit write must eventually land"
        );

        let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
            .bind(resource_id)
            .execute(&pool)
            .await;
    }

    /// #2522 batching must not amplify loss: a row Postgres rejects (here a
    /// duplicate client-minted id) fails the multi-row INSERT, but the
    /// per-row fallback persists every innocent co-batched entry and reports
    /// exactly the poison row as lost.
    #[tokio::test]
    async fn test_log_batch_poison_row_only_loses_itself() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let service = AuditService::new(pool.clone());

        let poison_resource = Uuid::new_v4();
        let innocent_resource = Uuid::new_v4();
        let poison = AuditEntry::new(AuditAction::ArtifactDownloaded, ResourceType::Artifact)
            .resource(poison_resource);
        // Pre-occupy the poison entry's client-minted id so its INSERT hits a
        // primary-key violation both in the batch and individually.
        sqlx::query(
            "INSERT INTO audit_log (id, action, resource_type, correlation_id) \
             VALUES ($1, 'ARTIFACT_DOWNLOADED', 'artifact', $2)",
        )
        .bind(poison.event_id)
        .bind(Uuid::new_v4().to_string())
        .execute(&pool)
        .await
        .expect("pre-occupy poison id");

        let innocent = AuditEntry::new(AuditAction::ArtifactDownloaded, ResourceType::Artifact)
            .resource(innocent_resource);

        let lost = service.log_batch(vec![poison, innocent]).await;
        assert_eq!(lost, 1, "exactly the poison entry is lost");

        let innocent_rows: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE resource_id = $1")
                .bind(innocent_resource)
                .fetch_one(&pool)
                .await
                .expect("count innocent");
        assert_eq!(
            innocent_rows, 1,
            "the innocent co-batched entry must persist via the row fallback"
        );

        for r in [poison_resource, innocent_resource] {
            let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
                .bind(r)
                .execute(&pool)
                .await;
        }
    }
}
