//! A storage-quota denial: which limit refused a write, and its figures.

use crate::error::quota_refusal::{does_not_fit, format_bytes, non_negative};
use crate::error::quota_refusal::{QuotaRefusal, QuotaScope, RefusalKind};
use crate::error::AppError;

/// A storage-quota refusal: the scope that refused the upload, its limit and
/// the usage it was checked against, and (once known) the repository and
/// project it names. Rendered by [`Self::refusal`] as a `403` whose body
/// carries these figures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaDenial {
    pub scope: QuotaScope,
    pub limit_bytes: i64,
    pub used_bytes: i64,
    /// Key of the repository the upload targets.
    pub repository: Option<String>,
    /// Key of the project whose quota refused it (project scope only).
    pub project: Option<String>,
    /// The bytes the refused write would have added, when known. Lets the
    /// refusal tell "this upload does not fit in the space left" apart from
    /// "the quota is full" (usage below the limit versus at it).
    pub additional_bytes: Option<u64>,
    /// The block threshold of a disk-scope denial.
    pub threshold_percent: Option<u8>,
}

impl QuotaDenial {
    pub(crate) fn new(scope: QuotaScope, limit_bytes: i64, used_bytes: i64) -> Self {
        Self {
            scope,
            limit_bytes,
            used_bytes,
            repository: None,
            project: None,
            additional_bytes: None,
            threshold_percent: None,
        }
    }

    /// This denial, recording that the refused write would have added
    /// `additional_bytes` (ignored unless positive).
    pub(crate) fn with_additional(mut self, additional_bytes: i64) -> Self {
        self.additional_bytes = u64::try_from(additional_bytes).ok().filter(|n| *n > 0);
        self
    }

    /// Client-facing reason for this refusal (the message of its body).
    pub fn exceeded_message(&self) -> String {
        self.refusal().message
    }

    /// The structured refusal this denial answers with.
    pub fn refusal(&self) -> QuotaRefusal {
        let limit = non_negative(self.limit_bytes);
        let used = non_negative(self.used_bytes);
        match self.scope {
            QuotaScope::Instance => QuotaRefusal::instance_storage_write(
                limit,
                used,
                self.additional_bytes,
                super::storage::help_url(),
            ),
            QuotaScope::Repository | QuotaScope::Project => {
                let (scope, subject) = match self.scope {
                    QuotaScope::Project => (
                        "project",
                        self.project
                            .as_deref()
                            .map(|p| format!("project '{p}'"))
                            .unwrap_or_else(|| "the project".to_string()),
                    ),
                    _ => (
                        "repository",
                        self.repository
                            .as_deref()
                            .map(|r| format!("repository '{r}'"))
                            .unwrap_or_else(|| "the repository".to_string()),
                    ),
                };
                let message = match does_not_fit(limit, used, self.additional_bytes) {
                    // Led by the scope's usual phrase, which clients and the
                    // replication worker match on, then why this upload is
                    // refused while smaller ones still fit (#5919).
                    Some(upload) => format!(
                        "{}: this upload ({}) does not fit in the space left; {subject} uses \
                         {} of its {} quota, {} free. Smaller uploads still fit; delete \
                         artifacts from it or raise its quota to upload this one. Downloads \
                         are not affected.",
                        self.scope.exceeded_message(),
                        format_bytes(upload),
                        format_bytes(used),
                        format_bytes(limit),
                        format_bytes(limit - used),
                    ),
                    None => format!(
                        "{}: {subject} uses {} of its {} quota. Delete artifacts from it or \
                         raise its quota to upload again. Downloads are not affected.",
                        self.scope.exceeded_message(),
                        format_bytes(used),
                        format_bytes(limit),
                    ),
                };
                QuotaRefusal {
                    scope: Some(scope),
                    repository: self.repository.clone(),
                    project: self.project.clone(),
                    used_bytes: Some(used),
                    ..QuotaRefusal::base(RefusalKind::Repository, message, limit)
                }
            }
            QuotaScope::Disk => QuotaRefusal::disk_threshold(
                non_negative(self.limit_bytes),
                used,
                self.threshold_percent.unwrap_or(100),
                None,
            ),
        }
    }

    /// The `403` error for this refusal.
    pub fn into_error(self) -> AppError {
        AppError::QuotaRefused(Box::new(self.refusal()))
    }
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[test]
    fn repository_and_project_denials_name_their_subject() {
        let mut denial = QuotaDenial::new(QuotaScope::Repository, 100, 60);
        denial.repository = Some("libs".into());
        let refusal = denial.refusal();
        let (status, body) = (refusal.status(), refusal.body());
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "QUOTA_EXCEEDED");
        assert_eq!(body["scope"], "repository");
        assert_eq!(body["repository"], "libs");
        assert_eq!(body["limit_bytes"], 100);
        assert_eq!(body["used_bytes"], 60);
        assert!(body.get("help_url").is_none());
        assert!(body["message"]
            .as_str()
            .unwrap()
            .starts_with("Repository storage quota exceeded: repository 'libs' uses 60 bytes"));

        let mut denial = QuotaDenial::new(QuotaScope::Project, 100, 90);
        denial.repository = Some("libs".into());
        denial.project = Some("team".into());
        let refusal = denial.refusal();
        assert_eq!(refusal.kind, RefusalKind::Repository);
        assert_eq!(refusal.body()["scope"], "project");
        assert_eq!(refusal.body()["project"], "team");
        assert!(refusal
            .message
            .starts_with("Project storage quota exceeded: project 'team'"));
        assert!(matches!(
            denial.into_error(),
            crate::error::AppError::QuotaRefused(_)
        ));
    }

    #[test]
    fn an_instance_denial_that_knows_the_size_says_it_does_not_fit() {
        // The same from an instance denial that knows the write's size.
        let denial = QuotaDenial::new(QuotaScope::Instance, 100, 60).with_additional(41);
        assert!(denial.refusal().message.starts_with(
            "This upload (41 bytes) would exceed the storage quota: 60 bytes of \
                          100 bytes used, 40 bytes free."
        ));
    }

    #[test]
    fn a_repository_upload_that_does_not_fit_says_so_below_its_quota() {
        let mut denial = QuotaDenial::new(QuotaScope::Repository, 100, 60).with_additional(50);
        denial.repository = Some("libs".into());
        let refusal = denial.refusal();
        assert_eq!(refusal.code(), "QUOTA_EXCEEDED");
        assert_eq!(
            refusal.message,
            "Repository storage quota exceeded: this upload (50 bytes) does not fit in the \
             space left; repository 'libs' uses 60 bytes of its 100 bytes quota, 40 bytes \
             free. Smaller uploads still fit; delete artifacts from it or raise its quota to \
             upload this one. Downloads are not affected."
        );
        // A project below its quota keeps its leading phrase too.
        let mut denial = QuotaDenial::new(QuotaScope::Project, 100, 60).with_additional(50);
        denial.project = Some("team".into());
        assert!(denial.refusal().message.starts_with(
            "Project storage quota exceeded: this upload (50 bytes) does not fit in the space \
             left; project 'team' uses 60 bytes"
        ));
        let refusal = refusal.with_content_length(Some(50));
        assert_eq!(refusal.body()["content_length"], 50);
        assert_eq!(refusal.body()["used_bytes"], 60);

        let mut denial = QuotaDenial::new(QuotaScope::Project, 100, 100).with_additional(1);
        denial.project = Some("team".into());
        assert!(denial
            .refusal()
            .message
            .starts_with("Project storage quota exceeded: project 'team' uses 100 bytes"));
        // A non-positive size is not recorded.
        assert_eq!(
            QuotaDenial::new(QuotaScope::Repository, 1, 1)
                .with_additional(-5)
                .additional_bytes,
            None
        );
    }

    #[test]
    fn a_disk_denial_renders_the_disk_threshold_refusal() {
        // The service-layer denial renders the same refusal.
        let mut denial = QuotaDenial::new(QuotaScope::Disk, 100, 99);
        denial.threshold_percent = Some(98);
        let r = denial.refusal();
        assert_eq!(r.code(), "DISK_THRESHOLD_EXCEEDED");
        assert_eq!(r.limit_bytes, 98);
        assert!(r.message.starts_with(QuotaRefusal::DISK_MESSAGE));
        assert_eq!(denial.exceeded_message(), r.message);
    }
}
