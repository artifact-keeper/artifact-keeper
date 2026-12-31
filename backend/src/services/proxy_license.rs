//! Evaluate current rules against scan evidence, never cache a license decision
//! in the digest-wide vulnerability verdict (different repositories can disagree).
use crate::models::sbom::PolicyAction;
use crate::services::spdx_licenses::{license_declarations, license_standing, LicenseStanding};
use sqlx::PgPool;
use uuid::Uuid;

tokio::task_local! {
    // All format-specific Virtual walks resolve scan_configs through the
    // same recursive member query. Keep membership local to this HTTP request.
    static CHAINS: std::cell::RefCell<std::collections::HashMap<Uuid, Vec<Uuid>>>;
}

pub(crate) async fn request_scope<F: std::future::Future>(f: F) -> F::Output {
    CHAINS.scope(Default::default(), f).await
}

pub(crate) fn remember_chain(rows: impl Iterator<Item = (Uuid, Uuid)>) {
    let _ = CHAINS.try_with(|chains| {
        let mut chains = chains.borrow_mut();
        for (member, id) in rows {
            let ids = chains.entry(member).or_insert_with(|| vec![member]);
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    });
}

fn repositories(repo: Uuid) -> Vec<Uuid> {
    CHAINS
        .try_with(|chains| chains.borrow().get(&repo).cloned())
        .ok()
        .flatten()
        .unwrap_or_else(|| vec![repo])
}

#[derive(sqlx::FromRow)]
struct Rule {
    allowed: Vec<String>,
    denied: Vec<String>,
    allow_unknown: bool,
    action: PolicyAction,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum Violation {
    Denied,
    Unlisted,
    Unknown,
}

impl Violation {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Denied => "a package declares a prohibited license",
            Self::Unlisted => "a package license is outside the allowlist",
            Self::Unknown => "license evidence is missing or incomplete",
        }
    }
}

impl Rule {
    fn check(&self, license: Option<&str>) -> Option<Violation> {
        let term = license.unwrap_or_default().trim();
        match license_standing(term, &self.denied, &self.allowed) {
            LicenseStanding::Denied => Some(Violation::Denied),
            _ if !self.allow_unknown
                && license_declarations(term).iter().any(|value| {
                    ["", "unknown", "none", "noassertion"]
                        .iter()
                        .any(|s| value.trim().eq_ignore_ascii_case(s))
                }) =>
            {
                Some(Violation::Unknown)
            }
            LicenseStanding::Unlisted if !self.allow_unknown => Some(Violation::Unlisted),
            LicenseStanding::Unlisted | LicenseStanding::Accepted => None,
        }
    }

    fn evaluate(&self, licenses: &[Option<String>], incomplete: bool) -> Option<Violation> {
        let mut violation = None;
        for license in licenses {
            match self.check(license.as_deref()) {
                Some(Violation::Denied) => return Some(Violation::Denied),
                Some(Violation::Unlisted) => violation = Some(Violation::Unlisted),
                Some(v) if violation.is_none() => violation = Some(v),
                _ => {}
            }
        }
        violation.or_else(|| {
            (incomplete || licenses.is_empty())
                .then(|| self.check(None))
                .flatten()
        })
    }
}

/// A redirect cannot run the full gate. Let the format handler decide.
pub(crate) async fn needs_gate(db: &PgPool, repo: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM license_policies
         WHERE is_enabled AND action <> 'allow'
           AND (repository_id IS NULL OR repository_id = ANY($1)))",
    )
    .bind(repositories(repo))
    .fetch_one(db)
    .await
}

pub(crate) async fn evaluate(
    db: &PgPool,
    repo: Uuid,
    digest: Option<&str>,
    scan_type: &str,
    pending: bool,
) -> Result<Option<Violation>, sqlx::Error> {
    let rules = sqlx::query_as::<_, Rule>(
        "SELECT COALESCE(allowed_licenses, '{}') AS allowed, COALESCE(denied_licenses, '{}') AS denied,
                allow_unknown, action FROM license_policies
         WHERE is_enabled AND action <> 'allow'
           AND (repository_id IS NULL OR repository_id = ANY($1))
         ORDER BY id",
    )
    .bind(repositories(repo))
    .fetch_all(db)
    .await?;
    if rules.is_empty() {
        return Ok(None);
    }
    let (licenses, incomplete) = if let Some(digest) = digest {
        // Read the marker and inventory in the same snapshot. A missing
        // inventory is not evidence that every package passed.
        let rows: Vec<(Option<String>, bool, bool)> = sqlx::query_as(
            "SELECT DISTINCT p.license,
                    COALESCE(r.scan_completeness IN ('partial','not_cataloged'), false),
                    (COALESCE(r.components_cataloged, 0) > 0 OR p.id IS NOT NULL)
                    AND NOT COALESCE(BOOL_OR(p.recorded_at >= r.scanned_at) OVER (), false)
             FROM proxy_scan_results r
             LEFT JOIN proxy_scan_packages p USING (checksum_sha256, scan_type)
             WHERE r.checksum_sha256 = $1 AND r.scan_type = $2",
        )
        .bind(digest)
        .bind(scan_type)
        .fetch_all(db)
        .await?;
        // Verdict and inventory writes are separate. A missing write for a
        // populated catalog is not an unknown license on an inventoried package.
        // Old rows alone cannot vouch for a rescan whose inventory write failed.
        if rows.iter().any(|row| row.2) && rules.iter().any(|r| r.action == PolicyAction::Block) {
            return Err(sqlx::Error::Protocol(
                "proxy license inventory unavailable".into(),
            ));
        }
        let partial = rows.iter().any(|row| row.1);
        (
            rows.into_iter().map(|row| row.0).collect::<Vec<_>>(),
            partial || pending,
        )
    } else {
        (Vec::new(), true)
    };
    for rule in rules {
        if let Some(v) = rule.evaluate(&licenses, incomplete) {
            tracing::warn!(repo_id = %repo, ?digest, action = rule.action.as_str(), reason = v.reason(), "proxy license policy violation");
            if rule.action == PolicyAction::Block {
                return Ok(Some(v));
            }
        }
    }
    Ok(None)
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    fn rule() -> Rule {
        Rule {
            allowed: vec!["MIT".into(), "Apache-2.0".into()],
            denied: vec!["GPL-3.0-only".into()],
            allow_unknown: false,
            action: PolicyAction::Block,
        }
    }

    #[test]
    fn proxy_license_checks_all_scanner_observations() {
        use crate::services::spdx_licenses::join_license_declarations;
        let mut r = rule();
        r.allowed.clear();
        let combined =
            |a: &'static str, b: &'static str| [join_license_declarations([a.into(), b.into()])];
        let unknown = combined("MIT", "NOASSERTION");
        assert_eq!(r.evaluate(&unknown, false), Some(Violation::Unknown));
        r.allow_unknown = true;
        assert_eq!(r.evaluate(&unknown, false), None);
        for terms in [
            combined("MIT", "GPL-3.0-only"),
            combined("GPL-3.0-only", "MIT"),
        ] {
            assert_eq!(r.evaluate(&terms, false), Some(Violation::Denied));
        }
    }

    #[tokio::test]
    async fn proxy_license_nested_virtual_is_scoped_to_member_and_request() {
        let member = Uuid::new_v4();
        let other = Uuid::new_v4();
        let parent = Uuid::new_v4();
        let nested = Uuid::new_v4();
        request_scope(async {
            remember_chain([(member, parent), (member, nested)].into_iter());
            assert_eq!(repositories(member), vec![member, parent, nested]);
            assert_eq!(repositories(other), vec![other]);
        })
        .await;
        assert_eq!(repositories(member), vec![member]);
    }

    #[test]
    fn proxy_license_spdx_and_allowlist() {
        let r = rule();
        assert_eq!(r.check(Some("MIT AND Apache-2.0")), None);
        for term in [
            "MIT OR GPL-3.0-only",
            "GPL-3.0-only WITH Classpath-exception-2.0",
        ] {
            assert_eq!(r.check(Some(term)), Some(Violation::Denied));
        }
        assert_eq!(r.check(Some("ISC")), Some(Violation::Unlisted));
    }

    #[test]
    fn proxy_license_missing_partial_and_mixed() {
        let mut r = rule();
        assert_eq!(r.evaluate(&[], false), Some(Violation::Unknown));
        assert_eq!(
            r.evaluate(&[Some("MIT".into())], true),
            Some(Violation::Unknown)
        );
        for term in [None, Some(" "), Some("NOASSERTION"), Some("Unknown")] {
            assert_eq!(r.check(term), Some(Violation::Unknown));
        }
        r.allow_unknown = true;
        assert_eq!(r.check(Some("ISC")), None);
        assert_eq!(r.evaluate(&[], true), None);
        assert_eq!(
            r.evaluate(&[None, Some("GPL-3.0-only".into())], true),
            Some(Violation::Denied)
        );
    }
}
