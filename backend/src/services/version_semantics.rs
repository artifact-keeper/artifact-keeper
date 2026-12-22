//! Which ordering a curation version constraint is evaluated with.
//!
//! A rule such as `< 1.0.0` only means what its author intends if the server
//! orders versions the way the client's resolver does. The generic comparator
//! ([`crate::services::curation_service::version_compare`]) does not: it ranks
//! a pre-release above its release (`1.0.0-rc.1 > 1.0.0`, `1.0rc1 > 1.0`) and
//! treats alternative spellings of one version as different versions. Conda
//! repositories were moved to conda's own ordering in #4040. This module does
//! the same for the two other ecosystems with a published ordering: PEP 440
//! for PyPI and SemVer for npm.
//!
//! The constraint grammar is the curation grammar, unchanged (`*`, `= V`,
//! `>= V`, `> V`, `<= V`, `< V`, bare `V`); only the comparison changes hands.

use std::cmp::Ordering;

use crate::formats::pypi::PypiHandler;
use crate::services::curation_service::CurationService;

/// The ordering a repository format's version constraints are evaluated with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VersionSemantics {
    /// The format-agnostic segment comparator.
    Generic,
    /// conda's ordering, via rattler ([`crate::services::conda_semantics`]).
    Conda,
    /// PEP 440, via [`PypiHandler::pep440_sort_key`].
    Pep440,
    /// SemVer 2.0.0 precedence, via the `semver` crate.
    SemVer,
}

impl VersionSemantics {
    /// The semantics for a repository format string. Formats that serve
    /// another ecosystem's packages share its ordering (Poetry and Jupyter
    /// serve PyPI packages; Yarn and pnpm resolve against npm), the same
    /// grouping `popularity_source::ecosystem_for_format` uses.
    pub(crate) fn for_format(format: &str) -> Self {
        if crate::services::conda_semantics::is_conda_format(format) {
            return Self::Conda;
        }
        match format.to_ascii_lowercase().as_str() {
            "pypi" | "poetry" | "jupyter" => Self::Pep440,
            "npm" | "yarn" | "pnpm" => Self::SemVer,
            _ => Self::Generic,
        }
    }

    /// How `version` compares with `target` in this ecosystem, or `None` when
    /// either side is not a version of it.
    fn compare(self, version: &str, target: &str) -> Option<Ordering> {
        match self {
            Self::Pep440 => Some(
                PypiHandler::pep440_sort_key(version)?.cmp(&PypiHandler::pep440_sort_key(target)?),
            ),
            Self::SemVer => Some(parse_semver(version)?.cmp_precedence(&parse_semver(target)?)),
            Self::Generic | Self::Conda => None,
        }
    }

    /// Whether a curation-rule version constraint matches `version`.
    ///
    /// For PEP 440 and SemVer the comparison uses the ecosystem's ordering
    /// when both the constraint's target and the version are versions of that
    /// ecosystem. When either is not, the generic comparator decides, exactly
    /// as before, so a rule on an unusual version string keeps matching what
    /// it matched.
    pub(crate) fn constraint_matches(self, constraint: &str, version: &str) -> bool {
        match self {
            Self::Generic => CurationService::version_matches(constraint, version),
            Self::Conda => {
                crate::services::conda_semantics::version_constraint_matches(constraint, version)
                    .unwrap_or(false)
            }
            Self::Pep440 | Self::SemVer => {
                let constraint = constraint.trim();
                if constraint == "*" {
                    return true;
                }
                let (op, target) = split_constraint(constraint);
                match self.compare(version, target) {
                    Some(ordering) => match op {
                        ">=" => ordering != Ordering::Less,
                        "<=" => ordering != Ordering::Greater,
                        ">" => ordering == Ordering::Greater,
                        "<" => ordering == Ordering::Less,
                        _ => ordering == Ordering::Equal,
                    },
                    None => CurationService::version_matches(constraint, version),
                }
            }
        }
    }
}

/// A SemVer version as an operator writes one in a rule: an optional leading
/// `v`, and a release with fewer than three numbers is padded (`2` and `2.0`
/// are `2.0.0`), so a target such as `< 2.0` is compared by precedence and a
/// pre-release of 2.0.0 falls below it. Anything else must be full SemVer.
fn parse_semver(raw: &str) -> Option<semver::Version> {
    let raw = raw.trim();
    let raw = raw.strip_prefix(['v', 'V']).unwrap_or(raw);
    if let Ok(version) = semver::Version::parse(raw) {
        return Some(version);
    }
    let numbers: Vec<&str> = raw.split('.').collect();
    let short_release = (1..3).contains(&numbers.len())
        && numbers
            .iter()
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    if !short_release {
        return None;
    }
    let padded = format!("{raw}{}", ".0".repeat(3 - numbers.len()));
    semver::Version::parse(&padded).ok()
}

/// Split a curation constraint into its operator and target version. A bare
/// version is exact equality.
fn split_constraint(constraint: &str) -> (&'static str, &str) {
    for op in [">=", "<=", ">", "<", "="] {
        if let Some(target) = constraint.strip_prefix(op) {
            return (op, target.trim());
        }
    }
    ("=", constraint)
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    /// A rule target written short (`< 2.0`, `< 2`, `< v2.0.0`) is still
    /// compared by SemVer precedence: a pre-release of 2.0.0 is below it.
    #[test]
    fn a_short_semver_target_is_compared_by_precedence() {
        let semver = VersionSemantics::SemVer;
        for target in ["2.0", "2", "v2.0.0", "2.0.0", " V2 "] {
            for prerelease in ["2.0.0-rc.1", "2.0.0-nightly.1", "2.0.0-0", "1.9.9"] {
                assert!(
                    semver.constraint_matches(&format!("< {target}"), prerelease),
                    "{prerelease} must be < {target}"
                );
                assert!(!semver.constraint_matches(&format!(">= {target}"), prerelease));
            }
            for at_or_above in ["2.0.0", "2.0.1", "2.0.0+build.5", "3.0.0-alpha"] {
                assert!(
                    !semver.constraint_matches(&format!("< {target}"), at_or_above),
                    "{at_or_above} must not be < {target}"
                );
            }
        }
        assert_eq!(parse_semver("1.2.3.4"), None);
        assert_eq!(parse_semver("2."), None);
        assert_eq!(parse_semver("2.x"), None);
        assert_eq!(parse_semver(""), None);
    }

    #[test]
    fn formats_map_to_their_ecosystem_ordering() {
        for format in ["pypi", "PyPI", "poetry", "jupyter"] {
            assert_eq!(
                VersionSemantics::for_format(format),
                VersionSemantics::Pep440
            );
        }
        for format in ["npm", "NPM", "yarn", "pnpm"] {
            assert_eq!(
                VersionSemantics::for_format(format),
                VersionSemantics::SemVer
            );
        }
        for format in ["conda", "conda_native"] {
            assert_eq!(
                VersionSemantics::for_format(format),
                VersionSemantics::Conda
            );
        }
        for format in ["maven", "debian", "generic", ""] {
            assert_eq!(
                VersionSemantics::for_format(format),
                VersionSemantics::Generic
            );
        }
    }

    /// The cases the advisory lists: a pre-release sits below its release, and
    /// alternative spellings of one version are one version.
    #[test]
    fn prereleases_and_spellings_follow_the_ecosystem() {
        let npm = VersionSemantics::SemVer;
        assert!(npm.constraint_matches("<1.0.0", "1.0.0-rc.1"));
        assert!(!npm.constraint_matches(">=2.0.0", "2.0.0-alpha"));
        assert!(npm.constraint_matches("=1.0.0", "1.0.0+build"));
        assert!(npm.constraint_matches("<=1.2.3", "1.2.3+build"));
        assert!(npm.constraint_matches(">= 1.2.3", "1.2.3"));

        let pypi = VersionSemantics::Pep440;
        assert!(pypi.constraint_matches("<1.0", "1.0rc1"));
        assert!(pypi.constraint_matches("<1.0", "1.0.dev1"));
        assert!(!pypi.constraint_matches(">=2.0", "2.0a1"));
        assert!(pypi.constraint_matches("=1.0.post1", "1.0-1"));
        assert!(pypi.constraint_matches("1.0", "1.0.0"));
        assert!(pypi.constraint_matches(">1.0", "1.0.post1"));

        // The generic comparator gets each of these wrong, which is why the
        // ecosystems have their own.
        let generic = VersionSemantics::Generic;
        assert!(!generic.constraint_matches("<1.0.0", "1.0.0-rc.1"));
        assert!(generic.constraint_matches(">=2.0", "2.0a1"));
    }

    #[test]
    fn a_wildcard_matches_everything_and_non_versions_fall_back() {
        for semantics in [VersionSemantics::Pep440, VersionSemantics::SemVer] {
            assert!(semantics.constraint_matches("*", "not a version"));
            assert!(semantics.constraint_matches(" * ", "1.0"));
            // Neither side is a version of the ecosystem: the generic
            // comparator decides, as it always did.
            assert!(semantics.constraint_matches("=latest", "latest"));
            assert!(!semantics.constraint_matches("=latest", "stable"));
        }
    }

    /// `(version, rank)` for every valid version in a reference fixture.
    fn ranked(rows: impl Iterator<Item = serde_json::Value>) -> Vec<(String, u64)> {
        rows.filter(|r| r["valid"].as_bool().unwrap())
            .filter_map(|r| Some((r["version"].as_str()?.to_string(), r["rank"].as_u64()?)))
            .collect()
    }

    /// Every operator, on every pair, agrees with the reference ordering.
    fn assert_constraints_follow(semantics: VersionSemantics, versions: &[(String, u64)]) {
        let mut wrong = Vec::new();
        for (version, rv) in versions {
            for (target, rt) in versions {
                let expected = rv.cmp(rt);
                for (op, want) in [
                    ("<", expected == Ordering::Less),
                    ("<=", expected != Ordering::Greater),
                    (">", expected == Ordering::Greater),
                    (">=", expected != Ordering::Less),
                    ("=", expected == Ordering::Equal),
                ] {
                    let constraint = format!("{op}{target}");
                    if semantics.constraint_matches(&constraint, version) != want {
                        wrong.push(format!("{constraint:?} on {version:?} should be {want}"));
                    }
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "{} disagreements with the reference:\n{}",
            wrong.len(),
            wrong[..wrong.len().min(12)].join("\n")
        );
    }

    #[test]
    fn npm_constraints_follow_semver() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../test_fixtures/reference/npm.json")).unwrap();
        let versions = ranked(fixture["versions"].as_array().unwrap().iter().cloned());
        assert!(versions.len() > 200, "fixture loaded");
        assert_constraints_follow(VersionSemantics::SemVer, &versions);
    }

    #[test]
    fn pypi_constraints_follow_pep440() {
        // Numbers past u64 are unparseable by design and fall back to the
        // generic comparator, so they are not held to the reference.
        let fits_u64 = |v: &str| {
            v.split(|c: char| !c.is_ascii_digit())
                .all(|run| run.trim_start_matches('0').len() < 20)
        };
        let versions: Vec<(String, u64)> = ranked(
            include_str!("../../test_fixtures/reference/pep440.jsonl")
                .lines()
                .skip(1)
                .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()),
        )
        .into_iter()
        .filter(|(v, _)| fits_u64(v))
        .step_by(6)
        .collect();
        assert!(versions.len() > 300, "fixture loaded");
        assert_constraints_follow(VersionSemantics::Pep440, &versions);
    }
}
