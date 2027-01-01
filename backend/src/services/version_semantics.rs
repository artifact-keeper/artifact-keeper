//! Which ordering a curation version constraint is evaluated with.
//!
//! A rule such as `< 1.0.0` only means what its author intends if the server
//! orders versions the way the client's resolver does. The generic comparator
//! ([`crate::services::curation_service::version_compare`]) does not: it ranks
//! a pre-release above its release (`1.0.0-rc.1 > 1.0.0`, `1.0rc1 > 1.0`) and
//! treats alternative spellings of one version as different versions. Conda
//! repositories were moved to conda's own ordering in #4040. This module does
//! the same for every other format whose curation rules see a version: PEP 440
//! for PyPI, SemVer for npm, Cargo and VS Code extensions, Maven's
//! `ComparableVersion`, NuGet's, dpkg's and RPM's.
//!
//! A format that starts enforcing curation needs an entry in
//! [`VersionSemantics::for_format`]; without one it gets the generic
//! comparator and its rules misjudge pre-releases.
//!
//! The constraint grammar is the curation grammar, unchanged (`*`, `= V`,
//! `>= V`, `> V`, `<= V`, `< V`, bare `V`); only the comparison changes hands.

use std::borrow::Cow;
use std::cmp::Ordering;

use chrono::{DateTime, Utc};

use crate::formats::pypi::{Pep440Key, PypiHandler};
use crate::services::curation_service::{version_compare, CurationService};
use crate::services::package_version_order::{
    bare_rpm_version, compare_debian, compare_maven_to_bound, compare_nuget, compare_rpm_to_bound,
};
use crate::services::version_order::compare_digit_runs;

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
    /// Maven's `ComparableVersion`, via [`compare_maven_to_bound`]. The order is
    /// not transitive: compare two versions with it, never sort by it.
    Maven,
    /// NuGet: up to four numbers, case-insensitive pre-release labels.
    Nuget,
    /// dpkg: `[epoch:]upstream[-revision]`.
    Debian,
    /// RPM: `[epoch:]version[-release]`, see [`compare_rpm_to_bound`] for what
    /// a rule that leaves out the epoch or release covers.
    Rpm,
}

impl VersionSemantics {
    /// The semantics for a repository format string. Formats that serve
    /// another ecosystem's packages share its ordering (Poetry and Jupyter
    /// serve PyPI packages; Yarn, pnpm and Bower resolve against npm; Gradle
    /// serves Maven packages; Chocolatey and PowerShell serve NuGet packages).
    pub(crate) fn for_format(format: &str) -> Self {
        if crate::services::conda_semantics::is_conda_format(format) {
            return Self::Conda;
        }
        match format.to_ascii_lowercase().as_str() {
            "pypi" | "poetry" | "jupyter" => Self::Pep440,
            "npm" | "yarn" | "pnpm" | "bower" | "cargo" | "vscode" => Self::SemVer,
            "maven" | "gradle" => Self::Maven,
            "nuget" | "chocolatey" | "powershell" => Self::Nuget,
            "debian" => Self::Debian,
            "rpm" => Self::Rpm,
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
            Self::Maven => compare_maven_to_bound(version, target),
            Self::Nuget => compare_nuget(version, target),
            Self::Debian => compare_debian(version, target),
            Self::Rpm => compare_rpm_to_bound(version, target),
            Self::Generic | Self::Conda => None,
        }
    }

    /// Whether a curation-rule version constraint matches `version`.
    ///
    /// The comparison uses the ecosystem's ordering when both the constraint's
    /// target and the version are versions of that ecosystem. When either is
    /// not, the generic comparator decides, exactly as before, so a rule on an
    /// unusual version string keeps matching what it matched. For RPM that
    /// means the version alone, which is all such a rule was ever given.
    pub(crate) fn constraint_matches(self, constraint: &str, version: &str) -> bool {
        match self {
            Self::Generic => CurationService::version_matches(constraint, version),
            Self::Conda => {
                crate::services::conda_semantics::version_constraint_matches(constraint, version)
                    .unwrap_or(false)
            }
            Self::Pep440 | Self::SemVer | Self::Maven | Self::Nuget | Self::Debian | Self::Rpm => {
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
                    None if self == Self::Rpm => {
                        CurationService::version_matches(constraint, bare_rpm_version(version))
                    }
                    None => CurationService::version_matches(constraint, version),
                }
            }
        }
    }
}

/// The version of a cataloged package as a version constraint is evaluated on.
///
/// The catalog keeps an RPM's version, release and epoch apart (the epoch only
/// in the structured primary metadata), but RPM orders all three, so they are
/// put back together as `epoch:version-release`. Every other format's version
/// is complete as stored.
pub(crate) fn evaluated_version<'a>(
    format: &str,
    version: &'a str,
    release: Option<&str>,
    primary_metadata: Option<&serde_json::Value>,
) -> Cow<'a, str> {
    let Some(release) = release.filter(|_| format.eq_ignore_ascii_case("rpm")) else {
        return Cow::Borrowed(version);
    };
    let epoch = primary_metadata
        .and_then(|m| m.get("epoch"))
        .and_then(|e| e.as_str())
        .filter(|e| !e.is_empty());
    Cow::Owned(match epoch {
        Some(epoch) => format!("{epoch}:{version}-{release}"),
        None => format!("{version}-{release}"),
    })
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

/// Words that mark a prerelease in formats without a grammar for one.
const PRERELEASE_WORDS: &[&str] = &[
    "alpha",
    "beta",
    "rc",
    "cr",
    "pre",
    "preview",
    "prerelease",
    "dev",
    "snapshot",
    "nightly",
    "canary",
    "milestone",
    "eap",
];

/// Whether a run of letters in `version` is one of [`PRERELEASE_WORDS`]
/// (`2.0-rc1`, `1.0.0.Beta2`, `1.0-SNAPSHOT`). Every word has a letter that is
/// no hex digit, so a commit hash never matches.
///
/// Maven's `M1` and conda's `0a1` / `0b2` are too short to look for in other
/// formats. The digit after the letter is required: `1.1.1a` is a release.
fn names_a_prerelease(semantics: VersionSemantics, version: &str) -> bool {
    let bytes = version.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        if start == i {
            i += 1;
            continue;
        }
        let word = &bytes[start..i];
        let numbered = bytes.get(i).is_some_and(u8::is_ascii_digit);
        let short_label = match semantics {
            VersionSemantics::Maven => word.eq_ignore_ascii_case(b"m"),
            VersionSemantics::Conda => {
                start > 0
                    && bytes[start - 1].is_ascii_digit()
                    && (word.eq_ignore_ascii_case(b"a") || word.eq_ignore_ascii_case(b"b"))
            }
            _ => false,
        };
        if (short_label && numbered)
            || PRERELEASE_WORDS
                .iter()
                .any(|w| word.eq_ignore_ascii_case(w.as_bytes()))
        {
            return true;
        }
    }
    false
}

/// The numbers and the suffix of a container tag that looks like a version, or
/// `None` for any other tag (#7676). Tags are free text, so the rule is strict:
///
/// * an optional `v`, then one to four numbers separated by dots;
/// * the first number has at most four digits and no leading zero;
/// * a number on its own has at most three digits and no suffix: `1` and `v12`
///   are versions; `2024`, `20240101`, `1234567` (a commit hash can be all
///   digits), `16-alpine` and `2024-01-01` are not;
/// * two or more numbers may have a suffix after `-` or `_`: `2.1.0-alpine`,
///   `2.1.0-rc1`;
/// * three numbers that are a full date, `2024.01.31` or `31.12.2024`, are
///   not a version. A calendar version such as `2024.1` or `24.04` is.
///
/// So `latest`, `r7`, `sha-abc`, `main` and `pr-12` are no versions.
fn parse_version_tag(tag: &str) -> Option<(Vec<&str>, Option<&str>)> {
    let rest = tag.strip_prefix(['v', 'V']).unwrap_or(tag);
    let (core, suffix) = match rest.find(['-', '_']) {
        Some(at) => (&rest[..at], Some(&rest[at + 1..])),
        None => (rest, None),
    };
    let numbers: Vec<&str> = core.split('.').collect();
    let all_numbers = numbers
        .iter()
        .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    let first = numbers[0];
    if !all_numbers
        || numbers.len() > 4
        || first.len() > 4
        || (first.len() > 1 && first.starts_with('0'))
        || suffix == Some("")
    {
        return None;
    }
    let lengths: Vec<usize> = numbers.iter().map(|n| n.len()).collect();
    let is_version = match lengths[..] {
        [digits] => digits <= 3 && suffix.is_none(),
        [4, 2, 2] | [2, 2, 4] => false,
        _ => true,
    };
    is_version.then_some((numbers, suffix))
}

/// How two [`parse_version_tag`] tags order: by their numbers, a missing one
/// counting as 0, then a tag without a suffix above its variants, then the
/// more specific spelling (`3.1.0` above `3.1`).
fn compare_version_tags(a: &str, b: &str) -> Ordering {
    let (Some((a, a_suffix)), Some((b, b_suffix))) = (parse_version_tag(a), parse_version_tag(b))
    else {
        return Ordering::Equal;
    };
    (0..4)
        .map(|i| compare_digit_runs(a.get(i).unwrap_or(&"0"), b.get(i).unwrap_or(&"0")))
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal)
        .then_with(|| a_suffix.is_none().cmp(&b_suffix.is_none()))
        .then_with(|| a.len().cmp(&b.len()))
}

/// A version in the order the package catalog uses to choose a package's
/// Latest and to list its versions (#7660). The greatest one is Latest.
///
/// A release ranks above every prerelease, also above one of a higher version
/// (`1.10.0` above `2.0.0-beta.1`), which is what a package manager installs
/// by default. Within each group the format's own ordering decides where it
/// has a total one, then the generic [`version_compare`]. A string that is no
/// version of such a format ranks below all that are.
///
/// Maven, RPM and conda use the generic comparator within a group: the Maven
/// and RPM functions compare with a rule's bound and are not transitive, and
/// this order has to sort.
///
/// In a container repository the versions are tags (#7676). One that looks like
/// a version ([`parse_version_tag`]) ranks above every other tag, and a release
/// above a prerelease as elsewhere. Tags that are no versions have no order of
/// their own: the one pushed last is the newest ([`Self::pushed_at`]).
///
/// Curation rules do not use this order. Build it once per version when
/// sorting, since it parses the version.
pub(crate) struct CatalogVersion {
    version: String,
    release: bool,
    parsed: ParsedVersion,
    pushed_at: Option<DateTime<Utc>>,
}

enum ParsedVersion {
    Pep440(Pep440Key),
    SemVer(semver::Version),
    Nuget,
    Debian,
    /// A container tag that looks like a version.
    Tag,
    /// Any other container tag, ordered by its last push.
    FloatingTag,
    /// Not a version of the format, or a format ordered by the generic
    /// comparator.
    Text,
}

impl CatalogVersion {
    pub(crate) fn new(format: &str, version: &str) -> Self {
        if matches!(
            format,
            "docker" | "podman" | "buildx" | "oras" | "wasm_oci" | "helm_oci"
        ) {
            let is_version = parse_version_tag(version).is_some();
            return Self {
                version: version.to_string(),
                release: !is_version || !names_a_prerelease(VersionSemantics::Generic, version),
                parsed: if is_version {
                    ParsedVersion::Tag
                } else {
                    ParsedVersion::FloatingTag
                },
                pushed_at: None,
            };
        }
        let semantics = match format {
            // SemVer ecosystems that [`VersionSemantics::for_format`] leaves
            // to the generic comparator for curation rules.
            "go" | "helm" | "hex" | "pub" | "swift" | "terraform" | "opentofu" => {
                VersionSemantics::SemVer
            }
            _ => VersionSemantics::for_format(format),
        };
        let parsed = match semantics {
            VersionSemantics::Pep440 => {
                PypiHandler::pep440_sort_key(version).map(ParsedVersion::Pep440)
            }
            VersionSemantics::SemVer => parse_semver(version).map(ParsedVersion::SemVer),
            VersionSemantics::Nuget => {
                compare_nuget(version, version).map(|_| ParsedVersion::Nuget)
            }
            VersionSemantics::Debian => {
                compare_debian(version, version).map(|_| ParsedVersion::Debian)
            }
            VersionSemantics::Generic
            | VersionSemantics::Conda
            | VersionSemantics::Maven
            | VersionSemantics::Rpm => None,
        }
        .unwrap_or(ParsedVersion::Text);
        let prerelease = match &parsed {
            ParsedVersion::Pep440(_) => PypiHandler::is_prerelease(version).unwrap_or(false),
            ParsedVersion::SemVer(v) => !v.pre.is_empty(),
            ParsedVersion::Nuget => version
                .split('+')
                .next()
                .is_some_and(|core| core.contains('-')),
            ParsedVersion::Debian
            | ParsedVersion::Tag
            | ParsedVersion::FloatingTag
            | ParsedVersion::Text => names_a_prerelease(semantics, version),
        };
        Self {
            version: version.to_string(),
            release: !prerelease,
            parsed,
            pushed_at: None,
        }
    }

    /// When the container tag was last pushed. Only tags that are no versions
    /// are ordered by it. `None` in a Remote repository, where a tag arrives
    /// when somebody pulls it and the time says nothing about its age; the
    /// generic comparator decides there.
    pub(crate) fn pushed_at(mut self, at: Option<DateTime<Utc>>) -> Self {
        self.pushed_at = at;
        self
    }
}

impl Ord for CatalogVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        let is_version =
            |v: &Self| !matches!(v.parsed, ParsedVersion::Text | ParsedVersion::FloatingTag);
        is_version(self)
            .cmp(&is_version(other))
            .then(self.release.cmp(&other.release))
            .then_with(|| match (&self.parsed, &other.parsed) {
                (ParsedVersion::Pep440(a), ParsedVersion::Pep440(b)) => a.cmp(b),
                (ParsedVersion::SemVer(a), ParsedVersion::SemVer(b)) => a.cmp_precedence(b),
                (ParsedVersion::Nuget, ParsedVersion::Nuget) => {
                    compare_nuget(&self.version, &other.version).unwrap_or(Ordering::Equal)
                }
                (ParsedVersion::Debian, ParsedVersion::Debian) => {
                    compare_debian(&self.version, &other.version).unwrap_or(Ordering::Equal)
                }
                (ParsedVersion::Tag, ParsedVersion::Tag) => {
                    compare_version_tags(&self.version, &other.version)
                }
                (ParsedVersion::FloatingTag, ParsedVersion::FloatingTag) => {
                    self.pushed_at.cmp(&other.pushed_at)
                }
                _ => Ordering::Equal,
            })
            .then_with(|| version_compare(&self.version, &other.version).cmp(&0))
    }
}

impl PartialOrd for CatalogVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for CatalogVersion {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for CatalogVersion {}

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

    /// #7660: `versions` is in ascending catalog order, each pair of it.
    fn assert_catalog_order(format: &str, versions: &[&str]) {
        for (i, low) in versions.iter().enumerate() {
            for high in &versions[i + 1..] {
                let (a, b) = (
                    CatalogVersion::new(format, low),
                    CatalogVersion::new(format, high),
                );
                assert!(a < b, "{format}: {low} must rank below {high}");
                assert!(b > a, "{format}: {high} must rank above {low}");
            }
        }
    }

    /// #7660: a release ranks above every prerelease in the catalog, and
    /// prereleases keep their own order.
    #[test]
    fn catalog_ranks_releases_above_prereleases_7660() {
        for (format, versions) in [
            (
                "npm",
                &[
                    "1.0.0-rc.1",
                    "2.0.0-beta.2",
                    "2.0.0-beta.10",
                    "1.0.0",
                    "1.10.0",
                ][..],
            ),
            ("cargo", &["0.9.0-alpha", "0.8.9", "0.10.0"]),
            (
                "pypi",
                &[
                    "1.0.dev1",
                    "1.0a1",
                    "1.0rc1",
                    "2.0b1",
                    "1.0",
                    "1.0.post1",
                    "1.1",
                ],
            ),
            ("nuget", &["2.0.0-BETA", "2.0.0-rc", "1.9", "1.10.0.1"]),
            ("maven", &["2.0-beta1", "2.0-rc1", "1.0", "2.0", "2.0.1"]),
            ("gradle", &["3.0.0-M1", "3.0.0-SNAPSHOT", "2.9.0.Final"]),
            ("helm", &["3.0.0-rc.1", "2.0.0", "v2.1.0"]),
            (
                "go",
                &["v0.0.0-20240101000000-abcdef123456", "v1.0.0", "v1.1.0"],
            ),
            ("conda", &["2.0.0a1", "2.0.0rc1", "1.1.1a", "1.2.0"]),
            ("rubygems", &["2.0.0.beta1", "1.9.0", "1.10.0"]),
            ("generic", &["3.0-rc1", "2.0", "2.1"]),
        ] {
            assert_catalog_order(format, versions);
        }
    }

    /// #7660: distribution revisions are no prereleases, and a commit hash is
    /// not taken for one.
    #[test]
    fn catalog_keeps_revisions_above_their_version_7660() {
        assert_catalog_order(
            "debian",
            &["1.0~rc1-1", "1.0", "1.0-1", "1.0-1ubuntu1", "1:0.5-1"],
        );
        assert_catalog_order("rpm", &["1.0~rc1-1", "1.0", "1.0-1", "1.0-2", "1.1-1"]);
        assert_catalog_order("alpine", &["1.3.0_rc1-r0", "1.2.3-r0", "1.2.3-r1"]);
        for hash in ["deadbeef", "b1946ac92492d2347c6235b4d2611184", "a1b2c3d"] {
            for semantics in [VersionSemantics::Generic, VersionSemantics::Maven] {
                assert!(!names_a_prerelease(semantics, hash), "{hash}");
            }
        }
    }

    /// #7676: which container tags count as versions.
    #[test]
    fn version_like_tags_7676() {
        for tag in [
            "1",
            "v2",
            "12",
            "347",
            "2.1",
            "v2.1",
            "V2.1",
            "2.1.0",
            "0.9",
            "10.0.19041.1",
            "24.04",
            "2024.1",
            "2024.1.3",
            "2.1.0-alpine",
            "2.1.0-rc1",
            "1.2.3_build4",
            "3.12-slim-bookworm",
        ] {
            assert!(parse_version_tag(tag).is_some(), "{tag} is a version");
        }
        for tag in [
            "",
            "v",
            "latest",
            "main",
            "r7",
            "sha-abc",
            "pr-12",
            "stable",
            "2024",
            "20240101",
            "20240101.1",
            "2024-01-01",
            "2024.01.31",
            "31.12.2024",
            "2024.01.31-1",
            "1234567",
            "1234567890123456789012345678901234567890",
            "16-alpine",
            "01.2",
            "1.2.3.4.5",
            "1.x",
            "1..2",
            "2.1.",
            "2.1-",
            "2.1.0rc1",
            "release-2.1.0",
            "vv2.1",
            "1a2b3c4",
        ] {
            assert!(parse_version_tag(tag).is_none(), "{tag} is no version");
        }
    }

    /// #7676: version tags by number above all others, whatever was pushed
    /// last; the other tags by push time, or by text where there is none.
    #[test]
    fn catalog_orders_container_tags_7676() {
        for format in ["docker", "podman", "buildx", "oras", "wasm_oci", "helm_oci"] {
            assert_catalog_order(
                format,
                &[
                    "20240101",
                    "latest",
                    "sha-abc",
                    "4.0.0-rc1",
                    "1",
                    "v2.1",
                    "2.1.1-alpine",
                    "2.1.1",
                    "2.9.9",
                    "3",
                    "3.0.0",
                    "3.1-alpine",
                    "3.1",
                    "3.1.0",
                ],
            );
        }
        let at = |secs| DateTime::<Utc>::from_timestamp(secs, 0);
        let tag = |t: &str, secs| CatalogVersion::new("docker", t).pushed_at(at(secs));
        assert!(tag("latest", 2) > tag("sha-abc", 1));
        assert!(tag("sha-abc", 2) > tag("latest", 1));
        assert!(tag("2.1.0", 1) > tag("latest", 2));
        assert!(tag("3.0.0", 1) > tag("2.9.9", 2));
        // No other format goes by the time of the push.
        for format in ["generic", "maven", "rpm", "conda", "npm"] {
            let old = CatalogVersion::new(format, "1.0.0").pushed_at(at(2));
            assert!(old < CatalogVersion::new(format, "2.0.0"), "{format}");
        }
    }

    /// The version list is sorted with this order, so it must be total: the
    /// standard sort may panic otherwise.
    #[test]
    fn catalog_order_is_total_7660() {
        let corpus = [
            "1",
            "1.0",
            "1.0.0",
            "v1.0.0",
            "1.0.0-rc.1",
            "1.0.0-1",
            "1.0rc1",
            "1.0-SNAPSHOT",
            "1.0.0+b1",
            "1.0.0+b2",
            "1:1.0-1",
            "1.0~rc1",
            "1.0-1",
            "2024d",
            "latest",
            "main",
            "",
            "1.0.0.Final",
            "2.0.0-M1",
            "10.0",
        ];
        for format in [
            "npm", "pypi", "nuget", "debian", "rpm", "maven", "conda", "go", "generic", "docker",
        ] {
            let v: Vec<CatalogVersion> = corpus
                .iter()
                .map(|c| CatalogVersion::new(format, c))
                .collect();
            for a in &v {
                for b in &v {
                    assert_eq!(a.cmp(b), b.cmp(a).reverse());
                    for c in &v {
                        if a <= b && b <= c {
                            assert!(
                                a <= c,
                                "{format}: {} <= {} <= {}",
                                a.version,
                                b.version,
                                c.version
                            );
                        }
                    }
                }
            }
        }
    }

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
        for (formats, semantics) in [
            (
                &["npm", "NPM", "yarn", "pnpm", "bower", "cargo", "vscode"][..],
                VersionSemantics::SemVer,
            ),
            (&["conda", "conda_native"], VersionSemantics::Conda),
            (&["maven", "Maven", "gradle"], VersionSemantics::Maven),
            (
                &["nuget", "NuGet", "chocolatey", "powershell"],
                VersionSemantics::Nuget,
            ),
            (&["debian"], VersionSemantics::Debian),
            (&["rpm", "RPM"], VersionSemantics::Rpm),
            (&["generic", "docker", ""], VersionSemantics::Generic),
        ] {
            for format in formats {
                assert_eq!(VersionSemantics::for_format(format), semantics, "{format}");
            }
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
        for semantics in [
            VersionSemantics::Pep440,
            VersionSemantics::SemVer,
            VersionSemantics::Maven,
            VersionSemantics::Nuget,
            VersionSemantics::Debian,
            VersionSemantics::Rpm,
        ] {
            assert!(semantics.constraint_matches("*", "not a version"));
            assert!(semantics.constraint_matches(" * ", "1.0"));
            // Neither side is a version of the ecosystem: the generic
            // comparator decides, as it always did.
            assert!(semantics.constraint_matches("=latest", "latest"));
            assert!(!semantics.constraint_matches("=latest", "stable"));
        }
    }

    /// GHSA-483p-hm66-v5qh: every pre-release below is under its release, so a
    /// `<` rule on the release covers it and a `>=` rule does not.
    #[test]
    fn prereleases_are_below_their_release_in_every_enforced_format() {
        for (format, release, prereleases) in [
            (
                "maven",
                "2.15.0",
                &["2.15.0-rc1", "2.15.0-SNAPSHOT", "2.15.0-beta-2"][..],
            ),
            ("gradle", "2.15.0", &["2.15.0-rc1"]),
            ("nuget", "2.0.0", &["2.0.0-beta1", "2.0.0-RC.1", "2.0-beta"]),
            ("chocolatey", "2.0.0", &["2.0.0-beta1"]),
            ("powershell", "2.0.0", &["2.0.0-preview1"]),
            ("cargo", "2.0.0", &["2.0.0-rc.1"]),
            ("vscode", "2.0.0", &["2.0.0-beta.1"]),
            ("bower", "2.0.0", &["2.0.0-rc.1"]),
            (
                "debian",
                "3.5.4-1",
                &["3.5.4-1~deb13u1", "3.5.4~rc1-1", "3.5.4~beta1-3"],
            ),
            ("rpm", "1:4.0.0-1", &["1:4.0.0~rc1-3", "1:4.0.0-0.1.rc1"]),
        ] {
            let semantics = VersionSemantics::for_format(format);
            for prerelease in prereleases {
                for (op, want) in [("<", true), ("<=", true), (">=", false), (">", false)] {
                    assert_eq!(
                        semantics.constraint_matches(&format!("{op} {release}"), prerelease),
                        want,
                        "{format}: {op} {release} on {prerelease}"
                    );
                }
            }
            assert!(!semantics.constraint_matches(&format!("< {release}"), release));
            assert!(semantics.constraint_matches(&format!(">= {release}"), release));
        }
    }

    /// Alternative spellings of one version are one version.
    #[test]
    fn spellings_of_one_version_are_equal() {
        for (format, constraint, version) in [
            ("nuget", "= 1.0", "1.0.0+sha"),
            ("nuget", "= 1.0.0.0", "1.0"),
            ("nuget", "= v1.0.0-RC1", "1.0.0-rc1"),
            ("maven", "<= 1.0.0", "1.0.0.Final"),
            ("maven", "<= 1.0.0", "1.0.0-GA"),
            ("maven", "= 1.0", "1.0.0"),
            ("cargo", "= 1.0", "1.0.0+build"),
            ("debian", "= 1.0-1", "0:1.0-1"),
            ("rpm", "= 1.0-1", "0:1.0-1"),
        ] {
            assert!(
                VersionSemantics::for_format(format).constraint_matches(constraint, version),
                "{format}: {constraint} on {version}"
            );
        }
    }

    /// A string the package manager rejects is left to the generic comparator.
    #[test]
    fn strings_that_are_not_versions_are_not_compared() {
        for bad in [
            "", "1.0-", "a:1.0-1", ":1.0", "v1.0", "1.0_1", "1.0-1_2", "-1",
        ] {
            assert_eq!(compare_debian(bad, "1.0"), None, "debian {bad:?}");
            assert_eq!(compare_debian("1.0", bad), None, "debian {bad:?}");
        }
        for bad in [
            "", "1.0-", "-1", "a:1.0", ":1.0", "1.0 beta", "1.0-1-", "...",
        ] {
            assert_eq!(compare_rpm_to_bound(bad, "1.0"), None, "rpm {bad:?}");
            assert_eq!(compare_rpm_to_bound("1.0", bad), None, "rpm {bad:?}");
        }
        for bad in [
            "",
            "1.2.3.4.5",
            "1..2",
            "1.x",
            "1.0-",
            "1.0-a..b",
            "1.0+",
            "1.0-a_b",
        ] {
            assert_eq!(compare_nuget(bad, "1.0"), None, "nuget {bad:?}");
            assert_eq!(compare_nuget("1.0", bad), None, "nuget {bad:?}");
        }
    }

    /// A rule whose target is no version (`< 2.x`, `< 2.*`, a range, a word)
    /// decides as it did before the format had an ordering of its own. Maven
    /// and RPM would otherwise order the text, and a block rule would silently
    /// stop covering the versions it covered.
    #[test]
    fn a_target_that_is_no_version_keeps_what_it_covered() {
        for target in [
            "2.x",
            "2.X",
            "2.*",
            "2.+",
            "2.x-1",
            "2.0, >= 1.0",
            "2.0 || 3.0",
            "[1.0,2.0]",
            "^2.0",
            "'2.0'",
            "latest",
            "",
        ] {
            for bare in ["1.9", "2.0", "2.5", "2.99.1", "3.0"] {
                for op in ["<", "<=", ">", ">=", "=", ""] {
                    let constraint = format!("{op} {target}");
                    let before = CurationService::version_matches(&constraint, bare);
                    assert_eq!(
                        VersionSemantics::Maven.constraint_matches(&constraint, bare),
                        before,
                        "maven: {constraint:?} on {bare}"
                    );
                    for (epoch, release) in [("", ""), ("", "-1.el9"), ("0:", "-1"), ("1:", "-1")] {
                        let version = format!("{epoch}{bare}{release}");
                        assert_eq!(
                            VersionSemantics::Rpm.constraint_matches(&constraint, &version),
                            before,
                            "rpm: {constraint:?} on {version}"
                        );
                    }
                }
            }
        }
        // What "as before" means for the rules an operator is likely to have.
        for constraint in ["< 2.x", "<= 2.x", "< 2.*", "<= 2.*"] {
            for (version, covered) in [("1.9", true), ("2.5", true), ("3.0", false)] {
                assert_eq!(
                    VersionSemantics::Maven.constraint_matches(constraint, version),
                    covered,
                    "maven: {constraint} on {version}"
                );
                assert_eq!(
                    VersionSemantics::Rpm.constraint_matches(constraint, &format!("1:{version}-1")),
                    covered,
                    "rpm: {constraint} on 1:{version}-1"
                );
            }
        }
    }

    /// `< v2.15.0` means 2.15.0. It covered every numbered version before, and
    /// must not cover none.
    #[test]
    fn a_v_before_the_target_is_ignored() {
        for v in ["v", "V"] {
            for (version, below) in [
                ("1.9", true),
                ("2.5", true),
                ("2.15.0-rc1", true),
                ("v2.5", true),
                ("2.15.0", false),
                ("v2.15.0", false),
                ("3.0", false),
            ] {
                let constraint = format!("< {v}2.15.0");
                assert_eq!(
                    VersionSemantics::Maven.constraint_matches(&constraint, version),
                    below,
                    "maven: {constraint} on {version}"
                );
            }
            for (version, below) in [("1.9", true), ("2.15.0~rc1", true), ("3.0", false)] {
                for (epoch, bound) in [("", ""), ("1:", ""), ("1:", "1:")] {
                    let constraint = format!("< {bound}{v}2.15.0");
                    let version = format!("{epoch}{version}-1.el9");
                    assert_eq!(
                        VersionSemantics::Rpm.constraint_matches(&constraint, &version),
                        below,
                        "rpm: {constraint} on {version}"
                    );
                }
            }
        }
        assert!(VersionSemantics::Maven.constraint_matches("= v1.0", "1.0.0"));
    }

    /// A word is ordered by the ecosystem against other words only: both rank
    /// words below numbers, which would empty `< Finchley.SR2`.
    #[test]
    fn a_word_as_the_target_still_covers_numbered_versions() {
        let maven = VersionSemantics::Maven;
        assert!(maven.constraint_matches("< Finchley.SR2", "Finchley.RC1"));
        assert!(maven.constraint_matches("< Finchley.SR10", "Finchley.SR2"));
        assert!(!maven.constraint_matches("< Finchley.SR2", "Finchley.SR10"));
        assert!(maven.constraint_matches("< Finchley.SR2", "2.0"));
        assert!(VersionSemantics::Rpm.constraint_matches("< mainline", "1:2.0-1"));
        assert!(VersionSemantics::Rpm.constraint_matches("< r10", "r9-1"));
    }

    /// The other side of the same rule: a package whose own version starts with
    /// a `v` (built from a git tag) is judged by its number, and one that is a
    /// word as before. Maven and RPM alone would put all of them below 2.0.
    #[test]
    fn a_package_version_that_starts_with_a_v_or_a_word_stays_covered() {
        for (constraint, version, covered) in [
            (">= 2.0", "v3.0", true),
            (">= 2.0", "V2.5", true),
            ("> 2.0", "v2.5", true),
            (">= 2.0", "v2.0", true),
            (">= 2.0", "v1.9", false),
            ("< 2.0", "v3.0", false),
            ("<= 2.0", "v3.0", false),
            ("< 2.0", "v1.9", true),
            ("= 1.9", "v1.9", true),
            (">= v2.0", "v3.0", true),
            (">= v2.0", "3.0", true),
            (">= 2.0", "r09", true),
            ("> 2.0", "r09", true),
            ("< 2.0", "r09", false),
            (">= 2.0", "Finchley.SR2", true),
            ("< 2.0", "Finchley.SR2", false),
        ] {
            assert_eq!(
                VersionSemantics::Maven.constraint_matches(constraint, version),
                covered,
                "maven: {constraint} on {version}"
            );
            for (epoch, release) in [("", ""), ("", "-1.el9"), ("0:", "-1"), ("1:", "-1")] {
                let version = format!("{epoch}{version}{release}");
                assert_eq!(
                    VersionSemantics::Rpm.constraint_matches(constraint, &version),
                    covered,
                    "rpm: {constraint} on {version}"
                );
            }
        }
        // A word is decided as before for every operator.
        for version in ["r09", "Finchley.SR2", "latest"] {
            for op in ["<", "<=", ">", ">=", "="] {
                let constraint = format!("{op} 2.0");
                let before = CurationService::version_matches(&constraint, version);
                for (semantics, full) in [
                    (VersionSemantics::Maven, version.to_string()),
                    (VersionSemantics::Rpm, format!("1:{version}-1")),
                ] {
                    assert_eq!(
                        semantics.constraint_matches(&constraint, &full),
                        before,
                        "{semantics:?}: {constraint} on {full}"
                    );
                }
            }
        }
    }

    /// Maven sorts only its own qualifiers below the release. Any other word is
    /// above it, on purpose: that is what Maven resolves.
    #[test]
    fn maven_words_it_does_not_know_are_above_the_release() {
        for (version, below) in [
            ("2.15.0-alpha", true),
            ("2.15.0-m1", true),
            ("2.15.0-CR1", true),
            ("2.15.0-pr1", false),
            ("2.15.0-preview", false),
            ("2.15.0-EA", false),
        ] {
            assert_eq!(
                VersionSemantics::Maven.constraint_matches("< 2.15.0", version),
                below,
                "{version}"
            );
        }
    }

    /// The lowest bounds the operator documentation gives for "from the first
    /// pre-release of 2.0.0".
    #[test]
    fn a_rule_can_start_at_the_first_prerelease() {
        for (format, constraint, prereleases) in [
            ("nuget", ">= 2.0.0-0", ["2.0.0-alpha", "2.0.0-1"]),
            ("cargo", ">= 2.0.0-0", ["2.0.0-alpha", "2.0.0-0"]),
            ("maven", ">= 2.0.0-alpha", ["2.0.0-alpha-1", "2.0.0-rc1"]),
            ("debian", ">= 2.0.0~", ["2.0.0~alpha1-1", "2.0.0~rc1-1"]),
            ("rpm", ">= 2.0.0~", ["1:2.0.0~alpha1-1", "2.0.0~rc1-1"]),
        ] {
            let semantics = VersionSemantics::for_format(format);
            for version in prereleases {
                assert!(
                    semantics.constraint_matches(constraint, version),
                    "{format}: {constraint} on {version}"
                );
            }
            assert!(!semantics.constraint_matches(constraint, "1.9.9"));
        }
    }

    /// What an RPM rule covers when it leaves out the epoch or the release.
    #[test]
    fn an_rpm_bound_covers_every_epoch_and_release_it_does_not_name() {
        let rpm = VersionSemantics::Rpm;
        assert!(rpm.constraint_matches("= 4.0.0", "1:4.0.0-3.el9"));
        assert!(rpm.constraint_matches("= 1:4.0.0", "1:4.0.0-3.el9"));
        assert!(!rpm.constraint_matches("> 4.0.0", "1:4.0.0-3.el9"));
        // No epoch in the rule: 3.9 is below 4.0.0 whatever its epoch.
        assert!(rpm.constraint_matches("< 4.0.0", "1:3.9-1"));
        assert!(!rpm.constraint_matches(">= 4.0.0", "1:3.9-1"));
        // An epoch in the rule is compared, a package without one being 0.
        assert!(!rpm.constraint_matches("< 0:4.0.0", "1:3.9-1"));
        assert!(rpm.constraint_matches("< 1:4.0.0", "9.0-1"));
        assert!(!rpm.constraint_matches("< 1:4.0.0", "1:9.0-1"));
    }

    #[test]
    fn the_evaluated_version_of_an_rpm_is_its_epoch_version_and_release() {
        let primary = serde_json::json!({"epoch": "1"});
        for (format, release, primary, want) in [
            ("rpm", Some("3.el9"), Some(&primary), "1:4.0.0-3.el9"),
            ("rpm", Some("3.el9"), None, "4.0.0-3.el9"),
            ("rpm", None, Some(&primary), "4.0.0"),
            ("debian", None, None, "4.0.0"),
            ("npm", Some("3"), Some(&primary), "4.0.0"),
        ] {
            assert_eq!(
                evaluated_version(format, "4.0.0", release, primary),
                want,
                "{format} {release:?}"
            );
        }
    }

    /// Every operator, on every ordered pair of a fixture written by
    /// `scripts/reference/gen_version_orders.py`, agrees with the package
    /// manager. A row holds one version against each version as the target:
    /// `<`, `=`, `>`, or `?` where the tool rejects either. Pairs rather than
    /// ranks, because Maven's order is not transitive.
    fn assert_matches_reference(
        semantics: VersionSemantics,
        fixture: &str,
        skip: fn(version: &str, target: &str) -> bool,
    ) {
        let fixture: serde_json::Value = serde_json::from_str(fixture).unwrap();
        let strings = |key: &str| -> Vec<String> {
            serde_json::from_value(fixture[key].clone()).expect("a list of strings")
        };
        let (versions, order) = (strings("versions"), strings("order"));
        assert_eq!(versions.len(), order.len());
        let (mut checked, mut wrong) = (0, Vec::new());
        for (version, row) in versions.iter().zip(&order) {
            assert_eq!(row.len(), versions.len());
            for (target, sign) in versions.iter().zip(row.chars()) {
                if sign == '?' || skip(version, target) {
                    continue;
                }
                checked += 1;
                for (op, want) in [
                    ("<", sign == '<'),
                    ("<=", sign != '>'),
                    (">", sign == '>'),
                    (">=", sign != '<'),
                    ("=", sign == '='),
                ] {
                    let constraint = format!("{op}{target}");
                    if semantics.constraint_matches(&constraint, version) != want {
                        wrong.push(format!("{constraint:?} on {version:?} should be {want}"));
                    }
                }
            }
        }
        assert!(checked > 5_000, "fixture loaded: {checked} pairs");
        assert!(
            wrong.is_empty(),
            "{} disagreements with the reference:\n{}",
            wrong.len(),
            wrong[..wrong.len().min(12)].join("\n")
        );
    }

    #[test]
    fn maven_constraints_follow_comparable_version() {
        assert_matches_reference(
            VersionSemantics::for_format("maven"),
            include_str!("../../test_fixtures/reference/version_order_maven.json"),
            |_, _| false,
        );
    }

    #[test]
    fn nuget_constraints_follow_nuget_versioning() {
        assert_matches_reference(
            VersionSemantics::for_format("nuget"),
            include_str!("../../test_fixtures/reference/version_order_nuget.json"),
            |_, _| false,
        );
    }

    #[test]
    fn cargo_constraints_follow_semver() {
        assert_matches_reference(
            VersionSemantics::for_format("cargo"),
            include_str!("../../test_fixtures/reference/version_order_cargo.json"),
            |_, _| false,
        );
    }

    #[test]
    fn debian_constraints_follow_dpkg() {
        assert_matches_reference(
            VersionSemantics::for_format("debian"),
            include_str!("../../test_fixtures/reference/version_order_debian.json"),
            |_, _| false,
        );
    }

    #[test]
    fn rpm_constraints_follow_rpmvercmp() {
        assert_matches_reference(
            VersionSemantics::for_format("rpm"),
            include_str!("../../test_fixtures/reference/version_order_rpm.json"),
            // `rpm.vercmp` orders a missing release before any release and
            // reads a missing epoch as 0. A rule means something else by
            // leaving them out:
            // `an_rpm_bound_covers_every_epoch_and_release_it_does_not_name`.
            |version, target| {
                let any_epoch =
                    !target.contains(':') && version.contains(':') && !version.starts_with("0:");
                // `a_word_as_the_target_still_covers_numbered_versions` and
                // `a_package_version_that_starts_with_a_v_or_a_word_stays_covered`.
                let digit = |v: &str| {
                    v.rsplit(':')
                        .next()
                        .is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit()))
                };
                any_epoch
                    || version.contains('-') != target.contains('-')
                    || digit(version) != digit(target)
            },
        );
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
