//! Version ordering of the package managers that define their own: dpkg, RPM,
//! Maven and NuGet.
//!
//! Each function answers how the package manager itself would order two
//! versions, or `None` when either string is not a version it accepts, so the
//! caller decides what to do with one. They are checked against the real tools
//! by `version_semantics`' reference fixtures (`test_fixtures/reference/
//! version_order_*.json`).

use std::cmp::Ordering;

use crate::formats::maven_version::MavenVersion;
use crate::services::version_order::compare_digit_runs;

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn starts_with_digit(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_digit())
}

/// `s` without a leading `v`, when a number follows it (`v2.15.0`).
fn strip_v(s: &str) -> Option<&str> {
    s.strip_prefix(['v', 'V']).filter(|s| starts_with_digit(s))
}

/// `version` and the bound `target` without a `v` before the number. An
/// operator may write one in the bound (`< v2.15.0`), and a package built from
/// a git tag may carry one (`v3.0`). Maven and RPM would read it as a word,
/// which sorts below every number: `< v2.15.0` would cover nothing, and
/// `>= 2.0` would miss `v3.0`.
fn without_v<'a>(version: &'a str, target: &'a str) -> (&'a str, &'a str) {
    (
        strip_v(version).unwrap_or(version),
        strip_v(target).unwrap_or(target),
    )
}

/// Whether the bound `target` can be ordered against `version` by an ecosystem
/// that takes almost any text for a version, as Maven and RPM do.
///
/// It can not when a part of it is a placeholder (`2.x`, `2.*`, `2.+`), or when
/// one side starts with a number and the other with a word (`latest`,
/// `Finchley.SR2`, `r09`). Both ecosystems sort words below numbers, so
/// `< latest` would cover no numbered version and `>= 2.0` would not cover
/// `r09`.
fn is_orderable_bound(version: &str, target: &str) -> bool {
    let named = |part: &str| {
        part.bytes().any(|b| b.is_ascii_alphanumeric()) && !part.eq_ignore_ascii_case("x")
    };
    target.split(['.', '-']).all(named) && starts_with_digit(target) == starts_with_digit(version)
}

/// The leading bytes of `s` that satisfy `keep`, and the rest.
fn split_run(s: &str, keep: impl Fn(u8) -> bool) -> (&str, &str) {
    s.split_at(s.bytes().take_while(|b| keep(*b)).count())
}

// ---------------------------------------------------------------------------
// dpkg (deb-version(7))
// ---------------------------------------------------------------------------

/// `[epoch:]upstream-version[-debian-revision]`.
struct DebianVersion<'a> {
    epoch: &'a str,
    upstream: &'a str,
    revision: &'a str,
}

impl<'a> DebianVersion<'a> {
    fn parse(raw: &'a str) -> Option<Self> {
        let raw = raw.trim();
        let (epoch, rest) = raw.split_once(':').unwrap_or(("0", raw));
        let (upstream, revision) = match rest.rsplit_once('-') {
            Some((_, "")) => return None,
            Some(parts) => parts,
            None => (rest, ""),
        };
        let valid = all_digits(epoch)
            && starts_with_digit(upstream)
            && upstream
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".+-~:".contains(&b))
            && revision
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".+~".contains(&b));
        valid.then_some(Self {
            epoch,
            upstream,
            revision,
        })
    }
}

/// How dpkg orders `a` and `b`: epoch, then upstream version, then revision,
/// a missing epoch or revision counting as 0.
pub(crate) fn compare_debian(a: &str, b: &str) -> Option<Ordering> {
    let (a, b) = (DebianVersion::parse(a)?, DebianVersion::parse(b)?);
    Some(
        compare_digit_runs(a.epoch, b.epoch)
            .then_with(|| compare_dpkg_part(a.upstream, b.upstream))
            .then_with(|| compare_dpkg_part(a.revision, b.revision)),
    )
}

/// dpkg's `verrevcmp`: alternate runs of non-digits, compared byte by byte
/// with [`dpkg_byte_weight`], and of digits, compared by value.
fn compare_dpkg_part(mut a: &str, mut b: &str) -> Ordering {
    while !a.is_empty() || !b.is_empty() {
        let (text_a, rest_a) = split_run(a, |c| !c.is_ascii_digit());
        let (text_b, rest_b) = split_run(b, |c| !c.is_ascii_digit());
        for i in 0..text_a.len().max(text_b.len()) {
            let weight = |text: &str| dpkg_byte_weight(text.as_bytes().get(i).copied());
            match weight(text_a).cmp(&weight(text_b)) {
                Ordering::Equal => {}
                decided => return decided,
            }
        }
        let (digits_a, rest_a) = split_run(rest_a, |c| c.is_ascii_digit());
        let (digits_b, rest_b) = split_run(rest_b, |c| c.is_ascii_digit());
        match compare_digit_runs(digits_a, digits_b) {
            Ordering::Equal => (a, b) = (rest_a, rest_b),
            decided => return decided,
        }
    }
    Ordering::Equal
}

/// `~` sorts before everything, even the end of the text; letters sort before
/// all other characters.
fn dpkg_byte_weight(byte: Option<u8>) -> i32 {
    match byte {
        Some(b'~') => -1,
        None => 0,
        Some(c) if c.is_ascii_alphabetic() => i32::from(c),
        Some(c) => i32::from(c) + 256,
    }
}

// ---------------------------------------------------------------------------
// RPM (rpm-version(7))
// ---------------------------------------------------------------------------

/// `[epoch:]version[-release]`.
struct RpmVersion<'a> {
    epoch: Option<&'a str>,
    version: &'a str,
    release: Option<&'a str>,
}

impl<'a> RpmVersion<'a> {
    fn parse(raw: &'a str) -> Option<Self> {
        let raw = raw.trim();
        let (epoch, rest) = match raw.split_once(':') {
            Some((epoch, rest)) => (Some(epoch), rest),
            None => (None, raw),
        };
        let (version, release) = match rest.rsplit_once('-') {
            Some((version, release)) => (version, Some(release)),
            None => (rest, None),
        };
        let part = |s: &str| {
            s.bytes().any(|b| b.is_ascii_alphanumeric())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+~^".contains(&b))
        };
        let valid = epoch.is_none_or(all_digits) && part(version) && release.is_none_or(part);
        valid.then_some(Self {
            epoch,
            version,
            release,
        })
    }
}

/// How RPM orders the package version `version` against the bound `target` of
/// a rule: epoch, then version, then release.
///
/// As in an RPM dependency, a bound without a release covers every release of
/// that version. Unlike in one, a bound without an epoch covers every epoch
/// instead of meaning epoch 0. The catalog shows and rules were always
/// evaluated on the bare version, so reading `< 4.0.0` as `< 0:4.0.0` would
/// silently stop a rule from covering any package that carries an epoch.
/// Write `0:4.0.0` to mean epoch 0.
///
/// `None` also for a bound that [`is_orderable_bound`] refuses.
pub(crate) fn compare_rpm_to_bound(version: &str, target: &str) -> Option<Ordering> {
    let (mut v, mut t) = (RpmVersion::parse(version)?, RpmVersion::parse(target)?);
    (v.version, t.version) = without_v(v.version, t.version);
    if !is_orderable_bound(v.version, t.version) {
        return None;
    }
    let epoch = t.epoch.map_or(Ordering::Equal, |epoch| {
        compare_digit_runs(v.epoch.unwrap_or("0"), epoch)
    });
    Some(
        epoch
            .then_with(|| rpmvercmp(v.version, t.version))
            .then_with(|| match (v.release, t.release) {
                (Some(a), Some(b)) => rpmvercmp(a, b),
                _ => Ordering::Equal,
            }),
    )
}

/// The version of an `[epoch:]version[-release]`, without the other two.
pub(crate) fn bare_rpm_version(raw: &str) -> &str {
    let rest = match raw.split_once(':') {
        Some((epoch, rest)) if all_digits(epoch) => rest,
        _ => raw,
    };
    rest.rsplit_once('-').map_or(rest, |(version, _)| version)
}

/// RPM's `rpmvercmp`: compare runs of digits by value and runs of letters
/// lexically, ignoring the separators between them. A number is newer than
/// letters, `~` sorts before everything including the end, and `^` after the
/// end but before anything else.
fn rpmvercmp(mut a: &str, mut b: &str) -> Ordering {
    let separator = |c: u8| !c.is_ascii_alphanumeric() && c != b'~' && c != b'^';
    loop {
        a = split_run(a, separator).1;
        b = split_run(b, separator).1;

        match (a.strip_prefix('~'), b.strip_prefix('~')) {
            (Some(rest_a), Some(rest_b)) => {
                (a, b) = (rest_a, rest_b);
                continue;
            }
            (Some(_), None) => return Ordering::Less,
            (None, Some(_)) => return Ordering::Greater,
            (None, None) => {}
        }
        // Whichever side ends first is older, before or without a caret.
        if a.is_empty() || b.is_empty() {
            return a.len().min(1).cmp(&b.len().min(1));
        }
        match (a.strip_prefix('^'), b.strip_prefix('^')) {
            (Some(rest_a), Some(rest_b)) => {
                (a, b) = (rest_a, rest_b);
                continue;
            }
            (Some(_), None) => return Ordering::Less,
            (None, Some(_)) => return Ordering::Greater,
            (None, None) => {}
        }

        let numeric = |s: &str| s.starts_with(|c: char| c.is_ascii_digit());
        let same_kind = match (numeric(a), numeric(b)) {
            (true, false) => return Ordering::Greater,
            (false, true) => return Ordering::Less,
            (true, true) => |c: u8| c.is_ascii_digit(),
            (false, false) => |c: u8| c.is_ascii_alphabetic(),
        };
        let (run_a, rest_a) = split_run(a, same_kind);
        let (run_b, rest_b) = split_run(b, same_kind);
        let ordering = if numeric(a) {
            compare_digit_runs(run_a, run_b)
        } else {
            run_a.cmp(run_b)
        };
        if ordering != Ordering::Equal {
            return ordering;
        }
        (a, b) = (rest_a, rest_b);
    }
}

// ---------------------------------------------------------------------------
// Maven
// ---------------------------------------------------------------------------

/// How Maven orders `version` against the bound `target` of a rule. Maven
/// itself takes any text for a version; `None` for a bound that is not written
/// like one, such as a range, or that [`is_orderable_bound`] refuses.
///
/// Uses `cmp`, not `==`, which compares the canonical text.
pub(crate) fn compare_maven_to_bound(version: &str, target: &str) -> Option<Ordering> {
    let (version, target) = without_v(version, target);
    let plain = target
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b));
    (plain && is_orderable_bound(version, target))
        .then(|| MavenVersion::parse(version).cmp(&MavenVersion::parse(target)))
}

// ---------------------------------------------------------------------------
// NuGet
// ---------------------------------------------------------------------------

/// `major[.minor[.patch[.revision]]][-prerelease][+metadata]`, the metadata
/// checked and dropped because NuGet ignores it when ordering.
struct NugetVersion<'a> {
    numbers: Vec<&'a str>,
    prerelease: Option<Vec<&'a str>>,
}

impl<'a> NugetVersion<'a> {
    fn parse(raw: &'a str) -> Option<Self> {
        let raw = raw.trim();
        // An operator may write `v2.0.0` in a rule, as for SemVer formats.
        let raw = raw.strip_prefix(['v', 'V']).unwrap_or(raw);
        let labels = |s: &'a str| {
            let labels: Vec<&str> = s.split('.').collect();
            labels
                .iter()
                .all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
                .then_some(labels)
        };
        let version = match raw.split_once('+') {
            Some((version, metadata)) => {
                labels(metadata)?;
                version
            }
            None => raw,
        };
        let (core, prerelease) = match version.split_once('-') {
            Some((core, prerelease)) => (core, Some(labels(prerelease)?)),
            None => (version, None),
        };
        let numbers: Vec<&str> = core.split('.').collect();
        let valid = numbers.len() <= 4 && numbers.iter().all(|n| all_digits(n));
        valid.then_some(Self {
            numbers,
            prerelease,
        })
    }
}

/// How NuGet orders `a` and `b`: up to four numbers, a missing one counting as
/// 0, then the pre-release labels as in SemVer but ignoring case.
pub(crate) fn compare_nuget(a: &str, b: &str) -> Option<Ordering> {
    let (a, b) = (NugetVersion::parse(a)?, NugetVersion::parse(b)?);
    let numbers = (0..4)
        .map(|i| {
            compare_digit_runs(
                a.numbers.get(i).unwrap_or(&"0"),
                b.numbers.get(i).unwrap_or(&"0"),
            )
        })
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal);
    Some(numbers.then_with(|| {
        match (&a.prerelease, &b.prerelease) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(a), Some(b)) => a
                .iter()
                .zip(b)
                .map(|(a, b)| compare_nuget_label(a, b))
                .find(|o| o.is_ne())
                .unwrap_or_else(|| a.len().cmp(&b.len())),
        }
    }))
}

/// Pre-release labels as `NuGet.Versioning` compares them: by value when both
/// are 32-bit integers, otherwise an integer first and text ignoring case. A
/// longer digit run (a `yyyyMMddHHmmss` stamp) is text to NuGet.
fn compare_nuget_label(a: &str, b: &str) -> Ordering {
    match (a.parse::<i32>(), b.parse::<i32>()) {
        (Ok(a), Ok(b)) => a.cmp(&b),
        (Ok(_), Err(_)) => Ordering::Less,
        (Err(_), Ok(_)) => Ordering::Greater,
        (Err(_), Err(_)) => a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()),
    }
}
