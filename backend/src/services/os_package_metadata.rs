//! Operating-system package metadata readers and the identity a hosted or
//! rescanned package is graded as.
//!
//! In the domain layer because the scanner (`scanner_service`) grades hosted
//! uploads with them and must not reach into the web layer (#6740). The proxy
//! handlers use them through `api::handlers::proxy_scan_archive`, which
//! re-exports this module.

use crate::services::scanner_service::ExpectedComponent;

/// Entry-count ceiling for the identity readers below. A package archive is
/// already buffered under the proxy scan byte cap, so this bounds only the
/// central-directory / tar-header walk; it sits far above any real package so
/// a large one is never refused as unreadable (which would withhold it under
/// fail-closed).
pub(crate) const ARCHIVE_IDENTITY_MAX_ENTRIES: u64 = 1_000_000;

/// Read ceiling for the one metadata entry an identity reader opens
/// (`go.mod`, `composer.json`, ...). Real ones are a few KiB.
pub(crate) const ARCHIVE_IDENTITY_MAX_ENTRY_BYTES: u64 = 1024 * 1024;

// ---------------------------------------------------------------------------
// Operating-system packages (#4111, #4112, #4113)
// ---------------------------------------------------------------------------
//
// A Debian, RPM or Alpine package is graded through a synthetic installed
// system (`scanner_service::ComponentEcosystem::Debian` and its siblings), so
// what the scanner grades is what these readers read. Each reader therefore
// refuses a package whose metadata it could read in more than one way: a
// duplicated archive member or entry, a duplicated identity field. A package
// that a reader and another tool would read differently is not graded as
// anything (input validation, applied before the gate).

/// Decoded-byte budget for an OS package's metadata stream (a `.deb`'s
/// `control.tar`, an `.apk`'s control segment and the tar walk behind it).
const OS_METADATA_MAX_DECODED: u64 =
    crate::services::scanner_service::PROXY_SCAN_MAX_BYTES as u64 * 8;

/// Most `ar` members a `.deb` may carry: `debian-binary`, `control.tar*`,
/// `data.tar*`, plus signature members (`_gpgorigin`, `_gpgbuilder`, ...).
const DEB_MAX_AR_MEMBERS: usize = 16;

/// The `control` fields of a Debian binary package that its pin carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DebControlFields {
    pub package: String,
    pub version: String,
    pub architecture: String,
    /// `Source`, as the control file has it (`openssl` or `openssl (3.0.11-1)`).
    pub source: Option<String>,
    /// Whether the control file names a distribution other than Debian: an
    /// `Original-Maintainer` (a derivative's change to a Debian package), a
    /// non-Debian `Origin`, or Ubuntu's own `Maintainer` or `Bugs`.
    pub names_derivative: bool,
}

/// Read a `.deb`'s own `control` file (#4111).
///
/// Refused (`Err`) unless the bytes are an `ar` archive whose first member is
/// `debian-binary`, with exactly one `control.tar*` and one `data.tar*`
/// member and no member name twice; the control tarball holds exactly one
/// `control` entry (`./control` and `control` are the same entry); and the
/// control file is one paragraph naming `Package`, `Version`, `Architecture`
/// and `Source` at most once each.
pub(crate) fn read_deb_control(bytes: &[u8]) -> Result<DebControlFields, String> {
    const AR_MAGIC: &[u8] = b"!<arch>\n";
    if !bytes.starts_with(AR_MAGIC) {
        return Err("not an ar archive".to_string());
    }
    let mut members: Vec<(String, &[u8])> = Vec::new();
    let mut offset = AR_MAGIC.len();
    while offset < bytes.len() {
        if bytes.len() - offset < 60 {
            return Err("truncated ar member header".to_string());
        }
        let header = &bytes[offset..offset + 60];
        if &header[58..60] != b"`\n" {
            return Err("malformed ar member header".to_string());
        }
        let name = std::str::from_utf8(&header[..16])
            .map_err(|_| "ar member name is not text".to_string())?
            .trim_end()
            .trim_end_matches('/')
            .to_string();
        let size: usize = std::str::from_utf8(&header[48..58])
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| "malformed ar member size".to_string())?;
        offset += 60;
        let end = offset
            .checked_add(size)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| "truncated ar member".to_string())?;
        if members.iter().any(|(n, _)| *n == name) {
            return Err(format!("ar member {name:?} appears twice"));
        }
        if members.len() == DEB_MAX_AR_MEMBERS {
            return Err("too many ar members".to_string());
        }
        members.push((name, &bytes[offset..end]));
        offset = end + (size % 2);
    }
    if members.first().map(|(n, _)| n.as_str()) != Some("debian-binary") {
        return Err("the first ar member is not debian-binary".to_string());
    }
    let count = |prefix: &str| {
        members
            .iter()
            .filter(|(n, _)| n.starts_with(prefix))
            .count()
    };
    if count("control.tar") != 1 || count("data.tar") != 1 {
        return Err("a .deb has exactly one control.tar and one data.tar member".to_string());
    }
    let (control_name, control_tar) = members
        .iter()
        .find(|(n, _)| n.starts_with("control.tar"))
        .map(|(n, d)| (n.as_str(), *d))
        .expect("counted above");
    let decoded: Box<dyn std::io::Read + '_> = match control_name {
        "control.tar" => Box::new(control_tar),
        "control.tar.gz" => Box::new(flate2::read::GzDecoder::new(control_tar)),
        "control.tar.xz" => Box::new(xz2::read::XzDecoder::new(control_tar)),
        "control.tar.zst" => Box::new(
            zstd::stream::read::Decoder::new(control_tar)
                .map_err(|e| format!("control.tar.zst: {e}"))?,
        ),
        other => return Err(format!("unsupported control member {other:?}")),
    };
    let entries = read_tar_entries_named(decoded, |path| path == "control")?;
    let control = match entries.as_slice() {
        [(_, body)] => body,
        [] => return Err("control.tar holds no control file".to_string()),
        _ => return Err("control.tar holds more than one control file".to_string()),
    };
    let text = std::str::from_utf8(control).map_err(|_| "control is not UTF-8".to_string())?;
    check_single_paragraph_fields(text, &["package", "version", "architecture", "source"])?;
    let parsed =
        crate::formats::debian::DebianHandler::parse_control(text).map_err(|e| e.to_string())?;
    Ok(DebControlFields {
        package: parsed.package,
        version: parsed.version,
        architecture: parsed.architecture,
        source: parsed.source,
        names_derivative: control_names_derivative(text),
    })
}

/// See [`DebControlFields::names_derivative`].
fn control_names_derivative(text: &str) -> bool {
    text.lines().any(|line| {
        let Some((key, value)) = line.split_once(':') else {
            return false;
        };
        let value = value.to_ascii_lowercase();
        match key.trim().to_ascii_lowercase().as_str() {
            "original-maintainer" => true,
            "origin" => value.trim() != "debian",
            // Ubuntu's team addresses and name, not any mention of the word: a
            // Debian team can be called "Debian+Ubuntu MATE Packaging Team", and a
            // Debian maintainer can write from an @ubuntu.com address.
            "maintainer" => value.contains("lists.ubuntu.com"),
            "bugs" => value.contains("ubuntu") || value.contains("launchpad"),
            _ => false,
        }
    })
}

/// Whether a Debian package names a distribution other than Debian, in its
/// control file or its version.
fn deb_names_derivative(control: &DebControlFields) -> bool {
    const DERIVATIVE_TOKENS: &[&str] = &[
        "ubuntu", "kali", "rpi", "rpt", "raspbian", "devuan", "deepin", "pureos", "mint", "pop",
    ];
    let version = strip_version_epoch(&control.version).to_ascii_lowercase();
    control.names_derivative || DERIVATIVE_TOKENS.iter().any(|t| version.contains(t))
}

/// The release a hosted Debian package grades against, or `None`.
///
/// Stricter than [`debian_release_from_version`], which is the fallback on a
/// proxied path that already knows it is a Debian archive. A hosted upload has
/// only the package to go on, and a derivative's package can carry a Debian
/// marker it inherited (`+deb12u1ubuntu1`, `+deb12u1build1`, `+deb12u1+rpi1`),
/// so the marker counts only as the very end of the revision, and only with
/// nothing in the control file or version naming another distribution. A rebuild
/// suffix (`+b1`) is Debian's own and allowed.
fn hosted_debian_release(
    control: &DebControlFields,
) -> Option<crate::services::scanner_service::OsRelease> {
    static MARKER_TAIL: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"(?:[+~]deb[0-9]{1,2}(?:u[0-9]+)?|~bpo[0-9]{1,2}\+[0-9]+)(?:\+b[0-9]+)?$",
        )
        .expect("static regex")
    });
    if deb_names_derivative(control) {
        return None;
    }
    let version = strip_version_epoch(&control.version).to_ascii_lowercase();
    let revision = version.rsplit('-').next().unwrap_or(&version);
    if !MARKER_TAIL.is_match(revision) {
        return None;
    }
    debian_release_from_version(&control.version)
}

/// What an operating-system package's own metadata says about itself, with the
/// release that metadata names when it names one (not Alpine's, whose release
/// comes from the branch it is requested or uploaded under).
struct OsPackageMetadata {
    ecosystem: crate::services::scanner_service::ComponentEcosystem,
    name: String,
    version: String,
    arch: String,
    source: Option<String>,
    named_release: Option<crate::services::scanner_service::OsRelease>,
    /// A Debian package that names another distribution.
    names_derivative: bool,
}

impl OsPackageMetadata {
    fn read(handler_key: &str, content: &[u8]) -> Option<Self> {
        use crate::services::scanner_service::ComponentEcosystem;
        match handler_key {
            "debian" => {
                let control = read_deb_control(content).ok()?;
                let named_release = hosted_debian_release(&control);
                let names_derivative = deb_names_derivative(&control);
                let source = control.source.as_deref().and_then(deb_source_name);
                Some(Self {
                    ecosystem: ComponentEcosystem::Debian,
                    name: control.package,
                    version: control.version,
                    arch: control.architecture,
                    source,
                    named_release,
                    names_derivative,
                })
            }
            "rpm" => {
                let header = read_rpm_identity(content).ok()?;
                let named_release = rpm_release_from_dist_tag(&header.release);
                let version = header.evr();
                Some(Self {
                    ecosystem: ComponentEcosystem::Rpm,
                    name: header.name,
                    version,
                    arch: header.arch,
                    source: None,
                    named_release,
                    names_derivative: false,
                })
            }
            "alpine" => {
                let info = read_apk_pkginfo(content).ok()?;
                Some(Self {
                    ecosystem: ComponentEcosystem::Alpine,
                    name: info.pkgname,
                    version: info.pkgver,
                    arch: info.arch,
                    source: info.origin,
                    named_release: None,
                    names_derivative: false,
                })
            }
            _ => None,
        }
    }

    fn pin(
        self,
        release: crate::services::scanner_service::OsRelease,
    ) -> Option<ExpectedComponent> {
        ExpectedComponent::os_package(
            self.ecosystem,
            &self.name,
            &self.version,
            crate::services::scanner_service::OsPackageContext {
                release,
                arch: self.arch,
                source: self.source,
            },
        )
    }
}

/// What a hosted operating-system package grades as.
#[derive(Debug)]
pub(crate) enum HostedOsIdentity {
    /// Graded on this pin; `source` says where its release came from, for the
    /// record the scan leaves behind.
    Pinned {
        pin: Box<ExpectedComponent>,
        source: &'static str,
    },
    /// A readable package naming no release, in a repository with no setting.
    Unknown,
    /// Not a readable package of the format, or the setting could not be read.
    Unreadable,
    /// The package names a release other than the repository's setting.
    Disagrees,
}

/// Where a hosted package's release comes from: what the package names (the
/// Debian version marker, the RPM dist tag) or the Alpine branch it was uploaded
/// under, and otherwise the repository's distribution setting. When both exist
/// and differ the package is [`HostedOsIdentity::Disagrees`], and a Debian-family
/// setting cannot adopt a package that names another distribution. Alpine's
/// `edge` names nothing here: it is where an upload that names no branch lands.
pub(crate) fn hosted_os_package_identity(
    repository_format: &str,
    path: &str,
    content: &[u8],
    setting: Option<&crate::services::scanner_service::OsRelease>,
) -> HostedOsIdentity {
    let Some(format) = crate::models::repository::RepositoryFormat::ALL
        .iter()
        .find(|f| f.as_key() == repository_format)
    else {
        return HostedOsIdentity::Unreadable;
    };
    let handler = format.handler_key();
    let Some(mut package) = OsPackageMetadata::read(handler, content) else {
        return HostedOsIdentity::Unreadable;
    };
    let (named, named_source) = if handler == "alpine" {
        let branch = path.split('/').next().filter(|b| *b != "edge");
        (
            branch.and_then(alpine_release_from_branch),
            "the upload's branch",
        )
    } else if handler == "debian" {
        (package.named_release.take(), "the package's version marker")
    } else {
        (package.named_release.take(), "the package's dist tag")
    };
    let (release, source) = match (named, setting) {
        (Some(named), None) => (named, named_source),
        (None, None) => return HostedOsIdentity::Unknown,
        (named, Some(setting)) => {
            if handler == "debian" && setting.id() == "debian" {
                if package.names_derivative
                    || debian_marker_contradicting(&package.version, setting).is_some()
                {
                    return HostedOsIdentity::Disagrees;
                }
            } else if (handler != "debian" && named.as_ref().is_some_and(|n| n != setting))
                || (setting.id() == "ubuntu"
                    && ubuntu_release_named_by_version(&package.version)
                        .is_some_and(|named| named != setting.version_id()))
            {
                return HostedOsIdentity::Disagrees;
            }
            // Ubuntu carries `+deb12u1` versions it synced from Debian, so on an
            // Ubuntu setting a Debian marker says nothing about the package: such a
            // package is graded on the setting, even if it really is Debian's.
            match named.filter(|n| n == setting) {
                Some(named) => (named, named_source),
                None => (setting.clone(), "the repository's distribution setting"),
            }
        }
    };
    match package.pin(release) {
        Some(pin) => HostedOsIdentity::Pinned {
            pin: Box::new(pin),
            source,
        },
        None => HostedOsIdentity::Unknown,
    }
}

/// The Ubuntu release a version names: `1.0-1ubuntu0.22.04.1`, `1.0-1~22.04.1`.
fn ubuntu_release_named_by_version(version: &str) -> Option<String> {
    static RELEASE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?:ubuntu[0-9]*\.|~|\+)([0-9]{2}\.[0-9]{2})(?:\.|$)")
            .expect("static regex")
    });
    let version = strip_version_epoch(version);
    let revision = version.rsplit('-').next().unwrap_or(version);
    RELEASE.captures(revision).map(|c| c[1].to_string())
}

/// Whether `release` can be the distribution setting of a hosted repository of
/// this handler.
pub(crate) fn os_release_fits_handler(
    handler_key: &str,
    release: &crate::services::scanner_service::OsRelease,
) -> bool {
    match handler_key {
        "debian" => matches!(release.id(), "debian" | "ubuntu"),
        "rpm" => matches!(release.id(), "rhel" | "fedora" | "amzn"),
        "alpine" => release.id() == "alpine",
        _ => false,
    }
}

/// Whether `content` reads as the operating-system package its file name says
/// it is. For a cached object in a repository of another format, where the
/// name alone says little: an Android `.apk` is not an Alpine package.
pub(crate) fn content_is_os_package_named(path: &str, content: &[u8]) -> bool {
    let lower = path.to_ascii_lowercase();
    let handler = if lower.ends_with(".rpm") {
        "rpm"
    } else if lower.ends_with(".apk") {
        "alpine"
    } else if lower.ends_with(".deb") || lower.ends_with(".udeb") || lower.ends_with(".ddeb") {
        "debian"
    } else {
        return false;
    };
    OsPackageMetadata::read(handler, content).is_some()
}

/// The pin an on-demand rescan of a cached operating-system package grades as:
/// the release its stored verdict was graded on, else what the package names,
/// else (Alpine) the branch in the cache path, where a proxied `edge` is a real
/// request for edge. `None` when none of those establishes one: the rescan is
/// then inconclusive.
pub(crate) fn rescan_os_package_pin(
    handler_key: &str,
    path: &str,
    content: &[u8],
    stored_pin: Option<&str>,
) -> Option<ExpectedComponent> {
    use crate::services::scanner_service::OsRelease;
    let package = OsPackageMetadata::read(handler_key, content)?;
    let token = format!("{}|", package.ecosystem.identity_token());
    let stored_release = stored_pin
        .filter(|pin| pin.starts_with(&token))
        .and_then(|pin| pin.rsplit('|').next())
        .and_then(|label| label.split_once(':'))
        .and_then(|(id, version)| OsRelease::new(id, version));
    let release = stored_release
        .or_else(|| package.named_release.clone())
        .or_else(|| {
            (handler_key == "alpine")
                .then(|| path.split('/').next())
                .flatten()
                .and_then(alpine_release_from_branch)
        })?;
    package.pin(release)
}

/// Every entry of a tar stream whose normalized path (`./` prefixes removed)
/// satisfies `wanted`, read in full, after walking the WHOLE stream under the
/// identity caps. Returning all of them is the point: a caller that wants one
/// entry can tell one from two, which a first-match reader cannot.
fn read_tar_entries_named<R: std::io::Read>(
    decoded: R,
    wanted: impl Fn(&str) -> bool,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    read_tar_entries(decoded, OS_METADATA_MAX_DECODED, false, wanted)
}

/// [`read_tar_entries_named`] under an explicit decoded-byte budget, optionally
/// stopping at the first match instead of walking the whole stream.
fn read_tar_entries<R: std::io::Read>(
    decoded: R,
    budget: u64,
    stop_at_first: bool,
    wanted: impl Fn(&str) -> bool,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let budgeted = crate::util::bounded_archive::budgeted_to(decoded, budget);
    let mut archive = tar::Archive::new(budgeted);
    // An `.apk` is several gzip members, each a tar segment; zero blocks
    // between segments do not end the walk.
    archive.set_ignore_zeros(true);
    let mut found = Vec::new();
    let mut seen: u64 = 0;
    for entry in archive.entries().map_err(|e| e.to_string())? {
        let mut entry = entry.map_err(|e| e.to_string())?;
        seen += 1;
        if seen > ARCHIVE_IDENTITY_MAX_ENTRIES {
            return Err("too many archive entries".to_string());
        }
        let raw = entry
            .path()
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .into_owned();
        let mut path = raw.as_str();
        while let Some(rest) = path.strip_prefix("./") {
            path = rest;
        }
        if wanted(path) {
            let body = crate::util::bounded_archive::read_capped(
                &mut entry,
                ARCHIVE_IDENTITY_MAX_ENTRY_BYTES,
                "package metadata entry",
            )
            .map_err(|e| e.to_string())?;
            found.push((path.to_string(), body));
            if stop_at_first {
                break;
            }
        }
    }
    Ok(found)
}

/// Refuse a deb822 control file that is more than one paragraph, or names
/// one of `keys` (lowercase) more than once: a reader that keeps the first
/// and one that keeps the last would see two different packages.
fn check_single_paragraph_fields(text: &str, keys: &[&str]) -> Result<(), String> {
    let mut seen: Vec<String> = Vec::new();
    let mut ended = false;
    for line in text.lines() {
        if line.trim().is_empty() {
            ended = true;
            continue;
        }
        if ended {
            return Err("the control file has more than one paragraph".to_string());
        }
        if line.starts_with([' ', '\t']) {
            continue;
        }
        if let Some((key, _)) = line.split_once(':') {
            let key = key.trim().to_ascii_lowercase();
            if keys.contains(&key.as_str()) {
                if seen.contains(&key) {
                    return Err(format!("the control file names {key} twice"));
                }
                seen.push(key);
            }
        }
    }
    Ok(())
}

/// The source package NAME of a control `Source` field (`openssl` from
/// `openssl (3.0.11-1)`).
pub(crate) fn deb_source_name(source: &str) -> Option<String> {
    let name = source.split(['(', ' ', '\t']).next()?.trim();
    (!name.is_empty()).then(|| name.to_string())
}

/// A Debian version without its epoch (`1:2.3-4` -> `2.3-4`): the form a pool
/// file name carries.
pub(crate) fn strip_version_epoch(version: &str) -> &str {
    match version.split_once(':') {
        Some((epoch, rest)) if !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()) => {
            rest
        }
        _ => version,
    }
}

/// The release an APT `Release` / `InRelease` document describes (#4111), for
/// the Debian and Ubuntu archives the bundled engine has feeds for: `Origin`
/// names the family, `Version` (major for Debian) or else the `Codename`
/// (a `-security` / `-updates` / `-backports` suite suffix dropped) names the
/// release. `None` for any other origin, for `sid`/`unstable`, or for a
/// document that names no release: a package of a release the engine has no
/// feed for is not graded as one that it has.
pub(crate) fn os_release_from_apt_release(
    text: &str,
) -> Option<crate::services::scanner_service::OsRelease> {
    use crate::services::scanner_service::OsRelease;
    let field = |name: &str| {
        text.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            (key.trim().eq_ignore_ascii_case(name)).then(|| value.trim().to_string())
        })
    };
    let origin = field("Origin")?.to_ascii_lowercase();
    let family = if origin.starts_with("debian") {
        "debian"
    } else if origin == "ubuntu" {
        "ubuntu"
    } else {
        return None;
    };
    if let Some(version) = field("Version").filter(|v| !v.is_empty()) {
        let version = if family == "debian" {
            // `12.7` on a release, `12` on its security suite, `12-updates` on
            // its updates suite.
            version.split(['.', '-']).next().unwrap_or("").to_string()
        } else {
            version
        };
        return OsRelease::new(family, &version);
    }
    let codename = field("Codename").or_else(|| field("Suite"))?;
    let codename = codename
        .split('-')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let version = match (family, codename.as_str()) {
        ("debian", "buster") => "10",
        ("debian", "bullseye") => "11",
        ("debian", "bookworm") => "12",
        ("debian", "trixie") => "13",
        ("debian", "forky") => "14",
        ("ubuntu", "bionic") => "18.04",
        ("ubuntu", "focal") => "20.04",
        ("ubuntu", "jammy") => "22.04",
        ("ubuntu", "noble") => "24.04",
        ("ubuntu", "oracular") => "24.10",
        ("ubuntu", "plucky") => "25.04",
        ("ubuntu", "questing") => "25.10",
        _ => return None,
    };
    OsRelease::new(family, version)
}

/// The Debian major a version's release marker names (#4111, #5170): `+deb12u1`,
/// `~deb12u1` and `~bpo12+1` name 12.
///
/// A version can carry several and the rightmost is the build's target:
/// `+deb13u1~bpo12+1` is Debian 13's stable update backported to Debian 12.
/// Only the Debian revision is read, since `+deb10` in `0.960+bzr41+deb10-4` is
/// part of the upstream version. `~bpo24.04.1` is an Ubuntu backport, and
/// `~bpo70+1` the old numbering of Debian 7.
fn debian_version_marker(version: &str) -> Option<u32> {
    let version = strip_version_epoch(version);
    let revision = version.rsplit('-').next().unwrap_or(version);
    ["+deb", "~deb", "~bpo"]
        .iter()
        .flat_map(|marker| revision.match_indices(marker))
        .filter_map(|(at, marker)| {
            let rest = &revision[at + marker.len()..];
            let end = rest
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(rest.len());
            let (digits, after) = rest.split_at(end);
            if digits.is_empty() || digits.len() > 2 || after.starts_with('.') {
                return None;
            }
            let major: u32 = digits.parse().ok()?;
            let major = match (marker, major) {
                ("~bpo", 40 | 50 | 60 | 70) => major / 10,
                _ => major,
            };
            Some((at, major))
        })
        .max_by_key(|(at, _)| *at)
        .map(|(_, major)| major)
}

/// The Debian release a stable-update or backport version names, for when
/// no `Release` document covers the package (#4111). `None` for a version with
/// no marker, or one naming a release the engine has no feed for.
pub(crate) fn debian_release_from_version(
    version: &str,
) -> Option<crate::services::scanner_service::OsRelease> {
    let major = debian_version_marker(version)?;
    crate::services::scanner_service::OsRelease::new("debian", &major.to_string())
}

/// The Debian major `version`'s marker names when it is not the Debian release
/// its suite's `Release` names (#5170): `+deb11u1` in a Debian 12 suite. Grading
/// that package as either release would be a guess. A marker on any other
/// family says nothing about it: Ubuntu carries `+deb12u1` versions it synced
/// from Debian, and they are Ubuntu's packages.
pub(crate) fn debian_marker_contradicting(
    version: &str,
    named: &crate::services::scanner_service::OsRelease,
) -> Option<u32> {
    if named.id() != "debian" {
        return None;
    }
    debian_version_marker(version).filter(|major| major.to_string() != named.version_id())
}

/// The identity fields of an RPM package header (#4112).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RpmHeaderFields {
    pub name: String,
    pub epoch: Option<u64>,
    pub version: String,
    pub release: String,
    pub arch: String,
}

impl RpmHeaderFields {
    /// `[epoch:]version-release`, the version the engine reports.
    pub(crate) fn evr(&self) -> String {
        match self.epoch {
            Some(epoch) => format!("{epoch}:{}-{}", self.version, self.release),
            None => format!("{}-{}", self.version, self.release),
        }
    }
}

/// The RPM header tags the identity is read from: NAME, VERSION, RELEASE,
/// EPOCH, ARCH, SOURCERPM.
const RPM_IDENTITY_TAGS: [u32; 6] = [1000, 1001, 1002, 1003, 1022, 1044];

/// Read an `.rpm`'s own header identity (#4112), with the format's own
/// bounded header parser. Refused (`Err`) when the bytes are not an RPM with
/// a readable main header carrying name, version, release and arch, or when
/// the main header lists one of the identity tags more than once.
pub(crate) fn read_rpm_identity(bytes: &[u8]) -> Result<RpmHeaderFields, String> {
    use crate::formats::rpm::RpmHandler;
    let main = rpm_main_header_offset(bytes).ok_or_else(|| "not an RPM package".to_string())?;
    rpm_reject_duplicate_identity_tags(&bytes[main..])?;
    let header = RpmHandler::parse_rpm_header(bytes).map_err(|e| e.to_string())?;
    let info = RpmHandler::parse_rpm_repodata_info(bytes).map_err(|e| e.to_string())?;
    if [&header.name, &header.version, &header.release, &header.arch]
        .iter()
        .any(|f| f.is_empty())
    {
        return Err("the RPM header does not name the package".to_string());
    }
    Ok(RpmHeaderFields {
        name: header.name,
        epoch: info.epoch,
        version: header.version,
        release: header.release,
        arch: header.arch,
    })
}

/// Offset of the main header structure: past the 96-byte lead and the
/// signature header, whose store is padded to 8 bytes. `None` unless both
/// the lead and the signature header carry their magic and the main header
/// magic is where they say.
fn rpm_main_header_offset(bytes: &[u8]) -> Option<usize> {
    const LEAD: usize = 96;
    if bytes.len() < LEAD + 16 || bytes[..4] != [0xed, 0xab, 0xee, 0xdb] {
        return None;
    }
    let sig = &bytes[LEAD..];
    if sig[..3] != [0x8e, 0xad, 0xe8] {
        return None;
    }
    let be = |b: &[u8]| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
    let end = LEAD
        .checked_add(16)?
        .checked_add(be(&sig[8..]).checked_mul(16)?)?
        .checked_add(be(&sig[12..]))?;
    let main = end.checked_add(7)? & !7;
    (bytes.len() >= main.checked_add(16)? && bytes[main..main + 3] == [0x8e, 0xad, 0xe8])
        .then_some(main)
}

fn rpm_reject_duplicate_identity_tags(header: &[u8]) -> Result<(), String> {
    let be = |b: &[u8]| u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    let nindex = be(&header[8..]) as usize;
    let index_end = nindex
        .checked_mul(16)
        .and_then(|n| n.checked_add(16))
        .filter(|end| *end <= header.len())
        .ok_or_else(|| "RPM header truncated".to_string())?;
    let mut counts = [0usize; RPM_IDENTITY_TAGS.len()];
    for entry in header[16..index_end].as_chunks::<16>().0 {
        if let Some(i) = RPM_IDENTITY_TAGS.iter().position(|t| *t == be(entry)) {
            counts[i] += 1;
            if counts[i] > 1 {
                return Err(format!(
                    "the RPM header lists tag {} twice",
                    RPM_IDENTITY_TAGS[i]
                ));
            }
        }
    }
    Ok(())
}

/// The release an RPM's dist tag names (#4112): `el9` / `el9_2` (and a
/// module build's `+el8.9.0+...`) is RHEL 9, `fc40` Fedora 40, `amzn2023` /
/// `amzn2` Amazon Linux. RHEL rebuilds (Rocky, AlmaLinux, Oracle) carry the
/// same `el` tag and are graded against the RHEL feed, as the engine itself
/// grades them. `None` for a release with no dist tag the engine has a feed
/// for (a third-party package built without one).
pub(crate) fn rpm_release_from_dist_tag(
    release: &str,
) -> Option<crate::services::scanner_service::OsRelease> {
    use crate::services::scanner_service::OsRelease;
    release.split(['.', '+']).find_map(|token| {
        // `el9_2` carries the tag first and AlmaLinux's `module_el8` carries it
        // last, so every `_` part is a candidate.
        token.split('_').find_map(|part| {
            [("el", "rhel"), ("fc", "fedora"), ("amzn", "amzn")]
                .iter()
                .find_map(|(tag, id)| {
                    let n = part.strip_prefix(tag)?;
                    (!n.is_empty() && n.len() <= 4 && n.bytes().all(|b| b.is_ascii_digit()))
                        .then(|| OsRelease::new(id, n))
                        .flatten()
                })
        })
    })
}

/// The `.PKGINFO` fields of an Alpine package that its pin carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ApkPkgInfoFields {
    pub pkgname: String,
    pub pkgver: String,
    pub arch: String,
    pub origin: Option<String>,
}

/// The `.PKGINFO` text of an `.apk`, the one way an `.apk` is opened for it
/// (#4113, #5170). An `.apk` is a concatenation of gzip members (signature,
/// control, data), each a tar segment, so the whole gzip stream is decoded: a
/// signed package's first member holds only its signature.
fn read_apk_pkginfo_text(bytes: &[u8], budget: u64, stop_at_first: bool) -> Result<String, String> {
    let decoded = flate2::read::MultiGzDecoder::new(bytes);
    let entries = read_tar_entries(decoded, budget, stop_at_first, |path| path == ".PKGINFO")?;
    let body = match entries.as_slice() {
        [(_, body)] => body,
        [] => return Err("no .PKGINFO".to_string()),
        _ => return Err("more than one .PKGINFO".to_string()),
    };
    std::str::from_utf8(body)
        .map(str::to_string)
        .map_err(|_| ".PKGINFO is not UTF-8".to_string())
}

/// The `.PKGINFO` text a package's stored metadata is parsed from (#5170). It
/// stops at the first `.PKGINFO`, in the control segment, so the size of the
/// data segment costs nothing, and stays under the ingest budget (#3672). This
/// describes a package and decides nothing; the gate's
/// [`read_apk_pkginfo`] is the reader that refuses a second `.PKGINFO`.
pub(crate) fn read_apk_pkginfo_for_metadata(bytes: &[u8]) -> Result<String, String> {
    read_apk_pkginfo_text(
        bytes,
        crate::util::bounded_archive::max_ingest_decompressed_bytes(),
        true,
    )
}

/// Read an `.apk`'s own `.PKGINFO` for the gate (#4113): the whole stream is
/// walked. Refused (`Err`) unless it holds exactly one `.PKGINFO`, naming
/// `pkgname`, `pkgver` and `arch` once each and `origin` at most once.
pub(crate) fn read_apk_pkginfo(bytes: &[u8]) -> Result<ApkPkgInfoFields, String> {
    let text = read_apk_pkginfo_text(bytes, OS_METADATA_MAX_DECODED, false)?;
    let mut fields: [(&str, Option<String>); 4] = [
        ("pkgname", None),
        ("pkgver", None),
        ("arch", None),
        ("origin", None),
    ];
    for line in text.lines() {
        let Some((key, value)) = line.split_once(" = ") else {
            continue;
        };
        if let Some((name, slot)) = fields.iter_mut().find(|(k, _)| *k == key.trim()) {
            if slot.is_some() {
                return Err(format!(".PKGINFO names {name} twice"));
            }
            *slot = Some(value.trim().to_string());
        }
    }
    let [(_, pkgname), (_, pkgver), (_, arch), (_, origin)] = fields;
    match (pkgname, pkgver, arch) {
        (Some(pkgname), Some(pkgver), Some(arch))
            if !pkgname.is_empty() && !pkgver.is_empty() && !arch.is_empty() =>
        {
            Ok(ApkPkgInfoFields {
                pkgname,
                pkgver,
                arch,
                origin: origin.filter(|o| !o.is_empty()),
            })
        }
        _ => Err(".PKGINFO does not name the package".to_string()),
    }
}

/// The Alpine release a repository branch names (#4113): `v3.19` is Alpine
/// 3.19, `edge` is edge. `None` for any other branch (`latest-stable` names
/// no fixed release).
pub(crate) fn alpine_release_from_branch(
    branch: &str,
) -> Option<crate::services::scanner_service::OsRelease> {
    let version = if branch == "edge" {
        "edge"
    } else {
        branch.strip_prefix('v')?
    };
    crate::services::scanner_service::OsRelease::new("alpine", version)
}
