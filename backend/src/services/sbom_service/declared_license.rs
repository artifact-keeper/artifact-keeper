//! Registry declarations supplement pins (#7680). Never replace scanner
//! evidence, infer a license from another version, or license a dependency
//! just because it happens to be in the same archive.

use crate::models::security::RawPackage;
use crate::services::scanner_service::{
    python_own_metadata, ComponentEcosystem, ExpectedComponent,
};
use crate::services::spdx_licenses::{is_compound_spdx_expression, sanitize_license_term};
use bytes::Bytes;
use serde_json::Value;

pub(super) fn ecosystem(handler: &str) -> Option<ComponentEcosystem> {
    use ComponentEcosystem::*;
    Some(match handler {
        "npm" => Npm,
        "pypi" => Python,
        "cargo" => Cargo,
        "nuget" => NuGet,
        "rubygems" => RubyGems,
        _ => return None,
    })
}

pub(super) fn matches_pin(
    pin: &ExpectedComponent,
    name: &str,
    version: Option<&str>,
    purl: Option<&str>,
) -> bool {
    let normalize = |name: &str| ExpectedComponent::normalize_name(pin.ecosystem, name);
    if version != Some(pin.version.as_str()) || normalize(name) != normalize(&pin.name) {
        return false;
    }
    let Some(purl) = purl else {
        return true;
    };
    let kind = match pin.ecosystem {
        ComponentEcosystem::Python => "pypi",
        ComponentEcosystem::RubyGems => "gem",
        other => other.identity_token(),
    };
    let Some((ty, coordinate)) = purl.split_once('/') else {
        return false;
    };
    let coordinate = coordinate.split(['?', '#']).next().unwrap_or_default();
    let Some((n, v)) = coordinate.rsplit_once('@') else {
        return false;
    };
    ty.strip_prefix("pkg:") == Some(kind)
        && urlencoding::decode(n).is_ok_and(|n| normalize(&n) == normalize(&pin.name))
        && urlencoding::decode(v).is_ok_and(|v| v == pin.version)
}

fn declaration(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.eq_ignore_ascii_case("unknown") || raw.eq_ignore_ascii_case("noassertion") {
        return None;
    }
    // A package author can explicitly grant alternatives. Do not infer
    // alternatives from a list of terms, or evaluate arbitrary free text.
    if raw.len() <= 4096 && is_compound_spdx_expression(raw) {
        Some(raw.to_owned())
    } else {
        sanitize_license_term(raw)
    }
}

fn field(value: &Value) -> Option<String> {
    value
        .as_str()
        .or_else(|| value.get("type")?.as_str())
        .and_then(declaration)
}

fn declarations(value: &Value) -> Option<String> {
    let entries = value.as_array()?;
    let mut terms = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for license in entries.iter().filter_map(field) {
        // Preserve the grouping of each declaration when joining the list.
        // SPDX operators can be separated by any whitespace or parentheses.
        let term = if entries.len() > 1 && is_compound_spdx_expression(&license) {
            format!("({license})")
        } else {
            license
        };
        if seen.insert(term.clone()) {
            terms.push(term);
        }
    }
    (!terms.is_empty()).then(|| terms.join(" AND "))
}

pub(super) fn stored(handler: &str, metadata: &Value) -> Option<String> {
    let package = |m: &Value| declarations(&m["licenses"]).or_else(|| field(&m["license"]));
    match handler {
        "npm" => package(&metadata["version_data"]),
        "pypi" => [&metadata["pkg_info"], &metadata["upload_metadata"]]
            .into_iter()
            .find_map(|m| field(&m["license_expression"]).or_else(|| field(&m["license"]))),
        "rubygems" => package(&metadata["gemspec"]),
        _ => None,
    }
    .or_else(|| package(metadata))
}

/// Proxies have no artifact_metadata. Use the same bounded readers as the
/// pin check, requiring the package's own manifest to agree with the pin.
fn archive(pin: &ExpectedComponent, filename: &str, bytes: &Bytes) -> Option<String> {
    let matches = |name: &str, version: &str| matches_pin(pin, name, Some(version), None);
    match pin.ecosystem {
        ComponentEcosystem::Npm => {
            let manifest = crate::formats::npm::npm_identity_manifest(bytes)?;
            if !matches(manifest["name"].as_str()?, manifest["version"].as_str()?) {
                return None;
            }
            declarations(&manifest["licenses"]).or_else(|| field(&manifest["license"]))
        }
        ComponentEcosystem::Python => {
            let info = python_own_metadata(bytes, filename)?;
            if !matches(&info.name, &info.version) {
                return None;
            }
            declaration(info.license.as_deref()?)
        }
        ComponentEcosystem::RubyGems => {
            let spec = crate::formats::rubygems::RubygemsHandler::extract_gemspec(bytes).ok()?;
            if !matches(&spec.name, &spec.version) {
                return None;
            }
            declarations(&serde_json::json!(spec.licenses))
                .or_else(|| spec.license.as_deref().and_then(declaration))
        }
        ComponentEcosystem::Cargo => {
            let pkg = crate::formats::cargo::CargoHandler::extract_cargo_toml(bytes)
                .ok()?
                .package?;
            if !matches(&pkg.name, &pkg.version) {
                return None;
            }
            declaration(pkg.license.as_deref()?)
        }
        ComponentEcosystem::NuGet => {
            let pkg = crate::formats::nuget::NugetHandler::extract_nuspec(bytes)
                .ok()?
                .metadata;
            let license = pkg.license?;
            if !matches(&pkg.id, &pkg.version)
                || license.license_type.as_deref() != Some("expression")
            {
                return None;
            }
            declaration(license.value.as_deref()?)
        }
        _ => None,
    }
}

pub(crate) async fn fill_proxy_pin_license(
    packages: &mut [RawPackage],
    pin: &ExpectedComponent,
    path: &str,
    bytes: &Bytes,
) {
    if !matches!(
        pin.ecosystem,
        ComponentEcosystem::Python
            | ComponentEcosystem::Npm
            | ComponentEcosystem::NuGet
            | ComponentEcosystem::Cargo
            | ComponentEcosystem::RubyGems
    ) {
        return;
    }
    let Some(package) = packages.iter_mut().find(|p| {
        p.license.is_none() && matches_pin(pin, &p.name, p.version.as_deref(), p.purl.as_deref())
    }) else {
        return;
    };
    let Ok(permit) = crate::util::bounded_archive::acquire_ingest_extraction_waiting().await else {
        return;
    };
    let pin = pin.clone();
    let filename = path.rsplit('/').next().unwrap_or(path).to_owned();
    let bytes = bytes.clone();
    package.license = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        archive(&pin, &filename, &bytes)
    })
    .await
    .ok()
    .flatten();
}
