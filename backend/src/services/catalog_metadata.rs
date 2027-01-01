//! Public package fields from the native, per-file upload documents.
//! Never expose an entire upload document: npm and PyPI can contain arbitrary
//! extra fields, and package listings may be visible to anonymous clients.

use serde_json::{json, Map, Value};

pub(crate) fn supported(format: &str) -> bool {
    matches!(
        format,
        "npm" | "pypi" | "helm" | "cargo" | "nuget" | "rubygems" | "composer" | "rpm" | "debian"
    )
}

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)?
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unknown"))
}

fn display(value: &Value, key: &str) -> Option<String> {
    fn label<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
        v.as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unknown"))
            .or_else(|| text(v, key))
    }
    if let Some(items) = value.as_array() {
        let names = items
            .iter()
            .filter_map(|v| label(v, key))
            .collect::<Vec<_>>()
            .join(", ");
        (!names.is_empty()).then_some(names)
    } else {
        label(value, key).map(str::to_owned)
    }
}

fn copy_map(doc: &Value, out: &mut Map<String, Value>, key: &str) {
    if let Some(values) = doc.get(key).and_then(Value::as_object) {
        let clean: Map<_, _> = values
            .iter()
            .filter(|(_, v)| v.is_string())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if !clean.is_empty() {
            out.insert(key.into(), Value::Object(clean));
        }
    }
}

fn entries<'a>(doc: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    doc.get(key).and_then(Value::as_array).into_iter().flatten()
}

fn dependencies(format: &str, doc: &Value, out: &mut Map<String, Value>) {
    let mut list = Vec::new();
    match format {
        "npm" => {
            for key in [
                "dependencies",
                "devDependencies",
                "optionalDependencies",
                "peerDependencies",
            ] {
                copy_map(doc, out, key);
            }
        }
        "composer" => {
            for key in ["require", "require-dev"] {
                copy_map(doc, out, key);
            }
        }
        "pypi" => {
            if let Some(single) = text(doc, "requires_dist") {
                list.push(json!(single));
            } else {
                list.extend(
                    entries(doc, "requires_dist")
                        .filter(|v| v.is_string())
                        .cloned(),
                );
            }
            if !list.is_empty() {
                out.insert("requires_dist".into(), Value::Array(list));
            }
            return;
        }
        "cargo" => {
            for dep in entries(doc, "deps") {
                let Some(name) = text(dep, "name") else {
                    continue;
                };
                let key = match text(dep, "kind") {
                    Some("dev") => "dev_dependencies",
                    Some("build") => "build_dependencies",
                    _ => "dependencies",
                };
                let version = text(dep, "version_req")
                    .or_else(|| text(dep, "req"))
                    .unwrap_or("*");
                out.entry(key).or_insert_with(|| json!({}))[name] = json!(version);
            }
        }
        "nuget" => {
            for group in entries(doc, "dependencyGroups") {
                for dep in entries(group, "dependencies") {
                    if let Some(id) = text(dep, "id") {
                        list.push(json!({"id":id,"version":text(dep,"version"),"targetFramework":text(group,"targetFramework")}));
                    }
                }
            }
        }
        "rubygems" | "helm" => {
            for dep in entries(doc, "dependencies") {
                let Some(name) = text(dep, "name") else {
                    continue;
                };
                let mut item = json!({"name":name, "version":text(dep,"version").or_else(||text(dep,"requirements"))});
                if format == "helm" {
                    if let Some(condition) = text(dep, "condition") {
                        item["condition"] = json!(condition);
                    }
                } else {
                    item["type"] = json!(text(dep, "type")
                        .or_else(|| text(dep, "dep_type"))
                        .unwrap_or("runtime"));
                }
                list.push(item);
            }
        }
        "rpm" => {
            for dep in entries(&doc["repodata"], "requires") {
                if let Some(name) = text(dep, "name") {
                    let mut version = text(dep, "ver").unwrap_or("*").to_owned();
                    if let Some(rel) = text(dep, "rel") {
                        version.push('-');
                        version.push_str(rel);
                    }
                    if let Some(epoch) = text(dep, "epoch").filter(|e| *e != "0") {
                        version = format!("{epoch}:{version}");
                    }
                    if let Some(flags) = text(dep, "flags") {
                        version = format!("{flags} {version}");
                    }
                    list.push(json!({"name":name,"version":version}));
                }
            }
        }
        "debian" => {
            for key in ["depends", "pre_depends"] {
                let values = entries(doc, key)
                    .filter_map(Value::as_str)
                    .chain(text(doc, key).into_iter().flat_map(|deps| deps.split(',')));
                for dep in values.map(str::trim).filter(|d| !d.is_empty()) {
                    list.push(json!({"name":dep,"scope":key}));
                }
            }
        }
        _ => {}
    }
    if !list.is_empty() {
        out.insert("dependencies".into(), Value::Array(list));
    }
}

/// Only a few format-specific keys are part of the package-page contract.
/// Preserve catalog-only fields such as PyPI's filename, and prefer the
/// selected artifact's native declaration over optional upload form fields.
pub(crate) fn project(format: &str, catalog: &mut Option<Value>, metadata: &Value) {
    let mut fields = Map::new();
    let doc = match format {
        "npm" => metadata.get("version_data"),
        "pypi" => metadata.get("pkg_info"),
        "helm" => metadata.get("chart"),
        "composer" => metadata.get("composer"),
        "rubygems" => metadata.get("gemspec"),
        _ => None,
    }
    .filter(|d| d.is_object())
    .unwrap_or(metadata);
    let form = (format == "pypi")
        .then(|| metadata.get("upload_metadata"))
        .flatten();
    for source in [Some(doc), form].into_iter().flatten() {
        for (target, keys, subfield) in [
            (
                "license",
                &["license_expression", "license", "licenses"][..],
                "type",
            ),
            (
                "author",
                &["author", "authors", "maintainer", "maintainers"][..],
                "name",
            ),
        ] {
            if let Some(v) = keys
                .iter()
                .find_map(|k| source.get(*k).and_then(|v| display(v, subfield)))
            {
                fields.entry(target).or_insert(Value::String(v));
            }
        }
        if let Some(link) = ["homepage", "home_page", "home", "projectUrl", "url"]
            .iter()
            .find_map(|key| text(source, key))
        {
            if let Ok(url) = url::Url::parse(link) {
                if matches!(url.scheme(), "http" | "https")
                    && url.has_host()
                    && url.username().is_empty()
                    && url.password().is_none()
                {
                    fields.entry("homepage_url").or_insert(json!(link));
                }
            }
        }
    }
    dependencies(format, doc, &mut fields);
    if format == "pypi" && !fields.contains_key("requires_dist") {
        if let Some(form) = form {
            dependencies(format, form, &mut fields);
        }
    }
    if !fields.is_empty() {
        if let Some(out) = catalog
            .get_or_insert_with(|| json!({"format":format}))
            .as_object_mut()
        {
            out.extend(fields);
        }
    }
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    fn view(format: &str, metadata: Value) -> Value {
        let mut catalog = Some(json!({"format":format, "filename":"keep"}));
        project(format, &mut catalog, &metadata);
        let result = catalog.unwrap();
        assert_eq!(result["filename"], "keep");
        result
    }

    #[test]
    fn native_field_shapes_and_fallback_7700() {
        let py = view(
            "pypi",
            json!({"pkg_info":{"license":"UNKNOWN"},"upload_metadata":{"requires_dist":"lib>=1","license_expression":"MIT"}}),
        );
        assert_eq!(py["requires_dist"], json!(["lib>=1"]));
        assert_eq!(py["license"], "MIT");
        let mut old = Some(json!({"format":"debian","homepage":"https://removed.test"}));
        project(
            "debian",
            &mut old,
            &json!({"depends":["libc (>= 1)"],"pre_depends":["init"]}),
        );
        let projected = old.unwrap();
        assert!(projected.get("homepage_url").is_none());
        assert_eq!(
            projected["dependencies"],
            json!([{"name":"libc (>= 1)","scope":"depends"},{"name":"init","scope":"pre_depends"}])
        );
    }

    #[test]
    fn package_page_metadata_7700() {
        let npm = view(
            "npm",
            json!({"version_data":{"license":"MIT","author":{"name":"A","email":"private"},"homepage":"https://demo.test","dependencies":{"good":"^2","bad":{}},"devDependencies":{"test":"1"},"scripts":{"postinstall":"unrelated"}}}),
        );
        assert_eq!(
            npm,
            json!({"format":"npm","filename":"keep","license":"MIT","author":"A","homepage_url":"https://demo.test","dependencies":{"good":"^2"},"devDependencies":{"test":"1"}})
        );
        let py = view(
            "pypi",
            json!({"pkg_info":{"license":"MIT","requires_dist":["lib>=1", null]},"upload_metadata":{"author":"B","license":"stale","home_page":"javascript:alert(1)"}}),
        );
        assert_eq!(py["license"], "MIT");
        assert_eq!(py["author"], "B");
        assert!(py.get("homepage_url").is_none());
        assert_eq!(py["requires_dist"], json!(["lib>=1"]));
        let helm = view(
            "helm",
            json!({"chart":{"maintainers":[{"name":"C"}],"dependencies":[{"name":"db","version":"2","repository":"private"}]}}),
        );
        assert_eq!(helm["author"], "C");
        assert_eq!(helm["dependencies"], json!([{"name":"db","version":"2"}]));
        let gems = view(
            "rubygems",
            json!({"gemspec":{"licenses":["MIT","ISC"],"dependencies":[{"name":"rack","requirements":">= 1","dep_type":"development"}]}}),
        );
        assert_eq!(gems["license"], "MIT, ISC");
        assert_eq!(gems["dependencies"][0]["type"], "development");
        let cargo = view(
            "cargo",
            json!({"deps":[{"kind":"build","name":"cc","version_req":"1"},{"name":"serde","req":"^1"}]}),
        );
        assert_eq!(cargo["build_dependencies"]["cc"], "1");
        assert_eq!(cargo["dependencies"]["serde"], "^1");
        let nuget = view(
            "nuget",
            json!({"dependencyGroups":[{"targetFramework":"net9.0","dependencies":[{"id":"Lib","version":"[1,2)"}]}]}),
        );
        assert_eq!(nuget["dependencies"][0]["targetFramework"], "net9.0");
        assert_eq!(view("debian", json!({"maintainer":"D"}))["author"], "D");
        assert_eq!(
            view("composer", json!({"composer":{"require":{"php":"^8"}}}))["require"]["php"],
            "^8"
        );
        assert_eq!(
            view(
                "rpm",
                json!({"repodata":{"requires":[{"name":"lib","ver":"1","rel":"3","flags":"GE"}]}})
            )["dependencies"][0]["version"],
            "GE 1-3"
        );
    }
}
