//! Inclusion evidence for one hosted artifact revision (#7641).
//!
//! A node index is local to one submission. Never connect two inventories by
//! name, even within an artifact. Edges point to parents so an explanation
//! walks only ancestors of exact matches, keeping alternative paths distinct.

use std::collections::{BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::error::{AppError, Result};
use crate::services::{environment_lock, environment_sbom};

const MAX_NODES: usize = 10_000;
const MAX_EDGES: usize = 32_000;
const MAX_DEPTH: usize = 32;
const MAX_PATHS: usize = 16;
const MAX_STEPS: usize = 4096;
const MAX_GRAPH_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Source {
    DeclaredCyclonedx,
    ObservedCyclonedx,
    NpmLock,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Self::DeclaredCyclonedx => "declared_cyclonedx",
            Self::ObservedCyclonedx => "observed_cyclonedx",
            Self::NpmLock => "npm_lock",
        }
    }
}

fn invalid(message: &str) -> AppError {
    AppError::Validation(message.into())
}

pub(crate) fn identity(name: &str, version: &str) -> Result<String> {
    if name.trim().is_empty()
        || version.trim().is_empty()
        || name.len() > 500
        || version.len() > 200
        || name.contains('\0')
        || version.contains('\0')
    {
        return Err(invalid(
            "Expected a component name (1–500 bytes) and version (1–200 bytes)",
        ));
    }
    // Length prefix makes separator characters in names and versions safe.
    Ok(format!("{}:{name}{version}", name.len()))
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
pub(crate) struct Component {
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct Node {
    component: Component,
    // None is an explicitly identified project root, never an inferred
    // "node with no incoming edges". The artifact itself is not a match.
    parents: Vec<(Option<usize>, String)>,
}

#[derive(Default, Deserialize, Serialize)]
pub(crate) struct Graph {
    nodes: Vec<Node>,
    partial: bool,
    missing_edges: bool,
    edges: usize,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct Step {
    /// Index in this evidence document. Distinct copies may share a purl.
    node: usize,
    relationship: String,
    component: Component,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct Explanation {
    matches: Vec<Component>,
    /// From the artifact (implicit) to the exact component. A single
    /// step denotes direct inclusion. A flat inventory has no paths.
    paths: Vec<Vec<Step>>,
    partial: bool,
    missing_edges: bool,
    cycle: bool,
    truncated: bool,
}

impl Explanation {
    pub fn flat(component: Component) -> Self {
        Self {
            matches: vec![component],
            paths: vec![],
            partial: true,
            missing_edges: true,
            cycle: false,
            truncated: false,
        }
    }
}

impl Graph {
    fn add(&mut self, component: Component) -> Result<usize> {
        if self.nodes.len() >= MAX_NODES {
            return Err(invalid("Inventory exceeds 10,000 nodes"));
        }
        let version = component.version.as_deref().unwrap_or("?");
        identity(&component.name, version)?;
        if component
            .purl
            .as_ref()
            .is_some_and(|p| p.len() > 2048 || p.contains('\0'))
        {
            return Err(invalid("Invalid or oversized package URL"));
        }

        let id = self.nodes.len();
        self.nodes.push(Node {
            component,
            parents: vec![],
        });
        Ok(id)
    }

    fn link(&mut self, parent: Option<usize>, child: usize, relation: &str) -> Result<()> {
        self.edges += 1;
        if self.edges > MAX_EDGES {
            return Err(invalid("Inventory exceeds 32,000 edges"));
        }
        self.nodes[child].parents.push((parent, relation.into()));
        Ok(())
    }

    pub fn parse(source: Source, bytes: &[u8], digest: &str) -> Result<(Self, Vec<String>)> {
        let mut graph = match source {
            Source::NpmLock => Self::npm(bytes)?,
            _ => Self::cyclonedx(bytes, matches!(source, Source::ObservedCyclonedx), digest)?,
        };
        let mut keys = BTreeSet::new();
        for node in &mut graph.nodes {
            node.parents.sort_unstable();
            node.parents.dedup();
            graph.missing_edges |= node.parents.is_empty();
            if let Some(version) = &node.component.version {
                keys.insert(identity(&node.component.name, version)?);
            }
        }
        if keys.is_empty() {
            return Err(invalid("No versioned components to index"));
        }
        if serde_json::to_vec(&graph)
            .map_err(|_| invalid("Invalid graph"))?
            .len()
            > MAX_GRAPH_BYTES
        {
            return Err(invalid("Normalized inventory exceeds 4 MiB"));
        }
        Ok((graph, keys.into_iter().collect()))
    }

    fn npm(bytes: &[u8]) -> Result<Self> {
        let env = environment_lock::parse_named_lockfile("package-lock.json", bytes)?;
        let mut graph = Self {
            partial: !env.unresolved.is_empty(),
            missing_edges: !env.unresolved.is_empty(),
            ..Self::default()
        };
        // npm is single-scope. Use the lock parser's actual node keys and
        // nearest-ancestor resolution, including nested and hoisted copies.
        let mut ids = HashMap::new();
        for package in &env.packages {
            let id = if package.is_root {
                None
            } else {
                graph.partial |= package.version.is_none();
                Some(graph.add(Component {
                    name: package.name.clone(),
                    version: package.version.clone(),
                    purl: environment_sbom::package_purl(package, &package.scope),
                })?)
            };
            ids.insert(&package.key, id);
        }
        for edge in &env.edges {
            match (ids.get(&edge.from), ids.get(&edge.to)) {
                (Some(parent), Some(Some(child))) => {
                    graph.link(*parent, *child, edge.kind.as_str())?
                }
                _ => graph.missing_edges = true,
            }
        }
        Ok(graph)
    }

    fn cyclonedx(bytes: &[u8], observed: bool, digest: &str) -> Result<Self> {
        let bom: Bom = serde_json::from_slice(bytes)
            .map_err(|_| invalid("Expected a CycloneDX JSON inventory"))?;
        if bom.bom_format != "CycloneDX" {
            return Err(invalid("Unsupported inventory format. Expected CycloneDX"));
        }
        let partial = bom
            .metadata
            .properties
            .iter()
            .any(|p| p.name == "artifact-keeper:scan-completeness" && p.value != "complete")
            || bom.compositions.iter().any(|c| c.aggregate != "complete");
        let mut graph = Self {
            partial,
            ..Self::default()
        };
        let mut ids = HashMap::new();
        let mut pending = Vec::new();
        if let Some(root) = bom.metadata.component {
            if root.hashes.iter().any(|hash| {
                hash.alg.eq_ignore_ascii_case("SHA-256")
                    && !hash.content.eq_ignore_ascii_case(digest)
            }) {
                return Err(invalid(
                    "CycloneDX subject SHA-256 disagrees with the selected artifact",
                ));
            }
            if let Some(reference) = root.reference {
                if reference.trim().is_empty() {
                    return Err(invalid("Missing CycloneDX root bom-ref"));
                }
                ids.insert(reference, None);
            }
            pending.extend(root.components.into_iter().map(|c| (c, Some(None))));
        }
        // Top-level components are inventory, not direct dependencies.
        pending.extend(bom.components.into_iter().map(|c| (c, None)));
        let mut layers = HashMap::new();
        while let Some((component, nested)) = pending.pop() {
            graph.partial |= component.version.is_none();
            let child = graph.add(Component {
                name: component.name,
                version: component.version,
                purl: component.purl,
            })?;
            if let Some(reference) = component.reference {
                if reference.trim().is_empty() || ids.insert(reference, Some(child)).is_some() {
                    return Err(invalid("Ambiguous CycloneDX bom-ref"));
                }
            }
            if let Some(parent) = nested {
                graph.link(parent, child, "contains")?;
            }
            pending.extend(
                component
                    .components
                    .into_iter()
                    .map(|c| (c, Some(Some(child)))),
            );
            if observed {
                for property in component.properties.into_iter().filter(|p| {
                    matches!(
                        p.name.as_str(),
                        "artifact-keeper:layer-digest" | "aquasecurity:trivy:LayerDigest"
                    )
                }) {
                    let Some(hex) = property
                        .value
                        .strip_prefix("sha256:")
                        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                    else {
                        graph.missing_edges = true;
                        continue;
                    };
                    let digest = hex.to_ascii_lowercase();
                    let layer = if let Some(&id) = layers.get(&digest) {
                        id
                    } else {
                        let id = graph.add(Component {
                            name: format!("sha256:{digest}"),
                            version: None,
                            purl: None,
                        })?;
                        graph.link(None, id, "image_layer")?;
                        layers.insert(digest, id);
                        id
                    };
                    graph.link(Some(layer), child, "contains")?;
                }
            }
        }
        for dependency in bom.dependencies {
            for target in dependency.depends_on {
                match (ids.get(&dependency.reference), ids.get(&target)) {
                    (Some(parent), Some(Some(child))) => {
                        graph.link(*parent, *child, "depends_on")?
                    }
                    _ => graph.missing_edges = true,
                }
            }
        }
        Ok(graph)
    }

    pub fn explain(&self, name: &str, version: &str) -> Explanation {
        let mut result = Explanation {
            matches: vec![],
            paths: vec![],
            partial: self.partial,
            missing_edges: self.missing_edges,
            cycle: false,
            truncated: false,
        };
        let mut steps = 0;
        for (id, node) in self.nodes.iter().enumerate() {
            if node.component.name == name && node.component.version.as_deref() == Some(version) {
                if result.matches.len() >= MAX_PATHS {
                    result.truncated = true;
                    break;
                }
                result.matches.push(node.component.clone());
                self.walk(id, &mut Vec::new(), &mut steps, &mut result);
            }
        }
        result
    }

    // Only copy labels on emitting a proven path. Charge each edge, including
    // dead ends and cycles, against one budget shared by all matching copies.
    fn walk<'a>(
        &'a self,
        id: usize,
        path: &mut Vec<(usize, &'a str)>,
        steps: &mut usize,
        out: &mut Explanation,
    ) {
        if path.iter().any(|(seen, _)| *seen == id) {
            out.cycle = true;
            return;
        }
        if path.len() == MAX_DEPTH {
            out.truncated = true;
            return;
        }
        for (parent, relation) in &self.nodes[id].parents {
            if *steps >= MAX_STEPS || out.paths.len() >= MAX_PATHS {
                out.truncated = true;
                return;
            }
            *steps += 1;
            path.push((id, relation));
            if let Some(parent) = parent {
                self.walk(*parent, path, steps, out);
            } else {
                out.paths.push(
                    path.iter()
                        .rev()
                        .map(|&(node, relationship)| Step {
                            node,
                            relationship: relationship.into(),
                            component: self.nodes[node].component.clone(),
                        })
                        .collect(),
                );
            }
            path.pop();
        }
    }
}

// Read only graph fields. Never expose source file paths, URLs, credentials,
// unrelated properties or raw scanner output in the explanation.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Bom {
    bom_format: String,
    #[serde(default)]
    metadata: Metadata,
    #[serde(default)]
    components: Vec<BomComponent>,
    #[serde(default)]
    dependencies: Vec<Dependency>,
    #[serde(default)]
    compositions: Vec<Composition>,
}

#[derive(Default, Deserialize)]
struct Metadata {
    component: Option<BomComponent>,
    #[serde(default)]
    properties: Vec<Property>,
}

#[derive(Deserialize)]
struct BomComponent {
    #[serde(rename = "bom-ref")]
    reference: Option<String>,
    name: String,
    version: Option<String>,
    purl: Option<String>,
    #[serde(default)]
    hashes: Vec<BomHash>,
    #[serde(default)]
    components: Vec<BomComponent>,
    #[serde(default)]
    properties: Vec<Property>,
}

#[derive(Deserialize)]
struct BomHash {
    alg: String,
    content: String,
}

#[derive(Deserialize)]
struct Property {
    name: String,
    value: String,
}

#[derive(Deserialize)]
struct Composition {
    aggregate: String,
}

#[derive(Deserialize)]
struct Dependency {
    #[serde(rename = "ref")]
    reference: String,
    #[serde(rename = "dependsOn", default)]
    depends_on: Vec<String>,
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn parse(source: Source, value: &Value) -> Graph {
        let (graph, _) =
            Graph::parse(source, &serde_json::to_vec(value).unwrap(), &"a".repeat(64)).unwrap();
        serde_json::from_slice(&serde_json::to_vec(&graph).unwrap()).unwrap()
    }

    #[test]
    fn npm_resolves_nested_pin_and_shared_hoisted_copy() {
        let graph = parse(
            Source::NpmLock,
            &json!({
                "name": "widget", "lockfileVersion": 3,
                "packages": {
                    "": {"name":"widget","dependencies":{"a":"1","b":"1","c":"1","lib":"1"}},
                    "node_modules/a":{"version":"1","dependencies":{"lib":"2"}},
                    "node_modules/a/node_modules/lib":{"version":"2"},
                    "node_modules/b":{"version":"1","dependencies":{"lib":"1"}},
                    "node_modules/c":{"version":"1","dependencies":{"lib":"1"}},
                    "node_modules/lib":{"version":"1"}
                }
            }),
        );
        let a = graph.explain("lib", "2");
        assert_eq!(a.paths.len(), 1);
        assert_eq!(a.paths[0][0].component.name, "a");
        assert_eq!(a.paths[0][1].component.version.as_deref(), Some("2"));
        let shared = graph.explain("lib", "1");
        assert_eq!(shared.paths.len(), 3);
        assert_eq!(
            shared
                .paths
                .iter()
                .map(|p| p[0].component.name.as_str())
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["b", "c", "lib"])
        );
        assert!(shared.paths.iter().any(|path| path.len() == 1));
        assert!(!shared.truncated && !shared.cycle && !shared.missing_edges);
        assert!(graph.explain("lib", "3").matches.is_empty());
    }

    #[test]
    fn embedded_component_and_layer_are_independent_evidence() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let bom = json!({
            "bomFormat":"CycloneDX",
            "metadata":{"component":{"name":"image","bom-ref":"root"}},
            "components":[{"name":"app","version":"4","bom-ref":"app","components":[
                {"name":"lib","version":"1","purl":"pkg:npm/lib@1","properties":[
                    {"name":"artifact-keeper:layer-digest","value":digest},
                    {"name":"other","value":"secret"}
                ]}
            ]}],
            "dependencies":[{"ref":"root","dependsOn":["app"]}]
        });
        let result = parse(Source::ObservedCyclonedx, &bom).explain("lib", "1");
        assert_eq!(result.paths.len(), 2);
        assert!(!result.partial && !result.missing_edges);
        assert!(result
            .paths
            .iter()
            .any(|p| p[0].relationship == "image_layer" && p[0].component.name == digest));
        assert!(result
            .paths
            .iter()
            .any(|p| p[0].component.name == "app" && p[1].relationship == "contains"));
        assert!(!serde_json::to_string(&result).unwrap().contains("secret"));
        assert_eq!(
            parse(Source::DeclaredCyclonedx, &bom)
                .explain("lib", "1")
                .paths
                .len(),
            1
        );
    }

    #[test]
    fn cycle_and_incomplete_edges_do_not_invent_roots() {
        let graph = parse(
            Source::ObservedCyclonedx,
            &json!({
                "bomFormat":"CycloneDX",
                "compositions":[{"aggregate":"incomplete"}],
                "components":[{"name":"a","version":"1","bom-ref":"a"},
                    {"name":"b","version":"1","bom-ref":"b"},
                    {"name":"flat","version":"1"}],
                "dependencies":[{"ref":"a","dependsOn":["b","missing"]},{"ref":"b","dependsOn":["a"]}]
            }),
        );
        let result = graph.explain("b", "1");
        assert!(result.cycle && result.partial && result.missing_edges);
        assert!(result.paths.is_empty() && !result.truncated);
        let flat = graph.explain("flat", "1");
        assert!(!flat.cycle && flat.missing_edges);
        assert_eq!(flat.matches.len(), 1);
        assert!(flat.paths.is_empty());
    }

    #[test]
    fn refuses_unsupported_inputs_conflicting_subjects_and_ambiguous_refs() {
        for value in [
            json!({"bomFormat":"unknown"}),
            json!({"bomFormat":"CycloneDX","components":[{"name":"lib"}]}),
            json!({"bomFormat":"CycloneDX","metadata":{"component":{"name":"image",
                "hashes":[{"alg":"SHA-256","content":"wrong"}]}},"components":[{"name":"lib","version":"1"}]}),
            json!({"bomFormat":"CycloneDX","components":[
                {"name":"a","version":"1","bom-ref":"x"},{"name":"b","version":"1","bom-ref":"x"}]}),
        ] {
            assert!(Graph::parse(
                Source::DeclaredCyclonedx,
                &serde_json::to_vec(&value).unwrap(),
                ""
            )
            .is_err());
        }
        assert!(identity(" ", "1").is_err());
        assert_ne!(identity("a", "bc").unwrap(), identity("ab", "c").unwrap());
    }

    #[test]
    fn bounded_on_many_paths_deep_graphs_and_exponential_dead_ends() {
        let mut graph = Graph::default();
        for n in 0..=MAX_DEPTH {
            graph
                .add(Component {
                    name: n.to_string(),
                    version: Some("1".into()),
                    purl: None,
                })
                .unwrap();
            graph.link(n.checked_sub(1), n, "depends_on").unwrap();
        }
        let deep = graph.explain(&MAX_DEPTH.to_string(), "1");
        assert!(deep.paths.is_empty() && deep.truncated);
        assert!(!graph.explain(&(MAX_DEPTH - 1).to_string(), "1").truncated);
        // Fibonacci DAG. First with a root, then with no reachable root.
        for n in 2..MAX_DEPTH {
            graph.link(Some(n - 2), n, "depends_on").unwrap();
        }
        let many = graph.explain("30", "1");
        assert!(many.truncated);
        assert_eq!(many.paths.len(), MAX_PATHS);
        graph.nodes[0].parents.clear();
        let none = graph.explain("30", "1");
        assert!(none.truncated && none.paths.is_empty());
    }
}
