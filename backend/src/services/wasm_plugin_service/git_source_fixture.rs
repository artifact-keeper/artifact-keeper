//! Test support: a plugin git source served over smart HTTP by a local mock.
//!
//! The advertisement is fixed and the pack is built by libgit2, so a test
//! drives the real `install_from_git` / `reload_plugin` through the guarded
//! transport while nothing leaves the host.
#![allow(dead_code)]

use super::*;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// File mode of a regular file in a git tree.
pub(super) const FILE: i32 = 0o100644;

/// The smallest valid component, tagged with a custom section so two modules
/// differ.
pub(super) fn module(tag: &[u8]) -> Vec<u8> {
    let mut bytes = b"\0asm\x0d\x00\x01\x00".to_vec();
    let mut section = vec![tag.len() as u8];
    section.extend_from_slice(tag);
    bytes.push(0x00);
    bytes.push(section.len() as u8);
    bytes.extend(section);
    bytes
}

/// A `plugin.toml` for plugin `name` serving format `key`.
pub(super) fn manifest(name: &str, version: &str, key: &str) -> Vec<u8> {
    format!(
        "[plugin]\nname = \"{name}\"\nversion = \"{version}\"\n\n\
         [format]\nkey = \"{key}\"\ndisplay_name = \"Git source test\"\nextensions = [\".gst\"]\n"
    )
    .into_bytes()
}

/// A plugin name (also a valid format key) no other test uses.
pub(super) fn unique_name() -> String {
    format!("gst-{}", &Uuid::new_v4().simple().to_string()[..12])
}

/// A bare source repository and every commit made in it.
pub(super) struct Source {
    repo: git2::Repository,
    commits: Vec<git2::Oid>,
    _dir: tempfile::TempDir,
}

impl Source {
    pub(super) fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = git2::Repository::init_bare(dir.path()).expect("init");
        Self {
            repo,
            commits: Vec::new(),
            _dir: dir,
        }
    }

    /// Commit a tree holding exactly `files` in its root.
    pub(super) fn commit(
        &mut self,
        parent: Option<git2::Oid>,
        files: &[(&str, Vec<u8>)],
    ) -> git2::Oid {
        let mut tree = self.repo.treebuilder(None).expect("treebuilder");
        for (name, content) in files {
            let blob = self.repo.blob(content).expect("blob");
            tree.insert(name, blob, FILE).expect("insert");
        }
        let tree = self
            .repo
            .find_tree(tree.write().expect("tree"))
            .expect("find tree");
        let sig = git2::Signature::now("t", "t@example.com").expect("signature");
        let parents: Vec<git2::Commit> = parent
            .map(|p| vec![self.repo.find_commit(p).expect("parent")])
            .unwrap_or_default();
        let parent_refs: Vec<&git2::Commit> = parents.iter().collect();
        let oid = self
            .repo
            .commit(None, &sig, &sig, "plugin", &tree, &parent_refs)
            .expect("commit");
        self.commits.push(oid);
        oid
    }

    /// Serve `refs` (HEAD is `refs/heads/main`, which must be among them) at
    /// `<server>/plugin.git`, replacing whatever was served before.
    pub(super) async fn serve(&self, server: &MockServer, refs: &[(&str, git2::Oid)]) {
        let (advertisement, pack) = self.wire(refs);
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/plugin.git/info/refs"))
            .and(query_param("service", "git-upload-pack"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        "content-type",
                        "application/x-git-upload-pack-advertisement",
                    )
                    .set_body_bytes(advertisement.into_bytes()),
            )
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path("/plugin.git/git-upload-pack"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/x-git-upload-pack-result")
                    .set_body_bytes(pack),
            )
            .mount(server)
            .await;
    }

    /// The upload-pack advertisement for `refs` and a pack of every commit.
    fn wire(&self, refs: &[(&str, git2::Oid)]) -> (String, Vec<u8>) {
        const HEAD: &str = "refs/heads/main";
        let head = refs
            .iter()
            .find(|(name, _)| *name == HEAD)
            .map(|(_, oid)| *oid)
            .expect("refs/heads/main is served");
        let mut advertisement = format!(
            "{}0000{}",
            pkt_line("# service=git-upload-pack\n"),
            pkt_line(&format!("{head} HEAD\0symref=HEAD:{HEAD}\n")),
        );
        let mut sorted = refs.to_vec();
        sorted.sort_by(|a, b| a.0.cmp(b.0));
        for (name, oid) in &sorted {
            advertisement.push_str(&pkt_line(&format!("{oid} {name}\n")));
        }
        advertisement.push_str("0000");
        let mut builder = self.repo.packbuilder().expect("packbuilder");
        for commit in &self.commits {
            builder.insert_commit(*commit).expect("insert commit");
        }
        let mut buf = git2::Buf::new();
        builder.write_buf(&mut buf).expect("write pack");
        let mut result = b"0008NAK\n".to_vec();
        result.extend_from_slice(&buf);
        (advertisement, result)
    }
}

fn pkt_line(payload: &str) -> String {
    format!("{:04x}{payload}", payload.len() + 4)
}

/// The URL [`Source::serve`] serves the repository at.
pub(super) fn url(server: &MockServer) -> String {
    format!("{}/plugin.git", server.uri())
}

/// A service on `pool` with its own registry and `PLUGINS_DIR`.
/// `trusted_key` turns `PLUGINS_REQUIRE_SIGNED` on.
pub(super) fn service(pool: &PgPool, dir: &Path, trusted_key: Option<String>) -> WasmPluginService {
    WasmPluginService::new(
        pool.clone(),
        Arc::new(PluginRegistry::new().expect("registry")),
        dir.to_path_buf(),
        trusted_key.is_some(),
        trusted_key,
    )
}

/// The module stored for plugin `id`.
pub(super) async fn stored_module(pool: &PgPool, id: Uuid) -> Vec<u8> {
    sqlx::query_scalar("SELECT wasm FROM plugin_modules WHERE plugin_id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("stored module")
}
