//! Central proxy-cache correctness classifier (Core Invariant ④, #1611).
//!
//! Cache freshness is a **per-path-pattern property**. Every proxied path is
//! either:
//!
//! * **Immutable** — content-addressed or version-pinned. Once cached it never
//!   changes upstream (a versioned Maven jar, an OCI blob-by-digest, a PyPI
//!   wheel, an npm tarball, a Cargo `.crate`). Immutable entries cache forever
//!   and MUST NEVER contact upstream on a hit.
//! * **Mutable** — an index or pointer that upstream rewrites in place
//!   (`maven-metadata.xml`, the PyPI simple index, an npm packument, an OCI
//!   tag→manifest, the Cargo sparse index). Mutable entries get a short TTL and
//!   conditional revalidation (ETag / `If-None-Match`, `Last-Modified` /
//!   `If-Modified-Since`).
//!
//! ## Why a single central classifier
//!
//! The alternative — a `classify()` method on every format handler — scatters
//! the rules across ~30 handlers and makes the invariant impossible to test as
//! a unit or audit as a whole. One pure module keeps the rules cohesive,
//! table-testable, and free of handler duplication (which also keeps the jscpd
//! gate happy).
//!
//! ## The safe default
//!
//! An UNKNOWN path classifies as [`Mutability::Mutable`] with a conservative
//! TTL. This is the safe direction: misclassifying a *mutable* path as
//! *immutable* serves stale content forever (a silent correctness bug), whereas
//! misclassifying an *immutable* path as *mutable* only costs a cheap
//! conditional revalidation. When in doubt, revalidate.

use chrono::{DateTime, Utc};

use crate::models::repository::RepositoryFormat;

/// Conservative TTL for mutable / unknown paths (5 minutes). Short enough that a
/// stale index is corrected quickly, long enough to coalesce bursts of index
/// reads behind one revalidation.
pub const MUTABLE_DEFAULT_TTL_SECS: i64 = 300;

/// TTL applied to a negative-cached upstream 404 (45 seconds). Long enough to
/// shield upstream from a hot-loop of misses on a not-yet-published artifact,
/// short enough that a freshly published artifact appears promptly.
pub const NEGATIVE_CACHE_TTL_SECS: i64 = 45;

/// Grace window during which a *stale* mutable entry is served when upstream is
/// unreachable (5xx / timeout) — RFC 5861 `stale-if-error` semantics. One hour
/// keeps clients working through a transient upstream outage rather than
/// returning a hard error for a body we already hold.
pub const STALE_IF_ERROR_GRACE_SECS: i64 = 3600;

/// Upper bound for a configurable `stale-if-error` grace window (#4581):
/// 30 days. The instance default is [`STALE_IF_ERROR_GRACE_SECS`]; a
/// repository may override it down to `0` (which disables serving stale
/// bodies entirely — an unreachable upstream then surfaces as a hard error).
/// The ceiling bounds `now + grace` well inside chrono's representable range
/// and keeps a fat-fingered override from pinning content forever.
pub const STALE_IF_ERROR_GRACE_MAX_SECS: i64 = 2_592_000;

/// The longest cache lifetime anything in the proxy cache is ever stamped with
/// (~10 years). It is the "effectively forever" TTL written for
/// [`Mutability::Immutable`] paths, and also the ceiling of a repository's
/// `cache_ttl_secs` override (#2667): an operator who wants a remote's mutable
/// paths to stop revalidating sets the override to this value, which gives them
/// the same lifetime an immutable artifact gets. Bounding every TTL here also
/// keeps `now + ttl` far away from chrono's representable range.
pub const MAX_CACHE_TTL_SECS: i64 = 315_360_000;

/// Whether a proxied path's content can change upstream after it is first
/// cached. See the module docs for the immutable-vs-mutable contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mutability {
    /// Content-addressed / version-pinned. Cache forever; never revalidate.
    Immutable,
    /// Index / pointer. Cache for `default_ttl_secs`, then revalidate.
    Mutable {
        /// Seconds the cached body is served without contacting upstream.
        default_ttl_secs: i64,
    },
}

impl Mutability {
    /// Convenience constructor for the conservative mutable default.
    pub const fn mutable_default() -> Self {
        Mutability::Mutable {
            default_ttl_secs: MUTABLE_DEFAULT_TTL_SECS,
        }
    }

    /// `true` for [`Mutability::Immutable`].
    pub const fn is_immutable(self) -> bool {
        matches!(self, Mutability::Immutable)
    }

    /// The TTL to stamp on a fresh cache write for this path. Immutable paths
    /// get a sentinel "effectively forever" TTL so the existing
    /// `expires_at`-based machinery keeps working unchanged, while
    /// [`evaluate`] short-circuits immutable entries before the expiry ever
    /// matters.
    pub const fn write_ttl_secs(self) -> i64 {
        match self {
            // ~10 years. Immutable hits are short-circuited by `evaluate`, so
            // this is only a backstop for any code path that reads `expires_at`
            // directly; it must be large enough never to expire in practice.
            Mutability::Immutable => MAX_CACHE_TTL_SECS,
            Mutability::Mutable { default_ttl_secs } => default_ttl_secs,
        }
    }

    /// Apply a repository's `cache_ttl_secs` override to this classification.
    ///
    /// The precedence rule (#3706, kept by #3658 and #3832): **an operator
    /// override replaces the classifier's default for every mutable path** —
    /// the conservative 5-minute default and the longer GitHub-release defaults
    /// alike, in both directions — and **never touches an immutable path**,
    /// which keeps caching forever whatever the override says. With no
    /// override the classifier default stands.
    ///
    /// The override is bounded to `±MAX_CACHE_TTL_SECS`: the API never stores
    /// more than the maximum, but `repository_config` is free text, and an
    /// unbounded value would overflow `chrono` when stamped as `now + ttl`. A
    /// non-positive value is passed through unchanged (it means "expire
    /// immediately").
    pub fn with_ttl_override(self, override_secs: Option<i64>) -> Self {
        match (self, override_secs) {
            (Mutability::Mutable { .. }, Some(secs)) => Mutability::Mutable {
                default_ttl_secs: secs.clamp(-MAX_CACHE_TTL_SECS, MAX_CACHE_TTL_SECS),
            },
            (other, _) => other,
        }
    }
}

/// The instant a cached entry stops being fresh, under the policy in force
/// *now* rather than the one in force when it was written (#3832).
///
/// The sidecar records an absolute `stamped_expires_at` computed at write (or
/// 304-revalidation) time from the TTL that applied then. When an operator
/// later *lowers* a repository's TTL, trusting that stamp keeps every mutable
/// entry written under the old value fresh until its original expiry — up to
/// the old TTL later. So for a mutable path the effective expiry is
/// `min(stamped_expires_at, cached_at + current_ttl)`: lowering the TTL takes
/// effect immediately, measured from when the entry was cached or last
/// confirmed current, while raising it applies from the entry's next
/// revalidation (the stamp still caps it).
///
/// Immutable entries keep their stamp: whether a path is immutable is the
/// classifier's decision at read time, never inferred from the stamped value.
///
/// Every freshness gate in the proxy goes through this one function, so the
/// buffered, streaming, presign and metadata-only paths cannot disagree about
/// when an entry expired.
pub fn effective_expires_at(
    mutability: Mutability,
    cached_at: DateTime<Utc>,
    stamped_expires_at: DateTime<Utc>,
) -> DateTime<Utc> {
    match mutability {
        Mutability::Immutable => stamped_expires_at,
        Mutability::Mutable { default_ttl_secs } => chrono::Duration::try_seconds(default_ttl_secs)
            .and_then(|ttl| cached_at.checked_add_signed(ttl))
            .map_or(stamped_expires_at, |policy| policy.min(stamped_expires_at)),
    }
}

/// A single cache entry as seen by the pure freshness evaluator. Mirrors the
/// load-bearing fields of the on-disk `CacheMetadata` sidecar without coupling
/// the classifier to storage types, so [`evaluate`] stays a pure function that
/// is trivial to table-test.
#[derive(Debug, Clone, Copy)]
pub struct CacheEntry {
    /// Classification of the path this entry caches.
    pub mutability: Mutability,
    /// When a mutable entry stops being served without revalidation.
    pub expires_at: DateTime<Utc>,
    /// Set when a prior upstream fetch returned 404 and was negative-cached;
    /// the entry holds no body and is a [`Freshness::NegativeHit`] until this
    /// instant passes.
    pub negative_cached_until: Option<DateTime<Utc>>,
}

/// The outcome of evaluating a cache entry against the current time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// Serve the cached body directly; no upstream contact.
    Fresh,
    /// A mutable entry is past its TTL: serve only after a successful
    /// conditional revalidation (304 → extend, 200 → refill).
    Stale,
    /// A negative-cache 404 entry is still within its short TTL: respond 404
    /// without contacting upstream.
    NegativeHit,
    /// No usable entry: fetch from upstream.
    Miss,
}

/// Pure freshness decision (#1611 §2.5). No I/O, no clock reads beyond the
/// caller-supplied `now`, so it is exhaustively table-testable.
///
/// Decision order (first match wins):
/// 1. `entry == None` → [`Freshness::Miss`].
/// 2. Negative-cache window active → [`Freshness::NegativeHit`].
/// 3. Immutable → [`Freshness::Fresh`] (never expires, never revalidates).
/// 4. Mutable and `now < expires_at` → [`Freshness::Fresh`].
/// 5. Otherwise (mutable past TTL) → [`Freshness::Stale`].
pub fn evaluate(entry: Option<&CacheEntry>, now: DateTime<Utc>) -> Freshness {
    let Some(entry) = entry else {
        return Freshness::Miss;
    };

    if let Some(until) = entry.negative_cached_until {
        if now < until {
            return Freshness::NegativeHit;
        }
        // Negative window elapsed: nothing positive to serve → Miss.
        return Freshness::Miss;
    }

    match entry.mutability {
        Mutability::Immutable => Freshness::Fresh,
        Mutability::Mutable { .. } => {
            if now < entry.expires_at {
                Freshness::Fresh
            } else {
                Freshness::Stale
            }
        }
    }
}

/// Classify a proxied `path` for a repository `format` into its [`Mutability`]
/// (#1611 §2.1).
///
/// `path` is the artifact path *relative to the repository root* (no leading
/// slash required; both forms are accepted). The rules are purely structural —
/// they inspect the path shape, never the network — so they are cheap and
/// deterministic.
pub fn classify(format: &RepositoryFormat, path: &str) -> Mutability {
    let path = path.trim_start_matches('/');
    let lower = path.to_ascii_lowercase();

    match format {
        // -- Maven / Gradle / sbt -------------------------------------------
        // maven-metadata.xml (and its checksums) is the only mutable file in a
        // Maven layout; SNAPSHOT directories are republished in place. Every
        // versioned artifact (jar/pom/war/aar/...) is immutable.
        RepositoryFormat::Maven | RepositoryFormat::Gradle | RepositoryFormat::Sbt => {
            classify_maven(&lower)
        }

        // -- PyPI family ----------------------------------------------------
        // The simple index (`simple/`, `simple/<pkg>/`) is mutable; the wheels
        // and sdists it points at are immutable.
        RepositoryFormat::Pypi | RepositoryFormat::Poetry | RepositoryFormat::Jupyter => {
            classify_pypi(&lower, speaks_pep658(format))
        }

        // -- conda ----------------------------------------------------------
        // Packages and CEP-16 shards (content-addressed) are immutable;
        // repodata and the shard index are rewritten in place.
        RepositoryFormat::Conda => classify_conda(&lower),

        // -- npm family -----------------------------------------------------
        // The packument (the metadata JSON at `<pkg>` / `@scope/<pkg>`) is
        // mutable; tarballs under `-/` are immutable.
        RepositoryFormat::Npm
        | RepositoryFormat::Yarn
        | RepositoryFormat::Pnpm
        | RepositoryFormat::Bower => classify_npm(&lower),

        // -- OCI family -----------------------------------------------------
        // Blobs and digest-pinned manifests are immutable; tag manifests and
        // the tag list are mutable.
        RepositoryFormat::Docker
        | RepositoryFormat::Podman
        | RepositoryFormat::Buildx
        | RepositoryFormat::Oras
        | RepositoryFormat::WasmOci
        | RepositoryFormat::HelmOci => classify_oci(&lower),

        // -- Cargo ----------------------------------------------------------
        // The sparse/registry index is mutable; the `.crate` downloads are
        // immutable.
        RepositoryFormat::Cargo => classify_cargo(&lower),

        // -- Debian / APT ---------------------------------------------------
        // by-hash indices are content-addressed (hash in URL). pool/ packages
        // are version-pinned per the Debian Repository Format spec ("A
        // repository must not include different packages (different content)
        // with the same package name, version, and architecture"). dists/
        // index files (Release, Packages, Sources, Translation, Contents) are
        // rewritten in place by upstream.
        RepositoryFormat::Debian => classify_debian(&lower),

        // -- RPM / YUM ------------------------------------------------------
        // repomd.xml(+.asc) is the single mutable entry point; every other
        // repodata file is content-addressed (checksum-prefixed filename) and
        // packages are version-pinned — both immutable.
        RepositoryFormat::Rpm => classify_rpm(&lower),

        // -- NuGet family ---------------------------------------------------
        // nuget.org never accepts a second push of an id + version, even
        // after a delete, so the files of one version (the flat-container `.nupkg`
        // and `.nuspec`, the V2 package download) are immutable. The service
        // index, version lists, registrations, search and OData queries
        // change with every publish.
        RepositoryFormat::Nuget | RepositoryFormat::Chocolatey | RepositoryFormat::Powershell => {
            classify_nuget(&lower)
        }

        // The VS Code gateway owns this version- and target-platform-qualified
        // cache layout. It is the only Vscode cache path safe to retain
        // forever; hosted and future metadata paths stay mutable by default.
        RepositoryFormat::Vscode => classify_vscode_gallery_asset(&lower),

        // Go module proxy protocol: a canonical version under `@v/` names a
        // `.info`/`.mod`/`.zip` the checksum database pins forever, while
        // `@v/list`, `@latest` and a non-canonical query (`@v/master.info`)
        // resolve afresh on every request.
        RepositoryFormat::Go => classify_go(&lower),

        // GitHub release files can be replaced under the same tag and name.
        // Only the explicit mirror formats get a long, finite cache lifetime.
        RepositoryFormat::Github | RepositoryFormat::Mise | RepositoryFormat::Aqua => {
            classify_github_release(path)
        }

        // Bazel module registry (#2858): `bazel_registry.json` and
        // `modules/<name>/metadata.json` gain versions over time, while every
        // file under `modules/<name>/<version>/` belongs to a published
        // version, which the BCR never changes (Bazel lockfiles pin their
        // hashes).
        RepositoryFormat::Bazel => classify_bazel(&lower),

        // MCP registry API (#5253): a Remote MCP registry's sync reads the
        // upstream listing and per-server version lists, which change with
        // every publish and status flip, so they always revalidate. One exact
        // version document is stable but not immutable (an upstream
        // administrator may edit it; the sync detects that as content drift),
        // so it gets a longer, finite lifetime.
        RepositoryFormat::Mcp => classify_mcp(&lower),

        // Terraform Remote (#7310): a registry module version never changes,
        // so the archive a Remote caches for it under
        // `v1/modules/<ns>/<name>/<provider>/<version>/archive` is kept
        // forever, which is what lets `terraform init` run through an
        // upstream outage. Everything else revalidates.
        RepositoryFormat::Terraform => classify_terraform(&lower),

        // Agent Plugins Remote (#5289): an archive is cached under
        // `{name}/{version}/{sha256}/{name}-{version}.zip`, the digest the
        // upstream index lists, so it is content-addressed. The marketplace
        // documents and `{name}/index.json` gain versions over time.
        RepositoryFormat::AgentPlugins => classify_agent_plugins(&lower),

        // Hugging Face Hub (#5283): a file addressed by a 40-hex commit sha
        // (`{id}/resolve/<sha>/...`, the shape `snapshot_download` fetches
        // every file with) can never change; branch, tag and `refs/pr/N`
        // paths and model info are pointers the Hub moves. A listing or model
        // info at a sha is revalidated too (#6652): a hosted Artifact Keeper
        // upstream keeps its synthetic sha when a file is added, so a listing
        // cached forever would hide the file from `snapshot_download`.
        RepositoryFormat::Huggingface => match classify_huggingface(&lower) {
            HfPath::CommitPinned => Mutability::Immutable,
            HfPath::Pointer | HfPath::Unknown => Mutability::mutable_default(),
        },

        // Everything else: conservative default. Revalidate rather than risk
        // serving a stale index forever.
        _ => Mutability::mutable_default(),
    }
}

/// [`classify`] for a path in a repository's own stored layout (#5626).
///
/// [`classify`] keys on the upstream URL shapes the proxy cache stores under.
/// The hosted npm and cargo publish routes store a release under
/// `<name>/<version>/<file>` instead (npm `<pkg>/<ver>/<pkg>-<ver>.tgz`,
/// scoped `@scope/<pkg>/<ver>/<pkg>-<ver>.tgz`; cargo
/// `<crate>/<ver>/<crate>-<ver>.crate`), which carries neither npm's `/-/`
/// segment nor cargo's `crates/` one, so [`classify`] alone calls a hosted
/// release mutable. This also recognises those stored shapes as immutable.
pub fn classify_stored(format: &RepositoryFormat, path: &str) -> Mutability {
    let classified = classify(format, path);
    if classified.is_immutable() {
        return classified;
    }
    let stored_release = match format {
        RepositoryFormat::Npm
        | RepositoryFormat::Yarn
        | RepositoryFormat::Pnpm
        | RepositoryFormat::Bower => crate::formats::npm::tarball_url_path_from_stored(path)
            .is_some_and(|url| classify(format, &url).is_immutable()),
        RepositoryFormat::Cargo => is_stored_cargo_crate(&path.to_ascii_lowercase()),
        RepositoryFormat::Go => go_download_path_from_stored(path)
            .is_some_and(|url| classify(format, &url).is_immutable()),
        _ => false,
    };
    if stored_release {
        Mutability::Immutable
    } else {
        classified
    }
}

/// The `@v/` download path of a hosted Go module file, which the upload
/// route stores as `<module>/<ver>/<ver>.zip` and `<module>/<ver>/go.mod`
fn go_download_path_from_stored(path: &str) -> Option<String> {
    let (module_version, file) = path.trim_start_matches('/').rsplit_once('/')?;
    let (module, version) = module_version.rsplit_once('/')?;
    if file == format!("{version}.zip") {
        Some(format!("{module}/@v/{version}.zip"))
    } else if file == "go.mod" {
        Some(format!("{module}/@v/{version}.mod"))
    } else {
        None
    }
}

/// Whether a (lower-cased) path is a hosted cargo release as the cargo
/// publish route stores it: `<crate>/<ver>/<crate>-<ver>.crate`.
fn is_stored_cargo_crate(lower: &str) -> bool {
    let parts: Vec<&str> = lower.trim_start_matches('/').split('/').collect();
    let [name, version, file] = parts[..] else {
        return false;
    };
    !name.is_empty() && !version.is_empty() && file == format!("{name}-{version}.crate")
}

/// Whether `path` is a *known* mutable index / pointer file for `format` — i.e.
/// a file the format genuinely rewrites in place (a `maven-metadata.xml`, an npm
/// packument, the PyPI simple index, an OCI tag manifest, the Cargo sparse
/// index). This is distinct from the *unknown / conservative* mutable default
/// that [`classify`] returns for paths it does not recognise.
///
/// The release-immutability guard uses this to tell "a genuinely mutable index
/// the format legitimately republishes in place" (allow re-upload of different
/// bytes) apart from "an unrecognised path in a default-format repo such as
/// `Generic`/`Nuget`" (a stored artifact coordinate that must be
/// protected against a delete + re-upload content swap). Conan is a special
/// case: its revision-file coordinates are legitimately rewritten in place
/// within a revision, so it is always reported as a mutable index. For formats
/// whose classifier has real arms, a non-immutable result here means a real
/// index file; for the default formats there are no such index files, so this
/// is always `false` and every coordinate is treated as a release coordinate.
pub fn is_explicitly_mutable_index(format: &RepositoryFormat, path: &str) -> bool {
    let path = path.trim_start_matches('/');
    let lower = path.to_ascii_lowercase();

    match format {
        // Formats with a real classifier: anything they do NOT mark immutable is,
        // by construction of `classify_*`, a recognised mutable index/pointer.
        // `classify_stored` (not `classify`) so a hosted release stored outside
        // the proxy layout (cargo `<crate>/<ver>/<crate>-<ver>.crate`, npm
        // `<pkg>/<ver>/<pkg>-<ver>.tgz`) is a release coordinate, not an index.
        //
        // Maven, Gradle and sbt are the inverse (GHSA-2f3m-rx6c-qp6f): only
        // `maven-metadata.xml*` and files under a `-SNAPSHOT` directory are
        // rewritten in place, so every other file is a release coordinate,
        // whatever its extension. `classify_maven` calls an unlisted extension
        // (`.hpi`, a CycloneDX `.json`, an Ivy `.xml`) mutable so the proxy
        // revalidates it, and inheriting that here let a trashed release file
        // come back with other bytes. The same rule as the hosted PUT path's
        // [`maven_coordinate_is_republishable`].
        RepositoryFormat::Maven | RepositoryFormat::Gradle | RepositoryFormat::Sbt => {
            maven_coordinate_is_republishable(&lower)
        }
        RepositoryFormat::Pypi
        | RepositoryFormat::Poetry
        | RepositoryFormat::Conda
        | RepositoryFormat::Jupyter
        | RepositoryFormat::Npm
        | RepositoryFormat::Yarn
        | RepositoryFormat::Pnpm
        | RepositoryFormat::Bower
        | RepositoryFormat::Docker
        | RepositoryFormat::Podman
        | RepositoryFormat::Buildx
        | RepositoryFormat::Oras
        | RepositoryFormat::WasmOci
        | RepositoryFormat::HelmOci
        | RepositoryFormat::Cargo
        | RepositoryFormat::Debian
        | RepositoryFormat::Rpm => !classify_stored(format, &lower).is_immutable(),

        // Conan revision-file coordinates
        // (`.../revisions/{rev}/files/{file}`) are legitimately rewritten in
        // place during an upload: a recipe/package file may be re-pushed with
        // different bytes within the SAME revision (deduplication is by
        // revision, not by file content). They therefore behave like a format's
        // in-place index — every conan path is freely re-uploadable and is
        // treated as a mutable coordinate so the release-immutability swap guard
        // is a no-op for conan (matching the conan upload handlers' intent).
        RepositoryFormat::Conan => true,

        // #4889: the protobuf `_labels` index is a registry-generated pointer
        // (label name -> commit digest) that is rewritten in place on every
        // label move. It is the only mutable coordinate in a protobuf module;
        // commits and their bundles remain release-immutable.
        RepositoryFormat::Protobuf => lower == "_labels" || lower.ends_with("/_labels"),

        // #5283: only the Hub's recognised pointer shapes (branch/tag
        // resolve paths, model info, non-sha tree listings) are mutable
        // indexes. A hosted coordinate (`{id}/{revision}/{file}`) is not one
        // of them and stays a release coordinate, so a re-publish of the
        // same file still answers 409.
        RepositoryFormat::Huggingface => classify_huggingface(&lower) == HfPath::Pointer,

        // Default-format families (Generic, Nuget, Composer, Go,
        // Helm, ...) have no in-place index files at artifact coordinates:
        // every stored path is a release coordinate. The GitHub mirror
        // formats likewise do not opt into mutable index write semantics.
        _ => false,
    }
}

/// Whether a Maven coordinate may be REPUBLISHED in place, i.e. whether a
/// second upload to the same `artifacts.path` legitimately replaces the first
/// (#3839, #4476).
///
/// Republishable:
///
/// * `maven-metadata.xml` and its checksum/signature siblings, rewritten on
///   every deploy by definition, and
/// * every file under a `-SNAPSHOT` version DIRECTORY: a non-unique snapshot
///   (`app-1.0-SNAPSHOT.jar`, or an Ivy-layout `mylib.jar`, the #3295 case)
///   AND a resolved unique snapshot (`app-1.0-20260827.132833-10.jar`).
///
/// The unique-snapshot half is #4476. #3839 made a timestamped snapshot file
/// immutable on upload, because [`classify_maven`] caches it forever in a
/// proxy. On the hosted PUT path that broke `mvn deploy` for any build that
/// uploads the same attached artifact twice in one execution (both uploads
/// carry the same timestamp and build number), which every release up to
/// 1.8.0 accepted and which the Maven guide documents: snapshots "can be
/// overwritten". A snapshot repository is mutable by contract, so the PUT
/// path follows that contract; the proxy-cache classification is a separate
/// question and is unchanged.
///
/// The SNAPSHOT test stays the classifier's path-COMPONENT test
/// ([`has_snapshot_component`], #3554), so a version that merely CONTAINS the
/// token (`1.0-SNAPSHOT-rc1`) is still a release, and every release
/// coordinate is still answered `409 Conflict` by the caller. Note this is
/// intentionally NOT `!classify(..).is_immutable()`: `classify_maven` falls
/// back to *mutable* for a leaf whose extension it does not recognise (so the
/// proxy revalidates rather than caching an unknown file forever), and
/// inheriting that fallback here would turn every unrecognised extension under
/// a RELEASE version into an overwritable coordinate.
pub fn maven_coordinate_is_republishable(path: &str) -> bool {
    let lower = path.trim_start_matches('/').to_ascii_lowercase();
    if leaf(&lower).starts_with("maven-metadata.xml") {
        return true;
    }
    has_snapshot_component(&lower)
}

/// Maven §2.1: only `maven-metadata.xml*` is mutable.
fn classify_maven(lower: &str) -> Mutability {
    let leaf = leaf(lower);
    // maven-metadata.xml plus its .md5/.sha1/.sha256/.sha512/.asc siblings.
    if leaf.starts_with("maven-metadata.xml") {
        return Mutability::mutable_default();
    }
    // Anything under a `-SNAPSHOT` version DIRECTORY is republished in place
    // and is therefore mutable — UNLESS the filename itself proves it is a
    // resolved unique (timestamped) snapshot, which has a one-shot name.
    //
    // The test is on the path COMPONENT, and the exemption is on the
    // TIMESTAMP, because the version does not have to appear in the filename.
    // Maven's layout embeds it (`app-1.0-SNAPSHOT.jar`), but Ivy's default
    // pattern — `[organisation]/[module]/[revision]/[type]s/[artifact].[ext]`,
    // what `Resolver.ivyStylePatterns` emits and a supported sbt setup — does
    // NOT: `org.example/mylib/1.0.0-SNAPSHOT/jars/mylib.jar` carries the
    // revision in the directory only. Keying the exemption off "the leaf says
    // `-snapshot`" therefore read that jar as a released coordinate and cached
    // it FOREVER — and [`evaluate`] short-circuits `Immutable` to `Fresh`
    // without consulting `expires_at`, so a republished snapshot was never
    // re-fetched. Mutable is the safe direction here: a needless
    // revalidation costs one conditional request, serving a decade-old body
    // for a coordinate whose whole purpose is to move cannot be recovered
    // from.
    if has_snapshot_component(lower) && !is_unique_snapshot_artifact(leaf) {
        return Mutability::mutable_default();
    }
    if has_artifact_extension(leaf) {
        return Mutability::Immutable;
    }
    // Unknown Maven leaf (directory listing, unexpected file): be safe.
    Mutability::mutable_default()
}

/// Whether any `/`-separated component of `lower` is a `-SNAPSHOT` version
/// directory (i.e. ENDS with `-snapshot`; already lowercased by the caller).
///
/// Component-wise rather than the old `lower.contains("-snapshot/")` so a
/// trailing component with no slash after it (`…/app/1.0-SNAPSHOT`, a
/// directory listing) is recognised too. A component that merely CONTAINS the
/// token (`1.0-snapshot-rc1`) is not a snapshot directory and does not match,
/// matching the previous substring test.
fn has_snapshot_component(lower: &str) -> bool {
    lower.split('/').any(|seg| seg.ends_with("-snapshot"))
}

/// Whether `leaf` is a RESOLVED unique-snapshot artifact filename — the only
/// thing under a `-SNAPSHOT` directory that is safe to cache forever.
///
/// Maven replaces the `-SNAPSHOT` token with a deployment timestamp for a
/// unique snapshot (`app-1.0-20240101.120000-3.jar`), so that filename names
/// exactly one immutable deployment. All three conditions are required, and
/// each one only ever moves a path towards MUTABLE relative to the pre-#3459
/// rule:
///
/// * the leaf must not still carry the literal `-snapshot` token,
/// * it must be a concrete artifact (or a checksum/signature sidecar of one),
/// * and it must carry a `-YYYYMMDD.HHMMSS-<build>` stamp.
///
/// The third is the new one. Without it, every filename under a snapshot
/// directory that does not happen to repeat the version — an Ivy-layout
/// `mylib.jar` — was mistaken for a resolved unique snapshot.
fn is_unique_snapshot_artifact(leaf: &str) -> bool {
    !leaf.contains("-snapshot")
        && has_artifact_extension(leaf)
        && has_unique_snapshot_timestamp(leaf)
}

/// Whether `leaf` contains a Maven unique-snapshot stamp: `-YYYYMMDD.HHMMSS-`
/// followed by at least one build-number digit.
fn has_unique_snapshot_timestamp(leaf: &str) -> bool {
    let bytes = leaf.as_bytes();
    let digits = |from: usize, count: usize| -> bool {
        from + count <= bytes.len() && bytes[from..from + count].iter().all(u8::is_ascii_digit)
    };
    leaf.match_indices('-').any(|(dash, _)| {
        let date = dash + 1;
        let dot = date + 8;
        let time = dot + 1;
        let build_dash = time + 6;
        let build = build_dash + 1;
        digits(date, 8)
            && bytes.get(dot) == Some(&b'.')
            && digits(time, 6)
            && bytes.get(build_dash) == Some(&b'-')
            && digits(build, 1)
    })
}

/// Does this format serve PEP 658 `.metadata` sidecars?
///
/// `classify_pypi` covers four formats, but only the three that speak the PyPI
/// simple protocol — PyPI, Poetry and Jupyter, the same trio `formats::mod`
/// routes to `PypiHandler` — can produce a genuine sidecar. Conda's repodata
/// protocol has no such resource, so a Conda leaf shaped like
/// `<pkg>.conda.metadata` must NOT inherit the distribution's immutability
/// (#3356 item 2): cache-forever with no revalidation would rest on a
/// justification that does not hold for that format.
fn speaks_pep658(format: &RepositoryFormat) -> bool {
    matches!(
        format,
        RepositoryFormat::Pypi | RepositoryFormat::Poetry | RepositoryFormat::Jupyter
    )
}

/// PyPI §2.1: the simple index is mutable; package files are immutable.
///
/// `pep658` gates the `.metadata` sidecar strip in [`is_pypi_package_file`] —
/// see [`speaks_pep658`].
fn classify_pypi(lower: &str, pep658: bool) -> Mutability {
    if lower == "simple" || lower == "simple/" || lower.starts_with("simple/") {
        // simple/<pkg>/<file>.whl is a package file even though it lives under
        // simple/ on some mirrors; treat concrete package files as immutable.
        let leaf = leaf(lower);
        if is_pypi_package_file(leaf, pep658) {
            return Mutability::Immutable;
        }
        return Mutability::mutable_default();
    }
    if is_pypi_package_file(leaf(lower), pep658) {
        return Mutability::Immutable;
    }
    // `packages/`, `pypi/<pkg>/json` (JSON API) and anything unrecognized are
    // mutable-by-default.
    Mutability::mutable_default()
}

/// conda: `.conda` / `.tar.bz2` packages are immutable (they share the PyPI
/// package-file rule, without the PEP 658 sidecar protocol, #3356), and so is
/// a CEP-16 shard, `<sha256>.msgpack.zst`, which is addressed by the hash of
/// its bytes (#4577). `repodata.json`, the shard index
/// (`repodata_shards.msgpack.zst`) and every other channel document are
/// rewritten in place and stay mutable.
fn classify_conda(lower: &str) -> Mutability {
    if is_conda_shard_file(leaf(lower)) {
        return Mutability::Immutable;
    }
    classify_pypi(lower, false)
}

/// Whether a (lower-cased) leaf is a CEP-16 shard file name.
fn is_conda_shard_file(leaf: &str) -> bool {
    leaf.strip_suffix(".msgpack.zst")
        .is_some_and(|stem| stem.len() == 64 && stem.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// npm §2.1: packument metadata is mutable; tarballs are immutable.
fn classify_npm(lower: &str) -> Mutability {
    // Only a *real package tarball* is immutable. In the canonical npm registry
    // layout that is `…/<pkg>/-/<pkg>-<ver>.tgz` (scoped: `@scope/<pkg>/-/…`),
    // i.e. a `.tgz` under the package's `/-/` segment. A bare `.tgz` anywhere
    // else is NOT a guaranteed-immutable tarball — it could be a mutable
    // pointer or attachment — so it must fall through to the conservative
    // mutable default rather than being cached forever.
    if lower.contains("/-/") && lower.ends_with(".tgz") {
        return Mutability::Immutable;
    }
    // `<pkg>`, `@scope/<pkg>`, `@scope%2f<pkg>`, dist-tags, the registry root,
    // and any `.tgz` NOT under `/-/` are all packument/metadata/unknown:
    // mutable (revalidate).
    Mutability::mutable_default()
}

/// OCI §2.1: digest-pinned blobs/manifests are immutable; tags are mutable.
fn classify_oci(lower: &str) -> Mutability {
    // `/v2/<name>/blobs/sha256:...` and `/v2/<name>/manifests/sha256:...` are
    // content-addressed → immutable.
    if (lower.contains("/blobs/") || lower.contains("/manifests/")) && lower.contains("sha256:") {
        return Mutability::Immutable;
    }
    // `/v2/<name>/blobs/<digest>` without the `sha256:` scheme is still
    // content-addressed in practice; accept any blobs path as immutable.
    if lower.contains("/blobs/") {
        return Mutability::Immutable;
    }
    // `/v2/<name>/manifests/<tag>` (no digest) and `/v2/<name>/tags/list` are
    // mutable pointers.
    Mutability::mutable_default()
}

/// Go module proxy: `<module>/@v/<version>.{info,mod,zip}` is immutable only
/// for a canonical `vMAJOR.MINOR.PATCH[-pre][+build]` version (pseudo-versions
/// and `+incompatible` included). `@v/list`, `@latest` and a query such as
/// `@v/master.info` or `@v/v1.2.info` stay mutable.
///
/// The checksum database the Go handler caches under `sumdb/<host>/...`
/// (#5344): see [`classify_go_sumdb`].
fn classify_go(lower: &str) -> Mutability {
    if let Some(rest) = lower.strip_prefix("sumdb/") {
        return classify_go_sumdb(rest);
    }
    let version = lower.rsplit_once("/@v/").and_then(|(_, leaf)| {
        [".info", ".mod", ".zip"]
            .iter()
            .find_map(|ext| leaf.strip_suffix(ext))
    });
    if version.is_some_and(is_canonical_go_version) {
        Mutability::Immutable
    } else {
        Mutability::mutable_default()
    }
}

/// A canonical Go version, `vMAJOR.MINOR.PATCH[-pre][+build]` with no leading
/// zeros (pseudo-versions and `+incompatible` included).
fn is_canonical_go_version(version: &str) -> bool {
    version
        .strip_prefix('v')
        .and_then(|v| v.split(['-', '+']).next())
        .is_some_and(|core| {
            let parts: Vec<&str> = core.split('.').collect();
            parts.len() == 3
                && parts.iter().all(|p| {
                    !p.is_empty()
                        && p.bytes().all(|b| b.is_ascii_digit())
                        && (p.len() == 1 || !p.starts_with('0'))
                })
        })
}

/// The Go checksum database (`<host>/<path>` after `sumdb/`, #5344). A tile
/// (`tile/H/L/NNN`, and a partial `tile/H/L/NNN.p/W`, which names exactly
/// `W` hashes) is fixed by its coordinates, and the record a lookup of a
/// canonical `module@version` returns never changes: only the signed tree
/// head it carries ages, and the toolchain accepts an older head that is
/// consistent with the one it knows. The signed tree head `latest` moves
/// with every append and stays mutable, as does anything unrecognised.
fn classify_go_sumdb(rest: &str) -> Mutability {
    let path = rest.split_once('/').map_or("", |(_, path)| path);
    let pinned_lookup = path
        .strip_prefix("lookup/")
        .and_then(|lookup| lookup.rsplit_once('@'))
        .is_some_and(|(module, version)| !module.is_empty() && is_canonical_go_version(version));
    if path.starts_with("tile/") || pinned_lookup {
        Mutability::Immutable
    } else {
        Mutability::mutable_default()
    }
}

/// Cargo §2.1: the registry index is mutable; `.crate` downloads are immutable.
fn classify_cargo(lower: &str) -> Mutability {
    // Only a version-pinned `.crate` file served from the registry's crate
    // store is immutable. In the canonical layout that file lives under a
    // `crates/` path segment (`…/crates/<name>/<name>-<ver>.crate`). Requiring
    // that structural context means a bare `.crate` suffix in some other,
    // possibly mutable, position no longer gets cached forever — it falls
    // through to revalidation. Match `crates/` on a path-segment boundary so a
    // segment that merely *ends* in `crates` (e.g. `mycrates/…`) is not
    // mistaken for the crate store.
    if (lower.starts_with("crates/") || lower.contains("/crates/")) && lower.ends_with(".crate") {
        return Mutability::Immutable;
    }
    // `config.json`, the sparse index files (`<a>/<b>/<crate>`),
    // `/api/v1/crates/<name>/<version>/download` redirects, and any stray
    // `.crate` outside the crate store are mutable / index.
    Mutability::mutable_default()
}

/// Debian §2.1: by-hash indices and pool/ packages are immutable; dists/
/// index files are mutable.
///
/// See <https://wiki.debian.org/DebianRepository/Format>:
/// - **by-hash**: The hash is part of the URL path, making the file
///   content-addressed. A content change produces a different URL.
/// - **pool/**: The Debian Repository Format spec mandates "A repository must
///   not include different packages (different content) with the same package
///   name, version, and architecture." The path encodes name+version+arch, so
///   content is pinned. Covers `.deb`, `.udeb`, `.ddeb`, `.dsc`, `.orig.tar.*`,
///   `.debian.tar.*`.
/// - **dists/**: Release, InRelease, Packages, Sources, Translation, Contents,
///   dep11, etc. are rewritten in place by upstream on each publish.
/// - **flat repositories** (#4619, `deb <uri> /`): there is no `pool/` or
///   `dists/` tree; the binary packages sit wherever the `Packages`
///   `Filename:` says (`amd64/kubectl_1.34.0-1.1_amd64.deb` on pkgs.k8s.io).
///   They are version-pinned by the same rule as `pool/`, so a binary package
///   outside `dists/` is immutable. Under `dists/` (#3596 vendor layouts) the
///   classification is unchanged.
fn classify_debian(lower: &str) -> Mutability {
    if lower.contains("/by-hash/") || lower.starts_with("by-hash/") {
        return Mutability::Immutable;
    }
    if lower.starts_with("pool/") || lower.contains("/pool/") {
        return Mutability::Immutable;
    }
    let leaf = leaf(lower);
    let is_binary_package =
        leaf.ends_with(".deb") || leaf.ends_with(".udeb") || leaf.ends_with(".ddeb");
    if is_binary_package && !lower.starts_with("dists/") {
        return Mutability::Immutable;
    }
    Mutability::mutable_default()
}

/// RPM: `repodata/repomd.xml`(+`.asc`) is the mutable index; all other
/// `repodata/<checksum>-*` files are content-addressed and packages
/// (`.rpm`/`.drpm`) are version-pinned — both immutable.
fn classify_rpm(lower: &str) -> Mutability {
    let leaf = leaf(lower);
    // The mutable pointer and its detached signature.
    if leaf == "repomd.xml" || leaf == "repomd.xml.asc" {
        return Mutability::mutable_default();
    }
    // Packages are immutable.
    if leaf.ends_with(".rpm") || leaf.ends_with(".drpm") {
        return Mutability::Immutable;
    }
    // Content-addressed metadata under repodata/: a checksum-prefixed name such
    // as `<hex>-primary.xml.gz` / `.zck`. Require a hex prefix before the first
    // '-' so a bare `primary.xml.gz` (no unique-filename) stays conservative.
    if lower.contains("repodata/") {
        if let Some((prefix, _rest)) = leaf.split_once('-') {
            let looks_hashed = prefix.len() >= 8 && prefix.chars().all(|c| c.is_ascii_hexdigit());
            if looks_hashed {
                return Mutability::Immutable;
            }
        }
    }
    // Unknown path: revalidate.
    Mutability::mutable_default()
}

/// NuGet: only the proxy-cache keys of one exact package version are
/// immutable.
///
/// - `v3/flatcontainer/{id}/{version}/{id}.{version}.nupkg` and
///   `v3/flatcontainer/{id}/{version}/{id}.nuspec`, the PackageBaseAddress
///   files, whose segments the protocol defines as lowercase. The `.nuspec`
///   is the manifest inside that `.nupkg`. A private feed that lets a
///   version be overwritten breaks that rule; `cache/invalidate` evicts such
///   an entry.
/// - `v2/package/{id}/{version}/package.nupkg`, the key a V2 upstream's
///   `package/{id}/{version}` download is cached under.
///
/// Everything else stays mutable: `v3/index.json`,
/// `v3/flatcontainer/{id}/index.json` (the version list),
/// `v3/registration/...`, search, autocomplete and the V2 OData queries. So
/// does any other file under a version directory, such as a symbols package.
/// The hosted artifact path (`{id}/{version}/{file}`) does not match either
/// shape: `classify` also drives the hosted delete guard, which this leaves
/// unchanged.
fn classify_nuget(lower: &str) -> Mutability {
    let package_file = if let Some(rest) = lower.strip_prefix("v3/flatcontainer/") {
        match rest.split('/').collect::<Vec<_>>().as_slice() {
            [id, version, file] => {
                !id.is_empty()
                    && !version.is_empty()
                    && (*file == format!("{id}.{version}.nupkg") || *file == format!("{id}.nuspec"))
            }
            _ => false,
        }
    } else if let Some(rest) = lower.strip_prefix("v2/package/") {
        matches!(
            rest.split('/').collect::<Vec<_>>().as_slice(),
            [id, version, "package.nupkg"] if !id.is_empty() && !version.is_empty()
        )
    } else {
        false
    };
    if package_file {
        Mutability::Immutable
    } else {
        Mutability::mutable_default()
    }
}

/// Open VSX gallery assets are immutable only for the two exact AK-owned
/// cache-key shapes. Every other VS Code path remains mutable conservatively.
fn classify_vscode_gallery_asset(lower: &str) -> Mutability {
    let segments: Vec<&str> = lower.split('/').collect();
    let is_gallery_asset = segments.len() == 6
        && segments[0] == "gallery"
        && segments[..5].iter().all(|segment| !segment.is_empty())
        && segments[3] != "latest"
        && (segments[5] == "vspackage" || segments[5].starts_with("asset-"))
        && !segments[5].trim_start_matches("asset-").is_empty();
    if is_gallery_asset {
        Mutability::Immutable
    } else {
        Mutability::mutable_default()
    }
}

/// Default freshness for release assets on the explicit GitHub mirror formats.
/// A repository-level cache TTL override still takes precedence.
pub const GITHUB_RELEASE_TTL_SECS: i64 = 7 * 24 * 60 * 60;

/// Release URLs name replaceable objects, not content digests. Cache assets
/// (including checksum files) for a finite period and revalidate on expiry.
///
/// The same lifetime applies to the GitHub API's release-by-tag lookup,
/// `repos/<owner>/<repo>/releases/tags/<tag>` (#3658), which mise's aqua
/// backend calls even for an exactly pinned version. A tag's release JSON is
/// nearly but not strictly immutable (notes get edited, assets re-uploaded), so
/// it stays mutable and revalidates on expiry. The paginated release *list*
/// (`repos/<owner>/<repo>/releases`) changes with every release and keeps the
/// conservative default.
fn classify_github_release(path: &str) -> Mutability {
    let segments: Vec<&str> = path.split('/').collect();
    let all_present = segments.iter().all(|segment| !segment.is_empty());
    let is_release_asset =
        segments.len() >= 6 && segments[2] == "releases" && segments[3] == "download";
    let is_release_tag_lookup = segments.len() == 6
        && segments[0] == "repos"
        && segments[3] == "releases"
        && segments[4] == "tags";
    if all_present && (is_release_asset || is_release_tag_lookup) {
        Mutability::Mutable {
            default_ttl_secs: GITHUB_RELEASE_TTL_SECS,
        }
    } else {
        Mutability::mutable_default()
    }
}

/// Bazel registry: only versioned files (`modules/<name>/<version>/<file>`)
/// are immutable; the registry config and the per-module `metadata.json`
/// version list are rewritten as versions are published or yanked.
fn classify_bazel(lower: &str) -> Mutability {
    let versioned = lower
        .strip_prefix("modules/")
        .map(|rest| rest.splitn(3, '/').filter(|s| !s.is_empty()).count() == 3)
        .unwrap_or(false);
    if versioned {
        Mutability::Immutable
    } else {
        Mutability::mutable_default()
    }
}

/// Terraform proxy-cache paths: only a module version's archive is immutable.
fn classify_terraform(lower: &str) -> Mutability {
    match lower.split('/').collect::<Vec<_>>().as_slice() {
        ["v1", "modules", ns, name, provider, version, "archive"]
            if [ns, name, provider, version].iter().all(|s| !s.is_empty()) =>
        {
            Mutability::Immutable
        }
        _ => Mutability::mutable_default(),
    }
}

/// TTL of one exact upstream MCP server version document.
pub const MCP_VERSION_DOCUMENT_TTL_SECS: i64 = 3600;

/// MCP registry API paths (`v0.1/...` or `v0/...`, query included).
fn classify_mcp(lower: &str) -> Mutability {
    let path = lower.split('?').next().unwrap_or(lower);
    let rest = path
        .strip_prefix("v0.1/")
        .or_else(|| path.strip_prefix("v0/"));
    let Some(rest) = rest else {
        return Mutability::mutable_default();
    };
    let always_revalidate = Mutability::Mutable {
        default_ttl_secs: 0,
    };
    let Some(tail) = rest.strip_prefix("servers/") else {
        // `servers` (the listing) and anything unrecognised.
        return always_revalidate;
    };
    match tail.rsplit_once("/versions/") {
        Some((_, version))
            if !version.is_empty() && version != "latest" && !version.contains('/') =>
        {
            Mutability::Mutable {
                default_ttl_secs: MCP_VERSION_DOCUMENT_TTL_SECS,
            }
        }
        _ => always_revalidate,
    }
}

/// Agent Plugins (#5289): only a Remote's content-addressed archive cache
/// path, `{name}/{version}/{sha256}/{name}-{version}.zip`, is immutable.
/// The hosted artifact path (`{name}/{version}/{name}-{version}.zip`, three
/// segments) is NOT: `classify` also drives the hosted delete guard, and a
/// hosted plugin version stays deletable through the REST artifact delete.
/// Documents (`marketplace.json`, `claude-marketplace.json`, ...,
/// `{name}/index.json`) are mutable.
fn classify_agent_plugins(lower: &str) -> Mutability {
    let parts: Vec<&str> = lower.split('/').collect();
    let content_addressed = match parts.as_slice() {
        [name, version, digest, file] => {
            !name.is_empty()
                && !version.is_empty()
                && digest.len() == 64
                && digest.bytes().all(|b| b.is_ascii_hexdigit())
                && *file == format!("{name}-{version}.zip")
        }
        _ => false,
    };
    if content_addressed {
        Mutability::Immutable
    } else {
        Mutability::mutable_default()
    }
}

/// What a Hugging Face Hub path addresses (#5283).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HfPath {
    /// A file pinned by a 40-hex commit sha.
    CommitPinned,
    /// A recognised Hub path that can change in place: a branch, tag or
    /// `refs/pr/N` revision, model info, or a listing or model info at a
    /// commit sha (#6652).
    Pointer,
    /// Not a Hub API path shape.
    Unknown,
}

/// A Hub commit sha: exactly 40 lowercase hex characters (the path is already
/// lowercased). A branch whose name is 40 hex characters is treated as a
/// commit, as `huggingface_hub` does.
fn is_hf_commit_sha(segment: &str) -> bool {
    segment.len() == 40 && segment.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Classify a Hugging Face Hub path, as the handler requests it upstream
/// (`api/handlers/huggingface.rs`):
///
/// * `{id}/resolve/{rev}/{file...}`: a file download;
/// * `api/models/{id}`: model info at the default branch;
/// * `api/models/{id}/revision/{rev}`: model info at a revision;
/// * `api/models/{id}/tree/{rev}[/{dir...}]`: a file listing.
///
/// `{id}` is one segment (`gpt2`) or two (`org/name`), so a path can parse
/// both ways (a model literally named `resolve`). Every parse that fits is
/// considered and the path is commit-pinned only when all of them are: the
/// safe direction, since a mutable path cached as immutable would be served
/// stale forever.
///
/// Only a file at a sha is commit-pinned. Model info and tree listings are
/// pointers even at a sha (#6652): a hosted Artifact Keeper repository, the
/// upstream of a Remote in a hub-and-edge setup, derives its `sha` from the
/// model and revision alone, so adding a file to the revision lists it under
/// the same `sha`. Revalidating those small documents after the TTL lets the
/// Remote see the new file; the file bytes at a sha stay immutable.
fn classify_huggingface(lower: &str) -> HfPath {
    // A tree listing carries its query (`?recursive=true&cursor=...`, #5321).
    // It must not be read as part of the revision segment.
    let lower = lower.split_once('?').map_or(lower, |(path, _)| path);
    let segments: Vec<&str> = lower.split('/').collect();
    if segments.iter().any(|s| s.is_empty()) {
        return HfPath::Unknown;
    }
    let mut verdicts = Vec::new();
    if let ["api", "models", rest @ ..] = segments.as_slice() {
        for id_len in [1, 2] {
            if rest.len() < id_len {
                continue;
            }
            match &rest[id_len..] {
                [] => verdicts.push(HfPath::Pointer),
                ["revision", _] | ["tree", _, ..] => verdicts.push(HfPath::Pointer),
                _ => {}
            }
        }
    }
    // Considered for `api/models/...` paths too: a model id may begin with
    // `api/models`, and every fitting parse must agree.
    for id_len in [1, 2] {
        if let ["resolve", rev, _file, ..] = segments.get(id_len..).unwrap_or(&[]) {
            verdicts.push(hf_revision_verdict(rev));
        }
    }
    if verdicts.is_empty() {
        HfPath::Unknown
    } else if verdicts.iter().all(|v| *v == HfPath::CommitPinned) {
        HfPath::CommitPinned
    } else {
        HfPath::Pointer
    }
}

fn hf_revision_verdict(rev: &str) -> HfPath {
    if is_hf_commit_sha(rev) {
        HfPath::CommitPinned
    } else {
        HfPath::Pointer
    }
}

/// Whether `path` is a package's version listing: an npm packument, a PyPI
/// simple page, a `maven-metadata.xml` (or one of its checksums) or a Cargo
/// sparse index file (#5933), a NuGet version list, registration index or
/// page, a Terraform registry `versions` or mirror download document
/// (#7232), or a Go, Composer, RubyGems, Hex, Pub, Conan or CRAN listing
/// ([`is_metadata_listing_path`], #7237). Upstream rewrites these on every publish, so the Package Age
/// Policy holds the files they point at, never the listing.
/// Narrower than "not immutable": a mutable payload (a SNAPSHOT jar, a Cargo
/// `download` redirect) is still held.
pub fn is_version_listing(format: &RepositoryFormat, path: &str) -> bool {
    if let Some(index) = is_repository_index_path(format, path.trim_matches('/')) {
        return index;
    }
    let lower = path.trim_start_matches('/').to_ascii_lowercase();
    match format {
        RepositoryFormat::Npm | RepositoryFormat::Yarn | RepositoryFormat::Pnpm => {
            is_npm_packument_path(&lower)
        }
        RepositoryFormat::Pypi | RepositoryFormat::Poetry | RepositoryFormat::Jupyter => {
            is_pypi_simple_page_path(&lower)
        }
        RepositoryFormat::Maven | RepositoryFormat::Gradle | RepositoryFormat::Sbt => {
            leaf(&lower).starts_with("maven-metadata.xml")
        }
        RepositoryFormat::Cargo => {
            is_cargo_sparse_index_path(lower.strip_prefix("index/").unwrap_or(&lower))
        }
        RepositoryFormat::Nuget | RepositoryFormat::Chocolatey | RepositoryFormat::Powershell => {
            is_nuget_listing_path(&lower)
        }
        RepositoryFormat::Terraform | RepositoryFormat::Opentofu => {
            is_terraform_listing_path(&lower)
        }
        RepositoryFormat::Go
        | RepositoryFormat::Composer
        | RepositoryFormat::Rubygems
        | RepositoryFormat::Hex
        | RepositoryFormat::Pub
        | RepositoryFormat::Conan
        | RepositoryFormat::Cran => is_metadata_listing_path(format, &lower),
        _ => false,
    }
}

/// The per-package and registry-wide listings the Go, Composer, RubyGems,
/// Hex, Pub, Conan and CRAN Remotes fetch, by the exact cache path each
/// handler builds (#7237). Positive on purpose (#5933): a package file or
/// any other shape stays under the hold.
fn is_metadata_listing_path(format: &RepositoryFormat, lower: &str) -> bool {
    let segments: Vec<&str> = lower.split('/').collect();
    if segments
        .iter()
        .any(|s| s.is_empty() || *s == "." || *s == "..")
    {
        return false;
    }
    let json_stem = |leaf: &str| leaf.strip_suffix(".json").is_some_and(|s| !s.is_empty());
    match format {
        // `<module>/@v/list`, `<module>/@latest` and a version's `.info`, and
        // the checksum database, never `.mod` or `.zip`
        RepositoryFormat::Go => {
            if let ["sumdb", host, _, ..] = segments.as_slice() {
                return !host.is_empty();
            }
            let module = match segments.as_slice() {
                [module @ .., "@v", "list"] | [module @ .., "@latest"] => module,
                [module @ .., "@v", leaf]
                    if leaf.strip_suffix(".info").is_some_and(|v| !v.is_empty()) =>
                {
                    module
                }
                _ => return false,
            };
            !module.is_empty() && module.iter().all(|s| !s.contains('@'))
        }
        // The root index, the v2 documents (also under the `metadata-url`
        // key) and the v1 provider indexes and documents, never `dist/`
        RepositoryFormat::Composer => match segments.as_slice() {
            ["packages.json"] => true,
            ["p2", _, leaf]
            | ["metadata-url", "p2", _, leaf]
            | ["p", _, _, leaf]
            | ["p", _, leaf]
            | ["p", leaf] => json_stem(leaf),
            _ => false,
        },
        RepositoryFormat::Rubygems => match segments.as_slice() {
            ["specs.4.8.gz"
            | "latest_specs.4.8.gz"
            | "prerelease_specs.4.8.gz"
            | "versions"
            | "names"] => true,
            ["info", _] => true,
            ["api", "v1", "gems", leaf] => json_stem(leaf),
            _ => false,
        },
        RepositoryFormat::Hex => matches!(
            segments.as_slice(),
            ["names"] | ["versions"] | ["packages", _]
        ),
        RepositoryFormat::Pub => matches!(segments.as_slice(), ["api", "packages", _]),
        // The recipe search, recipe and package `latest` and `revisions`, a
        // revision's package search and `files` listing, never a file
        RepositoryFormat::Conan => match segments.as_slice() {
            ["v2", "conans", search] => search.starts_with("search?q="),
            ["v2", "conans", _, _, _, _, rest @ ..] => matches!(
                rest,
                ["latest"]
                    | ["revisions"]
                    | ["revisions", _, "search" | "files"]
                    | ["revisions", _, "packages", _, "latest" | "revisions"]
                    | ["revisions", _, "packages", _, "revisions", _, "files"]
            ),
            _ => false,
        },
        RepositoryFormat::Cran => matches!(
            segments.as_slice(),
            ["src", "contrib", "packages" | "packages.gz"]
        ),
        _ => false,
    }
}

/// A packument key: `<name>`, `@scope/<name>` or `@scope%2f<name>`, with no
/// `-` segment. Positive on purpose (#5933): a tarball (`<name>/-/<file>`),
/// a registry endpoint (`-/...`) or any other shape stays under the hold.
fn is_npm_packument_path(lower: &str) -> bool {
    let valid_name = |name: &str| !name.is_empty() && name != "-" && !name.ends_with(".tgz");
    match lower.split('/').collect::<Vec<_>>().as_slice() {
        [name] => valid_name(name) && !name.starts_with('-'),
        [scope, name] => scope.len() > 1 && scope.starts_with('@') && valid_name(name),
        _ => false,
    }
}

/// A PEP 503 simple page or its PEP 691 JSON sibling: `simple`, `simple/`,
/// `simple/<project>`, `simple/<project>/`, and `simple/index.v1+json` or
/// `simple/<project>/index.v1+json`, plus the legacy JSON API's
/// `pypi/<project>/json` and `pypi/<project>/<version>/json` (#7177).
/// Positive on purpose (#5933): any other file under `simple/<project>/`,
/// whatever its extension, stays under the hold.
fn is_pypi_simple_page_path(lower: &str) -> bool {
    const JSON: &str = "index.v1+json";
    let project = |p: &str| !p.is_empty() && p != JSON && !is_pypi_package_file(p, true);
    match lower.split('/').collect::<Vec<_>>().as_slice() {
        ["simple"] | ["simple", ""] | ["simple", "index.v1+json"] => true,
        ["simple", p] | ["simple", p, ""] => project(p),
        ["simple", p, leaf] => project(p) && *leaf == JSON,
        ["pypi", p, "json"] => project(p),
        ["pypi", p, v, "json"] => project(p) && is_pep440_segment(v),
        _ => false,
    }
}

/// The legacy JSON API's version segment, held to the charset the route
/// accepts (`parse_version_segment`).
fn is_pep440_segment(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.bytes().any(|b| b.is_ascii_digit())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'!' | b'-'))
}

/// `config.json` or `1/<n>`, `2/<n>`, `3/<n0>/<n>`, `<n0n1>/<n2n3>/<n>`.
fn is_cargo_sparse_index_path(lower: &str) -> bool {
    match lower.split('/').collect::<Vec<_>>().as_slice() {
        ["config.json"] => true,
        ["1", name] => name.len() == 1,
        ["2", name] => name.len() == 2,
        ["3", first, name] => name.len() == 3 && name.starts_with(first) && first.len() == 1,
        [a, b, name] => {
            a.len() == 2
                && b.len() == 2
                && name.len() >= 4
                && name.get(..2) == Some(*a)
                && name.get(2..4) == Some(*b)
        }
        _ => false,
    }
}

/// The NuGet proxy-cache keys of the service index, a flat-container version
/// list, a registration index or page, a V2 `FindPackagesById` feed and a V2
/// continuation page. Positive on purpose: a `.nupkg`, a registration leaf and
/// any other shape stay under the hold.
fn is_nuget_listing_path(lower: &str) -> bool {
    let id = |id: &str| !id.is_empty();
    match lower.split('/').collect::<Vec<_>>().as_slice() {
        ["v3", "index.json"] => true,
        ["v3", "flatcontainer", i, "index.json"] | ["v3", "registration", i, "index.json"] => id(i),
        ["v3", "registration", i, "page", lo, hi] => {
            id(i) && !lo.is_empty() && hi.len() > ".json".len() && hi.ends_with(".json")
        }
        ["v2", feed] => feed
            .strip_prefix("findpackagesbyid")
            .is_some_and(|rest| rest.starts_with('_')),
        ["v2", "continuation", hash] => {
            hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
        }
        _ => false,
    }
}

/// A Terraform registry `versions` document (provider or module), or a
/// provider download document the network mirror caches under `mirror/`, the
/// shapes [`TerraformHandler::parse_path`](crate::formats::terraform::TerraformHandler::parse_path)
/// reads. registry.terraform.io dates every document of a provider with its
/// newest release. The mirror and a Remote's registry route (#7236) hold the
/// archive itself. `v1/providers/.../download/...` stays held: a Virtual member
/// walk still fetches it and hands Terraform the upstream archive URL.
fn is_terraform_listing_path(lower: &str) -> bool {
    use crate::formats::terraform::{TerraformArtifactKind, TerraformHandler};
    if lower.split('/').any(str::is_empty) {
        return false;
    }
    let provider = |rest: &str, download: bool| {
        TerraformHandler::parse_path(rest).is_ok_and(|info| {
            matches!(info.kind, TerraformArtifactKind::Provider)
                && if download {
                    info.os.is_some()
                } else {
                    info.is_version_listing
                }
        })
    };
    if let Some(rest) = lower.strip_prefix("mirror/v1/providers/") {
        return provider(rest, true);
    }
    if let Some(rest) = lower.strip_prefix("v1/providers/") {
        return provider(rest, false);
    }
    lower.strip_prefix("v1/modules/").is_some_and(|rest| {
        TerraformHandler::parse_path(rest).is_ok_and(|info| {
            matches!(info.kind, TerraformArtifactKind::Module) && info.is_version_listing
        })
    })
}

/// The final path segment (after the last `/`), or the whole string.
fn leaf(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// A repository index of a format whose upstream regenerates and re-dates its
/// indexes on every sync (#7237): a Debian suite, an RPM `repodata/`, an
/// Alpine `APKINDEX`, a Conda subdir or channel document, a Helm `index.yaml`.
/// `None` for the other formats. Matched case-sensitively, as the clients ask,
/// on the path trimmed of `/` like the cache key it is stored under.
/// Positive on purpose: a package file and any other shape stay under the
/// hold.
fn is_repository_index_path(format: &RepositoryFormat, path: &str) -> Option<bool> {
    let matches: fn(&[&str]) -> bool = match format {
        RepositoryFormat::Debian => is_debian_index_path,
        RepositoryFormat::Rpm => is_rpm_repodata_path,
        RepositoryFormat::Alpine => |s| matches!(s, [_, _, _, "APKINDEX.tar.gz"]),
        RepositoryFormat::Conda | RepositoryFormat::CondaNative => is_conda_index_path,
        RepositoryFormat::Helm => |s| s == ["index.yaml"],
        _ => return None,
    };
    let segments: Vec<&str> = path.split('/').collect();
    let plain = |s: &&str| !s.is_empty() && *s != "." && *s != "..";
    Some(segments.iter().all(plain) && matches(&segments))
}

/// A suite's release documents and indexes, under `dists/` or in a flat
/// repository, with their pdiffs and `by-hash/` copies. A `by-hash/` name is
/// new on every sync and upstream dates it then, so it is the index itself,
/// not a pinned package. Nothing under `pool/`.
fn is_debian_index_path(segments: &[&str]) -> bool {
    let [dirs @ .., leaf] = segments else {
        return false;
    };
    if dirs.first() == Some(&"pool") {
        return false;
    }
    if let [.., "by-hash", algo, _] = segments {
        let len = match *algo {
            "MD5Sum" => 32,
            "SHA1" => 40,
            "SHA256" => 64,
            "SHA512" => 128,
            _ => return false,
        };
        return leaf.len() == len && leaf.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if matches!(*leaf, "InRelease" | "Release" | "Release.gpg") {
        return true;
    }
    if let [.., parent] = dirs {
        if *parent == "dep11" && is_dep11_name(leaf) {
            return true;
        }
        if let Some(index) = parent.strip_suffix(".diff") {
            return is_debian_index_name(index)
                && (*leaf == "Index" || leaf.strip_suffix(".gz").is_some_and(|p| !p.is_empty()));
        }
    }
    let base = [".gz", ".xz", ".bz2", ".lzma", ".zst", ".lz4"]
        .iter()
        .find_map(|ext| leaf.strip_suffix(ext))
        .unwrap_or(leaf);
    is_debian_index_name(base)
}

/// The AppStream files beside `Components-<arch>.yml` that apt fetches by
/// name when the suite has no `by-hash/`: `icons-<size>.tar.gz` and
/// `CID-Index-<arch>.json.gz`.
fn is_dep11_name(leaf: &str) -> bool {
    let plain = |rest: &str| !rest.is_empty() && !rest.contains('.');
    leaf.strip_prefix("icons-")
        .and_then(|rest| rest.strip_suffix(".tar.gz"))
        .is_some_and(plain)
        || leaf
            .strip_prefix("CID-Index-")
            .and_then(|rest| rest.strip_suffix(".json.gz"))
            .is_some_and(plain)
}

fn is_debian_index_name(base: &str) -> bool {
    let named = |prefix: &str| {
        base.strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty() && !rest.contains('.'))
    };
    matches!(base, "Packages" | "Sources" | "Index")
        || named("Translation-")
        || named("Contents-")
        || named("Commands-")
        || base
            .strip_prefix("Components-")
            .and_then(|rest| rest.strip_suffix(".yml"))
            .is_some_and(|arch| !arch.is_empty() && !arch.contains('.'))
}

/// `repomd.xml`, its signature and key, and the metadata files it lists
/// (`<checksum>-primary.xml.gz`, `filelists.sqlite.bz2`, `modules.yaml.zst`),
/// directly under a `repodata/` directory. Those are rewritten with the
/// repository on every sync, so the content-addressed ones carry a new name
/// and a fresh date each time.
fn is_rpm_repodata_path(segments: &[&str]) -> bool {
    let [.., "repodata", leaf] = segments else {
        return false;
    };
    if matches!(*leaf, "repomd.xml" | "repomd.xml.asc" | "repomd.xml.key") {
        return true;
    }
    let stem = [".gz", ".bz2", ".xz", ".zst", ".zck"]
        .iter()
        .find_map(|ext| leaf.strip_suffix(ext))
        .unwrap_or(leaf);
    [".xml", ".sqlite", ".yaml"]
        .iter()
        .any(|ext| stem.strip_suffix(ext).is_some_and(|name| !name.is_empty()))
}

/// A subdir's repodata in any encoding and the documents served beside it,
/// a CEP-16 shard index and shard (one package's records), and the channel's
/// `channeldata.json`.
fn is_conda_index_path(segments: &[&str]) -> bool {
    match segments {
        ["channeldata.json"] => true,
        [_, leaf] => matches!(
            *leaf,
            "repodata.json"
                | "repodata.json.bz2"
                | "repodata.json.zst"
                | "repodata.json.sig"
                | "current_repodata.json"
                | "run_exports.json"
                | "patch_instructions.json"
                | "repodata_shards.msgpack.zst"
        ),
        [_, "shards", leaf] => is_conda_shard_file(leaf),
        _ => false,
    }
}

/// If `path` is a createrepo unique-filename (`repodata/<sha256>-<name>`),
/// return the 64-hex-char checksum prefix. Used to verify a content-addressed
/// body's integrity before caching it as immutable (design S3): the RPM
/// `createrepo --unique-md-filenames` convention embeds the SHA-256 of the
/// file's own content in its name (e.g.
/// `repodata/1a2b...-primary.xml.gz`), so the path itself is an assertion
/// about the body that a proxy can verify before trusting it forever.
///
/// Returns `None` for any path whose leaf does not have a 64-hex-char prefix
/// before the first `-` (e.g. `repomd.xml`, a package file, or a
/// non-checksum-prefixed metadata file) — those paths are not
/// content-addressed and this check does not apply to them.
pub fn expected_sha256_from_path(path: &str) -> Option<&str> {
    let lower = path.to_ascii_lowercase();
    let leaf = leaf(&lower);
    let (prefix, _) = leaf.split_once('-')?;
    if prefix.len() == 64 && prefix.chars().all(|c| c.is_ascii_hexdigit()) {
        // Return the slice from the ORIGINAL path (case-insensitive hex).
        let start = path.len() - leaf.len();
        Some(&path[start..start + 64])
    } else {
        None
    }
}

/// Phase-1 interim over-quota guard for a single object about to be cached
/// (bug artifact-keeper-x70). Returns `true` when `quota_bytes` is set and
/// `object_len` exceeds it, in which case the caller must skip the cache
/// write for this object (still serving the body to the client).
///
/// This is deliberately NOT full per-repo usage accounting: the proxy cache
/// is not recorded in the `artifacts` table (#1278), so there is no running
/// per-repo proxy-cache total to check a request against yet. Full quota
/// enforcement (usage tracking + eviction) is deferred to P4; this is only a
/// cheap guard against a single object that is, by itself, already larger
/// than the whole configured quota.
///
/// `quota_bytes = None` (no quota configured) never exceeds. An object
/// exactly equal to the quota does NOT exceed (the quota is an inclusive
/// ceiling, not an exclusive bound).
pub fn exceeds_single_object_quota(quota_bytes: Option<i64>, object_len: i64) -> bool {
    match quota_bytes {
        Some(quota) => object_len > quota,
        None => false,
    }
}

/// Concrete versioned Maven artifact extensions (immutable). Checksums and
/// signatures of these are immutable too.
fn has_artifact_extension(leaf: &str) -> bool {
    const EXTS: &[&str] = &[
        ".jar", ".pom", ".war", ".ear", ".aar", ".zip", ".tar.gz", ".tgz", ".module", ".klib",
    ];
    const SIDECAR: &[&str] = &[".md5", ".sha1", ".sha256", ".sha512", ".asc"];
    // Strip a trailing checksum/signature suffix, then test the real extension.
    let base = SIDECAR
        .iter()
        .find_map(|s| leaf.strip_suffix(s))
        .unwrap_or(leaf);
    EXTS.iter().any(|e| base.ends_with(e))
}

/// PyPI distribution files: wheels, sdists, eggs (immutable once published).
///
/// A PEP 658 `.metadata` sidecar (`<dist>.whl.metadata`) holds the `METADATA`
/// entry of that distribution, so it is immutable on the same grounds: PyPI
/// forbids republishing a version. The suffix is stripped before the extension
/// test, as [`is_maven_artifact_file`] does for its checksum/signature
/// sidecars (#3300).
///
/// The strip is gated on `pep658` (#3356 item 2): the sidecar only exists in
/// the simple protocol, so on a format that does not speak it the `.metadata`
/// leaf is just an unrecognized path and stays mutable-by-default.
fn is_pypi_package_file(leaf: &str, pep658: bool) -> bool {
    const EXTS: &[&str] = &[
        ".whl", ".tar.gz", ".tar.bz2", ".zip", ".egg", ".tgz", ".conda", ".tar.zst",
    ];
    let base = if pep658 {
        leaf.strip_suffix(".metadata").unwrap_or(leaf)
    } else {
        leaf
    };
    EXTS.iter().any(|e| base.ends_with(e))
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_listings_are_the_metadata_files_only() {
        let listing = [
            (RepositoryFormat::Debian, "dists/bookworm/InRelease"),
            (RepositoryFormat::Debian, "dists/bookworm/Release.gpg"),
            (RepositoryFormat::Debian, "dists/bookworm/main/binary-amd64/Packages"),
            (RepositoryFormat::Debian, "dists/bookworm/main/binary-amd64/Packages.xz"),
            (RepositoryFormat::Debian, "dists/bookworm/main/binary-amd64/Release"),
            (RepositoryFormat::Debian, "dists/bookworm/main/source/Sources.gz"),
            (RepositoryFormat::Debian, "dists/bookworm/main/i18n/Translation-en.bz2"),
            (RepositoryFormat::Debian, "dists/bookworm/main/i18n/Index"),
            (RepositoryFormat::Debian, "dists/bookworm/main/Contents-amd64.gz"),
            (RepositoryFormat::Debian, "dists/noble/main/dep11/Components-amd64.yml.gz"),
            (RepositoryFormat::Debian, "dists/noble/main/cnf/Commands-amd64.xz"),
            (RepositoryFormat::Debian, "dists/bookworm/main/binary-amd64/Packages.diff/Index"),
            (
                RepositoryFormat::Debian,
                "dists/bookworm/main/binary-amd64/Packages.diff/T-2026-12-16-0809.31-F-2026-12-15-2016.42.gz",
            ),
            (
                RepositoryFormat::Debian,
                "dists/noble/main/binary-amd64/by-hash/SHA256/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            (RepositoryFormat::Debian, "Packages.gz"),
            (RepositoryFormat::Debian, "dists/bookworm/main/binary-amd64/Packages.gz/"),
            (RepositoryFormat::Debian, "dists/noble/main/dep11/icons-64x64@2.tar.gz"),
            (RepositoryFormat::Debian, "dists/noble/main/dep11/CID-Index-amd64.json.gz"),
            (RepositoryFormat::Debian, "InRelease"),
            (RepositoryFormat::Debian, "stable/Release.gpg"),
            (RepositoryFormat::Debian, "by-hash/SHA256/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
            (RepositoryFormat::Rpm, "repodata/repomd.xml"),
            (RepositoryFormat::Rpm, "repodata/repomd.xml.asc"),
            (RepositoryFormat::Rpm, "el9/x86_64/repodata/repomd.xml"),
            (RepositoryFormat::Rpm, "repodata/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef-primary.xml.gz"),
            (RepositoryFormat::Rpm, "repodata/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef-filelists.sqlite.bz2"),
            (RepositoryFormat::Rpm, "repodata/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef-comps-BaseOS.x86_64.xml"),
            (RepositoryFormat::Rpm, "BaseOS/x86_64/os/repodata/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef-modules.yaml.zst"),
            (RepositoryFormat::Rpm, "repodata/other.xml.zck"),
            (RepositoryFormat::Alpine, "v3.21/main/x86_64/APKINDEX.tar.gz"),
            (RepositoryFormat::Conda, "linux-64/repodata.json"),
            (RepositoryFormat::Conda, "noarch/repodata.json.zst"),
            (RepositoryFormat::Conda, "noarch/repodata.json.bz2"),
            (RepositoryFormat::Conda, "noarch/current_repodata.json"),
            (RepositoryFormat::Conda, "noarch/repodata_shards.msgpack.zst"),
            (RepositoryFormat::Conda, "noarch/shards/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.msgpack.zst"),
            (RepositoryFormat::CondaNative, "channeldata.json"),
            (RepositoryFormat::Helm, "index.yaml"),
            (RepositoryFormat::Helm, "/index.yaml"),
            (RepositoryFormat::Npm, "@babel%2fcore"),
            (RepositoryFormat::Npm, "@babel/core"),
            (RepositoryFormat::Npm, "lodash"),
            (RepositoryFormat::Yarn, "left-pad"),
            (RepositoryFormat::Pypi, "simple/requests/"),
            (RepositoryFormat::Pypi, "simple/"),
            (RepositoryFormat::Poetry, "/simple/flask/"),
            (RepositoryFormat::Pypi, "simple"),
            (RepositoryFormat::Pypi, "simple/requests"),
            (RepositoryFormat::Pypi, "simple/index.v1+json"),
            (RepositoryFormat::Pypi, "simple/requests/index.v1+json"),
            (RepositoryFormat::Pypi, "pypi/requests/json"),
            (RepositoryFormat::Pypi, "pypi/requests/2.32.0/json"),
            (RepositoryFormat::Npm, "@types/node"),
            (
                RepositoryFormat::Maven,
                "org/example/app/maven-metadata.xml",
            ),
            (
                RepositoryFormat::Gradle,
                "org/example/app/maven-metadata.xml.sha1",
            ),
            (RepositoryFormat::Cargo, "config.json"),
            (RepositoryFormat::Cargo, "1/a"),
            (RepositoryFormat::Cargo, "2/io"),
            (RepositoryFormat::Cargo, "3/s/syn"),
            (RepositoryFormat::Cargo, "se/rd/serde"),
            (RepositoryFormat::Cargo, "index/to/ki/tokio"),
            (RepositoryFormat::Nuget, "v3/index.json"),
            (
                RepositoryFormat::Nuget,
                "v3/flatcontainer/awssdk.core/index.json",
            ),
            (
                RepositoryFormat::Nuget,
                "v3/registration/serilog/index.json",
            ),
            (
                RepositoryFormat::Nuget,
                "v3/registration/serilog/page/1.0.0/2.10.0.json",
            ),
            (
                RepositoryFormat::Chocolatey,
                "v2/FindPackagesById___id__git__semVerLevel_2.0.0",
            ),
            (
                RepositoryFormat::Chocolatey,
                "v2/FindPackagesById___id__git_",
            ),
            (
                RepositoryFormat::Powershell,
                "v2/continuation/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            (
                RepositoryFormat::Terraform,
                "v1/providers/hashicorp/azurerm/versions",
            ),
            (
                RepositoryFormat::Opentofu,
                "v1/providers/hashicorp/azurerm/versions",
            ),
            (
                RepositoryFormat::Terraform,
                "mirror/v1/providers/hashicorp/azurerm/5.16.0/download/linux/amd64",
            ),
            (
                RepositoryFormat::Terraform,
                "v1/modules/terraform-aws-modules/vpc/aws/versions",
            ),
            (
                RepositoryFormat::Chocolatey,
                "v2/FindPackagesById_id__git___skiptoken__git___1.0_",
            ),
            (RepositoryFormat::Go, "github.com/!azure/go-sdk/@v/list"),
            (RepositoryFormat::Go, "golang.org/x/text/@latest"),
            (RepositoryFormat::Go, "/example.com/m/@v/list"),
            (RepositoryFormat::Go, "github.com/user/repo/@v/v1.0.0.info"),
            (RepositoryFormat::Go, "sumdb/sum.golang.org/latest"),
            (RepositoryFormat::Go, "sumdb/sum.golang.org/supported"),
            (
                RepositoryFormat::Go,
                "sumdb/sum.golang.org/lookup/golang.org/x/text@v0.14.0",
            ),
            (RepositoryFormat::Go, "sumdb/sum.golang.org/tile/8/0/000"),
            (RepositoryFormat::Composer, "packages.json"),
            (RepositoryFormat::Composer, "p2/monolog/monolog.json"),
            (RepositoryFormat::Composer, "p2/monolog/monolog~dev.json"),
            (RepositoryFormat::Composer, "p/monolog/monolog.json"),
            (
                RepositoryFormat::Composer,
                "p/monolog/monolog$0123456789abcdef.json",
            ),
            (RepositoryFormat::Composer, "p/provider-2013$0123abcd.json"),
            (
                RepositoryFormat::Composer,
                "p/bower-asset/bootstrap/0123456789abcdef.json",
            ),
            (RepositoryFormat::Composer, "p/provider-latest/0123abcd.json"),
            (
                RepositoryFormat::Composer,
                "metadata-url/p2/monolog/monolog.json",
            ),
            (
                RepositoryFormat::Composer,
                "metadata-url/p2/monolog/monolog~dev.json",
            ),
            (RepositoryFormat::Rubygems, "specs.4.8.gz"),
            (RepositoryFormat::Rubygems, "latest_specs.4.8.gz"),
            (RepositoryFormat::Rubygems, "prerelease_specs.4.8.gz"),
            (RepositoryFormat::Rubygems, "versions"),
            (RepositoryFormat::Rubygems, "names"),
            (RepositoryFormat::Rubygems, "info/rails"),
            (RepositoryFormat::Rubygems, "api/v1/gems/rails.json"),
            (RepositoryFormat::Hex, "names"),
            (RepositoryFormat::Hex, "versions"),
            (RepositoryFormat::Hex, "packages/jason"),
            (RepositoryFormat::Pub, "api/packages/http"),
            (RepositoryFormat::Conan, "v2/conans/zlib/1.3/_/_/latest"),
            (RepositoryFormat::Conan, "v2/conans/zlib/1.3/_/_/revisions"),
            (
                RepositoryFormat::Conan,
                "v2/conans/zlib/1.3/_/_/revisions/abc/search",
            ),
            (
                RepositoryFormat::Conan,
                "v2/conans/zlib/1.3/_/_/revisions/abc/packages/def/latest",
            ),
            (
                RepositoryFormat::Conan,
                "v2/conans/zlib/1.3/_/_/revisions/abc/packages/def/revisions",
            ),
            (RepositoryFormat::Conan, "v2/conans/search?q=zlib%2A"),
            (
                RepositoryFormat::Conan,
                "v2/conans/zlib/1.3/_/_/revisions/abc/files",
            ),
            (
                RepositoryFormat::Conan,
                "v2/conans/zlib/1.3/_/_/revisions/abc/packages/def/revisions/ghi/files",
            ),
            (RepositoryFormat::Cran, "src/contrib/PACKAGES"),
            (RepositoryFormat::Cran, "src/contrib/PACKAGES.gz"),
        ];
        for (format, path) in listing {
            assert!(is_version_listing(&format, path), "{format:?} {path}");
        }
        let payload = [
            (RepositoryFormat::Debian, "pool/main/c/curl/curl_8.5.0-2_amd64.deb"),
            (RepositoryFormat::Debian, "pool/main/p/Packages"),
            (RepositoryFormat::Debian, "pool/main/p/by-hash/SHA256/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
            (RepositoryFormat::Debian, "dists/bookworm/main/binary-amd64/curl_8.5.0-2_amd64.deb"),
            (RepositoryFormat::Debian, "amd64/kubectl_1.34.0-1.1_amd64.deb"),
            (RepositoryFormat::Debian, "dists/bookworm/main/installer-amd64/current/images/netboot/netboot.tar.gz"),
            (RepositoryFormat::Debian, "dists/bookworm/main/binary-amd64/Packages.deb"),
            (RepositoryFormat::Debian, "dists/bookworm/main/binary-amd64/packages.gz"),
            (RepositoryFormat::Debian, "dists/bookworm/main/binary-amd64/Packages.diff/x.deb"),
            (RepositoryFormat::Debian, "dists/bookworm/main/i18n/Translation-"),
            (RepositoryFormat::Debian, "dists/bookworm/main/i18n/Translation-en.deb"),
            (RepositoryFormat::Debian, "dists/noble/main/dep11/icons-64x64.tar.gz.deb"),
            (RepositoryFormat::Debian, "dists/noble/main/icons-64x64.tar.gz"),
            (RepositoryFormat::Debian, "dists/noble/main/dep11/CID-Index-amd64.deb"),
            (RepositoryFormat::Debian, "dists/noble/main/binary-amd64/by-hash/SHA256/abc"),
            (RepositoryFormat::Debian, "dists/noble/main/binary-amd64/by-hash/SHA256/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.deb"),
            (RepositoryFormat::Debian, "dists/noble/main/binary-amd64/by-hash/MD5/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
            (RepositoryFormat::Debian, "dists//main/binary-amd64/Packages"),
            (RepositoryFormat::Debian, "dists/x/../../pool/main/Packages"),
            (RepositoryFormat::Debian, "dists/bookworm/main//Packages"),
            (RepositoryFormat::Rpm, "Packages/c/curl-8.5.0-1.el9.x86_64.rpm"),
            (RepositoryFormat::Rpm, "repodata/curl-8.5.0-1.el9.x86_64.rpm"),
            (RepositoryFormat::Rpm, "repodata/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef-primary.xml.gz.rpm"),
            (RepositoryFormat::Rpm, "repodata/.xml"),
            (RepositoryFormat::Rpm, "repodata/sub/primary.xml.gz"),
            (RepositoryFormat::Rpm, "repomd.xml"),
            (RepositoryFormat::Rpm, "REPODATA/repomd.xml"),
            (RepositoryFormat::Rpm, "repodata/REPOMD.XML"),
            (RepositoryFormat::Rpm, "Packages/../repodata/../evil.rpm"),
            (RepositoryFormat::Alpine, "v3.21/main/x86_64/curl-8.5.0-r0.apk"),
            (RepositoryFormat::Alpine, "v3.21/main/APKINDEX.tar.gz"),
            (RepositoryFormat::Alpine, "v3.21/main/x86_64/apkindex.tar.gz"),
            (RepositoryFormat::Alpine, "v3.21/../x86_64/APKINDEX.tar.gz"),
            (RepositoryFormat::Conda, "linux-64/numpy-2.0.0-py312_0.conda"),
            (RepositoryFormat::Conda, "linux-64/numpy-2.0.0-py312_0.tar.bz2"),
            (RepositoryFormat::Conda, "repodata.json"),
            (RepositoryFormat::Conda, "a/b/repodata.json"),
            (RepositoryFormat::Conda, "noarch/shards/abc.msgpack.zst"),
            (RepositoryFormat::Conda, "noarch/shards/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.conda"),
            (RepositoryFormat::Conda, "noarch/channeldata.json"),
            (RepositoryFormat::Helm, "charts/nginx-1.0.0.tgz"),
            (RepositoryFormat::Helm, "charts/index.yaml"),
            (RepositoryFormat::Helm, "Index.yaml"),
            (RepositoryFormat::HelmOci, "index.yaml"),
            (RepositoryFormat::Generic, "index.yaml"),
            (RepositoryFormat::Generic, "repodata/repomd.xml"),
            (RepositoryFormat::Maven, "dists/bookworm/InRelease"),
            (RepositoryFormat::Npm, "lodash/-/lodash-4.17.21.tgz"),
            (RepositoryFormat::Npm, "@babel/core/-/core-8.0.0.tgz"),
            (RepositoryFormat::Npm, ""),
            // Positive rules (#5933): these used to fail open.
            (RepositoryFormat::Npm, "lodash/-/lodash-4.17.21.tar.gz"),
            (RepositoryFormat::Npm, "lodash/-/lodash-4.17.21"),
            (RepositoryFormat::Npm, "@scope/pkg/-/pkg-1.0.0.bin"),
            (RepositoryFormat::Npm, "-/npm/v1/security/advisories/bulk"),
            (RepositoryFormat::Npm, "-/v1/search"),
            (RepositoryFormat::Npm, "pkg/download/pkg-1.0.0"),
            (RepositoryFormat::Pypi, "simple/foo/foo-1.0.tar.xz"),
            (RepositoryFormat::Pypi, "simple/foo/foo-1.0.exe"),
            (RepositoryFormat::Pypi, "simple/foo/foo-1.0.msi"),
            (RepositoryFormat::Pypi, "simple/foo/foo-1.0-1.noarch.rpm"),
            (RepositoryFormat::Pypi, "simple/foo/sub/foo-1.0.tar.gz"),
            (RepositoryFormat::Pypi, "simple//"),
            (RepositoryFormat::Pypi, "pypi/requests/json/extra"),
            (RepositoryFormat::Pypi, "pypi//json"),
            (RepositoryFormat::Pypi, "pypi/requests//json"),
            (RepositoryFormat::Pypi, "pypi/requests-2.32.0.tar.gz/json"),
            (RepositoryFormat::Pypi, "pypi/requests/latest/json"),
            (RepositoryFormat::Pypi, "pypi/requests/2.0%2f1/json"),
            (RepositoryFormat::Poetry, "simple/foo/foo-1.0.tar.xz"),
            (
                RepositoryFormat::Pypi,
                "packages/ab/cd/requests-2.32.0.tar.gz",
            ),
            (
                RepositoryFormat::Pypi,
                "simple/requests/requests-2.32.0-py3-none-any.whl",
            ),
            (
                RepositoryFormat::Pypi,
                "simple/requests/requests-2.32.0-py3-none-any.whl.metadata",
            ),
            (RepositoryFormat::Maven, "org/example/app/1.0/app-1.0.jar"),
            (RepositoryFormat::Maven, "org/example/app/1.0/app-1.0.pom"),
            (
                RepositoryFormat::Maven,
                "org/example/app/1.0-SNAPSHOT/app-1.0-SNAPSHOT.jar",
            ),
            (
                RepositoryFormat::Cargo,
                "api/v1/crates/serde/1.0.0/download",
            ),
            (RepositoryFormat::Cargo, "crates/serde/serde-1.0.0.crate"),
            (RepositoryFormat::Cargo, "se/rd/tokio"),
            (RepositoryFormat::Cargo, "3/t/syn"),
            (
                RepositoryFormat::Nuget,
                "v3/flatcontainer/serilog/2.10.0/serilog.2.10.0.nupkg",
            ),
            (
                RepositoryFormat::Nuget,
                "v3/flatcontainer/serilog/2.10.0/serilog.nuspec",
            ),
            (RepositoryFormat::Nuget, "v3/flatcontainer//index.json"),
            (RepositoryFormat::Nuget, "v3/registration/serilog/2.10.0.json"),
            (RepositoryFormat::Nuget, "v3/registration/serilog/page/1.0.0/.json"),
            (RepositoryFormat::Nuget, "v3/search/0123abcd"),
            (
                RepositoryFormat::Chocolatey,
                "v2/package/chocolatey/2.2.2/package.nupkg",
            ),
            (RepositoryFormat::Chocolatey, "v2/Packages__Id__git__"),
            (RepositoryFormat::Powershell, "v2/continuation/abc"),
            (RepositoryFormat::Npm, "v3/index.json"),
            (
                RepositoryFormat::Terraform,
                "hashicorp/azurerm/5.16.0/linux/amd64/terraform-provider-azurerm_5.16.0_linux_amd64.zip",
            ),
            (
                RepositoryFormat::Terraform,
                "v1/modules/acme/demo/aws/1.0.0/archive",
            ),
            (
                RepositoryFormat::Terraform,
                "v1/modules/acme/demo/aws/1.0.0/download",
            ),
            (RepositoryFormat::Terraform, "v1/providers/acme/demo/aws/versions"),
            (RepositoryFormat::Terraform, "v1/modules/acme/demo/versions"),
            (RepositoryFormat::Terraform, "v1/providers/acme//versions"),
            (RepositoryFormat::Terraform, "v1/providers/acme/demo-1.0.0.zip"),
            (RepositoryFormat::Terraform, "hashicorp/azurerm/versions"),
            (
                RepositoryFormat::Terraform,
                "v1/providers/hashicorp/azurerm/5.16.0/download/linux/amd64",
            ),
            (
                RepositoryFormat::Terraform,
                "mirror/v1/providers/hashicorp/azurerm/versions",
            ),
            (
                RepositoryFormat::Terraform,
                "mirror/v1/providers/a/b/1.0/download/linux/amd64/x",
            ),
            (RepositoryFormat::Terraform, "v1/modules/a/b/c/versions/x"),
            (RepositoryFormat::Nuget, "v2/Search___searchTerm__git_"),
            (RepositoryFormat::Nuget, "v2/Packages____filter_IsLatestVersion"),
            (RepositoryFormat::Nuget, "v2/FindPackagesByIdx"),
            (RepositoryFormat::Nuget, "v3/autocomplete/0123abcd"),
            (RepositoryFormat::Nuget, "v3/flatcontainer/x/y/index.json"),
            (RepositoryFormat::Nuget, "v3/registration/x/page/a/b/c.json"),
            (RepositoryFormat::Bower, "jquery"),
            (RepositoryFormat::Generic, "pkg/listing"),
            (
                RepositoryFormat::Docker,
                "v2/library/alpine/manifests/latest",
            ),
            // #7237: package files and per-version documents stay held
            (RepositoryFormat::Go, "github.com/user/repo/@v/v1.0.0.zip"),
            (RepositoryFormat::Go, "github.com/user/repo/@v/v1.0.0.mod"),
            (RepositoryFormat::Go, "github.com/user/repo/@v/.info"),
            (RepositoryFormat::Go, "github.com/user/repo/@v/list.zip"),
            (RepositoryFormat::Go, "@v/list"),
            (RepositoryFormat::Go, "@latest"),
            (RepositoryFormat::Go, "a/@v/list/@v/list"),
            (RepositoryFormat::Go, "a/../@v/list"),
            (RepositoryFormat::Go, "a//@v/list"),
            (RepositoryFormat::Go, "sumdb/sum.golang.org"),
            (RepositoryFormat::Go, "sumdb//latest"),
            (RepositoryFormat::Go, "@v/v1.0.0.info"),
            (
                RepositoryFormat::Composer,
                "dist/monolog/monolog/2.0.0/abc123.zip",
            ),
            (
                RepositoryFormat::Composer,
                "dist-pinned/monolog/monolog/2.0.0/abc123.zip",
            ),
            (RepositoryFormat::Composer, "p/a/b/c/d.json"),
            (RepositoryFormat::Composer, "p/a/b/.json"),
            (
                RepositoryFormat::Composer,
                "metadata-url/p2/monolog/monolog.zip",
            ),
            (RepositoryFormat::Composer, "metadata-url/p/monolog/x.json"),
            (RepositoryFormat::Composer, "lazy/monolog/monolog.json"),
            (RepositoryFormat::Composer, "dist/monolog/monolog/abc123.zip"),
            (RepositoryFormat::Composer, "p2/monolog/monolog.zip"),
            (RepositoryFormat::Composer, "p2/monolog/.json"),
            (RepositoryFormat::Composer, "p2/monolog/monolog/x.json"),
            (RepositoryFormat::Composer, "p2/../dist/x.json"),
            (RepositoryFormat::Composer, "dist/packages.json"),
            (RepositoryFormat::Rubygems, "gems/rails-7.1.0.gem"),
            (
                RepositoryFormat::Rubygems,
                "quick/Marshal.4.8/rails-7.1.0.gemspec.rz",
            ),
            (RepositoryFormat::Rubygems, "info/rails/x"),
            (RepositoryFormat::Rubygems, "api/v1/gems/rails.gem"),
            (RepositoryFormat::Rubygems, "gems/specs.4.8.gz"),
            (RepositoryFormat::Hex, "tarballs/jason-1.4.0.tar"),
            (RepositoryFormat::Hex, "packages/jason/1.4.0"),
            (RepositoryFormat::Hex, "packages/"),
            (RepositoryFormat::Pub, "packages/http/versions/1.2.0.tar.gz"),
            (RepositoryFormat::Pub, "api/packages/http/versions/1.2.0"),
            (RepositoryFormat::Pub, "api/archives/http-1.2.0.tar.gz"),
            (
                RepositoryFormat::Conan,
                "v2/conans/zlib/1.3/_/_/revisions/abc/files/conan_sources.tgz",
            ),
            (
                RepositoryFormat::Conan,
                "v2/conans/zlib/1.3/_/_/revisions/abc/files/latest",
            ),
            (
                RepositoryFormat::Conan,
                "v2/conans/zlib/1.3/_/_/revisions/abc/packages/def/revisions/ghi/files/conan_package.tgz",
            ),
            (RepositoryFormat::Conan, "v2/conans/search"),
            (RepositoryFormat::Conan, "v2/conans/zlib"),
            (RepositoryFormat::Conan, "v2/conans/zlib/1.3/_/latest"),
            (RepositoryFormat::Cran, "src/contrib/Rcpp_1.0.12.tar.gz"),
            (RepositoryFormat::Cran, "src/contrib/Archive/Rcpp/PACKAGES"),
            (
                RepositoryFormat::Cran,
                "bin/windows/contrib/4.3/Rcpp_1.0.12.zip",
            ),
            (RepositoryFormat::Generic, "packages.json"),
        ];
        for (format, path) in payload {
            assert!(!is_version_listing(&format, path), "{format:?} {path}");
        }
    }
    use chrono::Duration;

    // ----- is_explicitly_mutable_index(): release-immutability oracle ------
    //
    // Only a format's genuine in-place index/pointer is an "explicitly mutable
    // index"; every versioned artifact and every default-format coordinate is a
    // protected release coordinate (NOT an explicit mutable index).
    #[test]
    fn explicitly_mutable_index_only_for_real_index_files() {
        use RepositoryFormat::*;
        // Real mutable index files -> true (re-upload of different bytes allowed).
        assert!(is_explicitly_mutable_index(
            &Maven,
            "com/x/app/maven-metadata.xml"
        ));
        assert!(is_explicitly_mutable_index(&Pypi, "simple/requests/"));
        assert!(is_explicitly_mutable_index(&Npm, "left-pad"));
        // A NON-UNIQUE SNAPSHOT artifact is redeployed in place -> true.
        assert!(is_explicitly_mutable_index(
            &Maven,
            "com/x/app/1.0-SNAPSHOT/app-1.0-SNAPSHOT.jar"
        ));
        // Versioned / content-addressed artifacts -> false (protected).
        assert!(!is_explicitly_mutable_index(
            &Maven,
            "com/x/app/1.0.0/app-1.0.0.jar"
        ));
        // GHSA-2f3m-rx6c-qp6f: an extension the cache classifier does not
        // list is still a release file under a release version.
        for path in [
            "com/x/app/1.0/app-1.0.hpi",
            "com/x/app/1.0/app-1.0-cyclonedx.json",
            "com/x/app/1.0/app-1.0.xml",
        ] {
            assert!(!is_explicitly_mutable_index(&Maven, path), "{path}");
            assert!(!is_explicitly_mutable_index(&Gradle, path), "{path}");
        }
        assert!(!is_explicitly_mutable_index(
            &Sbt,
            "com.example/lib_2.13/1.0.0/ivy-1.0.0.xml"
        ));
        assert!(is_explicitly_mutable_index(
            &Sbt,
            "com.example/lib_2.13/1.0.0-SNAPSHOT/ivy-1.0.0-SNAPSHOT.xml"
        ));
        assert!(is_explicitly_mutable_index(
            &Maven,
            "com/x/app/maven-metadata.xml.sha1"
        ));
        assert!(!is_explicitly_mutable_index(
            &Npm,
            "left-pad/-/left-pad-1.0.0.tgz"
        ));
        // Conan revision-file coordinates are rewritten in place within a
        // revision (re-upload of different bytes is legitimate), so they are
        // treated as mutable -> true (the swap guard is a no-op for conan).
        assert!(is_explicitly_mutable_index(
            &Conan,
            "relib/1.0/_/_/revisions/rev1/files/conanfile.py"
        ));
        // #4889: protobuf's `_labels` index moves with every label update;
        // commit bundles stay immutable.
        assert!(is_explicitly_mutable_index(
            &Protobuf,
            "modules/acme/widgets/_labels"
        ));
        assert!(!is_explicitly_mutable_index(
            &Protobuf,
            "modules/acme/widgets/commits/abc123"
        ));
        // Debian: dists/ indices are mutable indexes; pool/ and by-hash/
        // artifacts are protected release coordinates.
        assert!(is_explicitly_mutable_index(
            &Debian,
            "dists/bookworm/main/binary-amd64/Packages"
        ));
        assert!(!is_explicitly_mutable_index(
            &Debian,
            "pool/main/a/apt/apt_2.5.3_amd64.deb"
        ));
        assert!(!is_explicitly_mutable_index(
            &Debian,
            "dists/bookworm/by-hash/SHA256/abc123def"
        ));
        // Default-format families have NO in-place index at a coordinate; every
        // stored path is a release coordinate -> always false (protected).
        for f in [Generic, Nuget, Composer, Go, Helm] {
            assert!(
                !is_explicitly_mutable_index(&f, "anything/1.0.0/file.bin"),
                "{f:?} coordinates must be treated as release coordinates"
            );
        }
    }

    // ----- classify(): per-format immutable-vs-mutable table (#1611 §2.1) ---

    /// #3459 F1. The SNAPSHOT guard keys off the path COMPONENT and exempts
    /// only a RESOLVED unique snapshot, so both layouts are covered and the
    /// timestamped exemption is not widened.
    ///
    /// Asserted in both directions on purpose: a rule that simply made
    /// everything under a `-SNAPSHOT` directory mutable would pass the first
    /// half and silently destroy the unique-snapshot behaviour Maven relies
    /// on, and the timestamped rows below are what stops that.
    #[test]
    fn snapshot_directory_is_mutable_in_every_layout_but_a_resolved_one_is_not() {
        // Mutable: the revision is in the directory, whatever the filename.
        for path in [
            // Ivy default pattern (`Resolver.ivyStylePatterns`).
            "org.example/mylib/1.0.0-SNAPSHOT/jars/mylib.jar",
            "org.example/mylib/1.0.0-SNAPSHOT/srcs/mylib-sources.jar",
            "org.example/mylib/1.0.0-SNAPSHOT/docs/mylib-javadoc.jar",
            // Ivy with the sbt cross-version segments.
            "org.example/mylib/scala_2.13/sbt_1.0/1.0.0-SNAPSHOT/jars/mylib.jar",
            // Maven layout, filename repeating the version (already covered
            // before this change — kept so the old behaviour is pinned too).
            "com/example/app/1.0-SNAPSHOT/app-1.0-SNAPSHOT.jar",
            // A trailing snapshot directory with no slash after it.
            "com/example/app/1.0-SNAPSHOT",
            // Not an artifact at all, under a snapshot directory.
            "com/example/app/1.0-SNAPSHOT/index.html",
        ] {
            assert!(
                !classify(&RepositoryFormat::Sbt, path).is_immutable(),
                "{path} lives under a -SNAPSHOT directory and is republished \
                 in place, so it must never be cached as immutable"
            );
        }

        // Immutable: a RESOLVED unique snapshot names one deployment.
        for path in [
            "com/example/app/1.0-SNAPSHOT/app-1.0-20240101.120000-3.jar",
            "com/example/app/1.0-SNAPSHOT/app-1.0-20240101.120000-3.jar.sha1",
            "com/example/app/1.0-SNAPSHOT/app-1.0-20240101.120000-3.pom.asc",
            "org.example/mylib/1.0.0-SNAPSHOT/jars/mylib-20240101.120000-7.jar",
        ] {
            assert!(
                classify(&RepositoryFormat::Maven, path).is_immutable(),
                "{path} carries a resolved unique-snapshot timestamp, so it \
                 names exactly one deployment and must stay immutable"
            );
        }

        // A released coordinate is untouched by any of this.
        assert!(classify(
            &RepositoryFormat::Maven,
            "com/example/app/1.0.0/app-1.0.0.jar"
        )
        .is_immutable());
        // A component that merely CONTAINS the token is not a snapshot
        // directory, exactly as the pre-#3459 substring test had it.
        assert!(classify(
            &RepositoryFormat::Maven,
            "com/example/app/1.0-snapshot-rc1/app-1.0-rc1.jar"
        )
        .is_immutable());
    }

    /// The unique-snapshot stamp is `-YYYYMMDD.HHMMSS-<build>`. Near-misses
    /// must NOT be read as one: each would otherwise re-open F1 for a filename
    /// that happens to contain digits.
    #[test]
    fn unique_snapshot_timestamp_recognises_only_the_real_shape() {
        for leaf in [
            "app-1.0-20240101.120000-3.jar",
            "app-1.0-20240101.120000-12.jar",
            "mylib-20240101.120000-7.jar",
        ] {
            assert!(
                has_unique_snapshot_timestamp(leaf),
                "{leaf} carries a unique-snapshot stamp"
            );
        }
        for leaf in [
            "mylib.jar",
            "app-1.0-SNAPSHOT.jar",
            "app-2024010.120000-3.jar",  // 7 date digits
            "app-20240101.12000-3.jar",  // 5 time digits
            "app-20240101-120000-3.jar", // separator is not a dot
            "app-20240101.120000.3.jar", // build separator is not a dash
            "app-20240101.120000-.jar",  // no build number
            "app-20240101.120000",       // truncated, no build part
        ] {
            assert!(
                !has_unique_snapshot_timestamp(leaf),
                "{leaf} is NOT a unique-snapshot stamp and must not exempt a \
                 snapshot directory from the mutable rule"
            );
        }
    }

    /// #7310: a Terraform module version's archive is kept forever, nothing
    /// else a Terraform Remote caches is
    #[test]
    fn terraform_module_archive_is_immutable_7310() {
        let tf = RepositoryFormat::Terraform;
        assert_eq!(
            classify(
                &tf,
                "v1/modules/terraform-aws-modules/vpc/aws/5.0.0/archive"
            ),
            Mutability::Immutable
        );
        for mutable in [
            "v1/modules/terraform-aws-modules/vpc/aws/versions",
            "v1/modules/terraform-aws-modules/vpc/aws/5.0.0/download",
            "v1/modules/terraform-aws-modules/vpc/aws/5.0.0",
            "v1/modules/a//aws/5.0.0/archive",
            "v1/modules/a/b/aws/5.0.0/archive/x",
            "v1/providers/hashicorp/aws/versions",
        ] {
            assert_eq!(
                classify(&tf, mutable),
                Mutability::mutable_default(),
                "{mutable}"
            );
        }
        assert_eq!(
            classify(
                &RepositoryFormat::Generic,
                "v1/modules/a/b/aws/5.0.0/archive"
            ),
            Mutability::mutable_default()
        );
    }

    /// #5253: MCP registry paths are never immutable; the listing and version
    /// lists always revalidate, one exact version document lives an hour.
    #[test]
    fn mcp_registry_paths_classify() {
        use RepositoryFormat::Mcp;
        let ttl = |p: &str| match classify(&Mcp, p) {
            Mutability::Mutable { default_ttl_secs } => default_ttl_secs,
            Mutability::Immutable => panic!("{p} must not be immutable"),
        };
        assert_eq!(ttl("v0.1/servers?limit=100&cursor=abc"), 0);
        assert_eq!(ttl("v0.1/servers"), 0);
        assert_eq!(ttl("v0/servers/com.acme%2Fx/versions"), 0);
        assert_eq!(ttl("v0.1/servers/com.acme%2Fx/versions/latest"), 0);
        assert_eq!(
            ttl("v0.1/servers/com.acme%2Fx/versions/1.0.0"),
            MCP_VERSION_DOCUMENT_TTL_SECS
        );
        assert_eq!(ttl("v0.1/ping"), 0);
        assert_eq!(ttl("other/path"), MUTABLE_DEFAULT_TTL_SECS);
        assert!(!is_explicitly_mutable_index(&Mcp, "v0.1/servers"));
    }

    /// `(format, path, expected_immutable)` rows straight from the §2.1 table.
    fn classify_cases() -> Vec<(RepositoryFormat, &'static str, bool)> {
        use RepositoryFormat::*;
        vec![
            // Maven: versioned artifacts immutable, metadata mutable.
            (Maven, "com/example/app/1.0.0/app-1.0.0.jar", true),
            (Maven, "com/example/app/1.0.0/app-1.0.0.pom", true),
            (Maven, "com/example/app/1.0.0/app-1.0.0.jar.sha1", true),
            (Maven, "com/example/app/1.0.0/app-1.0.0.jar.md5", true),
            (Maven, "com/example/app/1.0.0/app-1.0.0-sources.jar", true),
            (Maven, "com/example/app/maven-metadata.xml", false),
            (Maven, "com/example/app/maven-metadata.xml.sha1", false),
            (
                Maven,
                "com/example/app/1.0-SNAPSHOT/app-1.0-20240101.120000-3.jar",
                true,
            ),
            // Non-unique SNAPSHOT artifacts keep the literal `-SNAPSHOT` token
            // in the filename and are redeployed in place -> mutable, along
            // with their checksum sidecars and secondary artifacts.
            (
                Maven,
                "com/example/app/1.0-SNAPSHOT/app-1.0-SNAPSHOT.jar",
                false,
            ),
            (
                Maven,
                "com/example/app/1.0-SNAPSHOT/app-1.0-SNAPSHOT.pom",
                false,
            ),
            (
                Maven,
                "com/example/app/1.0-SNAPSHOT/app-1.0-SNAPSHOT-sources.jar",
                false,
            ),
            (
                Maven,
                "com/example/app/1.0-SNAPSHOT/app-1.0-SNAPSHOT.jar.sha1",
                false,
            ),
            // #3459 F1: Ivy's default pattern keeps the revision in the
            // DIRECTORY only, so the leaf carries no `-SNAPSHOT` token. Before
            // the component-wise test these read as released coordinates and
            // were cached forever, and `evaluate` short-circuits Immutable to
            // Fresh without consulting `expires_at` — so a republished
            // snapshot was never re-fetched.
            (
                Sbt,
                "org.example/mylib/1.0.0-SNAPSHOT/jars/mylib.jar",
                false,
            ),
            (
                Sbt,
                "org.example/mylib/scala_2.13/sbt_1.0/1.0.0-SNAPSHOT/jars/mylib.jar",
                false,
            ),
            (Sbt, "org.example/mylib/1.0.0-SNAPSHOT/ivys/ivy.xml", false),
            (Maven, "com/example/app/1.0-SNAPSHOT/lib/helper.jar", false),
            // A RESOLVED unique snapshot still names exactly one deployment
            // and MUST stay immutable — including in the Ivy layout, and
            // including its sidecars. This is the direction the new rule must
            // not over-correct.
            (
                Sbt,
                "org.example/mylib/1.0.0-SNAPSHOT/jars/mylib-20240101.120000-7.jar",
                true,
            ),
            (
                Maven,
                "com/example/app/1.0-SNAPSHOT/app-1.0-20240101.120000-3.jar.sha1",
                true,
            ),
            (Gradle, "org/foo/bar/2.1/bar-2.1.jar", true),
            (Sbt, "org/foo/bar/maven-metadata.xml", false),
            // PyPI: index mutable, package files immutable.
            (Pypi, "simple/requests/", false),
            (Pypi, "simple/", false),
            (Pypi, "simple", false),
            (
                Pypi,
                "packages/source/r/requests/requests-2.31.0.tar.gz",
                true,
            ),
            (
                Pypi,
                "simple/requests/requests-2.31.0-py3-none-any.whl",
                true,
            ),
            // PEP 658 sidecar: immutable with the distribution it describes.
            (
                Pypi,
                "simple/requests/requests-2.31.0-py3-none-any.whl.metadata",
                true,
            ),
            (
                Pypi,
                "simple/requests/requests-2.31.0.tar.gz.metadata",
                true,
            ),
            // `.metadata` on a non-distribution leaf stays mutable: the strip
            // must not promote an arbitrary path to cache-forever.
            (Pypi, "simple/requests/index.html.metadata", false),
            (Pypi, "simple/requests/.metadata", false),
            (Poetry, "simple/black/", false),
            (Jupyter, "simple/jupyterlab-git/", false),
            (
                Jupyter,
                "simple/jupyterlab-git/jupyterlab_git-0.51.0-py3-none-any.whl",
                true,
            ),
            // Jupyter speaks the simple protocol, so it has genuine sidecars.
            (
                Jupyter,
                "simple/jupyterlab-git/jupyterlab_git-0.51.0-py3-none-any.whl.metadata",
                true,
            ),
            // Conda shares `classify_pypi` but NOT the PEP 658 protocol
            // (#3356 item 2): its packages stay immutable, while a leaf merely
            // SHAPED like a sidecar must not inherit that — there is no
            // resource in the repodata protocol it could legitimately be.
            (Conda, "linux-64/numpy-1.26.4-py312.conda", true),
            (Conda, "linux-64/numpy-1.26.4-py312.tar.bz2", true),
            (Conda, "linux-64/repodata.json", false),
            (Conda, "linux-64/numpy-1.26.4-py312.conda.metadata", false),
            (Conda, "linux-64/numpy-1.26.4-py312.tar.bz2.metadata", false),
            // CEP-16 (#4577): a shard is content-addressed and immutable in
            // both published layouts (`shards/` as prefix.dev serves it, and
            // beside the index as conda.anaconda.org does); the shard index
            // is rewritten in place.
            (
                Conda,
                "noarch/shards/95f5d933b0b2eb6b655f89936ae28ffc2f2f4b90f0365b773d09e4562f25a233.msgpack.zst",
                true,
            ),
            (
                Conda,
                "noarch/95f5d933b0b2eb6b655f89936ae28ffc2f2f4b90f0365b773d09e4562f25a233.msgpack.zst",
                true,
            ),
            (Conda, "noarch/repodata_shards.msgpack.zst", false),
            (Conda, "noarch/shards/not-a-hash.msgpack.zst", false),
            // npm: packument mutable, tarball immutable.
            (Npm, "lodash", false),
            (Npm, "@types/node", false),
            (Npm, "lodash/-/lodash-4.17.21.tgz", true),
            (Npm, "@babel/core/-/core-7.0.0.tgz", true),
            // A `.tgz` NOT under a `/-/` segment is NOT a canonical package
            // tarball: it must fall through to mutable, never cached forever.
            (Npm, "lodash/lodash-4.17.21.tgz", false),
            (Npm, "some/weird/attachment.tgz", false),
            (Yarn, "react/-/react-18.2.0.tgz", true),
            (Yarn, "react", false),
            // OCI: digest immutable, tag mutable.
            (Docker, "v2/library/nginx/blobs/sha256:abc123def456", true),
            (
                Docker,
                "v2/library/nginx/manifests/sha256:abc123def456",
                true,
            ),
            (Docker, "v2/library/nginx/manifests/latest", false),
            (Docker, "v2/library/nginx/manifests/1.25.3", false),
            (Docker, "v2/library/nginx/tags/list", false),
            (Oras, "v2/myorg/chart/blobs/sha256:deadbeef", true),
            // Cargo: index mutable, crate immutable.
            (Cargo, "config.json", false),
            (Cargo, "lo/da/lodash", false),
            (Cargo, "api/v1/crates/serde/1.0.0/download", false),
            (Cargo, "crates/serde/serde-1.0.0.crate", true),
            (Cargo, "registry/crates/tokio/tokio-1.0.0.crate", true),
            // A `.crate` suffix outside the crate store (no `crates/` segment)
            // is no longer blindly immutable: revalidate instead.
            (Cargo, "weird/path/something.crate", false),
            (Cargo, "serde-1.0.0.crate", false),
            // A segment that merely ends in `crates` must not be mistaken for
            // the crate store via a loose substring match: revalidate.
            (Cargo, "mycrates/serde-1.0.0.crate", false),
            // Debian: by-hash and pool immutable; dists indices mutable.
            (Debian, "dists/bookworm/by-hash/SHA256/abc123def456", true),
            (
                Debian,
                "dists/bookworm/main/binary-amd64/by-hash/SHA256/abc",
                true,
            ),
            (Debian, "pool/main/a/apt/apt_2.5.3_amd64.deb", true),
            (Debian, "pool/main/a/apt/apt_2.5.3.dsc", true),
            (Debian, "pool/main/a/apt/apt_2.5.3.orig.tar.xz", true),
            (Debian, "pool/main/a/apt/apt_2.5.3.debian.tar.xz", true),
            (Debian, "dists/bookworm/InRelease", false),
            (Debian, "dists/bookworm/Release", false),
            (Debian, "dists/bookworm/Release.gpg", false),
            (Debian, "dists/bookworm/main/binary-amd64/Packages", false),
            (
                Debian,
                "dists/bookworm/main/binary-amd64/Packages.gz",
                false,
            ),
            (Debian, "dists/bookworm/i18n/Translation-en.bz2", false),
            (Debian, "dists/bookworm/main/source/Sources.xz", false),
            (Debian, "dists/bookworm/main/Contents-amd64.gz", false),
            // #4619 flat repository (`deb <uri> /`): the indices at the root
            // are rewritten in place, the packages next to them are pinned.
            (Debian, "InRelease", false),
            (Debian, "Release.gpg", false),
            (Debian, "Packages.gz", false),
            (Debian, "amd64/kubectl_1.34.0-1.1_amd64.deb", true),
            (Debian, "foo_1.0_all.deb", true),
            (Debian, "by-hash/SHA256/abc123def456", true),
            // NuGet: the files of one package version are immutable; the
            // service index, version lists, registrations and queries are not.
            (
                Nuget,
                "v3/flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg",
                true,
            ),
            (
                Nuget,
                "v3/flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.nuspec",
                true,
            ),
            (
                Nuget,
                "/v3/flatcontainer/Newtonsoft.Json/13.0.3/Newtonsoft.Json.13.0.3.nupkg",
                true,
            ),
            (
                Nuget,
                "v3/flatcontainer/serilog/4.0.0-dev-02108/serilog.4.0.0-dev-02108.nupkg",
                true,
            ),
            (Nuget, "v2/package/newtonsoft.json/13.0.3/package.nupkg", true),
            (Chocolatey, "v2/package/chocolatey/2.2.2/package.nupkg", true),
            (
                Powershell,
                "v3/flatcontainer/pester/5.6.1/pester.5.6.1.nupkg",
                true,
            ),
            (Nuget, "v3/index.json", false),
            (Nuget, "v3/flatcontainer/newtonsoft.json/index.json", false),
            (Nuget, "v3/registration/newtonsoft.json/index.json", false),
            (
                Nuget,
                "v3/registration/newtonsoft.json/page/13.0.1/13.0.3.json",
                false,
            ),
            (Nuget, "v3/search/0f1e2d3c", false),
            (Nuget, "v3/autocomplete/0f1e2d3c", false),
            (Nuget, "v2/FindPackagesById__id_newtonsoft.json_", false),
            (Nuget, "v2/continuation/0f1e2d3c", false),
            // Not the file of that version, or not a flat-container shape.
            (
                Nuget,
                "v3/flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.2.nupkg",
                false,
            ),
            (
                Nuget,
                "v3/flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.snupkg",
                false,
            ),
            (
                Nuget,
                "v3/flatcontainer/newtonsoft.json/13.0.3/extra/newtonsoft.json.13.0.3.nupkg",
                false,
            ),
            (Nuget, "v3/flatcontainer//13.0.3/.13.0.3.nupkg", false),
            (Nuget, "v2/package/newtonsoft.json/13.0.3", false),
            // The hosted artifact path keeps its current (mutable) class.
            (
                Nuget,
                "newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg",
                false,
            ),
            // GitHub-shaped paths must not change generic write permissions.
            (
                Generic,
                "myorg/myapp/releases/download/v1.0/app.tar.gz",
                false,
            ),
            // Unknown / other formats: conservative mutable default.
            (Generic, "whatever/file.bin", false),
            // Go: canonical versions under `@v/` are pinned by the checksum
            // database; the list, `@latest` and non-canonical queries are not.
            (Go, "github.com/foo/bar/@v/v1.0.0.zip", true),
            (Go, "github.com/foo/bar/@v/v1.0.0.mod", true),
            (Go, "github.com/foo/bar/@v/v1.0.0.info", true),
            (
                Go,
                "go.opencensus.io/@v/v0.1.1-0.20171103154506-982329095285.mod",
                true,
            ),
            (Go, "github.com/foo/bar/@v/v2.0.0+incompatible.zip", true),
            (Go, "github.com/!burnt!sushi/toml/@v/v1.3.2.zip", true),
            (Go, "github.com/foo/bar/@v/list", false),
            // Go checksum database under the Go repository (#5344): tiles and
            // a lookup of a canonical version are pinned, the signed tree head
            // moves.
            (Go, "sumdb/sum.golang.org/tile/8/0/000", true),
            (Go, "sumdb/sum.golang.org/tile/8/1/x001/234.p/17", true),
            (Go, "sumdb/sum.golang.org/tile/8/data/x123/456", true),
            (Go, "sumdb/sum.golang.org/lookup/golang.org/x/text@v0.14.0", true),
            (Go, "sumdb/sum.golang.org/lookup/github.com/!azure/sdk@v1.2.3-!r!c1", true),
            (Go, "sumdb/sum.golang.org/latest", false),
            (Go, "sumdb/sum.golang.org/lookup/golang.org/x/text@master", false),
            (Go, "sumdb/sum.golang.org/lookup/golang.org/x/text", false),
            (Go, "sumdb/sum.golang.org/supported", false),
            (Go, "sumdb/sum.golang.org", false),
            (Go, "github.com/foo/bar/@latest", false),
            (Go, "github.com/foo/bar/@v/master.info", false),
            (Go, "github.com/foo/bar/@v/v1.2.info", false),
            (Go, "github.com/foo/bar/@v/v1.02.3.mod", false),
            (Go, "github.com/foo/bar/@v/v1.0.0.txt", false),
            // Bazel registry (#2858): versioned files immutable, the
            // registry config and per-module version list mutable.
            (Bazel, "bazel_registry.json", false),
            (Bazel, "modules/rules_cc/metadata.json", false),
            (Bazel, "modules/rules_cc/0.1.1/MODULE.bazel", true),
            (Bazel, "modules/rules_cc/0.1.1/source.json", true),
            (Bazel, "modules/rules_cc/0.1.1/patches/fix.patch", true),
            (Bazel, "modules/rules_cc", false),
            // Agent Plugins Remote (#5289): the content-addressed archive
            // cache path is immutable; the hosted artifact path, the documents
            // and a malformed digest segment are not.
            (
                AgentPlugins,
                "deploy-tools/1.2.0/6bfa000000000000000000000000000000000000000000000000000000000000/deploy-tools-1.2.0.zip",
                true,
            ),
            (
                AgentPlugins,
                "deploy-tools/2.0.0-rc.1/6BFA000000000000000000000000000000000000000000000000000000000000/deploy-tools-2.0.0-rc.1.zip",
                true,
            ),
            (AgentPlugins, "deploy-tools/1.2.0/deploy-tools-1.2.0.zip", false),
            (
                AgentPlugins,
                "deploy-tools/1.2.0/6bfa00000000000000000000000000000000000000000000000000000000000/deploy-tools-1.2.0.zip",
                false,
            ),
            (
                AgentPlugins,
                "deploy-tools/1.2.0/6bfa000000000000000000000000000000000000000000000000000000000000/other-1.2.0.zip",
                false,
            ),
            (AgentPlugins, "marketplace.json", false),
            (AgentPlugins, "claude-marketplace.json", false),
            (AgentPlugins, "deploy-tools/index.json", false),
        ]
    }

    #[test]
    fn github_mirror_cache_is_finite_and_format_scoped() {
        let assets = [
            "cli/cli/releases/download/v2.62.0/gh.tar.gz",
            "/jqlang/jq/releases/download/jq-1.7.1/jq-linux-amd64",
            "owner/repo/releases/download/v1/subdir/asset",
            "owner/repo/releases/download/v1/sha256sum.txt",
            // #3658: the GitHub API release-by-tag lookup (api.github.com
            // proxied through a `github` remote) gets the same lifetime.
            "repos/cli/cli/releases/tags/v1",
            "/repos/jqlang/jq/releases/tags/jq-1.7.1",
        ];
        let other = [
            "cli/cli/releases/latest/download/gh.tar.gz",
            "cli/cli/releases/download/v1",
            "cli/cli/releases/download//asset",
            "mirror/cli/cli/releases/download/v1/asset",
            // #3658 negatives: the paginated list, `latest`, a missing tag,
            // extra segments and other API shapes keep the short default.
            "repos/cli/cli/releases",
            "repos/cli/cli/releases/latest",
            "repos/cli/cli/releases/tags",
            "repos/cli/cli/releases/tags/",
            "repos/cli/cli/releases/tags/v1/assets",
            "repos//cli/releases/tags/v1",
            "repos/cli/cli/releases/12345",
            "repos/cli/cli/tags/v1",
            "orgs/cli/cli/releases/tags/v1",
            "file.bin",
        ];
        for format in [
            RepositoryFormat::Github,
            RepositoryFormat::Mise,
            RepositoryFormat::Aqua,
        ] {
            for path in assets {
                let classification = classify(&format, path);
                assert_eq!(
                    classification,
                    Mutability::Mutable {
                        default_ttl_secs: GITHUB_RELEASE_TTL_SECS
                    }
                );
                assert!(!is_explicitly_mutable_index(&format, path));
                let expiry = Utc::now();
                let entry = CacheEntry {
                    mutability: classification,
                    expires_at: expiry,
                    negative_cached_until: None,
                };
                assert_eq!(
                    evaluate(Some(&entry), expiry - chrono::Duration::seconds(1)),
                    Freshness::Fresh
                );
                assert_eq!(evaluate(Some(&entry), expiry), Freshness::Stale);
                assert_eq!(
                    classify(&RepositoryFormat::Generic, path),
                    Mutability::mutable_default()
                );
            }
            for path in other {
                assert_eq!(
                    classify(&format, path),
                    Mutability::mutable_default(),
                    "{format:?}: {path}"
                );
            }
        }
    }

    /// #3658 / #3832 / #2667 precedence rule: an operator override replaces
    /// the classifier default on every mutable path (shorter or longer than
    /// the default, including the GitHub-release lifetime) and never touches
    /// an immutable one.
    #[test]
    fn ttl_override_replaces_mutable_defaults_and_never_touches_immutable() {
        let tag_lookup = classify(&RepositoryFormat::Github, "repos/o/r/releases/tags/v1");
        assert_eq!(tag_lookup.write_ttl_secs(), GITHUB_RELEASE_TTL_SECS);
        assert_eq!(tag_lookup.with_ttl_override(Some(60)).write_ttl_secs(), 60);
        assert_eq!(tag_lookup.with_ttl_override(None), tag_lookup);
        assert_eq!(
            Mutability::mutable_default()
                .with_ttl_override(Some(86_400))
                .write_ttl_secs(),
            86_400
        );
        assert_eq!(
            Mutability::Immutable.with_ttl_override(Some(60)),
            Mutability::Immutable
        );
        // Bounded so a hand-edited row cannot overflow `now + ttl`; a
        // non-positive value (expire immediately) passes through.
        assert_eq!(
            Mutability::mutable_default()
                .with_ttl_override(Some(i64::MAX))
                .write_ttl_secs(),
            MAX_CACHE_TTL_SECS
        );
        assert_eq!(
            Mutability::mutable_default()
                .with_ttl_override(Some(i64::MIN))
                .write_ttl_secs(),
            -MAX_CACHE_TTL_SECS
        );
        assert_eq!(
            Mutability::mutable_default()
                .with_ttl_override(Some(-7200))
                .write_ttl_secs(),
            -7200
        );
        // The override ceiling IS the immutable lifetime (#2667).
        assert_eq!(Mutability::Immutable.write_ttl_secs(), MAX_CACHE_TTL_SECS);
    }

    /// #3832: lowering the TTL is retroactive for mutable entries, raising it
    /// is not, and immutable entries keep their stamp.
    #[test]
    fn effective_expiry_clamps_mutable_entries_to_the_current_ttl() {
        let cached_at = Utc::now() - chrono::Duration::hours(1);
        let thirty_days = cached_at + chrono::Duration::days(30);
        let ttl = |secs| Mutability::Mutable {
            default_ttl_secs: secs,
        };

        // Written under 30 days, TTL now 300 s: expired 55 minutes ago.
        let lowered = effective_expires_at(ttl(300), cached_at, thirty_days);
        assert_eq!(lowered, cached_at + chrono::Duration::seconds(300));
        let entry = CacheEntry {
            mutability: ttl(300),
            expires_at: lowered,
            negative_cached_until: None,
        };
        assert_eq!(evaluate(Some(&entry), Utc::now()), Freshness::Stale);

        // Unchanged TTL: the stamp stands.
        assert_eq!(
            effective_expires_at(ttl(30 * 86_400), cached_at, thirty_days),
            thirty_days
        );
        // Raised TTL: still capped by the stamp until the next revalidation.
        let short_stamp = cached_at + chrono::Duration::seconds(300);
        assert_eq!(
            effective_expires_at(ttl(86_400), cached_at, short_stamp),
            short_stamp
        );
        // Negative override: already expired.
        assert!(effective_expires_at(ttl(-7200), cached_at, thirty_days) < cached_at);
        // Immutable: the stamp, whatever it is.
        assert_eq!(
            effective_expires_at(Mutability::Immutable, cached_at, short_stamp),
            short_stamp
        );
        // A TTL chrono cannot represent falls back to the stamp, never panics.
        assert_eq!(
            effective_expires_at(ttl(i64::MAX), cached_at, thirty_days),
            thirty_days
        );
        assert_eq!(
            effective_expires_at(
                ttl(MAX_CACHE_TTL_SECS),
                DateTime::<Utc>::MAX_UTC,
                thirty_days
            ),
            thirty_days
        );
    }

    #[test]
    fn classify_matches_table() {
        for (format, path, expect_immutable) in classify_cases() {
            let m = classify(&format, path);
            assert_eq!(
                m.is_immutable(),
                expect_immutable,
                "classify({format:?}, {path:?}) = {m:?}, expected immutable={expect_immutable}"
            );
        }
    }

    #[test]
    fn classify_leading_slash_is_normalized() {
        assert_eq!(
            classify(&RepositoryFormat::Maven, "/com/example/app/1.0/app-1.0.jar"),
            Mutability::Immutable
        );
    }

    #[test]
    fn classify_unknown_path_defaults_mutable() {
        // An unrecognized Maven leaf must NOT be misclassified immutable.
        assert!(!classify(&RepositoryFormat::Maven, "com/example/app/").is_immutable());
        assert!(!classify(&RepositoryFormat::Cargo, "weird/index/path").is_immutable());
    }

    const HF_SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    /// #5283: `(path, expected)` for every row of the issue's table, with one-
    /// and two-segment model ids and the `refs%2Fpr%2F1` encoding.
    fn huggingface_cases() -> Vec<(String, HfPath)> {
        let mut cases = Vec::new();
        for id in ["gpt2", "sentence-transformers/all-MiniLM-L6-v2"] {
            let pinned = [
                format!("{id}/resolve/{HF_SHA}/model.safetensors"),
                format!("{id}/resolve/{HF_SHA}/onnx/model.onnx"),
            ];
            let pointers = [
                // #6652: model info and listings at a sha are revalidated, a
                // hosted upstream lists added files under the same sha.
                format!("api/models/{id}/revision/{HF_SHA}"),
                format!("api/models/{id}/tree/{HF_SHA}"),
                format!("api/models/{id}/tree/{HF_SHA}/onnx"),
                format!("api/models/{id}/tree/{HF_SHA}?recursive=true&expand=false"),
                format!("api/models/{id}/tree/{HF_SHA}?cursor=abc%2Fdef%3D%3D&recursive=true"),
                format!("{id}/resolve/main/config.json"),
                format!("{id}/resolve/v1.0/config.json"),
                format!("{id}/resolve/refs%2Fpr%2F1/config.json"),
                format!("api/models/{id}"),
                format!("api/models/{id}/revision/main"),
                format!("api/models/{id}/revision/refs%2Fpr%2F1"),
                format!("api/models/{id}/tree/main"),
                format!("api/models/{id}/tree/main/onnx"),
                format!("api/models/{id}/tree/main?recursive=true"),
                // 39 and 41 hex characters are not a commit.
                format!("{id}/resolve/{}/config.json", &HF_SHA[..39]),
                format!("{id}/resolve/{HF_SHA}0/config.json"),
            ];
            cases.extend(pinned.into_iter().map(|p| (p, HfPath::CommitPinned)));
            cases.extend(pointers.into_iter().map(|p| (p, HfPath::Pointer)));
        }
        for unknown in [
            "",
            "gpt2",
            "gpt2/resolve",
            &format!("gpt2/resolve/{HF_SHA}"),
            "api/models",
            "api/models/org/name/commits/main",
            &format!("api/datasets/org/name/revision/{HF_SHA}"),
            // The hosted artifact layout, `{id}/{revision}/{file}`.
            "org/name/main/config.json",
            &format!("org/name/{HF_SHA}/config.json"),
            "org//resolve/main/config.json",
        ] {
            cases.push((unknown.to_string(), HfPath::Unknown));
        }
        cases
    }

    #[test]
    fn huggingface_paths_classify_per_the_table() {
        let format = RepositoryFormat::Huggingface;
        for (path, expected) in huggingface_cases() {
            assert_eq!(
                classify_huggingface(&path.to_ascii_lowercase()),
                expected,
                "{path}"
            );
            let m = classify(&format, &path);
            assert_eq!(
                m.is_immutable(),
                expected == HfPath::CommitPinned,
                "{path}: {m:?}"
            );
            if !m.is_immutable() {
                assert_eq!(m, Mutability::mutable_default(), "{path}");
            }
            // `is_explicitly_mutable_index` agrees with `classify` on every
            // recognised path and leaves unrecognised (hosted) ones protected.
            assert_eq!(
                is_explicitly_mutable_index(&format, &path),
                expected == HfPath::Pointer,
                "{path}"
            );
        }
        // Case-insensitive like every other arm: the path is lowercased.
        assert!(classify(
            &format,
            &format!("Org/Name/resolve/{}/f.bin", HF_SHA.to_uppercase())
        )
        .is_immutable());
        assert!(classify(&format, &format!("/gpt2/resolve/{HF_SHA}/f.bin")).is_immutable());
    }

    /// A model id may be one or two segments, so a model named `resolve`
    /// makes a path parse two ways. It is commit-pinned only if every parse
    /// says so.
    #[test]
    fn huggingface_ambiguous_parse_is_pinned_only_when_every_parse_is() {
        // `a` at revision `resolve`, or `a/resolve` at the sha.
        assert_eq!(
            classify_huggingface(&format!("a/resolve/resolve/{HF_SHA}/f")),
            HfPath::Pointer
        );
        // Only one parse fits (`a` at the sha; `a/resolve` has no `resolve`
        // segment after it), so the sha decides.
        assert_eq!(
            classify_huggingface(&format!("a/resolve/{HF_SHA}/resolve/main/f")),
            HfPath::CommitPinned
        );
        assert_eq!(
            classify_huggingface(&format!("api/models/resolve/{HF_SHA}/f")),
            HfPath::CommitPinned
        );
    }

    #[test]
    fn classify_vscode_only_immutable_for_versioned_platform_gallery_assets() {
        use RepositoryFormat::Vscode;

        for path in [
            "gallery/publisher/extension/1.2.3/linux-x64/vspackage",
            "gallery/publisher/extension/1.2.3/universal/asset-deadbeef",
        ] {
            assert!(classify(&Vscode, path).is_immutable(), "{path}");
        }
        for path in [
            "gallery/publisher/extension/1.2.3/linux-x64",
            "gallery/publisher/extension/1.2.3/linux-x64/other-asset",
            "gallery/publisher/extension/latest/linux-x64/vspackage",
            "extensions/publisher/extension/1.2.3/download",
        ] {
            assert!(!classify(&Vscode, path).is_immutable(), "{path}");
        }
    }

    #[test]
    fn mutable_default_carries_conservative_ttl() {
        match classify(&RepositoryFormat::Npm, "lodash") {
            Mutability::Mutable { default_ttl_secs } => {
                assert_eq!(default_ttl_secs, MUTABLE_DEFAULT_TTL_SECS)
            }
            other => panic!("expected mutable, got {other:?}"),
        }
    }

    #[test]
    fn immutable_write_ttl_is_effectively_forever() {
        assert!(Mutability::Immutable.write_ttl_secs() > 10 * 365 * 24 * 3600 - 1);
        assert_eq!(
            Mutability::mutable_default().write_ttl_secs(),
            MUTABLE_DEFAULT_TTL_SECS
        );
    }

    // ----- evaluate(): full freshness matrix (#1611 §2.5) -------------------

    fn entry(
        mutability: Mutability,
        expires_in: i64,
        neg_in: Option<i64>,
        now: DateTime<Utc>,
    ) -> CacheEntry {
        CacheEntry {
            mutability,
            expires_at: now + Duration::seconds(expires_in),
            negative_cached_until: neg_in.map(|s| now + Duration::seconds(s)),
        }
    }

    #[test]
    fn evaluate_miss_when_no_entry() {
        assert_eq!(evaluate(None, Utc::now()), Freshness::Miss);
    }

    #[test]
    fn evaluate_immutable_always_fresh() {
        let now = Utc::now();
        // Even with an expires_at in the past, immutable is Fresh.
        let e = entry(Mutability::Immutable, -10_000, None, now);
        assert_eq!(evaluate(Some(&e), now), Freshness::Fresh);
    }

    #[test]
    fn evaluate_mutable_fresh_before_ttl() {
        let now = Utc::now();
        let e = entry(Mutability::mutable_default(), 60, None, now);
        assert_eq!(evaluate(Some(&e), now), Freshness::Fresh);
    }

    #[test]
    fn evaluate_mutable_stale_after_ttl() {
        let now = Utc::now();
        let e = entry(Mutability::mutable_default(), -1, None, now);
        assert_eq!(evaluate(Some(&e), now), Freshness::Stale);
    }

    #[test]
    fn evaluate_negative_hit_within_window() {
        let now = Utc::now();
        let e = entry(Mutability::mutable_default(), 60, Some(30), now);
        assert_eq!(evaluate(Some(&e), now), Freshness::NegativeHit);
    }

    #[test]
    fn evaluate_negative_window_elapsed_is_miss() {
        let now = Utc::now();
        let e = entry(Mutability::mutable_default(), 60, Some(-1), now);
        assert_eq!(evaluate(Some(&e), now), Freshness::Miss);
    }

    #[test]
    fn evaluate_negative_takes_precedence_over_immutable() {
        // A negative-cached entry never carries a body, even if classified
        // immutable; the negative window wins.
        let now = Utc::now();
        let e = entry(Mutability::Immutable, 10_000, Some(30), now);
        assert_eq!(evaluate(Some(&e), now), Freshness::NegativeHit);
    }

    #[test]
    fn negative_ttl_constant_is_short() {
        assert!((30..=60).contains(&NEGATIVE_CACHE_TTL_SECS));
    }

    #[test]
    fn test_classify_rpm() {
        use RepositoryFormat::Rpm;
        // repomd.xml and its signature are the mutable entry point.
        assert_eq!(
            classify(&Rpm, "repodata/repomd.xml"),
            Mutability::mutable_default()
        );
        assert_eq!(
            classify(&Rpm, "repodata/repomd.xml.asc"),
            Mutability::mutable_default()
        );
        // Content-addressed metadata (checksum-prefixed) is immutable.
        assert_eq!(
            classify(&Rpm, "repodata/1a2b3c4d-primary.xml.gz"),
            Mutability::Immutable
        );
        assert_eq!(
            classify(&Rpm, "repodata/deadbeef-primary.xml.zck"),
            Mutability::Immutable
        );
        // Packages are immutable.
        assert_eq!(
            classify(&Rpm, "Packages/foo-1.2-3.x86_64.rpm"),
            Mutability::Immutable
        );
        assert_eq!(
            classify(&Rpm, "getPackage/bar-2.0-1.noarch.drpm"),
            Mutability::Immutable
        );
        // Unknown / directory-ish paths stay conservative.
        assert_eq!(classify(&Rpm, "repodata/"), Mutability::mutable_default());
        // A bare, non-checksum-prefixed metadata file stays conservative (mutable).
        assert_eq!(
            classify(&Rpm, "repodata/primary.xml.gz"),
            Mutability::mutable_default()
        );
        // A prefix shorter than 8 hex chars is NOT treated as content-addressed.
        assert_eq!(
            classify(&Rpm, "repodata/1234567-primary.xml.gz"),
            Mutability::mutable_default()
        );
        // Content-addressed metadata nested under a subpath is still immutable.
        assert_eq!(
            classify(&Rpm, "centos/9/repodata/deadbeef12-primary.xml.gz"),
            Mutability::Immutable
        );
    }

    /// GHSA-2f3m-rx6c-qp6f: a hosted release stored outside the proxy layout
    /// is a release coordinate to the immutability guard, while the proxy
    /// cache classification of every path is unchanged.
    #[test]
    fn hosted_release_layouts_are_not_mutable_indexes() {
        use RepositoryFormat::{Cargo, Npm};
        // Hosted layouts: release coordinates.
        assert!(!is_explicitly_mutable_index(
            &Cargo,
            "serde/1.0.0/serde-1.0.0.crate"
        ));
        assert!(!is_explicitly_mutable_index(
            &Npm,
            "left-pad/1.3.0/left-pad-1.3.0.tgz"
        ));
        assert!(!is_explicitly_mutable_index(
            &Npm,
            "@scope/pkg/2.0.0/pkg-2.0.0.tgz"
        ));
        // Genuine indexes stay mutable.
        assert!(is_explicitly_mutable_index(&Cargo, "config.json"));
        assert!(is_explicitly_mutable_index(&Cargo, "se/rd/serde"));
        assert!(is_explicitly_mutable_index(&Npm, "left-pad"));
        // A stray `.crate` that is not `<name>/<ver>/<name>-<ver>.crate`.
        assert!(is_explicitly_mutable_index(&Cargo, "misc/other.crate"));
        // Proxy cache classification unchanged.
        assert!(classify(&Cargo, "crates/serde/serde-1.0.0.crate").is_immutable());
        assert!(!classify(&Cargo, "serde/1.0.0/serde-1.0.0.crate").is_immutable());
        assert!(!classify(&Cargo, "se/rd/serde").is_immutable());
        assert!(classify(&Npm, "left-pad/-/left-pad-1.3.0.tgz").is_immutable());
    }

    #[test]
    fn test_rpm_explicit_mutable_index() {
        use RepositoryFormat::Rpm;
        assert!(is_explicitly_mutable_index(&Rpm, "repodata/repomd.xml"));
        assert!(!is_explicitly_mutable_index(
            &Rpm,
            "Packages/foo-1.2-3.x86_64.rpm"
        ));
        assert!(!is_explicitly_mutable_index(
            &Rpm,
            "repodata/deadbeef-primary.xml.gz"
        ));
    }

    // ----- expected_sha256_from_path(): content-addressed integrity (S3) ----

    #[test]
    fn test_expected_sha256_from_path() {
        // Full SHA-256 (64 hex) prefix is returned.
        let p = "repodata/9f".to_string() + &"a".repeat(62) + "-primary.xml.gz";
        assert!(expected_sha256_from_path(&p).is_some());
        // repomd.xml and packages have no embedded checksum.
        assert_eq!(expected_sha256_from_path("repodata/repomd.xml"), None);
        assert_eq!(
            expected_sha256_from_path("Packages/foo-1.2-3.x86_64.rpm"),
            None
        );
    }

    #[test]
    fn test_expected_sha256_from_path_returns_exact_slice_of_original_path() {
        let hex = "9f".to_string() + &"a".repeat(62);
        let p = format!("repodata/{hex}-primary.xml.gz");
        assert_eq!(expected_sha256_from_path(&p), Some(hex.as_str()));
    }

    #[test]
    fn test_expected_sha256_from_path_case_insensitive_hex() {
        // Uppercase hex in the path is still recognized as a checksum
        // prefix, and the returned slice is the ORIGINAL (uppercase) bytes so
        // the caller can compare byte-for-byte with a lowercase hex digest
        // using an ascii-case-insensitive comparison.
        let hex_upper = "9F".to_string() + &"A".repeat(62);
        let p = format!("repodata/{hex_upper}-primary.xml.gz");
        assert_eq!(expected_sha256_from_path(&p), Some(hex_upper.as_str()));
    }

    #[test]
    fn test_expected_sha256_from_path_rejects_short_prefix() {
        // A prefix shorter than 64 hex chars is not a full SHA-256 and must
        // not be treated as content-addressed.
        let p = "repodata/deadbeef-primary.xml.gz";
        assert_eq!(expected_sha256_from_path(p), None);
    }

    #[test]
    fn test_expected_sha256_from_path_rejects_non_hex_prefix() {
        // 64 characters but not all hex digits.
        let p = "repodata/".to_string() + &"z".repeat(64) + "-primary.xml.gz";
        assert_eq!(expected_sha256_from_path(&p), None);
    }

    #[test]
    fn test_expected_sha256_from_path_no_dash_in_leaf() {
        // No '-' separator at all -> no checksum prefix to extract.
        assert_eq!(
            expected_sha256_from_path("repodata/primarynodash.xml"),
            None
        );
    }

    // ----- exceeds_single_object_quota(): Phase-1 interim guard (x70) -------

    #[test]
    fn test_exceeds_single_object_quota_table() {
        // (quota_bytes, object_len, expected)
        let cases: Vec<(Option<i64>, i64, bool)> = vec![
            // No quota configured -> never exceeds.
            (None, 0, false),
            (None, i64::MAX, false),
            // Object strictly larger than quota -> exceeds.
            (Some(100), 101, true),
            // Object exactly at quota -> does NOT exceed (quota is a ceiling,
            // not an exclusive bound).
            (Some(100), 100, false),
            // Object smaller than quota -> does not exceed.
            (Some(100), 99, false),
            // Zero-byte object never exceeds any positive quota.
            (Some(100), 0, false),
        ];
        for (quota_bytes, object_len, expected) in cases {
            assert_eq!(
                exceeds_single_object_quota(quota_bytes, object_len),
                expected,
                "exceeds_single_object_quota({quota_bytes:?}, {object_len}) expected {expected}"
            );
        }
    }

    // ----- e2e harness must track the compiled-in cache TTLs (#3950) --------
    //
    // Neither TTL has a runtime override, so the cache-correctness E2E harness
    // hard-codes how long it sleeps before asserting revalidation / negative-
    // cache expiry (docker-compose.test.yml, `cache-correctness-test`). When
    // the harness waits less than the real TTL every Phase 2-4 assertion fails
    // for a harness reason and the suite stops reporting on the product. This
    // test fails the moment the two drift apart.
    #[test]
    fn compose_e2e_ttl_waits_match_classifier_constants() {
        let compose_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../docker-compose.test.yml");
        let compose = std::fs::read_to_string(compose_path)
            .unwrap_or_else(|e| panic!("cannot read {compose_path}: {e}"));

        // `      CACHE_TTL_SECONDS: "300"` -> 300
        fn env_secs(compose: &str, key: &str) -> i64 {
            let needle = format!("{key}: ");
            let line = compose
                .lines()
                .map(str::trim)
                .find(|l| l.starts_with(&needle))
                .unwrap_or_else(|| panic!("{key} not found in docker-compose.test.yml"));
            line[needle.len()..]
                .trim()
                .trim_matches('"')
                .parse::<i64>()
                .unwrap_or_else(|e| panic!("{key} is not an integer ({line:?}): {e}"))
        }

        assert_eq!(
            env_secs(&compose, "CACHE_TTL_SECONDS"),
            MUTABLE_DEFAULT_TTL_SECS,
            "docker-compose.test.yml CACHE_TTL_SECONDS must equal \
             cache_classifier::MUTABLE_DEFAULT_TTL_SECS"
        );
        assert_eq!(
            env_secs(&compose, "NEG_TTL_SECONDS"),
            NEGATIVE_CACHE_TTL_SECS,
            "docker-compose.test.yml NEG_TTL_SECONDS must equal \
             cache_classifier::NEGATIVE_CACHE_TTL_SECS"
        );
    }

    /// #5626: the hosted npm and cargo publish routes store a release under
    /// `<name>/<version>/<file>`; that stored shape is a release, while the
    /// packument, the sparse index and look-alike paths stay mutable.
    #[test]
    fn classify_stored_recognises_hosted_npm_and_cargo_releases_5626() {
        let immutable = [
            (RepositoryFormat::Npm, "lodash/4.17.21/lodash-4.17.21.tgz"),
            (RepositoryFormat::Npm, "@acme/widget/1.0.0/widget-1.0.0.tgz"),
            (RepositoryFormat::Npm, "lodash/-/lodash-4.17.21.tgz"),
            (RepositoryFormat::Yarn, "left-pad/1.3.0/left-pad-1.3.0.tgz"),
            (RepositoryFormat::Cargo, "serde/1.0.0/serde-1.0.0.crate"),
            (RepositoryFormat::Cargo, "/Serde/1.0.0/serde-1.0.0.crate"),
            (RepositoryFormat::Cargo, "crates/serde/serde-1.0.0.crate"),
            (RepositoryFormat::Go, "example.com/mod/v1.2.3/v1.2.3.zip"),
            (RepositoryFormat::Go, "example.com/mod/v1.2.3/go.mod"),
        ];
        for (format, path) in immutable {
            assert!(
                classify_stored(&format, path).is_immutable(),
                "{format:?} {path} is a release"
            );
        }
        let mutable = [
            (RepositoryFormat::Npm, "lodash"),
            (RepositoryFormat::Npm, "lodash/4.17.21/other-4.17.21.tgz"),
            (RepositoryFormat::Npm, "lodash/4.17.21/lodash-4.17.22.tgz"),
            (RepositoryFormat::Cargo, "config.json"),
            (RepositoryFormat::Cargo, "se/rd/serde"),
            (RepositoryFormat::Cargo, "serde/1.0.0/other-1.0.0.crate"),
            (RepositoryFormat::Cargo, "serde/serde-1.0.0.crate"),
            (RepositoryFormat::Generic, "serde/1.0.0/serde-1.0.0.crate"),
            (RepositoryFormat::Go, "example.com/mod/master/master.zip"),
            (RepositoryFormat::Go, "example.com/mod/v1.2.3/other.zip"),
            (RepositoryFormat::Go, "go.mod"),
        ];
        for (format, path) in mutable {
            assert!(
                !classify_stored(&format, path).is_immutable(),
                "{format:?} {path} is not a release"
            );
        }
        // Anything `classify` already calls a release stays one.
        assert!(classify_stored(&RepositoryFormat::Maven, "a/b/1.0/b-1.0.jar").is_immutable());
    }
}
