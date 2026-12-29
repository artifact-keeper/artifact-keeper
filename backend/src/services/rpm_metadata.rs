//! The metadata document an RPM package is stored with: read from its header,
//! checked, and written.

use crate::formats::rpm::RpmHandler;

/// Parse an RPM filename into (name, version, release, arch).
/// Expected format: `{name}-{version}-{release}.{arch}.rpm`
///
/// Examples:
///   my-package-1.0.0-1.x86_64.rpm -> ("my-package", "1.0.0", "1", "x86_64")
///   hello-2.10-1.el8.noarch.rpm   -> ("hello", "2.10", "1.el8", "noarch")
pub(crate) fn parse_rpm_filename(filename: &str) -> Option<(String, String, String, String)> {
    let stem = filename.strip_suffix(".rpm")?;

    // Find arch: last dot-separated segment
    let (before_arch, arch) = stem.rsplit_once('.')?;

    // Find release: last hyphen-separated segment
    let (before_release, release) = before_arch.rsplit_once('-')?;

    // Find version: last hyphen-separated segment of what remains
    let (name, version) = before_release.rsplit_once('-')?;

    if name.is_empty() || version.is_empty() || release.is_empty() || arch.is_empty() {
        return None;
    }

    Some((
        name.to_string(),
        version.to_string(),
        release.to_string(),
        arch.to_string(),
    ))
}

/// Build the `artifact_metadata` JSON for a stored `.rpm` package.
///
/// Combines the filename-derived NEVRA with whatever the RPM header yields
/// (summary, description, license, sourcerpm, ...), preferring header fields —
/// the header is authoritative, the filename is only a convention. Used by
/// both the native RPM upload path and the generic chunked-upload completion
/// so packages surface identical format metadata regardless of how they were
/// pushed (#2588).
///
/// Header-parse failures are non-fatal: the filename-derived fields are kept
/// and the header-only fields stay absent. Returns `None` only when *neither*
/// source yields anything (non-NEVRA filename and unparseable content), in
/// which case the caller should record no metadata at all.
pub(crate) fn build_rpm_artifact_metadata(
    filename: &str,
    content: &[u8],
) -> Result<Option<serde_json::Value>, RpmUploadRejected> {
    // The repodata block first: a header over the indexing limits refuses
    // the upload whatever else parses (#3801).
    let block = match rpm_repodata_block(content, true) {
        RepodataBlock::OverLimit(reason) => return Err(RpmUploadRejected(reason)),
        RepodataBlock::Info(b) | RepodataBlock::Unparseable(b) => Some(b),
        RepodataBlock::Pending => None,
    };

    let parsed = parse_rpm_filename(filename);
    let header = crate::formats::rpm::RpmHandler::parse_rpm_header(content).ok();
    if parsed.is_none() && header.is_none() {
        return Ok(None);
    }

    let (file_name, file_version, file_release, file_arch) = parsed.unwrap_or_default();
    let prefer = |from_header: Option<&String>, from_filename: String| -> String {
        match from_header {
            Some(s) if !s.is_empty() => s.clone(),
            _ => from_filename,
        }
    };

    let h = header.as_ref();
    let mut metadata = serde_json::json!({
        "name": prefer(h.map(|m| &m.name), file_name),
        "version": prefer(h.map(|m| &m.version), file_version),
        "release": prefer(h.map(|m| &m.release), file_release),
        "arch": prefer(h.map(|m| &m.arch), file_arch),
        "filename": filename,
    });

    if let Some(h) = header {
        for (key, value) in [
            ("summary", h.summary),
            ("description", h.description),
            ("license", h.license),
            ("group", h.group),
            ("url", h.url),
            ("source_rpm", h.source_rpm),
        ] {
            if let Some(v) = value {
                metadata[key] = serde_json::Value::String(v);
            }
        }
    }
    if let Some(block) = block {
        metadata[RPM_REPODATA_KEY] = block;
    }
    // createrepo_c refuses a package with C0 control characters (other than
    // tab/LF/CR) in any field it writes (`cr_Package_contains_forbidden_
    // control_chars`): XML 1.0 cannot carry them, so one such package would
    // make the whole repository's metadata ill-formed for dnf.
    if let Some(field) = forbidden_control_char_field(&metadata) {
        return Err(RpmUploadRejected(format!(
            "RPM header field {field} contains control characters that repository \
             metadata cannot carry"
        )));
    }

    Ok(Some(metadata))
}

/// An RPM upload refused at upload time (answered with 400) because its
/// header cannot be indexed safely (#3801).
#[derive(Debug)]
pub(crate) struct RpmUploadRejected(pub(crate) String);

/// Key of the header-derived repodata block inside an RPM artifact's
/// `artifact_metadata` (#3801).
pub(crate) const RPM_REPODATA_KEY: &str = "repodata";

/// Shape version of that block. Bump it when the extraction changes in a way
/// already-stored packages must pick up: blocks with any other version are
/// ignored by the renderer and re-derived by the RPM handler's heal
/// (but see its `repodata_block_is_current` for the v1 blocks still in use).
///
/// v2 (#5278) records whether the package is a source package.
pub(crate) const RPM_REPODATA_INFO_VERSION: u64 = 2;

/// Outcome of deriving the repodata block from a package's leading bytes.
pub(crate) enum RepodataBlock {
    /// The header's repodata fields, as the stored JSON block.
    Info(serde_json::Value),
    /// A deterministic "no repodata for this package" marker
    /// (`{"v":1,"unparseable":true,"reason":..}`), stored so the heal never
    /// re-reads the package; it renders with NEVRA and text fields only.
    Unparseable(serde_json::Value),
    /// Over the indexing limits: an upload is refused; a stored package gets
    /// an [`RepodataBlock::Unparseable`] marker instead.
    OverLimit(String),
    /// The bytes end before the header does (a bounded upload prefix); leave
    /// the block for the heal, which reads the stored package.
    Pending,
}

pub(crate) fn unparseable_block(reason: &str) -> serde_json::Value {
    serde_json::json!({
        "v": RPM_REPODATA_INFO_VERSION,
        "unparseable": true,
        "reason": reason,
    })
}

/// Derive the dependency lists, file list, sizes and header range that
/// `primary.xml`/`filelists.xml` need (#3801). `may_be_prefix` is true when
/// `content` is a bounded prefix that may end inside the header.
pub(crate) fn rpm_repodata_block(content: &[u8], may_be_prefix: bool) -> RepodataBlock {
    use crate::formats::rpm::RpmHeaderError;
    match RpmHandler::parse_rpm_repodata_info(content) {
        Ok(info) => match serde_json::to_value(info) {
            Ok(mut block) => {
                block["v"] = serde_json::Value::from(RPM_REPODATA_INFO_VERSION);
                if let Some(field) = forbidden_control_char_field(&block) {
                    return RepodataBlock::OverLimit(format!(
                        "RPM header field {field} contains control characters that \
                         repository metadata cannot carry"
                    ));
                }
                RepodataBlock::Info(block)
            }
            Err(e) => RepodataBlock::Unparseable(unparseable_block(&e.to_string())),
        },
        Err(RpmHeaderError::OverLimit(reason)) => RepodataBlock::OverLimit(reason),
        Err(RpmHeaderError::Malformed(reason)) => {
            if may_be_prefix
                && RpmHandler::header_bytes_needed(content).is_some_and(|n| n > content.len())
            {
                RepodataBlock::Pending
            } else {
                RepodataBlock::Unparseable(unparseable_block(&reason))
            }
        }
    }
}

/// XML 1.0 cannot represent C0 controls other than tab, LF and CR.
pub(crate) fn is_forbidden_xml_control(c: char) -> bool {
    (c < '\u{20}' && !matches!(c, '\t' | '\n' | '\r')) || matches!(c, '\u{fffe}' | '\u{ffff}')
}

/// The JSON path of the first string (value or key) in `value` carrying a
/// character XML 1.0 cannot represent, if any.
fn forbidden_control_char_field(value: &serde_json::Value) -> Option<String> {
    fn walk(v: &serde_json::Value, path: &mut String) -> bool {
        match v {
            serde_json::Value::String(s) => s.chars().any(is_forbidden_xml_control),
            serde_json::Value::Array(items) => items.iter().enumerate().any(|(i, item)| {
                let len = path.len();
                path.push_str(&format!("[{i}]"));
                let hit = walk(item, path);
                if !hit {
                    path.truncate(len);
                }
                hit
            }),
            serde_json::Value::Object(map) => map.iter().any(|(k, item)| {
                let len = path.len();
                path.push('.');
                path.push_str(
                    &k.chars()
                        .filter(|c| !is_forbidden_xml_control(*c))
                        .collect::<String>(),
                );
                let hit = k.chars().any(is_forbidden_xml_control) || walk(item, path);
                if !hit {
                    path.truncate(len);
                }
                hit
            }),
            _ => false,
        }
    }
    let mut path = String::new();
    walk(value, &mut path).then(|| path.trim_start_matches('.').to_string())
}

/// Postgres refusing a value for its size (SQLSTATE class 54, "program
/// limit exceeded": e.g. a jsonb object over ~256 MB). Retrying cannot help.
pub(crate) fn is_size_limit_error(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(db) if db.code().is_some_and(|c| c.starts_with("54")))
}

/// Record an RPM artifact's metadata at upload. The artifact row already
/// exists, so a write the database refuses is not silently dropped (#3801):
/// a value too large to store is recorded with an "unparseable" repodata
/// marker instead, so the heal does not re-derive it on every render.
pub(crate) async fn record_rpm_metadata(
    db: &sqlx::PgPool,
    artifact_id: uuid::Uuid,
    repo_id: uuid::Uuid,
    metadata: &serde_json::Value,
) -> Result<(), sqlx::Error> {
    let write = |value: serde_json::Value| async move {
        sqlx::query(
            "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
             VALUES ($1, 'rpm', $2) \
             ON CONFLICT (artifact_id) DO UPDATE SET metadata = $2",
        )
        .bind(artifact_id)
        .bind(&value)
        .execute(db)
        .await
        .map(|_| ())
    };
    let result = match write(metadata.clone()).await {
        Err(e) if is_size_limit_error(&e) => {
            let mut smaller = metadata.clone();
            smaller[RPM_REPODATA_KEY] =
                unparseable_block(&format!("repodata block too large to store: {e}"));
            write(smaller).await
        }
        other => other,
    };
    let _ = sqlx::query("UPDATE repositories SET updated_at = NOW() WHERE id = $1")
        .bind(repo_id)
        .execute(db)
        .await;
    result
}

/// [`record_rpm_metadata`] inside a caller-owned transaction (#5002).
///
/// The insert runs behind a savepoint so a value too large to store can be
/// retried with the unparseable marker without aborting the artifact-row
/// transaction. Any other error propagates and rolls the whole commit back,
/// which is the point: an indexed RPM must not exist without its metadata.
pub(crate) async fn record_rpm_metadata_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    artifact_id: uuid::Uuid,
    repo_id: uuid::Uuid,
    metadata: &serde_json::Value,
) -> Result<(), sqlx::Error> {
    write_rpm_metadata_in_tx(tx, artifact_id, metadata).await?;
    let _ = sqlx::query("UPDATE repositories SET updated_at = NOW() WHERE id = $1")
        .bind(repo_id)
        .execute(&mut **tx)
        .await;
    Ok(())
}

/// The `artifact_metadata` half of [`record_rpm_metadata_in_tx`], without the
/// repository `updated_at` bump: the shared upload service writes an RPM
/// document in its commit transaction with this (#6383), and the caller bumps
/// the timestamp after the commit, so concurrent uploads to one repository do
/// not queue on its row while they commit.
pub(crate) async fn write_rpm_metadata_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    artifact_id: uuid::Uuid,
    metadata: &serde_json::Value,
) -> Result<(), sqlx::Error> {
    sqlx::query("SAVEPOINT rpm_metadata")
        .execute(&mut **tx)
        .await?;
    let first = sqlx::query(
        "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
         VALUES ($1, 'rpm', $2) \
         ON CONFLICT (artifact_id) DO UPDATE SET metadata = $2",
    )
    .bind(artifact_id)
    .bind(metadata)
    .execute(&mut **tx)
    .await;
    match first {
        Ok(_) => {
            sqlx::query("RELEASE SAVEPOINT rpm_metadata")
                .execute(&mut **tx)
                .await?;
        }
        Err(e) if is_size_limit_error(&e) => {
            sqlx::query("ROLLBACK TO SAVEPOINT rpm_metadata")
                .execute(&mut **tx)
                .await?;
            let mut smaller = metadata.clone();
            smaller[RPM_REPODATA_KEY] =
                unparseable_block(&format!("repodata block too large to store: {e}"));
            sqlx::query(
                "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
                 VALUES ($1, 'rpm', $2) \
                 ON CONFLICT (artifact_id) DO UPDATE SET metadata = $2",
            )
            .bind(artifact_id)
            .bind(&smaller)
            .execute(&mut **tx)
            .await?;
            sqlx::query("RELEASE SAVEPOINT rpm_metadata")
                .execute(&mut **tx)
                .await?;
        }
        Err(e) => return Err(e),
    }
    Ok(())
}

/// Read the leading bytes of an uploaded `.rpm` that hold its lead,
/// signature header and main header (#2588): a 64 KiB read grown to the
/// size the headers declare, never past what a within-limits package can
/// need ([`crate::formats::rpm::RPM_HEADER_READ_MAX`]). Reading the whole
/// header lets every over-limit case be answered with 400 at upload (#3801)
/// rather than being discovered later by the repodata heal.
pub(crate) async fn read_rpm_header_prefix(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    let mut prefix = read_file_prefix(path, 64 * 1024).await?;
    for _ in 0..3 {
        match crate::formats::rpm::RpmHandler::header_bytes_needed(&prefix) {
            Some(needed)
                if needed > prefix.len() && needed <= crate::formats::rpm::RPM_HEADER_READ_MAX =>
            {
                let grown = read_file_prefix(path, needed as u64).await?;
                if grown.len() <= prefix.len() {
                    break; // the file ends inside the header
                }
                prefix = grown;
            }
            _ => break,
        }
    }
    Ok(prefix)
}

/// Read at most `limit` bytes from the start of `path`.
pub(crate) async fn read_file_prefix(
    path: &std::path::Path,
    limit: u64,
) -> std::io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let file = tokio::fs::File::open(path).await?;
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf).await?;
    Ok(buf)
}
