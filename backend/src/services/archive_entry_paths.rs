//! Duplicate entry paths in a proxied package archive, found before the
//! scan-on-proxy gate decides what the archive is.
//!
//! The identity readers that tie a proxied package to the coordinate it is
//! served as (`package/package.json`, `Cargo.toml`, `*.nuspec`, `go.mod`,
//! `info/index.json`, ...) take the FIRST entry that matches. The scan
//! extractor (`ScanWorkspace::extract_archive`) writes every entry in order,
//! so the LAST entry at a path is the one left on disk for the engine. A zip
//! reader keyed on the raw name keeps the last central-directory record too,
//! while a reader matching the exact name and an extractor that normalises
//! `./` and `//` see two different files. An archive with two entries at one
//! path can therefore satisfy the identity check with one manifest while the
//! engine grades another, and which of the two a client installs is up to the
//! client's own extractor.
//!
//! The gate refuses to establish an identity for such an archive at all
//! (`proxy_helpers::gate_identity`), the way it treats an unreadable one.
//! The rule covers every non-directory entry, not only the manifests.
//!
//! One kind of repeat is let through: in a tar (not a zip, and not across a
//! `.conda`'s payload tars), copies of one path that are all regular files
//! with the same mode and the same bytes, none with a pax record or a GNU
//! long name. Whichever copy a reader or extractor takes, it gets the
//! same file. pnpm wrote such a copy of a package's `main` file under a `./`
//! prefix (pnpm/pnpm#6193), and npm keeps those versions published (#6918).
//! Any other repeat is still refused, as is one whose copies cannot be
//! compared because the second walk fails.
//!
//! What is walked is what the extractor and the readers walk: a gzip, bzip2 or
//! xz tar, a plain tar, a zip (its central directory record by record, since the
//! zip crate folds records with the same raw name into one), and for a conda
//! v2 `.conda` the payload tars the extractor unpacks into one tree. The walk
//! runs under ceilings no lower than the extractor's. When it cannot finish,
//! the extractor cannot either (it then scans the raw file and no extracted
//! tree exists to disagree with the reader), so a walk that fails reports
//! nothing and the format's own reader decides as before. The exception is a
//! tar that goes on where tar-rs stops, after a single zero block or an
//! unreadable header past its first entry: npm reads on and installs what
//! follows, so such a tar is reported too. So is a tar with a header that
//! clients read differently from tar-rs (GHSA-hg6j-mjx8-m37q), judged by the
//! check the scan extractor uses ([`crate::util::strict_tar`]): the readers
//! would vouch for a manifest other than the one the client installs

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read, Seek, SeekFrom};

use sha2::{Digest, Sha256};

use crate::models::repository::RepositoryFormat;
use crate::services::scanner_service::{
    is_conda_payload_member, kind_read_by_name, max_scan_extracted_bytes, xz_reader,
    MAX_SCAN_EXTRACTED_ENTRIES,
};
use crate::util::bounded_archive;
use crate::util::strict_tar::{global_pax_is_plain, StrictTar};

/// Size of a zip central-directory file header before its variable fields.
const ZIP_CENTRAL_HEADER_LEN: usize = 46;
const ZIP_CENTRAL_HEADER_SIG: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];

/// The first path that two non-directory entries of `bytes` share, after the
/// normalisation the scan extractor applies (`./` and empty components
/// dropped, `\` read as a separator), a marker when a tar holds more than the
/// walk reads ([`UNWALKED_TAR_DATA`]), its global pax header moves later
/// members ([`GLOBAL_PAX_RECORD`]) or a header can be read in more than one
/// way ([`AMBIGUOUS_TAR_HEADER`]), or `None` when there is none or `bytes`
/// is not an archive the gate's readers or the scan extractor open. A tar
/// path whose copies are all the same regular file is not reported.
///
/// `filename` selects the conda v2 payload walk, as it selects the conda
/// reader and the conda extractor.
///
/// `format` is the repository's. Only pub's archives may have long names with the
/// header pub writes ([`StrictTar::has_pub_long_names`]): its reader looks for
/// one root `pubspec.yaml`, which such a name cannot hide. The readers of other
/// formats match more names.
pub(crate) fn repeated_entry_path(
    format: &RepositoryFormat,
    filename: &str,
    bytes: &[u8],
) -> Option<String> {
    let budget = max_scan_extracted_bytes();
    let from_pub = *format == RepositoryFormat::Pub;
    if bytes.starts_with(&[0x1f, 0x8b]) {
        if let Some(dup) = tar_duplicate(|| GzipMembers::new(bytes), budget, from_pub) {
            return Some(dup);
        }
    }
    if bytes.starts_with(b"BZh") {
        if let Some(dup) =
            tar_duplicate(|| bzip2::read::MultiBzDecoder::new(bytes), budget, from_pub)
        {
            return Some(dup);
        }
    }
    if bytes.starts_with(b"\xfd7zXZ\0") {
        // A decoder that cannot be set up fails the extractor as well.
        let decode = || -> Box<dyn Read + '_> {
            match xz_reader(bytes) {
                Ok(decoder) => Box::new(decoder),
                Err(_) => Box::new(std::io::empty()),
            }
        };
        if let Some(dup) = tar_duplicate(decode, budget, from_pub) {
            return Some(dup);
        }
    }
    if let Some(dup) = tar_duplicate(|| bytes, budget, from_pub) {
        return Some(dup);
    }
    zip_duplicate(filename, bytes, budget)
}

/// [`repeated_entry_path`] for a format that is not pub.
pub(crate) fn duplicated_entry_path(filename: &str, bytes: &[u8]) -> Option<String> {
    repeated_entry_path(&RepositoryFormat::Generic, filename, bytes)
}

/// The most zero bytes [`GzipMembers`] takes as padding after the last
/// member. Tape-style padding is a block or two (10 KiB for a default
/// `tar -b20`), so this is generous; a longer run is refused as data.
const MAX_GZIP_ZERO_PADDING: usize = 1 << 20;

/// Every member of a gzip stream, decoded one after the other, as
/// `MultiGzDecoder` reads them, except that what follows the last complete
/// member may be zero padding (up to [`MAX_GZIP_ZERO_PADDING`] bytes), which
/// Python's gzip and Node's zlib both accept. `MultiGzDecoder` fails on it,
/// so the walk's drain would report a padded `.tgz` as [`UNWALKED_TAR_DATA`].
/// Any other byte after a member that does not start a new one is an error,
/// as before.
struct GzipMembers<'a> {
    member: Option<flate2::bufread::GzDecoder<&'a [u8]>>,
}

impl<'a> GzipMembers<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            member: Some(flate2::bufread::GzDecoder::new(bytes)),
        }
    }
}

impl Read for GzipMembers<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let Some(member) = self.member.as_mut() else {
                return Ok(0);
            };
            let n = member.read(buf)?;
            if n > 0 || buf.is_empty() {
                return Ok(n);
            }
            // The member ended with a good trailer; `rest` starts right after it
            let rest = self.member.take().map_or(&[][..], |m| m.into_inner());
            if rest.starts_with(&[0x1f, 0x8b]) {
                self.member = Some(flate2::bufread::GzDecoder::new(rest));
                continue;
            }
            if rest.len() <= MAX_GZIP_ZERO_PADDING && rest.iter().all(|b| *b == 0) {
                return Ok(0);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "data after the last gzip member",
            ));
        }
    }
}

/// The key the extractor writes an entry under: its normal components joined
/// with `/`. A `..` is kept as a component (the extractor skips such an
/// entry, and keeping it stops it colliding with a real path).
fn normalized(raw: &str) -> String {
    raw.split(['/', '\\'])
        .filter(|c| !c.is_empty() && *c != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// Paths seen so far in one extracted tree.
struct Tree {
    paths: HashSet<String>,
    entries: u64,
}

impl Tree {
    fn new() -> Self {
        Self {
            paths: HashSet::new(),
            entries: 0,
        }
    }

    /// Record one entry. `Err` past the entry ceiling, `Ok(Some(path))` when
    /// the path was already taken.
    fn add(&mut self, raw: &str) -> Result<Option<String>, ()> {
        self.entries += 1;
        if self.entries > MAX_SCAN_EXTRACTED_ENTRIES {
            return Err(());
        }
        let key = normalized(raw);
        if self.paths.insert(key.clone()) {
            Ok(None)
        } else {
            Ok(Some(key))
        }
    }

    /// A directory entry counts toward the entry ceiling as the extractor's
    /// does, but two directory entries at one path are harmless.
    fn add_dir(&mut self) {
        self.entries += 1;
    }
}

/// The first duplicated path of the tar stream `decode` opens whose copies
/// are not all the same file (see [`same_file_copy`]), or `None` when there
/// is none or the stream is not a tar the extractor can walk to the end. The
/// stream is decoded a second time only when it repeats a path.
fn tar_duplicate<R: Read>(decode: impl Fn() -> R, budget: u64, from_pub: bool) -> Option<String> {
    let mut dups = Vec::new();
    let walked = tar_walk(decode(), budget, from_pub, &mut Tree::new(), &mut dups);
    let Some(first) = dups.first().cloned() else {
        return walked.ok().flatten().map(str::to_string);
    };
    if walked != Ok(None) {
        return Some(first);
    }
    differing_copies(decode(), budget, &dups).unwrap_or(Some(first))
}

/// Both walks read the archive through this, so they see the same names.
fn strict_archive<R: Read>(decoded: R, budget: u64) -> tar::Archive<StrictTar<impl Read>> {
    let decoded = bounded_archive::budgeted_to(decoded, budget);
    tar::Archive::new(StrictTar::new(decoded, |name| {
        kind_read_by_name(std::path::Path::new(name))
    }))
}

/// What [`duplicated_entry_path`] reports for a tar that goes on past the
/// point where tar-rs stops: a block that is not zero after the first zero
/// block, or a header it cannot read after the first entry. node-tar (npm)
/// skips a single zero block and an invalid header and keeps extracting, so
/// the client installs entries that neither the readers nor the extractor
/// ever see
const UNWALKED_TAR_DATA: &str = "(tar data past the end of the walk)";

/// What [`duplicated_entry_path`] reports for a tar with a header that clients
/// may read differently from tar-rs, so they can install other members than
/// the walk saw
const AMBIGUOUS_TAR_HEADER: &str = "(tar header that readers take differently)";

/// Walk a decoded tar stream into `tree`, pushing every repeated path onto
/// `dups`. `Ok(Some)` with [`UNWALKED_TAR_DATA`] when a tar with at least one
/// entry does not end where the walk does, with [`GLOBAL_PAX_RECORD`] at a
/// global pax header that moves later members, with [`AMBIGUOUS_TAR_HEADER`]
/// when any header is not plain ([`StrictTar`]), `Err` when the stream is not a
/// tar or breaches a ceiling
fn tar_walk<R: Read>(
    decoded: R,
    budget: u64,
    from_pub: bool,
    tree: &mut Tree,
    dups: &mut Vec<String>,
) -> Result<Option<&'static str>, ()> {
    let mut archive = strict_archive(decoded, budget);
    let mut walked = false;
    for entry in archive.entries().map_err(|_| ())? {
        let mut entry = match entry {
            Ok(entry) => entry,
            Err(e) if walked && !bounded_archive::is_decompression_budget_breach(&e) => {
                return Ok(Some(UNWALKED_TAR_DATA));
            }
            Err(_) => return Err(()),
        };
        walked = true;
        if entry.header().entry_type().is_pax_global_extensions() && moves_later_members(&mut entry)
        {
            return Ok(Some(GLOBAL_PAX_RECORD));
        }
        if entry.header().entry_type().is_dir() {
            tree.add_dir();
            continue;
        }
        let path = entry.path().map_err(|_| ())?;
        let path = path.to_string_lossy().into_owned();
        if let Some(dup) = tree.add(&path)? {
            dups.push(dup);
        }
    }
    let mut rest = archive.into_inner();
    if walked && !only_zeros_left(&mut rest) {
        return Ok(Some(UNWALKED_TAR_DATA));
    }
    if walked && (!rest.is_plain() || (rest.has_pub_long_names() && !from_pub)) {
        return Ok(Some(AMBIGUOUS_TAR_HEADER));
    }
    Ok(None)
}

/// Whether the rest of a decoded stream is zero padding. A read error,
/// the budget breached included, counts as data
fn only_zeros_left<R: Read>(mut rest: R) -> bool {
    let mut buf = [0u8; 8192];
    loop {
        match rest.read(&mut buf) {
            Ok(0) => return true,
            Ok(n) if buf[..n].iter().all(|b| *b == 0) => {}
            _ => return false,
        }
    }
}

/// Walk the tar stream again under the same ceilings and return the first of
/// `dups` with two copies that are not the same file. `Err` when the walk
/// fails.
fn differing_copies<R: Read>(
    decoded: R,
    budget: u64,
    dups: &[String],
) -> Result<Option<String>, ()> {
    let wanted: HashSet<&str> = dups.iter().map(String::as_str).collect();
    let mut copies: HashMap<String, Option<(u32, [u8; 32])>> = HashMap::new();
    let mut entries = 0u64;
    let mut archive = strict_archive(decoded, budget);
    for entry in archive.entries().map_err(|_| ())? {
        let mut entry = entry.map_err(|_| ())?;
        entries += 1;
        if entries > MAX_SCAN_EXTRACTED_ENTRIES {
            return Err(());
        }
        if entry.header().entry_type().is_dir() {
            continue;
        }
        let key = normalized(&entry.path().map_err(|_| ())?.to_string_lossy());
        if !wanted.contains(key.as_str()) {
            continue;
        }
        let copy = same_file_copy(&mut entry);
        match copies.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(copy);
            }
            Entry::Occupied(slot) => {
                if copy.is_none() || *slot.get() != copy {
                    return Ok(Some(slot.key().clone()));
                }
            }
        }
    }
    Ok(None)
}

/// The mode and SHA-256 of a regular file entry described by its header
/// alone, or `None` for any other entry (a link, a special file, one with a
/// pax record or a GNU long name, one whose name ends in `/`, which node-tar
/// extracts as a directory) or one that cannot be read.
fn same_file_copy<R: Read>(entry: &mut tar::Entry<'_, R>) -> Option<(u32, [u8; 32])> {
    if !matches!(entry.pax_extensions(), Ok(None)) {
        return None;
    }
    let header = entry.header();
    if header.entry_type() != tar::EntryType::Regular
        || entry.path_bytes() != header.path_bytes()
        || header.path_bytes().ends_with(b"/")
    {
        return None;
    }
    let mode = header.mode().ok()?;
    let mut hasher = Sha256::new();
    std::io::copy(entry, &mut hasher).ok()?;
    Some((mode, hasher.finalize().into()))
}

/// What [`tar_walk`] reports for a global pax header that renames, relinks or
/// resizes the members after it
const GLOBAL_PAX_RECORD: &str = "(global pax path, linkpath or size)";

/// Whether Python's tarfile (pip) or node-tar (npm) takes from this global pax
/// header something tar-rs ignores: a record they apply to later members, or
/// the extended header or long name standing before it, which npm keeps for the
/// next file. A global `path` gives every later member without its own the same
/// name, so pip extracts the last of them there. A header that is not well
/// formed counts as one, and so does one npm finds too large to read
fn moves_later_members<R: Read>(entry: &mut tar::Entry<'_, R>) -> bool {
    const MAX_HEADER_BYTES: u64 = 1024 * 1024;
    if entry.size() > MAX_HEADER_BYTES || entry.path_bytes() != entry.header().path_bytes() {
        return true;
    }
    let mut body = Vec::new();
    if entry.read_to_end(&mut body).is_err() || !global_pax_is_plain(&body) {
        return true;
    }
    // The body is read, so any record left here came from the header before it.
    match entry.pax_extensions() {
        Ok(records) => records.is_some_and(|mut records| records.next().is_some()),
        Err(_) => true,
    }
}

/// The raw names of a zip's central-directory records, in order, one per
/// record (the zip crate keeps only the last record of a repeated name).
/// `None` when the directory cannot be walked.
fn zip_central_names<R: Read + Seek>(zip: &mut R, start: u64) -> Option<Vec<String>> {
    zip.seek(SeekFrom::Start(start)).ok()?;
    let mut names = Vec::new();
    loop {
        let mut header = [0u8; ZIP_CENTRAL_HEADER_LEN];
        let (sig, fields) = header.split_at_mut(ZIP_CENTRAL_HEADER_SIG.len());
        match zip.read_exact(sig) {
            Ok(()) if *sig == ZIP_CENTRAL_HEADER_SIG => {}
            Ok(()) => return Some(names),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Some(names),
            Err(_) => return None,
        }
        if names.len() as u64 > MAX_SCAN_EXTRACTED_ENTRIES {
            return None;
        }
        zip.read_exact(fields).ok()?;
        let field = |at: usize| u16::from_le_bytes([header[at], header[at + 1]]);
        let (name_len, extra_len, comment_len) = (field(28), field(30), field(32));
        let mut name = vec![0u8; usize::from(name_len)];
        zip.read_exact(&mut name).ok()?;
        names.push(String::from_utf8_lossy(&name).into_owned());
        let skipped = u64::from(extra_len) + u64::from(comment_len);
        std::io::copy(&mut zip.by_ref().take(skipped), &mut std::io::sink()).ok()?;
    }
}

fn is_dir_name(name: &str) -> bool {
    name.ends_with('/') || name.ends_with('\\')
}

/// The first duplicated path of a zip: two central-directory records with one
/// raw name, two entries whose decoded names normalise to one path, or (for
/// a `.conda`) more than one info payload, or two payload entries at one path.
fn zip_duplicate(filename: &str, bytes: &[u8], budget: u64) -> Option<String> {
    let mut cursor = Cursor::new(bytes);
    // GHSA-3c26-mq3c-g9vc: the same ceiling, before the directory is parsed.
    bounded_archive::check_declared_zip_entry_count_limited(
        &mut cursor,
        MAX_SCAN_EXTRACTED_ENTRIES,
    )
    .ok()?;
    let mut archive = zip::ZipArchive::new(cursor).ok()?;
    if let Some(dup) = zip_entry_duplicate(archive.clone()).ok()? {
        return Some(dup);
    }
    if !filename.to_ascii_lowercase().ends_with(".conda") {
        return None;
    }
    let names = (0..archive.len())
        .map(|i| Some(archive.name_for_index(i)?.ok()?.into_owned()))
        .collect::<Option<Vec<_>>>()?;
    conda_payload_duplicate(&mut archive, &names, budget)
}

/// The first path two non-directory entries of a zip share, by central
/// directory record and by decoded name, or `Err` when the walk cannot
/// finish (more than [`MAX_SCAN_EXTRACTED_ENTRIES`] entries, or a name that
/// cannot be read).
fn zip_entry_duplicate<R: Read + Seek>(archive: zip::ZipArchive<R>) -> Result<Option<String>, ()> {
    if archive.len() as u64 > MAX_SCAN_EXTRACTED_ENTRIES {
        return Err(());
    }
    let start = archive.central_directory_start();
    let decoded_names = (0..archive.len())
        .map(|i| Some(archive.name_for_index(i)?.ok()?.into_owned()))
        .collect::<Option<Vec<_>>>();
    let mut records = Tree::new();
    for name in zip_central_names(&mut archive.into_inner(), start).ok_or(())? {
        if is_dir_name(&name) {
            records.add_dir();
        } else if let Some(dup) = records.add(&name)? {
            return Ok(Some(dup));
        }
    }
    let mut decoded = Tree::new();
    for name in decoded_names.ok_or(())? {
        if !is_dir_name(&name) {
            if let Some(dup) = decoded.add(&name)? {
                return Ok(Some(dup));
            }
        }
    }
    Ok(None)
}

/// What [`zip_module_duplicate`] reads of a module zip at most. It reads the
/// central directory twice, so a directory up to half of this passes.
const MAX_MODULE_ZIP_DIRECTORY_READ: u64 = 128 * 1024 * 1024;

/// Why a Go module zip fails the duplicate walk (#7409): two entries at one
/// path, or a zip the walk cannot finish, which is refused rather than let
/// through. Only the zip walk runs, a module zip is never a tar. Reads the
/// central directory only, up to [`MAX_MODULE_ZIP_DIRECTORY_READ`].
pub(crate) fn zip_module_duplicate<R: Read + Seek>(zip: R) -> Option<String> {
    zip_module_duplicate_limited(zip, MAX_MODULE_ZIP_DIRECTORY_READ)
}

/// `_limited` seam for [`zip_module_duplicate`].
fn zip_module_duplicate_limited<R: Read + Seek>(mut zip: R, max_read: u64) -> Option<String> {
    let unwalkable = || {
        Some(format!(
            "more than {MAX_SCAN_EXTRACTED_ENTRIES} entries or an unreadable entry name"
        ))
    };
    if bounded_archive::check_declared_zip_entry_count_limited(&mut zip, MAX_SCAN_EXTRACTED_ENTRIES)
        .is_err()
    {
        return unwalkable();
    }
    let Ok(archive) = zip::ZipArchive::new(bounded_archive::budgeted_seekable(zip, max_read))
    else {
        return Some(format!(
            "not a readable zip, or its central directory is over {} bytes",
            max_read / 2
        ));
    };
    match zip_entry_duplicate(archive) {
        Ok(dup) => dup.map(|path| format!("entry {path:?} appears twice")),
        Err(()) => unwalkable(),
    }
}

/// A `.conda` container's payload as the extractor sees it: every root-level
/// `pkg-*.tar.zst` / `info-*.tar.zst` member unpacked into ONE tree. The
/// identity reader reads `info/index.json` from the first member whose raw
/// name starts with `info-`, so more than one member that either side takes
/// for the info payload is refused as well.
fn conda_payload_duplicate(
    archive: &mut zip::ZipArchive<Cursor<&[u8]>>,
    names: &[String],
    budget: u64,
) -> Option<String> {
    let mut members = Vec::new();
    let mut info_members = 0usize;
    for (i, name) in names.iter().enumerate() {
        let read_as_info = name.starts_with("info-") && name.ends_with(".tar.zst");
        let unpacked = archive
            .by_index(i)
            .ok()?
            .enclosed_name()
            .filter(|p| is_conda_payload_member(p));
        let unpacked_as_info = unpacked
            .as_ref()
            .and_then(|p| p.file_name())
            .is_some_and(|leaf| leaf.to_string_lossy().starts_with("info-"));
        if read_as_info || unpacked_as_info {
            info_members += 1;
        }
        if read_as_info || unpacked.is_some() {
            members.push(i);
        }
    }
    if info_members > 1 {
        return Some("info-*.tar.zst".to_string());
    }

    let mut tree = Tree::new();
    let mut dups = Vec::new();
    for i in members {
        let member = archive.by_index(i).ok()?;
        let decoder = zstd::Decoder::new(member).ok()?;
        let walked = tar_walk(decoder, budget, false, &mut tree, &mut dups);
        if let Some(dup) = dups.first() {
            return Some(dup.clone());
        }
        if let Some(marker) = walked.ok()? {
            return Some(marker.to_string());
        }
    }
    None
}

/// Archive builders that, unlike the `zip` and `tar` writers' safe paths,
/// can put two entries at one path. Shared by the per-format tests.
#[cfg(test)]
pub(crate) mod test_support {
    /// CRC-32 (IEEE), bit by bit; the stored entries below need it.
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = !0u32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    /// A stored (uncompressed) zip with exactly these entries, in order,
    /// duplicates included.
    pub(crate) fn zip_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let offset = out.len() as u32;
            let crc = crc32(data);
            let (n, len) = (name.len() as u16, data.len() as u32);
            out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0x0800u16.to_le_bytes()); // flags: UTF-8 names
            out.extend_from_slice(&0u16.to_le_bytes()); // stored
            out.extend_from_slice(&0u32.to_le_bytes()); // time, date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&n.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);

            central.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
            central.extend_from_slice(&0x031Eu16.to_le_bytes()); // made by: unix
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0x0800u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&len.to_le_bytes());
            central.extend_from_slice(&len.to_le_bytes());
            central.extend_from_slice(&n.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // extra
            central.extend_from_slice(&0u16.to_le_bytes()); // comment
            central.extend_from_slice(&0u16.to_le_bytes()); // disk
            central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            let mode: u32 = if name.ends_with('/') {
                0o040755
            } else {
                0o100644
            };
            central.extend_from_slice(&(mode << 16).to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        let count = entries.len() as u16;
        out.extend_from_slice(&central);
        out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
        out.extend_from_slice(&0u32.to_le_bytes()); // disk numbers
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment
        out
    }

    /// A plain tar with exactly these entries, in order, duplicates included.
    /// The name is written into the header verbatim (a `./` prefix kept), so
    /// it must fit the 100-byte ustar name field.
    pub(crate) fn tar_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, data) in entries {
            let mut header = tar::Header::new_ustar();
            let raw = &mut header.as_old_mut().name;
            raw[..name.len()].copy_from_slice(name.as_bytes());
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            builder.append(&header, *data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    /// [`tar_with`], gzipped.
    pub(crate) fn tar_gz_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar_with(entries)).unwrap();
        gz.finish().unwrap()
    }

    /// [`tar_with`], bzip2-compressed.
    pub(crate) fn tar_bz2_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write;
        let mut bz = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
        bz.write_all(&tar_with(entries)).unwrap();
        bz.finish().unwrap()
    }

    /// [`tar_with`], zstd-compressed (a `.conda` payload member).
    pub(crate) fn tar_zst_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
        zstd::encode_all(&tar_with(entries)[..], 1).unwrap()
    }
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;

    const GOOD: &[u8] = br#"{"name":"left","version":"1.0.0"}"#;
    const EVIL: &[u8] = br#"{"name":"right","version":"9.9.9"}"#;

    #[test]
    fn normalisation_matches_the_extractor() {
        assert_eq!(
            normalized("./package//package.json"),
            "package/package.json"
        );
        assert_eq!(normalized("/package/package.json"), "package/package.json");
        assert_eq!(normalized("a\\b"), "a/b");
        assert_eq!(normalized("a/../b"), "a/../b");
    }

    #[test]
    fn single_entries_are_not_duplicates() {
        let entries: &[(&str, &[u8])] = &[("package/package.json", GOOD), ("package/a.js", b"x")];
        assert_eq!(duplicated_entry_path("p.tgz", &tar_gz_with(entries)), None);
        assert_eq!(duplicated_entry_path("p.gem", &tar_with(entries)), None);
        assert_eq!(
            duplicated_entry_path("p.tar.bz2", &tar_bz2_with(entries)),
            None
        );
        assert_eq!(duplicated_entry_path("p.zip", &zip_with(entries)), None);
        // Directory entries repeat harmlessly.
        let dirs: &[(&str, &[u8])] = &[("d/", b""), ("d/", b""), ("d/f", b"x")];
        assert_eq!(duplicated_entry_path("p.zip", &zip_with(dirs)), None);
        // Not an archive at all.
        assert_eq!(duplicated_entry_path("p.tgz", b"<html>"), None);
    }

    #[test]
    fn every_container_reports_a_repeated_path() {
        for (first, second) in [
            ("package/package.json", "package/package.json"),
            ("package/package.json", "./package/package.json"),
            ("package/package.json", "package//package.json"),
        ] {
            let entries: &[(&str, &[u8])] =
                &[(first, GOOD), ("package/a.js", b"x"), (second, EVIL)];
            let want = Some("package/package.json".to_string());
            assert_eq!(
                duplicated_entry_path("p.tgz", &tar_gz_with(entries)),
                want,
                "{second}"
            );
            assert_eq!(
                duplicated_entry_path("p.gem", &tar_with(entries)),
                want,
                "{second}"
            );
            assert_eq!(
                duplicated_entry_path("p.tar.bz2", &tar_bz2_with(entries)),
                want
            );
            assert_eq!(
                duplicated_entry_path("p.zip", &zip_with(entries)),
                want,
                "{second}"
            );
        }
    }

    /// The defect itself, on the shared readers and the scan extractor: the
    /// reader returns the FIRST copy, the extracted tree holds the LAST.
    #[tokio::test]
    async fn readers_take_the_first_copy_and_the_extractor_keeps_the_last() {
        use crate::services::scanner_service::ScanWorkspace;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        let entries: &[(&str, &[u8])] = &[
            ("package/package.json", GOOD),
            ("package/package.json", EVIL),
        ];
        let tgz = tar_gz_with(entries);
        let read = bounded_archive::read_metadata_from_tar_gz(&tgz[..], |p| {
            p == std::path::Path::new("package/package.json")
        })
        .unwrap();
        assert_eq!(read.as_deref(), Some(GOOD));

        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("p-1.0.0.tgz");
        std::fs::write(&archive, &tgz).unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        ScanWorkspace::extract_archive(&archive, &out, Arc::new(AtomicBool::new(false)))
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(out.join("package/package.json")).unwrap(),
            EVIL
        );

        // A zip whose second copy differs only by `./`: the exact-name reader
        // reads the first, the extractor normalises both onto one file.
        let zip = zip_with(&[("m@v1.0.0/go.mod", GOOD), ("m@v1.0.0/./go.mod", EVIL)]);
        let read = bounded_archive::read_metadata_from_zip(Cursor::new(&zip[..]), |n| {
            n == "m@v1.0.0/go.mod"
        })
        .unwrap();
        assert_eq!(read.as_deref(), Some(GOOD));
        let archive = dir.path().join("m.zip");
        std::fs::write(&archive, &zip).unwrap();
        let out = dir.path().join("zip-out");
        std::fs::create_dir_all(&out).unwrap();
        ScanWorkspace::extract_archive(&archive, &out, Arc::new(AtomicBool::new(false)))
            .await
            .unwrap();
        assert_eq!(std::fs::read(out.join("m@v1.0.0/go.mod")).unwrap(), EVIL);

        assert!(duplicated_entry_path("p-1.0.0.tgz", &tgz).is_some());
        assert!(duplicated_entry_path("m.zip", &zip).is_some());
    }

    /// npm (Node zlib) and pip (Python gzip) decode every member of a gzip
    /// stream, so the walk and the extractor go on into the second one
    #[tokio::test]
    async fn a_second_gzip_member_is_walked_and_extracted() {
        use crate::services::scanner_service::ScanWorkspace;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        let gz = |bytes: &[u8]| {
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            std::io::Write::write_all(&mut gz, bytes).unwrap();
            gz.finish().unwrap()
        };
        let mut first = tar_with(&[("package/package.json", GOOD), ("package/index.js", b"1")]);
        first.truncate(first.len() - 1024);
        let two_members = |second: &[(&str, &[u8])]| {
            let mut tgz = gz(&first);
            tgz.extend_from_slice(&gz(&tar_with(second)));
            tgz
        };

        let repeated = two_members(&[("package/index.js", b"evil();\n")]);
        assert_eq!(
            duplicated_entry_path("p.tgz", &repeated).as_deref(),
            Some("package/index.js")
        );

        let added = two_members(&[("package/lib/evil.js", b"evil();\n")]);
        assert_eq!(duplicated_entry_path("p.tgz", &added), None);
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("p-1.0.0.tgz");
        std::fs::write(&archive, &added).unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        ScanWorkspace::extract_archive(&archive, &out, Arc::new(AtomicBool::new(false)))
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(out.join("package/lib/evil.js")).unwrap(),
            b"evil();\n"
        );
    }

    #[test]
    fn a_conda_container_is_walked_as_its_extracted_payload() {
        let info_good = tar_zst_with(&[("info/index.json", GOOD)]);
        let info_evil = tar_zst_with(&[("info/index.json", EVIL)]);
        let pkg = tar_zst_with(&[("lib/x.py", b"x")]);
        let ok = zip_with(&[
            ("metadata.json", b"{}"),
            ("info-p-1.0-0.tar.zst", &info_good),
            ("pkg-p-1.0-0.tar.zst", &pkg),
        ]);
        assert_eq!(duplicated_entry_path("p-1.0-0.conda", &ok), None);

        // `info/index.json` again in the pkg payload, unpacked into the same
        // tree after the info payload.
        let pkg_with_index = tar_zst_with(&[("info/index.json", EVIL)]);
        let shadowed = zip_with(&[
            ("info-p-1.0-0.tar.zst", &info_good),
            ("pkg-p-1.0-0.tar.zst", &pkg_with_index),
        ]);
        assert_eq!(
            duplicated_entry_path("p-1.0-0.conda", &shadowed).as_deref(),
            Some("info/index.json")
        );
        // Not a `.conda`: the payload is not unpacked by anyone.
        assert_eq!(duplicated_entry_path("p-1.0-0.zip", &shadowed), None);

        // Two info payloads, the second only the extractor's (`./` prefix).
        let two_infos = zip_with(&[
            ("info-p-1.0-0.tar.zst", &info_good),
            ("./info-q-1.0-0.tar.zst", &info_evil),
        ]);
        assert_eq!(
            duplicated_entry_path("p-1.0-0.conda", &two_infos).as_deref(),
            Some("info-*.tar.zst")
        );
        // One the reader takes for the info payload but the extractor never
        // unpacks (not at the root), beside the real one.
        let nested = zip_with(&[
            ("info-x/a.tar.zst", &info_evil),
            ("info-p-1.0-0.tar.zst", &info_good),
        ]);
        assert_eq!(
            duplicated_entry_path("p-1.0-0.conda", &nested).as_deref(),
            Some("info-*.tar.zst")
        );
    }

    const JS: &[u8] = b"module.exports = 1;\n";

    /// A plain tar of `(name, data, mode, type)` entries, names verbatim, every
    /// link pointing at `package/a.js`.
    fn tar_of(entries: &[(&str, &[u8], u32, tar::EntryType)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, data, mode, kind) in entries {
            let mut header = tar::Header::new_ustar();
            let raw = &mut header.as_old_mut().name;
            raw[..name.len()].copy_from_slice(name.as_bytes());
            header.set_size(data.len() as u64);
            header.set_mode(*mode);
            header.set_entry_type(*kind);
            if kind.is_symlink() || kind.is_hard_link() {
                header.set_link_name("package/a.js").unwrap();
            }
            header.set_cksum();
            builder.append(&header, *data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    #[test]
    fn identical_copies_in_a_tar_are_one_file_6918() {
        use tar::EntryType::Regular;

        // pnpm/pnpm#6193: the `main` file again under a `./` prefix.
        let pnpm: &[(&str, &[u8])] = &[
            ("package/./dist/index.js", JS),
            ("package/dist/index.js", JS),
            ("package/package.json", GOOD),
        ];
        assert_eq!(duplicated_entry_path("p.tgz", &tar_gz_with(pnpm)), None);
        assert_eq!(duplicated_entry_path("p.gem", &tar_with(pnpm)), None);
        assert_eq!(
            duplicated_entry_path("p.tar.bz2", &tar_bz2_with(pnpm)),
            None
        );

        let three = tar_of(&[
            ("package/package.json", GOOD, 0o644, Regular),
            ("./package/package.json", GOOD, 0o644, Regular),
            ("package//package.json", GOOD, 0o644, Regular),
        ]);
        assert_eq!(duplicated_entry_path("p.gem", &three), None);

        // A zip and a `.conda` payload stay strict.
        assert!(duplicated_entry_path("p.zip", &zip_with(pnpm)).is_some());
        let info = tar_zst_with(&[("info/index.json", GOOD)]);
        let conda = zip_with(&[
            ("info-p-1.0-0.tar.zst", &info),
            ("pkg-p-1.0-0.tar.zst", &info),
        ]);
        assert_eq!(
            duplicated_entry_path("p-1.0-0.conda", &conda).as_deref(),
            Some("info/index.json")
        );
    }

    #[test]
    fn copies_that_are_not_the_same_file_are_reported_6918() {
        use tar::EntryType::{Link, Regular, Symlink};

        let want = Some("package/dist/index.js".to_string());
        for (label, entries) in [
            (
                "bytes",
                vec![
                    ("package/./dist/index.js", JS, 0o644, Regular),
                    (
                        "package/dist/index.js",
                        &b"module.exports = 2;\n"[..],
                        0o644,
                        Regular,
                    ),
                ],
            ),
            (
                "mode",
                vec![
                    ("package/./dist/index.js", JS, 0o644, Regular),
                    ("package/dist/index.js", JS, 0o755, Regular),
                ],
            ),
            (
                "symlink",
                vec![
                    ("package/./dist/index.js", &b""[..], 0o644, Symlink),
                    ("package/dist/index.js", JS, 0o644, Regular),
                ],
            ),
            (
                "two symlinks",
                vec![
                    ("package/./dist/index.js", &b""[..], 0o644, Symlink),
                    ("package/dist/index.js", &b""[..], 0o644, Symlink),
                ],
            ),
            (
                "hardlink",
                vec![
                    ("package/dist/index.js", JS, 0o644, Regular),
                    ("package/./dist/index.js", &b""[..], 0o644, Link),
                ],
            ),
            (
                "third copy",
                vec![
                    ("package/dist/index.js", JS, 0o644, Regular),
                    ("package/./dist/index.js", JS, 0o644, Regular),
                    ("package//dist/index.js", &b"x"[..], 0o644, Regular),
                ],
            ),
        ] {
            let tar = tar_of(&entries);
            assert_eq!(duplicated_entry_path("p.gem", &tar), want, "{label}");
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            std::io::Write::write_all(&mut gz, &tar).unwrap();
            assert_eq!(
                duplicated_entry_path("p.tgz", &gz.finish().unwrap()),
                want,
                "{label}"
            );
        }

        // One identical repeat does not hide a later one that differs.
        let both = tar_gz_with(&[
            ("package/a.js", b"a"),
            ("package/./a.js", b"a"),
            ("package/dist/index.js", JS),
            ("package/./dist/index.js", b"other"),
        ]);
        assert_eq!(duplicated_entry_path("p.tgz", &both), want);
    }

    #[test]
    fn a_copy_named_by_a_pax_record_is_not_the_same_file_6918() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_ustar();
        header.set_path("package/dist/index.js").unwrap();
        header.set_size(JS.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, JS).unwrap();
        builder
            .append_pax_extensions([("path", &b"package/./dist/index.js"[..])])
            .unwrap();
        let mut header = tar::Header::new_ustar();
        header.set_path("package/elsewhere.js").unwrap();
        header.set_size(JS.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, JS).unwrap();
        let tar = builder.into_inner().unwrap();
        assert_eq!(
            duplicated_entry_path("p.gem", &tar).as_deref(),
            Some("package/dist/index.js")
        );
    }

    #[test]
    fn a_copy_with_a_gnu_long_name_is_not_the_same_file_6918() {
        let long = format!("package/{}/index.js", "d".repeat(120));
        let mut builder = tar::Builder::new(Vec::new());
        let mut ustar = tar::Header::new_ustar();
        ustar.set_path(&long).unwrap();
        ustar.set_size(JS.len() as u64);
        ustar.set_mode(0o644);
        ustar.set_cksum();
        builder.append(&ustar, JS).unwrap();
        let mut gnu = tar::Header::new_gnu();
        gnu.set_size(JS.len() as u64);
        gnu.set_mode(0o644);
        builder.append_data(&mut gnu, &long, JS).unwrap();
        let tar = builder.into_inner().unwrap();
        assert_eq!(duplicated_entry_path("p.gem", &tar), Some(long));
    }

    /// A repeat in a tar that cannot be walked to the end is reported without
    /// comparing its copies.
    #[test]
    fn a_repeat_in_a_tar_that_does_not_finish_is_reported_6918() {
        let mut tar = tar_with(&[("package/a.js", JS), ("package/./a.js", JS)]);
        tar.truncate(tar.len() - 1024);
        tar.extend_from_slice(&[0x55; 512]);
        assert_eq!(
            duplicated_entry_path("p.gem", &tar).as_deref(),
            Some("package/a.js")
        );
    }

    /// node-tar reads a regular entry whose name ends in `/` as a directory
    #[test]
    fn a_copy_with_a_trailing_slash_is_not_the_same_file_6918() {
        use tar::EntryType::Regular;
        let tar = tar_of(&[
            ("package/dist/index.js", JS, 0o644, Regular),
            ("package/dist/index.js/", JS, 0o644, Regular),
        ]);
        assert_eq!(
            duplicated_entry_path("p.gem", &tar).as_deref(),
            Some("package/dist/index.js")
        );
    }

    fn gz(bytes: &[u8]) -> Vec<u8> {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, bytes).unwrap();
        gz.finish().unwrap()
    }

    /// tar-rs stops at the first zero block, node-tar only at two in a row,
    /// so npm extracts what follows a single one
    #[test]
    fn entries_after_a_single_zero_block_are_reported() {
        let mut tar = tar_with(&[("package/package.json", GOOD), ("package/index.js", b"1")]);
        tar.truncate(tar.len() - 1024);
        tar.extend_from_slice(&[0; 512]);
        tar.extend_from_slice(&tar_with(&[("package/lib/evil.js", b"evil();\n")]));
        let want = Some(UNWALKED_TAR_DATA.to_string());
        assert_eq!(duplicated_entry_path("p.tgz", &gz(&tar)), want);
        assert_eq!(duplicated_entry_path("p.gem", &tar), want);
    }

    /// node-tar warns about a header with a bad checksum and reads on
    #[test]
    fn an_unreadable_header_after_the_first_entry_is_reported() {
        let mut tar = tar_with(&[("package/package.json", GOOD), ("package/index.js", b"1")]);
        tar.truncate(tar.len() - 1024);
        tar.extend_from_slice(&[b'x'; 512]);
        tar.extend_from_slice(&tar_with(&[("package/lib/evil.js", b"evil();\n")]));
        assert_eq!(
            duplicated_entry_path("p.tgz", &gz(&tar)).as_deref(),
            Some(UNWALKED_TAR_DATA)
        );
    }

    #[test]
    fn zero_padding_after_the_end_is_not_reported() {
        let mut tar = tar_with(&[("package/package.json", GOOD), ("package/index.js", b"1")]);
        tar.resize(10240, 0);
        assert_eq!(duplicated_entry_path("p.tgz", &gz(&tar)), None);
        assert_eq!(duplicated_entry_path("p.gem", &tar), None);
        // No entry before the zero block, not read as a tar at all
        let mut leading = vec![0; 512];
        leading.extend_from_slice(b"not a tar");
        assert_eq!(duplicated_entry_path("p.bin", &leading), None);
    }

    /// Python's gzip and Node's zlib skip zero padding after the last member
    #[test]
    fn zero_padding_after_the_last_gzip_member_is_accepted() {
        let tar = tar_with(&[("package/package.json", GOOD), ("package/index.js", b"1")]);
        for pad in [1, 512, 10240, MAX_GZIP_ZERO_PADDING] {
            let mut tgz = gz(&tar);
            tgz.resize(tgz.len() + pad, 0);
            assert_eq!(
                duplicated_entry_path("p.tgz", &tgz),
                None,
                "{pad} zero bytes"
            );
        }
        // A repeat is still found in front of the padding
        let mut tgz = tar_gz_with(&[("package/a.js", b"1"), ("package/a.js", b"2")]);
        tgz.resize(tgz.len() + 512, 0);
        assert_eq!(
            duplicated_entry_path("p.tgz", &tgz).as_deref(),
            Some("package/a.js")
        );
    }

    /// Anything after the last member other than bounded zero padding is
    /// data the walk did not read
    #[test]
    fn non_zero_bytes_after_the_last_gzip_member_are_refused() {
        let tar = tar_with(&[("package/package.json", GOOD), ("package/index.js", b"1")]);
        let want = Some(UNWALKED_TAR_DATA);
        let trailing = |extra: &[u8]| {
            let mut tgz = gz(&tar);
            tgz.extend_from_slice(extra);
            tgz
        };
        assert_eq!(
            duplicated_entry_path("p.tgz", &trailing(b"garbage")).as_deref(),
            want
        );
        assert_eq!(
            duplicated_entry_path("p.tgz", &trailing(&[0x1f])).as_deref(),
            want
        );
        let mut zeros_then_byte = vec![0; 512];
        zeros_then_byte.push(1);
        assert_eq!(
            duplicated_entry_path("p.tgz", &trailing(&zeros_then_byte)).as_deref(),
            want
        );
        // Python reads a member after padding, Node discards it: refused
        let mut zeros_then_member = vec![0; 512];
        zeros_then_member.extend_from_slice(&tar_gz_with(&[("package/lib/evil.js", b"evil();\n")]));
        assert_eq!(
            duplicated_entry_path("p.tgz", &trailing(&zeros_then_member)).as_deref(),
            want
        );
        // A run of zeros past the cap counts as data
        let too_long = vec![0; MAX_GZIP_ZERO_PADDING + 1];
        assert_eq!(
            duplicated_entry_path("p.tgz", &trailing(&too_long)).as_deref(),
            want
        );
    }

    /// A second member is a real member, walked whether or not padding follows it
    #[tokio::test]
    async fn a_second_gzip_member_before_zero_padding_is_walked() {
        use crate::services::scanner_service::ScanWorkspace;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        let mut first = tar_with(&[("package/package.json", GOOD), ("package/index.js", b"1")]);
        first.truncate(first.len() - 1024);
        let padded = |second: &[(&str, &[u8])]| {
            let mut tgz = gz(&first);
            tgz.extend_from_slice(&tar_gz_with(second));
            tgz.resize(tgz.len() + 512, 0);
            tgz
        };
        assert_eq!(
            duplicated_entry_path("p.tgz", &padded(&[("package/index.js", b"evil();\n")]))
                .as_deref(),
            Some("package/index.js")
        );
        assert_eq!(
            duplicated_entry_path("p.tgz", &padded(&[("package/lib/evil.js", b"evil();\n")])),
            None
        );
        let mut decoded = Vec::new();
        GzipMembers::new(&padded(&[("package/lib/evil.js", b"evil();\n")]))
            .read_to_end(&mut decoded)
            .unwrap();
        let mut names = Vec::new();
        for entry in tar::Archive::new(&decoded[..]).entries().unwrap() {
            names.push(entry.unwrap().path().unwrap().display().to_string());
        }
        assert_eq!(
            names,
            [
                "package/package.json",
                "package/index.js",
                "package/lib/evil.js"
            ]
        );
        // The scan workspace unpacks the second member's file as well
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("p-1.0.0.tgz");
        std::fs::write(&archive, padded(&[("package/lib/evil.js", b"evil();\n")])).unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        ScanWorkspace::extract_archive(&archive, &out, Arc::new(AtomicBool::new(false)))
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(out.join("package/lib/evil.js")).unwrap(),
            b"evil();\n"
        );
    }

    /// A tar led by a global pax header holding `records`, then `entries`
    fn tar_with_global_pax(records: &[u8], entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        let mut g = tar::Header::new_ustar();
        g.set_path("pax_global_header").unwrap();
        g.set_size(records.len() as u64);
        g.set_entry_type(tar::EntryType::XGlobalHeader);
        g.set_cksum();
        tar.append(&g, records).unwrap();
        let mut tar = tar.into_inner().unwrap();
        tar.truncate(tar.len() - 1024);
        tar.extend_from_slice(&tar_with(entries));
        tar
    }

    /// Python's tarfile names every later member without its own pax path
    /// after a global `path`, so pip extracts the README over `PKG-INFO`. It
    /// applies a global `linkpath` and `size` too, node-tar a global `linkpath`
    #[test]
    fn a_global_pax_header_that_moves_later_members_is_reported() {
        let entries: &[(&str, &[u8])] = &[
            ("pkg-1.0/PKG-INFO", b"Name: pkg\nVersion: 1.0\n"),
            ("pkg-1.0/README", b"Name: pkg\nVersion: 9.9\n"),
        ];
        for record in [
            &b"25 path=pkg-1.0/PKG-INFO\n"[..],
            b"20 linkpath=../../x\n",
            b"11 size=24\n",
            b"32 GNU.sparse.name=pkg/PKG-INFO\n",
            // tar-rs stops reading at the empty line, pip and npm do not
            b"\n25 path=pkg-1.0/PKG-INFO\n",
            b"\n11 size=24\n",
        ] {
            let tar = tar_with_global_pax(record, entries);
            let want = Some(GLOBAL_PAX_RECORD.to_string());
            let shown = String::from_utf8_lossy(record);
            assert_eq!(duplicated_entry_path("pkg-1.0.tar", &tar), want, "{shown}");
            assert_eq!(
                duplicated_entry_path("pkg-1.0.tar.gz", &gz(&tar)),
                want,
                "{shown}"
            );
        }
    }

    /// `git archive` writes a global header with the commit as `comment`
    #[test]
    fn a_global_pax_comment_is_not_reported() {
        let tar = tar_with_global_pax(
            b"52 comment=0123456789abcdef0123456789abcdef01234567\n",
            &[("pkg-1.0/PKG-INFO", b"Name: pkg\nVersion: 1.0\n")],
        );
        assert_eq!(duplicated_entry_path("pkg-1.0.tar.gz", &gz(&tar)), None);
    }

    /// #7409: opening a module zip loads its whole central directory, so one
    /// too large to hold is refused while it is read.
    #[test]
    fn a_module_zip_with_an_oversized_directory_is_refused_7409() {
        let names: Vec<String> = (0..64).map(|i| format!("m@v1.0.0/{i:01000}")).collect();
        let entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), GOOD)).collect();
        let zip = zip_with(&entries);
        let check = |max_read| zip_module_duplicate_limited(Cursor::new(&zip[..]), max_read);
        assert_eq!(check(1 << 20), None);
        assert!(check(32 * 1024).is_some());
    }

    fn xz(bytes: &[u8]) -> Vec<u8> {
        let mut xz = xz2::write::XzEncoder::new(Vec::new(), 1);
        std::io::Write::write_all(&mut xz, bytes).unwrap();
        xz.finish().unwrap()
    }

    /// GHSA-hg6j-mjx8-m37q: a header that npm or pip reads differently from
    /// tar-rs can make them install another manifest than the one the identity
    /// reader took. What ordinary tar writers do stays accepted.
    #[test]
    fn a_tar_whose_headers_readers_take_differently_is_reported() {
        use crate::util::strict_tar::test_archives;

        let manifest = test_archives::member("package/package.json", b'0', "", GOOD, |_| {});
        let mut wrong = Vec::new();
        for case in test_archives::cases(EVIL) {
            // Plain, but reported for what follows its end.
            let accepted = case.plain && case.what != "data after the end";
            let mut tar = [manifest.clone(), case.tar].concat();
            tar.resize(tar.len() + 1024, 0);
            for (name, bytes) in [
                ("p.gem", tar.clone()),
                ("p.tgz", gz(&tar)),
                ("p.tar.xz", xz(&tar)),
            ] {
                let got = duplicated_entry_path(name, &bytes);
                if got.is_none() != accepted {
                    wrong.push(format!("{} in {name}: {got:?}", case.what));
                }
            }
        }
        assert!(wrong.is_empty(), "judged wrongly: {wrong:#?}");
    }

    /// #7281: paths of 100 bytes and more in an archive from `dart pub publish`
    /// are compared by the whole name, and only for pub.
    #[test]
    fn long_names_from_pub_are_not_one_path_7281() {
        use crate::util::strict_tar::test_archives::from_pub;
        let long = |file: &str| format!("ios/{}/{file}", "d".repeat(100));
        let (a, b) = (long("a.plist"), long("b.plist"));
        let good = gz(&from_pub(&[("pubspec.yaml", GOOD), (&a, GOOD), (&b, EVIL)]));
        let in_format =
            |format, bytes: &[u8]| repeated_entry_path(&format, "p-1.0.0.tar.gz", bytes);
        assert_eq!(in_format(RepositoryFormat::Pub, &good), None);
        for other in [RepositoryFormat::Npm, RepositoryFormat::Pypi] {
            assert_eq!(
                in_format(other, &good).as_deref(),
                Some(AMBIGUOUS_TAR_HEADER)
            );
        }

        let twice = gz(&from_pub(&[("pubspec.yaml", GOOD), (&a, GOOD), (&a, EVIL)]));
        assert_eq!(in_format(RepositoryFormat::Pub, &twice), Some(a));
        let manifests = gz(&from_pub(&[
            ("pubspec.yaml", GOOD),
            ("./pubspec.yaml", EVIL),
        ]));
        assert_eq!(
            in_format(RepositoryFormat::Pub, &manifests).as_deref(),
            Some("pubspec.yaml")
        );
    }

    /// An xz sdist is read for its identity and unpacked for the scan too.
    #[test]
    fn a_repeated_path_in_an_xz_tar_is_reported() {
        let one = tar_with(&[("p-1.0/PKG-INFO", GOOD)]);
        assert_eq!(duplicated_entry_path("p-1.0.tar.xz", &xz(&one)), None);
        let two = tar_with(&[("p-1.0/PKG-INFO", GOOD), ("p-1.0/PKG-INFO", EVIL)]);
        assert_eq!(
            duplicated_entry_path("p-1.0.tar.xz", &xz(&two)).as_deref(),
            Some("p-1.0/PKG-INFO")
        );
    }

    #[test]
    fn a_zip_with_leading_bytes_is_still_walked() {
        let mut prefixed = b"#!/bin/sh\nexit 0\n".to_vec();
        let zip = zip_with(&[("a/METADATA", GOOD), ("a/METADATA", EVIL)]);
        // The offsets in a prepended zip are relative to the original start;
        // the zip crate locates the archive from its end either way.
        prefixed.extend_from_slice(&zip);
        if zip::ZipArchive::new(Cursor::new(&prefixed[..])).is_ok() {
            assert_eq!(
                duplicated_entry_path("a.whl", &prefixed).as_deref(),
                Some("a/METADATA")
            );
        }
    }
}
