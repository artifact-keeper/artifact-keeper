//! Tells a plain tar from one that readers may unpack differently.
//!
//! The scan unpacks a tar with the `tar` crate; the client unpacks the same
//! bytes with node-tar (npm) or Python's `tarfile` (pip). They resolve malformed
//! and contradictory headers differently: the first or the last of two `path`
//! records, a size or a name taken from another header, an invalid header
//! skipped together with its body or alone. An archive can use any of those to
//! install a file the scan never sees. Rather than list the differences, this
//! accepts only headers that leave nothing to resolve.

use std::io::Read;

const BLOCK: usize = 512;
/// npm ignores an extended header larger than this.
const MAX_EXTENSION_BYTES: u64 = 1024 * 1024;
/// The largest number npm accepts in a header field.
const MAX_NUMBER: i128 = (1 << 53) - 1;

/// The kind of file the scan recognises by this name, if any.
pub type KindOf = fn(&str) -> Option<&'static str>;

/// The magic and version pub writes. The version ends in a space where ustar
/// has a zero, so the `tar` crate does not take the header for a ustar one.
const PUB_MAGIC: &[u8] = b"ustar\x000 ";
/// pub cuts a name to this many bytes in the header after its long name.
const PUB_CUT_NAME: usize = 99;

/// A reader that passes a decoded tar stream on and checks its raw headers on
/// the way, so the archive is decoded only once.
///
/// It changes one thing: the header of a long name written by pub gets the
/// version of a ustar header. Clients take a long name from any header, the
/// `tar` crate only from one it recognises, and it would return this one as a
/// file called `././@LongLink` (#7281).
pub struct StrictTar<R> {
    inner: R,
    check: Check,
    /// The header read last, and how much of it was passed on.
    held: Vec<u8>,
    passed: usize,
}

impl<R> StrictTar<R> {
    pub fn new(inner: R, kind_of: KindOf) -> Self {
        Self {
            inner,
            check: Check {
                kind_of,
                refused: false,
                collected: Vec::new(),
                skip: 0,
                extension: None,
                pending: Pending::default(),
                after_zero_block: false,
                ended: false,
                pub_long_name: false,
                pub_long_names: false,
            },
            held: Vec::with_capacity(BLOCK),
            passed: 0,
        }
    }

    /// Whether every header read so far was plain.
    pub fn is_plain(&self) -> bool {
        !self.check.refused
    }

    /// Whether a long name read so far has the header pub writes. A reader that
    /// does not go through this one sees other names in such an archive.
    pub fn has_pub_long_names(&self) -> bool {
        self.check.pub_long_names
    }
}

impl<R: Read> Read for StrictTar<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.passed == self.held.len() && self.check.at_header() {
            self.held.clear();
            self.passed = 0;
            (&mut self.inner)
                .take(BLOCK as u64)
                .read_to_end(&mut self.held)?;
            self.check.feed(&self.held);
            if std::mem::take(&mut self.check.pub_long_name) {
                as_ustar(&mut self.held);
            }
        }
        if self.passed < self.held.len() {
            let n = buf.len().min(self.held.len() - self.passed);
            buf[..n].copy_from_slice(&self.held[self.passed..self.passed + n]);
            self.passed += n;
            return Ok(n);
        }
        let n = match self.check.until_header() {
            Some(rest) => buf.len().min(usize::try_from(rest).unwrap_or(usize::MAX)),
            None => buf.len(),
        };
        let n = self.inner.read(&mut buf[..n])?;
        self.check.feed(&buf[..n]);
        Ok(n)
    }
}

/// Turn a header with [`PUB_MAGIC`] into a ustar one. The checksum moves by the
/// difference, so one that was wrong stays wrong.
fn as_ustar(h: &mut [u8]) {
    let Some(sum) = number(&h[148..156]) else {
        return;
    };
    let sum = sum + i128::from(b'0' - b' ');
    h[264] = b'0';
    h[148..156].copy_from_slice(format!("{:06o}\0 ", sum & 0o777_777).as_bytes());
}

struct Check {
    kind_of: KindOf,
    refused: bool,
    /// The header, or the extension header's body, collected so far.
    collected: Vec<u8>,
    /// Bytes of member data and padding still to pass over.
    skip: u64,
    /// The extension header whose body is being collected: type and size.
    extension: Option<(u8, usize)>,
    pending: Pending,
    after_zero_block: bool,
    ended: bool,
    /// The header read last is a long name with the header pub writes.
    pub_long_name: bool,
    /// The archive has such a header.
    pub_long_names: bool,
}

/// What the extension headers since the last member say about the next one.
#[derive(Default)]
struct Pending {
    long_name: Option<Vec<u8>>,
    long_link: bool,
    pax: Option<PaxNames>,
    /// The long name has the header pub writes.
    from_pub: bool,
}

impl Pending {
    fn is_empty(&self) -> bool {
        self.long_name.is_none() && !self.long_link && self.pax.is_none()
    }
}

/// The records of an extended header that decide what is unpacked, and where.
#[derive(Default)]
struct PaxNames {
    path: Option<Vec<u8>>,
    has_linkpath: bool,
    size: Option<u64>,
}

impl Check {
    /// Whether the next byte is the first of a header that is still checked.
    fn at_header(&self) -> bool {
        self.until_header() == Some(0)
    }

    /// The bytes left before the next header, or `None` when no more headers are
    /// checked.
    fn until_header(&self) -> Option<u64> {
        if self.refused || self.ended {
            return None;
        }
        let body = self
            .extension
            .map_or(0, |(_, size)| size - self.collected.len());
        Some(self.skip + body as u64)
    }

    fn feed(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() && !self.refused && !self.ended {
            if self.skip > 0 {
                let n = self.skip.min(bytes.len() as u64);
                self.skip -= n;
                bytes = &bytes[n as usize..];
                continue;
            }
            let wanted = self.extension.map_or(BLOCK, |(_, size)| size);
            let n = (wanted - self.collected.len()).min(bytes.len());
            self.collected.extend_from_slice(&bytes[..n]);
            bytes = &bytes[n..];
            if self.collected.len() < wanted {
                continue;
            }
            let block = std::mem::take(&mut self.collected);
            let plain = match self.extension.take() {
                Some((kind, size)) => {
                    self.skip = padding(size as u64);
                    self.extension_body(kind, &block)
                }
                None => self.header(&block),
            };
            self.refused = plain.is_none();
        }
    }

    /// `None` when the header is not plain.
    fn header(&mut self, h: &[u8]) -> Option<()> {
        // npm ends the archive at two zero blocks in a row, other readers at one.
        if h.iter().all(|b| *b == 0) {
            self.ended = self.after_zero_block;
            self.after_zero_block = true;
            return self.pending.is_empty().then_some(());
        }
        require(!self.after_zero_block)?;

        let kind = h[156];
        let ustar = &h[257..265] == b"ustar\x0000";
        let gnu = &h[257..265] == b"ustar  \0";
        let is_extension = matches!(kind, b'x' | b'g' | b'L' | b'K');
        require(is_extension || matches!(kind, 0 | b'0'..=b'7'))?;

        let name = text(&h[..100])?;
        let link = text(&h[157..257])?;
        require(!name.is_empty())?;
        checksum_field(&h[148..156])?;
        for field in [100..108, 108..116, 116..124, 136..148] {
            number(&h[field])?;
        }
        let size = u64::try_from(number(&h[124..136])?).ok()?;

        let mut full_name = name.to_vec();
        if ustar {
            // npm reads two times from the end of a prefix that leaves room.
            let prefix = if h[475] == 0 {
                number(&h[476..488])?;
                number(&h[488..500])?;
                text(&h[345..475])?
            } else {
                // npm puts a `/` before the name here even when this is empty.
                require(h[345] != 0)?;
                text(&h[345..500])?
            };
            number(&h[329..337])?;
            number(&h[337..345])?;
            if !prefix.is_empty() {
                full_name = [prefix, b"/", name].concat();
            }
        } else {
            // Python reads a prefix there in any header.
            require(h[345] == 0)?;
        }

        if is_extension {
            let from_pub = kind == b'L' && &h[257..265] == PUB_MAGIC;
            require((ustar || gnu || from_pub) && link.is_empty())?;
            require((1..=MAX_EXTENSION_BYTES).contains(&size))?;
            self.extension = Some((kind, size as usize));
            self.pending.from_pub |= from_pub;
            self.pub_long_name = from_pub;
            self.pub_long_names |= from_pub;
            return Some(());
        }

        let pending = std::mem::take(&mut self.pending);
        let pax = pending.pax.unwrap_or_default();
        let is_link = matches!(kind, b'1' | b'2');
        let is_file = matches!(kind, 0 | b'0' | b'7');
        // npm looks for the link name in the header alone, and reads the body of
        // an entry it rejects as further entries.
        if is_link {
            require(!link.is_empty())?;
        } else {
            require(link.is_empty() && !pending.long_link && !pax.has_linkpath)?;
        }
        require(pax.size.is_none_or(|s| s == size))?;
        if pending.from_pub {
            // The readers of the manifest take the cut name for the whole one. Its
            // length keeps it from being the name of a manifest at the root.
            let long = pending.long_name.as_deref().unwrap_or_default();
            require(full_name.len() == PUB_CUT_NAME && long.starts_with(&full_name))?;
        }
        let renamed = pending
            .long_name
            .or(pax.path)
            .filter(|name| *name != full_name);
        let final_name = renamed.as_deref().unwrap_or(&full_name);
        if size > 0 {
            require(is_file && !final_name.ends_with(b"/"))?;
        }
        if let Some(renamed) = &renamed {
            // npm drops a pax path that is not ASCII when a chunk of its input
            // ends inside a character, and uses this name instead.
            if !renamed.is_ascii() {
                let kind = |name: &[u8]| (self.kind_of)(&String::from_utf8_lossy(name));
                let dropped = kind(&full_name[..]);
                require(dropped.is_none() || dropped == kind(&renamed[..]))?;
            }
            // Python cuts the name it leaves here at 100 bytes, which can be just
            // after a `/`. In an old-style header that makes it a directory, as it
            // does for npm when it drops the path.
            if size > 0 && full_name.ends_with(b"/") {
                require(kind != 0 && renamed.is_ascii())?;
            }
            require(!is_npm_root_shrinkwrap(&full_name))?;
        }
        self.skip = size.checked_add(padding(size))?;
        Some(())
    }

    fn extension_body(&mut self, kind: u8, body: &[u8]) -> Option<()> {
        match kind {
            b'g' => {
                require(self.pending.is_empty())?;
                require(global_pax_is_plain(body))
            }
            b'x' => {
                require(self.pending.is_empty())?;
                self.pending.pax = Some(pax_names(body)?);
                Some(())
            }
            _ => {
                let end = body.iter().rposition(|b| *b != 0)? + 1;
                let value = &body[..end];
                require(!value.contains(&0) && self.pending.pax.is_none())?;
                if kind == b'L' {
                    require(self.pending.long_name.is_none())?;
                    self.pending.long_name = Some(value.to_vec());
                } else {
                    require(!self.pending.long_link)?;
                    self.pending.long_link = true;
                }
                Some(())
            }
        }
    }
}

/// Whether a global extended header is well formed and says nothing about which
/// files the archive holds. Python and npm apply such records to every later
/// member; the `tar` crate ignores them.
pub fn global_pax_is_plain(body: &[u8]) -> bool {
    pax_names(body).is_some_and(|pax| pax.path.is_none() && !pax.has_linkpath && pax.size.is_none())
}

/// Whether npm would unpack this entry as the package's own
/// `npm-shrinkwrap.json`. It drops the first component, then a drive or root
/// from the front of the rest. On Windows `\` separates components too, and
/// there and on macOS the case of a name does not matter.
pub fn is_npm_root_shrinkwrap(path: &[u8]) -> bool {
    let path = String::from_utf8_lossy(path);
    let is_shrinkwrap = |name: &str| name.to_uppercase().to_lowercase() == "npm-shrinkwrap.json";
    let installed = |path: &str| {
        let Some((_, rest)) = path.split_once('/') else {
            return false;
        };
        let rest = rest.trim_start_matches("./");
        let last = rest.rsplit(['/', '\\', ':']).next().unwrap_or(rest);
        let rooted = match rest.as_bytes() {
            [b'/' | b'\\', ..] => true,
            [drive, b':', ..] => drive.is_ascii_alphabetic(),
            _ => false,
        };
        // How much a root covers (`\\server\share\`) is up to npm; judge the name.
        is_shrinkwrap(rest) || (rooted && is_shrinkwrap(last))
    };
    installed(&path) || installed(&path.replace('\\', "/"))
}

/// The records of a pax body, or `None` unless every one of them is well formed
/// and none can be read in two ways.
fn pax_names(mut body: &[u8]) -> Option<PaxNames> {
    // npm copies every record onto the object that holds the entry's own state,
    // so an unknown key can change how it reads the archive. Vendor keys
    // (`SCHILY.xattr.…`) contain a dot and cannot.
    const KEYS: [&[u8]; 16] = [
        b"path",
        b"linkpath",
        b"size",
        b"uid",
        b"gid",
        b"uname",
        b"gname",
        b"mtime",
        b"atime",
        b"ctime",
        b"charset",
        b"hdrcharset",
        b"comment",
        b"dev",
        b"ino",
        b"nlink",
    ];
    let mut names = PaxNames::default();
    let mut seen: Vec<&[u8]> = Vec::new();
    while !body.is_empty() {
        // `<length> <key>=<value>\n`, where the length counts the whole record.
        let digits = body.iter().position(|b| *b == b' ')?;
        require(digits <= 7 && body[0] != b'0')?;
        let length = usize::try_from(decimal(&body[..digits])?).ok()?;
        let (record, rest) = body.split_at_checked(length)?;
        body = rest;
        let record = record.get(digits + 1..)?.strip_suffix(b"\n")?;
        let equals = record.iter().position(|b| *b == b'=')?;
        let (key, value) = (&record[..equals], &record[equals + 1..]);

        require(!key.iter().any(|b| matches!(b, 0 | b'\n')))?;
        require(!key.starts_with(b"GNU.sparse."))?;
        if key.contains(&b'.') {
            // npm splits the body at every newline, so the rest of such a value
            // must not read as a record.
            for line in value.split(|b| *b == b'\n').skip(1) {
                require(!line.is_empty() && !starts_like_a_record(line))?;
            }
            continue;
        }
        require(KEYS.contains(&key) && !seen.contains(&key) && !value.contains(&b'\n'))?;
        seen.push(key);
        if matches!(key, b"path" | b"linkpath" | b"size") {
            require(!value.is_empty() && !value.contains(&0))?;
        }
        match key {
            b"path" => {
                // npm turns a value of digits into a number.
                require(!value.iter().all(u8::is_ascii_digit))?;
                // It drops one that is not UTF-8 and uses the header's name.
                std::str::from_utf8(value).ok()?;
                names.path = Some(value.to_vec());
            }
            b"linkpath" => names.has_linkpath = true,
            b"size" => names.size = Some(decimal(value)?),
            _ => {}
        }
    }
    Some(names)
}

/// npm skips any white space before the length, vertical tabs and Unicode spaces
/// included. Those start with a byte over 0x7f.
fn starts_like_a_record(line: &[u8]) -> bool {
    let is_space = |b: &u8| b.is_ascii_whitespace() || matches!(b, 0x0b | 0x80..);
    line.iter()
        .find(|b| !is_space(b))
        .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'+' | b'-'))
}

fn decimal(digits: &[u8]) -> Option<u64> {
    require(!digits.is_empty() && digits.iter().all(u8::is_ascii_digit))?;
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// A text field up to its first NUL. Some writers leave old bytes after it, which
/// every reader ignores, except that npm's pattern for them (`/\0.*/`) stops at a
/// line break: a newline, a return, or U+2028 and U+2029, which start with 0xe2.
fn text(field: &[u8]) -> Option<&[u8]> {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    let (value, rest) = field.split_at(end);
    let breaks_line = |b: &u8| matches!(b, b'\n' | b'\r' | 0xe2);
    (!rest.iter().any(breaks_line)).then_some(value)
}

/// A numeric field: octal digits (none is zero) or the binary form. npm rejects
/// a header with a binary number it cannot hold, whichever field that is in.
fn number(field: &[u8]) -> Option<i128> {
    if field[0] & 0x80 != 0 {
        require(matches!(field[0], 0x80 | 0xff))?;
        let start = if field[0] == 0xff { -1 } else { 0 };
        let value = field[1..]
            .iter()
            .fold(start, |n: i128, b| (n << 8) | i128::from(*b));
        return (value.abs() <= MAX_NUMBER).then_some(value);
    }
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    let digits = field[..end].trim_ascii();
    if digits.is_empty() {
        return Some(0);
    }
    require(digits.iter().all(|b| matches!(b, b'0'..=b'7')))?;
    i128::from_str_radix(std::str::from_utf8(digits).ok()?, 8).ok()
}

/// Octal digits that end inside the field. npm reads four bytes more.
fn checksum_field(field: &[u8]) -> Option<()> {
    let digits = field.trim_ascii_start();
    let end = digits.iter().position(|b| !matches!(b, b'0'..=b'7'))?;
    require(end > 0 && digits[end..].iter().all(|b| matches!(b, 0 | b' ')))
}

fn padding(size: u64) -> u64 {
    (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64
}

fn require(condition: bool) -> Option<()> {
    condition.then_some(())
}

/// Archives that npm and the `tar` crate read differently, and their controls.
/// Shared by the tests below and by the scan that has to grade them.
#[cfg(test)]
pub(crate) mod test_archives {
    use super::*;

    pub(crate) struct Case {
        pub(crate) what: String,
        /// The tar stream, without an end marker.
        pub(crate) tar: Vec<u8>,
        /// A control: every reader finds the shrinkwrap.
        pub(crate) plain: bool,
    }

    fn no_edit(_: &mut [u8]) {}

    pub(crate) fn pub_header(h: &mut [u8]) {
        h[257..265].copy_from_slice(PUB_MAGIC);
    }

    /// A tar as `dart pub publish` writes it: a path of 100 bytes and more stands
    /// before its file, whose own header has the first 99 bytes of it.
    pub(crate) fn from_pub(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar = Vec::new();
        for (name, body) in files {
            let mut cut = *name;
            if name.len() > PUB_CUT_NAME {
                cut = &name[..PUB_CUT_NAME];
                tar.extend(member(
                    "././@LongLink",
                    b'L',
                    "",
                    name.as_bytes(),
                    pub_header,
                ));
            }
            tar.extend(member(cut, b'0', "", body, pub_header));
        }
        tar.extend([0; 2 * BLOCK]);
        tar
    }

    /// One entry with a ustar header, `edit`ed before its checksum is set.
    pub(crate) fn member(
        name: &str,
        kind: u8,
        link: &str,
        body: &[u8],
        edit: impl FnOnce(&mut [u8]),
    ) -> Vec<u8> {
        let mut out = vec![0u8; BLOCK];
        let mut put = |at: usize, value: &[u8]| out[at..at + value.len()].copy_from_slice(value);
        put(0, name.as_bytes());
        put(100, b"0000644\x000000000\x000000000\0");
        put(124, format!("{:011o}\0{:011o}\0", body.len(), 0).as_bytes());
        put(148, b"        ");
        put(156, &[kind]);
        put(157, link.as_bytes());
        put(257, b"ustar\x0000");
        edit(&mut out);
        let sum: u32 = out.iter().map(|b| u32::from(*b)).sum();
        out[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend_from_slice(body);
        out.resize(out.len() + padding(body.len() as u64) as usize, 0);
        out
    }

    /// The body of an extended header.
    pub(crate) fn pax(records: &[(&str, &str)]) -> Vec<u8> {
        let mut out = String::new();
        for (key, value) in records {
            let rest = key.len() + value.len() + 3; // space, `=`, newline
            let mut length = rest + 1;
            while rest + length.to_string().len() != length {
                length += 1;
            }
            out.push_str(&format!("{length} {key}={value}\n"));
        }
        out.into_bytes()
    }

    /// npm 11.12.1 installs `shrinkwrap` as the package's own from every control and
    /// from most of the others. The rest only show a header readers take differently.
    pub(crate) fn cases(shrinkwrap: &[u8]) -> Vec<Case> {
        const TARGET: &str = "package/npm-shrinkwrap.json";
        let file = |name: &str, body: &[u8]| member(name, b'0', "", body, no_edit);
        let local = |records: &[(&str, &str)]| member("x", b'x', "", &pax(records), no_edit);
        let global = |records: &[(&str, &str)]| member("g", b'g', "", &pax(records), no_edit);
        let hidden = file(TARGET, shrinkwrap);
        let other = file("package/y", shrinkwrap);
        // A file whose body is the hidden entry, for a reader that skips only
        // its header.
        let carrier = |edit: fn(&mut [u8])| member("package/z", b'0', "", &hidden, edit);
        let with_link = member("package/z", b'0', "l", &hidden, no_edit);
        let length = shrinkwrap.len().to_string();
        let mut out = Vec::new();
        let mut add = |plain: bool, what: &str, parts: &[&[u8]]| {
            out.push(Case {
                what: what.to_string(),
                tar: parts.concat(),
                plain,
            });
        };

        // Controls: what tar writers do.
        add(true, "an ordinary file", &[&hidden]);
        add(
            true,
            "a global comment (`git archive`)",
            &[&global(&[("comment", "x")]), &hidden],
        );
        add(true, "a pax path", &[&local(&[("path", TARGET)]), &other]);
        // Longer than a header holds, with parts that fit on a disk (255 bytes).
        let long = format!("package/{0}/{0}/file", "d".repeat(150));
        add(
            true,
            "a long pax path",
            &[
                &local(&[("path", long.as_str())]),
                &file("package/d", b"x"),
                &hidden,
            ],
        );
        add(
            true,
            "a pax size equal to the header's",
            &[&local(&[("size", length.as_str())]), &hidden],
        );
        let vendor = [("mtime", "1700000000.5"), ("SCHILY.xattr.user.a", "b")];
        add(
            true,
            "pax times and vendor keys",
            &[&local(&vendor), &hidden],
        );
        let gnu = |h: &mut [u8]| h[257..265].copy_from_slice(b"ustar  \0");
        let long_name = member(
            "././@LongLink",
            b'L',
            "",
            format!("{TARGET}\0").as_bytes(),
            gnu,
        );
        add(true, "a GNU long name", &[&long_name, &other]);
        let long_link = member("././@LongLink", b'K', "", b"some/target\0", gnu);
        let other_name = member("././@LongLink", b'L', "", b"package/link\0", gnu);
        let link = member("package/l", b'2', "some", b"", gnu);
        add(
            true,
            "a GNU long link and long name",
            &[&long_link, &other_name, &link, &hidden],
        );
        let times = |h: &mut [u8]| h[476..500].copy_from_slice(b"14000000000 14000000000 ");
        add(
            true,
            "npm's times in the prefix",
            &[&member(TARGET, b'0', "", shrinkwrap, times)],
        );
        add(
            true,
            "data after the end",
            &[&hidden, &[0; 2 * BLOCK], &other],
        );

        add(
            true,
            "bytes left after a name",
            &[&member(
                "package/npm-shrinkwrap.json\0Link",
                b'0',
                "",
                shrinkwrap,
                no_edit,
            )],
        );
        let cut_name = |path: &str| {
            [
                local(&[("path", path)]),
                member("package/z/", b'0', "", &hidden, no_edit),
            ]
            .concat()
        };
        add(
            true,
            "a name Python cut after a slash",
            &[&cut_name("package/z/y"), &hidden],
        );

        // Entries inside the body of an entry npm rejects or reads as empty.
        add(
            false,
            "such a name under a path npm may drop",
            &[&cut_name("package/z/\u{e9}")],
        );
        let zero = [0u8; BLOCK];
        add(false, "an entry after one zero block", &[&zero, &hidden]);
        add(
            false,
            "a directory with a size",
            &[&member("package/z", b'5', "", &hidden, no_edit)],
        );
        add(false, "a file with a link name", &[&with_link]);
        add(
            false,
            "a link name hidden by a pax record",
            &[
                &member("x", b'x', "", b"12 linkpath=\n", no_edit),
                &with_link,
            ],
        );
        add(
            false,
            "a mode npm cannot read",
            &[&carrier(|h| h[100] = 0x81)],
        );
        add(
            false,
            "a time npm cannot read",
            &[&carrier(|h| h[136] = 0x81)],
        );
        add(
            false,
            "a size over npm's largest",
            &[&carrier(|h| {
                let size =
                    u64::from_str_radix(std::str::from_utf8(&h[124..135]).unwrap(), 8).unwrap();
                h[124..128].copy_from_slice(&[0x80, 0, 0, 1]);
                h[128..136].copy_from_slice(&size.to_be_bytes());
            })],
        );
        let mut unterminated = carrier(no_edit);
        let sum = std::str::from_utf8(&unterminated[148..154])
            .unwrap()
            .to_string();
        unterminated[148..156].copy_from_slice(format!("{sum:0>8}").as_bytes());
        add(false, "a checksum that fills its field", &[&unterminated]);
        add(
            false,
            "a global size",
            &[&global(&[("size", "0")]), &carrier(no_edit)],
        );
        add(
            false,
            "a global size after an empty line",
            &[
                &member("g", b'g', "", b"\n10 size=0\n", no_edit),
                &carrier(no_edit),
            ],
        );
        add(
            false,
            "a pax size after an empty line",
            &[
                &member("x", b'x', "", b"\n10 size=0\n", no_edit),
                &carrier(no_edit),
            ],
        );
        let size = (carrier(no_edit).len() - BLOCK).to_string();
        add(
            false,
            "two pax sizes",
            &[
                &local(&[("size", size.as_str()), ("size", "0")]),
                &carrier(no_edit),
            ],
        );
        add(
            false,
            "a pax key that is a field of npm's entry",
            &[&local(&[("blockRemain", "0")]), &carrier(no_edit)],
        );
        add(
            false,
            "a pax path npm reads as a number",
            &[&local(&[("path", "1")]), &carrier(no_edit)],
        );
        add(
            false,
            "a long link with a link name",
            &[
                &member("K", b'K', "l", &hidden, no_edit),
                &file("package/z", b""),
            ],
        );
        for kind in *b"xgLK" {
            let body = match kind {
                b'x' | b'g' => pax(&[("comment", "c")]),
                _ => b"package/y\0".to_vec(),
            };
            let what = format!("an extension `{}` without a name", kind as char);
            add(
                false,
                &what,
                &[
                    &member("", kind, "", &body, no_edit),
                    &file("package/y", b""),
                ],
            );
        }
        add(
            false,
            "a pax size before a long name",
            &[
                &local(&[("size", "1024")]),
                &other_name,
                &file("package/y", &[b'x'; 1024]),
            ],
        );

        // Entries that npm gives another name.
        let old_x = member("x", b'X', "", &pax(&[("path", TARGET)]), no_edit);
        add(false, "an old-style extended header", &[&old_x, &other]);
        let old_n = member("N", b'N', "", format!("{TARGET}\0").as_bytes(), no_edit);
        add(false, "an old-style long name", &[&old_n, &other]);
        add(
            false,
            "an extended header before a global one",
            &[
                &local(&[("path", TARGET)]),
                &global(&[("comment", "x")]),
                &other,
            ],
        );
        add(
            false,
            "two pax paths",
            &[&local(&[("path", "package/a"), ("path", TARGET)]), &other],
        );
        let empty_line = [b"\n".to_vec(), pax(&[("path", TARGET)])].concat();
        add(
            false,
            "a pax path after an empty line",
            &[&member("x", b'x', "", &empty_line, no_edit), &other],
        );
        add(
            false,
            "a long name before a pax path",
            &[&other_name, &local(&[("path", TARGET)]), &other],
        );
        let filler = "x".repeat(MAX_EXTENSION_BYTES as usize);
        add(
            false,
            "an extended header npm finds too large",
            &[
                &local(&[("comment", filler.as_str()), ("path", "package/a")]),
                &hidden,
            ],
        );
        add(
            false,
            "a pax path over a shrinkwrap",
            &[&local(&[("path", "package/a")]), &hidden],
        );
        for (what, space) in [
            ("a vertical tab", &b"\x0b"[..]),
            ("a no-break space", &b"\xc2\xa0"[..]),
        ] {
            // npm reads the second line as a record of its own.
            let line =
                |length: usize| [space, format!("{length}path={TARGET}").as_bytes()].concat();
            let value = [b"b\n".to_vec(), line(line(10).len() + 1)].concat();
            let key = b" SCHILY.xattr.a=";
            let length = 2 + key.len() + value.len() + 1;
            let body = [length.to_string().as_bytes(), key, &value, b"\n"].concat();
            assert_eq!(body.len(), length);
            let what = format!("a pax path after {what} in another record");
            add(
                false,
                &what,
                &[&member("x", b'x', "", &body, no_edit), &other],
            );
        }
        let slash = |h: &mut [u8]| h[475] = b'x';
        add(
            false,
            "an empty prefix npm still puts before the name",
            &[&member(
                "a:npm-shrinkwrap.json",
                b'0',
                "",
                shrinkwrap,
                slash,
            )],
        );
        // npm uses the header's name, a file the scan would have to see.
        let lock = file("package/x/package-lock.json", shrinkwrap);
        let not_text = member("x", b'x', "", b"19 path=package/\xff\xfe\n", no_edit);
        add(false, "a pax path npm cannot decode", &[&not_text, &lock]);
        let accented = local(&[("path", "package/\u{e9}")]);
        add(false, "a pax path npm may drop", &[&accented, &lock]);
        add(
            true,
            "an ordinary pax path that is not ASCII",
            &[&accented, &file("package/?", b"x"), &hidden],
        );
        add(
            false,
            "a name that goes on after a NUL",
            &[&member(
                "foo\0\nbar/npm-shrinkwrap.json",
                b'0',
                "",
                shrinkwrap,
                no_edit,
            )],
        );
        out
    }
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::test_archives::{from_pub, member, pub_header};
    use super::*;

    fn kind_of(name: &str) -> Option<&'static str> {
        name.ends_with("/package-lock.json").then_some("lockfile")
    }

    /// Whatever the size of the reads, which decide where a header is cut.
    #[test]
    fn only_plain_archives_are_plain() {
        let mut wrong = Vec::new();
        for case in test_archives::cases(br#"{"lockfileVersion":3}"#) {
            for chunk in [1, 511, 512, 8192] {
                let mut reader = StrictTar::new(&case.tar[..], kind_of);
                let mut buf = vec![0; chunk];
                let mut copy = Vec::new();
                loop {
                    let n = reader.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    copy.extend_from_slice(&buf[..n]);
                }
                assert!(copy == case.tar, "{}: the bytes were changed", case.what);
                if reader.is_plain() != case.plain {
                    wrong.push(format!("{} ({chunk} bytes at a time)", case.what));
                }
            }
        }
        assert!(wrong.is_empty(), "judged wrongly: {wrong:#?}");
    }

    /// Python puts the prefix of a GNU header before the name, others do not.
    fn names_read(tar: &[u8], chunk: usize) -> (Vec<String>, bool, bool) {
        struct Chunks<'a>(&'a [u8], usize);
        impl Read for Chunks<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = buf.len().min(self.1);
                self.0.read(&mut buf[..n])
            }
        }
        let mut archive = tar::Archive::new(StrictTar::new(Chunks(tar, chunk), kind_of));
        let names = archive
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        let mut rest = archive.into_inner();
        std::io::copy(&mut rest, &mut std::io::sink()).unwrap();
        (names, rest.is_plain(), rest.has_pub_long_names())
    }

    /// #7281: `dart pub publish` writes this header for a path of 100 bytes and
    /// more, and the path again, cut to 99 bytes, in the header of the file.
    #[test]
    fn a_long_name_from_pub_is_read_as_the_name_7281() {
        let long = |file: &str| format!("ios/{}/{file}", "d".repeat(100));
        let (a, b) = (long("a.plist"), long("b.plist"));
        let tar = from_pub(&[("pubspec.yaml", b"name: p"), (&a, b"x"), (&b, b"y")]);
        let names = vec!["pubspec.yaml".to_string(), a, b];
        for chunk in [1, 7, 511, 512, 513, 1 << 20] {
            assert_eq!(names_read(&tar, chunk), (names.clone(), true, true));
        }

        let gnu = |h: &mut [u8]| h[257..265].copy_from_slice(b"ustar  \0");
        let mut tar = member("././@LongLink", b'L', "", names[1].as_bytes(), gnu);
        tar.extend(member(&names[1][..99], b'0', "", b"x", gnu));
        tar.extend([0; 1024]);
        assert_eq!(names_read(&tar, 512), (names[1..2].to_vec(), true, false));
    }

    /// Only the names pub itself writes pass: a reader that misses the long name
    /// must not find another file's name in its place.
    #[test]
    fn a_long_name_from_pub_must_continue_the_name_in_the_header_7281() {
        let long = format!("ios/{}/a.plist", "d".repeat(100));
        let plain = |kind: u8, header_name: &str, long: &str| {
            let mut tar = member("././@LongLink", kind, "", long.as_bytes(), pub_header);
            tar.extend(member(header_name, b'0', "", b"x", pub_header));
            tar.extend([0; 1024]);
            let mut strict = StrictTar::new(&tar[..], kind_of);
            std::io::copy(&mut strict, &mut std::io::sink()).unwrap();
            strict.is_plain()
        };
        assert!(plain(b'L', &long[..99], &long));
        assert!(!plain(b'L', "pubspec.yaml", &long));
        assert!(!plain(b'L', &long[..98], &long));
        assert!(!plain(b'L', &"e".repeat(99), &long));
        assert!(!plain(b'L', "other.yaml", "pubspec.yaml"));
        assert!(!plain(b'K', &long[..99], &long));
        assert!(!plain(b'x', &long[..99], "17 path=pubspec\n"));
    }

    /// The header's checksum is carried over, not made right.
    #[test]
    fn a_wrong_checksum_from_pub_stays_wrong_7281() {
        let long = format!("ios/{}/a.plist", "d".repeat(100));
        let mut tar = from_pub(&[(&long, b"x")]);
        tar[0] = b'/';
        let mut archive = tar::Archive::new(StrictTar::new(&tar[..], kind_of));
        assert!(archive.entries().unwrap().next().unwrap().is_err());
    }

    #[test]
    fn a_prefix_in_a_gnu_header_is_not_plain() {
        for (prefix, plain) in [(&b""[..], true), (&b"hidden-0.9.0.dist-info"[..], false)] {
            let tar = test_archives::member("METADATA", b'0', "", b"x", |h| {
                h[257..265].copy_from_slice(b"ustar  \0");
                h[345..345 + prefix.len()].copy_from_slice(prefix);
            });
            let mut reader = StrictTar::new(&tar[..], kind_of);
            std::io::copy(&mut reader, &mut std::io::sink()).unwrap();
            assert_eq!(reader.is_plain(), plain);
        }
    }

    #[test]
    fn numbers_npm_cannot_hold_are_refused() {
        for (field, wanted) in [
            (&b"0000644\0"[..], Some(0o644)),
            (&b"   644 \0"[..], Some(0o644)),
            (&b"\0\0\0\0\0\0\0\0"[..], Some(0)),
            (&b"0000648\0"[..], None),
            (&b"\x80\0\0\0\0\0\x01\0"[..], Some(256)),
            (&b"\xff\xff\xff\xff\xff\xff\xff\xfe"[..], Some(-2)),
            (&b"\x81\0\0\0\0\0\0\0"[..], None),
            (&b"\x80\x20\0\0\0\0\0\0"[..], None),
        ] {
            assert_eq!(number(field), wanted, "{field:?}");
        }
    }

    #[test]
    fn npm_root_shrinkwraps_are_recognised() {
        for (path, wanted) in [
            ("package/npm-shrinkwrap.json", true),
            ("package/./npm-shrinkwrap.json", true),
            ("foo/C:/npm-shrinkwrap.json", true),
            ("foo/C:npm-shrinkwrap.json", true),
            ("foo/\\npm-shrinkwrap.json", true),
            ("foo/\\\\server\\share\\npm-shrinkwrap.json", true),
            ("package\\npm-shrinkwrap.json", true),
            ("package/NPM-Shrinkwrap.JSON", true),
            ("package/npm-\u{17f}hrin\u{212a}wrap.json", true),
            ("npm-shrinkwrap.json", false),
            ("package/x/npm-shrinkwrap.json", false),
            ("man3/B::Concise.3", false),
            ("foo/C:/index.js", false),
        ] {
            assert_eq!(is_npm_root_shrinkwrap(path.as_bytes()), wanted, "{path}");
        }
    }
}
