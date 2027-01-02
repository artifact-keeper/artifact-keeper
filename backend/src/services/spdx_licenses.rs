//! SPDX license identifier validation (#1152).
//!
//! Trivy returns license arrays per package; the scan_packages persistence
//! path joins multi-license entries into one SPDX expression (with " AND "
//! since #3866; it was " OR ", which inferred a choice the scanner never saw)
//! without verifying each element is a valid SPDX identifier. A package
//! shipping `Licenses: ["MIT", "Custom Commercial - see LICENSE"]` would
//! produce `"MIT OR Custom Commercial - see LICENSE"`, which a lenient
//! license-policy check reads as "MIT-licensed if you pick that arm" --
//! a green light despite the commercial restriction. A hostile package
//! author who controls a lockfile's license field can also smuggle a
//! pre-joined expression like `"MIT OR Apache-2.0"` as a single array
//! element, defeating per-element validation entirely.
//!
//! This module exposes [`is_valid_spdx_identifier`] and the helper
//! [`sanitize_license_term`] used by `convert_trivy_packages`. Unknown
//! terms are wrapped as `LicenseRef-...` per SPDX 2.3 section 10
//! ("License References"), which preserves the input for forensic /
//! audit purposes but prevents a downstream SPDX-aware policy engine
//! from interpreting the string as a known permissive license.
//!
//! The identifier list is a curated subset of the SPDX license registry
//! (https://spdx.org/licenses/) covering the licenses commonly seen in
//! OSS lockfiles. It is intentionally vendored rather than fetched at
//! build time so an offline / air-gapped build does not regress to "no
//! validation". When a new license needs to be recognised, add it here.

use once_cell::sync::Lazy;
use regex::Regex;

/// Curated subset of the SPDX license identifier list (v3.24+, deduplicated).
///
/// Source: https://spdx.org/licenses/ -- the entries below cover every
/// license that has appeared in artifact-keeper's production Trivy reports
/// as of 2026-05 plus the SPDX-recommended "popular" set. Sorted alphabetically
/// for ease of human auditing; the runtime lookup uses a HashSet.
const SPDX_IDENTIFIERS: &[&str] = &[
    "0BSD",
    "AAL",
    "AFL-1.1",
    "AFL-1.2",
    "AFL-2.0",
    "AFL-2.1",
    "AFL-3.0",
    "AGPL-1.0",
    "AGPL-1.0-only",
    "AGPL-1.0-or-later",
    "AGPL-3.0",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "Apache-1.0",
    "Apache-1.1",
    "Apache-2.0",
    "APSL-1.0",
    "APSL-1.1",
    "APSL-1.2",
    "APSL-2.0",
    "Artistic-1.0",
    "Artistic-1.0-Perl",
    "Artistic-1.0-cl8",
    "Artistic-2.0",
    "BSD-1-Clause",
    "BSD-2-Clause",
    "BSD-2-Clause-Patent",
    "BSD-2-Clause-Views",
    "BSD-3-Clause",
    "BSD-3-Clause-Attribution",
    "BSD-3-Clause-Clear",
    "BSD-3-Clause-LBNL",
    "BSD-3-Clause-Modification",
    "BSD-3-Clause-No-Nuclear-License",
    "BSD-3-Clause-No-Nuclear-License-2014",
    "BSD-3-Clause-No-Nuclear-Warranty",
    "BSD-4-Clause",
    "BSD-4-Clause-UC",
    "BSD-Source-Code",
    "BSL-1.0",
    "Beerware",
    "CC-BY-1.0",
    "CC-BY-2.0",
    "CC-BY-2.5",
    "CC-BY-3.0",
    "CC-BY-4.0",
    "CC-BY-SA-1.0",
    "CC-BY-SA-2.0",
    "CC-BY-SA-2.5",
    "CC-BY-SA-3.0",
    "CC-BY-SA-4.0",
    "CC-BY-NC-1.0",
    "CC-BY-NC-2.0",
    "CC-BY-NC-2.5",
    "CC-BY-NC-3.0",
    "CC-BY-NC-4.0",
    "CC-BY-NC-ND-1.0",
    "CC-BY-NC-ND-2.0",
    "CC-BY-NC-ND-2.5",
    "CC-BY-NC-ND-3.0",
    "CC-BY-NC-ND-4.0",
    "CC-BY-NC-SA-1.0",
    "CC-BY-NC-SA-2.0",
    "CC-BY-NC-SA-2.5",
    "CC-BY-NC-SA-3.0",
    "CC-BY-NC-SA-4.0",
    "CC-BY-ND-1.0",
    "CC-BY-ND-2.0",
    "CC-BY-ND-2.5",
    "CC-BY-ND-3.0",
    "CC-BY-ND-4.0",
    "CC-PDDC",
    "CC0-1.0",
    "CDDL-1.0",
    "CDDL-1.1",
    "CECILL-1.0",
    "CECILL-1.1",
    "CECILL-2.0",
    "CECILL-2.1",
    "CECILL-B",
    "CECILL-C",
    "CNRI-Python",
    "CPAL-1.0",
    "CPL-1.0",
    "CUA-OPL-1.0",
    "ECL-1.0",
    "ECL-2.0",
    "EFL-1.0",
    "EFL-2.0",
    "EPL-1.0",
    "EPL-2.0",
    "EUDatagrid",
    "EUPL-1.0",
    "EUPL-1.1",
    "EUPL-1.2",
    "Fair",
    "Frameworx-1.0",
    "GFDL-1.1",
    "GFDL-1.1-only",
    "GFDL-1.1-or-later",
    "GFDL-1.2",
    "GFDL-1.2-only",
    "GFDL-1.2-or-later",
    "GFDL-1.3",
    "GFDL-1.3-only",
    "GFDL-1.3-or-later",
    "GPL-1.0",
    "GPL-1.0+",
    "GPL-1.0-only",
    "GPL-1.0-or-later",
    "GPL-2.0",
    "GPL-2.0+",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-2.0-with-autoconf-exception",
    "GPL-2.0-with-bison-exception",
    "GPL-2.0-with-classpath-exception",
    "GPL-2.0-with-font-exception",
    "GPL-2.0-with-GCC-exception",
    "GPL-3.0",
    "GPL-3.0+",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "GPL-3.0-with-autoconf-exception",
    "GPL-3.0-with-GCC-exception",
    "HPND",
    "IPA",
    "IPL-1.0",
    "ISC",
    "JSON",
    "LGPL-2.0",
    "LGPL-2.0+",
    "LGPL-2.0-only",
    "LGPL-2.0-or-later",
    "LGPL-2.1",
    "LGPL-2.1+",
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "LGPL-3.0",
    "LGPL-3.0+",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
    "LPL-1.0",
    "LPL-1.02",
    "LPPL-1.0",
    "LPPL-1.1",
    "LPPL-1.2",
    "LPPL-1.3a",
    "LPPL-1.3c",
    "MIT",
    "MIT-0",
    "MIT-CMU",
    "MIT-feh",
    "MIT-Modern-Variant",
    "MITNFA",
    "MPL-1.0",
    "MPL-1.1",
    "MPL-2.0",
    "MPL-2.0-no-copyleft-exception",
    "MS-PL",
    "MS-RL",
    "MulanPSL-1.0",
    "MulanPSL-2.0",
    "NASA-1.3",
    "NCSA",
    "NPL-1.0",
    "NPL-1.1",
    "NPOSL-3.0",
    "NTP",
    "OFL-1.0",
    "OFL-1.1",
    "OLDAP-2.8",
    "OSL-1.0",
    "OSL-1.1",
    "OSL-2.0",
    "OSL-2.1",
    "OSL-3.0",
    "PHP-3.0",
    "PHP-3.01",
    "PostgreSQL",
    "Python-2.0",
    "Python-2.0.1",
    "QPL-1.0",
    "RPL-1.1",
    "RPL-1.5",
    "RPSL-1.0",
    "Ruby",
    "SISSL",
    "Sleepycat",
    "SPL-1.0",
    "Unicode-DFS-2015",
    "Unicode-DFS-2016",
    "Unicode-TOU",
    "Unlicense",
    "UPL-1.0",
    "Vim",
    "W3C",
    "W3C-19980720",
    "W3C-20150513",
    "WTFPL",
    "X11",
    "Xnet",
    "ZPL-1.1",
    "ZPL-2.0",
    "ZPL-2.1",
    "Zend-2.0",
    "Zlib",
    "zlib-acknowledgement",
];

/// Lowercase-keyed lookup so `apache-2.0` and `Apache-2.0` both validate.
/// SPDX 2.3 says identifiers MUST be case-sensitive, but Trivy and many
/// scanners normalize case inconsistently; matching case-insensitively
/// here trades strict SPDX compliance for not blackholing legitimate
/// licenses that arrive as `apache-2.0`. The output term is the canonical
/// (original-case) SPDX identifier so the persisted value stays compliant.
static SPDX_CANONICAL: Lazy<std::collections::HashMap<String, &'static str>> = Lazy::new(|| {
    SPDX_IDENTIFIERS
        .iter()
        .map(|id| (id.to_lowercase(), *id))
        .collect()
});

/// Characters legal inside an SPDX `LicenseRef-` identifier per SPDX 2.3:
/// idstring = 1*(ALPHA / DIGIT / "-" / "."). Anything else gets stripped.
static LICENSEREF_FILTER: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"[^A-Za-z0-9.\-]+").expect("static LICENSEREF_FILTER regex"));

/// Upper bound applied to a license-term input BEFORE regex / lowercase
/// passes. The downstream LicenseRef body is truncated to 64 chars, so
/// any value longer than [`LICENSE_TERM_INPUT_CAP`] is guaranteed to be
/// either a known SPDX identifier (the longest in [`SPDX_IDENTIFIERS`]
/// is well under 64 chars) or LicenseRef-bound output that would discard
/// the tail anyway. Capping the input prevents an attacker-controlled
/// multi-MB license string from forcing a full regex `replace_all` pass
/// and a full `to_lowercase` allocation before we throw the bytes away.
const LICENSE_TERM_INPUT_CAP: usize = 256;

/// Detect smuggled SPDX expressions inside a single array element.
/// Hostile `package.json` files can ship `"MIT OR Apache-2.0"` as a single
/// element so that per-element validation against a known-identifier list
/// still produces a green light against any permissive policy arm. The
/// presence of a whitespace-bounded `OR`/`AND`/`WITH` token at the top
/// level signals this case; we refuse to treat the element as a known
/// identifier even if a substring would match.
static EMBEDDED_OPERATOR: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(?:^|\s)(?:OR|AND|WITH)(?:\s|$)").expect("static EMBEDDED_OPERATOR regex")
});

/// True when `term` is exactly a SPDX 2.3 license identifier (case-
/// insensitive against the vendored list). False when the term contains
/// any whitespace-delimited operator like ` OR `, ` AND `, ` WITH `
/// (those must arrive as separate array elements; smuggling them as a
/// single element bypasses per-element validation).
///
/// Inputs longer than [`LICENSE_TERM_INPUT_CAP`] return `false` without
/// running any regex or allocating a lowercased copy — no SPDX
/// identifier is anywhere near that length, so we can safely fast-fail.
pub fn is_valid_spdx_identifier(term: &str) -> bool {
    let trimmed = term.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.len() > LICENSE_TERM_INPUT_CAP {
        return false;
    }
    if EMBEDDED_OPERATOR.is_match(trimmed) {
        return false;
    }
    SPDX_CANONICAL.contains_key(&trimmed.to_lowercase())
}

/// Normalize a single license term emitted by a scanner into a SPDX-safe
/// token suitable for joining into an expression with ` OR `.
///
/// - Empty / whitespace input -> `None` (caller filters before joining).
/// - Known SPDX identifier (case-insensitive match) -> canonical-case
///   form from [`SPDX_IDENTIFIERS`].
/// - Anything else -> `LicenseRef-<sanitised-input>` per SPDX 2.3
///   section 10. The sanitiser strips characters illegal inside an
///   idstring and truncates to 64 chars so a hostile multi-MB license
///   field can't blow up the persisted column.
///
/// The `LicenseRef-` prefix is deliberately conservative: a downstream
/// SPDX-aware policy engine will not silently classify a LicenseRef
/// token as permissive, which is the precise behaviour the issue calls
/// out as a green-lighting hazard.
pub fn sanitize_license_term(term: &str) -> Option<String> {
    let trimmed = term.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Cap the input BEFORE we touch the regex engine or allocate a
    // lowercased copy. The LicenseRef body is truncated to 64 chars
    // anyway, so any tail beyond [`LICENSE_TERM_INPUT_CAP`] is discarded
    // — there is no semantic loss, and an attacker cannot force a
    // multi-MB regex pass or a multi-MB lowercase allocation per
    // package row. Operate on a char-bounded prefix to avoid splitting
    // a multibyte sequence mid-grapheme.
    let bounded: String = trimmed.chars().take(LICENSE_TERM_INPUT_CAP).collect();
    let trimmed = bounded.as_str();

    if !EMBEDDED_OPERATOR.is_match(trimmed) {
        if let Some(canonical) = SPDX_CANONICAL.get(&trimmed.to_lowercase()) {
            return Some((*canonical).to_string());
        }
    }

    // Wrap unknown / smuggled terms as a LicenseRef so a SPDX-aware
    // consumer cannot interpret them as a permissive arm.
    let stripped = LICENSEREF_FILTER.replace_all(trimmed, "-");
    let stripped = stripped.trim_matches('-');
    if stripped.is_empty() {
        return Some("LicenseRef-NOASSERTION".to_string());
    }
    let truncated: String = stripped.chars().take(64).collect();
    Some(format!("LicenseRef-{}", truncated))
}

/// A Trivy expression containing a choice, or free text, must stay a
/// single opaque LicenseRef for allowlists (#1152). The readable part of
/// that reference replaces punctuation with hyphens and loses operand
/// boundaries. Retain the original bytes for deny rules without exposing
/// an OR expression to consumers of the exported SPDX string. Hex uses
/// only SPDX idstring characters. Never encode an unbounded input.
const TRIVY_EVIDENCE: &str = ".ak1.";
const TRIVY_TRUNCATED: &str = ".ak1.incomplete";

pub(crate) fn retain_trivy_evidence(raw: &str, mut sanitized: String) -> String {
    if !sanitized.starts_with("LicenseRef-") || sanitized.contains(' ') {
        return sanitized;
    }
    let raw = raw.trim();
    if raw.len() > LICENSE_TERM_INPUT_CAP {
        sanitized.push_str(TRIVY_TRUNCATED);
    } else if EMBEDDED_OPERATOR.is_match(raw)
        || license_words(raw).any(|word| is_valid_spdx_identifier(word.trim_end_matches('+')))
    {
        // Keep ordinary opaque names and original LicenseRefs byte-for-byte.
        // Only tag text that masks an expression or a recognizable license.
        sanitized.push_str(TRIVY_EVIDENCE);
        sanitized.push_str(&hex::encode(raw));
    }
    sanitized
}

/// Check the projection too, so a look-alike literal LicenseRef cannot
/// masquerade as an unrelated observation. Never evaluate nested markers.
fn trivy_evidence(term: &str) -> Option<(&str, String)> {
    let (wrapped, encoded) = term.rsplit_once(TRIVY_EVIDENCE)?;
    if !wrapped.starts_with("LicenseRef-") || encoded.len() > 2 * LICENSE_TERM_INPUT_CAP {
        return None;
    }
    let raw = String::from_utf8(hex::decode(encoded).ok()?).ok()?;
    (sanitize_license_term(&raw).as_deref() == Some(wrapped)).then_some((wrapped, raw))
}

/// Missing or incomplete license evidence, including a scanner placeholder
/// beside a real license in a list or merged observation. This is separate
/// from allowlist membership: a policy can deny unknowns with no allowlist.
pub fn has_unknown_license(license: &str) -> bool {
    fn unknown(term: &str) -> bool {
        [
            "",
            "unknown",
            "none",
            "noassertion",
            "LicenseRef-unknown",
            "LicenseRef-none",
            "LicenseRef-noassertion",
        ]
        .iter()
        .any(|marker| term.eq_ignore_ascii_case(marker))
    }
    license_declarations(license).iter().any(|value| {
        let term = value.trim();
        unknown(term)
            || term
                .split(|c: char| c.is_whitespace() || c == '(' || c == ')')
                .filter(|s| !s.is_empty())
                .any(|token| {
                    unknown(token)
                        || (token.starts_with("LicenseRef-")
                            && (token.ends_with(TRIVY_TRUNCATED)
                                || trivy_evidence(token).is_some_and(|(wrapped, raw)| {
                                    unknown(wrapped) || license_words(&raw).any(unknown)
                                })))
                })
    })
}

/// Deepest parenthesis nesting [`is_compound_spdx_expression`] accepts.
/// Real expressions nest two or three levels; the bound keeps a hostile
/// `((((...` license field from driving the recursive-descent parser into
/// a stack overflow.
const SPDX_EXPRESSION_MAX_DEPTH: usize = 32;

/// One lexical token of an SPDX license expression (SPDX 2.3 Annex D).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpdxToken<'a> {
    Open,
    Close,
    And,
    Or,
    With,
    Term(&'a str),
}

/// Split `input` into SPDX expression tokens, or `None` when it holds a
/// character no SPDX expression can contain (`/`, `,`, quotes, ...).
///
/// Operators are matched case-sensitively in upper case, as Annex D
/// specifies: `MIT and Apache-2.0` is prose, not an expression, and stays
/// a free-form name.
fn tokenize_spdx_expression(input: &str) -> Option<Vec<SpdxToken<'_>>> {
    let mut tokens = Vec::new();
    let mut rest = input;
    loop {
        rest = rest.trim_start();
        let Some(first) = rest.chars().next() else {
            return Some(tokens);
        };
        match first {
            '(' => {
                tokens.push(SpdxToken::Open);
                rest = &rest[1..];
            }
            ')' => {
                tokens.push(SpdxToken::Close);
                rest = &rest[1..];
            }
            _ => {
                let end = rest
                    .find(|c: char| c.is_whitespace() || c == '(' || c == ')')
                    .unwrap_or(rest.len());
                let word = &rest[..end];
                if !word
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '+' | ':'))
                {
                    return None;
                }
                tokens.push(match word {
                    "AND" => SpdxToken::And,
                    "OR" => SpdxToken::Or,
                    "WITH" => SpdxToken::With,
                    _ => SpdxToken::Term(word),
                });
                rest = &rest[end..];
            }
        }
    }
}

/// SPDX `idstring`: `1*(ALPHA / DIGIT / "-" / ".")`.
fn is_spdx_idstring(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
}

/// A standalone reference can be joined as written, without wrapping it
/// in another LicenseRef or looking it up in the license ID list.
pub(crate) fn is_spdx_license_reference(term: &str) -> bool {
    if let Some(id) = term.strip_prefix("LicenseRef-") {
        return is_spdx_idstring(id);
    }
    term.starts_with("DocumentRef-") && term.contains(':') && is_spdx_simple_expression(term)
}

/// A `simple-expression` operand: `license-id ["+"]`, `LicenseRef-<id>` or
/// `DocumentRef-<id>:LicenseRef-<id>`.
fn is_spdx_simple_expression(term: &str) -> bool {
    if let Some((doc, lic)) = term.split_once(':') {
        return doc
            .strip_prefix("DocumentRef-")
            .is_some_and(is_spdx_idstring)
            && lic
                .strip_prefix("LicenseRef-")
                .is_some_and(is_spdx_idstring);
    }
    is_spdx_idstring(term.strip_suffix('+').unwrap_or(term))
}

/// Recursive-descent parser over [`SpdxToken`]s for the Annex D grammar,
/// with the usual precedence `WITH` > `AND` > `OR`.
struct SpdxExpressionParser<'t, 'a> {
    tokens: &'t [SpdxToken<'a>],
    pos: usize,
}

impl SpdxExpressionParser<'_, '_> {
    fn peek(&self) -> Option<SpdxToken<'_>> {
        self.tokens.get(self.pos).copied()
    }

    fn eat(&mut self, want: SpdxToken<'_>) -> bool {
        let hit = self.peek() == Some(want);
        if hit {
            self.pos += 1;
        }
        hit
    }

    /// `or-expr := and-expr *("OR" and-expr)`
    fn or_expr(&mut self, depth: usize) -> bool {
        if !self.and_expr(depth) {
            return false;
        }
        while self.eat(SpdxToken::Or) {
            if !self.and_expr(depth) {
                return false;
            }
        }
        true
    }

    /// `and-expr := with-expr *("AND" with-expr)`
    fn and_expr(&mut self, depth: usize) -> bool {
        if !self.with_expr(depth) {
            return false;
        }
        while self.eat(SpdxToken::And) {
            if !self.with_expr(depth) {
                return false;
            }
        }
        true
    }

    /// `with-expr := "(" or-expr ")" / simple-expression ["WITH" exception-id]`
    fn with_expr(&mut self, depth: usize) -> bool {
        match self.peek() {
            Some(SpdxToken::Open) => {
                self.pos += 1;
                depth < SPDX_EXPRESSION_MAX_DEPTH
                    && self.or_expr(depth + 1)
                    && self.eat(SpdxToken::Close)
            }
            Some(SpdxToken::Term(term)) if is_spdx_simple_expression(term) => {
                self.pos += 1;
                if !self.eat(SpdxToken::With) {
                    return true;
                }
                match self.peek() {
                    Some(SpdxToken::Term(exception)) if is_spdx_idstring(exception) => {
                        self.pos += 1;
                        true
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }
}

/// True when `input` is a syntactically valid SPDX license expression
/// (SPDX 2.3 Annex D) that is *compound*: it combines licenses with `AND`
/// / `OR` or attaches an exception with `WITH`.
///
/// A lone identifier returns `false`, parenthesised or not — `(MIT)` is
/// valid SPDX, but a `(c)` license field is free text, not an expression
/// for a license named `c`: whether it belongs in a CycloneDX
/// `license.id` or `license.name` is a separate question (#1474), and
/// this function only answers "is this a structured expression that must
/// not be flattened into free text?" (#3866). Operands are checked for
/// SPDX `idstring` syntax, not membership of the license list, so
/// `MIT AND PSF-2.0` qualifies even though `PSF-2.0` is outside
/// [`SPDX_IDENTIFIERS`]; prose such as `BSD License`, `GPL v2 or later`
/// or `MIT/Apache-2.0` does not parse and therefore never qualifies.
pub fn is_compound_spdx_expression(input: &str) -> bool {
    let Some(tokens) = tokenize_spdx_expression(input) else {
        return false;
    };
    if !tokens
        .iter()
        .any(|t| matches!(t, SpdxToken::And | SpdxToken::Or | SpdxToken::With))
    {
        return false;
    }
    let mut parser = SpdxExpressionParser {
        tokens: &tokens,
        pos: 0,
    };
    parser.or_expr(0) && parser.pos == tokens.len()
}

/// A scanner license-list element that is already a *conjunctive* SPDX
/// expression, kept as written instead of being wrapped as one opaque
/// `LicenseRef-` by [`sanitize_license_term`] (#6379).
///
/// It qualifies when it is compound ([`is_compound_spdx_expression`]: it
/// combines licenses with `AND` or attaches an exception with `WITH`), has
/// no `OR` anywhere, and is at most [`LICENSE_TERM_INPUT_CAP`] characters.
/// Whitespace runs collapse to one space.
///
/// Every license of a conjunction applies, so keeping it cannot let a
/// policy pass the package on one arm: a policy that approves MIT alone
/// still fails `MIT AND PSF-2.0`. An `OR` offers a choice between arms, so
/// an element with one stays wrapped as before (#1152), and so does prose,
/// a lone identifier (which [`sanitize_license_term`] canonicalises) and an
/// oversized field.
///
/// Each license operand is rewritten as [`sanitize_license_term`] would a
/// lone term, so the result is a valid SPDX expression of listed ids: a
/// known identifier takes its canonical case (`mit` becomes `MIT`, with a
/// trailing `+` kept), and an identifier outside [`SPDX_IDENTIFIERS`]
/// becomes `LicenseRef-<sanitised>` on its own, leaving the rest of the
/// expression readable. `LicenseRef-` / `DocumentRef-` operands and the
/// exception after `WITH` are kept as written.
///
/// The result joins with other terms under ` AND ` without parentheses:
/// `AND` is associative and `WITH` binds tighter than it.
pub fn conjunctive_spdx_expression(term: &str) -> Option<String> {
    let trimmed = term.trim();
    if trimmed.chars().count() > LICENSE_TERM_INPUT_CAP {
        return None;
    }
    let tokens = tokenize_spdx_expression(trimmed)?;
    if tokens.iter().any(|t| matches!(t, SpdxToken::Or)) || !is_compound_spdx_expression(trimmed) {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut after_open = true;
    let mut after_with = false;
    for token in &tokens {
        let piece = match token {
            SpdxToken::Open => {
                if !after_open {
                    out.push(' ');
                }
                out.push('(');
                after_open = true;
                continue;
            }
            SpdxToken::Close => {
                out.push(')');
                continue;
            }
            SpdxToken::And => "AND".to_string(),
            SpdxToken::With => "WITH".to_string(),
            SpdxToken::Or => return None,
            SpdxToken::Term(t) if after_with => (*t).to_string(),
            SpdxToken::Term(t) => canonical_operand(t),
        };
        if !after_open {
            out.push(' ');
        }
        out.push_str(&piece);
        after_open = false;
        after_with = matches!(token, SpdxToken::With);
    }
    Some(out)
}

/// Canonical conjunctive terms of `license`, or `None` when it is not a plain
/// conjunction (#7417).
///
/// A conjunction is flattened to its canonical operands: parentheses are
/// dropped (`AND` is associative and `WITH` binds tighter), and each operand
/// is rewritten as [`canonical_operand`] does. A lone id or an opaque
/// `LicenseRef-...` returns `None` so callers treat the whole field as one
/// indivisible term; an `OR` expression returns `None` so a choice between
/// arms is never flattened into terms that all apply.
pub(crate) fn conjunctive_terms(license: &str) -> Option<Vec<String>> {
    let trimmed = license.trim();
    if trimmed.chars().count() > LICENSE_TERM_INPUT_CAP {
        return None;
    }
    let tokens = tokenize_spdx_expression(trimmed)?;
    if tokens.iter().any(|t| matches!(t, SpdxToken::Or)) || !is_compound_spdx_expression(trimmed) {
        return None;
    }
    let mut terms = Vec::new();
    let mut current = String::new();
    let mut after_with = false;
    for token in &tokens {
        match token {
            SpdxToken::And => {
                if !current.is_empty() {
                    terms.push(std::mem::take(&mut current));
                }
            }
            SpdxToken::With => {
                current.push_str(" WITH ");
                after_with = true;
            }
            SpdxToken::Term(t) => {
                let piece = if after_with {
                    (*t).to_string()
                } else {
                    canonical_operand(t)
                };
                current.push_str(&piece);
                after_with = false;
            }
            SpdxToken::Open | SpdxToken::Close | SpdxToken::Or => {}
        }
    }
    if !current.is_empty() {
        terms.push(current);
    }
    (!terms.is_empty()).then_some(terms)
}

/// One license operand of an expression in canonical form (#6379): a
/// listed id (with an optional `+`) in its canonical case, a `LicenseRef-`
/// or `DocumentRef-` reference as written, anything else wrapped as
/// [`sanitize_license_term`] wraps an unknown term.
fn canonical_operand(term: &str) -> String {
    if term.starts_with("LicenseRef-") || term.starts_with("DocumentRef-") {
        return term.to_string();
    }
    let (base, plus) = match term.strip_suffix('+') {
        Some(base) => (base, "+"),
        None => (term, ""),
    };
    if let Some(canonical) = SPDX_CANONICAL.get(&base.to_lowercase()) {
        return format!("{canonical}{plus}");
    }
    sanitize_license_term(term).unwrap_or_else(|| "LicenseRef-NOASSERTION".to_string())
}

// The line breaks mark a conjunction assembled from separate observations.
// The expression still uses ordinary SPDX syntax when its operands do.
const JOINED_LICENSE_START: &str = "(\n";
const JOINED_LICENSE_END: &str = "\n)";
const NON_SPDX_LICENSE_LIST: &str = "License declarations: ";

/// Recover the individual declarations in merged inventory, or the original
/// license field when it carries one declaration.
pub(crate) fn license_declarations(license: &str) -> Vec<std::borrow::Cow<'_, str>> {
    let license = license.trim();
    if let Some(terms) = license
        .strip_prefix(JOINED_LICENSE_START)
        .and_then(|body| body.strip_suffix(JOINED_LICENSE_END))
        .and_then(parenthesized_declarations)
    {
        return terms.into_iter().map(std::borrow::Cow::Borrowed).collect();
    }
    if let Some(terms) = license
        .strip_prefix(NON_SPDX_LICENSE_LIST)
        .and_then(|list| serde_json::from_str::<Vec<String>>(list).ok())
        .filter(|terms| !terms.is_empty())
    {
        return terms.into_iter().map(std::borrow::Cow::Owned).collect();
    }
    vec![std::borrow::Cow::Borrowed(license)]
}

/// Join independent observations as a conjunction, keeping the boundaries
/// of each observation for exact policy rules and SPDX choices. Unbalanced
/// source text uses a lossless array so it cannot change the grouping of a
/// neighboring declaration.
pub(crate) fn join_license_declarations<'a>(
    terms: impl IntoIterator<Item = std::borrow::Cow<'a, str>>,
) -> Option<String> {
    let mut seen = std::collections::HashSet::new();
    let terms: Vec<_> = terms
        .into_iter()
        .filter(|term| !term.is_empty() && seen.insert(term.clone()))
        .collect();
    if terms.is_empty() {
        return None;
    }
    if terms.len() == 1
        && !terms[0].starts_with(JOINED_LICENSE_START)
        && !terms[0].starts_with(NON_SPDX_LICENSE_LIST)
    {
        return terms.into_iter().next().map(std::borrow::Cow::into_owned);
    }
    if terms.iter().any(|term| !balanced_license_parentheses(term)) {
        let list = serde_json::to_string(&terms).expect("serializing license text");
        return Some(format!("{NON_SPDX_LICENSE_LIST}{list}"));
    }
    Some(format!(
        "{JOINED_LICENSE_START}({}){JOINED_LICENSE_END}",
        terms.join(") AND (")
    ))
}

fn balanced_license_parentheses(license: &str) -> bool {
    let mut depth = 0usize;
    for byte in license.bytes() {
        match byte {
            b'(' => depth += 1,
            b')' if depth == 0 => return false,
            b')' => depth -= 1,
            _ => {}
        }
    }
    depth == 0
}

fn parenthesized_declarations(mut license: &str) -> Option<Vec<&str>> {
    let mut terms = Vec::new();
    loop {
        let body = license.strip_prefix('(')?;
        let mut depth = 0usize;
        let end = body.bytes().position(|byte| match byte {
            b'(' => {
                depth += 1;
                false
            }
            b')' if depth == 0 => true,
            b')' => {
                depth -= 1;
                false
            }
            _ => false,
        })?;
        terms.push(&body[..end]);
        let rest = &body[end + 1..];
        if rest.is_empty() {
            return Some(terms);
        }
        license = rest.strip_prefix(" AND ")?;
    }
}

/// Where a package's declared license stands against a policy's lists.
/// Ordered worst first, so `AND` is a minimum and `OR`, short of a denial, a
/// maximum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LicenseStanding {
    /// Named on the denylist.
    Denied,
    /// Not denied, but the policy has an allowlist and this is not on it.
    Unlisted,
    /// Not denied, and on the allowlist (or the policy has none).
    Accepted,
}

fn listed(list: &[String], term: &str) -> bool {
    list.iter().any(|entry| entry.eq_ignore_ascii_case(term))
}

/// Whether `term` is on the denylist, as written or without its `+`
/// ("or later"): denying a license denies the same license or later.
fn denied_term(denied: &[String], term: &str) -> bool {
    listed(denied, term) || listed(denied, term.trim_end_matches('+'))
}

fn term_standing(term: &str, denied: &[String], allowed: &[String]) -> LicenseStanding {
    // Joining a reference must preserve the standalone checks for suffixes
    // and embedded LicenseRefs as well as the fully qualified reference.
    if denied_term(denied, term)
        || (is_spdx_license_reference(term) && names_a_denied_license(term, denied))
        || (!denied.is_empty()
            && trivy_evidence(term).is_some_and(|(wrapped, raw)| {
                denied_term(denied, wrapped)
                    || denied_term(denied, &raw)
                    || names_a_denied_license(&raw, denied)
            }))
    {
        LicenseStanding::Denied
    } else if !allowed.is_empty() && !listed(allowed, term) {
        LicenseStanding::Unlisted
    } else {
        LicenseStanding::Accepted
    }
}

/// Standing of a declared license, which may be an SPDX expression.
///
/// A license string named verbatim on either list is decided by that entry.
/// Otherwise a compound expression is decided operand by operand: every
/// license joined by `AND` binds the user, so the expression stands as its
/// worst operand. `OR` offers a choice, so against an allowlist it stands as
/// its best operand; a DENIED operand denies the expression all the same, so
/// a denied license cannot pass by being offered beside another one, and the
/// answer does not depend on whether the declaration is tidy. An exception
/// attached with `WITH` does not change which license it is, and `+` ("or
/// later") does not either.
///
/// Text that is not a well-formed compound expression cannot be decided
/// operand by operand, and real package metadata is full of it: a single id
/// in parentheses, `and` / `or` in lower case, `MIT/GPL-3.0-only`,
/// `GPL-3.0-only, MIT`, an unbalanced parenthesis. Such text is refused when
/// it NAMES a denied license anywhere ([`names_a_denied_license`]), so a
/// denylist does not depend on the declaration being tidy; otherwise it is
/// compared whole, as before.
pub fn license_standing(license: &str, denied: &[String], allowed: &[String]) -> LicenseStanding {
    let license = license.trim();
    if listed(denied, license) {
        return LicenseStanding::Denied;
    }
    if listed(allowed, license) {
        return LicenseStanding::Accepted;
    }
    license_declarations(license)
        .iter()
        .map(|term| single_license_standing(term, denied, allowed))
        .min()
        .unwrap_or(LicenseStanding::Unlisted)
}

fn single_license_standing(
    license: &str,
    denied: &[String],
    allowed: &[String],
) -> LicenseStanding {
    let license = license.trim();
    if listed(denied, license) {
        return LicenseStanding::Denied;
    }
    if listed(allowed, license) {
        return LicenseStanding::Accepted;
    }
    let tokens = if is_compound_spdx_expression(license) {
        tokenize_spdx_expression(license)
    } else {
        None
    };
    let Some(tokens) = tokens else {
        if names_a_denied_license(license, denied) {
            return LicenseStanding::Denied;
        }
        return term_standing(license, denied, allowed);
    };
    let mut eval = StandingEvaluator {
        tokens: &tokens,
        pos: 0,
        denied,
        allowed,
    };
    eval.or_expr()
}

/// Whether free-form license text names a license on the denylist: the text
/// is cut at every character an SPDX identifier cannot contain (spaces,
/// parentheses, `/`, `,`, `&`, `;`, `|`, `:`, quotes ...), each piece loses
/// surrounding `.` and `-` and a `.html` / `.txt` ending, and is looked up
/// with and without a trailing `+`. Linear in the text.
fn names_a_denied_license(license: &str, denied: &[String]) -> bool {
    if denied.is_empty() {
        return false;
    }
    license_words(license).any(|piece| denied_term(denied, piece))
}

fn license_words(license: &str) -> impl Iterator<Item = &str> {
    license
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '+')))
        .map(|piece| {
            // Sentence and URL forms: `GPL-3.0-only.`, `.../GPL-3.0-only.html`.
            let piece = piece.trim_matches(|c| c == '.' || c == '-');
            let lower = piece.to_ascii_lowercase();
            match [".html", ".txt"].iter().find(|ext| lower.ends_with(*ext)) {
                Some(ext) => &piece[..piece.len() - ext.len()],
                None => piece,
            }
        })
        .filter(|piece| !piece.is_empty())
}

/// Evaluates a token stream [`is_compound_spdx_expression`] already accepted,
/// so the grammar and the nesting depth are known to be in bounds.
struct StandingEvaluator<'a, 't> {
    tokens: &'a [SpdxToken<'t>],
    pos: usize,
    denied: &'a [String],
    allowed: &'a [String],
}

impl<'t> StandingEvaluator<'_, 't> {
    fn peek(&self) -> Option<SpdxToken<'t>> {
        self.tokens.get(self.pos).copied()
    }

    fn or_expr(&mut self) -> LicenseStanding {
        let mut standing = self.and_expr();
        while self.peek() == Some(SpdxToken::Or) {
            self.pos += 1;
            let other = self.and_expr();
            // A denied license is denied wherever it is named: offering an
            // alternative beside it does not make the package acceptable.
            standing = if standing == LicenseStanding::Denied || other == LicenseStanding::Denied {
                LicenseStanding::Denied
            } else {
                standing.max(other)
            };
        }
        standing
    }

    fn and_expr(&mut self) -> LicenseStanding {
        let mut standing = self.with_expr();
        while self.peek() == Some(SpdxToken::And) {
            self.pos += 1;
            standing = standing.min(self.with_expr());
        }
        standing
    }

    fn with_expr(&mut self) -> LicenseStanding {
        match self.peek() {
            Some(SpdxToken::Open) => {
                self.pos += 1;
                let standing = self.or_expr();
                if self.peek() == Some(SpdxToken::Close) {
                    self.pos += 1;
                }
                standing
            }
            Some(SpdxToken::Term(term)) => {
                self.pos += 1;
                let standing = term_standing(term, self.denied, self.allowed);
                if self.peek() == Some(SpdxToken::With) {
                    // `<license> WITH <exception>`: the exception token is
                    // consumed and the license decides.
                    self.pos += 2;
                }
                standing
            }
            // Unreachable on an accepted expression; fail toward refusal.
            _ => {
                self.pos += 1;
                LicenseStanding::Denied
            }
        }
    }
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trivy_inventory_distinguishes_lossy_collisions_and_unknowns_6783() {
        let term = |text| retain_trivy_evidence(text, sanitize_license_term(text).unwrap());
        let choice = term("MIT OR GPL-3.0-only");
        let opaque = term("MIT-OR-GPL-3.0-only");
        assert_ne!(choice, opaque);
        assert_eq!(opaque, "LicenseRef-MIT-OR-GPL-3.0-only");
        assert_eq!(term("Custom Commercial"), "LicenseRef-Custom-Commercial");
        assert_eq!(term("NOASSERTION"), "LicenseRef-NOASSERTION");
        assert!(has_unknown_license(&term("MIT OR NOASSERTION")));
        let deny = ["GPL-3.0-only".to_owned()];
        assert_eq!(
            license_standing(&format!("ISC AND {choice}"), &deny, &[]),
            LicenseStanding::Denied
        );
        assert_eq!(
            license_standing(&opaque, &deny, &[]),
            LicenseStanding::Accepted
        );
        assert_eq!(
            license_standing(&choice, &["LicenseRef-MIT-OR-GPL-3.0-only".into()], &[]),
            LicenseStanding::Denied
        );
        for unknown in [
            "",
            "UNKNOWN",
            "none",
            "NOASSERTION",
            "LicenseRef-noassertion",
            "MIT AND LicenseRef-NONE",
        ] {
            assert!(has_unknown_license(unknown), "{unknown}");
        }
        assert!(!has_unknown_license("LicenseRef-UnknownVendor"));
        assert!(trivy_evidence("LicenseRef-Test.ak1.00").is_none());
        assert!(trivy_evidence("LicenseRef-Test.ak1.bad").is_none());
    }

    #[test]
    fn merged_license_declarations_preserve_opaque_text_and_exact_rules() {
        use std::borrow::Cow;

        let opaque = "Commercial License (unbalanced";
        let joined = join_license_declarations([Cow::Borrowed("MIT"), Cow::Borrowed(opaque)])
            .expect("two license declarations");
        assert_eq!(license_declarations(&joined), ["MIT", opaque]);
        assert_eq!(
            license_standing(&joined, &[opaque.into()], &[]),
            LicenseStanding::Denied
        );

        let source = join_license_declarations([Cow::Borrowed(joined.as_str())]).unwrap();
        assert_eq!(license_declarations(&source), [joined.as_str()]);
        assert_eq!(
            license_standing(&source, &[joined], &[]),
            LicenseStanding::Denied
        );
    }

    /// #6379: only a compound expression without `OR`, within the input
    /// cap, is kept; whitespace is normalised.
    #[test]
    fn conjunctive_spdx_expression_keeps_only_conjunctions_6379() {
        for (input, want) in [
            ("MIT AND PSF-2.0", Some("MIT AND LicenseRef-PSF-2.0")),
            (" MIT\tAND  PSF-2.0 ", Some("MIT AND LicenseRef-PSF-2.0")),
            ("(MIT AND ISC) AND Zlib", Some("(MIT AND ISC) AND Zlib")),
            ("GPL-2.0+ AND MIT", Some("GPL-2.0+ AND MIT")),
            ("( MIT AND ISC )AND Zlib", Some("(MIT AND ISC) AND Zlib")),
            // Known ids take their canonical case.
            ("mit AND isc", Some("MIT AND ISC")),
            // PSF-2.0 is not on the list: wrapped alone, as a lone PSF-2.0 is.
            ("mit AND psf-2.0", Some("MIT AND LicenseRef-psf-2.0")),
            ("gpl-2.0+ AND apache-2.0", Some("GPL-2.0+ AND Apache-2.0")),
            (
                "apache-2.0 WITH LLVM-exception",
                Some("Apache-2.0 WITH LLVM-exception"),
            ),
            // An unlisted id is wrapped on its own; the rest stays readable.
            ("MIT AND Foo-1.0", Some("MIT AND LicenseRef-Foo-1.0")),
            (
                "(Acme-EULA AND isc) AND MIT",
                Some("(LicenseRef-Acme-EULA AND ISC) AND MIT"),
            ),
            ("Bar+ AND MIT", Some("LicenseRef-Bar AND MIT")),
            (
                "DocumentRef-x:LicenseRef-y AND MIT",
                Some("DocumentRef-x:LicenseRef-y AND MIT"),
            ),
            (
                "Apache-2.0 WITH LLVM-exception",
                Some("Apache-2.0 WITH LLVM-exception"),
            ),
            ("LicenseRef-Foo AND MIT", Some("LicenseRef-Foo AND MIT")),
            ("MIT OR Apache-2.0", None),
            ("(MIT AND ISC) OR Zlib", None),
            ("MIT AND (ISC OR Zlib)", None),
            ("MIT", None),
            ("(MIT)", None),
            ("GPL v2 and MIT", None),
            ("MIT/Apache-2.0 AND ISC", None),
            ("MIT AND", None),
            ("MIT and ISC", None),
            ("", None),
        ] {
            assert_eq!(
                conjunctive_spdx_expression(input).as_deref(),
                want,
                "{input:?}"
            );
        }
        let at_cap = format!("MIT{}", " AND MIT".repeat((LICENSE_TERM_INPUT_CAP - 3) / 8));
        assert!(at_cap.len() <= LICENSE_TERM_INPUT_CAP);
        assert!(conjunctive_spdx_expression(&at_cap).is_some());
        let over = format!("{at_cap} AND ISC AND Zlib");
        assert!(over.len() > LICENSE_TERM_INPUT_CAP);
        assert_eq!(conjunctive_spdx_expression(&over), None);
    }

    /// #7417: terms are canonical conjunctive operands, and nothing that is
    /// not a plain conjunction is split (so an `OR` is never widened).
    #[test]
    fn conjunctive_terms_flattens_without_widening_7417() {
        assert_eq!(
            conjunctive_terms("MIT AND LicenseRef-PSF-2.0 AND ISC"),
            Some(vec![
                "MIT".to_string(),
                "LicenseRef-PSF-2.0".to_string(),
                "ISC".to_string()
            ])
        );
        assert_eq!(
            conjunctive_terms("(MIT WITH Classpath-exception-2.0) AND mit AND Acme-EULA"),
            Some(vec![
                "MIT WITH Classpath-exception-2.0".to_string(),
                "MIT".to_string(),
                "LicenseRef-Acme-EULA".to_string()
            ])
        );
        for opaque in [
            "ISC",
            "LicenseRef-Proprietary",
            "MIT OR Apache-2.0",
            "MIT AND (ISC OR Zlib)",
            "GPL v2 and MIT",
            "",
        ] {
            assert_eq!(conjunctive_terms(opaque), None, "{opaque:?}");
        }
        let over = format!("MIT{}", " AND MIT".repeat(LICENSE_TERM_INPUT_CAP));
        assert_eq!(conjunctive_terms(&over), None);
    }

    #[test]
    fn known_identifiers_validate() {
        assert!(is_valid_spdx_identifier("MIT"));
        assert!(is_valid_spdx_identifier("Apache-2.0"));
        assert!(is_valid_spdx_identifier("apache-2.0"));
        assert!(is_valid_spdx_identifier("GPL-3.0-or-later"));
        assert!(is_valid_spdx_identifier("BSD-3-Clause"));
    }

    #[test]
    fn unknown_identifiers_do_not_validate() {
        assert!(!is_valid_spdx_identifier(""));
        assert!(!is_valid_spdx_identifier("   "));
        assert!(!is_valid_spdx_identifier("Custom Commercial - see LICENSE"));
        assert!(!is_valid_spdx_identifier("Proprietary"));
    }

    #[test]
    fn embedded_operators_are_rejected() {
        // Smuggled expressions must not validate as single identifiers.
        assert!(!is_valid_spdx_identifier("MIT OR Apache-2.0"));
        assert!(!is_valid_spdx_identifier("MIT AND Apache-2.0"));
        assert!(!is_valid_spdx_identifier(
            "GPL-2.0 WITH Classpath-exception-2.0"
        ));
    }

    #[test]
    fn sanitize_passes_known_through_canonical() {
        assert_eq!(sanitize_license_term("MIT"), Some("MIT".to_string()));
        // Lowercase input promotes to canonical case.
        assert_eq!(
            sanitize_license_term("apache-2.0"),
            Some("Apache-2.0".to_string())
        );
    }

    #[test]
    fn sanitize_wraps_unknown_as_licenseref() {
        let out = sanitize_license_term("Custom Commercial - see LICENSE").unwrap();
        assert!(out.starts_with("LicenseRef-"), "got {out}");
        // No spaces, no operator characters.
        assert!(!out.contains(' '));
    }

    #[test]
    fn sanitize_wraps_smuggled_expression() {
        // The hostile-lockfile case: a single element pretending to be
        // a SPDX expression. Must NOT collapse to plain "MIT".
        let out = sanitize_license_term("MIT OR Apache-2.0").unwrap();
        assert!(
            out.starts_with("LicenseRef-"),
            "smuggled expression must not pass through as plain MIT; got {out}"
        );
    }

    #[test]
    fn sanitize_truncates_oversized_input() {
        let huge = "A".repeat(2048);
        let out = sanitize_license_term(&huge).unwrap();
        // "LicenseRef-" prefix + at most 64 chars of body.
        assert!(out.len() <= "LicenseRef-".len() + 64);
        assert!(out.starts_with("LicenseRef-"));
    }

    #[test]
    fn sanitize_empty_input_is_none() {
        assert_eq!(sanitize_license_term(""), None);
        assert_eq!(sanitize_license_term("   "), None);
    }

    /// Inputs longer than [`LICENSE_TERM_INPUT_CAP`] must short-circuit
    /// before the regex engine and `to_lowercase` allocator see them.
    /// We can't directly observe the allocation, so we assert two
    /// behaviours that depend on the cap firing:
    /// 1. A long, well-formed SPDX identifier prefix followed by garbage
    ///    must NOT be recognised as that identifier (the cap-bounded
    ///    prefix is what gets looked up).
    /// 2. The output length is bounded regardless of input length.
    #[test]
    fn sanitize_caps_input_before_regex_pass() {
        // Build an oversized input that starts with what would otherwise
        // be a known SPDX identifier substring after lowercasing. The
        // cap-bounded prefix is `MIT` + 253 chars of "A", which is
        // neither a known identifier nor an embedded operator, so the
        // result must be a LicenseRef wrap, never a bare "MIT".
        let prefixed_garbage = format!("MIT{}", "A".repeat(LICENSE_TERM_INPUT_CAP * 4));
        let out = sanitize_license_term(&prefixed_garbage).unwrap();
        assert!(
            out.starts_with("LicenseRef-"),
            "oversized input must wrap as LicenseRef, got {out}"
        );
        assert!(out.len() <= "LicenseRef-".len() + 64);

        // is_valid_spdx_identifier must also fast-fail oversized input.
        assert!(!is_valid_spdx_identifier(&prefixed_garbage));
    }

    // ---------------------------------------------------------------
    // is_compound_spdx_expression (#3866)
    // ---------------------------------------------------------------

    #[test]
    fn compound_expressions_are_recognised() {
        for expr in [
            "MIT AND PSF-2.0",
            "Apache-2.0 AND BSD-3-Clause",
            "MIT OR Apache-2.0",
            "Apache-2.0 WITH LLVM-exception",
            "GPL-2.0-only WITH Classpath-exception-2.0 OR MIT",
            "(MIT OR Apache-2.0) AND BSD-3-Clause",
            "LGPL-2.1+ AND LicenseRef-custom-1",
            "DocumentRef-spdx-tool-1.2:LicenseRef-MIT-Style-2 OR MIT",
            "(MIT AND(Apache-2.0 OR ISC))",
        ] {
            assert!(is_compound_spdx_expression(expr), "{expr}");
        }
    }

    #[test]
    fn single_identifiers_are_not_compound() {
        for term in [
            "MIT",
            "PSF-2.0",
            "GPL-2.0+",
            "LicenseRef-foo",
            "UNKNOWN",
            "(MIT)",
            "((MIT))",
            "(c)",
            "",
        ] {
            assert!(!is_compound_spdx_expression(term), "{term}");
        }
    }

    #[test]
    fn prose_and_malformed_expressions_are_not_compound() {
        for text in [
            "Public Domain",
            "BSD License",
            "GPL v2 or later",
            "MIT and Apache-2.0",
            "MIT/Apache-2.0",
            "MIT, Apache-2.0",
            "MIT AND",
            "AND MIT",
            "MIT OR OR ISC",
            "(MIT OR ISC",
            "MIT OR ISC)",
            "()",
            "(MIT) WITH LLVM-exception",
            "MIT WITH",
            "MIT WITH (LLVM-exception)",
            "MIT WITH LLVM-exception+x:y",
            "Foo:LicenseRef-x AND MIT",
            "DocumentRef-a:b AND MIT",
            "Custom Commercial - see LICENSE",
        ] {
            assert!(!is_compound_spdx_expression(text), "{text}");
        }
    }

    #[test]
    fn deeply_nested_expression_is_rejected_not_overflowed() {
        let deep = format!(
            "{}MIT OR ISC{}",
            "(".repeat(SPDX_EXPRESSION_MAX_DEPTH + 1),
            ")".repeat(SPDX_EXPRESSION_MAX_DEPTH + 1)
        );
        assert!(!is_compound_spdx_expression(&deep));
        let deep_ok = format!(
            "{}MIT OR ISC{}",
            "(".repeat(SPDX_EXPRESSION_MAX_DEPTH),
            ")".repeat(SPDX_EXPRESSION_MAX_DEPTH)
        );
        assert!(is_compound_spdx_expression(&deep_ok));
        let hostile = format!("{}MIT", "(".repeat(100_000));
        assert!(!is_compound_spdx_expression(&hostile));
    }

    #[test]
    fn long_expression_is_preserved_as_compound() {
        // DT abbreviates free-text names at 255 chars; expressions longer
        // than that must still be recognised so they go to `expression`.
        let long = (0..40)
            .map(|i| format!("LicenseRef-component-{i}"))
            .collect::<Vec<_>>()
            .join(" AND ");
        assert!(long.len() > 255);
        assert!(is_compound_spdx_expression(&long));
    }

    fn lists(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_denied_operand_denies_an_and_expression() {
        let denied = lists(&["GPL-3.0-only"]);
        for expr in [
            "GPL-3.0-only AND MIT",
            "MIT AND GPL-3.0-only",
            "MIT AND (Apache-2.0 AND gpl-3.0-only)",
            "GPL-3.0-only WITH Classpath-exception-2.0 AND MIT",
        ] {
            assert_eq!(
                license_standing(expr, &denied, &[]),
                LicenseStanding::Denied,
                "{expr}"
            );
        }
    }

    /// GHSA-2jfp-mc9m-x79q: a denied license is refused however untidily it
    /// is declared. None of these is a well-formed compound expression, and
    /// each used to be compared whole and accepted.
    #[test]
    fn untidy_text_naming_a_denied_license_is_denied() {
        let denied = vec!["GPL-3.0-only".to_string()];
        let nested = format!("{}GPL-3.0-only AND MIT{}", "(".repeat(40), ")".repeat(40));
        for text in [
            "(GPL-3.0-only)",
            "GPL-3.0-only and MIT",
            "gpl-3.0-only or MIT",
            "GPL-3.0-only AND MIT)",
            "(GPL-3.0-only AND MIT",
            "GPL-3.0-only AND",
            "GPL-3.0-only AND My_License",
            "GPL-3.0-only AND MIT;",
            "MIT/GPL-3.0-only",
            "GPL-3.0-only, MIT",
            "GPL-3.0-only & MIT",
            "MIT | GPL-3.0-only",
            "\"GPL-3.0-only\"",
            "GPL-3.0-only+",
            nested.as_str(),
        ] {
            assert_eq!(
                license_standing(text, &denied, &[]),
                LicenseStanding::Denied,
                "{text}"
            );
            // The same with an allowlist: the denylist still decides.
            assert_eq!(
                license_standing(text, &denied, &["MIT".to_string()]),
                LicenseStanding::Denied,
                "{text} (allowlist)"
            );
        }
        // Text that names no denied license is compared whole, as before.
        for text in [
            "Custom Commercial - see LICENSE",
            "MIT/Apache-2.0",
            "(MIT)",
            "GPL-3.0-onlyish",
        ] {
            assert_eq!(
                license_standing(text, &denied, &[]),
                LicenseStanding::Accepted,
                "{text}"
            );
            assert_eq!(
                license_standing(text, &denied, &["MIT".to_string()]),
                LicenseStanding::Unlisted,
                "{text} (allowlist)"
            );
        }
        // No denylist: nothing to name.
        assert_eq!(
            license_standing("(GPL-3.0-only)", &[], &[]),
            LicenseStanding::Accepted
        );
    }

    #[test]
    fn a_denied_operand_of_or_denies_the_expression() {
        let denied = lists(&["GPL-3.0-only"]);
        for expr in [
            "GPL-3.0-only OR MIT",
            "MIT OR GPL-3.0-only",
            "GPL-3.0-only OR GPL-3.0-only",
            "MIT OR Apache-2.0 AND GPL-3.0-only",
            "(MIT OR Apache-2.0) AND GPL-3.0-only",
            "MIT OR (Apache-2.0 OR (BSD-3-Clause OR GPL-3.0-only))",
        ] {
            assert_eq!(
                license_standing(expr, &denied, &[]),
                LicenseStanding::Denied,
                "{expr}"
            );
        }
        assert_eq!(
            license_standing("MIT OR Apache-2.0", &denied, &[]),
            LicenseStanding::Accepted
        );
        // Against an allowlist, OR still stands as its best operand.
        assert_eq!(
            license_standing("MIT OR Proprietary-Thing", &denied, &lists(&["MIT"])),
            LicenseStanding::Accepted
        );
        assert_eq!(
            license_standing("MIT OR GPL-3.0-only", &denied, &lists(&["MIT"])),
            LicenseStanding::Denied
        );
    }

    /// "Or later" is the same license for a denylist, alone, inside a
    /// well-formed expression, and with an exception.
    #[test]
    fn or_later_does_not_escape_the_denylist() {
        for (denied, expr) in [
            ("GPL-3.0-only", "GPL-3.0-only+"),
            ("GPL-3.0-only", "GPL-3.0-only+ AND MIT"),
            ("GPL-3.0-only", "MIT AND GPL-3.0-only+"),
            ("GPL-3.0-only", "GPL-3.0-only+ WITH Classpath-exception-2.0"),
            ("GPL-3.0", "GPL-3.0+ AND MIT"),
            ("GPL-3.0", "(GPL-3.0+ OR MIT) AND Apache-2.0"),
        ] {
            assert_eq!(
                license_standing(expr, &lists(&[denied]), &[]),
                LicenseStanding::Denied,
                "{expr} against {denied}"
            );
        }
        // An entry written with `+` is matched as written.
        assert_eq!(
            license_standing("GPL-3.0 AND MIT", &lists(&["GPL-3.0+"]), &[]),
            LicenseStanding::Accepted
        );
    }

    /// Sentence, label and URL forms that name a denied license.
    #[test]
    fn punctuated_text_naming_a_denied_license_is_denied() {
        let denied = lists(&["GPL-3.0-only"]);
        for text in [
            "Licensed under GPL-3.0-only.",
            "(GPL-3.0-only.)",
            "License:GPL-3.0-only",
            "GPL-3.0-only:foo",
            "SPDX-License-Identifier:GPL-3.0-only",
            "https://spdx.org/licenses/GPL-3.0-only.html",
            "https://spdx.org/licenses/GPL-3.0-only.txt",
            "GPL-3.0-only-",
            "see GPL-3.0-only+.",
        ] {
            assert_eq!(
                license_standing(text, &denied, &[]),
                LicenseStanding::Denied,
                "{text}"
            );
        }
        for text in [
            "GPL-3.0-onlyish",
            "xGPL-3.0-only",
            "LicenseRef-GPL-3.0-only",
            "MIT-0.",
        ] {
            assert_eq!(
                license_standing(text, &lists(&["GPL-3.0-only", "MIT"]), &[]),
                LicenseStanding::Accepted,
                "{text}"
            );
        }
    }

    #[test]
    fn an_allowlist_is_applied_per_operand() {
        let allowed = lists(&["MIT", "Apache-2.0"]);
        assert_eq!(
            license_standing("MIT AND Apache-2.0", &[], &allowed),
            LicenseStanding::Accepted
        );
        assert_eq!(
            license_standing("MIT AND BSD-3-Clause", &[], &allowed),
            LicenseStanding::Unlisted
        );
    }

    #[test]
    fn a_verbatim_list_entry_and_plain_text_are_compared_whole() {
        assert_eq!(
            license_standing("MIT AND ISC", &lists(&["mit and isc"]), &[]),
            LicenseStanding::Denied
        );
        assert_eq!(
            license_standing("GPL v2 or later", &lists(&["GPL-2.0-only"]), &[]),
            LicenseStanding::Accepted
        );
        assert_eq!(
            license_standing("MIT", &lists(&["MIT"]), &lists(&["MIT"])),
            LicenseStanding::Denied
        );
    }

    proptest::proptest! {
        /// AND stands as its worse side; OR as its better side unless either
        /// is denied, which denies it; and both are symmetric.
        #[test]
        fn and_is_a_minimum_and_or_a_maximum_short_of_a_denial(
            a in proptest::sample::select(vec!["MIT", "ISC", "GPL-3.0-only", "BSD-3-Clause"]),
            b in proptest::sample::select(vec!["MIT", "ISC", "GPL-3.0-only", "BSD-3-Clause"]),
        ) {
            let denied = lists(&["GPL-3.0-only"]);
            let allowed = lists(&["MIT", "ISC"]);
            let one = |x: &str| license_standing(x, &denied, &allowed);
            let and = one(&format!("{a} AND {b}"));
            let or = one(&format!("{a} OR {b}"));
            proptest::prop_assert_eq!(and, one(a).min(one(b)));
            let either_denied =
                one(a) == LicenseStanding::Denied || one(b) == LicenseStanding::Denied;
            let expected_or = if either_denied {
                LicenseStanding::Denied
            } else {
                one(a).max(one(b))
            };
            proptest::prop_assert_eq!(or, expected_or);
            proptest::prop_assert_eq!(and, one(&format!("{b} AND {a}")));
            proptest::prop_assert_eq!(or, one(&format!("{b} OR {a}")));
        }
    }
}
