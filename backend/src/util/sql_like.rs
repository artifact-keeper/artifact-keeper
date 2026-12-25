//! Escaping for user-supplied text that ends up in a SQL `LIKE` pattern.

/// Escape SQL `LIKE` wildcards (`%`, `_`) and the escape character (`\`) in
/// user-supplied input that will be concatenated into a `LIKE` pattern.
///
/// Use together with an `ESCAPE '\'` clause on the SQL side. Without this
/// helper, a user-supplied path component containing `%` or `_` would act
/// as a wildcard rather than a literal, leaking other artifact paths inside
/// the same repository (info disclosure / wrong-artifact serving).
pub fn escape_like_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
}

/// Identity function marking a `LIKE` pattern that is DELIBERATELY bound
/// unescaped (#3557).
///
/// The two call sites fan their patterns out through `LIKE ANY($n)` and then
/// re-check every returned row exactly in Rust, so an over-broad match can
/// only over-fetch, never mis-attribute. Wrapping the pattern says that in
/// code rather than in a comment: the class gate accepts a site only when this
/// wrapper encloses THAT `format!`, so the exception cannot be pasted onto an
/// ordinary search site the way a comment marker could.
pub fn like_any_overmatch_accepted(pattern: String) -> String {
    pattern
}
