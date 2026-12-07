//! Query parameters a Generic Remote forwards to its upstream, opt-in per
//! Remote with an allow-list of parameter names (#6563).
//!
//! Some upstreams answer different content on one path by query
//! (`https://go.dev/dl/` is the HTML downloads page, `dl/?mode=json` the JSON
//! release index). The generic download route fetches a Remote's upstream with
//! the path alone and keys the proxy cache on it, so by default the query is
//! dropped. An administrator can name the parameters a Generic Remote forwards
//! (`generic_forwarded_query_params` in `repository_config`, set through the
//! repository API). Only those are forwarded, and they become part of the path
//! the proxy fetches and caches under, so each forwarded variant is its own
//! cache entry.
//!
//! * **Off by default**: with no list, no query reaches the upstream or the
//!   cache key, exactly as before.
//! * **Allow-listed names only**: anything else in the client's query (cache
//!   busters, junk parameters) is dropped, so it can neither reach the
//!   upstream nor multiply the cache.
//! * **Never a credential**: [`is_reserved`] names (the AK download `ticket`,
//!   `version`, bearer-style tokens and API keys, presigned-URL signatures)
//!   are refused when the list is set and dropped at forwarding time even if
//!   stored. A client key is decoded before it is checked, so `%74icket` is
//!   `ticket`.
//! * **Exact names**: an allow-listed name matches a client key exactly and
//!   case-sensitively (`mode` does not forward `Mode`).
//! * **One spelling**: forwarded pairs are sorted by name (repeated names keep
//!   the client's order, an identical pair is sent once) and form-encoded
//!   again, so the cache key is stable and no `/`, `#` or stray `%` reaches
//!   the fetch path.
//! * **Bounded**: each distinct value of an allow-listed name is its own
//!   upstream fetch and cache entry, so only names with a small fixed set of
//!   values belong on the list; a forwarded query longer than
//!   [`MAX_QUERY_LEN`] bytes is refused (400) rather than cached.

use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, Result};

/// `repository_config` key holding a Generic Remote's forwarded parameter
/// names, comma-separated.
pub const CONFIG_KEY: &str = "generic_forwarded_query_params";

/// Most names one Remote may forward.
pub const MAX_PARAMS: usize = 16;

/// Longest forwarded parameter name.
pub const MAX_PARAM_LEN: usize = 64;

/// Longest forwarded query, in bytes once re-encoded. It becomes part of the
/// cache key (a path segment on filesystem storage), so a longer one is
/// refused instead of cached.
pub const MAX_QUERY_LEN: usize = 512;

/// Exact names (ASCII case-insensitive) never forwarded: the route's own
/// `version` selector (#2367), the AK download `ticket`, common bearer, API
/// key and signature parameters, and the Azure SAS fields (`sv`, `se`, `sp`
/// beside `sig`).
const RESERVED_NAMES: [&str; 14] = [
    "version",
    "ticket",
    "token",
    "access_token",
    "sig",
    "signature",
    "api_key",
    "apikey",
    "key",
    "auth",
    "password",
    "sv",
    "se",
    "sp",
];

/// Name prefixes (ASCII case-insensitive) never forwarded: S3 and GCS
/// presigned-URL parameters (`X-Amz-Signature`, `X-Goog-Credential`, ...).
const RESERVED_PREFIXES: [&str; 2] = ["x-amz-", "x-goog-"];

/// Whether `name` is never forwarded, allow-listed or not.
pub fn is_reserved(name: &str) -> bool {
    RESERVED_NAMES.iter().any(|r| name.eq_ignore_ascii_case(r))
        || RESERVED_PREFIXES.iter().any(|prefix| {
            name.get(..prefix.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
        })
}

/// Whether the setting applies to a repository of this type and format.
pub fn applies_to(repo_type: &str, format: &str) -> bool {
    repo_type.eq_ignore_ascii_case("remote") && format.eq_ignore_ascii_case("generic")
}

/// Validate a requested list and return it in its stored form: trimmed,
/// sorted, without duplicates. An empty list turns forwarding off. A name that
/// is empty, too long, outside `[A-Za-z0-9._-]` or [`is_reserved`] is a 400.
pub fn normalize(names: &[String]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::with_capacity(names.len());
    for raw in names {
        let name = raw.trim();
        if name.is_empty() || name.len() > MAX_PARAM_LEN {
            return Err(AppError::Validation(format!(
                "{CONFIG_KEY}: a parameter name must be 1 to {MAX_PARAM_LEN} characters"
            )));
        }
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(AppError::Validation(format!(
                "{CONFIG_KEY}: '{name}' may contain only letters, digits, '.', '_' and '-'"
            )));
        }
        if is_reserved(name) {
            return Err(AppError::Validation(format!(
                "{CONFIG_KEY}: '{name}' is a credential or a parameter this route reads \
                 itself and is never forwarded"
            )));
        }
        out.push(name.to_string());
    }
    out.sort();
    out.dedup();
    if out.len() > MAX_PARAMS {
        return Err(AppError::Validation(format!(
            "{CONFIG_KEY}: at most {MAX_PARAMS} parameter names"
        )));
    }
    Ok(out)
}

/// The stored value of a normalized list.
pub fn to_stored(names: &[String]) -> String {
    names.join(",")
}

/// The names in a stored value. Reserved names are dropped here too, so a
/// value written around the API never forwards a credential.
pub fn from_stored(value: Option<&str>) -> Vec<String> {
    let mut names: Vec<String> = value
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty() && !is_reserved(n))
        .map(str::to_string)
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The names `repo_id` forwards. A failed read is "none": a lookup error must
/// never send a query out.
pub async fn load(db: &PgPool, repo_id: Uuid) -> Vec<String> {
    let row: std::result::Result<Option<Option<String>>, _> = sqlx::query_scalar(
        "SELECT value FROM repository_config WHERE repository_id = $1 AND key = $2",
    )
    .bind(repo_id)
    .bind(CONFIG_KEY)
    .fetch_optional(db)
    .await;
    match row {
        Ok(value) => from_stored(value.flatten().as_deref()),
        Err(e) => {
            tracing::warn!(error = %e, "reading {CONFIG_KEY} failed; not forwarding the query");
            Vec::new()
        }
    }
}

/// The decoded key of one raw `key[=value]` query pair.
fn pair_key(pair: &str) -> Option<String> {
    url::form_urlencoded::parse(pair.as_bytes())
        .next()
        .map(|(k, _)| k.into_owned())
}

/// The allow-listed pairs of the client's `raw` query as `(name, encoded
/// pair)`, sorted by name; a repeated name keeps the client's order. A bare
/// `flag` stays a bare `flag`.
fn forwarded_pairs(raw: Option<&str>, allow: &[String]) -> Vec<(String, String)> {
    if allow.is_empty() {
        return Vec::new();
    }
    let encode = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    let mut pairs: Vec<(String, String)> = raw
        .unwrap_or("")
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| {
            let (key, value) = url::form_urlencoded::parse(pair.as_bytes()).next()?;
            if is_reserved(&key) || !allow.iter().any(|a| *a == key) {
                return None;
            }
            let encoded = if pair.contains('=') {
                format!("{}={}", encode(&key), encode(&value))
            } else {
                encode(&key)
            };
            Some((key.into_owned(), encoded))
        })
        .collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut seen = std::collections::HashSet::new();
    pairs.retain(|(_, encoded)| seen.insert(encoded.clone()));
    pairs
}

/// `fetch_path` with the allow-listed part of the client's `raw` query
/// appended. The result is both the upstream request and the proxy-cache key.
///
/// A routing rule may rewrite to a target that already carries a query; the
/// operator's parameters win, so a client value for a name the target already
/// sets is dropped rather than sent as a second value.
///
/// A forwarded query longer than [`MAX_QUERY_LEN`] is a 400.
pub fn fetch_path_with_query(
    fetch_path: String,
    raw: Option<&str>,
    allow: &[String],
) -> Result<String> {
    let mut pairs = forwarded_pairs(raw, allow);
    let pinned: Vec<String> = fetch_path
        .split_once('?')
        .map(|(_, q)| q.split('&').filter_map(pair_key).collect())
        .unwrap_or_default();
    pairs.retain(|(name, _)| !pinned.contains(name));
    if pairs.is_empty() {
        return Ok(fetch_path);
    }
    let query = pairs
        .into_iter()
        .map(|(_, encoded)| encoded)
        .collect::<Vec<_>>()
        .join("&");
    if query.len() > MAX_QUERY_LEN {
        return Err(AppError::Validation(format!(
            "the forwarded query is longer than {MAX_QUERY_LEN} bytes"
        )));
    }
    let sep = if fetch_path.contains('?') { '&' } else { '?' };
    Ok(format!("{fetch_path}{sep}{query}"))
}

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn fwd(fetch_path: String, raw: Option<&str>, allow: &[String]) -> String {
        fetch_path_with_query(fetch_path, raw, allow).expect("within the length cap")
    }

    #[test]
    fn default_forwards_nothing_6563() {
        assert_eq!(fwd("dl/".into(), Some("mode=json"), &[]), "dl/");
        assert_eq!(from_stored(None), Vec::<String>::new());
        assert_eq!(from_stored(Some("")), Vec::<String>::new());
    }

    #[test]
    fn only_allow_listed_names_are_forwarded_sorted_6563() {
        let allow = names(&["include", "mode"]);
        assert_eq!(
            fwd(
                "dl/".into(),
                Some("t=123&mode=json&n=7&include=all"),
                &allow
            ),
            "dl/?include=all&mode=json"
        );
        // Order of the client's query does not change the cache key.
        assert_eq!(
            fwd("dl/".into(), Some("mode=json&include=all"), &allow),
            fwd("dl/".into(), Some("include=all&mode=json"), &allow),
        );
        // Nothing allow-listed in the query: the bare path.
        assert_eq!(fwd("dl/".into(), Some("n=1"), &allow), "dl/");
        // A bare flag stays bare; a repeated name keeps the client's order.
        assert_eq!(
            fwd("x".into(), Some("mode=b&mode=a&include"), &allow),
            "x?include&mode=b&mode=a"
        );
        // A `/` or `#` in a value never leaves the query.
        assert_eq!(
            fwd("x".into(), Some("mode=a/b%23c"), &allow),
            "x?mode=a%2Fb%23c"
        );
    }

    #[test]
    fn credentials_are_never_forwarded_even_if_stored_6563() {
        // A value written around the API still never forwards a credential.
        let stored = from_stored(Some(
            "mode,ticket,Token,access_token,sig,signature,X-Amz-Signature,version",
        ));
        assert_eq!(stored, names(&["mode"]));
        let allow = names(&["mode", "ticket", "TICKET", "X-Amz-Signature", "version"]);
        assert_eq!(
            fwd(
                "dl/".into(),
                Some("ticket=abc&mode=json&X-Amz-Signature=s&version=3"),
                &allow
            ),
            "dl/?mode=json"
        );
        // The key is decoded before it is checked, and the check ignores case.
        for client in ["%74icket=abc", "TICKET=abc", "Ticket=abc", "t%69cket=abc"] {
            assert_eq!(
                fwd("dl/".into(), Some(&format!("mode=json&{client}")), &allow),
                "dl/?mode=json",
                "{client} must never be forwarded"
            );
        }
        for name in [
            "api_key",
            "apikey",
            "key",
            "auth",
            "password",
            "sv",
            "se",
            "sp",
            "X-Goog-Signature",
        ] {
            assert!(is_reserved(name), "{name} must be reserved");
            assert!(
                normalize(&names(&[name])).is_err(),
                "{name} must be refused"
            );
        }
        assert!(!is_reserved("mode") && !is_reserved("keys") && !is_reserved("x-ample"));
    }

    #[test]
    fn allow_list_match_is_exact_and_case_sensitive_6563() {
        let allow = names(&["mode"]);
        assert_eq!(fwd("dl/".into(), Some("Mode=json"), &allow), "dl/");
        assert_eq!(fwd("dl/".into(), Some("MODE=json"), &allow), "dl/");
        assert_eq!(fwd("dl/".into(), Some("modes=json"), &allow), "dl/");
        // An encoded spelling of the name is the name.
        assert_eq!(
            fwd("dl/".into(), Some("%6Dode=json"), &allow),
            "dl/?mode=json"
        );
    }

    #[test]
    fn identical_pairs_are_sent_once_and_the_query_is_capped_6563() {
        let allow = names(&["mode"]);
        assert_eq!(
            fwd("x".into(), Some("mode=a&mode=b&mode=a"), &allow),
            "x?mode=a&mode=b"
        );
        let at_cap = format!("mode={}", "a".repeat(MAX_QUERY_LEN - "mode=".len()));
        assert!(fetch_path_with_query("x".into(), Some(&at_cap), &allow).is_ok());
        let over = format!("{at_cap}a");
        assert!(fetch_path_with_query("x".into(), Some(&over), &allow).is_err());
    }

    #[test]
    fn rewrite_target_query_wins_over_the_client_6563() {
        let allow = names(&["mode", "include"]);
        assert_eq!(
            fwd(
                "dl/?mode=json".into(),
                Some("mode=html&include=all"),
                &allow
            ),
            "dl/?mode=json&include=all"
        );
        assert_eq!(
            fwd("dl/?mode=json".into(), Some("mode=html"), &allow),
            "dl/?mode=json"
        );
    }

    #[test]
    fn normalize_validates_and_canonicalizes_6563() {
        assert_eq!(
            normalize(&names(&[" mode", "include", "mode"])).unwrap(),
            names(&["include", "mode"])
        );
        assert_eq!(normalize(&[]).unwrap(), Vec::<String>::new());
        for bad in [
            "",
            "a b",
            "a/b",
            "a=b",
            "ticket",
            "TOKEN",
            "x-amz-date",
            "version",
        ] {
            assert!(
                normalize(&names(&[bad])).is_err(),
                "{bad:?} must be refused"
            );
        }
        assert!(normalize(&names(&[&"a".repeat(MAX_PARAM_LEN + 1)])).is_err());
        let many: Vec<String> = (0..=MAX_PARAMS).map(|i| format!("p{i}")).collect();
        assert!(normalize(&many).is_err());
        assert_eq!(to_stored(&names(&["include", "mode"])), "include,mode");
    }
}
