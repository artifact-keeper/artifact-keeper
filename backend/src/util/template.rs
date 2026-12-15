//! Single-pass placeholder expansion for URL and path templates.
//!
//! Several upstream templates are filled with text from the client's request
//! (a crate name, a package name). Filling them with one `str::replace` per
//! placeholder scans the text inserted by an earlier replacement again, so a
//! request that contains a later placeholder has it expanded too. This
//! expands every placeholder in ONE pass over the template: inserted values
//! are copied and never read again.

/// Replace each `(marker, value)` occurrence in `template`, scanning the
/// template once. At each position the first marker in `markers` that starts
/// there wins; text that matches no marker is copied as written.
pub fn expand_markers(template: &str, markers: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    'scan: while let Some(ch) = rest.chars().next() {
        for (marker, value) in markers {
            if !marker.is_empty() && rest.starts_with(marker) {
                out.push_str(value);
                rest = &rest[marker.len()..];
                continue 'scan;
            }
        }
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    out
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::expand_markers;

    #[test]
    fn every_marker_is_replaced() {
        assert_eq!(
            expand_markers("/{a}/{b}/{a}", &[("{a}", "x"), ("{b}", "y")]),
            "/x/y/x"
        );
    }

    #[test]
    fn an_inserted_value_is_never_expanded_again() {
        assert_eq!(
            expand_markers("{a}-{b}", &[("{a}", "{b}"), ("{b}", "secret")]),
            "{b}-secret"
        );
        assert_eq!(
            expand_markers("{b}-{a}", &[("{a}", "{b}"), ("{b}", "secret")]),
            "secret-{b}"
        );
    }

    #[test]
    fn unknown_text_and_multibyte_characters_are_kept() {
        assert_eq!(expand_markers("é{a}%{zz}", &[("{a}", "1")]), "é1%{zz}");
        assert_eq!(expand_markers("", &[("{a}", "1")]), "");
        assert_eq!(expand_markers("{a}", &[("", "x"), ("{a}", "1")]), "1");
    }

    proptest::proptest! {
        /// A value is inserted verbatim whatever it contains.
        #[test]
        fn values_are_inserted_verbatim(a in "[{}ab]{0,8}", b in "[{}ab]{0,8}") {
            proptest::prop_assert_eq!(
                expand_markers("<{a}|{b}>", &[("{a}", &a), ("{b}", &b)]),
                format!("<{a}|{b}>")
            );
        }
    }
}
