//! Read-only verification of PBKDF2 password hashes (#6730).
//!
//! Step B of the FIPS/PQC rollout (#6728). A later FIPS build will write
//! PBKDF2-HMAC hashes for passwords, API tokens and TOTP backup codes, because
//! bcrypt is not a FIPS-approved algorithm. Every build, including the default
//! one, must be able to *verify* those hashes first, so an instance that is
//! upgraded to a FIPS build and later rolled back does not lock out every
//! account whose hash was rewritten in between.
//!
//! This module never writes a hash. [`AuthService::hash_password`] still
//! writes bcrypt, and bcrypt verification is untouched.
//!
//! The only accepted format is the one AK will write, a PHC string:
//!
//! ```text
//! $pbkdf2-sha256$i=<N>$<salt>$<derived key>
//! $pbkdf2-sha512$i=<N>$<salt>$<derived key>
//! ```
//!
//! `salt` and `derived key` are standard base64 without padding. Anything else
//! that starts with `$pbkdf2-` is malformed and is an error, as an
//! unparseable bcrypt hash already is: passlib's `.`-for-`+` alphabet, the
//! bare iteration count passlib also writes, padding, other digests, extra
//! fields. The iteration count is bounded to
//! [`MIN_ITERATIONS`]..=[`MAX_ITERATIONS`]: it is read from the database, and
//! without an upper bound an edited row could pin a blocking thread for
//! minutes per login attempt.
//!
//! [`AuthService::hash_password`]: crate::services::auth_service::AuthService::hash_password

use std::num::NonZeroU32;

use aws_lc_rs::pbkdf2;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;

use crate::error::{AppError, Result};

/// Prefix shared by every PBKDF2 PHC identifier. A stored hash that starts
/// with it is routed here, and rejected unless it is one of the two accepted
/// schemes.
pub(crate) const PBKDF2_PREFIX: &str = "$pbkdf2-";

const SHA256_PREFIX: &str = "$pbkdf2-sha256$";
const SHA512_PREFIX: &str = "$pbkdf2-sha512$";

/// Smallest iteration count a stored hash may declare.
pub(crate) const MIN_ITERATIONS: u32 = 1_000;
/// Largest iteration count a stored hash may declare.
pub(crate) const MAX_ITERATIONS: u32 = 10_000_000;

/// Accepted salt lengths. AK writes 16 bytes (the SP 800-132 minimum).
const MIN_SALT_LEN: usize = 16;
const MAX_SALT_LEN: usize = 64;
/// Accepted derived-key lengths: at least 128 bits, at most one SHA-512 block.
const MIN_KEY_LEN: usize = 16;
const MAX_KEY_LEN: usize = 64;

/// The HMAC digest a stored hash names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Digest {
    Sha256,
    Sha512,
}

impl Digest {
    fn algorithm(self) -> pbkdf2::Algorithm {
        match self {
            Self::Sha256 => pbkdf2::PBKDF2_HMAC_SHA256,
            Self::Sha512 => pbkdf2::PBKDF2_HMAC_SHA512,
        }
    }
}

/// A parsed, bounds-checked PBKDF2 hash.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Parsed {
    pub(crate) digest: Digest,
    pub(crate) iterations: NonZeroU32,
    pub(crate) salt: Vec<u8>,
    pub(crate) key: Vec<u8>,
}

/// True when `stored` claims to be a PBKDF2 hash (well-formed or not), so
/// [`verify`] rather than bcrypt must judge it.
pub(crate) fn is_pbkdf2(stored: &str) -> bool {
    stored.starts_with(PBKDF2_PREFIX)
}

fn malformed(what: &str) -> AppError {
    AppError::Internal(format!(
        "Password verification failed: malformed PBKDF2 hash ({what})"
    ))
}

/// Parse an iteration field `i=N`: ASCII digits only, no sign, no leading
/// zero, within the bounds.
fn parse_iterations(field: &str) -> Result<NonZeroU32> {
    let digits = field
        .strip_prefix("i=")
        .ok_or_else(|| malformed("parameters"))?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) || digits.starts_with('0') {
        return Err(malformed("iteration count"));
    }
    digits
        .parse::<u32>()
        .ok()
        .filter(|n| (MIN_ITERATIONS..=MAX_ITERATIONS).contains(n))
        .and_then(NonZeroU32::new)
        .ok_or_else(|| malformed("iteration count out of range"))
}

fn decode_field(field: &str, what: &str, len: std::ops::RangeInclusive<usize>) -> Result<Vec<u8>> {
    // STANDARD_NO_PAD rejects `=`, the URL-safe and passlib alphabets, and
    // non-canonical trailing bits.
    let bytes = STANDARD_NO_PAD.decode(field).map_err(|_| malformed(what))?;
    if !len.contains(&bytes.len()) {
        return Err(malformed(what));
    }
    Ok(bytes)
}

/// Parse a stored PBKDF2 hash, rejecting anything outside the accepted format.
pub(crate) fn parse(stored: &str) -> Result<Parsed> {
    let (digest, rest) = if let Some(rest) = stored.strip_prefix(SHA256_PREFIX) {
        (Digest::Sha256, rest)
    } else if let Some(rest) = stored.strip_prefix(SHA512_PREFIX) {
        (Digest::Sha512, rest)
    } else {
        return Err(malformed("unsupported scheme"));
    };
    let fields: Vec<&str> = rest.split('$').collect();
    let [params, salt, key] = fields.as_slice() else {
        return Err(malformed("expected i=N$salt$key"));
    };
    Ok(Parsed {
        digest,
        iterations: parse_iterations(params)?,
        salt: decode_field(salt, "salt", MIN_SALT_LEN..=MAX_SALT_LEN)?,
        key: decode_field(key, "derived key", MIN_KEY_LEN..=MAX_KEY_LEN)?,
    })
}

/// Constant-time comparison of PBKDF2(`secret`) against `expected`, in
/// aws-lc-rs.
pub(crate) fn matches(
    digest: Digest,
    iterations: NonZeroU32,
    salt: &[u8],
    secret: &[u8],
    expected: &[u8],
) -> bool {
    pbkdf2::verify(digest.algorithm(), iterations, salt, secret, expected).is_ok()
}

/// Verify `secret` against a stored PBKDF2 hash.
///
/// `Ok(false)` is a wrong secret; `Err` is a hash that is not in the accepted
/// format, which callers already treat like an unparseable bcrypt hash.
/// CPU-bound: run only through `AuthService::verify_password`, which holds an
/// auth permit on the blocking pool.
pub(crate) fn verify(secret: &str, stored: &str) -> Result<bool> {
    let p = parse(stored)?;
    Ok(matches(
        p.digest,
        p.iterations,
        &p.salt,
        secret.as_bytes(),
        &p.key,
    ))
}

/// Build a PHC string for `secret` the way a future FIPS build will write it.
/// Test fixtures only: production code never writes PBKDF2 (#6730).
#[cfg(test)]
pub(crate) fn phc_for_tests(digest: Digest, iterations: u32, salt: &[u8], secret: &str) -> String {
    let (prefix, len) = match digest {
        Digest::Sha256 => (SHA256_PREFIX, 32),
        Digest::Sha512 => (SHA512_PREFIX, 64),
    };
    let mut key = vec![0u8; len];
    pbkdf2::derive(
        digest.algorithm(),
        NonZeroU32::new(iterations).expect("non-zero iterations"),
        salt,
        secret.as_bytes(),
        &mut key,
    );
    format!(
        "{prefix}i={iterations}${}${}",
        STANDARD_NO_PAD.encode(salt),
        STANDARD_NO_PAD.encode(key)
    )
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;

    /// 36-byte salt `saltSALTsaltSALTsaltSALTsaltSALTsalt` (RFC 6070 test
    /// case 5), standard base64 without padding.
    const RFC_SALT_B64: &str = "c2FsdFNBTFRzYWx0U0FMVHNhbHRTQUxUc2FsdFNBTFRzYWx0";
    const RFC_PASSWORD: &str = "passwordPASSWORDpassword";

    /// Known answers for RFC 6070 test case 5's inputs, computed independently
    /// with Python's `hashlib.pbkdf2_hmac`.
    const KAT: &[(&str, u32, &str)] = &[
        (
            "sha256",
            1_000,
            "RhDfICKSJwp2E+RyP26NHlE/tiyrqPuKAWgpNBHyiWw",
        ),
        (
            "sha256",
            4_096,
            "NIyJ28vTKy8y2BS4EW6EzysXNH68GAAYHE4qH7jdU+E",
        ),
        (
            "sha512",
            1_000,
            "Dijz76gCovDNO0rOXj2a+tt8LczF7xDu24plZN+wyaY7b0ax4VBYe5/nh1z6+ZnQC0VLt9dClcYN8bvl+PNtoQ",
        ),
        (
            "sha512",
            4_096,
            "jAUR9Mbll8asYxXY8DYuIl88UBSVuiO4aMAFF03E7nERW1n55gzZUy+jPg91rv4wIlxYOhhs2CvU2uqXJKPTuA",
        ),
    ];

    fn kat_phc(digest: &str, iterations: u32, key: &str) -> String {
        format!("$pbkdf2-{digest}$i={iterations}${RFC_SALT_B64}${key}")
    }

    #[test]
    fn known_answer_vectors_verify_for_both_digests() {
        for (digest, iterations, key) in KAT {
            let stored = kat_phc(digest, *iterations, key);
            assert!(is_pbkdf2(&stored));
            assert_eq!(verify(RFC_PASSWORD, &stored).ok(), Some(true), "{stored}");
            assert_eq!(
                verify("passwordPASSWORDpassworD", &stored).ok(),
                Some(false),
                "{stored}"
            );
            assert_eq!(verify("", &stored).ok(), Some(false), "{stored}");
        }
    }

    #[test]
    fn digest_is_bound_to_the_scheme_name() {
        // The SHA-512 key, truncated to 32 bytes and labelled sha256, must not
        // verify: the scheme picks the HMAC.
        let sha512 = parse(&kat_phc("sha512", 1_000, KAT[2].2)).unwrap();
        let truncated = STANDARD_NO_PAD.encode(&sha512.key[..32]);
        let relabelled = kat_phc("sha256", 1_000, &truncated);
        assert_eq!(verify(RFC_PASSWORD, &relabelled).ok(), Some(false));
    }

    #[test]
    fn truncated_derived_key_still_verifies() {
        // A shorter dkLen is a prefix of the longer one (PBKDF2 block 1).
        let full = parse(&kat_phc("sha512", 4_096, KAT[3].2)).unwrap();
        let short = kat_phc("sha512", 4_096, &STANDARD_NO_PAD.encode(&full.key[..32]));
        assert_eq!(verify(RFC_PASSWORD, &short).ok(), Some(true));
    }

    #[test]
    fn rfc_vectors_match_aws_lc() {
        // The published PBKDF2-HMAC-SHA256/SHA512 vectors for
        // P="password", S="salt", c=4096. The 4-byte salt is below what the
        // PHC parser accepts, so this checks the primitive directly.
        let c = NonZeroU32::new(4_096).unwrap();
        let sha256 =
            hex::decode("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")
                .unwrap();
        let sha512 = hex::decode(
            "d197b1b33db0143e018b12f3d1d1479e6cdebdcc97c5c0f87f6902e072f457b5\
             143f30602641b3d55cd335988cb36b84376060ecd532e039b742a239434af2d5",
        )
        .unwrap();
        assert!(matches(Digest::Sha256, c, b"salt", b"password", &sha256));
        assert!(matches(Digest::Sha512, c, b"salt", b"password", &sha512));
        assert!(!matches(
            Digest::Sha256,
            c,
            b"salt",
            b"password",
            &sha512[..32]
        ));
        assert!(!matches(Digest::Sha512, c, b"salt", b"passwore", &sha512));
    }

    #[test]
    fn utf8_secret_is_hashed_as_its_bytes() {
        let salt = STANDARD_NO_PAD.encode((0u8..16).collect::<Vec<_>>());
        let sha256 =
            format!("$pbkdf2-sha256$i=1000${salt}$L1aYbGjzdoPwxPhGrTdCzJAIXgv98gXX9F7Efjyq3Og");
        let sha512 = format!(
            "$pbkdf2-sha512$i=1000${salt}$tesGdwmZwygAGYLzLiZnuLe7u7U7QwD64kd8Dxsmq1czniS4pZHyb0gH6ZCWHMgN1oFJ7mpRl1LVshQSj7oYVw"
        );
        for stored in [sha256, sha512] {
            assert_eq!(verify("p\u{e4}ssw\u{f6}rd", &stored).ok(), Some(true));
            assert_eq!(verify("passwrd", &stored).ok(), Some(false));
        }
    }

    #[test]
    fn fixture_builder_agrees_with_the_verifier() {
        let salt = [7u8; 16];
        for digest in [Digest::Sha256, Digest::Sha512] {
            let stored = phc_for_tests(digest, MIN_ITERATIONS, &salt, "s3cret");
            assert_eq!(parse(&stored).unwrap().digest, digest);
            assert_eq!(verify("s3cret", &stored).ok(), Some(true));
            assert_eq!(verify("s3cre", &stored).ok(), Some(false));
        }
    }

    #[test]
    fn iteration_bounds_are_inclusive() {
        let key = KAT[0].2;
        assert_eq!(
            parse(&kat_phc("sha256", MIN_ITERATIONS, key))
                .unwrap()
                .iterations
                .get(),
            MIN_ITERATIONS
        );
        assert_eq!(
            parse(&kat_phc("sha512", MAX_ITERATIONS, key))
                .unwrap()
                .iterations
                .get(),
            MAX_ITERATIONS
        );
        for n in [
            0u64,
            1,
            999,
            10_000_001,
            u32::MAX as u64,
            u32::MAX as u64 + 1,
        ] {
            let stored = format!("$pbkdf2-sha256$i={n}${RFC_SALT_B64}${key}");
            assert!(parse(&stored).is_err(), "i={n} must be rejected");
            assert!(verify(RFC_PASSWORD, &stored).is_err(), "i={n}");
        }
    }

    #[test]
    fn malformed_strings_are_rejected() {
        let key = KAT[0].2;
        let s = RFC_SALT_B64;
        let cases = [
            // Scheme.
            format!("$pbkdf2$i=1000${s}${key}"),
            format!("$pbkdf2-sha1$i=1000${s}${key}"),
            format!("$pbkdf2-sha384$i=1000${s}${key}"),
            format!("$pbkdf2-SHA256$i=1000${s}${key}"),
            format!("$pbkdf2-sha256i=1000${s}${key}"),
            // Parameters.
            format!("$pbkdf2-sha256$1000${s}${key}"),
            format!("$pbkdf2-sha256$i=${s}${key}"),
            format!("$pbkdf2-sha256$i=01000${s}${key}"),
            format!("$pbkdf2-sha256$i=+1000${s}${key}"),
            format!("$pbkdf2-sha256$i=1000 ${s}${key}"),
            format!("$pbkdf2-sha256$i=1e4${s}${key}"),
            format!("$pbkdf2-sha256$rounds=1000${s}${key}"),
            format!("$pbkdf2-sha256$i=1000,l=32${s}${key}"),
            // Field count.
            format!("$pbkdf2-sha256$i=1000${s}"),
            format!("$pbkdf2-sha256$i=1000${s}${key}$"),
            format!("$pbkdf2-sha256$i=1000${s}${key}$extra"),
            "$pbkdf2-sha256$".to_string(),
            "$pbkdf2-".to_string(),
            // Base64: padding, passlib's `.` alphabet, URL-safe alphabet,
            // whitespace, empty, non-ASCII.
            format!("$pbkdf2-sha256$i=1000${s}${key}="),
            format!("$pbkdf2-sha256$i=1000${s}${}", key.replace('+', ".")),
            format!("$pbkdf2-sha256$i=1000${s}${}", key.replace('/', "_")),
            format!("$pbkdf2-sha256$i=1000${s}$ {key}"),
            format!("$pbkdf2-sha256$i=1000$${key}"),
            format!("$pbkdf2-sha256$i=1000${s}$"),
            format!("$pbkdf2-sha256$i=1000${s}$\u{e9}{key}"),
            // Lengths: 15-byte salt, 65-byte salt, 15-byte key, 65-byte key.
            format!(
                "$pbkdf2-sha256$i=1000${}${key}",
                STANDARD_NO_PAD.encode([1u8; 15])
            ),
            format!(
                "$pbkdf2-sha256$i=1000${}${key}",
                STANDARD_NO_PAD.encode([1u8; 65])
            ),
            format!(
                "$pbkdf2-sha256$i=1000${s}${}",
                STANDARD_NO_PAD.encode([1u8; 15])
            ),
            format!(
                "$pbkdf2-sha512$i=1000${s}${}",
                STANDARD_NO_PAD.encode([1u8; 65])
            ),
        ];
        for stored in &cases {
            let err = verify(RFC_PASSWORD, stored).expect_err(stored);
            assert!(
                matches!(&err, AppError::Internal(m) if m.contains("malformed PBKDF2 hash")),
                "{stored}: {err:?}"
            );
        }
    }

    #[test]
    fn only_the_pbkdf2_prefix_is_claimed() {
        assert!(is_pbkdf2("$pbkdf2-sha256$i=1000$a$b"));
        assert!(is_pbkdf2("$pbkdf2-anything"));
        assert!(!is_pbkdf2("$2b$12$abcdefghijklmnopqrstuu"));
        assert!(!is_pbkdf2("pbkdf2-sha256$i=1000$a$b"));
        assert!(!is_pbkdf2(""));
    }
}
