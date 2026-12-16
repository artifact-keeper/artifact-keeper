//! SHA-2 digests backed by AWS-LC.

use aws_lc_rs::digest as lc;

/// Computes the raw SHA-256 digest.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = lc::digest(&lc::SHA256, data);
    let mut output = [0; 32];
    output.copy_from_slice(digest.as_ref());
    output
}

/// Computes a lower-case hexadecimal SHA-256 digest.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_known_answers() {
        for (input, expected) in [
            (
                b"".as_slice(),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc".as_slice(),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
        ] {
            assert_eq!(sha256_hex(input), expected);
        }
    }
}
