//! Generator for `fixtures.json` in this directory (#6729). NOT compiled on
//! main: it is the record of how the fixtures were made, and it only builds
//! against the tree it was run on.
//!
//! The fixtures are FROZEN outputs of the v1.12.4 release (commit
//! 1d60f15812ea16f73e53b13ac80daa30aa624ca8): bcrypt salts and AES-GCM nonces
//! are random, so regenerating them on another tree yields different bytes,
//! and a regenerated file proves nothing about reading 1.12.4 data. Only
//! regenerate to ADD a fixture family, and only from the same tag:
//!
//! ```text
//! git worktree add /tmp/ak-1.12.4 v1.12.4
//! cp backend/test_fixtures/crypto-golden-1.12.4/generate_golden_test.rs \
//!    /tmp/ak-1.12.4/backend/tests/
//! cd /tmp/ak-1.12.4 && SQLX_OFFLINE=true AK_GOLDEN_OUT=/tmp/fixtures.json \
//!   cargo test -p artifact-keeper-backend --test generate_golden_test \
//!   -- --ignored --nocapture
//! ```
//!
//! It runs as an integration target, so the library is built WITHOUT
//! `cfg(test)` and `AuthService::hash_password` uses the production bcrypt
//! cost (12), not the test binary's 4. Everything goes through the 1.12.4
//! functions that write the data, except where 1.12.4 writes it through a
//! private function or not at all:
//!
//! * TOTP: `api::handlers::totp::build_totp` is private; this calls
//!   `totp_rs::TOTP::new` with the identical arguments (SHA1, 6 digits, skew
//!   1, 30 s step, issuer "ArtifactKeeper") at the locked totp-rs version.
//!   The seed is stored as `Secret::to_encoded()`, as `provision_totp_secret`
//!   stores it.
//! * Plugin signatures: Artifact Keeper only verifies them; the publisher
//!   signs the raw WASM bytes with Ed25519 and ships the base64 signature as
//!   `plugin.wasm.sig`. This does the publisher's half with ed25519-dalek.
//! * The legacy SHA-256 key derivation has no writer left in 1.12.4 (it is a
//!   read-only fallback); its ciphertext is made with
//!   `CredentialEncryption::new(&sha256(passphrase))`, which is byte-for-byte
//!   what the pre-HKDF code wrote.
//! * Legacy cost-10 TOTP backup codes predate 1.12.4's DEFAULT_COST hashing;
//!   one is made with `bcrypt::hash(code, 10)` at the locked bcrypt version.

use artifact_keeper_backend::services::auth_service::AuthService;
use artifact_keeper_backend::services::encryption::{encrypt_credentials, CredentialEncryption};
use artifact_keeper_backend::services::webhook_signing::{
    compute_legacy_signature, compute_v1_signature, render_header,
};
use artifact_keeper_backend::services::webhook_signing_keys::InstanceSigningKey;
use base64::Engine as _;
use serde_json::json;
use sha2::{Digest, Sha256};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

const PASSWORDS: &[&str] = &[
    "correct horse battery staple",
    // Multibyte UTF-8, 72 bytes long: bcrypt's input limit.
    "pässwörd-ünïcödé-✓-ÀÉÎÕÜ-ñ-ß-ø-å-æ-ç-ğ-ş-0123456789",
];
const API_TOKENS: &[&str] = &["a1b2c3d4_0123456789abcdef0123456789abcdef"];
const BACKUP_CODE_COST12: &str = "ABCD2345";
const BACKUP_CODE_COST10: &str = "ZX9Y8W7V";
const PASSPHRASE: &str = "golden-1.12.4-credential-key";
const CREDENTIALS_JSON: &str = r#"{"username":"svc-mirror","token":"tok_golden_1_12_4"}"#;
const RAW_KEY: [u8; 32] = [0x5a; 32];
const WEBHOOK_SECRET: &str = "whsec_golden1124AAAAAAAAAAAAAAAAAAAAAAAA";
const WEBHOOK_OLD_SECRET: &str = "whsec_golden1124BBBBBBBBBBBBBBBBBBBBBBBB";
const WEBHOOK_BODY: &str = r#"{"event":"artifact.uploaded","repository":"golden","path":"a/b-1.0.jar"}"#;
const WEBHOOK_ID: &str = "6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b";
const SIGNED_AT: i64 = 1_764_633_600;
const ED25519_SEED: [u8; 32] = [0x42; 32];
const PLUGIN_SEED: [u8; 32] = [0x17; 32];
const TOTP_SEED: &[u8; 20] = b"golden-1.12.4-totp!!";
const TOTP_TIMES: &[u64] = &[1_700_000_000, 1_764_633_600, 2_000_000_000];

#[tokio::test]
#[ignore = "fixture generator; run by hand at the v1.12.4 tag only"]
async fn generate_crypto_golden_fixtures() {
    let mut passwords = Vec::new();
    for pw in PASSWORDS {
        assert!(pw.len() <= 72, "bcrypt input limit");
        let hash = AuthService::hash_password(pw).await.unwrap();
        passwords.push(json!({ "password": pw, "hash": hash }));
    }
    let mut tokens = Vec::new();
    for token in API_TOKENS {
        let hash = AuthService::hash_password(token).await.unwrap();
        tokens.push(json!({ "token": token, "prefix": &token[..8], "hash": hash }));
    }
    let backup_codes = json!([
        {
            "code": format!("{}-{}", &BACKUP_CODE_COST12[..4], &BACKUP_CODE_COST12[4..]),
            "hash": AuthService::hash_password(BACKUP_CODE_COST12).await.unwrap(),
        },
        {
            "code": format!("{}-{}", &BACKUP_CODE_COST10[..4], &BACKUP_CODE_COST10[4..]),
            "hash": bcrypt::hash(BACKUP_CODE_COST10, 10).unwrap(),
        },
    ]);

    let legacy_key: [u8; 32] = Sha256::digest(PASSPHRASE.as_bytes()).into();
    let raw_seed_plain = [0x24u8; 32];
    let at_rest = json!({
        "hkdf_v1": [{
            "passphrase": PASSPHRASE,
            "plaintext": CREDENTIALS_JSON,
            "ciphertext_b64": B64.encode(encrypt_credentials(CREDENTIALS_JSON, PASSPHRASE)),
        }],
        "legacy_sha256": [{
            "passphrase": PASSPHRASE,
            "plaintext": CREDENTIALS_JSON,
            "ciphertext_b64": B64.encode(
                CredentialEncryption::new(&legacy_key).unwrap().encrypt(CREDENTIALS_JSON.as_bytes()),
            ),
        }],
        "raw_key": [
            {
                "key_b64": B64.encode(RAW_KEY),
                "plaintext_b64": B64.encode(WEBHOOK_SECRET.as_bytes()),
                "ciphertext_b64": B64.encode(
                    CredentialEncryption::new(&RAW_KEY).unwrap().encrypt(WEBHOOK_SECRET.as_bytes()),
                ),
            },
            {
                "key_b64": B64.encode(RAW_KEY),
                "plaintext_b64": B64.encode(raw_seed_plain),
                "ciphertext_b64": B64.encode(
                    CredentialEncryption::new(&RAW_KEY).unwrap().encrypt(&raw_seed_plain),
                ),
            },
        ],
    });

    let totp_secret = totp_rs::Secret::Raw(TOTP_SEED.to_vec()).to_encoded().to_string();
    let totp = totp_rs::TOTP::new(
        totp_rs::Algorithm::SHA1,
        6,
        1,
        30,
        TOTP_SEED.to_vec(),
        Some("ArtifactKeeper".to_string()),
        "golden".to_string(),
    )
    .unwrap();
    let totp_codes: Vec<_> = TOTP_TIMES
        .iter()
        .map(|t| json!({ "unix": t, "code": totp.generate(*t) }))
        .collect();

    let body = WEBHOOK_BODY.as_bytes();
    let webhook_id = uuid::Uuid::parse_str(WEBHOOK_ID).unwrap();
    let key = InstanceSigningKey::from_seed(&ED25519_SEED);
    let webhook = json!({
        "hmac": [{
            "secret": WEBHOOK_SECRET,
            "old_secret": WEBHOOK_OLD_SECRET,
            "unix": SIGNED_AT,
            "body": WEBHOOK_BODY,
            "v1_hex": compute_v1_signature(WEBHOOK_SECRET, SIGNED_AT, body),
            "legacy_hex": compute_legacy_signature(WEBHOOK_SECRET, body),
            "header": render_header(SIGNED_AT, body, &[WEBHOOK_SECRET, WEBHOOK_OLD_SECRET]),
        }],
        "ed25519_v2": [{
            "seed_hex": hex::encode(ED25519_SEED),
            "kid": key.kid(),
            "jwk_x": key.to_jwk().x,
            "unix": SIGNED_AT,
            "webhook_id": WEBHOOK_ID,
            "body": WEBHOOK_BODY,
            "signature_b64url": key.sign_v2(SIGNED_AT, webhook_id, body),
        }],
    });

    use ed25519_dalek::Signer as _;
    let plugin_key = ed25519_dalek::SigningKey::from_bytes(&PLUGIN_SEED);
    let wasm: Vec<u8> = b"\0asm\x01\0\0\0golden-1.12.4-plugin".to_vec();
    let plugin = json!([{
        "public_key_b64": B64.encode(plugin_key.verifying_key().to_bytes()),
        "wasm_b64": B64.encode(&wasm),
        "signature_b64": B64.encode(plugin_key.sign(&wasm).to_bytes()),
    }]);

    let doc = json!({
        "source": {
            "tag": "v1.12.4",
            "commit": "1d60f15812ea16f73e53b13ac80daa30aa624ca8",
            "generator": "backend/test_fixtures/crypto-golden-1.12.4/generate_golden_test.rs",
            "issue": "#6729",
        },
        "bcrypt_passwords": passwords,
        "api_tokens": tokens,
        "totp_backup_codes": backup_codes,
        "at_rest": at_rest,
        "totp_seeds": [{ "secret_base32": totp_secret, "username": "golden", "codes": totp_codes }],
        "webhook_signatures": webhook,
        "plugin_signatures": plugin,
    });
    let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
    match std::env::var("AK_GOLDEN_OUT") {
        Ok(path) => std::fs::write(path, text).unwrap(),
        Err(_) => print!("{text}"),
    }
}
