//! The instance-wide signing key for hosted npm versions (#6603).
//!
//! `npm audit signatures` only accepts a package whose `dist.signatures`
//! verifies against a key the registry advertises on `/-/npm/v1/keys`. This
//! service holds the ECDSA P-256 key that signs every hosted version and
//! serves that key in the shape npm expects. The key is generated once at
//! first boot and persisted (encrypted), so every replica signs with the same
//! key id and a version's signature stays verifiable across restarts.

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::SigningKey;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use zeroize::Zeroizing;

use crate::error::{AppError, Result};
use crate::services::encryption::CredentialEncryption;

/// The npm key type and scheme for an ECDSA P-256 key used with SHA-256.
const KEY_TYPE: &str = "ecdsa-sha2-nistp256";

/// The singleton row this table is allowed to hold.
const SINGLETON_ID: i16 = 1;

/// A generated and persisted ECDSA P-256 key pair.
pub struct NpmSigningService {
    key_id: String,
    signing_key: SigningKey,
    public_key_der: Vec<u8>,
}

impl NpmSigningService {
    /// Load the instance key from `pool`, generating and storing it on the
    /// first call. Two replicas booting together race on the insert; the
    /// loser re-reads and adopts the winner's key, so both sign with one id.
    pub async fn load_or_create(pool: &PgPool, encryption_key: &str) -> Result<Self> {
        let encryption = CredentialEncryption::from_passphrase(encryption_key);
        if let Some(stored) = fetch_stored_key(pool).await? {
            return Self::from_stored(&encryption, stored);
        }

        let generated = Self::generate()?;
        let pkcs8 = generated
            .signing_key
            .to_pkcs8_der()
            .map_err(|_| AppError::Internal("failed to encode the npm signing key".to_string()))?;
        let inserted = sqlx::query(
            "INSERT INTO npm_signing_keys (id, key_id, algorithm, public_key_der, private_key_enc) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (id) DO NOTHING",
        )
        .bind(SINGLETON_ID)
        .bind(&generated.key_id)
        .bind(KEY_TYPE)
        .bind(&generated.public_key_der)
        .bind(encryption.encrypt(pkcs8.as_bytes()))
        .execute(pool)
        .await?;
        if inserted.rows_affected() == 1 {
            return Ok(generated);
        }

        let stored = fetch_stored_key(pool).await?.ok_or_else(|| {
            AppError::Internal("npm signing key insert lost but no key was found".to_string())
        })?;
        Self::from_stored(&encryption, stored)
    }

    /// Generate a fresh key pair without touching the database.
    pub(crate) fn generate() -> Result<Self> {
        let mut scalar = Zeroizing::new([0u8; 32]);
        SystemRandom::new().fill(scalar.as_mut()).map_err(|_| {
            AppError::Internal("failed to generate the npm signing key".to_string())
        })?;
        let signing_key = SigningKey::from_bytes(scalar.as_ref().into()).map_err(|_| {
            AppError::Internal("failed to generate the npm signing key".to_string())
        })?;
        Ok(Self::from_signing_key(signing_key))
    }

    fn from_pkcs8(pkcs8: &[u8]) -> Result<Self> {
        let signing_key = SigningKey::from_pkcs8_der(pkcs8)
            .map_err(|_| AppError::Internal("failed to parse the npm signing key".to_string()))?;
        Ok(Self::from_signing_key(signing_key))
    }

    fn from_signing_key(signing_key: SigningKey) -> Self {
        let public_key_der = signing_key
            .verifying_key()
            .to_public_key_der()
            .expect("a P-256 verifying key encodes as SPKI DER")
            .as_bytes()
            .to_vec();
        let key_id = format!("SHA256:{}", BASE64.encode(Sha256::digest(&public_key_der)));
        Self {
            key_id,
            signing_key,
            public_key_der,
        }
    }

    fn from_stored(encryption: &CredentialEncryption, stored: StoredKey) -> Result<Self> {
        let pkcs8 = Zeroizing::new(encryption.decrypt(&stored.private_key_enc).map_err(|e| {
            AppError::Internal(format!("could not decrypt the npm signing key: {e}"))
        })?);
        let service = Self::from_pkcs8(&pkcs8)?;
        if service.key_id != stored.key_id {
            return Err(AppError::Internal(
                "the stored npm signing key does not match its key id".to_string(),
            ));
        }
        Ok(service)
    }

    /// The npm key id npm matches a version's `dist.signatures` against.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The `/-/npm/v1/keys` entry npm turns into a PEM verification key.
    pub(crate) fn key_entry(&self) -> Value {
        json!({
            "keyid": self.key_id,
            "keytype": KEY_TYPE,
            "scheme": KEY_TYPE,
            "key": BASE64.encode(&self.public_key_der),
        })
    }

    /// The `dist.signatures` entry for one hosted version. npm verifies the
    /// base64 DER signature over `{name}@{version}:{integrity}`.
    ///
    /// Uses RFC 6979 deterministic ECDSA: the same key id, name, version and
    /// integrity always produce the same DER signature, so a hosted packument's
    /// ETag stays stable across requests and every replica signs identically.
    pub(crate) fn sign_version(
        &self,
        package_name: &str,
        version: &str,
        integrity: &str,
    ) -> Result<Value> {
        let message = format!("{package_name}@{version}:{integrity}");
        let signature: p256::ecdsa::DerSignature = self.signing_key.sign(message.as_bytes());
        Ok(json!({
            "keyid": self.key_id,
            "sig": BASE64.encode(signature.as_bytes()),
        }))
    }
}

/// One persisted key row.
struct StoredKey {
    key_id: String,
    private_key_enc: Vec<u8>,
}

async fn fetch_stored_key(pool: &PgPool) -> Result<Option<StoredKey>> {
    let row: Option<(String, Vec<u8>)> =
        sqlx::query_as("SELECT key_id, private_key_enc FROM npm_signing_keys WHERE id = $1")
            .bind(SINGLETON_ID)
            .fetch_optional(pool)
            .await?;
    Ok(row.map(|(key_id, private_key_enc)| StoredKey {
        key_id,
        private_key_enc,
    }))
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};

    /// SubjectPublicKeyInfo prefix for a P-256 uncompressed public key.
    const P256_SPKI_PREFIX: &[u8] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];

    fn service() -> NpmSigningService {
        NpmSigningService::generate().expect("generate npm signing key")
    }

    #[test]
    fn key_entry_publishes_an_spki_p256_public_key() {
        let entry = service().key_entry();
        assert_eq!(entry["keytype"], KEY_TYPE);
        assert_eq!(entry["scheme"], KEY_TYPE);
        let key_id = entry["keyid"].as_str().expect("keyid");
        assert_eq!(key_id.len(), "SHA256:".len() + 44);
        assert!(key_id.starts_with("SHA256:"));

        let der = BASE64
            .decode(entry["key"].as_str().expect("key"))
            .expect("base64 public key");
        assert_eq!(der.len(), P256_SPKI_PREFIX.len() + 65);
        assert_eq!(&der[..P256_SPKI_PREFIX.len()], P256_SPKI_PREFIX);
        // The key id is the SHA-256 of that DER.
        assert_eq!(
            key_id,
            format!("SHA256:{}", BASE64.encode(Sha256::digest(&der)))
        );
    }

    #[test]
    fn signatures_verify_with_the_published_key_over_name_at_version_colon_integrity() {
        let service = service();
        let entry = service.key_entry();
        let der = BASE64
            .decode(entry["key"].as_str().expect("key"))
            .expect("base64 public key");
        let signed = service
            .sign_version("@scope/pkg", "1.2.3", "sha512-abc")
            .expect("sign");
        let signature = BASE64
            .decode(signed["sig"].as_str().expect("sig"))
            .expect("base64 signature");

        assert_eq!(signed["keyid"], entry["keyid"]);
        let public_key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &der);
        public_key
            .verify(b"@scope/pkg@1.2.3:sha512-abc", &signature)
            .expect("npm verifies this message");
        assert!(
            public_key
                .verify(b"@scope/pkg@1.2.4:sha512-abc", &signature)
                .is_err(),
            "the signature binds the exact version"
        );
    }

    /// Deterministic RFC 6979 ECDSA: the same key id, name, version and
    /// integrity always produce the same signature, so hosted packument ETags
    /// stay stable across requests and replicas (#6603).
    #[test]
    fn signing_is_deterministic_for_the_same_inputs() {
        let service = service();
        let first = service
            .sign_version("widget", "1.0.0", "sha512-abc")
            .unwrap();
        let second = service
            .sign_version("widget", "1.0.0", "sha512-abc")
            .unwrap();
        let different = service
            .sign_version("widget", "1.0.0", "sha512-def")
            .unwrap();
        assert_eq!(first, second);
        assert_ne!(first["sig"], different["sig"]);
    }

    #[test]
    fn a_stored_pkcs8_key_restores_the_same_key_id() {
        let generated = service();
        let pkcs8 = generated.signing_key.to_pkcs8_der().expect("pkcs8");
        let restored = NpmSigningService::from_pkcs8(pkcs8.as_bytes()).expect("restore");
        assert_eq!(restored.key_id, generated.key_id);
        assert_eq!(restored.public_key_der, generated.public_key_der);
    }

    /// The key outlives the process: a second boot decrypts the stored private
    /// key and lands on the same key id, and the table keeps its single row.
    #[tokio::test]
    async fn the_key_is_generated_once_and_reloaded_from_storage_db() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let clear = || sqlx::query("DELETE FROM npm_signing_keys").execute(&pool);
        clear().await.expect("clear the stored npm signing key");

        let first = NpmSigningService::load_or_create(&pool, "test-encryption-key")
            .await
            .expect("generate and store");
        let second = NpmSigningService::load_or_create(&pool, "test-encryption-key")
            .await
            .expect("reload");

        let row = sqlx::query_as::<_, (String, Vec<u8>)>(
            "SELECT key_id, public_key_der FROM npm_signing_keys",
        )
        .fetch_one(&pool)
        .await
        .expect("the stored key row");
        clear().await.expect("clear the stored npm signing key");

        assert_eq!(second.key_id(), first.key_id());
        assert_eq!(row.0, first.key_id());
        assert_eq!(row.1, first.public_key_der);
    }
}
