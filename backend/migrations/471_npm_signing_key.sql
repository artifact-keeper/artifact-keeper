-- 471_npm_signing_key.sql
-- #6603: one instance-wide ECDSA P-256 key signs the `dist` of every hosted
-- npm version, so `npm audit signatures` can verify packages served from a
-- Local/Staging repository and from a Virtual that mixes hosted and proxied
-- packages. The key is generated at first boot and reused from here on, so a
-- version's signature stays verifiable across restarts and replicas.
--
-- The table holds at most one row (`id = 1`): a second ghost key would
-- invalidate every signature the first one had already published. The row is
-- small and created empty, so there is no lock on any existing table. Down
-- path: drop the table; hosted packuments then carry no signatures and
-- `npm audit signatures` skips verification again.
CREATE TABLE IF NOT EXISTS npm_signing_keys (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    -- `SHA256:<base64>` of the SPKI DER public key, the npm key id.
    key_id TEXT NOT NULL UNIQUE,
    algorithm TEXT NOT NULL CHECK (algorithm = 'ecdsa-sha2-nistp256'),
    -- SubjectPublicKeyInfo DER, the bytes npm wraps in a PEM public key.
    public_key_der BYTEA NOT NULL,
    -- PKCS#8 DER private key, encrypted with CredentialEncryption.
    private_key_enc BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
