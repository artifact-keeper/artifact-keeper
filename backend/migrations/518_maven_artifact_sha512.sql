-- #7745. Only hosted artifacts asked for a computed SHA-512 need a row.
-- Upserts can replace bytes without changing the artifact id. Match both
-- id and SHA-256 on read and keep at most one entry per artifact.
CREATE TABLE maven_artifact_sha512 (
    artifact_id UUID PRIMARY KEY REFERENCES artifacts(id) ON DELETE CASCADE,
    checksum_sha256 CHAR(64) NOT NULL,
    checksum_sha512 CHAR(128) NOT NULL
);
