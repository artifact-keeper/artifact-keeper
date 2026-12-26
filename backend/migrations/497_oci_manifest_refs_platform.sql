-- 497_oci_manifest_refs_platform.sql
-- artifact-keeper-web#1339: the platform of each child an image index lists
--
-- The Docker tag listing marked every index as multi-arch, so a single-arch
-- BuildKit push (one `linux/amd64` manifest plus its `unknown/unknown`
-- attestation manifest) showed the badge. The index writers now record each
-- child's `platform.os`, `platform.architecture` and `platform.variant`, and
-- whether the descriptor is an attestation (the `oci_inspect` rule:
-- `vnd.docker.reference.type = attestation-manifest` or `unknown/unknown`),
-- and the listing counts the distinct non-attestation platforms
--
-- `is_attestation` NULL marks a row written before this migration: the
-- listing reports the platform count as unknown for its index, and the next
-- write of the same index fills the columns
--
-- Additive: nullable columns, catalog-only, no backfill and no index. A
-- replica on the previous release neither reads nor writes them, its
-- `ON CONFLICT DO NOTHING` inserts leave them NULL. The short lock timeout
-- keeps the brief ACCESS EXCLUSIVE lock from queueing behind a long reader,
-- a busy table fails the migration fast and it is retried on the next start
SET LOCAL lock_timeout = '5s';

ALTER TABLE oci_manifest_refs
    ADD COLUMN IF NOT EXISTS platform_os TEXT,
    ADD COLUMN IF NOT EXISTS platform_arch TEXT,
    ADD COLUMN IF NOT EXISTS platform_variant TEXT,
    ADD COLUMN IF NOT EXISTS is_attestation BOOLEAN;

COMMENT ON COLUMN oci_manifest_refs.is_attestation IS
    'True when the child is an attestation manifest, not an image platform (artifact-keeper-web#1339); NULL on rows written before migration 497';
