-- #6845: resize multi-arch tags whose package size counted a child manifest
-- once per image name holding it.
--
-- An index's catalog size is the sum of its children's image sizes. The sum
-- joined `artifacts` on repository and digest only, and every name holding a
-- child has its own row with that digest, so a second name recorded the image
-- twice, a third three times. The push path now counts each child once. This
-- recomputes the rows already written that way.
--
-- Scope: package versions of an OCI repository whose checksum is an index.
-- A row is lowered to the sum over its live children, each counted once, only
-- when the recorded size is a whole multiple (2 or more) of that sum, the
-- shape the double count leaves. A size recorded once that is larger only
-- because a child was deleted since is left alone. Nothing is raised, so a
-- Remote's partial sum still grows as its children are pulled. Re-running is
-- a no-op.
SET LOCAL lock_timeout = '5s';

CREATE TEMP TABLE ak_482_resize ON COMMIT DROP AS
WITH idx AS (
    SELECT pv.package_id, pv.version, pv.size_bytes AS recorded,
           p.repository_id, 'sha256:' || pv.checksum_sha256 AS digest
    FROM package_versions pv
    JOIN packages p ON p.id = pv.package_id
    JOIN repositories repo
      ON repo.id = p.repository_id
     AND repo.format IN ('docker', 'podman', 'buildx', 'oras', 'wasm_oci', 'helm_oci')
),
child AS (
    SELECT idx.package_id, idx.version, idx.recorded, r.child_digest,
           MAX(a.size_bytes) AS size_bytes
    FROM idx
    JOIN oci_manifest_refs r
      ON r.repository_id = idx.repository_id
     AND r.parent_digest = idx.digest
    JOIN artifacts a
      ON a.repository_id = r.repository_id
     AND a.checksum_sha256 = REPLACE(r.child_digest, 'sha256:', '')
     AND a.is_deleted = false
    GROUP BY idx.package_id, idx.version, idx.recorded, r.child_digest
)
SELECT package_id, version, SUM(size_bytes)::BIGINT AS size_bytes
FROM child
GROUP BY package_id, version, recorded
HAVING SUM(size_bytes) > 0
   AND recorded > SUM(size_bytes)
   AND recorded % SUM(size_bytes) = 0;

DO $$
BEGIN
    LOOP
        WITH batch AS (
            DELETE FROM ak_482_resize
            WHERE ctid IN (SELECT ctid FROM ak_482_resize LIMIT 1000)
            RETURNING package_id, version, size_bytes
        ),
        resized AS (
            UPDATE package_versions pv
               SET size_bytes = b.size_bytes
              FROM batch b
             WHERE pv.package_id = b.package_id
               AND pv.version = b.version
               AND pv.size_bytes > b.size_bytes
            RETURNING pv.package_id, pv.version, pv.size_bytes
        )
        UPDATE packages p
           SET size_bytes = resized.size_bytes
          FROM resized
         WHERE p.id = resized.package_id
           AND p.version = resized.version;
        EXIT WHEN NOT EXISTS (SELECT 1 FROM ak_482_resize);
    END LOOP;
END $$;
