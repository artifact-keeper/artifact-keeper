-- The age_gate_reviews key gains gate and the scan digest, so one version can hold an age, a curation and a scan row per refused file (#5152)
-- Contract: the previous release upserts ON CONFLICT (repository_id, package_name, package_version), the key this drops,
-- so an upgrade to the release with 464 and 465 can't roll (docs/operations/online-migrations.md)

-- The old UNIQUE (repository_id, package_name, package_version) forbids an age row and a scan row for one version
-- Its generated name sits at the 63-char identifier limit, so it is looked up rather than hardcoded
DO $$
DECLARE
    con_name TEXT;
BEGIN
    SELECT conname INTO con_name
    FROM pg_constraint
    WHERE conrelid = 'age_gate_reviews'::regclass
      AND contype = 'u'
      AND pg_get_constraintdef(oid)
          LIKE 'UNIQUE (repository_id, package_name, package_version)%';

    IF con_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE age_gate_reviews DROP CONSTRAINT %I', con_name);
    END IF;
END $$;

-- Age and curation rows carry no digest, so they stay one per coordinate. Scan rows are one per refused digest:
-- sibling files of a version (wheels, classifier jars, conda builds) each get their own row and decision,
-- and at most one row without a digest holds a request filed before any refusal
CREATE UNIQUE INDEX IF NOT EXISTS age_gate_reviews_gate_coord_digest_key
    ON age_gate_reviews (gate, repository_id, package_name, package_version, (COALESCE(basis_digest, '')));

-- Every ON CONFLICT on this table must name this key, or it fails at runtime (not caught by sqlx)
