-- Logged, unlike migration 446's transaction-local staging area. A successful
-- fill may outlive its writer, and an unfolded charge must survive restart.
CREATE TABLE proxy_usage_deltas (
    repository_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    bytes bigint NOT NULL CHECK (bytes <> 0)
);
CREATE INDEX ON proxy_usage_deltas (repository_id) INCLUDE (bytes);

-- A new Remote can have charges before its first ledger row. A single
-- snapshot sees either the charge or its folded value, never both.
CREATE VIEW effective_repository_usage_ledger AS
SELECT repository_id,
       coalesce(l.hosted_bytes, 0)::bigint AS hosted_bytes,
       greatest(coalesce(l.proxy_bytes, 0) + coalesce(d.pending, 0), 0)::bigint AS proxy_bytes,
       coalesce(l.oci_bytes, 0)::bigint AS oci_bytes
FROM repository_usage_ledger l
FULL JOIN (
    SELECT repository_id, sum(bytes) AS pending
    FROM proxy_usage_deltas GROUP BY repository_id
) d USING (repository_id);

CREATE OR REPLACE FUNCTION ak_usage_ledger_proxy_cache() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.repository_id = OLD.repository_id THEN
        INSERT INTO proxy_usage_deltas
        SELECT NEW.repository_id, coalesce(NEW.size_bytes, 0) - coalesce(OLD.size_bytes, 0)
        WHERE coalesce(NEW.size_bytes, 0) <> coalesce(OLD.size_bytes, 0);
        RETURN NEW;
    END IF;
    IF TG_OP <> 'INSERT' AND coalesce(OLD.size_bytes, 0) <> 0 THEN
        INSERT INTO proxy_usage_deltas SELECT id, -OLD.size_bytes FROM repositories
        WHERE id = OLD.repository_id;
    END IF;
    IF TG_OP <> 'DELETE' AND coalesce(NEW.size_bytes, 0) <> 0 THEN
        INSERT INTO proxy_usage_deltas VALUES (NEW.repository_id, NEW.size_bytes);
    END IF;
    RETURN NULL; -- AFTER trigger
END;
$$ LANGUAGE plpgsql;

-- The reconciler takes the shared side before locking any ledger row.
-- Fills take neither lock. The DELETE snapshot excludes concurrent arrivals.
-- Apply whole per-repo totals in the same order as migration 446. Any
-- integrity failure unwinds the entire batch, including the DELETE.
CREATE FUNCTION ak_fold_proxy_usage() RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    item record;
    item_balance bigint;
BEGIN
    IF NOT pg_try_advisory_xact_lock(hashtext('ak_proxy_usage_fold'), 0) THEN
        RETURN;
    END IF;
    FOR item IN
        WITH batch AS (
            DELETE FROM proxy_usage_deltas RETURNING repository_id, bytes
        )
        SELECT repository_id, sum(bytes)::bigint AS delta
        FROM batch GROUP BY repository_id ORDER BY repository_id
    LOOP
        INSERT INTO repository_usage_ledger AS l (repository_id, proxy_bytes)
        VALUES (item.repository_id, item.delta)
        ON CONFLICT (repository_id) DO UPDATE
           SET proxy_bytes = l.proxy_bytes + excluded.proxy_bytes, updated_at = now()
        RETURNING proxy_bytes INTO STRICT item_balance;
        IF item_balance < 0 THEN
            RAISE EXCEPTION 'negative proxy ledger balance for %', item.repository_id;
        END IF;
    END LOOP;
END $$;
