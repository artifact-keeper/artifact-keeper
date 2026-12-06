-- Receiver-side replication credential (#5516).
--
-- A peer pushes with a credential minted on THIS instance for one registered
-- peer instance and an explicit repository allow-list. Existing administrator
-- tokens remain valid during the deprecation window; they leave this column
-- NULL. The `replicate` scope alone never grants access without a live binding.
--
-- The partial index lives in 444 (no-transaction, CREATE INDEX CONCURRENTLY):
-- sqlx wraps this file in a transaction, and a concurrent index build cannot run
-- inside one. Additive column only; the FK takes a brief lock on api_tokens and
-- peer_instances, bounded below.
SET LOCAL lock_timeout = '5s';

ALTER TABLE api_tokens
    ADD COLUMN IF NOT EXISTS peer_instance_id UUID REFERENCES peer_instances(id) ON DELETE SET NULL;

-- Deleting a peer must revoke its tokens immediately on every replica. The
-- existing api_tokens revoked_at trigger publishes the cache invalidation; this
-- trigger supplies the transition before the FK's SET NULL removes the binding.
CREATE OR REPLACE FUNCTION ak_revoke_peer_replication_tokens() RETURNS trigger AS $$
BEGIN
    UPDATE api_tokens
       SET revoked_at = NOW()
     WHERE peer_instance_id = OLD.id
       AND revoked_at IS NULL;
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS ak_revoke_peer_replication_tokens_on_delete ON peer_instances;
CREATE TRIGGER ak_revoke_peer_replication_tokens_on_delete
    BEFORE DELETE ON peer_instances
    FOR EACH ROW
    EXECUTE FUNCTION ak_revoke_peer_replication_tokens();
