-- Receiver-side replication credential (#5516).
--
-- A peer pushes with a credential minted on THIS instance for one registered
-- peer instance and an explicit repository allow-list. Existing administrator
-- tokens remain valid during the deprecation window; they leave this column
-- NULL. The `replicate` scope alone never grants access without a live binding.
ALTER TABLE api_tokens
    ADD COLUMN peer_instance_id UUID REFERENCES peer_instances(id) ON DELETE SET NULL;

CREATE INDEX idx_api_tokens_peer_instance
    ON api_tokens(peer_instance_id)
    WHERE peer_instance_id IS NOT NULL;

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
