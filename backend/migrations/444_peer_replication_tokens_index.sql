-- no-transaction
-- Partial index for peer-bound replication token lookups (#5516). Built
-- CONCURRENTLY so the build never blocks writes to api_tokens. The column and
-- revocation trigger are added by 443_peer_replication_tokens.sql.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_api_tokens_peer_instance
    ON api_tokens(peer_instance_id)
    WHERE peer_instance_id IS NOT NULL;
