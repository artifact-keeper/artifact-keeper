-- #6991: the cascade from artifacts(id) probes each child by artifact_id.
-- The peer-cache unique index starts with peer_instance_id, the chunk index
-- covers only rows with available_chunks > 0, and approvals lack this index.
-- Build plain indexes on these smaller tables in the migration transaction.
-- Down path: drop these indexes by name. No foreign key depends on them.
CREATE INDEX IF NOT EXISTS idx_peer_cache_entries_artifact_id
    ON peer_cache_entries (artifact_id);
CREATE INDEX IF NOT EXISTS idx_chunk_availability_artifact_id_all
    ON chunk_availability (artifact_id);
CREATE INDEX IF NOT EXISTS idx_promotion_approvals_artifact_id
    ON promotion_approvals (artifact_id);
