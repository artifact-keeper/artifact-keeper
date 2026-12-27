-- Tell every replica about two changes that only the writing replica saw.
--
-- 1. repositories.project_id. Each process caches resolved permissions for
--    30 s, grants inherited from the repository's project included. A move
--    cleared that cache on the replica that handled it and no other. The event
--    is the existing 'permissions_changed'. Deleting a project is covered too:
--    its foreign key sets project_id to NULL.
--
-- 2. The quarantine settings in repository_config. Each process caches them
--    for 30 s, and an upload accepted on the old settings is never held.
--    This is a new kind, so it has a channel of its own: a replica on the
--    previous release does not listen there, instead of failing to parse the
--    event and flushing its authorization caches.
--
-- Triggers cover every writer. Re-run safe. Catalogue changes only; the lock
-- they need blocks writes to both tables, so the wait for it is bounded.
SET LOCAL lock_timeout = '5s';

DROP TRIGGER IF EXISTS ak_repository_project_changed_notify ON repositories;
CREATE TRIGGER ak_repository_project_changed_notify
    AFTER UPDATE OF project_id ON repositories
    FOR EACH ROW
    WHEN (OLD.project_id IS DISTINCT FROM NEW.project_id)
    EXECUTE FUNCTION ak_notify_permissions_changed();

CREATE OR REPLACE FUNCTION ak_notify_quarantine_config_changed() RETURNS trigger AS $$
DECLARE
    affected_repo_id UUID;
BEGIN
    IF TG_OP = 'DELETE' THEN
        affected_repo_id := OLD.repository_id;
    ELSE
        affected_repo_id := NEW.repository_id;
    END IF;
    PERFORM pg_notify(
        'ak_quarantine_config_invalidation_v1',
        json_build_object('v', 1, 'kind', 'quarantine_config_changed', 'repo_id', affected_repo_id)::text
    );
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS ak_quarantine_config_written_notify ON repository_config;
CREATE TRIGGER ak_quarantine_config_written_notify
    AFTER INSERT OR UPDATE ON repository_config
    FOR EACH ROW
    WHEN (NEW.key IN ('quarantine_enabled', 'quarantine_duration_minutes'))
    EXECUTE FUNCTION ak_notify_quarantine_config_changed();

DROP TRIGGER IF EXISTS ak_quarantine_config_deleted_notify ON repository_config;
CREATE TRIGGER ak_quarantine_config_deleted_notify
    AFTER DELETE ON repository_config
    FOR EACH ROW
    WHEN (OLD.key IN ('quarantine_enabled', 'quarantine_duration_minutes'))
    EXECUTE FUNCTION ak_notify_quarantine_config_changed();
