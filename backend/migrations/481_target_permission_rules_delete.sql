-- #7217: deleting a repository or a group removes the permission rules that
-- target it.
--
-- `permissions` keys its target by the polymorphic pair
-- `(target_type, target_id)` (018), so no foreign key can point at
-- `repositories` or `groups`. Deleting either left every rule on it behind:
-- `GET /api/v1/permissions` kept listing them with `target_name: null`, and
-- the web UI showed the bare id. A new repository or group never matched
-- them: a rule names the target id, and a new row gets a new one.
--
-- The triggers are the ON DELETE CASCADE the schema cannot express, the
-- target-side twins of 398's principal triggers. They run inside the
-- deleting statement, so they cover the repository delete job's
-- `delete_rows` phase, `delete_group` and every other path that deletes the
-- row, and a failed delete rolls the rule removal back with it.
-- `ak_permissions_changed_notify` (142) then fans the removal out to every
-- replica's permission cache.
--
-- Project rules are removed by `delete_project` in the same transaction as
-- the project. Artifact rules are left alone: a trigger on `artifacts` would
-- cost every artifact delete.
--
-- The triggers only cover deletes. A rule can still name a missing target
-- when it is written for one (`POST /api/v1/permissions` does not check), or
-- restored from a backup that holds one.
--
-- The one-off DELETE clears the rules left by deletes before this migration.
-- It runs after the triggers exist so a delete in the same window cannot
-- leave a new orphan. `permissions` holds admin-written rules, not catalog
-- rows, and the anti-joins probe the targets' primary keys.
SET LOCAL lock_timeout = '5s';

CREATE OR REPLACE FUNCTION ak_delete_target_permission_rules() RETURNS trigger AS $$
BEGIN
    DELETE FROM permissions
    WHERE target_type = TG_ARGV[0]
      AND target_id = OLD.id;
    RETURN OLD;
END
$$ LANGUAGE plpgsql;

-- No DROP TRIGGER IF EXISTS: it would hold ACCESS EXCLUSIVE on
-- `repositories` and `groups`, which every request reads, until the
-- migration commits (the #5900 lesson). The existence checks keep the file
-- re-runnable.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger
        WHERE tgrelid = 'repositories'::regclass
          AND tgname = 'ak_repository_permission_rules_delete'
    ) THEN
        CREATE TRIGGER ak_repository_permission_rules_delete
            AFTER DELETE ON repositories
            FOR EACH ROW
            EXECUTE FUNCTION ak_delete_target_permission_rules('repository');
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger
        WHERE tgrelid = 'groups'::regclass
          AND tgname = 'ak_group_target_permission_rules_delete'
    ) THEN
        CREATE TRIGGER ak_group_target_permission_rules_delete
            AFTER DELETE ON groups
            FOR EACH ROW
            EXECUTE FUNCTION ak_delete_target_permission_rules('group');
    END IF;
END
$$;

DELETE FROM permissions p
WHERE (p.target_type = 'repository'
       AND NOT EXISTS (SELECT 1 FROM repositories r WHERE r.id = p.target_id))
   OR (p.target_type = 'group'
       AND NOT EXISTS (SELECT 1 FROM groups g WHERE g.id = p.target_id));
