-- Broadcast a change of users.is_admin to every replica's API-token cache.
--
-- Each process caches API-token validations for 300 s, including the user's
-- is_admin flag. Migration 142 broadcasts deactivation and delete only, so a
-- demotion reached the cache of the replica that handled it and no other: on
-- the rest, the demoted user's API tokens kept admin access until the entry
-- expired. The SSO role-sync path (`apply_role_mapping`) invalidated no
-- API-token cache at all.
--
-- A trigger covers every writer. The event is the existing
-- 'user_api_tokens_invalidated', which each listener maps onto
-- `invalidate_user_token_cache_entries`; the next request re-reads the user.
-- Fired for promotion as well, so a new admin's tokens work at once.

DROP TRIGGER IF EXISTS ak_user_admin_changed_notify ON users;
CREATE TRIGGER ak_user_admin_changed_notify
    AFTER UPDATE OF is_admin ON users
    FOR EACH ROW
    WHEN (OLD.is_admin IS DISTINCT FROM NEW.is_admin)
    EXECUTE FUNCTION ak_notify_user_api_tokens_invalidated();
