-- 497_users_setup_pending.sql
-- #7430: tell initial setup from an ordinary pending password change.
--
-- The setup gate was armed from `must_change_password` on the built-in
-- `admin`. An admin reset, a forced change and password expiry set the same
-- flag long after setup, so the next restart locked the whole instance and
-- could replace the password that had just been handed out. `setup_pending` is
-- true only while `admin` still has the password it was provisioned with; the
-- gate now needs both.
--
-- Nullable on purpose, with readers treating NULL as false: backup restore
-- inserts each row through `jsonb_populate_record(NULL::users, row)`, so a
-- backup taken before this migration supplies an explicit NULL for the column.
--
-- The UPDATE marks a setup that nobody has finished yet, so that it stays
-- locked across the upgrade. `must_change_password` alone does not prove that,
-- so `admin` is left out when something shows that the instance has been open
-- since the account was provisioned:
--   * `password_changed_at` is after `created_at`: a change or a reset moves
--     it, provisioning gives both the same NOW(). In an account older than the
--     column it is the NOW() of migration 076, which added it: that is no
--     change either, and `installed_on` has the same value, because sqlx
--     records a migration in the transaction that runs it;
--   * there is another local admin: only an admin can create one, and never
--     while the instance is locked. `_ak_scanner` (migration 138) is a local
--     account but not an admin;
--   * `admin` has signed in and a repository exists: nobody can create one
--     while the instance is locked. Repositories alone prove nothing: on an
--     SSO-only instance `admin` can have been provisioned after them.
--
-- Expand only: a nullable boolean with a constant default (catalog-only) and
-- an update of at most one row, no index. A replica on the previous release
-- neither reads nor writes the column: it goes on locking on
-- `must_change_password` alone, and when setup is finished through it the
-- marker stays behind, which means nothing without `must_change_password` and
-- is cleared at the next start on this release. The short lock timeout keeps
-- the brief ACCESS EXCLUSIVE lock from queueing behind a long `users` reader;
-- a busy table fails the migration fast and it is retried on the next start.
SET LOCAL lock_timeout = '5s';

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS setup_pending BOOLEAN DEFAULT false;

COMMENT ON COLUMN users.setup_pending IS
    'The built-in admin still has the password it was provisioned with; together with must_change_password this locks the instance until it is changed (#7430). NULL (a row restored from an older backup) counts as false';

UPDATE users u
SET setup_pending = true
WHERE u.username = 'admin'
  AND u.is_admin
  AND u.external_id IS NULL
  AND u.must_change_password
  AND (
      u.password_changed_at <= u.created_at
      OR u.password_changed_at = (
          SELECT installed_on FROM _sqlx_migrations WHERE version = 76
      )
  )
  AND NOT EXISTS (
      SELECT 1 FROM users other
      WHERE other.id <> u.id AND other.is_admin AND other.external_id IS NULL
  )
  AND NOT (
      u.last_login_at IS NOT NULL
      AND EXISTS (SELECT 1 FROM repositories)
  );
