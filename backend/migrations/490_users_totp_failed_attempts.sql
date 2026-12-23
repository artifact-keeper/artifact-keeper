-- 490_users_totp_failed_attempts.sql
-- GHSA-xr4h-42j7-f7g9: a per-account budget for wrong second-factor codes.
--
-- A correct password login hands out a fresh single-use TOTP pending token,
-- so the TOTP guess rate was the password-login rate, which is limited only
-- per (username, client IP). `totp_failed_attempts` counts wrong codes (TOTP
-- or backup code) since the last successful second factor; at the lockout
-- threshold `totp_locked_until` is set and every code for the account is
-- refused until then. Only a successful second factor resets them. They are
-- separate from `failed_login_attempts` / `locked_until` because a correct
-- password resets those, and the attacker this guards against has it.
--
-- `totp_failed_attempts` is nullable on purpose, with readers treating NULL
-- as 0: backup restore inserts each row through
-- `jsonb_populate_record(NULL::users, row)`, so a backup taken before this
-- migration supplies an explicit NULL for the column, and NOT NULL would make
-- every user row of such a backup fail to restore.
--
-- `totp_last_step` is the 30-second time step of the last TOTP code this
-- account had accepted (unix time / 30). A code at or before that step is
-- refused, so a code seen once (over a shoulder, or phished in real time)
-- cannot open a second session while it is still inside its window. NULL
-- (never used, or restored from an older backup) accepts any step.
--
-- Additive: a nullable integer with a constant default, a nullable
-- timestamp and a nullable bigint, all catalog-only, with no backfill and no
-- index. A replica on the previous release neither reads nor writes them. The short lock timeout
-- keeps the brief ACCESS EXCLUSIVE lock from queueing behind a long `users`
-- reader; a busy table fails the migration fast and it is retried on the
-- next start.
SET LOCAL lock_timeout = '5s';

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS totp_failed_attempts INTEGER DEFAULT 0,
    ADD COLUMN IF NOT EXISTS totp_locked_until TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS totp_last_step BIGINT;

COMMENT ON COLUMN users.totp_failed_attempts IS
    'Wrong second-factor codes since the last successful one (GHSA-xr4h-42j7-f7g9); NULL (a row restored from an older backup) counts as 0';
COMMENT ON COLUMN users.totp_locked_until IS
    'Second-factor verification is refused for this account until then (GHSA-xr4h-42j7-f7g9); NULL when not locked';
COMMENT ON COLUMN users.totp_last_step IS
    'Time step (unix seconds / 30) of the last accepted TOTP code; a code at or before it is refused (GHSA-xr4h-42j7-f7g9)';
