-- 492_admin_setup_completed.sql
-- First-boot admin setup completion marker (#7430).
--
-- `users.must_change_password` is also set long after setup by admin password
-- resets, forced password changes and password expiry. Booting with that flag
-- on the built-in `admin` used to lock the whole API and regenerate the admin
-- password, even when setup had finished long ago. Setup completion is
-- therefore recorded once in this singleton table; the setup lock and
-- password regeneration only apply while the marker is absent.
--
-- Backfill existing installations whose setup already completed:
--   * `must_change_password = false` means the admin already holds a final
--     password (changed during setup, or supplied via ADMIN_PASSWORD).
--   * `password_changed_at > created_at` means the admin's password was
--     changed through the API at least once (the first-boot setup flow),
--     even if a later reset, forced change or expiry set the flag again
--     before this upgrade. On a fresh first-boot install both timestamps
--     come from the same INSERT default and are equal.
--
-- Expand only: a new, empty table plus a one-time backfill. Down path: drop
-- the table.

CREATE TABLE IF NOT EXISTS admin_setup_completed (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    completed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO admin_setup_completed (singleton)
SELECT TRUE
WHERE EXISTS (
    SELECT 1 FROM users
    WHERE username = 'admin' AND is_admin = true AND external_id IS NULL
      AND (NOT must_change_password OR password_changed_at > created_at)
)
ON CONFLICT (singleton) DO NOTHING;
