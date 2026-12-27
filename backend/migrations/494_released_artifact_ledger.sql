-- 494_released_artifact_ledger.sql
-- GHSA-2f3m-rx6c-qp6f: a deleted release stays reserved after storage GC.
--
-- A trashed release keeps its coordinate: a republish with other bytes is
-- refused while the trash row exists. Storage GC hard-deletes trash rows
-- (at once with the default GC_TRASH_RETENTION_DAYS=0), and with the row
-- went the only record of the release, so other bytes were then accepted
-- under the same path or the same name and version.
--
-- GC now writes one row here, in the transaction that deletes the trash
-- row, for every row the trash guard treats as a release (versioned, or a
-- structurally immutable path; never a format's mutable index file). The
-- publish checks read it when the coordinate has no row at all: the
-- recorded bytes may come back, other bytes are refused. An admin frees an
-- entry with DELETE ...?permanent=true (or a trash purge) on its path.
--
-- A new table: nothing is added to an existing one, so an old backup
-- restores as before (its archive has no rows for this table). The backup
-- exports it with its repository and restores it after `repositories`, the
-- only table it references; ON DELETE CASCADE drops it with the repository.
-- `name` and `checksum_sha256` copy NOT NULL columns of `artifacts`;
-- `version` is nullable there and here.
CREATE TABLE IF NOT EXISTS released_artifact_ledger (
    repository_id   UUID        NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    path            TEXT        NOT NULL,
    name            TEXT        NOT NULL,
    version         TEXT,
    checksum_sha256 TEXT        NOT NULL,
    reclaimed_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (repository_id, path)
);

-- The name-and-version check matches the name case-insensitively.
CREATE INDEX IF NOT EXISTS idx_released_artifact_ledger_name_ci
    ON released_artifact_ledger (repository_id, LOWER(name));
