-- #6400: a Remote's daily upstream byte budget.
--
-- `upstream_bytes_per_day` (a repository_config row) bounds how many bytes a
-- Remote reads from its upstream per UTC day. Each replica counts the bytes
-- it reads and adds them to this row (about every MiB and at the end of each
-- read), and reads the row back before it admits a fetch, so the budget holds
-- across replicas. One row per Remote: the day is stored with the count, and
-- the first write of a new day starts the count over, so nothing accumulates.
--
-- Only Remotes with a budget write here. New table only: no lock on an
-- existing table, and a replica on the previous release never reads or
-- writes it.
SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS remote_upstream_usage (
    repository_id UUID PRIMARY KEY REFERENCES repositories(id) ON DELETE CASCADE,
    day DATE NOT NULL,
    bytes BIGINT NOT NULL DEFAULT 0 CHECK (bytes >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
