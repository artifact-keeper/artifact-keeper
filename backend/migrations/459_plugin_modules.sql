-- 459_plugin_modules.sql
-- #6639: the WASM module of each installed plugin, so every replica can load
-- it. Before, the module lived only in the installing replica's PLUGINS_DIR,
-- which other replicas (and that replica after a restart without persistent
-- disk) could not read. PLUGINS_DIR is now a local cache of these rows,
-- checked against `sha256` on every load.
--
-- A new, empty table: no lock on any existing table beyond the foreign key's
-- brief SHARE ROW EXCLUSIVE on `plugins`, a handful of rows. Down path: drop
-- the table; replicas then load from PLUGINS_DIR only, as before.
CREATE TABLE IF NOT EXISTS plugin_modules (
    plugin_id UUID PRIMARY KEY REFERENCES plugins(id) ON DELETE CASCADE,
    sha256 TEXT NOT NULL,
    size_bytes BIGINT NOT NULL,
    wasm BYTEA NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
