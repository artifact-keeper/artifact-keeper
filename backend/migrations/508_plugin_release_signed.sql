-- GHSA-57fx-hfpj-qqmr: the plugins, by name, for which this server has
-- verified a release signature (`plugin.release.sig`, which covers plugin.toml
-- and the module together). From then on a source of that plugin without one is
-- refused, so whoever can write to the source cannot go back to the signature
-- over the module alone.
--
-- By name and without a foreign key, because the row has to outlive the plugin:
-- deleting it and installing it again must not forget the signature. An
-- administrator removes a row by hand (docs/operations/wasm-plugin-signing.md).
--
-- A new, empty table: no lock on any existing table. A replica on the previous
-- release neither reads nor writes it, so during a rolling upgrade the check
-- applies to what the upgraded replicas install and reload. Down path: drop the
-- table; the previous release does not know it.
CREATE TABLE IF NOT EXISTS plugin_release_signed (
    plugin_name VARCHAR(255) PRIMARY KEY,
    first_verified_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE plugin_release_signed IS
    'Plugins whose release signature was verified once; a source without one is refused from then on';
