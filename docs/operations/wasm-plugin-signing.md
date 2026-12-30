# Signing WASM plugins

With `PLUGINS_REQUIRE_SIGNED=true` (the default) a plugin installs or reloads
only when it is signed by the Ed25519 key in `PLUGINS_TRUSTED_PUBKEY`. There are
two detached signatures, both base64 of the 64 raw signature bytes:

| File | Covers |
|---|---|
| `plugin.wasm.sig`, next to the module | the module only |
| `plugin.release.sig`, in the root next to `plugin.toml` | `plugin.toml` and the module |

`plugin.toml` sets the plugin's version, its format key, whether it answers
`/ext` requests, and its memory and time limits. A plugin that ships only
`plugin.wasm.sig` leaves all of that unverified: whoever can write to its source
can change it without the signing key. The server logs a warning when it accepts
one.

- When `plugin.release.sig` is present it decides alone. If it does not verify,
  the plugin is refused even with a valid `plugin.wasm.sig`.
- Once the server has verified a `plugin.release.sig` for a plugin, it refuses
  every source of that plugin without one, on every replica and also after the
  plugin was deleted. This does not need `PLUGINS_REQUIRE_SIGNED_MANIFEST`, but
  like every check here it needs `PLUGINS_REQUIRE_SIGNED=true`.
- `PLUGINS_REQUIRE_SIGNED_MANIFEST=true` refuses every plugin without
  `plugin.release.sig`, also at its first install. Set it once every plugin you
  use ships one. Until then a plugin that has never shipped one, and the first
  install of any plugin, are protected by the module signature only.
- Plugins that are already installed are not checked again and keep running.

## Making a release signature

The signed message is three lines, each ending in a newline:

```
artifact-keeper-plugin-release-v1
manifest sha256:<lowercase hex sha256 of plugin.toml>
module sha256:<lowercase hex sha256 of the module>
```

```sh
printf 'artifact-keeper-plugin-release-v1\nmanifest sha256:%s\nmodule sha256:%s\n' \
  "$(sha256sum plugin.toml | cut -d' ' -f1)" \
  "$(sha256sum plugin.wasm | cut -d' ' -f1)" > release.txt
openssl pkeyutl -sign -rawin -inkey publisher.pem -in release.txt \
  | base64 | tr -d '\n' > plugin.release.sig
```

Sign the exact `plugin.toml` that ships: a changed line ending changes the
hash. Keep shipping `plugin.wasm.sig` as well while servers that do not know
`plugin.release.sig` install the plugin.

## When a publisher stops signing releases

The server remembers by name which plugins had a release signature. If a new
version of a plugin comes without one, first ask its publisher: a missing
signature is also what a changed source looks like. If it is intended, remove
the mark in the database and install or reload the plugin again:

```sql
DELETE FROM plugin_release_signed WHERE plugin_name = 'my-plugin';
```

The same applies when another plugin takes over the name. The next version with
a valid `plugin.release.sig` sets the mark again. Neither the API nor deleting
the plugin removes it. With `PLUGINS_REQUIRE_SIGNED_MANIFEST=true` the plugin
stays refused in any case.

During a rolling upgrade, replicas still on the previous release do not know
the mark. Install and reload plugins after every replica is upgraded.

## When the mark does not help

- **After a restore.** The marks are not part of a backup made with the backup
  feature, and a database dump holds only those set before it was taken. After
  a restore, set `PLUGINS_REQUIRE_SIGNED_MANIFEST=true` before you install or
  reload plugins, or check that each source still ships `plugin.release.sig`.
- **Under a new name.** The mark belongs to the plugin's name. Once a plugin is
  deleted, a source that names it differently is a first install, also with the
  same format key, and is accepted with `plugin.wasm.sig` alone. A reload
  refuses another name.

`PLUGINS_REQUIRE_SIGNED_MANIFEST=true` closes both.

## Downgrades

An older release still carries a valid signature. While signing is required, a
reload is therefore refused with `409` when the source now holds a lower
version than the installed one. To go back on purpose, use
`POST /api/v1/plugins/{id}/reload?allow_downgrade=true`. For a plugin that ships
only `plugin.wasm.sig` the version itself is not verified, so this check stops a
mistake, not someone who also edits the version.

Only a reload is compared with the installed version. An install is not, also
when it replaces a plugin or follows its deletion: check the version yourself
when you update a plugin that way.
