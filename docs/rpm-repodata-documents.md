# RPM repodata documents

How a hosted or virtual RPM repository names the documents its `repomd.xml` lists, how long older ones stay servable, and what a published snapshot keeps when its signing key changes.

## Names by checksum

`repomd.xml` names each document by the SHA-256 of its compressed bytes, as `createrepo_c` does with unique metadata file names:

```xml
<location href="repodata/3f1c...e9-primary.xml.gz"/>
```

dnf reads `repomd.xml` first and fetches the documents it names in later requests. With fixed names a publish between those requests handed the client the next revision's documents under the previous revision's checksums, and dnf failed the repository with a checksum mismatch (#6975). A name by checksum is either the document `repomd.xml` describes or a 404.

The fixed names (`repodata/primary.xml.gz`, `filelists.xml.gz`, `other.xml.gz`, `updateinfo.xml.gz`) keep working and serve the current revision, for clients and tools that still use them.

## How long a name stays servable

A document is served under its name while the backend still holds the revision that has it:

- the current revision
- precomputed hosted repositories (`repodata_mode: precomputed`, the default): the previous stored revision, which the builder already keeps for downloads in flight. Two rebuilds between a client's `repomd.xml` and its documents make the first revision's names 404
- on-request renders (virtual repositories, `repodata_mode: on_request`, roots not built yet): the current and the previous render held in the process for the caller's member set. They are per replica, so behind a load balancer without session affinity a client can get a 404 for a render only another replica held
- published snapshots (`@N` and the active publication): the names that snapshot's `repomd.xml` lists. Through the repository's root URL, the active publication and the newest other published version answer them, so a client that read `repomd.xml` just before a publish switched the active one still gets its documents

A virtual repository's documents depend on the members the caller may read, and a caller is only served names from renders of its own member set.

## Signed published snapshots and key changes

A published `@N` stores its `repomd.xml.asc` and `repomd.xml.key` at publish time and serves them unchanged, so a later rotation never invalidates a snapshot a mirror has already verified. The same holds after a key is revoked: snapshots published with it keep its signature and key. To stop serving them, publish a new version with the current key, which becomes the active publication, and set `RPM_VERSION_RETENTION_KEEP` so version retention removes the older versions.

The live (unpublished) `repomd.xml.asc` is signed per request with the repository's active key, so a rotation or a revocation applies to it at once.
