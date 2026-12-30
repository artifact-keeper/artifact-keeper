---
section: Fixed
issues: [#6975]
risk: low
migration: none
affects: [rpm, virtual]
action_required: false
---
- **dnf no longer fails a hosted or virtual RPM repository with a checksum mismatch when a publish lands between its `repomd.xml` and the documents it names** (#6975). `repomd.xml` named its documents by fixed names (`repodata/primary.xml.gz`, `filelists`, `other`, `updateinfo`), so a client that read it before a rebuild got the next revision's documents under the previous revision's checksums. It now names each by its SHA-256 (`repodata/<sha256>-primary.xml.gz`, as `createrepo_c` does), and those names are served from the revision that holds them: the current one, the previous stored revision of a precomputed root, the current and previous on-request render of the process for the caller's member set (virtual repositories, `repodata_mode: on_request`), and for published snapshots the active publication and the newest other published version. A name no held revision has is a 404, never another revision's bytes. The fixed names keep serving the current revision. New publications name their documents the same way, earlier ones are unchanged. The on-request render also follows an overwrite that commits after a later-started write: its fingerprint now includes a sum of row hashes, since `COUNT` and `MAX(updated_at)` did not move. `docs/rpm-repodata-documents.md` describes the names, how long they stay servable, and that a published snapshot keeps the signature of the key it was published with, also after that key is revoked.
  Trade-off: on-request renders are held per replica, so behind a load balancer without session affinity a client can still get a 404 for a render only another replica held, and each repository root keeps up to two renders in the in-process cache. During a rolling upgrade an older replica answers the new names with 404 until it is replaced. Contributed by @nicola-preda.
