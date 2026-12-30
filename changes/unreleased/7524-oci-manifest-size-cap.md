---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [docker, replication]
action_required: false
---
- **An OCI manifest upload is limited to 4 MiB** (#7524, GHSA-pj79-h47g-hfv9). `PUT /v2/<name>/manifests/<reference>` and the manifest receive route of push replication accepted a body up to `MAX_UPLOAD_SIZE`. A larger manifest is now refused with `413` and the OCI code `MANIFEST_INVALID` before it is parsed or stored. A lower `MAX_UPLOAD_SIZE` still applies. Layer and config blob uploads keep their limit, and manifests already stored are still served. Push replication gives up on a stored manifest that the peer refuses for its size, without holding back other deliveries; a sender without this change keeps retrying it and backs off the peer.
