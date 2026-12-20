---
section: Changed
issues: [#6635]
risk: low
migration: none
affects: [scanning]
action_required: false
---
- **Filesystem scans now count against the same scanner adapter client as the instance's image scans** (#6635). Filesystem uploads carried no `X-Scan-Client`, so a shared adapter keyed them by each backend pod's IP: they missed the instance's entry in `SCANNER_CLIENT_LIMITS_FILE`, fell under `default`, and every replica got its own fair-queueing share. The backend now sends the adapter's client key of the registry URL its image scans use, when that URL is configured (`TRIVY_ADAPTER_REGISTRY_URL`, else `AK_GRYPE_REGISTRY_HOST` or `PEER_PUBLIC_ENDPOINT`), with any credentials dropped. Without one nothing is sent and uploads stay keyed by IP as before. Needs scanner adapter 1.7.0 or later for the limits file, older adapters ignore the header.
