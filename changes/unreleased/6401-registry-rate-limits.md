---
section: Added
issues: [#6401]
---
- **Native package-format and OCI registry routes now support per-principal and per-client-IP request-rate limits** (#6401). `RATE_LIMIT_REGISTRY_PER_MIN` and `RATE_LIMIT_REGISTRY_PER_IP_PER_MIN` bound high-volume anonymous surfaces without spending the management API budget. Authenticated callers are always charged against the per-principal bucket; the per-client-IP bucket is also applied to authenticated callers only when `RATE_LIMIT_TRUSTED_PROXY_CIDRS` is configured, so a shared ingress or NAT without trusted proxy attribution does not collapse everyone into one IP bucket. Anonymous callers are always charged against the IP bucket. Both limiters honor the shared exemption and trusted-proxy policy, and refuse with `Retry-After` (OCI uses its `TOOMANYREQUESTS` envelope).
