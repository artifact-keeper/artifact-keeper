# Explain component inclusion in hosted artifacts

Use the authenticated SBOM API to ask which indexed artifacts include a package and how it got there. The lookup covers local and staging repositories except MCP, which requires separate per-version serving decisions. It does not search proxy caches, raw scan findings or stored environments.

```sh
curl -G "$AK_URL/api/v1/sbom/component-paths" \
  -H "Authorization: Bearer $TOKEN" \
  --data-urlencode 'name=@example/lib' --data-urlencode 'version=1.2.3'
```

Names and versions are case-sensitive exact strings. Check the returned package URLs when names overlap across ecosystems. Add `repository_id` to narrow the results. Repository grants and token scope apply before paging. Follow `next_offset` as `offset` until null. Pages hold four evidence rows each. Multiple documents can describe the same artifact. Concurrent changes may shift offsets.

## Supply evidence

A repository administrator with artifact read access and the `write:artifacts` token scope can submit an inventory for an existing artifact. Use the SHA-256 of the bytes that produced the inventory. The server checks that digest against the current revision when writing and reading, and rejects conflicting CycloneDX subject SHA-256 values.

```sh
curl -X POST "$AK_URL/api/v1/sbom/component-paths?artifact_id=$ID&checksum_sha256=$SHA256&source=observed_cyclonedx" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data-binary @inventory.cdx.json
```

Each submission replaces the previous entry for its artifact and source. Hard deletion of the artifact removes its entries. A move to another repository, soft deletion or a digest change hides them. The submitter and import time are recorded. The operator vouches for the contents. Imported claims are separate from scanner decisions, signed SBOMs and enforcement.

| Source | Evidence |
| --- | --- |
| `observed_cyclonedx` | Operator-supplied binary inventory. Use nested `components` for containment and `metadata.component.bom-ref` with `dependencies[].dependsOn` for dependency paths. A component property named `artifact-keeper:layer-digest` or `aquasecurity:trivy:LayerDigest` with value `sha256:<64 hex digits>` records its image layer. |
| `declared_cyclonedx` | Declared component graph. A declaration alone cannot establish that the dependency shipped. |
| `npm_lock` | Resolved `package-lock.json`. Dependency steps preserve runtime, dev, optional and peer relationships. Versions 2 and 3 can record direct dependencies. Version 1 lacks a project root. |
| `stored_sbom` | Read-only fallback from existing stored SBOM components. The SHA-256 of the CycloneDX metadata component or sole SPDX package described by the document must match the current artifact. A null digest means the inventory lacks a unique hashed subject and may describe an earlier revision. |

A path starts at the implicit artifact root. One step means direct inclusion. Each step names the relationship from the previous step and a node local to this evidence document. Top-level inventory entries alone establish no path. Missing edges, partial inventory, encountered cycles and truncation have independent flags. A lookup without matches does not prove absence.

Uploads are bounded to 2 MiB, 10,000 nodes, 32,000 edges and 4 MiB of normalized graph. Unsupported inputs are rejected. Each explanation visits up to 4,096 edges, walks at most 32 steps deep and returns up to 16 matching copies and 16 paths. Check `truncated` even on the last page.
