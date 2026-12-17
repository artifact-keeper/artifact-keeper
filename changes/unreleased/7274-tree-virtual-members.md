---
section: Fixed
issues: [#7274]
---
- **A Virtual repository's Files tab and folder tree show its members' files** (#7274). `GET /api/v1/tree` and `/api/v1/tree/content` read only the repository asked for, and a Virtual holds no rows of its own, so its tree was empty and the package Files tab said "No files found" while the artifact listing and downloads showed the files. Both routes now read the members this caller may read, in priority order, and a path two members hold is listed once and served from the member a download serves, a hosted owner ahead of a Remote's cached copy. A Remote member that scans on proxy is refused as on the download, and a quarantined MCP server.json answers 409 on the tree content as it does on the download. A member the caller may not read adds nothing, and a private member's bytes are not marked cacheable by shared caches through a public Virtual.
