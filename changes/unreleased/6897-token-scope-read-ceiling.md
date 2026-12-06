---
section: Security
issues: [#0000]
---
- **An API token with no artifact read or write scope reads only what an anonymous caller reads** (#0000, GHSA-cq62-w9h8-9q63). Read decisions looked only at the token's owner (role grants, the admin flag, the repository restriction) and never at the token's action scopes, so a token minted for curation sync (`trigger:sync`), promotion (`promote:artifacts`) or repository administration read every `internal` repository, and every `private` repository its owner can read, on the native format routes, the REST API, listings and search. A token's scopes are now its read ceiling: `read:artifacts` reads, and so does `write:artifacts`, because publishing includes reading. Repository configuration (the repository record and list, settings, virtual membership, routing rules, labels, curation and promotion rules, signing configuration) still accepts `read:repositories` or `write:repositories`, and promoting, rejecting and requesting approval still accept `promote:artifacts`.

  Behaviour changes for operators:

  - **Stored tokens that stop reading non-public repositories.** Any token whose scopes include neither `read:artifacts` nor `write:artifacts` (nor a wildcard: `*`, `admin`, or the bare `read` or `write`), for example `trigger:sync`, `promote:artifacts`, `read:repositories`, `write:repositories` or `delete:artifacts` alone, and any token stored with an empty scope list. Such a token now gets the anonymous answer for artifact reads on `internal` and `private` repositories, and a refused write there answers 404 as an unknown key does. Mint a replacement token that adds `read:artifacts` where it needs to read. Public repositories, interactive sessions and download tickets are unchanged.
  - **Minting a token with an empty scope list is refused** with 400.
  - **OCI:** the `/v2` pull path still requires `read:artifacts` itself (#3408), so a `write:artifacts`-only token pushes but does not pull, and its cross-repository blob mount from a non-public source falls back to a normal upload.
