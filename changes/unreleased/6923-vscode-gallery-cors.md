---
section: Fixed
issues: [#6923]
---
- **VS Code and Electron desktop clients can browse and install extensions from public VS Code galleries without CORS or missing-asset-URI failures** (#6923). Public `/vscode/{repo}/gallery/*`, `/vscode/{repo}/asset/*`, and `/vscode/{repo}/extensions/{publisher}/{name}/{version}/download` routes now answer `OPTIONS` preflights and `GET`/`HEAD`/`POST` requests with `Access-Control-Allow-Origin: *` (and no `Access-Control-Allow-Credentials`), allowing desktop origins such as `vscode-file://vscode-app` and VS Code/Windsurf/Devin client headers (`x-client-commit`, `x-client-name`, `x-client-version`, `x-machine-id`) without loosening `CORS_ORIGINS` on `/api/*` or publish endpoints. Hosted gallery versions also now emit `assetUri` and `fallbackAssetUri` when `IncludeAssetUri` is requested so VS Code can install hosted extensions directly or through a virtual repository.
