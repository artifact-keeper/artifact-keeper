---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [alpine, debian, rpm, sbt, conda_native, chef, cocoapods, composer, conan, gitlfs, go, jetbrains, pub, swift, vscode, agentplugins, mcp, pypi, nuget, docker, storage, api]
action_required: false
---
- **More hosted downloads check the stored file against its recorded SHA-256** (#7524, GHSA-m7mj-hr6q-3cpx). The Alpine, Debian, RPM, sbt, Conda, Chef, CocoaPods, Composer, Conan, Git LFS, Go, JetBrains, Pub, Swift, VS Code, agent plugin and MCP bundle downloads, the PyPI `.metadata` route and the repository tree content route now do what Maven, npm, Cargo, PyPI and generic downloads already did. A stored file of up to 4 MiB that differs from its record is answered with `502` and the code `STORED_OBJECT_INTEGRITY`. A larger one is checked while it is sent, and the transfer is cut off before its end. `DOWNLOAD_VERIFY_CHECKSUMS=false` turns the check off, as before. The Swift `Package.swift` route checks the archive before it reads the manifest out of it. A container manifest pulled by tag is checked against the digest the tag records: a hosted repository answers `502`, and a remote repository fetches the manifest again. Ranges for part of a file (except Alpine packages of up to 4 MiB), presigned redirects and files without a recorded SHA-256 are not checked.
