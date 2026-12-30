---
section: Fixed
issues: [#7562]
risk: none
migration: none
affects: [api]
---
- **`ansible-galaxy collection publish` no longer fails with a checksum mismatch** (#7562). The client sends the collection as base64 text with a `Content-Transfer-Encoding` header, which Artifact Keeper ignored: it hashed the text instead of the file and refused every publish with `400 Collection sha256 mismatch`. A file part sent as base64 is now decoded before it is checked and stored, on the Ansible, Chef, Helm, Pub and PyPI upload routes and the generic multipart upload. Text that is not valid base64 is refused with `400`.
