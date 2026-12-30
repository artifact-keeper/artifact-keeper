---
section: Security
issues: [#7608]
risk: low
migration: none
affects: [pypi, conda_native, nuget, scanning]
action_required: false
---
- **PyPI wheel, conda `.conda` and NuGet package parsing now check the ZIP entry count before reading the archive's directory (GHSA-3c26-mq3c-g9vc)** (#7608). The upload check for a PyPI wheel, the upload check, metadata read and script collection for a `.conda` package, and the NuGet nuspec reader (used when a package is validated or its metadata is read, and by the proxy scan gate) parsed the whole central directory of the ZIP without the entry-count limit the other ingest paths apply, so its size was bounded only by the upload size. They now refuse a package whose directory declares more entries than the limit, before it is parsed. A `.conda` or NuGet package over `MAX_INGEST_ARCHIVE_ENTRIES` (10,000 by default) is refused with `400`; a wheel's limit is 1,000,000 entries, the one its PEP 658 metadata lookup already uses, so large wheels such as `torch` still upload. A wheel over that limit is now refused with `400` instead of being stored without its name and version being checked. The declared count is also read more strictly everywhere it is checked: an extra end-of-directory record inside the archive comment no longer hides the real count. The scan workspace extraction, the archive identity and duplicate-entry checks, and the Terraform provider manifest read now apply their existing entry limits before parsing the directory too. Real packages are far below these limits; nothing changes for them.
