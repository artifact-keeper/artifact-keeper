---
section: Fixed
issues: [#7678]
risk: low
migration: none
affects: [pypi]
action_required: false
---
- **Deleting one file of a package version no longer hides the whole version from the Packages pages** (#7678). The catalog records the checksum of one file per version, and a version counted as present only while that exact file was live. Deleting the wheel or the sdist of a PyPI version, whichever the catalog had recorded, removed the version from the package page and could move "Latest Version" back, although the other file was still installable. A version is now listed while any artifact with the package's name and version is live and not held in quarantine, and versions hidden by this come back without a re-upload. When the recorded file is purged from the trash or by storage garbage collection, the catalog row now moves to another file of the version instead of being removed; a version whose row was already removed that way is not restored. This covers every format whose artifacts carry the package's name and version. Container images are unchanged, and so are Maven, Gradle and SBT, whose artifact rows do not carry the catalog's package name. A Go `.mod` or `.info` file or a Helm `.prov` file alone does not keep a version listed.
