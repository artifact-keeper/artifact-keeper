---
section: Security
issues: [#7576]
risk: behavior-change
migration: none
affects: [azure, maven, sbt]
action_required: false
---
- **Azure storage refuses an object key that would resolve to a different blob** (#7576, GHSA-vf8j-68c3-926x). With `STORAGE_BACKEND=azure` and a managed identity or service principal, a `.` or `..` segment in an upload path was resolved when the blob URL was built, so a writer to one hosted repository could overwrite objects of another. Such a key is now refused before any request is sent, for uploads, copies, downloads and deletes, and so is a key with a backslash or a control character. Azure also decodes percent escapes in a blob URL, so a new object of a hosted repository is refused when its name holds one (a `%` followed by two hexadecimal digits). Objects stored earlier under such a name can still be downloaded and deleted, and cached files of Remote repositories are not affected.

  A `?`, a `#` or a space at the end of a name is now part of the blob name. Before, a `?` or `#` cut the name short. An object stored under a shortened name with a managed identity or service principal is no longer found and has to be uploaded again. All other names keep the blob they had. Deployments that use a storage account key are not believed to have been exposed to the overwrite.
