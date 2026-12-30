---
section: Fixed
issues: [#7576]
risk: behavior-change
migration: none
affects: [azure, maven]
action_required: false
---
- **Uploads to Azure storage work when the name holds a space or a non-ASCII character** (#7576). With a storage account key, such an upload was answered with a 500, for example a Maven file named `lib-1.0-a b.jar`, because the request was signed for the name as written and sent with the encoded one. A name that Azure storage cannot take is now answered with a 400 instead of a 500.
