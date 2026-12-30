---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [maven, quarantine]
action_required: false
---
- **Quarantining one file of a Maven or Gradle version holds the whole version, and a release or rejection covers every file under that hold** (#7524, GHSA-2586-3fc2-jhgv). The `.jar`, `.pom`, `-sources.jar` and other files of a version are separate artifacts, and an administrator's action used to change only the one it named. A hold now covers the other files too. A release lifts that same hold from them: a file held by a scan policy or by another administrator hold stays held, a file whose upload period is not over goes back to it, and a file whose scan found problems while it was held stays held until a release names it. A rejection also rejects the files under the same hold; every other file stays as it is. An administrator who means the whole version holds it first, which is now one step, and then rejects it. For a SNAPSHOT the scope is one build. The response names the other files in `release_files_changed`, `release_files_still_held` and `release_files_unchanged`, and the audit entries of a release and a rejection do too. A hold placed without a reason on such a version gets a number in its default reason. Versions held before the upgrade are not changed: repeat the hold on one file to cover the rest. A file uploaded to the version after the action is not covered by it.
