---
section: Security
issues: [#7576]
risk: behavior-change
migration: none
affects: [maven, sbt, swift, alpine, pub, rpm, protobuf, chef, puppet, hex, generic, storage, replication, api]
action_required: true
---
- **An upload can no longer replace a published file through another spelling of its path** (#7576, GHSA-wmmv-xw42-q6fm). Maven, sbt, Swift, Alpine and Pub uploads, RPM uploads through `POST /upload` and Buf module pushes compared the path as it was sent, while the storage backend drops empty segments, and on a filesystem `.` segments too. An account that may write to the repository could so overwrite the stored file of a published version. These uploads now answer `400` when the path has an empty, `.` or `..` segment, a slash at the start or end, a backslash, or an escaped slash or dot left after decoding. Chef, Puppet and Hex uploads, whose name and version come from the uploaded metadata, get the same check. sbt still accepts a slash at the start.

  A Maven client whose repository URL makes it send a doubled slash has to correct that URL. The routes that already had the check, among them the generic upload and the artifact presence check, now refuse a slash at the end as well.

  Artifacts already stored under such a path can still be downloaded and deleted. They can no longer be promoted when their storage key has such a segment, and an upgraded peer refuses them in replication; publish them again under the plain path. A file that was already overwritten is not restored by the upgrade.
