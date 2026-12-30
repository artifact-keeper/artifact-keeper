---
section: Security
issues: [#7452]
risk: behavior-change
migration: none
affects: [incus, quarantine]
action_required: true
---
- **Incus and LXC images now take the upload quarantine hold, and an image file that is already published can no longer be replaced** (#7452, GHSA-vmpq-vgc9-hwh4). With upload quarantine on, a pushed image was downloadable at once. A plain `PUT` to the path of an existing image replaced its bytes under the same artifact, so the new bytes were served under the old image's quarantine release, scan result and signature. Image uploads are now held like every other hosted format, with the hold written together with the artifact. A push to the path of a live image, including one with identical bytes, or of other bytes to the path of a deleted one, is refused with 409, as the generic upload routes already refuse it. The refusal comes before the body is read on a plain `PUT`, and when the session starts on a chunked upload.

  Action required: custom CI scripts that push images with `PUT /incus/{repo}/images/...` and retry, or rebuild under one version string, must publish each build under a new version. An image that really must be replaced can be deleted and then purged from the trash (or left for the trash to expire) to free its path; pushing a deleted image's own bytes restores it. A push that is accepted while an identical push of the same image is still finalizing ends `completed` on the published image. An upload that is refused or fails no longer touches the stored bytes of the published image, and the SimpleStreams index (`images.json`, `index.json`) leaves out images the download would refuse, such as held ones, so `incus image list` no longer shows an image that `incus launch` cannot fetch; a version with any such file is left out whole.
