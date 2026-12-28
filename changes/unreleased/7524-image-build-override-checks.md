---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [docker]
action_required: true
---
- **The image builder checks every image a Dockerfile override names against `AK_IMAGE_BUILD_BASE_ALLOWLIST`** (#7524, GHSA-r66r-2rg7-w2vq). Only plain `FROM` lines were compared with the allowlist. The images in `COPY --from=` and `RUN --mount=...,from=`, and a `FROM` split over two lines, are now checked too, and BuildKit itself is told to refuse any image that did not pass the check. The images that a raw `RUN --mount=...,from=` line of a structured spec names were not checked either, and now are. This matters only where `AK_IMAGE_BUILD_ALLOW_DOCKERFILE=true` or `AK_IMAGE_BUILD_ALLOW_RUN=true`; both are off by default.

  Upgrade note: with an allowlist configured, add the prefixes of the images your Dockerfiles and raw `RUN` lines copy or mount from. A `# syntax=` line may then name only `docker/dockerfile`, and an `# escape=` line may not change the escape character. The check refuses what it cannot read for certain: non-ASCII characters among the flags of an instruction, more than 4000 lines, a line inside a script that looks like an instruction (`FROM users`), and a stage name used after a `<<` that is not a plain heredoc marker. In a file with Windows line endings no heredoc is seen to end, so a stage name used after one is refused; save the file with Unix line endings. With an allowlist, a Dockerfile override or a structured spec with raw `RUN` lines now needs buildkitd 0.11 or newer. An older one ignores the restriction, so the build fails with an error instead; so does a build whose buildkitd version cannot be read. An image mounted by a raw `RUN` line must be on the allowlist too. An image that only an `ONBUILD` line of a base image names is refused; name it in the Dockerfile as well. Without an allowlist nothing changes. `AK_IMAGE_BUILD_ALLOW_DOCKERFILE=true` also allows `RUN` in those Dockerfiles, as before: `AK_IMAGE_BUILD_ALLOW_RUN` applies to structured specs only.
