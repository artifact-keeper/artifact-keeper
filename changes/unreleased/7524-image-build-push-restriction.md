---
section: Security
issues: [#7524]
risk: low
migration: none
affects: [api]
action_required: false
---
- **An image build keeps the repository restriction of the token that started it** (#7524, GHSA-9g9h-4hm3-qrq5). Only instances with server-side image builds and `AK_IMAGE_BUILD_ADMIN_ONLY=false` are affected. The credential handed to the builder is now limited to the repositories of the starting token, is revoked when the build ends, whether it succeeds, fails or times out, and expires five minutes after the build timeout instead of after a day if the backend stops or crashes first. A build started with a repository-restricted token can no longer pull a private base image from a repository outside that restriction; add the repository to the token if the build needs it.
