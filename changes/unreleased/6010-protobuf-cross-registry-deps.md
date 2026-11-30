---
section: Added
issues: [#6010]
---
- **`buf push` to a hosted Protobuf repository now works for modules that depend on another registry, such as `buf.build/bufbuild/protovalidate` or `buf.build/googleapis/googleapis`** (#6010). Such a push was refused with `cannot resolve the dependencies`, and the suggested workaround (a virtual repository) could not help. The server now looks up each dependency held by another registry through a remote protobuf repository whose upstream URL is that registry (for example `https://buf.build`) and that the pusher can read. It composes the commit's b5 from the dependencies' b5 digests, and records the foreign part of the dependency graph with the commit. A consumer's `buf dep update` then gets those commits from `GetGraph`, tagged with their registry, and fetches them from there. Without such a remote repository the push is still refused, and the message now says what to configure.
