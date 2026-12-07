---
section: Fixed
issues: [#6333]
---
- **Deleting a version in a Gradle repository, by REST or by a lifecycle policy, now drops its stored `maven-metadata.xml`** (#6333). A Gradle repository is served by the Maven handler, which serves the `maven-metadata.xml` a client uploaded in preference to generating one. Both delete paths dropped that document only in `maven` repositories, so in a Gradle repository it kept listing a removed version for good, and Gradle kept resolving a version whose files answered 404. The audit of every format's derived state against the lifecycle sweep (the rest of #6333) found no other place where a single delete keeps state that a sweep leaves behind.
