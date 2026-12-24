---
section: Fixed
issues: [#6972]
risk: behavior-change
migration: none
affects: [maven, npm, cargo, go, rubygems, composer, hex, pub, swift, cocoapods, cran, sbt, conda_native, incus, helm, terraform, chef, puppet, ansible, rpm, alpine, conan, huggingface, vscode, jetbrains]
action_required: false
---
- **Two simultaneous publishes of one version can no longer leave it with the other publish's file** (#6972). Most formats store a published file under a name derived from its path. When two clients published the same version at the same moment, both wrote that file before the database picked a winner, so the recorded version could point at the file of the publish that was refused. A download of it then failed its integrity check or, in a format that does not check the file it serves, returned the wrong file. A hosted publish now locks the file it is about to write before it looks for an existing version, and keeps the lock until the version is recorded. The second publish is refused with the format's usual "already exists" conflict and changes nothing. This covers Alpine, Ansible, Chef, CocoaPods, Composer, Conan, Conda, CRAN, Go, Helm, Hex, Hugging Face, JetBrains, Pacman, Pub, Puppet, RPM, RubyGems, sbt, Swift, Terraform and VS Code; in Conan, where uploading a file again replaces it, the last upload's file and record now match. Two simultaneous publishes of one Composer version, or of one Swift release under two spellings of its name, no longer both succeed.

  The same goes for a version that is deleted while another publish of it is running: either it keeps its file and can be restored from the trash, or the other publish replaces both. In npm, Maven and Incus, whose publishes already took a lock, the refused publish could remove the deleted version's file. A publish and a promotion of the same file now wait for each other in every one of these formats.

  What clients can notice: a publish that finds the same file still being stored by another request after 10 seconds is answered 503 and can be retried. Each of these publishes holds one database connection while its file is stored; together they use at most half of `DATABASE_MAX_CONNECTIONS`, and further ones wait. A version damaged before the upgrade stays damaged: delete it and publish the original file again.
