---
section: Security
issues: [#7524]
risk: behavior-change
migration: none
affects: [maven, nuget, cargo, debian, rpm, vscode, npm, remote, virtual]
action_required: true
---
- **Curation version constraints on Maven, NuGet, Cargo, Debian, RPM and VS Code repositories follow the ecosystem's version ordering** (#7524, GHSA-483p-hm66-v5qh). Rules now use Maven's `ComparableVersion` ordering (Maven, Gradle), NuGet's (NuGet, Chocolatey, PowerShell), SemVer precedence (Cargo, VS Code, Bower), dpkg's and RPM's, as PyPI, npm and conda rules already did. A pre-release written the way the format expects (`2.0.0-rc.1` on NuGet, Cargo and VS Code, `2.0.0-rc1` on Maven, `2.0.0~rc1` on Debian and RPM) is now below its release, so `< 2.0.0` rules cover it and `>= 2.0.0` rules do not, for block and allow rules alike. RPM rules are evaluated on the package's epoch, version and release instead of its version alone; an RPM constraint without an epoch matches any epoch, unlike rpm, while on Debian it means epoch 0. **Review your version rules before upgrading**: some cover less than before (`>= X` block rules, rules written with a `v` such as `< v2.0`, RPM rules that name an epoch or a release) and some allow rules admit more (`< X`). RPM and Debian packages that are already approved stay available, so block by hand the ones a rule should have covered. `docs/curation-version-constraints.md` lists each case and what to do.
