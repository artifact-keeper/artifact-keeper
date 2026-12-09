---
section: Fixed
issues: [#6647]
risk: low
migration: none
affects: [nuget, virtual]
action_required: false
---
- **The NuGet V3 registration of a hosted package lists its dependencies, so the Visual Studio package UI no longer shows none** (#6647). The registration carried no `dependencyGroups`. A push now records the `.nuspec` dependency groups (per target framework, or the flat form as one group without a framework, empty framework groups kept), and each registration catalog entry reports them with `targetFramework`, each dependency's `id`, its `range` the way nuget.org writes it (a bare `4.3` is `[4.3.0, )`, a range that does not parse such as `$version$` is reported as any version) and a link to its registration. Virtual repositories report their hosted members' dependencies the same way.

  Trade-off: packages pushed before this release have no recorded dependencies. The first registration read of such a package starts a background task that reads them from the stored `.nupkg` and records them, so that read still shows none and later reads show them. A package whose stored object cannot be read (missing, not matching its sha256, no readable `.nuspec`) is recorded with none. No migration and no re-push is needed.
