---
section: Fixed
issues: [#7694]
risk: low
migration: none
affects: [rubygems]
action_required: false
---
- **A hosted RubyGems repository lists each gem with its own platform** (#7694). Every gem was listed as `ruby`, so with several platform variants of one version `gem install` could get the gemspec of the wrong one and fail. `specs`, `latest_specs`, `prerelease_specs`, the versions and the dependencies answers now carry the platform stored when the gem was pushed, and `latest_specs` has one entry per gem and platform. A gemspec request must name the platform: `quick/Marshal.4.8/demo-1.0.0.gemspec.rz` answers 404 when `demo` 1.0.0 exists only for other platforms, so a client with an old index has to fetch it again. A gem without a stored platform is still listed as `ruby`.
