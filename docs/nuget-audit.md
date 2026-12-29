# NuGet audit through a remote repository

Configure a NuGet remote with the upstream V3 index, for example
`https://api.nuget.org/v3/index.json`. Use that remote as an explicit
audit source in the client's NuGet.Config. Replace the host and key below.

```xml
<configuration>
  <auditSources>
    <clear />
    <add key="audit" value="https://registry.example.org/nuget/nuget-proxy/v3/index.json" />
  </auditSources>
</configuration>
```

Keep existing package sources in the configuration. An explicit audit
source lets NuGet report NU1905 if the feed lacks vulnerability information.
Use a NuGet client with auditSources support. To check discovery, request
the service index and follow the VulnerabilityInfo/6.7.0 resource. The
index and its data pages should all point to the mirror. Advisory links
in the findings still point to their original publishers.

The proxy reads the upstream vulnerability index on each discovery of
the pages. It caches pages by URL and upstream update time. Only same-origin
HTTP(S) resources of a remote repository are supported. Hosted and virtual
repositories do not advertise this resource. NuGet evaluates package
versions and applies the project's audit settings. No scanner is needed.

The mirror limits the decoded index to 256 KiB and each page to the
existing large metadata limit. If a feed rotates while a client downloads
pages, the replica that issued the links retains recent mappings for up
to ten minutes within a bounded cache. A different replica or an evicted
entry requires the page to still appear in the current index. Retry
discovery if an old link has expired.

NuGet clients also cache advisory information. Use a fresh
`NUGET_HTTP_CACHE_PATH` when testing a feed change. A missing or invalid
feed must be investigated separately from advisories against dependencies.
