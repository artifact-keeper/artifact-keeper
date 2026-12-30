# Downloading hosted VS Code extensions

For a public Local gallery, use the `Microsoft.VisualStudio.Services.VSIXPackage`
entry in the selected version's `files` array. Its `source` points to the
repository holding the VSIX, including when you search a Virtual gallery.
Match the version's `targetPlatform` to the client platform. A universal
build omits that field.

## Request a specific build

To download version 3.1.4 of `acme.widget-tools` from the Local repository
`extensions-local` for Linux x64, use this request.

```http
GET /vscode/extensions-local/extensions/acme/widget-tools/3.1.4/download?targetPlatform=linux-x64
```

The gallery's `vspackage` endpoint accepts the same query parameter. Both
`vspackage` and the platform-specific `VSIXPackage` asset route return a
relative HTTP 307 redirect. Follow the entire Location, including its query.

| Requested target | Which build is served |
| --- | --- |
| A specific platform | The matching build, or universal if the match is absent |
| `universal` | Only the universal build |
| No parameter | Universal if available, otherwise the only remaining build |

The server returns 404 if no eligible build exists or an untargeted request
would have to choose between multiple platform builds. An unrecognized target
returns 400. A blocked or unreadable matching build retains its error even
when a universal build exists.

A missing or blank platform in stored metadata counts as universal. Universal
gallery links keep their original URL without a query string.

If a stored build names an unrecognized platform, the legacy query and latest
endpoints retain its metadata and omit the respective `assetUri` and
`downloadUrl` fields. An untargeted URL could otherwise return a different VSIX.

Publishing a second platform under the same extension ID and version can
still return 409 because hosted uploads share a version path.
