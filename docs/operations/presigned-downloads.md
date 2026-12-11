# Presigned download redirects and the public storage endpoint

With `PRESIGNED_DOWNLOADS_ENABLED=true` and a storage backend that can sign
URLs (S3 with `S3_REDIRECT_DOWNLOADS=true`, GCS, Azure with Shared Key auth,
CloudFront), artifact downloads answer `302` (OCI blob pulls `307`) with a
signed URL on the object store, and the client fetches the bytes from there
instead of through Artifact Keeper.

Through a virtual repository, a Remote member's fresh proxy-cache hit is
redirected too, for Cargo crates and npm tarballs as for the other formats
(#5129). It is redirected only once the entry passes the same checks as a
streamed hit: it is fresh, present in storage, outside its Package Age Policy
hold, and allowed by the origin policy and the stored scan verdict. Otherwise
the download is answered as it would be with redirects off, so a held entry is
still `409`. Index files, packuments and other metadata always stream.

## Turning redirects on

A redirect needs two switches, and with only one of them set every download
streams through Artifact Keeper (#6633):

| Setting | What it does |
| --- | --- |
| `PRESIGNED_DOWNLOADS_ENABLED=true` | Download handlers answer with a redirect when the backend can sign. |
| `S3_REDIRECT_DOWNLOADS=true` (S3), `GCS_REDIRECT_DOWNLOADS=true` with a service account key (GCS), `AZURE_REDIRECT_DOWNLOADS=true` with Shared Key auth (Azure) | The storage backend signs URLs. |
| `PRESIGNED_DOWNLOAD_EXPIRY_SECS` (default `300`) | How long each signed URL is valid, in seconds. S3 and GCS cap it at 7 days. |

`S3_PRESIGN_EXPIRY_SECS` is a deprecated alias for
`PRESIGNED_DOWNLOAD_EXPIRY_SECS`. It is read only when
`PRESIGNED_DOWNLOAD_EXPIRY_SECS` is unset, and the backend logs a warning
asking you to rename it.

At startup the backend logs one line with the result, for example:

```
Presigned download redirects on: s3 downloads redirect to URLs valid for 300s (PRESIGNED_DOWNLOAD_EXPIRY_SECS)
Presigned download redirects off: S3_REDIRECT_DOWNLOADS=true is set, but redirects also need PRESIGNED_DOWNLOADS_ENABLED=true; downloads stream through the backend
```

The second form is a warning. The line describes the primary storage backend
(`STORAGE_BACKEND`).

The signed URL is only useful if the **client** can reach the host in it.

## The problem: an internal storage endpoint

By default the signed URL uses the same address the backend uses for its own
storage calls: `S3_ENDPOINT` or `AZURE_STORAGE_ENDPOINT`. In a cluster that is
often an in-cluster service name such as `http://storage-minio:9000`, which a
`docker pull` or `mvn` running outside the cluster cannot resolve, so every
redirected download fails (#4417).

**Do not enable presigned downloads while the storage endpoint is
unreachable from clients and no public endpoint is configured.** AWS S3
without a custom `S3_ENDPOINT`, GCS (always signed for
`storage.googleapis.com`) and CloudFront already hand out public URLs and need
nothing below.

## S3: `S3_PUBLIC_ENDPOINT`

```bash
S3_ENDPOINT=http://storage-minio:9000          # backend -> object store
S3_PUBLIC_ENDPOINT=https://s3.example.com      # client  -> object store
S3_REDIRECT_DOWNLOADS=true
PRESIGNED_DOWNLOADS_ENABLED=true
```

- Used **only** to build and sign presigned GET URLs. Every request the
  backend makes itself (reads, writes, listing, deletes, copies, the startup
  probe) still goes to `S3_ENDPOINT`.
- SigV4 signs the `Host` header and the request path, so the URL is signed for
  the public host rather than rewritten after signing. Whatever answers at the
  public endpoint (ingress, load balancer, reverse proxy) must forward to the
  object store **with the `Host` header unchanged and the path untouched**.
  For an nginx ingress in front of MinIO that means no `rewrite-target` and
  `proxy_set_header Host $http_host` (the ingress-nginx default).
- The value must be `scheme://host[:port]`: `http` or `https`, no path, no
  query string or fragment, no `user:password@`. A trailing slash is
  accepted. Anything else stops the backend at startup with an error naming
  the variable, rather than producing broken redirects later.
- URLs keep path-style addressing (`https://s3.example.com/<bucket>/<key>`),
  the same as the backend's own requests, unless `S3_VIRTUAL_HOSTED_STYLE` is
  set (below), in which case the endpoint must already include the bucket.
- Works with dedicated signing credentials (`S3_PRESIGN_ACCESS_KEY_ID` /
  `S3_PRESIGN_SECRET_ACCESS_KEY`); without them the normal credential chain
  signs.
- CloudFront, when configured, takes precedence and is unaffected.

## S3: `S3_VIRTUAL_HOSTED_STYLE`

```bash
S3_VIRTUAL_HOSTED_STYLE=true
```

Puts the bucket in the hostname instead of the path, for the backend's own
requests and for presigned URLs alike. On AWS with no `S3_ENDPOINT`, a
redirect then goes to `https://<bucket>.s3.<region>.amazonaws.com/<key>`
instead of `https://s3.<region>.amazonaws.com/<bucket>/<key>`.

Use it when something between clients and S3 can only match on hostname, for
example a TLS-inspecting corporate proxy whose bypass list cannot single out
one bucket on the shared regional host. Bucket names containing dots do not
fit AWS's wildcard certificate under virtual-hosted style, so leave it off for
those. Default: `false`, except on Alibaba Cloud OSS (below).

With a custom `S3_ENDPOINT` the backend uses that host as is, so
`BACKUP_S3_BUCKET` is not honoured: backup requests keep the primary bucket's
endpoint host and land in the primary bucket. Regional OSS endpoints are the
exception, see below.

### Alibaba Cloud OSS

OSS rejects path-style requests with `403 SecondLevelDomainForbidden`, so with
an `*.aliyuncs.com` `S3_ENDPOINT` virtual-hosted style is on unless
`S3_VIRTUAL_HOSTED_STYLE` says otherwise (#6644). `S3_PROVIDER=oss` on its own
does not change addressing, so an OSS-compatible gateway on another hostname
keeps path-style. Point `S3_ENDPOINT` at the regional endpoint from the OSS
console; the backend addresses the bucket's own host from it:

```bash
S3_BUCKET=artifacts
S3_REGION=cn-zhangjiakou
S3_ENDPOINT=https://oss-cn-zhangjiakou-internal.aliyuncs.com
# requests and presigned URLs go to
# https://artifacts.oss-cn-zhangjiakou-internal.aliyuncs.com/<key>
```

The bucket host itself (`https://artifacts.oss-cn-zhangjiakou-internal.aliyuncs.com`)
and a custom domain bound to the bucket are used as is. A regional
`S3_PUBLIC_ENDPOINT` (for example the public `oss-cn-zhangjiakou.aliyuncs.com`
next to an `-internal` `S3_ENDPOINT`) gets the bucket host the same way, and so
does `BACKUP_S3_BUCKET`.

Upgrading a deployment that worked around the old behaviour by setting
`S3_ENDPOINT` to the bucket host: path-style requests stored every object under
a `<bucket>/` key prefix, and virtual-hosted style reads from the bucket root.
Move the objects to the bucket root (for example with `ossutil`), or set
`S3_VIRTUAL_HOSTED_STYLE=false` to keep the old layout. The backend logs a
warning at startup for this configuration until `S3_VIRTUAL_HOSTED_STYLE` is
set either way.

## Azure: `AZURE_STORAGE_PUBLIC_ENDPOINT`

```bash
AZURE_STORAGE_ENDPOINT=http://azurite:10000/myaccount
AZURE_STORAGE_PUBLIC_ENDPOINT=https://blobs.example.com/myaccount
AZURE_REDIRECT_DOWNLOADS=true
PRESIGNED_DOWNLOADS_ENABLED=true
```

The SAS token signs the account, container and blob names, not the host, so
only the base of the redirect URL changes. The value may carry a path
(path-style endpoints such as Azurite put the account name in it); query
strings, fragments and userinfo are rejected at startup. SAS tokens are issued
with `spr=https`, so real Azure Storage requires an `https` public endpoint.

The proxy rule is the **opposite of S3's**: Azure Storage identifies the
storage account from the `Host` header, so a reverse proxy in front of
`<account>.blob.core.windows.net` must rewrite `Host` to the account host.
Alternatively, the public host must be registered as the account's custom
domain. (Azurite and other path-style endpoints take the account from the
path instead.)

## Checking it

With the backend running, send a GET that does not follow the redirect and
look at the `Location` header. Do not use `curl -I`: `HEAD` is never
redirected, so it shows no `Location`.

```bash
curl -s -o /dev/null -D - -u user:token \
  https://ak.example.com/v2/<name>/blobs/<digest> | grep -i '^location'
```

The host must be the public endpoint, and fetching that URL from outside the
cluster must return the object.
