---
section: Security
issues: [#7747]
risk: behavior-change
migration: none
affects: [storage, azure]
action_required: true
---
- **Azure storage with a service principal or managed identity refuses an `http://` endpoint** (#7747). With no `AZURE_STORAGE_ACCESS_KEY` set, an `http://` value in `AZURE_STORAGE_ENDPOINT` was used as is, and the Azure access token went over the network unencrypted. Such an endpoint now needs `ALLOW_HTTP_INTEGRATIONS=1`, as it already did with an access key. The managed identity metadata request still uses plain HTTP, because Azure offers nothing else. The startup warning now says that requests to the endpoint will be refused. Azure downloads also no longer send a `Referer` header, which could give a signed URL to another host after a redirect.

  Upgrade: if you use a service principal or managed identity and `AZURE_STORAGE_ENDPOINT` starts with `http://`, change it to `https://` before upgrading, or set `ALLOW_HTTP_INTEGRATIONS=1`. Storage requests fail otherwise.
