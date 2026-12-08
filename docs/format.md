# Input format

`mpace scan` reads JSON Lines (one object per line) or, with `--format combined`, NCSA combined access logs as nginx and Apache write them by default. Several files can be given; they are merged and sorted by time.

## JSONL fields

| field | type | used for |
|---|---|---|
| `ts` | ISO 8601 string with a zone (`Z` or `+hh:mm`) | required; naive timestamps are rejected |
| `kind` | `http`, `auth`, `account_create`, `storage`, `cloud`, `egress`, `audit` | default `http` |
| `src` | IP address | client address (for `egress`, the internal host making the call) |
| `principal` | string | user, service principal or API key id |
| `session` | string | session or token id; needed for `MP-DUP-SUBAGENT` |
| `ua` | string | user agent |
| `method` | string | HTTP method |
| `target` | string | `http`: path and query. `storage`: object key. `cloud`: API operation. `egress`: URL path. `audit`: the object changed |
| `status` | integer | HTTP status |
| `outcome` / `ok` | `success`/`failure`, or boolean | outcome; for `http` it defaults to `status < 400` |
| `host` | string | `egress`: destination host |
| `name` | string | `account_create`: the new account name |
| `op` | string | `storage`: `put`/`delete`. `cloud`: `validate`/`whatif`/`dryrun` for dry-runs. `audit`: the action, see `docs/codes.md` |
| `error` | string | `cloud`: error code, e.g. `Client.DryRunOperation` |
| `resource_type` | string | `cloud`: resource type for dry-run counting |
| `body_hash` | string | hash of the request body; compare bodies without storing them |
| `records` | integer | records returned (`http`) or recipients (notification targets) |

Strings longer than 4096 characters and lines longer than 64 KiB are rejected with an input error rather than truncated silently.

## Mapping your logs

Most sources map with a one-line `jq` filter. Two examples, both run on synthetic data:

```sh
# AWS CloudTrail (Records array) to cloud events
jq -c '.Records[] | {ts: .eventTime, kind: "cloud", src: .sourceIPAddress,
  principal: .userIdentity.arn, target: .eventName, error: (.errorCode // ""),
  resource_type: (.eventSource | sub("\\.amazonaws\\.com$"; "")), ua: .userAgent}' trail.json

# A sign-in log with userPrincipalName / ipAddress / status.errorCode
jq -c '.[] | {ts: .createdDateTime, kind: "auth", src: .ipAddress,
  principal: .userPrincipalName, ua: (.userAgent // ""),
  outcome: (if .status.errorCode == 0 then "success" else "failure" end)}' signins.json
```

CloudTrail's `sourceIPAddress` is sometimes a service name (`ec2.amazonaws.com`) rather than an address; drop those records or blank the field first, because `src` must be an IP.
