# Unified IQ Read API - developer usage

Read published utility configuration, reviewed context, approved procedures and
bounded plant/security evidence. This operation does not invoke agents, start
workers, write cases, send notifications or control equipment.

## Access

`GET /api/utilities/{utilityId}/iq/read`

Use the existing private HTTPS application origin and delegated Entra access
token with `Evidence.Read`, the `Evidence.Reader` role and a server-side utility
assignment. The original `utility-demo-001` reader remains unchanged. The separate
`utility-sync` reader is admitted only after its own approved initialization and
runtime binding; it never falls back to demo context/evidence. App-only tokens and
configuration-administrator access alone are insufficient.

The deployed application must have the reviewed context reader configured through
`EVIDENCE_MONITORING_CONTEXT_ENABLED` and its private backend prerequisites.
Missing configuration returns 503; there is no seed, draft or public fallback.
Utility-Sync has labelled synthetic process/health only. Requests for audit,
native host/network, Sentinel or Defender coverage report `not-configured`, not
borrowed demo observations or a healthy empty result. Context/model/knowledge
inputs must match the requested utility and published version.

## Make a request

Supply every parameter exactly once. Unknown or repeated parameters are rejected.

| Parameter | Value |
|---|---|
| `configurationVersion` | Explicit published integer, 1-2,147,483,647; no implicit latest version |
| `assetIds` | Comma-separated list of 1-16 unique IDs in that published configuration |
| `sourceFamilies` | Comma-separated unique selections: `process`, `audit`, `health`, `windows`, `linux`, `firewall`, `vpn`, `sentinel`, `defender` |
| `windowStart`, `windowEnd` | Absolute UTC timestamps within the preceding 30 days; start before end, at most 70 minutes apart, end not in the future |

Same-origin browser example. Obtain `accessToken` through the application's
existing Entra sign-in; supply the reviewed `publishedVersion` and
`selectedAssetIds` from your application.

```javascript
const end = new Date();
const query = new URLSearchParams({
  configurationVersion: String(publishedVersion),
  assetIds: selectedAssetIds.join(","),
  sourceFamilies: "process,audit,health",
  windowStart: new Date(end.getTime() - 15 * 60_000).toISOString(),
  windowEnd: end.toISOString(),
});
const response = await fetch(
  `/api/utilities/utility-demo-001/iq/read?${query}`,
  { headers: { Authorization: `Bearer ${accessToken}` }, cache: "no-store" },
);
const body = await response.json();
if (!response.ok) {
  throw Object.assign(new Error(`IQ read failed: HTTP ${response.status}`), {
    status: response.status, body,
  });
}
// Check body.status, body.coverage, body.gaps and body.sourceErrors before use.
```

`URLSearchParams` handles escaping, including UTC offsets. Do not send KQL,
workspace overrides or source URLs. Native sources require separate reviewed
bindings, read grants and approved ARM egress. `defender` means Defender for
Cloud alerts, not tenant-wide Defender XDR/MDE.

## Read the result

The schema-version `"1"` package includes:

| Field | Use |
|---|---|
| `readId`, `retrievedAt`, `request` | Correlate the read and its exact selection/cutoff |
| `configuration`, `context`, `knowledge` | Pinned published configuration, reviewed mappings and available approved procedure content |
| `evidence`, `observations` | Source records with original citations and mapped asset/tag readings |
| `coverage`, `gaps`, `sourceErrors` | Check missing, stale, unavailable and truncated sources |
| `status` | `available` or `partial`; never a health verdict |
| `contentSha256` | Package fingerprint, not a signature or source-authenticity proof |

Treat empty results as no records in that window, **not no activity or no attack**.
Reads return at most 250 records per family; full pages are conservatively
marked truncated. Native Sentinel/Defender records are current snapshots, not
historical point-in-time versions. A selected published version is not proof
that it is active, and utility-wide security records do not establish physical
asset causation. The read does not persist a telemetry copy; responses use
`Cache-Control: no-store`.

## Handle HTTP outcomes

| Status | Action |
|---|---|
| 200 | Inspect coverage and gaps; the package can still be partial |
| 400 | Correct invalid, missing, repeated or unbounded parameters |
| 401 / 403 | Correct authentication, role/scope, origin or utility authorization |
| 404 / 409 | Select configured assets / an available published configuration version |
| 405 | Use GET; write methods are not supported |
| 413 | Narrow the selection; the serialized package exceeds 1,000,000 bytes |
| 503 | Reader/context unavailable or invalid, or a source failed. A source failure can include a partial package in the error body; inspect `sourceErrors` and do not treat it as successful complete coverage |

Trusted application-owned tool hosts can reuse
`UnifiedIQReader.read(utility, configuration_version, asset_ids, families, start, end)`.
The host must authorize the caller and bind scope; this is not a delegated HTTP
authorization bypass or a worker-activation API.

Implementation: [reader](../site/target/iq_read.py),
[HTTP route and authorization](../site/target/evidence_api.py).
Contract tests: [IQ reads](../tests/test_iq_read.py).
