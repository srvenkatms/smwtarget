# Private read-only evidence portal: steps 6-9

This implements the contracts, API and process/security views of the working-demo
list. **Code and offline fixtures are not live deployment or acceptance.** The
existing plant, HMI, collector, identities, routes and main-workflow federation
are unchanged. Perception is still required for integrated-demo steps 11-13.

| Step | Implemented boundary | Still required for live acceptance |
|---|---|---|
| 6: evidence/asset contract | Versioned utility/source asset IDs, UTC observation/ingestion times, original record references, units, freshness, delivery and coverage | Review actual asset/host relationships before impact correlation; `seed/context.json` alone is not proof of an approved live mapping |
| 7: evidence API | Delegated Entra access token, exact tenant/audience/SPA client, reader role/scope and independent server-side utility assignment; four fixed bounded query families | Approved cloud host, app registration/consent, managed-identity read permissions, private DNS/TLS and actual query validation |
| 8: process view | Read-only tank/pump/sensor/OpenPLC design and collected register values; fresh/timely-only animation; explicit failed/stale/delayed states | Actual authenticated private-cloud display and feed-loss/staleness acceptance |
| 9: activity/security view | Genuine HMI audit and selected owned-VM Monitor records where queries succeed; distinct source coverage and record references | Actual live queries, reader access and denial checks; approved supported native Defender/Perception finding adapters remain unavailable |

## Contract and evidence semantics

`site/target/evidence.py` normalizes records without replacing native source
tables. Each record identifies `utilityId`, `sourceAssetId`, `sourceKind`,
`observedAt`, `ingestedAt`, `eventId`, payload, and its original workspace/table
reference. Observation time determines freshness, not query time. Transport
delays greater than five minutes are marked **delayed**, not proven replay:
the current source schema does not carry a replay marker.

Process measurements are simulated even when real OpenPLC/Modbus reads produced
them. HMI audit is genuine application evidence despite the original pipeline's
`Simulation=true` lab-envelope field. An HMI login/source address is not an
Entra sign-in/MFA verdict or VPN session. An intent/HTTP result is not independent
process readback. Host `Heartbeat`, `Syslog`, and `Event` are not native Defender
findings. A heartbeat is not proof that PLC/HMI services are functioning.

The logical `plc-01`, `hmi-01` and `edge-01` sources follow the existing lab
inventory. Host events retain exact owned ARM resource IDs. Equipment/host
relationships remain `review-required`; this release does not infer a causal
security-to-plant connection or activate an unreviewed context version.

Four source queries return at most 250 records each, for a user-selected
1-60-minute observation window within a one-day ingestion scan. Deduplication
uses source event IDs; host IDs hash selected source fields. This is a bounded
view, not complete historical or forensic coverage. Missing records are labeled
`no-records-in-window`. Errors/partial results/invalid records produce explicit
source errors and HTTP 503, never an empty healthy result.

Native Defender and Perception are explicitly **unavailable** in this API.
Existing native acceptance does not supply a live adapter, a new connector,
export authorization, or a Perception finding. Entra/MFA/VPN feeds and utility
assessments are also explicitly unavailable/not implemented.

## Identity and hosting gates

The portal is a separate cloud application, **not a container on the HMI or
another utility VM**. No host is selected or deployed by this change. Before
deployment, review the hosting SKU/region/cost, private ingress/routing/DNS,
outbound Entra signing-key access, and source permissions. New hosting,
registrations, consent, reader grants and managed-identity permissions require
approval. Do not deploy these files through `finalize` or the HMI update.

Two-stage Microsoft Graph Bicep follows the existing VPN registration pattern:
`infra/entra/evidence-registration.bicep` creates the two owned single-tenant app
registrations; `evidence-permissions.bicep` configures the API v2 access-token
audience, admin-only delegated `Evidence.Read` scope, user-only `Evidence.Reader`
role/approved assignments and exact SPA redirect URI. These files are **not
deployed**. Use the intended tenant and explicit reviewed parameters; capture
actual app IDs from the first stage. Admin consent is a separate gated operation,
not implied by application configuration. No client secret is needed for SPA PKCE.

An approved hosting manifest must also declare the host, private HTTPS ingress,
certificate references, scoped query identity and assignments. Do not silently
use existing deployment/collector identities or broad subscription Reader.
Source image must be digest-pinned after validation. No production host manifest
is supplied until the hosting/access decisions are established.

Required runtime configuration:

| Variable | Meaning |
|---|---|
| `EVIDENCE_API_AUDIENCE` | API application GUID; exact audience of v2 access tokens |
| `EVIDENCE_SPA_CLIENT_ID` | SPA application GUID; required token `azp` |
| `EVIDENCE_WORKSPACE_ID` | Actual workspace customer GUID, not ARM resource ID |
| `EVIDENCE_PORTAL_ORIGIN` | Reviewed `https://...swutgt.internal` origin, no trailing slash |
| `EVIDENCE_READERS` | Server-side JSON map of approved Entra user object GUIDs to `["utility-demo-001"]`; role alone does not grant utility scope |
| `EVIDENCE_TLS_CERT`, `EVIDENCE_TLS_KEY` | Read-only external certificate/key file paths; no keys committed |

Run the existing runtime image with `python -m target.evidence_server`. The
dedicated Gunicorn listener uses TLS on 8443, does not trust forwarded identity
or scheme headers and disables request access logs to avoid logging OAuth codes.
The approved ingress must preserve the exact external Host and validated TLS
scheme, or use an explicitly reviewed adapter; no proxy-trust bypass is provided.
Certificates must be valid/trusted for the private origin. OAuth callback/code
queries must be redacted from any separately configured ingress access logs.

The API validates RS256 signatures against the fixed tenant's Microsoft signing
keys, issuer/audience, expiration/not-before, delegated scope, user role, SPA client
and user-object utility assignment. Missing/invalid authorization stops before
cloud queries. Signing-key availability failure returns an explicit error. The
browser uses authorization-code PKCE, keeps access tokens only in memory, clears
callback parameters, and sign-out clears this view without signing out unrelated
Microsoft sessions. This release supports assigned **users**, not group expansion
or application agents. MFA/Conditional Access for this application needs its own
approved tenant policy and live acceptance; VPN MFA does not prove application MFA.

Only managed identity is used for Monitor queries. The hostname must resolve
exclusively into `10.60.2.0/24`; TLS connects to that validated private address
with the original hostname for certificate verification. No proxy, redirects,
public fallback, CLI credentials, PLC access or arbitrary KQL endpoint exists.
Reader tokens are never forwarded to Azure Monitor.

## Offline preview and checks

```powershell
.\.venv\Scripts\python.exe -m pytest tests\test_evidence.py tests\test_evidence_api.py tests\test_evidence_query.py
node --test tests\evidence-ui.test.cjs
.\.venv\Scripts\python.exe scripts\preview_evidence.py
```

The last command creates `.local/evidence-preview.html`, a self-contained,
disconnected **fixture preview**, with sign-in disabled and no network calls.
It does not read credentials, Azure records or the HMI. Fixture values are not
acceptance evidence. Production files never use fixtures as a failure fallback.

Coding and offline tests need no Target VPN. Human viewing of the deployed
private portal requires VPN/private DNS and an independently assigned application
role. Authorized CI runs can query inside approved private networking without the
operator laptop VPN. Do not change corporate proxy, certificate or DNS settings.
