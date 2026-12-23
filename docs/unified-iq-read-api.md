# WaterGuard - Unified IQ Read API

*Cybersecurity investigation and response coordination for small water utilities.*

This API combines reviewed utility configuration and context,
approved procedure versions, plant observations, HMI audit, collection health,
and supported host/network evidence in one read-only package. It does not
create resources, invoke an agent, start a schedule, write a case, send a
notification or control equipment.

## Endpoint and authorization

`GET /api/utilities/{utilityId}/iq/read`

The existing private HTTPS origin, same-origin policy, delegated Entra
`Evidence.Read` scope, `Evidence.Reader` role and independent server-side
utility assignment all apply. Only `utility-demo-001` is admitted. Configuration
administrator access alone does not grant evidence access. App-only tokens
remain rejected; no new caller identity, delegated permission or consent is introduced.

The environment factory wires `UnifiedIQReader` when the existing
`EVIDENCE_MONITORING_CONTEXT_ENABLED=true` gate and its publication/private
context prerequisites are satisfied. It reuses the existing private Cosmos,
Blob and Log Analytics readers and bindings. An absent reader returns HTTP 503 rather
than reading seeds or drafts. This gate alone does not start Monitoring.

The same bounded operation is callable through
`target.iq_read.UnifiedIQReader.read` by an application-owned agent tool host.
Monitoring now has a client-side `utility_iq_read` function definition and
bounded host exchange, described below. This does not bypass the HTTP route's
delegated-user authorization or expose that private route to Foundry.
Exposing the endpoint alone does not activate Monitoring.

## Request

Supply each query parameter exactly once. Unknown or repeated parameters,
arbitrary KQL, workspace overrides, source URLs and implicit/latest versions
are rejected.

| Parameter | Contract |
|---|---|
| `configurationVersion` | Explicit published integer version, 1 through 2,147,483,647; no draft substitution |
| `assetIds` | Comma-separated list of 1-16 unique IDs present in that published configuration |
| `sourceFamilies` | Comma-separated unique selections from the source table below; at least one |
| `windowStart`, `windowEnd` | Absolute UTC timestamps; start precedes end, duration is at most 70 minutes, both lie within the preceding 30 days, and end is not in the future |

Example request shape, not a live acceptance result:

```http
GET /api/utilities/utility-demo-001/iq/read?configurationVersion=1&assetIds=tank-01&sourceFamilies=process,audit,health,windows,linux,firewall,vpn&windowStart=2026-12-14T18:00:00Z&windowEnd=2026-12-14T18:15:00Z
Authorization: Bearer <delegated-reader-access-token>
```

Use the required investigation window rather than copying these example
timestamps. URL-encode parameters, particularly the `+` in a `+00:00` offset.
Polling cadence is deliberately not a query parameter: a future scheduler owns
when to call; the read window controls which observations are requested.

## Source families

| Selection | Reader and boundary |
|---|---|
| `process` | Existing simulated PLC register snapshots in `TargetEvidence_CL`, selected utility only |
| `audit` | Existing HMI action/login audit in `TargetEvidence_CL`, not independent equipment readback |
| `health` | Existing HMI audit cursor and edge collection-error records in `TargetEvidence_CL`, not complete host/service health |
| `windows` | Selected Security event IDs in `Event`, exact configured owned Windows VM generation |
| `linux` | Existing selected authentication/security/service records in `Syslog`, exact configured owned Linux VM generations |
| `firewall` | Existing allowed diagnostic categories in `AzureDiagnostics`, owned site firewall only |
| `vpn` | Existing allowed diagnostic categories in `AzureDiagnostics`, owned site/cloud VPN gateways only |
| `sentinel` | Opt-in native Sentinel incident REST API in the admitted workspace, restricted to configured reviewed utility analytic-rule IDs |
| `defender` | Opt-in native **Defender for Cloud** alert REST API in the owned site resource group, requiring an exact owned current-generation VM/network resource association; not tenant-wide Defender XDR/MDE |

Only requested connected families are queried, at most four concurrently.
Each uses the same absolute observation window and a single ingestion cutoff
captured before the read. Late-ingested history can therefore be returned when
its observation lies in the requested window and ingestion precedes the
retrieval cutoff. The existing private historical reader scans at most 30 days,
returns at most 250 records per family and does not follow public fallbacks.
Actual retention, collection coverage and permissions can be narrower.

### Native Sentinel and Defender for Cloud

`EVIDENCE_NATIVE_SECURITY` is an explicit JSON binding containing
`workspaceName` and `analyticRuleIds` (1-16 canonical rule GUIDs). Without this
binding, either native selection remains `not-configured`. It requires the
existing reviewed IQ context gate; it cannot start a worker or notification.
`nativeSecurity` in `infra/evidence-rollout.bicep` declares the binding.

`infra/native-security-read-access.bicep` separately declares the existing
app's read-only grants: `Microsoft.SecurityInsights/incidents/read` at the
owned workspace and `Microsoft.Security/alerts/read` plus
`Microsoft.Security/locations/alerts/read` at the owned site resource group.
It checks the allowed tenant/subscription, app ownership/principal and workspace
GUID. It does not modify the existing conditional Log Analytics grant.
No incident/alert updates, response actions, tenant-wide application consent,
Defender plan changes, connector creation or synthetic native findings occur.

These are HTTPS Azure Resource Manager **control-plane** calls to
`management.azure.com`, not private Log Analytics queries or ordinary database
reads. They use the existing managed identity and normal TLS verification,
fixed owned paths, GET only and no redirect/next-link following. The private
application ingress and existing private data-plane readers are unchanged.

The evidence subnet also needs explicit outbound TCP 443 access to Azure's
`AzureResourceManager` service tag. The separately approved
`infra/evidence-native-security-egress.bicep` adds only that NSG child rule,
from the evidence subnet; it does not replace the NSG or allow general Internet
egress. The subnet's plant-network deny and private-only ingress remain intact.
For full portal reconstruction or NSG reconciliation, explicitly preserve
`nativeSecurityEgressApproved=true` in `infra/evidence-portal.bicep`; its safe
default is false. Read permissions alone do not establish network reachability.
The runtime still fixes the HTTPS host to `management.azure.com`, verifies TLS,
and issues only the two admitted GET collections. The service tag is an
Azure-maintained IP boundary, not a per-URL or per-HTTP-method NSG filter.

Each native read scans at most the first 250 resources in one response page,
with a 2,000,000-byte response limit. A continuation link or full page produces
explicit truncation, including when no scanned resource matches; it never
implies complete history. Sentinel also applies an absolute last-modification
filter server-side. Both adapters revalidate resource IDs, associations,
timestamps, state, source projections and duplicate citations before returning
records. A Sentinel incident must reference only the reviewed utility rule
allowlist; a display title, hostname, or `providerName="Microsoft XDR"` alone
does not establish utility ownership or convert a Sentinel incident into a
Defender finding.

Native APIs return **current snapshots, not historical point-in-time versions**.
The window selects Sentinel `lastModifiedTimeUtc` and Defender
`timeGeneratedUtc`, not the original attack/activity time. Native provenance
contains service, collection, ARM resource ID, native record ID and API version.
Records retain `retrievedAt`; no Log Analytics `ingestedAt`, table or workspace
citation is invented. `latestIngestedAt` remains null for these sources.
Source payloads preserve a bounded projection of native fields and original
identifiers, not every property or an evidence signature. Owner/contact fields
and native `remediationSteps` fields are not projected.

Defender for Cloud can be connected and legitimately return zero owned alerts.
That is not proof of protection, licensing, health or no attack, nor proof that
all Defender for Endpoint/XDR alerts are exported through this API. A direct
tenant-wide XDR connector, associated permissions and broader exports remain
outside this connection.

Every returned source envelope and record is revalidated against the admitted
utility, workspace, family, exact owned source, time bounds, original payload
contract and provenance. Invalid or duplicate citations discard that entire
family with a visible source error; valid other families are retained.
If the same source citation conflicts across families, both implicated
families are discarded rather than arbitrarily trusting whichever arrived first.

## Response contract, schema version 1

| Field | Meaning |
|---|---|
| `tool`, `readId`, `retrievedAt`, `request` | `utility-iq.read`, per-read correlation ID, UTC retrieval cutoff and canonical admitted selection |
| `utilityId`, `workspaceId` | Server-bound utility and workspace, not caller-selected resource access |
| `configuration` | Pinned version/hash, publication time and approval mode, selected assets/limits, freshness threshold and maintenance note; notification recipients are excluded |
| `context` | Reviewed source version/hash and approval reference, effective-from time, selected entities, relationships with both endpoints selected, and valid tag mappings |
| `knowledge`, `knowledgeStatus` | The published configuration's exact approved procedure references and available content/provenance; missing or unapproved documents have no substitute content |
| `evidence` | Requested families keyed to their normalized source records: original Log Analytics observation/ingestion and workspace/table citations, or native snapshot times and ARM citations |
| `observations` | Selected asset/tag/unit/value projections using reviewed mappings, with stable reading IDs and original source citations; pre-context-validity readings are not promoted |
| `coverage` | Per-source status, returned count or null on failure, conservative truncation indicator, latest observation/ingestion and age relative to retrieval and window end |
| `gaps`, `sourceErrors` | Missing mappings, missing/stale records, context validity, truncation, unavailable/unapproved procedures, unavailable/unauthorized sources and unconnected adapters |
| `status` | `available` or `partial`, never a healthy/no-concern/incident assessment |
| `association`, `limitations` | Explicit scope and interpretation limits |
| `contentSha256` | SHA-256 of compact, sorted-key, ASCII-escaped JSON excluding this field; a package fingerprint, not a signature or source-authenticity proof |

Configuration and context hashes identify their full approved sources, not a
new approval for their selected-asset projections. Explicit configuration
selection does not prove that the version is currently active or was effective
during the historical window.
Both configuration and context retain `activeVersionVerified=false`.

Asset selection limits governed context and mapped readings. Raw process
snapshots retain their original payload for citation; audit/health/security
records are utility-wide contextual evidence. These records are **not claimed
to be physically mapped to each selected asset**, and no causal cyber link is
inferred. Procedure documents are utility-scoped approved knowledge, not an
incident-specific action authorization.

`records-returned` never means complete history. Empty queries are
`no-records-in-window`, not proof of no activity. A full 250-record family is
conservatively marked truncated even if a source omits that warning. Process
staleness at the requested window end is distinct from source freshness at
retrieval; older historical observations are not presented as current state.
The response never claims verified complete history or native Defender/Entra
identity/MFA correlation.

## HTTP outcomes and failure handling

| Status | Meaning |
|---|---|
| 200 | Package returned; inspect `status`, `gaps` and `coverage`. Empty, stale or truncated sources can still make it partial. |
| 400 | Invalid or unbounded selection; malformed requests do not read backends |
| 401 / 403 | Failed existing identity/role/scope or origin/utility authorization |
| 404 | An asset is absent from the selected published configuration |
| 405 | Write methods are not admitted |
| 409 | Requested published configuration version is unavailable; no draft/latest fallback |
| 413 | Package exceeds 1,000,000 serialized JSON bytes; narrow the window/assets/sources, rather than silently dropping content |
| 503 | Reader, reviewed context or source unavailable/invalid. Source-level failures return the partial package with `sourceErrors`; context-binding failures return an error without querying telemetry. |

Responses have `Cache-Control: no-store`. No read packet or telemetry copy is
persisted to Cosmos by this operation. Existing asset, monitoring-context,
security and case-draft routes retain their contracts. This increment does not
alter the Monitoring decision contract, historical workflow, notification
trigger or case-history retrieval.

Focused offline coverage is in `tests/test_iq_read.py`, with existing
monitoring-context, authorization and evidence-reader regression tests.

## Monitoring agent read connection

The application factory passes the **same `UnifiedIQReader` instance** used by
the HTTP route into the pinned Monitoring assessor. The declarative
`config/monitoring-agent.json` registers exactly one client-side function:
`utility_iq_read`. The application, not Foundry or source text, executes it
through `MonitoringIQTool`. There is no new public endpoint, remote arbitrary
URL tool, application-only HTTP access token, reader role or backend grant.
Responses requests use the pinned agent's declared tool; Foundry rejects a
per-request `tools` override alongside `agent_reference`.

For an admitted scheduled plant evaluation, the host requires an IQ function
read before accepting the model's final assessment. Function arguments admit
only `sourceFamilies`, `windowStart` and `windowEnd`. Utility, published version
and all configured assets are server-bound; the absolute UTC subwindow must lie
inside that evaluation's existing trend window. All nine IQ source families
are selectable, including native Sentinel and Defender for Cloud. Returned
configuration/context hashes and the package fingerprint must match the
authorized binding. Missing sources retain their explicit errors and gaps.

The exchange allows at most **two sequential IQ reads and three Foundry
requests**, never parallel or arbitrary tools. Each tool output is at most
64,000 UTF-8 bytes; the accumulated request is at most 128,000 bytes. Existing
32,000-byte initial-input and 64,000-byte model-response limits remain.
An oversized read, duplicate call ID, unknown function, invalid arguments,
source-binding mismatch or exhausted budget fails explicitly without silent
truncation, substituted data or notification. A caller must request a smaller
source/time selection rather than assume complete coverage. Responses use
`store=false` and replay only the bounded local exchange; no conversation
resource or stored-response lookup is created. One reserved scheduled
assessment can now make up to three model requests, not necessarily one.

This connection **does not redesign the Monitoring decision contract**.
The existing reviewed/fresh plant-input and maintenance gates still run before
model invocation; a parked or missing plant feed does not start model calls.
Ordinary assessment outcomes still cite only their initially admitted process
observation IDs. IQ security records provide contextual evidence, not newly
authorized security-only concern IDs, verified physical asset mappings or
causal cyber findings. A partial IQ read cannot support `no-concern`.
The separate HMI failed-login interpretation explicitly disables tools and
retains its existing notification/historical workflow. Broader unified
security-driven concern admission, the agreed post-validation notification
trigger and historical handoff remain separate changes.

An immutable agent-version reconciliation and app rollout are required to
install this connection. The wiring does not publish a policy, select an active
configuration, enable the scheduler, send email, create a case or start a VM.
Offline connection coverage is in `tests/test_monitoring_foundry.py`; the actual
disconnected image check also requires the shared IQ-reader instance.

### Scheduled worker configuration and bounded late arrivals

The implementation now persists an evidence ledger alongside each configuration
version's scheduler checkpoint. This code shipped in revision 36 on December 16,
2026, but **remains disabled** by the preserved runtime settings. Editing the
example file does not deploy or activate it. Revision 35 below predates it;
see the [revision 36 rollout](evidence-portal.md#setup-simulation) for the
image/source pins and limited acceptance.

Use [`config/monitoring-worker.example.json`](../config/monitoring-worker.example.json)
as the `monitoringRuntime` object in the existing reviewed
`infra/evidence-rollout.bicep` parameters. Its initial state is paused and does
not select a published configuration. Preserve all unrelated rollout parameters,
including native source bindings. The app serializes this object as
`EVIDENCE_MONITORING_RUNTIME`; no interactive HTTP query starts the worker.

| Setting | Meaning |
|---|---|
| `enabled` | Deployment-level start/stop switch. `true` requires a positive, explicitly selected published `configurationVersion` and pinned `agentVersion`; it also requests one always-on app replica. `false` prevents ticks and email delivery. |
| `configurationVersion` | Exact published utility policy, not the latest draft. Its own `monitoring.enabled` must also be `true`; disabling a draft does not stop an already selected published policy. |
| `pollSeconds` | Worker wake-up interval, 5-60 seconds; default 15. It does not replace the published `monitoring.intervalSeconds` assessment cadence. |
| Published `monitoring.trendMinutes` | Independent observed-time lookback, 1-60 minutes. Every admitted evaluation rereads this full window, including late arrivals; this is also the late-arrival recovery bound. |
| `notificationsEnabled` | Separate email opt-in, default `false`. A running worker can assess without sending. `true` requires `enabled=true` and the existing approved recipient/notification prerequisites; it can also deliver retained eligible outbox entries. Previously configured runtimes without this new flag remain email-paused on upgrade. |

To start assessments, explicitly select a reviewed, enabled published policy,
set `enabled=true`, keep `notificationsEnabled=false` unless email is separately
intended, and deploy the reviewed configuration with the new runtime image.
To stop, deploy `enabled=false` and `notificationsEnabled=false`; keep the
selected version to retain concern visibility. Pause takes effect as the
replacement revision takes over and old workers shut down, not when the file
is saved. An in-flight assessment may finish; once shutdown is signaled, it
does not start its subsequent email delivery. A send
already submitted cannot be recalled. No state or evidence is deleted by pause.
Restart is a new configured application instance using the same durable state,
not an HTTP control route. The Signals response's `worker` object reports the
configured flags, version, wake-up interval and local thread state.

At each due slot, existing scope, completeness, quality, review, maintenance and
freshness gates still apply. The ledger keys measurements by original
workspace/table/record/asset/tag identity and stores only hashes and observation
times, not measurement payloads. It is utility- and published-version-scoped.
Repeat ingestion timestamps do not create new evidence; a changed payload for
an already processed identity fails explicitly rather than replacing it.

An unchanged complete, fresh snapshot returns `no-new-evidence` without another
model call, case update or assessment-budget reservation. This is a scheduler
status, **not a fourth agent decision or a new healthy-state verdict**. Existing
observations remain context when new evidence changes an assessment; changing
window membership or reviewed context/procedures can also require reassessment.
A previously unseen record is reconsidered even when its observation time is
older than the prior successful read cutoff. Tasks record new/reused/late
measurement counts. Result, ledger progress, concern and outbox changes commit
in the same conditional transaction. Failed, partial-process and insufficient-evidence
assessments do not acknowledge new evidence.

Ledger entries age out only after their observation time leaves the monotonically
advancing lookback. The 4,096-entry utility-wide ledger and existing document,
task-history and daily assessment limits fail visibly at capacity; they do not
silently drop unprocessed evidence. Existing published versions without a ledger
start one on their next accepted assessment. Version changes reassess under the
new policy, without borrowing another version's acknowledgement.

These are **bounded rolling-window semantics**, not unlimited historical
backfill. Records arriving after their observed time leaves the window are
outside coverage. A pause/outage longer than the lookback records a persistent
`catch-up-gap`; subsequent fresh reads do not erase it or pretend queued slots
reconstruct past telemetry. The first activation makes no claim about earlier
history. Use a lookback larger than cadence plus expected ingestion delay and
outages; the existing 250-record/512-observation caps can still make busy
windows partial. No completeness watermark is inferred from absence of records.

Leases and conditional commits prevent duplicate durable effects. A process
crash or expired lease can still repeat an external model invocation; exactly-once
model execution is not promised. Unknown email outcomes remain held under the
existing delivery protocol. Deduplication currently covers the admitted process
assessment snapshot, **not independent Sentinel/Defender-driven scheduling**.
The combined security decision/citation redesign remains separate.

### Deployed Monitoring connection: revision 35

The Monitoring connection reached ready revision `ca-swutgt-evidence--0000035`, running source
`aab34be1778d562849dd3c80f8f3ba470feee6dc` from the successful
[exact-source image workflow](https://github.com/srvenkatms/smwtarget/actions/runs/49493126728).
Its immutable image is:

```text
acrtgtyrdoxikwabeak.azurecr.io/target-runtime@sha256:2fe8a5b1d9325062cbd8b1db9ee90debaab9aedf8f44227160fe97635f78d438
```

`monitoring-agent-update.bicep` reconciled the existing `target-monitoring`
prompt agent to immutable **version 4**, with definition SHA-256
`cfcd147647e7db4d87d8e6da7ec5e17574c10ceaf26af2d7a2db728441295614`.
The finite reconciler terminated successfully without modifying Foundry
accounts, models or role assignments. The app rollout changed only its image
and that pinned Monitoring version. The intermediate revision 34 exposed
Foundry's rejection of per-request tool overrides; revision 35 contains the
live-verified protocol correction and does not repeat the definition mutation.

A bounded connection probe inside the **unmodified installed runtime** used
the app's managed identity and actual pinned Foundry agent: the agent requested
one `utility_iq_read` call, the host executed the real reader, and a second
Foundry request consumed its output and returned `insufficient-evidence`.
All five inspected installed module hashes matched the runtime commit, and
the assessor shared the HTTP route's exact IQ-reader instance.

The read selected published configuration version 2, its five configured assets,
and `process`, `sentinel` and `defender` over
`2026-12-15T08:09:27.481660Z` through `2026-12-15T08:09:32.481660Z`.
It returned a 15,016-byte partial package with reviewed context and no source
errors. All three sources had zero records in that particular five-second
window. The parked plant was not represented as healthy, and the absence of
new Sentinel records does not remove the earlier retained incident.
This proves the real function exchange, **not a fresh operational assessment
or scheduled end-to-end concern/historical/notification acceptance**.

Configuration and workflow document fingerprints stayed unchanged. Private
HTTP access without a token remained 401; no signed-in human HTTP acceptance
is claimed. Monitoring and historical workers and notifications remain off,
the runtime configuration selection remains paused, and all six site VM
instances remain deallocated. Existing native read grants, ARM egress, other
NSG rules, private ingress, identities, resources, scaling and probes were
preserved. The probe did not create a case, send email or alter a policy.

The subsequent [revision 36 image-only rollout](evidence-portal.md#setup-simulation)
preserved Monitoring version 4 and its existing settings. It added the browser
simulation and included the inactive scheduled-worker code; it did not repeat
the Foundry connection probe or activate live assessments or notifications.

## Earlier deployment checkpoint: revision 32

The app-only Bicep rollout reached ready revision
`ca-swutgt-evidence--0000032` in the existing private
`ca-swutgt-evidence` app. Runtime source is commit
`968723e063e8bb2877aea1b5e01fc6f6c7aebb24`; its
[exact-source image workflow](https://github.com/srvenkatms/smwtarget/actions/runs/49445549411)
completed successfully. The immutable deployed image is:

```text
acrtgtyrdoxikwabeak.azurecr.io/target-runtime@sha256:40699501aa61f140a23341b6f742b4c24db3feb571680b185efb259e27e754fb
```

Installed module bytes matched that commit, and the deployed route and reader
were registered. A native-managed-identity read using published configuration
version 2 and a 30-second retained-data window returned a 150,792-byte package:
2 process records, 2 health records, 59 Linux records, 74 firewall records and
6 reviewed mapped readings. It correctly reported a partial package because
audit, VPN and Windows had no records in that particular window; no connected
source failed. A separate native-adapter selection explicitly reported Sentinel
and Defender as `not-configured`. These are historical observations, not current
plant-health or complete-source-coverage acceptance.

Configuration and workflow document fingerprints were unchanged across the
reads. Private HTTP access without a token returned 401; a signed-in human
delegated HTTP read was not executed in this rollout. Existing app bindings,
identities, private ingress, resources, scaling and probes were preserved.
Monitoring, assessment workers and notifications remain disabled, and all six
existing site VM instances remain deallocated. Agent tool registration,
Monitoring scheduling and concern/historical handoffs are not activated by
this deployment.

The native adapter source and opt-in permissions described above extend this
checkpoint; revision 32 itself did not have these adapters connected.

## Native security deployment checkpoint: revision 33

The existing private app reached ready revision
`ca-swutgt-evidence--0000033` with runtime source
`be2f729d566e441b7f7f0ba4859fd20c1dbc0110` and its successful
[exact-source image workflow](https://github.com/srvenkatms/smwtarget/actions/runs/49452281699).
The immutable deployed image is:

```text
acrtgtyrdoxikwabeak.azurecr.io/target-runtime@sha256:eb7551e355e510c775cb252a409b1c7a088000bf59c24aafd6f58ea6fda6a939
```

The two source-specific custom roles were deployed through
`native-security-read-access.bicep`: Sentinel incident reads at the owned
workspace and Defender for Cloud alert reads at `rg-swutgt-u001-site`.
The existing conditional Log Analytics grant was not replaced or broadened.
These ARM grants are workspace/resource-group scoped; the IQ adapter separately
restricts returned incidents to the four reviewed utility rules and Defender
associations to the configured owned resources.

Initial deployed native reads exposed the existing NSG's outbound ARM denial.
The network-only correction is commit
`46eff89753110df96e6e685af64f01d68fa31b85`, validated by its successful
[exact-source workflow](https://github.com/srvenkatms/smwtarget/actions/runs/49454101169).
`evidence-native-security-egress.bicep` then added only
`native-security-arm-https`, outbound TCP 443 from `10.60.5.0/27` to
`AzureResourceManager`. Readback confirmed all prior NSG policy fields unchanged
(Azure refreshed their ETags), with no app revision or setting change.

Actual read-only verification inside the ready replica used its managed
identity, confirmed the four installed module hashes against the runtime
commit, and returned the genuine Sentinel incident
`e07f9720-02fe-4986-a47f-b8b17319f0a3`. Its native snapshot was last modified
at `2026-12-11T23:27:10.1333333Z`; this is not the attack's original activity
time. The Defender for Cloud endpoint succeeded and scanned zero native alerts,
with no unauthorized/unavailable source errors. No Defender finding was
fabricated or inferred from the Sentinel provider label or host logs.

A combined nine-family IQ read using published configuration version 2 and
the 30-second window `2026-12-11T23:26:50.133333Z` through
`2026-12-11T23:27:20.133333Z` returned one Sentinel incident, 3 process,
3 collection-health, 79 Linux and 130 firewall records. Audit, Defender, VPN
and Windows had no records in that window. All nine sources were connected
without source errors; the package correctly remained partial rather than
claiming complete coverage or current plant health. A separate retained-process
window again returned six reviewed mapped readings.

Configuration and workflow document fingerprints were unchanged across these
reads. Private HTTP access without a token returned 401; a signed-in human
delegated HTTP read was not executed. Private ingress, existing app identities,
other environment settings, resources, scaling and probes were preserved.
All six existing site VM instances remain deallocated. Monitoring, assessment
workers and notifications remain disabled. No paid plan, connector,
tenant-wide Defender XDR/MDE consent, Perception invocation, agent tool
registration or automated response was activated.
