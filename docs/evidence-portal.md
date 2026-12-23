# WaterGuard - Private evidence portal and source-only IQ/case layers

*Cybersecurity investigation and response coordination for small water utilities.*

This implements the contracts, API and process/security views of the working-demo
list. **Code and offline fixtures are not live deployment or acceptance.** The
existing plant, HMI, collector, identities, routes and main-workflow federation
are unchanged. Perception setup and its dependent demonstration are currently
parked; non-Perception source work continues without substituting fixtures for
genuine findings. No restart or new deployment is implied.

**Model design:** the
[accelerator design](solution-accelerator-overview.md#model-and-decision-design)
uses `Microsoft-Decision-1.1 / 1` for Monitoring through the Microsoft decision
API and `gpt-6-luna / 2026-09-22` for the other roles through Responses.
This is a documentation target;
the existing runtime, model deployment, agent pins and dated acceptance records
have not been migrated or revalidated for either target model.

| Step | Implemented boundary | Still required for live acceptance |
|---|---|---|
| 6: evidence/asset contract | Versioned utility/source asset IDs, UTC observation/ingestion times, original record references, units, freshness, delivery and coverage | Review actual asset/host relationships before impact correlation; `seed/context.json` alone is not proof of an approved live mapping |
| 7: evidence API | Delegated Entra access token, exact tenant/audience/SPA client, reader role/scope and independent server-side utility assignment; four fixed bounded query families | Approved cloud host, app registration/consent, managed-identity read permissions, private DNS/TLS and actual query validation |
| 8: process view | Read-only tank/pump/sensor/OpenPLC design and collected register values; fresh/timely-only animation; explicit failed/stale/delayed states | Actual authenticated private-cloud display and feed-loss/staleness acceptance |
| 9: activity/security view | Genuine HMI audit and selected owned-VM Monitor records where queries succeed; distinct source coverage and record references | Actual live queries, reader access and denial checks; approved supported native Defender/Perception finding adapters remain unavailable |

## Unified IQ read API

### Monitoring security, plant anomalies and possible links

**Source-only update:** these instructions and application changes have not
been deployed or published as a new Foundry agent version. Test execution and
live acceptance are deferred; the existing runtime pin is unchanged.
Any future rollout must publish the revised prompt/tool definition and select
its immutable agent version together with the corresponding application build.

The persistent system instructions are in `config/monitoring-agent.json`.
Monitoring assesses plant anomalies independently of security alerts. A verified
Sentinel concern must also lead to a scoped plant-data check, including the
separately admitted incident window when the read-only IQ tool is available.
Merely retaining the alert or inspecting only today's normal readings is not a
completed incident-impact comparison.

| Supplied evidence | Required interpretation |
|---|---|
| Plant anomaly, no admitted security finding | Preserve the operational concern; absence of a security alert does not establish a non-cyber cause. |
| Security finding, covered normal current plant readings | Retain the security concern; current operational impact is not demonstrated, but earlier impact is not ruled out. |
| Security finding and plant anomaly | Compare reviewed source-to-asset mappings, equipment paths, activity times and anomaly onset/trend. Consider evidence-supported alternative explanations. |
| Security finding, missing/stale/partial plant readings | Retain the finding, inspect admitted sources when possible, and report unknown impact and linkage gaps rather than a healthy verdict. |
| Covered normal readings, no admitted security finding | A no-concern result is limited to the monitored plant measurements/window, not a security clearance or drinking-water safety guarantee. |
| Incomplete evidence without a trustworthy observed anomaly | Insufficient evidence; missing coverage alone is not an operational incident. |

For a security/anomaly comparison, the model's plain-English `summary` must
distinguish **possible link**, **no supported link**, or **insufficient evidence
to assess the link**, with the supporting observations and limitations.
A possible link needs independently reviewed asset/path association and
relevant timing, not just concurrent events. No supported link does not prove
the events are unrelated. An independently observed plant anomaly remains a
concern even if its equipment/timing does not match the security finding.
Maintenance and operator activity are alternative explanations only when
supported; an unverified free-text note neither proves a cause nor suppresses
assessment. Cyber causation remains unestablished. The existing deeper Historical
Plant Assessment is a separate workflow, not something Monitoring claims to have
completed.

The four-field model output remains `outcome`, `severity`, `summary` and
`evidenceIds`. For ordinary evaluations, outcome/severity and row-index
citations still refer only to the **current admitted plant observations**.
Historical IQ readings and native incident identifiers cannot masquerade as
current plant citations. The application stores a separate `decision` on the
Sentinel task and `lastEvaluation`, and exposes retained verified findings as
`securityFindings` in the Signals API. That decision independently records
`security`, `operational`, `operationalScope`, aggregate `outcome`, the immutable
`securityFinding` reference and, when available, the model's
`assessmentSummary`. A retained native concern keeps the aggregate outcome at
potential-concern even when the plant result is no-concern or
insufficient-evidence, or inference is capped/fails. This is application-owned
status separation, not a new independent security investigation or a
machine-verified causal verdict. No duplicate native case or notification is
created just to retain that status.

The regular packet/receipt/configuration/context checks still apply before
native context is used. IQ reads remain limited to two calls, 64,000 bytes per
output, a 128,000-byte transcript and the existing utility/configuration/asset
binding. The first read uses the exact current evaluation bounds. The tool may
also read the explicitly supplied, immutable-packet-bound `incidentWindow`;
an arbitrary historical window, outward rounding or bridging the two windows
is rejected. If an incident window is supplied, final acceptance requires a
process read covering it, even when current plant observations are missing.
Returned gaps remain gaps; a completed read does not prove complete coverage.
Unavailable tools, unreviewed context or missing mappings must be reported as
limitations. Oversized evidence fails explicitly, without increasing the
budgets or truncating source evidence.

For non-Sentinel evaluations, complete coverage is still required for a normal
assessment, except that a fresh, good-quality, unambiguous observation outside a
published limit may support a **cited** operational concern despite unrelated
missing measurements/procedures. All gaps are retained. Stale, conflicting,
bad-quality or unreviewed observations cannot gain admission this way, and
no-concern is rejected when a fresh admitted out-of-limit observation exists.
The separate HMI failed-login security-signal path retains its existing no-IQ,
security-only contract. None of these changes grants control, notification or
case-resolution authority to the model.

### On-demand Sentinel runtime

`scripts/sentinel_lifecycle.py` implements a separate optional lifecycle. It
does not recreate the site or modify the existing portal's ingress, paused
workers, agent pins or model budgets.

The retained foundation declares two managed identities, a non-expiring dispatch
queue, dedicated private notification/IQ/package Blob containers, native Sentinel
read permissions, reviewed-context/procedure reads and an append-only IQ case
index writer. Notification and worker output containers have separate writers.
Only the exact HMI analytic rule can trigger the automation/playbook.

`up` deploys a Consumption Logic App, a private manual Container Apps delivery
job and a private, ingress-free IQ worker in `rg-swutgt-sentinel-runtime`.
There is no WS1 plan, Functions/Files host storage, shared key or public worker
endpoint. `prepare` reads the published `AzureSentinel` and regional
`AzureConnectors.WestUS3` service-tag address ranges (both IP families) for the
playbook trigger allowlist. Refresh preparation when published addresses change;
this is not a cross-region failover design. The Azure-generated native callback
authorization remains required; CIDRs alone do not authenticate a caller.
Signed run-content downloads are denied and sensitive trigger/action data is
secured. The reviewed worker/dispatcher image must be immutable and verified;
a successful infrastructure deployment is not E2E acceptance.

The playbook uses managed identity to start only the owned delivery job through
ARM, with no automatic POST/job retry, and waits for its native execution to
succeed. Its exact custom role permits job read/start/execution-read, not job
write, stop, secrets-list or wildcard actions. Job-start permission permits
command/image overrides, so the job deliberately has only the separate delivery
and registry-pull identities: **never attach the IQ worker identity to it**.
The delivery job first reads the actual allowed native incident, then attempts
private queue dispatch and initial notification independently; failure or
uncertainty in either branch fails the job rather than fabricating success.
A conditional Blob reservation precedes the one email POST; failed/unknown
sends are recorded and held rather than automatically resent. Durable delivery
records include the actual job execution and playbook run IDs. Queue delivery is
at least once. Native incident/version, immutable packet paths and an append-only
Cosmos case index make redelivery idempotent without repeating inference or
email. A bounded after-window/ingestion delay prevents claiming future plant
history was already available. Invalid or repeatedly failing work is retained
in quarantine, not reported successful.

The IQ packet retains native incident/alert/entity IDs and timestamps, original
plant/audit/health citations, published configuration/context and coverage gaps.
It is **not** an AI assessment, independently reviewed native cyber report,
confirmed compromise, plant-impact verdict or permission to operate equipment.
The existing reviewed-report impact workflow remains separately gated.

#### Proactive Sentinel-to-Monitoring handoff

The intake worker still has no model or notification authority. After verifying
the immutable packet, its receipt and Cosmos case index, it writes
`sentinel-iq/monitoring-outbox/<incident>/<packet-key>.json`, sends that reference
to the non-expiring private `sentinel-monitoring` queue, then acknowledges the
original dispatch. A send failure holds the original intake acknowledgement;
unknown sends can repeat because downstream admission is duplicate-safe. The
outbox remains evidence of the handoff intent, not proof of queue acceptance
or an AI assessment. Repeated intake failures retain the existing quarantine
and operator-recovery behavior.

The same regular Monitoring runtime can consume this queue using its own managed
identity. IaC grants the intake identity sender-only access to the new queue,
and grants the existing evidence/Monitoring identity queue-processor access and
read-only access to `sentinel-iq`. The dispatcher gets neither permission;
the intake identity does not receive model permissions or Monitoring-state
write authority. Run a fresh `prepare` before updating the retained foundation:
the reader principal is independently checked against the existing owned app.

```mermaid
flowchart LR
  S[Native Sentinel incident] --> I[Save packet, receipt and IQ index]
  I --> Q[Durable outbox and private event queue]
  Q --> G{Runtime and published policy enabled?}
  G -->|No| H[Retain queued work]
  G -->|Yes| T[Deduplicated priority Monitoring task]
  T --> V[Verify exact packet and reviewed bindings]
  V --> D[Retain verified security concern independently]
  D --> E{Reviewed context and current evaluation?}
  E -->|No| U[Record unknown operational impact]
  E -->|Yes| P[Read admitted current and incident plant windows]
  P --> M[Assess plant concerns and preliminary link with explicit gaps]
  M --> R[Existing case, notification and human-review controls]
```

Configure the existing `monitoringRuntime` IaC object (serialized as
`EVIDENCE_MONITORING_RUNTIME`) with `sentinelStorageAccount` set to
`"sttgtyrdoxikwabeak"` and a selected, published `configurationVersion` matching
intake. Retain the exact endpoint, immutable agent pin and approved recipient.
The existing runtime `enabled` switch and published `monitoring.enabled`
policy must both be true to consume tasks. With `scheduledEnabled: false`,
only event tasks execute; existing periodic backlog stays pending. Omitting
that optional flag preserves the normal scheduler. No reader HTTP request,
queue arrival, source deployment or foundation grant turns Monitoring on.
An existing pause is not implicitly lifted by source, image or foundation
updates. The `monitoring` lifecycle operation wires the queue while paused by
default; the additional `--enable-monitoring` flag explicitly selects
event-only activation and keeps ordinary periodic work disabled.
The existing manual follow-up configuration can coexist with an event-enabled
runtime, but its operations still require all automatic workers paused; enabling
event processing does not weaken that operation-time gate.

Admission uses the native incident ID and immutable packet hash, persists in
the existing Cosmos workflow using CAS, then acknowledges the event queue.
Retries/restarts cannot create a second task for the same pair; all replicas
share the existing lease and daily reservation ledger. Event tasks have
priority and bypass only periodic admission and the process-only unchanged
snapshot optimization. They do not advance the periodic evidence checkpoint.
They retain the existing three-attempt/24-hour task limits, history/backlog
capacity and model-call budget. A model call with an unknown outcome may be
retried within those limits; this is not an exactly-once inference guarantee.
Malformed or wrongly scoped event messages remain unacknowledged for inspection.

Before any assessment, the consumer reads the exact packet and receipt, verifies
the packet and nested IQ hashes, owned workspace/incident, published version/hash
and independently reviewed context binding. It never substitutes a newer native
incident or an ordinary evaluation when that verification fails. Native findings
and the saved intake coverage/context projection are always present in the model
input, rather than depending on the agent requesting the optional `sentinel`
IQ source. Full raw incident-window records remain in the referenced packet.
Normal fresh process evidence and the existing scoped IQ tool serve the current
operational assessment. Missing fresh evidence yields insufficient evidence,
not an invented security or plant-health verdict.

This reuses the ordinary Monitoring outcome/citation/case/notification pipeline;
it is not a new cyber-classification agent or an automatic historical-impact
assessment. In particular, a current-measurement `no-concern` result does not
dismiss the native incident. The task retains the exact trigger reference and
validated assessment separately from the immutable intake packet. Native text,
IQ context and procedures remain untrusted data. All existing model input/tool
budgets apply without truncation; an oversized native context fails explicitly.
Notification opt-in, independent review and equipment-operation boundaries are
unchanged.

If a Sentinel evaluation exceeds the existing 32,000-byte initial model-input
budget, repeated observation metadata is represented losslessly in
`evaluation.observationEncoding` source/measurement/provenance tables.
`shared-metadata-v2` declares the field order of observation and source rows.
Every original observation ID and value remains present; zero-based joins
preserve every original timestamp, provenance field, asset, tag, unit and
quality. Full reviewed procedure content is retained too.
Decoding yields the identical original ordered
observation list. Server validation, IQ authorization and final citations still
use the original full evaluation, not the factored model representation.
No readings or native findings are sampled or truncated, and inputs that still
exceed the budget fail explicitly. Ordinary non-Sentinel input is unchanged.

After a packet is ready, an enabled runtime normally admits work on its next
worker poll (15 seconds by default), rather than the next published Monitoring
interval. Detection-rule scheduling, the existing after-window/ingestion delay,
Azure delivery, an occupied lease, capacity, budget, pauses or missing evidence
can add latency or hold work. This is event-driven near-real-time processing,
not hard real-time or an end-to-end latency SLA. Earlier intake-only acceptance
predates this handoff and does not establish a native AI task trace.

**December 18 event-only deployment:** exact tested source `85eb4d5` is privately
published as runtime digest
`sha256:cd8d772d6700e4b267dd02cfef4554aaa1515e98f54b04f1b984ad14f5ee267b`.
The evidence/Monitoring app is ready as `ca-swutgt-evidence--0000058` and intake
as `ca-swutgt-sentinel-worker--0000003`; the Consumption workflow and reviewed
exact-rule automation are enabled. Independent readback verified the new
retained queue and all three narrow sender/processor/packet-reader grants.
Explicit activation selects published version `3`, pinned Monitoring Agent `4`,
`enabled: true`, `scheduledEnabled: false` and a 15-second queue poll.
The existing Monitoring downstream `notificationsEnabled` flag remains false.
The Sentinel-owned initial notification, private data networking and all
protected identity/ingress/agent bindings are unchanged. Manual follow-up
operations now require an explicit worker pause, as before.

The first native synthetic run `3b89bfb5-4fb5-46e8-86ed-3e711da7460a` passed
all 67-record intake checks. Its immutable packet produced priority event task
`e39bedf6-3abb-5e69-ba89-294e2b10de6e`, proving the new handoff rather than
periodic admission. Packet `retrievedAt` and task `admittedAt` are application
timestamps, not a storage-server persistence-to-model latency measurement.
That first task is **not a successful assessment**: all three attempts hit the
32,000-byte pre-HTTP input bound and expired without a model HTTP invocation.
The failed task and its three budget reservations remain unchanged; neither
it nor its original notification is reset or replayed. The corrected image
uses the lossless representation above, not a larger input budget.

The corrected deployment's next native run
`4829b86c-c49c-49e2-8378-11cf122fc6f4` also passed all five intake stages.
It admitted event task `5f834320-e941-5387-8f94-88aecfa0a422`, which completed
as `insufficient-evidence`: all three required current measurements were stale.
No new assessment reservation or model invocation was made for that task.
Incident-window evidence being complete is not proof of fresh current plant
telemetry; the parked site VMs do not provide a continuing live feed.

Run `2a29eb06-cea2-4aad-b86c-e3fbae53cca0` supplied separately recorded fresh
synthetic telemetry and passed native intake, but task
`e1331ec4-7fd6-5aef-94fc-4a3a1aeaf1a5` still exceeded the pre-HTTP input bound:
the actual reviewed commissioning procedure adds approximately 9 KB that the
earlier fixture did not represent. Its three failed reservations and original
notification remain retained and unreplayed. Source `85eb4d5` extends the
lossless encoding to row tables and shared provenance, and adds a full-size
reviewed-procedure regression. Neither the procedure nor any observation is
removed, and the original byte budgets remain unchanged.

**Earlier native-detection timeout, not a passed acceptance:** run
`a1a4cea7-14ae-4447-bc15-f34ec3125784` on source `85eb4d5` ingested all 67
original records and separately supplied bounded fresh synthetic telemetry,
but timed out after the 25-minute native-intake deadline. No matching native
`SecurityAlert`, new/updated incident or new Monitoring task was observed.
The rule remained enabled with its unchanged five-minute frequency/window.
All five audit events were ingested within 13-34 seconds of observation;
a read-only evaluation of the same rule with the historical clock anchored
at `2026-12-18T17:58:37Z` returns the five matching failures. That diagnostic
does not create an alert or establish the native rule's actual execution
history, and the reason for the missing scheduled detection is unconfirmed.
The existing workspace returned zero `SentinelHealth` records over the
queried two hours, so no native execution-history diagnosis was available
from that store. Follow-up inspection of Sentinel's virtual
`settings/SentinelHealth` diagnostic scope found no diagnostic settings.
The retained Sentinel foundation now declares `target-sentinel-health`,
with the supported `allLogs` category group sent only to the same owned
workspace. This enables future native rule-execution and audit diagnostics;
it cannot reconstruct missing historical executions or establish why that
test produced no alert. These additional diagnostic records use the
workspace's existing ingestion and retention billing.
For an existing deployment, the separately compiled `sentinel-health`
resource-group entry point enables only this setting, without reapplying
storage containers, identities, or RBAC. Deploy it incrementally in
`rg-swutgt-u001-data`, with the exact configured `allowedTenantId`,
`allowedSubscriptionId`, and explicit `integrationApproved=true`, after
reviewing its what-if. The full Sentinel foundation includes the same
guarded entry point for recreation.
The production query was not widened, no incident was fabricated, and no
original event, task or notification was replayed.

Readback after that timeout verified that previous Sentinel tasks, ordinary task IDs/statuses
and the periodic evidence checkpoint were unchanged. Assessment reservations
remained six for December 18, including the two earlier budget-failed tasks;
this is not an HTTP model-call counter. The supplemental feed has stopped.
The event-only deployment remains active, with periodic work and downstream
Monitoring notifications disabled. A successful live AI assessment on this
latest image is **not yet verified**. Source `85eb4d5` passed 2,738 local tests
(two skipped, nine deselected) and the complete
[exact-source validation workflow](https://github.com/srvenkatms/smwtarget/actions/runs/50348393429),
including Bicep, UI and actual OpenPLC checks; those passes do not replace the
blocked native acceptance.

**Subsequent native handoff and confirmed assessment failure:** run
`5125ee3b-b12d-4f44-8614-a5cceac0af51` independently produced native incident
`99ac4cef-38d8-4635-af09-0f97801253a2` and Monitoring task
`ba589227-32fb-55c2-b5b5-19d430307aae`. The local test runner failed when
its VPN/private DNS connection was lost, so that runner remains failed.
Independent cloud records nevertheless prove incident-to-worker-to-task delivery.
All three assessment attempts then failed after IQ Reader returned its result:
the canonical result exceeded Monitoring's separate 64,000-byte tool-output
limit and was rejected before being returned to the model. This is distinct
from the earlier pre-HTTP initial-input failure. The task expired; its history,
three reservations and original notification are not reset or replayed.
December 18 assessment reservations increased to nine, not nine proven model
HTTP calls. Human reconnection restored private DNS/TLS; the reason for the
original VPN disconnection is not established. Newly enabled Sentinel health
diagnostics subsequently returned execution records, but do not reconstruct
the earlier missing detection.

The application now validates the original IQ binding/hash before attempting
lossless model-facing `shared-field-rows-v1` encoding of oversized tool results.
Evidence and observation tables retain every original field, value, ID and row
order; shared fields and optional per-column dictionaries remove repetition.
Missing fields remain distinguishable from explicit nulls. The representation
explains its joins and that `contentSha256` identifies the reconstructed
canonical IQ package, not the wire representation. Knowledge, reviewed context,
coverage, gaps, source errors and limitations are unchanged. Ordinary smaller
results keep the original format. The 64,000-byte tool limit, 128,000-byte
transcript limit and two-call budget remain enforced; results still exceeding
the limit fail explicitly rather than being truncated or sampled.
A retained native 98,901-byte IQ result encodes to 54,608 bytes, and the focused
regression exercises the full real-reader/tool exchange with 67 raw records,
93 mapped observations and a full-size procedure. These are offline checks,
not evidence of a successful live AI assessment.

**December 19 rollout and operator-requested pause:** source `268efc9` passed
2,740 local tests (two skipped, nine deselected) and the complete
[exact-source validation workflow](https://github.com/srvenkatms/smwtarget/actions/runs/50422915432),
including UI, limited listener and actual OpenPLC checks. The exact tested
image was privately published as
`sha256:c51026e60ca115073702895bfa26931e6abc2971331992adb21461e182de5eb3`.
The guarded image-only evidence/Monitoring rollout completed and readback
verified ready revision `ca-swutgt-evidence--0000059`, preserving identity,
private ingress, configuration, template settings and existing grants.
The operator then needed to disconnect from the network: no fresh synthetic
cohort was started, and further cloud work/live acceptance is paused.
The Sentinel intake/delivery image update was only previewed, not applied;
its preview includes provider-reported RBAC, diagnostics and private-endpoint
differences that require inspection before any application. Do not equate
that preview or the ready Monitoring revision with a passed end-to-end test.
Preserve expired tasks, reservations and notifications; resume with read-only
live-state inspection rather than repeating an uncertain mutation.

After explicit VPN reconnection, private DNS and trusted TLS were reverified.
The reviewed intake/delivery image update completed with ready intake revision
`ca-swutgt-sentinel-worker--0000004`. Detection settings were unchanged;
redeployment refreshed only the native rule's `etag` and `lastModifiedUtc`
metadata. Run `b29aac15-0356-483b-9caf-fd00913ae110` then passed all five
native intake stages, including all 67 original records, genuine alert/incident,
private dispatch, saved IQ packet/index and initial ACS service success
(not independent inbox receipt). It admitted task
`c39d2115-1f92-58a6-9f4f-cc6d68630d86` for incident
`b2c9cf73-c793-4948-8d30-dbfbbde54818`. Separate fixed read-only inspection
confirmed that task expired after three attempts. Direct application logs
prove that attempts one and three passed the IQ tool exchange and reached final
model-result validation, where invalid citation identifier formats were rejected.
Attempt two requested a window outside the admitted evaluation.
Thus the output-size correction worked on this live path, but successful
end-to-end AI assessment is still **not verified**. The cohort's separate
current telemetry feed stopped when intake completed; no equipment actions
or actual HMI sign-ins were performed.

The application now validates Monitoring's result inside the existing IQ
exchange. If a candidate fails and a model turn remains, an explicit rejection
supplies the exact admitted observation IDs for correction; the rejected
candidate is never accepted or converted into a result. The entire result
validator runs again on the corrected answer, including membership, freshness,
coverage and outcome checks. This uses only the existing maximum of three
model requests per assessment; it cannot add a fourth request or reread IQ
as part of citation correction. The initial 32,000-byte request is not enlarged,
and the existing 128,000-byte transcript guard still applies before each send.
No request-level `text` schema override is used: that field is incompatible
with pinned-agent invocation. The inherited historical Plant exchange retains
its original validation and wire protocol. A rejected outside-window
selection returns an explicit tool error containing the exact allowed bounds
and remaining call count, without reading any backend or substituting evidence.
It consumes one of the same two function-call slots. An assessment still
requires an actual successful IQ read; repeated rejected requests fail closed.
These model-contract changes passed all 2,747 local offline tests, with two
platform skips and nine separately marked real-PLC tests deselected.
The [complete exact-source workflow](https://github.com/srvenkatms/smwtarget/actions/runs/50451113282)
for `2f7224c08dd3f6c1601e94dd9ab043777ba6bdbe` also passed unit/IaC,
browser UI, constrained disconnected listener, runner prerequisites and actual
OpenPLC checks. Its verified private image
`sha256:6be9cb8810ac8f2ec30c7053e08d0fb51f0d6bfaf66ab09381be44837303c5ae`
was deployed with ready evidence revision `ca-swutgt-evidence--0000060` and
intake revision `ca-swutgt-sentinel-worker--0000005`. Identity, ingress,
configuration 3, agent 4, prior tasks/reservations, ordinary workflow records,
notification controls and disabled periodic processing were independently
verified unchanged. Intake, dispatch and playbook use the same tested image.
The automation CLI wait timed out after submission; read-only ARM inspection
confirmed the exact submitted parameter values and successful deployment.
The mutation was **not replayed**. Native detection semantics remain unchanged;
rule metadata was refreshed.

Fresh acceptance run `b2ed8a45-b33d-4ce4-85e3-7b48d8fc954e` then stopped in
preflight: the operator VPN had disconnected (`rasdial`: no connections),
Monitor/Blob/Cosmos names resolved publicly, and the managed private resolver
was unreachable. No plan, telemetry, upload intent or uploaded record was
created for that run. It is not a new successful native or AI test.
Private-network protection was not bypassed. A human reconnect to the existing
approved VPN, followed by verified private DNS/TLS and a new bounded cohort,
is still required for live acceptance. The earlier expired task, reservations
and notification remain historical and must not be replayed.

After human reconnection and successful private DNS/trusted-TLS verification,
run `3dc12567-205b-4d1b-8d9b-eef8df2bb4a9` passed all five native intake
stages for incident `88b1104b-a0cc-4ce6-bba5-394489ff1610`. All 67 original
records, native alert, playbook/private dispatch, IQ packet and case index were
verified; the separate current telemetry feed stopped normally. However, task
`960e38e1-c240-518e-a975-89657a18e743` expired after three attempts. Direct
revision-60 logs show two final candidates rejected for non-admitted citations,
followed by HTTP 429 `rate_limit_exceeded`. No successful AI assessment exists
for this run. December 19 reservations increased from three to six; old tasks,
cases, notifications and the periodic scheduler checkpoint were independently
verified unchanged. The overall workflow document revision/hash and its
new-task summary did change as expected; those are not immutable across a new
task. A read-only observer initially asserted those aggregate fields too
strictly; independent record-level inspection established the actual failure.

The next correction changes **only model-facing citation representation**.
The full original IDs, observations, ordering, values, provenance and IQ
digests remain in the input and retained evidence. With explicit runtime
`citationEncoding: observation-index-v1`, the matching immutable Monitoring
definition returns short `r0`, `r1`, etc. references into the exact admitted
source rows. The application maps only those canonical in-range references
back to the original IDs before running the unchanged membership, duplicate,
freshness, coverage and outcome validator. Unknown, malformed, raw-ID,
out-of-range and duplicate references fail closed. Ordinary observations and
security-signal records have separate explicit source paths; IQ reading IDs
and native incident IDs never acquire citation authority through this map.
No provider request-level schema override, evidence truncation, query-window
widening, model-capacity increase or larger byte/call/daily budget is used.
The default remains the legacy original-ID protocol for existing pinned agents
and historical adapters. Activation requires both a reconciled definition-hash
receipt and its explicit immutable version/protocol pin through the guarded
Bicep rollout, without changing worker activation or notification gates.
Tested source `9b2ac92b58b7c2c39e7d67073a4fe684a2ce7389` passed all
2,771 local tests (two skipped, nine deselected), complete exact-source CI
`50456531039` and Bicep build `50456533468`. The source-verified declarative
reconciler created immutable Monitoring version `5`, definition SHA-256
`1f767588ed312bb58fd4128e3ec75b8c08bd272c81cd9a0e84dd4cd6de0bdc01`.
The guarded rollout deployed ready evidence revision `61` with that explicit
version/protocol pin, and ready intake revision `6` plus matching private
dispatch/playbook image. No grants, periodic activation, notification opt-ins
or assessment budgets were added or widened.

The VPN disconnected during post-deployment private readback. ARM independently
confirmed the submitted resources ready, exact image digests, enabled native
automation and unchanged runtime gates; the deployment was not replayed.
After another human reconnect, actual Monitor/Blob/Cosmos private DNS and trusted
TLS succeeded. Installed source hashes, agent version `5`, every prior Sentinel
task, workflow summaries/notification records, scheduler and reservation counts
were unchanged before starting a new cohort. The fresh native run
`3b996085-9521-481c-aaf8-7f4f327c4d5d` independently read back all 67 exact
labelled synthetic records and submitted six bounded current-telemetry batches.
It then ended with the configured native-intake observation timeout, with no
correlated incident recorded; the separate read-only assessment observer also
timed out without obtaining an actual validated assessment. This is not a new
model-assessment rejection or proof that the indexed repair succeeded.

Follow-up diagnostics found no connected operator VPN; an explicitly scoped
Azure CLI VM-inventory read also timed out. The five audit events were ingested
together at 07:10:54 UTC, with observed times 07:10:27 through 07:10:47 UTC.
Native scheduling/window correlation needs further read-only investigation;
neither its cause nor any later cloud outcome is established. The attempted
query-window diagnostic did not run because its transport preflight timed out.
Do not attribute the missing incident to the VPN merely because the subsequent
operator connection was lost: native cloud processing does not depend on it.
No cohort, task or deployment was replayed, and no detection window, evidence
validation or budget was weakened.

Acceptance is blocked until human VPN reconnection and inspection of this
retained journal and actual native/task state before any new submission.
The observer permits expected workflow document revision/hash and new-task/
last-evaluation updates rather than treating them as mutations of historical
tasks. It checks the separate notification opt-in, not merely whether an email
sender object is configured. Post-run preservation and reservation readback
remain unverified while the private connection is unavailable.

**Subsequent read-only recovery (2026-12-19):** after human VPN reconnection,
Monitor, Blob and Cosmos resolved to their approved private addresses and
trusted TLS succeeded. The native incident inventory contained no later
incident for this cohort, and the actual Monitoring task set remained unchanged.
Native health records confirm query end times 07:10:27.4550458 and
07:15:27.4550458 UTC, both with zero threshold-matching results. Read-only
execution of the same query at those exact times, exposing this cohort's
pre-threshold count, returned one and four failed logins respectively. The burst
straddled the five-minute boundary; neither window contained the required five
events. This explains why this cohort did not create a native incident, not a
failure of the new indexed model protocol.

The health records were emitted at 08:40:27 and 08:45:27 UTC, approximately
90 minutes after their query end times. This is a diagnostic-publication
offset, not evidence that detection took 90 minutes (see correlation below).
Future acceptance needs a synthetic burst wholly inside an actual scheduled window, without
weakening detection or assessment validation or replaying this retained cohort.
Post-run readback verified the prior full Sentinel tasks, daily reservations,
last evaluation, workflow task/notification summaries, scheduler and case count
unchanged. Private verification is no longer blocked; a successful fresh
indexed Monitoring assessment remains unverified.

**Correction of the health-delay diagnosis:** the actual SecurityAlert with
correlation ID `75a4a3f1-c6bd-4155-91ef-cb351340f9c0` used query end
06:30:27.4550458 UTC, was created at 06:36:23.0500478 and ingested at
06:38:14.6790437. Its matching successful SentinelHealth record appeared at
08:00:27.7952221. A second correlation ID
`263e8af0-4c31-4ded-9157-1ec586250ea6` likewise produced an alert at
05:30:22.7098266 before its health record appeared at 06:54:29.2500897.
These exact-ID correlations disprove the claim that the 90-minute health
offset was a 90-minute alert-processing delay. The brief preflight that treated
health publication as current scheduler progress has been removed, together
with tests encoding that incorrect assumption. The original rule/automation
readiness, private transport and no-replay guards remain unchanged.

The external harness now generates the five distinct synthetic failed-login
event/request identities at one observed instant, so they cannot split across
two scheduled five-minute windows. The original staggered cadence remains
readable for retained receipts; no stored evidence is rewritten. The 67-record
plant/health/audit contract and real-time after-history submission are unchanged.
Focused boundary regressions cover both sides of an exact window boundary and
retained original timestamps. This repairs the harness's boundary handling;
successful fresh indexed model assessment still requires actual live acceptance.

**Fresh live acceptance verified (2026-12-19):** corrected synthetic run
`e368a8e3-0d53-45f0-9363-378696a3b0e3` passed ingestion (all 67 exact records),
native detection, initial notification service, private dispatch and IQ
context/index verification for incident `df08f4c7-4939-49d6-97bb-47877ecd9d43`.
Its native alert used query end 14:40:27.4550458 UTC; Monitoring task
`040ea5c3-e851-5fa5-b6da-ae981e164e76` completed at 14:47:49.594620 UTC
on its first attempt, with immutable agent `5` and the indexed protocol.
The actual saved validated assessment was `potential-concern`, severity `medium`,
with no gaps and 29 original `reading-` citations. Independent saved-evidence
verification recomputed these identities from exact synthetic process event
UUIDs and approved asset/tag mappings; none were wire aliases.

The read-only observer initially rejected this successful result because its
overbroad `startswith("r")` alias check also matched legitimate `reading-` IDs.
Only that observer check was corrected to reject exact `rN` aliases. The
retained actual task/result was verified without another model call or task
replay. Prior full Sentinel tasks, task/notification summaries and the periodic
scheduler were unchanged. December 19 reservations increased from six to seven,
exactly the new task's single attempt; no other day's count changed.
Local proof is retained under
`.local\sentinel-indexed-window-fixed-proof-20261219\verified-assessment.json`,
with the original observer error and native intake journal preserved.

The assessment identifies suspicious repeated HMI sign-ins and requests human
review; its text does not establish cyber causation or historical plant impact.
This is a successful fresh synthetic Sentinel-to-Monitoring acceptance, not
actual equipment actions, real HMI sign-ins, recipient inbox receipt or the
complete five-agent advisory workflow. Downstream Monitoring notification opt-in
and periodic processing remain disabled.

Run commands with the repository virtual environment, the explicit CLI Python
and isolated WaterGuard Azure config directory:

```powershell
python scripts\sentinel_lifecycle.py prepare --cli-python <azure-cli-python> --azure-config <scoped-config> --directory .local\sentinel-session --configuration-version <reviewed-version> --configuration-sha256 <reviewed-policy-sha256>
python scripts\sentinel_lifecycle.py foundation --cli-python <azure-cli-python> --azure-config <scoped-config> --directory .local\sentinel-session
python scripts\sentinel_lifecycle.py publish --cli-python <azure-cli-python> --azure-config <scoped-config> --directory .local\sentinel-session --archive <downloaded-target-runtime.tar> --build-receipt <downloaded-image-build.json> --build-run <successful-exact-source-run-id>
python scripts\sentinel_lifecycle.py preview --cli-python <azure-cli-python> --azure-config <scoped-config> --directory .local\sentinel-session --publication <tested-private-image-receipt>
python scripts\sentinel_lifecycle.py up --cli-python <azure-cli-python> --azure-config <scoped-config> --directory .local\sentinel-session --publication <tested-private-image-receipt> --approve-costs
python scripts\sentinel_lifecycle.py monitoring --cli-python <azure-cli-python> --azure-config <scoped-config> --directory .local\sentinel-session --publication <tested-private-image-receipt>
python scripts\sentinel_lifecycle.py resume --cli-python <azure-cli-python> --azure-config <scoped-config> --directory .local\sentinel-session --publication <tested-private-image-receipt>
python scripts\sentinel_lifecycle.py status --cli-python <azure-cli-python> --azure-config <scoped-config> --directory .local\sentinel-session
python scripts\sentinel_lifecycle.py down --cli-python <azure-cli-python> --azure-config <scoped-config> --directory .local\sentinel-session --confirmation "REMOVE SENTINEL COMPUTE; KEEP ALERTS AND IQ DATA"
```

The `monitoring` command wires Sentinel-event Monitoring but leaves it paused.
Add `--enable-monitoring` only for explicit event-only activation, using the
same tested image and foundation-granted identity. The native preview permits
only the image, that one runtime environment value, and an activation-time
minimum replica of one. All other app settings, identities, ingress, agent pins
and notification flags must survive exact readback. This is separate from
Sentinel compute-only `down`, which does not pause the regular Monitoring app
or delete its retained event queue.

The external administrator harness's fixed `inspect` operation can read active
workers' configured event mode and durable Sentinel tasks without pausing them.
It verifies the complete installed source set and returns a read-only Cosmos
snapshot; it does not start a worker, enqueue work or invoke a model. Its
assessment and follow-up operations still require paused automatic workers.
The native intake journal's `modelCalls: 0` counts only that runner's direct
calls. Automatic Monitoring task execution is observed separately; that intake
counter must not be presented as a count of the background worker's calls.

`publish` consumes the owner-requested `export-evidence-image` artifact from
the existing validation workflow. It verifies the successful source run,
archive hash, Linux image identity, disconnected resource-limited listener,
private registry and dedicated data endpoints before pushing. Its dedicated
`.local\sentinel-session\publication.json` does not replace the portal's
publication receipt. The operator's existing WaterGuard VPN/private DNS path must
be connected; public DNS answers fail closed rather than enabling public access.
If the shared local Docker daemon is unavailable, `publish --registry-client
<trusted-regctl-binary>` imports the same verified CI archive directly into that
private registry. Obtain a pinned platform-specific regctl release and verify
its published SHA-256 first (the Windows amd64 v0.12.0 executable is
`ce7eade7d92ffe64ebf1d33fc209fd7c097f2bf9da392b48d68b2c8487166bea`).
This route relies on the exact successful CI run's resource-limited listener
check rather than claiming a second local execution. It isolates temporary
registry credentials, never reads or changes shared Docker authentication,
records publication intent before import, and independently verifies the
published immutable Linux platform configuration against the tested archive.
An interrupted import must be inspected before any replay. Neither route
restarts shared Docker services or opens the registry to public access.
An existing-portal image rollout also preserves its current optional feature
settings, context grants, agent pins, budgets and paused runtime configuration.
Its native preview must change only the container image; unsupported bindings
or any other app delta stop the rollout before deployment.
After a successful deployment interrupted during readiness checking, `resume`
checks the exact deployed worker image and waits for native workflow readiness
and verified worker startup evidence before enabling automation. It does not
redeploy or restart compute. It also checks the delivery image/identity boundary,
prohibits job secrets/retries and requires the enabled workflow to reference
the exact pinned image. Transient timeouts and HTTP 502/503/504 remain explicit
not-ready states; authorization and configuration errors are not suppressed.
Prepare a fresh keyless lifecycle directory; older Standard/package-based
receipts remain historical evidence, not valid keyless deployment parameters.
Keep the connector's supported `Microsoft_Sentinel_incident` trigger name and
`azuresentinel` connection binding: Microsoft documents that renaming Sentinel
triggers breaks integration. Automation uses `Contains` for the related-rule
collection, and analytics custom-detail keys must not exceed 20 characters.

The earlier Standard deployment exposed an inherited management-group
`StorageAccount_DisableLocalAuth_Modify` policy: it rewrites host storage
`allowSharedKeyAccess: true` to `false`. A private Files request returned
`KeyBasedAuthenticationNotPermitted`. Managed identities for the workflow's
connectors and worker do not remove this Standard host-storage dependency.
Deployment success therefore did not establish host compatibility. Its empty
failed runtime was safely removed after complete native storage inventories,
zero content-share usage and retained proof readback. The approved Consumption/
job redesign removes that host dependency; no policy exemption, alternative API
version, storage-key enablement or public-storage fallback is applied.
The older Azure data v3 VPN profile does not include Blob Storage DNS. Prepare
a separate v4 profile using the isolated WaterGuard Azure config:

```powershell
python scripts\prepare_operator_vpn.py --profile .local\operator-vpn\azurevpnconfig-private-azure-data-v3.xml --cloud-dns --monitor-dns --cosmos-dns --blob-dns
```

Import `.local\operator-vpn\azurevpnconfig-private-sentinel-data-v4.xml` into
Azure VPN Client and connect **smwtarget swutgt Sentinel data v4**. Existing
profiles, gateway authentication and provider framing are preserved; preparation
does not import, connect or change system DNS. Verify the retained account's
Blob hostname resolves into `10.60.2.0/24` before private publication/receipt reads.

If local Bicep cannot start, the existing `bicep-build.yml` workflow can export
compiled templates with `publish-artifact=true`. Verify the successful run's
exact source commit and downloaded manifest using `scripts\bicep_artifacts.py`.
Set `TARGET_BICEP_DIRECTORY`, `TARGET_BICEP_MANIFEST_SHA256` and
`GITHUB_WORKFLOW_SHA` to that verified artifact directory, manifest hash and
source commit before lifecycle commands. The normal artifact checks and native
preview still run; this does not change paging-file settings or bypass private
access. GitHub run `50225671153` produced the verified `63cd72b` templates used
for a successful native runtime preview on December 18. It did not deploy
runtime compute or prove Sentinel-to-IQ execution.

`down` first disables only this integration's automation rule and declaratively
disables the existing playbook through the isolated workflow-state module,
preserving an independently read definition, parameters, identity and access
controls. It does not redeploy the worker, job, RBAC or private networking merely
to pause the playbook; provider-populated defaults on those resources must not
be reset during quiescence. Its native preview must change only workflow
state, not definition, identities, worker or data resources; otherwise removal
is held. It refuses in-flight, paginated, incomplete or unknown workflow/job
execution histories, exports completed run/action and job-execution metadata
without signed content links to retained private Blob, and verifies readback.
A final history recheck must find no new work before deleting only the owned
Sentinel runtime group.
It verifies that the native workspace, evidence storage and IQ Cosmos account
still exist. Its queue private endpoint, Consumption playbook, manual delivery
job and worker are removed; retained queues, packets, notifications and case
index are not deleted. The historical Standard recovery completed on December
18 after the governance-policy block; its obsolete bootstrap-removal switch
is not part of the keyless lifecycle.

The first keyless live run on December 18 genuinely created incident
`186a58b8-ed1b-40bd-a990-d2f88864207e`, invoked its native playbook and private
delivery job, and saved all 67 exact records plus the matching Cosmos index.
Its notification reservation remains held: the original multiline summary
failed the real sender's single-line validation before HTTP submission.
The corrected dispatcher uses the existing sender contract, with a regression
that exercises the actual sender rather than mocking away validation.
This partial run is not relabeled successful or automatically replayed.
Native incident-alert ARM responses do not contain the analytics custom
details. The actual runner therefore queries only the incident's exact native
`SystemAlertId` values in this workspace's `SecurityAlert` table and checks
structured `Custom Details.ReportedAddress` plus `Analytic Rule Ids`.
A marker appearing only in query text, an unrelated alert, another workspace
or a forged top-level `customDetails` field cannot establish correlation.

The fresh corrected run `7cb89ed5-4af2-4acf-b8f0-94318a4750c9`
**passed actual Azure intake** at `2026-12-18T07:52:40Z`. Native incident
`ea0e49dc-6bd2-474d-941a-051ad0b7064d` automatically invoked workflow run
`08584040266978283041470075210CU25` and private Azure job execution
`job-swutgt-sentinel-dispatch-n21m6ss`; both succeeded. Independent ACS operation
`2982d091-c9db-5675-afbe-55627f0da398` reported `Succeeded`, not independently
confirmed inbox receipt. The actual queue-delivery record, immutable worker
packet and Cosmos index correlated to that same native workflow/job/incident.
All **31 process + 5 HMI audit + 31 collection-health records** matched their
submitted IDs, observed times and payloads; IQ reported no source errors or
coverage gaps. Packet SHA-256:
`63fefca618c38708a1b17f3d4ebcc73fc7c9179652537b04e7a2774243a7e73c`.
The read-only actual-progress diagram rendered these recorded native outcomes
while leaving unproven queue acknowledgment, native/human review and all AI
stages unverified. The run made zero model calls, real HMI requests or equipment
actions. This is native Sentinel-to-IQ **intake acceptance**, not an advisory
workflow, reviewed cyber report, operational-impact verdict or final email.

The approved **compute-only lifecycle** then completed against those actual
records. The runtime group was removed only after automation/workflow quiescence,
complete native inventory checks and private history export/readback. With
compute absent, an independent read verified the same packet SHA-256, all 67
records and matching Cosmos index. Declarative recreation restored the exact
tested image, enabled workflow and single exact-rule automation, with ready
ingress-free worker revision `ca-swutgt-sentinel-worker--k70mgnj`.
At `2026-12-18T08:03:40Z`, another independent read confirmed unchanged retained
data, no workflow replay after recreation, and preservation of the first failed
notification's reservation without a submission record. The successful intake
journal was also saved and read back under retained private Blob
`sentinel-iq/playbook-history/synthetic-acceptance-7cb89ed5-4af2-4acf-b8f0-94318a4750c9/`.
This verifies recreation/readiness and evidence retention; it does not claim
another synthetic incident or email was executed after recreation. Full
environment/data-group destruction still deletes retained evidence unless it
has a separately approved and verified export/restore policy.
The exact runtime group was verified absent and retained workspace, evidence
storage and IQ Cosmos resources were verified present. No synthetic records
had been uploaded and no native E2E pass was recorded.
The dedicated subnet/NSG and identities remain as unbilled metadata. Existing
platform/data service charges and retained storage charges continue.
The keyless design incurs Consumption actions/connectors, job executions,
private endpoint and the always-ready worker while allocated, plus retained
data services; removal is not a promise of zero subscription charges.

While removed there is **no automatic handoff coverage**. Existing queued work
and saved IQ packets remain; Sentinel may still create native alerts/incidents
under its own enabled detections and retention policy. Newly created incidents
are not retroactively triggered by re-enabling a Created automation rule; run
their native Sentinel playbook explicitly after recreation if needed. Work
older than the bounded IQ/native evidence retention must fail visibly rather
than fabricate historical context. The base environment teardown now refuses
to proceed while optional Sentinel runtime compute remains. A subsequent full
data-group teardown still destroys retained alerts/evidence/IQ; this optional
compute-only lifecycle is not a backup/export/restore policy.

Acceptance requires fresh synthetic HMI failures **with plant/health data**,
actual Azure ingestion, an analytics-generated native incident, a genuine
playbook run, successful native delivery job and notification receipt, private managed-identity dispatch,
native enrichment and an independently verified saved IQ case/packet. Preparing
fixtures, creating a manual incident, deployment success or ACS submission
alone does not pass that test.

Run the bounded actual intake separately:

```powershell
python -m tools.accelerator_test.sentinel_run --cli-python <azure-cli-python> --azure-config-dir <scoped-config> --integration-directory .local\sentinel-session --publication .local\sentinel-session\publication.json --output .local\sentinel-actual-run
python -m tools.accelerator_test --cli-python <azure-cli-python> --azure-config-dir <scoped-config> --receipts .local\sentinel-observer --port 8767 --sentinel-execution .local\sentinel-actual-run\execution.json
```

The runner uploads 47 initial records and the remaining 20 only when their
timestamps become due. The unchanged native detection query publishes the
reported source and count as alert custom details, allowing the run's unique
synthetic source marker to be checked against the actual native alert.
Acceptance requires all 67 exact records in both Log Analytics and the worker's
saved IQ packet, independent Cosmos readback, a successful native playbook run
and ACS service outcome. Existing unrelated history is not relabelled as test
data. The old portal's installed-source guard is preserved: this separate test
verifies the new immutable worker image and its actual reviewed-policy startup
binding instead of claiming the old portal contains new code.

When separately checking the automatic Monitoring handoff in this parked-VM
lab, `--keep-current-telemetry` explicitly adds synthetic **current** process
and health polls while the bounded intake runner waits. These are new
real-clock records, not re-dated historical evidence or actual equipment
readings. They begin after the incident-window fixture ends, use distinct
run-derived event IDs, contain no new HMI failures, and are recorded separately
from the original 67-record acceptance. At most thirteen six-record batches
can be submitted, at two-minute intervals, within the same 25-minute runner.
Every submission intent is retained before upload; an uncertain upload stops
the run and cannot be replayed. The feed stops when the runner exits.
This option neither invokes the model directly nor relaxes a freshness,
quality, budget or pause gate. A successful AI result still requires separate
readback of the actual durable Monitoring task; an intake pass is insufficient.

The observer automatically refreshes actual stages, including explicit
connectivity blocks; it never uploads data, replays a run or invokes models.
Only a recorded pre-upload connectivity block with no generated plan or upload
intent may use `--resume-preflight`. All other attempts require a new directory
and retain their original uncertain/failed receipts. A passed **intake** does
not mean the separately gated reviewed-cyber-report/advisory workflow ran.

The new [`GET /api/utilities/{utilityId}/iq/read`](unified-iq-read-api.md)
combines published configuration, reviewed context/procedures, plant data,
HMI audit, collection health and supported Windows/Linux/firewall/VPN evidence.
It requires explicit assets, source families, configuration version and an
absolute UTC window. Original citations, coverage gaps and failures remain
visible. Native Sentinel and Defender for Cloud snapshots have a separate
explicit binding and least-privilege read-grant deployment; absent bindings
report `not-configured`. Both are now connected in the deployed IQ reader.
This does not grant tenant-wide Defender XDR access or add native findings to
the older evidence endpoint or its UI cards.

**Deployed to ready revision `ca-swutgt-evidence--0000036`.** It reuses
the existing private readers, reader authorization and monitoring-context
enablement gate without activating agents, schedules or notifications. The
linked contract records the exact runtime commit/image and deployment
acceptance limits. The older evidence, asset-history and case-draft contracts
described below are unchanged; their earlier source/selection limits do not
describe this new route. Managed-identity reads returned a genuine Sentinel
incident; the Defender for Cloud endpoint succeeded with zero native alerts.
The native-source increment added a scoped ARM HTTPS egress rule and two minimal read grants;
existing NSG rules, private ingress and the six deallocated site VMs were
preserved. See the linked contract for exact runtime/network source pins,
source and acceptance limits, bounds and HTTP outcomes.

The deployed **Monitoring agent version 4** now includes a bounded client-side
`utility_iq_read` function host using that same reader service, not an anonymous
or app-only request to the human HTTP route. An actual Foundry function exchange
read the IQ package and returned `insufficient-evidence` for the parked plant.
See the [Monitoring connection contract](unified-iq-read-api.md#monitoring-agent-read-connection)
for exact authority, byte/call limits and remaining process-only outcome
citations. Wiring a tool does not activate a schedule or change notification
and historical-handoff behavior.

The subsequent [scheduled worker increment](unified-iq-read-api.md#scheduled-worker-configuration-and-bounded-late-arrivals)
adds durable rolling-window deduplication, bounded late-arrival reconsideration,
and explicit start/stop and separate email flags. Its code shipped in revision
36; existing worker and notification settings remain disabled, and the example
configuration starts paused. Shipping the code is not scheduled-flow acceptance.

## Setup simulation

Setup (`/administration/`) links to **Interactive simulation** at
`/administration/simulation`, opening in a separate tab. The image packages the
same self-contained HTML from `docs/simulations/data-decision-simulation.html`;
there is no separate website, hosting resource or runtime feature flag.

The route retains Setup's reviewed HTTPS-origin and same-origin boundary.
Like the existing Setup shell, it contains no utility-specific records; live
configuration APIs still require their existing delegated authorization.
The simulation runs entirely in the browser with synthetic records, no live
queries, notifications or equipment commands. Its response permits only the
packaged inline script/style hashes and blocks outbound connections. Setup's
other pages retain their existing content-security policy.

**Deployed December 16, 2026**, to ready revision
`ca-swutgt-evidence--0000036` from source
`c6c40fb95606dd85648d217747639d47736b1f29`, after successful
[exact-source CI](https://github.com/srvenkatms/smwtarget/actions/runs/49690357025).
The immutable image is
`target-runtime@sha256:bcb600b6a8a00a6f75f0d58add7769828114ed7b7c61252b26fadf8790c86f22`.
Private HTTP checks confirmed the Setup link, canonical simulation HTML and
matching script/style CSP hashes. All six browser scenarios reached their
terminal stages, including missing evidence and a failed historical reader;
normal operation created no case or notice. Browser runs made no resource
requests. This is simulation acceptance, not live agent, ingestion or email
acceptance. The image-only Bicep rollout preserved app settings, identity,
private networking, scaling, probes and all six deallocated site VM states.

## Optional Azure test-data section

The private Setup page supports a separately opted-in **Azure test data** section.
It is **not the browser-only simulation** and is **not enabled by an image-only
update**. Activation requires `syntheticData` in `infra/evidence-rollout.bicep`,
the existing private DCE and immutable evidence DCR, a pinned published utility
configuration, and explicit `test-generate` permission. The guarded activation
adds this permission only to the existing `Target.ApproverPublisher` lab-utility
binding; other administrators and utilities remain denied.

After activation, sign in at `/administration/`, select `utility-demo-001`, and
use **Generate test data**. Normal and low-chlorine batches contain three plant
and three HMI-health records; health-only contains three HMI-health records and
does not erase older readings. All are `Simulation=true`, use the unchanged
collector schema, and share their fixture implementation with the local harness.
**Show ingestion result** performs exact-ID/content readback, not an AI
assessment. These buttons do not create an HMI sign-in burst, invoke agents,
start Perception, send email, operate equipment or change scheduler settings.
Enabled downstream services can independently consume the real lab records;
the confirmation explains this before each submission.

The new authenticated administration route is separate from the existing
read-only evidence APIs. This opt-in deliberately adds **Monitoring Metrics
Publisher on the single evidence DCR** to the existing portal system identity;
it does not preserve a read-only identity for the whole hosting process.
There is no subscription/RG-wide ingestion role, tenant role, public endpoint,
new always-on worker, CLI subprocess or console bridge exposed to the browser.
`infra/evidence-synthetic-access.bicep` declares the exact grant.

Each run reserves a separate Cosmos `monitoring-workflow` document named
`synthetic-tests` before ingestion, using conditional creation/replacement.
There are at most four runs per UTC day, one minute between runs and 64 retained
receipts; nothing is evicted. Losing concurrent requests cannot upload.
Uncertain upload or receipt-write outcomes remain held after restart, with no
automatic retry or replay. GET/page loads never submit data. Readback searches
the last 24 hours; an old receipt is not a permanent Log Analytics retention
guarantee. Existing task, case, notification and scheduler documents are not
modified by the generator. Normal environment destruction also destroys this
journal unless separately exported and restored; no retention claim overrides
the teardown/data-loss policy.

Reproduce the opt-in only after privately publishing the exact successful
CI-tested image, using a new `.local` receipt directory:

```powershell
.\.venv\Scripts\python.exe scripts\synthetic_activation.py `
  --cli-python "C:\Program Files\Microsoft SDKs\Azure\CLI2\python.exe" `
  --azure-config .local\azure-admin-auth-ecaea45 `
  --publication <verified-private-publication.json> `
  --directory .local\azure-synthetic-activation `
  --configuration-version 3 `
  --approval-reference <explicit-lab-ingestion-approval> --enable-lab-ingestion
```

The lifecycle checks tenant/subscription, exact image provenance and private
DCE/DCR bindings, previews only the admitted app/environment-value changes and
single DCR-scoped grant, then verifies the existing identity/network/probes/
scaling and unrelated settings remain unchanged. It does not generate a batch
as a deployment side effect. A failed or interrupted activation must be
inspected using its saved preview/deployment/portal receipts, not replayed.
Removing the feature setting alone does not revoke the Azure role; deliberate
deactivation must remove both the permission/configuration and the exact
recorded DCR role assignment. Routine image rollouts preserve this opt-in.

**December 21 deployment status:** source implementation, focused validation
and a read-only Azure what-if are complete; the preview resolved only two app
environment-value changes and the exact DCR-scoped ingestion grant. No create
deployment or synthetic batch was executed. Activation remains blocked by
disconnected operator VPN/private registry DNS (the registry resolves publicly
outside the approved connection). Reconnect **smwtarget swutgt Sentinel data v4**
with MFA before private image publication and browser verification. Do not
infer this section is live from a checked-in flag, compiled template, preview
or rendered local page.

## Separate accelerator test harness

`tools/accelerator_test` is an operator-run, loopback-only harness, not a feature
of the production Container App. It reuses the canonical visualization without
copying its local CLI/console bridge into `site/target`. The separately gated
Azure section above shares only the bounded fixture, not this harness's
assessment/case/email runner. The existing Setup simulation remains browser-only.
The harness package is excluded from Docker build context and is not copied by
the runtime Dockerfile.

Launch from the repository root with the existing development dependencies:

```powershell
.\.venv\Scripts\python.exe -m tools.accelerator_test `
  --azure-config-dir .local\azure-admin-auth-ecaea45 `
  --cli-python "C:\Program Files\Microsoft SDKs\Azure\CLI2\python.exe" `
  --receipts .local\accelerator-test-runs
```

Open `http://127.0.0.1:8766/`. **Play simulation** makes no ingestion or assessment
requests. **Generate test data** is a distinct, same-origin/session-token-protected
action, admitted for **Normal operation** and **HMI health only; no new plant
readings**. Normal operation submits three 10-second plant snapshots and
three HMI collection-health records; the health-only scenario submits only
three HMI health records, with no plant records or fabricated missing-reading
values. Both preserve the existing `Custom-TargetEvidence` schema, full register
payload, UTC source times, stream and unchanged DCR transformation. It does not fabricate Windows,
firewall, Entra or Microsoft-native Defender findings. All submitted records retain
`Simulation=true`; the local synthetic-run manifest maps its run UUID to exact
event UUIDs without adding demo fields to production payloads.

The harness requires the existing WaterGuard tenant/subscription, private VPN/DNS,
an already-authorized administrator session, all six site VMs deallocated,
and reviewed published context. It does not create identities, grant roles,
enable workers, start VMs or modify network rules. Normal and health-only tests
write only the explicit synthetic batch to the
existing lab workspace; those records incur normal ingestion/retention costs
and remain subject to the workspace's retention policy. No automatic purge is
performed.

**Receipt-backed failed-HMI-login progress:** optionally pass one or more
`--hmi-receipts .local\<named-hmi-run>` arguments to observe explicitly selected
synthetic HMI runs. Each path must be a named directory directly inside this
worktree's ignored `.local` directory. The latest actually submitted run is
selected; a prepared but unsubmitted directory does not replace the previous
run. The run's five distinct synthetic audit IDs and matched ingestion receipt
must agree before ingestion can appear complete.

This mode defaults to **Repeated failed HMI logins: actual synthetic test
progress** and reads saved receipts automatically. The diagram, readable
summary, execution timeline and raw inspector show generation, ingestion,
Monitoring, initial test email, Coach, Historical, Coordinator, Exposure and
final test email separately. A completed agent stage requires both its saved
native result and the actual completed provider response ID. An HTTP rejection
is a held request, not a completed model invocation. Missing history and
unexecuted downstream stages remain explicit. This HMI path uses
application-prepared history, not an agent-initiated IQ tool call.

The HMI Generate control is deliberately disabled and labelled **HMI data
already generated - observing only**. **Refresh actual HMI progress** and
automatic refresh perform only authenticated loopback reads; they cannot
generate a batch, restart equipment, invoke a model, send/retry mail or record
recipient acknowledgement. They follow separately authorized administrator
operations as their receipts arrive. ACS `Succeeded` means service processing,
not inbox delivery or reading. This observer is separate from the mutation-
capable Normal/health-only/explicitly armed low-chlorine generator and never
replaces those runs' receipts.

The additional **Low chlorine: real case and one test email** scenario is
disabled by default. Launching with `--allow-workflow-test` explicitly arms this
mutation-capable path; it is not permission to enable background workers or
send to a different recipient. It additionally requires a reviewed published
policy with Monitoring enabled and the existing approved recipient unchanged.
Publishing that policy does not activate the runtime or expire the setting
after one run. Save, approval and append-only publication must use the authorized
administration API/UI, with revision checks and the actual assigned human actor;
the harness cannot impersonate an approver or bypass missing delegated consent.

This scenario generates three complete process snapshots with chlorine at half
the published positive minimum, plus three HMI health records. Other configured
measurements remain in limit. Existing IQ history remains visible. After exact
ingestion verification, the fixed probe invokes the installed
`MonitoringWorkflow.tick()` once with the real evidence/context snapshot and
actual installed assessor, then reads the actual Cosmos task, case and outbox.
No background scheduler thread starts. A newly selected policy with no unrelated
active tasks or consumable outboxes is required to avoid backfill or consuming a
different notification; this is a workflow-ownership guard, not an empty evidence
window. The run is not automatically replayed.

Before any case is created, actual potential-concern citations must select only
the authorized low-chlorine condition; citations that would create additional
case groups stop the test rather than filtering or rewriting the model answer.
Exactly one newly committed low-chlorine case/outbox permits one call to the
existing application email sender. The normal durable lease, stable operation
identity, and bounded status reconciliation remain in force. Failed or uncertain
submission is never automatically resent. Historical/advisory stages and
equipment control remain unexercised; native security is not an all-clear.

The receipt distinguishes the persisted preliminary case, email submission,
provider operation status, and inbox receipt. `Succeeded` is provider send-operation
success, **not recipient delivery**. A successful provider operation leaves
`passed: null` and `awaiting-recipient-confirmation`; only an explicit
**Confirm I received the matching test email** action records an operator-reported
receipt and completes this end-to-end expectation. That confirmation names the
current run/case/message/operation, writes only the local receipt, and cannot
resend email or resolve the incident. It is not independently verified delivery
telemetry. New generation is held while this matching recipient confirmation is
pending, so another run cannot bury the outstanding receipt. Showing a receipt
remains GET-only and cannot confirm delivery.

On 2026-12-16 at 23:26:38 UTC, the signed-in, assigned administration flow published
version 3 with only `monitoring.enabled` changed from false to true. Save, approval
and publication used revisions 8, 9 and 10; version 2 remains immutable. An independent
installed-runtime read verified unchanged limits, recipients, lookback, freshness
and included plant context, the same pinned agent v4/runtime revision 36, paused
workers, and the still-pristine workflow. This configuration publication alone is
not a recorded case/email delivery acceptance.

The approved live run `992b2582-1e70-47d7-bd25-861376217e28` then ingested and
exact-content verified all six generated records. At 23:33:53 UTC the actual
agent v4 assessed three chlorine readings of 0.1 mg/L against the unchanged
0.2 mg/L minimum, with normal tank level and pump status, and returned a validated
medium-severity `potential-concern`. The real workflow committed task
`0837207d-c05b-5242-88a0-5ac8fc07d6d8`, preliminary case
`e9b29284-9750-5e46-8af0-ae1f841fc9d9`, and outbox
`0ef5a1ae-6145-572d-86d3-562bf3439953`.

There was exactly one email submission attempt. Operation
`ace57b08-eece-5123-b470-7c31986c55a1` reported `Succeeded` after two status reads
by 23:34:22 UTC. An independent installed-store read verified the completed task,
one case, one outbox and one submission attempt; only the expected Monitoring
workflow fingerprint changed. All other protected document fingerprints matched.
The same policy cannot replay this one-shot path, and the local harness was
restarted with further case/email testing disarmed. Workers remain paused.
At that checkpoint inbox receipt was **unverified**, so the local run correctly
remained `awaiting-recipient-confirmation` with `passed: null`, not falsely delivered.
The user subsequently confirmed receiving the email with the matching case ID.
At 23:39:17 UTC this explicit operator-reported receipt was saved locally against
the exact run, case, message and operation; the bounded test became `completed`
with `passed: true`. No email was resubmitted. This is a recipient's reported
receipt, not independently verified delivery telemetry or incident resolution.
Published policy v3 remains unchanged; automatic Monitoring remains paused.

### Existing operational-case continuation

The optional `monitoringFollowup` parameter on `infra/evidence-rollout.bicep`
adds a separately scoped manual continuation; an empty parameter leaves it off.
It binds one existing case, its published `configurationVersion`, the existing
`agentEndpoint`, and immutable `historicalAgentVersion`, `coachAgentVersion`,
`coordinatorAgentVersion` and `exposureAgentVersion` values. Its `emailEndpoint`,
`senderAddress` and `recipient` must retain the existing approved sender boundary.
This setting does not enable either background worker or grant an identity access.

The continuation must invoke all four respective prompt agents, not substitute a
diagram animation or count a deterministic guard as an agent call:
`target-plant-assessment` performs bounded, actual `utility_iq_read` calls;
`target-operator-coach` assesses applicability of the actual approved procedures;
the Response Coordinator and Exposure Assessor each consume validated, scoped
results. The historical reader retains its complete-history gates. Missing
history therefore remains `insufficient-evidence`, and an unrelated approved
failed-login procedure can legitimately be `not-applicable` to low chlorine.
Neither result permits invented operating steps or an unsupported healthy verdict.
The Coach's separate `operational-evidence-review-only` scope does not relax its
legacy security-case admission rules.

Diagram steps 7 and 10 have different notifications. The original case/outbox
commit permits the initial concern notice at step 7. A validated, persisted
assessment update permits one distinct **assessment ready for human review**
notice after step 10, without requiring the later human decision first. Step 11
is the authenticated person's review of those exact saved source/findings hashes
and workflow revision in native administration. An email service receipt is not
inbox arrival, human approval, remediation, recovery or resolution. The harness
cannot submit a human decision.

Existing-case execution is separately armed and must never rerun Generate,
Monitoring, or the initial email. A verified installed-runtime continuation
readback can be attached to the original local receipt without changing its
initial assessment or recipient confirmation. Showing that saved receipt remains
read-only; it is not evidence that the later agents ran until their actual
persisted invocation and tool-call records are present. Definition reconciliation
alone is likewise not live end-to-end acceptance.

**Live continuation checkpoint (17 December 2026).** Ready app revision
`ca-swutgt-evidence--0000038`, source
`c6dfaeb88e8af7f496a91a3350969f428b063583`, attempted the original case once.
Historical Plant v1 returned two actual Foundry responses and performed one
actual IQ read containing three process records. Its final output failed
coverage/citation validation, leaving the continuation `held-unknown`.
Coach, Coordinator and Exposure have **not** run. No assessment-ready notice or
human decision was submitted; the original case and initial email remain intact.

The pre-agent history packet incorrectly rejected the Monitoring concern's
point interval (`activityStart == activityEnd`) before querying history.
The source correction permits bounded Monitoring point events, requires distinct
real predecessor/successor polls for continuity, and preserves strict cyber
interval admission and all coverage/citation gates. This correction does not
release or replay the existing held attempt. Its rejected final output was not
retained locally, and a read-only retrieval of the exact response returned HTTP
404 (`store:false`); response IDs/hashes and the actual IQ transcript remain.
An explicitly authorized, audited recovery must preserve this failed attempt
and cannot silently replace its inputs or manufacture an accepted result.
The operator subsequently chose **Keep the case held**. No retry or further
rollout was authorized; this decision is not a review or approval of findings.
The later explicit request to finish end to end superseded that hold decision
for one bounded, audited recovery attempt. Recovery authorization is separate
from the final authenticated human review: it cannot approve findings, replay
the initial alert or discard the rejected attempt.

**Recovery checkpoint.** Revision `ca-swutgt-evidence--0000040`, source
`e6d1bb79fb8ff58da0a1f8d6ede1c7cfd82a4281`, authorized recovery at workflow
revision 15 with the exact native rejected attempt retained unchanged. The new
Historical execution returned two actual responses and one actual IQ read, but
its final model reply claimed `observed-operational-anomaly` despite five
checked coverage gaps and partial IQ. Validation correctly rejected that claim
and its unsupported causal explanation; the exact untrusted reply is retained.
Workflow revision 20 is held. The other three roles, second notice and human
review are still unperformed at this checkpoint. The remaining third Historical
request is available only within the existing six-request recovery budget, not
as another fresh assessment or permission to accept the rejected claim.

Maintenance-only `authorize_recovery(revision, sourceSha256, followUpSha256,
authorization_reference=..., reason=...)` binds the server-produced hash of
the exact rejected attempt. There is no public recovery route. The fixed-case
administrator probe requires separate explicit arming and records the actual
task-request reference, not a fabricated reviewer identity. Authorization
preserves the original attempt and its charges and makes no model call or send;
the separately reserved `run` performs the one new bounded attempt. Uncertain
external outcomes, later stages, existing notices/review, concurrent changes and
a second recovery are rejected. Future rejected Plant replies are retained
bounded and explicitly untrusted, never substituted as accepted findings.
Cosmos can normalize integral floating-point values to integers. Recovery binds
the exact native stored-record hash and independently verifies the reconstructed
original transcript against its saved request/IQ hashes; it never replaces the
archived native record. Fresh packet and IQ canonical JSON strings are retained
alongside their hashes so numeric serialization cannot invalidate later checks.

Maintenance-only `authorize_historical_correction` uses the same revision,
source and server-produced follow-up hash bindings. It permits one actual third
Historical response within the existing recovery reservation, with its exact
packet, IQ transcript, rejected text and validation feedback. Tools are disabled;
the correction instructions require `insufficient-evidence` when checked
gaps/partial IQ already require that outcome, and application validation rejects
any other outcome. The response is still generated by the pinned agent. Neither the prior reply nor
its input is rewritten. The three remaining role requests share the original
six-request cap. This adds no browser route, new recovery or human approval.

**Corrective-request checkpoint.** Exact source
`af958d3fd0d3737e96a60c00a2716fce5810c641` passed full validation run
`49974397282` and was deployed as ready revision
`ca-swutgt-evidence--0000041`, preserving existing configuration, identity,
ingress and disabled workers. Third-slot authorization was saved at workflow
revision 21. Its single execution received an explicit Foundry HTTP 400;
read-only production verification found workflow revision 24 `held-unknown`.
The recovery has three submitted Historical requests, but only its two earlier
response receipts, and still exactly one IQ read. No accepted Historical
finding, downstream role invocation, assessment-ready notice or human decision
exists. The original case and initial notification remain unchanged; both
rejected attempts and the correction audit are retained. The actual held
receipt is attached to the original test run. The third slot is consumed
conservatively: an HTTP error does not permit replay, a fourth Historical
request, a larger budget or automatic human approval.

At the initial diagnostic checkpoint, the HTTP 400's specific cause was
**undetermined**. The transport captured
sanitized failure metadata, but the follow-up trace discarded it; there is no
response ID for the failed third request. A source-only correction now preserves
HTTP status, an allowlisted error code, a validated request ID and diagnostic
status for future failures, never raw provider text. It does not change the
corrective request, release the held attempt or refund its charge.
Read-only checks found only network events in the WaterGuard workspace at the failure
time. The account's existing policy-managed provider diagnostics target a
governance workspace, whose query was denied by the current private-link scope.
No logging, network permissions or governance configuration was changed.
An authorized operator needed the existing provider error/correlation
details for 17 December 2026, 04:29:27-04:30:00 UTC before a request-shape fix can
be justified. At that checkpoint, the end-to-end use case was blocked, not resolved.

**Confirmed HTTP 400 cause.** After the user's explicit direction to fix the
failure, source `609c222ee027e341a791cbd1f7b24e1d91c888d9` passed full export
validation `49999592253` and was deployed as revision 42 with existing settings
preserved. One separately authorized administrator diagnostic submitted the exact
saved failed request without reopening or changing workflow revision 24.
The provider returned `invalid_payload`, parameter `text`, with
`Not allowed when agent is specified`; request ID
`fa9105bc-39c3-40ca-a1e5-895eb9c957d8`.
The incompatible per-request `text` output-format override was also present in
the follow-up Exposure adapter. Both overrides are removed: requests retain the
immutable `agent_reference`, its configured output format, the supplied review
instructions, and normal strict application validation. Exposure already supplies
the exact expected outcome and gaps in its base request. No agent definition,
evidence gate, workflow charge or human-review requirement is relaxed.
The diagnostic is not an accepted case finding and cannot submit a notice or
human decision. The fixed-case administrator probe has no public diagnostic
route, permits only one request per operator intent, and verifies unchanged
case/workflow and protected records. A repaired-request diagnostic can change
only the proven incompatible protocol fields and must validate any returned candidate
without promoting it to case findings.
Legacy request bytes, including the forbidden field, remain reproducible solely
for verifying the saved authorization/transcript audit. They are never rewritten
as though the repaired request had originally been sent. A pending authorization
bound to that old wire format cannot run. Offline verification against the actual
held revision 24 confirms its audit still passes.

Removing the forbidden override exposed a second provider validation error:
`invalid_value` for `input[0]`, whose supported alternatives include `message`.
The confirming diagnostic request ID is
`611ec632-32e4-4563-8fd0-5e9081119459`; workflow revision 24 and protected
records remained unchanged. The corrective transcript now explicitly types
new user/developer messages as `message` with `input_text` content and replays
the exact retained assistant output message, rather than inventing a loosely
typed assistant item. Text, citations, roles, packet, IQ transcript and immutable
agent pin remain unchanged. Legacy audit reconstruction retains the original
wire representation rather than rewriting the failed record.

**Verified provider repair.** One independently hash-checked typed-request
diagnostic returned HTTP 200, request ID
`92393399-f200-4a88-8742-caf51a32ee46`, response
`resp_03cc19491d60fd6c016b2397138cbc87d18d9917b13a1d003f`.
The installed strict Historical validator accepted `insufficient-evidence`.
The exact repaired input SHA256 is
`d48a9a9148e48ba3278182618fad34d70071a8047886d04e4fb10da6644726f4`.
This verifies the complete wire-format fix, not an accepted case result:
workflow revision 24, its case, initial email and protected records were unchanged.

The user's subsequent instruction to fix HTTP 400 authorizes a separate,
maintenance-only `authorize_protocol_repair` for that exact hash-pinned failed
attempt. It is not an Azure quota change or a refund of the third request.
Authorization preserves the complete original attempt, reconstructed and checked
against its original hash while sharing unchanged evidence/audits to stay within
the existing Cosmos item-size bound. A separately reserved run charges one new
fourth Historical request to the daily budget, disables further IQ calls and
uses the verified typed correction with the original packet and rejected reply.
All three previous request records, including the HTTP 400, remain unchanged.
There is no second protocol repair, browser repair route, automatic replay or
promotion of diagnostic findings. Only a genuinely returned, validated response
can continue to the three remaining pinned agents. A distinct assessment-ready
notice still requires all four actual stages and saved findings; authenticated
human review remains a separate required decision.

**Actual four-agent execution.** Source
`4f4fb784e086a5a432ee96118aa6a71db44cf8b4` passed complete export validation
`50007534941` and was deployed as ready revision 44. Protocol-repair authorization
was committed at workflow revision 25. Subsequent readback at revision 33 confirms
the fourth Historical response and all three remaining actual pinned-agent calls:
Historical `insufficient-evidence`, Coach `not-applicable` with no invented
checklist, Coordinator `coordination-brief`, and Exposure `reviewed-gaps`.
The original third-request HTTP 400, original case, initial email, IQ transcript
and protected records are preserved. An administrative connection closed before
the final draft/outbox save; the four completed stage results remain persisted.

Maintenance-only `finalize_completed` handles precisely that final-save
interruption. It requires the exact source/revision/follow-up hash, an expired
execution lease, the audited successful protocol repair, and all four genuinely
completed, hash-checked results with matching agent pins and actual response
receipts. It rechecks current historical sources and atomically saves the
review package and single pending outbox, preserving every stage unchanged.
Its explicit task-reference audit records zero additional model requests and
zero IQ-tool calls. Active execution, missing/changed results, existing
findings/notice/review, concurrent updates and repeat finalization are rejected.
It cannot send an email or submit a human decision.

**Review-ready checkpoint.** Exact source
`12b213cc3ff5b23af4f15930d2b63656da67d083` passed complete export validation
`50012085315` and was deployed as ready revision 45, preserving all existing
environment values, identity, ingress and disabled workers. After the expired
lease, workflow revision 34 atomically saved the four unchanged actual results,
review draft and pending outbox, with zero new model requests or IQ-tool calls.
The findings SHA256 matches the independently checked actual-stage draft:
`685b90b4ecefd37a88cf7b9f38a81f272b4bdf9d3472a5c3bf52d1a70c11c0e2`.

Workflow revision 36 records one submitted assessment-ready notification,
message `e4582f6d-f927-5c37-ba14-6dd53dbf0f7f`, ACS operation
`17f9358e-c9d2-53d2-849f-b68e236d7aff`. Its submission receipt reports
service status `Running`; inbox delivery is not confirmed, and there is no
automatic resend. This is the distinct step-10 notice, not the initial alert.
The actual receipt is attached to the original test run. All four respective
agent invocations are verified; the case, initial email and protected records
are unchanged. Native status is `awaiting-human-review`, `canReview=true`,
`canRun=false`, `canNotify=false`, with no human decision submitted.
The signed-in authorized person must review the exact saved findings in
[native administration](https://ca-swutgt-evidence.orangewave-0309e8b9.westus3.azurecontainerapps.io/administration/#monitoring-followup/utility-demo-001/e9b29284-9750-5e46-8af0-ae1f841fc9d9).
Neither successful agent execution nor the notice is approval, an equipment
action, confirmation of current water safety, or case resolution.

Progress is based on external receipts, not animation timings: upload submitted,
exact record content queryable, and installed assessment submitted/completed or
failed. Ingestion acceptance is not query visibility. The harness verifies all
submitted IDs/content before assessment and checks that this run's generated
process IDs and three fresh HMI health IDs are included in the actual context.
**Existing records are allowed.** IQ and the assessor keep their real authorized
source/time scope, including earlier process/health evidence and its freshness
or coverage limitations. The harness does not filter to the new run's IDs,
purge history, rewrite timestamps, or require an empty assessment window.
Missing current-batch records, query/source errors, mapping failures and
truncation remain explicit failures rather than silently accepted complete reads.

Health-only generation does not establish that the real assessment window has
no plant readings. If earlier plant readings are present, the actual outcome may
differ from the isolated missing-readings expectation. That expectation is marked
**context-dependent**, with `passed: null`, not falsely passed or failed; the
actual validated result is still displayed. When no plant observations exist,
the original missing-readings assertion remains testable. The receipt and
readable summary separately count generated records, existing returned context
and total assessed process/health records. Model-invocation metadata follows the
actual production evidence gate, not the selected scenario.

An uncertain upload or assessment is not automatically repeated. **Generate
test data** explicitly starts a fresh run after the current run has finished,
using a new run UUID, event IDs and current timestamps. There is **no 15-minute
wait between completed tests**. The production assessor's published lookback
(currently 15 minutes) still applies to its evidence selection, not as a test
cooldown. Earlier receipts blocked under the former empty-window policy remain
unchanged; the UI explains that the restriction has been removed. Showing those
receipts does not resume/replay them automatically.

A new generation clears the previous result immediately.
**Show test result** reads the **current generated run's** progress/result,
including while ingestion or assessment is pending; it never submits records or
starts another assessment. After a reload, it reads the latest current receipt.
Previous run receipts remain on disk, not substituted for a pending new result.

Only one run may be active. Submission names the previously observed current
run UUID (or null for the first run), so stale/repeated requests and concurrent
tabs cannot create duplicate batches. An HTTP 409 reads the winning current run
without resubmitting. Older in-flight progress responses cannot overwrite a
fresh generation. If a submission response is lost, the previous receipt cannot
be presented as the new run's result; no automatic retry occurs. Repeated
**Show test result** reads maintain one progress-polling timer.

On harness startup, the most recently written receipt is restored without
executing any cloud operation. A malformed latest receipt stops startup rather
than silently dropping run ownership. A restored nonterminal run is marked
interrupted, blocks generation and is never resumed/replayed automatically;
the operator must verify its actual outcome before further testing.

Below the always-visible run status, results have two independently expandable
sections, both collapsed initially. **Readable summary** has **Section**,
**Meaning**, and **Data** columns covering inputs, verified ingestion, the actual
decision, time-ordered measurements, IQ context, knowledge, citations, integrity
checks and evidence limitations. An expandable timeline shows observed
checkpoints in UTC. **Raw JSON** preserves the complete receipt. Expanding or
collapsing a section does not submit data or invoke an assessment. Progress
updates preserve each section's open/closed state; missing results remain
explicitly unavailable. Both views describe the recorded test, not current
plant state.

The actual-test diagram distinguishes a **completed insufficient-evidence
assessment** (solid amber, selected terminal branch) from steps still waiting
and from workflows **not exercised** (gray). A visible outcome banner and
highlighted recorded route identify the end state; neither imply a healthy
plant, a model call, or a persisted case/notification. Completion and elapsed
time describe the recorded test attempt, not full accelerator workflow coverage.

There is no public on-demand assessment API. For this administrator-only first
slice, a fixed external probe runs in memory through the existing Container Apps
diagnostic console. It verifies installed source hashes and invokes the
unmodified `FoundryAssessor.evaluate` with actual `MonitoringContext` and
`UnifiedIQReader` results and the app's managed identity. It neither edits
installed modules nor substitutes a prewritten model response. This is
**ingestion/IQ/process-assessor acceptance** for normal/health-only tests, not scheduler, persistent
case/outbox, historical-agent, native-security or email end-to-end acceptance.
When required plant readings are missing or unusable, the existing production
assessor returns a validated `insufficient-evidence` result **before any Foundry
model invocation**. The test does not bypass this guard or invent an AI response.
A passing isolated missing-readings test means the guard rejected an unsupported
healthy verdict, not that the plant is healthy;
the UI shows the evidence gap rather than a green normal-operation result and
records `modelInvocationPerformed: false`. HMI health alone cannot establish
plant measurements, full collection history, equipment connectivity or security
health.

The UI labels unexercised branches explicitly. For normal/health-only tests,
configuration/workflow document fingerprints must remain unchanged around
assessment. The explicitly armed low-chlorine path permits the recorded
Monitoring workflow writes only; configuration and all other protected workflow
document fingerprints must still match.

Detailed internal spans are not added to the main accelerator path. While the
probe is running, the UI shows one combined IQ/assessment-running state rather
than claiming to observe internal tool-call progress. The complete result,
source citations, IQ coverage and before/after fingerprints are stored in the
local run receipt, not published as approved utility knowledge.

### Live checkpoint: 16 December 2026

The harness's actual SDK request path and browser mode separation are covered
by offline regression tests. Live read-only checks verified the reviewed
configuration version 2, installed Monitoring agent version 4, revision 36,
matching installed source hashes, private endpoints, parked site VMs and an
empty process assessment window.

The live upload for run `e432c101-6386-4f61-8cfe-a188b0a43595` was rejected:
the operator token lacks permission to ingest into
`dcr-6b60c18bddfd4ea290b24e60eb91bd0d`. A subsequent private query found **0 of
the 6 submitted event IDs**. No actual model assessment was submitted. This is
an explicit deployment prerequisite, **not a passed accelerator acceptance
test**.

An authorized administrator must separately approve the operator's
`Microsoft.Insights/Telemetry/Write` data-plane permission, normally the
**Monitoring Metrics Publisher** role, scoped to this existing DCR only:

```text
/subscriptions/cdc3a3af-3639-47eb-89d6-31497f8b169f/resourceGroups/rg-swutgt-u001-data/providers/Microsoft.Insights/dataCollectionRules/dcr-target-evidence
```

The harness does not grant this role or broaden tenant/subscription access.
After authorization, rerun with fresh timestamps and retain the new receipt;
the failed receipt is not replayed or relabeled as successful.

The operator subsequently explicitly approved this DCR-scoped assignment and
a fresh normal-operation run. Deployment `target-test-ingestion-20261216`
succeeded; direct ARM verification confirmed **Monitoring Metrics Publisher**
at this DCR only. Its reviewed what-if contained one role-assignment creation;
all 47 unrelated resource entries were ignored, not modified.

The reproducible access template is
`tools/accelerator_test/operator-access.bicep`, separately compiled in CI and
excluded with the rest of the harness from the production image. It accepts
the approved operator's object ID/principal type, fails outside the fixed
WaterGuard tenant/subscription/data group, and declares only this DCR role
assignment. It neither persists an operator login name in source nor adds a
subscription-wide grant. Compile with the repository-pinned Bicep tool, review
the resource-group what-if, and deploy incrementally to the exact data group
only after approval. The harness server never executes this access template
or grants permissions itself.

### Synthetic Sentinel-flow test preparation

This is a distinct scenario, not a relabelled audit-derived HMI case. The
external generator `sentinel_failed_logins_with_plant` plans five synthetic
HTTP-401 audit records in **20 seconds**, with 31 process snapshots and 31
HMI-health records across 15 minutes. It reuses the collector envelope, plant
simulation and approved policy-limit checks without changing the existing
audit-derived fixture.

The existing native KQL requires five distinct failures with both
`TimeGenerated > ago(5m)` and an eligible `ObservedAt`. The earlier fixture's
first and last failures are exactly five minutes apart and its source window
was backfilled: it cannot be reused as a live trigger for that rule. A compact
recent burst provides detection headroom, but ingestion latency and the actual
rule schedule still determine whether Sentinel detects it. A missed window
must remain a timeout/failure, never a manually fabricated incident.

The new fixture's initial batch contains 47 records: five audit events and
21 process/health pairs, including ten minutes of before-history. Its final
20 records are ten process/health pairs over the next **five real minutes**.
Those are planned synthetic timestamps, not observed live equipment data.
`due_records` excludes future timestamps; it neither uploads data nor tracks
already-submitted records. A future executor must maintain exclusive batch
intents, exact-content ingestion verification and no uncertain-upload replay.
The eventual Historical query may select a subset of the 15-minute fixture
according to the actual incident interval; report its real coverage rather
than claiming all 31 snapshots were assessed.

Preparation performs **read-only** fixed-scope Azure calls, reads the installed
published policy and writes one new exclusive local manifest:

```powershell
.\.venv\Scripts\python.exe -m tools.accelerator_test.sentinel `
  --azure-config-dir .local\azure-admin-auth-ecaea45 `
  --cli-python "C:\Program Files\Microsoft SDKs\Azure\CLI2\python.exe" `
  --output .local\sentinel-flow-20261217
```

Use a new named directory for another preparation. This command has **no**
upload, incident creation, deployment, notification-send or worker-invocation
operation. The saved plan ages out and is not an executable/replayable intent.
It preserves the exact source records, configuration version/hash, staged
event IDs and observed native-rule readiness. It cannot certify automation
binding, private connectivity or actual execution simply because an automation
resource exists.

At **21:36:50 UTC on December 17**, the exact WaterGuard rule
`cc350529-ac4a-5943-9c92-5922b5d79f58` was enabled, matched the committed KQL,
used a five-minute frequency/lookback and had incident creation enabled.
The WaterGuard workspace's complete automation-rule response contained **zero
rules**. Preparation `37441530-5b5d-4cc7-aa52-f0bab025cb72` used actual
published configuration 3, hash
`27c0dc6be94c91a8c6d348669b7b169836a118ef83cd07b1e511180223033842`.
All seven integration stages remain `not-executed`.

Pass `--sentinel-preparation .local\sentinel-flow-20261217\preparation.json`
when launching the existing external harness to expose the separate
**Sentinel flow: synthetic fixture and Azure readiness (not executed)** view.
It shows 67 planned / zero uploaded records, the actual readiness blockers and
no completed incident, notification, model or worker stage. Generate is disabled
for this view; its authenticated GET cannot start or replay the missing flow.
Existing HMI receipts remain available as a different scenario.

**Required before full Azure execution:** implement/review declarative
Sentinel automation/playbook and authenticated private durable dispatch.
Sentinel owns the initial labelled cyber notification; the worker owns the
separate final impact update, without creating a duplicate initial notice.
Notification failure must not discard the dispatch. Retrieve actual linked
alerts, entities and supporting evidence, not just the existing incident
metadata reader. Bind the run to its actual native incident/evidence and verify
duplicate-delivery handling, protected-case preservation, bounded model budget,
both notification operations and paused/parked state. No human approval,
equipment action or automatic resolution can be inferred from this preparation.

### First successful actual normal-operation test

Run `fc3f2c82-ac5f-491f-aac7-6af52d12f26b` **passed** on 16 December 2026:

- Six real-contract synthetic records (three plant snapshots and three HMI
  health records) were submitted once at `18:30:16Z`; all six exact IDs,
  payloads and source timestamps were queryable by `18:32:33Z`.
- Actual Unified IQ returned `available`, without coverage gaps/source errors.
  The installed Monitoring agent version **4**, using reviewed configuration
  version **2**, returned validated **`no-concern`** at `18:33:13Z`, with nine
  metric-reading citations from this run's three process snapshots and no
  result gaps.
- The actual summary was: "Pump is running and filling the tank with stable
  chlorine residual and tank level within configured limits; no operational
  concern detected in the recent 15-minute window."
- Before/after configuration and workflow fingerprints matched. Revision 36,
  its immutable image and managed identity remained unchanged; all six site
  VMs remained deallocated. Scheduler/case workflow, historical assessment,
  native-security coverage, email and equipment actions were not exercised.

The earlier post-grant attempt
`864dd6c8-2462-42d7-b656-cb8db159e62c` was still rejected by ingestion while
the new role was propagating; a private query confirmed 0/6 IDs. The successful
attempt followed a 10-minute-30-second propagation allowance, verification that
the token matched the approved operator/tenant and effective DCR data actions,
and a silent token refresh without changing sign-in identity. No uncertain
upload was replayed, no additional permission was granted, and the failed
receipts remain intact.

The full observed result, IQ package, event mapping and fingerprints are in
`.local/accelerator-test-runs/fc3f2c82-ac5f-491f-aac7-6af52d12f26b.json`.
The separate local access/acceptance receipts are under
`.local/accelerator-test-access/`. The open harness visualization displays the
actual result, not a browser-simulation outcome.

### Actual missing-plant-readings test

Run `3add1a43-2b1a-4079-b840-76121a04e647` **passed** on 16 December 2026:

- The isolated process and health lookbacks were empty before submission.
  Exactly three collector-format HMI health records, and **no plant records**,
  were submitted once at `19:37:16Z`. All three exact IDs, payloads and source
  timestamps were queryable by `19:37:27Z`.
- Real Unified IQ returned `partial`: health had three fresh, timely records;
  process had zero records and `no-records-in-window`. No unexpected source
  errors or truncation were accepted.
- At `19:37:57Z`, the unchanged installed production assessor returned validated
  **`insufficient-evidence`**, zero plant observations/reading citations, and
  three `reading-missing` gaps: `pump-01 / PumpState`,
  `tank-01 / ClResidual`, and `tank-01 / TankLevelPct`.
- Configuration version **2** and installed assessor agent version **4** were
  pinned and source hashes verified. The production missing-evidence gate
  returned **without invoking the Foundry model**; this is real
  ingestion/IQ/guard acceptance, not an AI inference test.
- Before/after configuration and workflow fingerprints matched. Read-only
  post-checks confirmed revision **36**, the same immutable runtime image and
  all six site VMs deallocated. No case workflow, native-security assessment,
  email, equipment control or plant VM operation was exercised.

The durable local receipt is
`.local/accelerator-test-runs/3add1a43-2b1a-4079-b840-76121a04e647.json`.
The result proves that present HMI health did not produce a false healthy
verdict when plant readings were absent. It does not demonstrate a real PLC
outage or diagnose why readings would be missing at a physical plant.

### Consecutive tests with existing IQ context

After removal of the test-only empty-window restriction, two distinct real
health-only runs completed on 16 December 2026:
`aa455018-a98f-4a06-991c-62d7f04ee6d6` at `20:31:20Z` and
`f180a11d-13c1-4772-9bb1-c4add314ecdc` at `20:35:12Z`. The second
attempt started at `20:31:26Z`, about six seconds after the first completed,
without waiting for earlier records to age out.

The second run verified its three new HMI health records and returned all three
first-run health IDs as existing IQ context: **six health records total**.
The actual Monitoring window was `20:20:04Z` to `20:35:04Z`, preserving the
published 15-minute scope. Three new health records were fresh; the earlier
three were marked stale but remained visible as context. No plant observations
were present, so the unchanged production safeguard returned
`insufficient-evidence` with the three required measurement gaps and no model
call. Both outcomes met that applicable missing-readings expectation.
Configuration version 2, agent version 4, revision 36 and before/after workflow
fingerprints remained unchanged. This verifies history admission and actual
evidence-gate behavior, not a new AI-inference or security-workflow acceptance.
The complete receipts remain under `.local/accelerator-test-runs/`.

## Workspace navigation and cards

The light workspace uses an icon-and-label left navigation, grouped into
Observe, Understand and Review. It selects the existing Process overview,
Security & activity, IQ assets & history, Document review and Case drafts views;
the page heading and accessible current-page state follow the selection.
Process measurements, the read-only diagram and feed coverage remain separate
cards. At narrow widths navigation moves above the content and cards stack.
A keyboard skip link reaches the main workspace.

This is a presentation change, not new agents, Perception enablement, equipment
controls or authorization. Existing sign-in, freshness, source-error and
review-required states remain visible. `scripts/preview_evidence.py` renders a
clearly labeled disconnected layout preview with sign-in disabled; preview
readings are fixtures, not deployed telemetry.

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

Native Defender and Perception are explicitly **unavailable** in the legacy
four-family evidence API, not the separate Unified IQ read API above.
Existing native acceptance does not supply a live adapter, a new connector,
export authorization, or a Perception finding. Entra/MFA correlation and utility
assessments remain unavailable/not implemented. The separate network-diagnostic
increment below does not add native findings or identity correlation.

## Security signals increment: five existing feeds

**Deployed December 4, 2026.** The owner-approved app-only rollout of source
`80c7b60185ee2cfa0f2e88f48b5c3876a87ce1d0` reached ready revision
`ca-swutgt-evidence--0000005`. The immutable image is
`target-runtime@sha256:3fb0ce7b9297be0be5ba02de1edfe99f9cb602a235bdd09230ba805378c988f6`;
the exact-source image workflow, including actual OpenPLC validation, succeeded.
App identities, private ingress, all nine environment bindings, resources,
scaling and probes were independently verified unchanged.
The scoped read condition and four initially **disabled** candidate rules were
deployed; the existing native Fusion rule was unchanged.

**Activation update, 20:12 UTC December 4:** the owner explicitly approved
enabling all four candidates. A fresh IaC preview and independent readback
confirmed that only their `enabled` values changed to `true`. Queries,
five-minute frequency/lookback, thresholds, severity and incident settings
were unchanged, as were Fusion and the WaterGuard application. Matches can now
produce Sentinel alerts/incidents; no attack was generated to claim live
alert acceptance. There is no automatic containment, PLC action or new
connector. WaterGuard's native Sentinel incident adapter remains unimplemented.
The safe template default remains disabled: subsequent deliberate
reconciliation/recreation must explicitly preserve the approved
`deployDetections=true` and `enableDetections=true` state rather than
unintentionally reverting the current lab to the default.

At 18:49 UTC, read-only queries inside the deployed app using its own
system-assigned identity returned 94 Windows, 250 Linux, 250 firewall and 67 VPN
records in a 60-minute window, with no source errors. Linux/firewall hit their
individual limits. HMI correctly returned no records in that window; a separate
count-only check found eight permitted HMI audit records in the last day.
This is not continuous feed-health assurance: an earlier query had a transient
Windows source failure, and initial network visibility lagged the permission
update. Partial failures remain explicit; they are not silently empty sources.

The private page and committed JavaScript were checked against the live
revision. Missing and invalid bearer tokens returned HTTP 401 on the security
endpoint. Count-only scope checks returned no excluded network resources, but
the control reader also found none in that period, so **denial against an
existing foreign-resource record remains unproven**. Human authenticated browser
acceptance remains separate. No credentials were submitted or exported.
Refresh the existing WaterGuard page, sign in if needed, select **Security & activity**,
choose the evidence window, then **Load security signals**. The source filter
does not issue another query. Native Sentinel incident display, detector
enablement/tuning and full POC acceptance are not implied by this rollout.

Most of this increment is Azure-side configuration and the read-only WaterGuard
application, **not PLC/HMI control changes**. The existing collector already
supplies process and HMI audit; AMA supplies selected Windows `Event` and Linux
`Syslog`; existing firewall/VPN diagnostic settings supply `AzureDiagnostics`.
Do not install duplicate agents/connectors to obtain those same feeds.
Cosmos remains versioned context, not a periodic telemetry/security-log copy.

| Source | Available security evidence | Business / operational data |
|---|---|---|
| Windows | Selected Security records; configured logon, privilege, process-creation and audit-log-clearing events | Operator-desktop activity; no separate business-application feed. Configuration does not prove each OS audit policy is active or each event type has arrived. |
| Linux | Authentication and security-relevant service Syslog | Service starts/failures and runtime diagnostics supporting availability; not a business-system feed |
| Azure Firewall | Network, application and DNS diagnostics | Communication paths, destinations and allowed/denied access, not business transactions |
| VPN | Point-to-site connection diagnostics | Remote operator connectivity, not proof of HMI identity/MFA |
| HMI | Login attempts and audited operator commands, with actor, request ID, intent and HTTP outcome | Pump thresholds, chlorine setpoint, mode and override changes; acknowledgement is separate from independent PLC readback |
| Plant / OpenPLC | Timestamped read-only register observations | Tank level, chlorine residual, outlet flow, pump state, dosing output, thresholds, chlorine setpoint, mode and override; simulated water process, not physical sensors |
| Collection health | Heartbeats, audit cursor and collection errors | Data freshness/continuity, not equipment-health or water-safety assurance |
| Seeded utility context, not live-collected | Versioned context and source references | Asset inventory, tag/register mappings and candidate asset relationships; approval remains unverified |

Live telemetry and logs go to Log Analytics. Cosmos holds versioned utility
context. No customer, billing, ERP, work-order, maintenance-system or financial
impact feed is collected. The operational data above is not a full business
data platform or automatic utility-impact assessment.

### Historical security records during a compute pause

Already-ingested records reside in Azure Log Analytics independently of the
utility VMs and firewall. Stopping/deallocating those sources does not delete
their stored history. Windows uses `Event`, Linux uses `Syslog`, firewall and
VPN use `AzureDiagnostics`, and HMI audit uses `TargetEvidence_CL`.

Read-only Azure verification at **22:39 UTC December 4** confirmed records for
all five feeds in the preceding 24 hours while all six site VMs were deallocated
and the firewall had successfully deallocated with empty IP configurations.
The four tables each had **30-day Analytics retention and 30-day total
retention**, with no additional archive period. Workspace and custom-table
30-day retention are declared in `infra/workspace.bicep` and `infra/data.bicep`;
native tables currently inherit workspace retention.
This proves existing historical records are queryable while sources are off,
not that every final event was uploaded before shutdown or that data is kept
indefinitely. Locally queued/unuploaded events are not cloud evidence; inspect
and drain available collection queues before a planned stop when possible.
VPN gateways remain running and may continue producing connection diagnostics.

**The current WaterGuard UI/API security window is only 1-60 minutes.** This is a
query/display bound, not a deletion setting or the retention period. Use the
workspace's Log Analytics / Sentinel Logs with a longer time range to inspect
older records. No broader historical WaterGuard browser/API view is implemented by
this verification. An empty current-hour view must not be interpreted as lost
history, healthy equipment or the absence of threats.

Retain the workspace and evidence stores during ordinary cost-saving pauses.
Deleting/purging them or destroying their resource groups is different from
VM/firewall deallocation. Retention is not an independent backup; destruction
and restoration still require the separately reviewed export/restore plan.
Longer retention or archival would require an explicit policy/cost decision;
none was enabled or shortened for this check.

The new authenticated endpoint is
`GET /api/utilities/utility-demo-001/security?windowMinutes=15`. It uses the same
private HTTPS, delegated reader, tenant/utility authorization and
private-address-pinned Monitor transport as the existing evidence endpoint.
It accepts one 1-60-minute window, no resource IDs or arbitrary client KQL.
Five fixed families independently query Windows Security, selected Linux
authentication/service events, the owned `fw-site`, `vpn-site`/`vpn-cloud`, and
HMI login/operator audit. Native host IDs follow the configured active replacement
generation; retired hosts are excluded. HMI reuses the existing utility-scoped
audit query. Source, exact resource, category, payload bounds and UTC
timestamps are revalidated. Each returned record preserves observed/ingested
times, table/workspace, resource ID and a deterministic selected-field record
fingerprint; it is not presented as a native Defender finding.
Legacy messages and a labeled projection of structured AZFW protocol,
destination, action, DNS and rule fields are supported; structured records do
not silently become blank messages just because they lack `msg_s`.

**Security & activity → Load security signals** explicitly requests these five
feeds. It does not add background queries. A separate table and source filter
keep network volume from displacing HMI or host authentication records.
Windows selects configured Security IDs 4624, 4625, 4634, 4672, 4688 and 1102.
Linux selects auth/authpriv, warning/error severities and named Target/OpenPLC
systemd service context, rather than letting routine daemon samples consume its
whole result. These are source events, not automatically classified attacks.
All returned rows are available, at most 250 per family/1,250 total. Reaching a
limit is disclosed, not treated as complete history. Overlapping legacy/new
diagnostic categories are retained as source records, not counted as distinct
connections or attacks. Query failures discard that entire family and return
explicit partial coverage/HTTP 503 while preserving the other families.
Successful empty queries mean `no-records-in-window`, never healthy.
Raw diagnostic text is rendered as text, not HTML or instructions.
Logout, token expiry and window changes invalidate results and late responses.
Freshness is labeled **at query time**; this view is a historical snapshot.

Network records are not yet imported into IQ/case drafts, mapped to physical
assets, correlated with Entra/MFA, or promoted into attack/impact findings.
The existing four-family IQ/case contracts and their authorization are unchanged.
The source-only historical impact extension below assembles selected security
rows for that separate assessment handoff; it is not deployed or an expansion
of the interactive IQ/case-draft APIs.
Native Sentinel incidents/alerts still need a separately reviewed read adapter;
creating analytics rules does not make their results appear in Target.

### Declarative Azure changes and approval gates

`infra/security-configuration.bicep` is an additional checksum-packaged Bicep
entry point. `configurationApproved=false`, `deployNetworkReadAccess=false`,
`deployDetections=false` and `enableDetections=false` are the defaults.
It requires the exact configured tenant/subscription and an explicit new
approval reference; **an expired startup/maintenance approval is not sufficient**.
It does not start/stop VMs, modify routes, enable a connector, change equipment,
grant tenant roles, create licensing, or deploy application software.

For an approved access-only change, use the actual independently read workspace
name and adopted WaterGuard API managed-identity principal. The existing conditional
workspace reader assignment gets an opt-in `AzureDiagnostics` clause restricted
by the case-sensitive `_ResourceId` dictionary key to the three owned resources,
with case-insensitive ARM-ID comparison. Existing process/host permissions are
preserved. There is no workspace-wide Reader grant or security-table wildcard.
For each new principal or recreation, verify actual reads and foreign-resource
denial after the approved preview/deployment; control-plane success is not
proof of data access. The dated rollout note records the current read proof
and remaining populated-foreign-record test limitation.
Deploying the ordinary portal template with its default access parameters
does **not** opt into this permission; later access reconciliation must retain
the separately approved network opt-in deliberately.

For an approved detection-resource change, `deployDetections=true` prepares four
disabled Scheduled Sentinel rules using `infra/detections/*.kql`. Set the
independently verified active `replacementGeneration` for Linux source IDs:

| Candidate detection | Available source / lab threshold | Important boundary |
|---|---|---|
| Repeated local HMI login failures | At least 5 distinct `/login` POST HTTP 401 completions from one reported address in 5 minutes | Explicit utility/lab schema; duplicates deduplicated by EventId; intent/success and historical offline replay excluded; not Entra/MFA |
| Repeated Windows operator login failures | At least 5 deduplicated Security Event 4625 records on the exact operator VM in 5 minutes | Uses the existing `Event` table, not an assumed `SecurityEvent` connector; no inferred account or attacker |
| Repeated Linux SSH password failures | At least 5 deduplicated sshd `Failed password` records from one reported address on one current owned host in 5 minutes | Authentication facilities only; companion `Invalid user` records are not double-counted; no automatic compromise or account attribution |
| Repeated firewall-denied OT access | At least 5 distinct legacy network-rule denials from one parsed IPv4 source to plant:502 or HMI:443/8443 in 5 minutes | Only canonical `AzureFirewallNetworkRule` to avoid duplicate AZFW-category counts; conservative timestamp/message deduplication; not all protocols, NSG drops or same-subnet traffic |

These are deterministic candidate signals with initial lab thresholds, not a
production-tuned correlation engine. A normal setpoint change is not an attack.
Each rule runs every five minutes over five minutes when separately enabled;
late arrivals outside the scheduled window and split bursts can be missed.
No entity association, automatic response, playbook or equipment control is
configured. Enabled rules may create Sentinel alerts/incidents for human triage.
Existing default Fusion rules are not edited.
VPN records provide connection context; a normal connect/disconnect is not
promoted into an attack or an inferred association with an HMI action.

Rollout remains separate: review exact compiled artifact/diff and actual
resource/principal bindings; preview the access/rules scopes independently;
obtain authorization for any grants, image publication/application revision and
later detector enablement; verify the new private endpoint with the **actual API
identity**, source failure/denial states and human sign-in. Test candidate
detections using synthetic **query-local datatables**, not live failed-logon
bursts, firewall changes or equipment commands. Review log volume, table plans,
retention, query/ingestion/Sentinel costs and alert noise before enablement.
Budget alerts are not a spending cap. No live rollout is implied by these files.

### Entra and Defender readiness: still separate

The December 4 read-only inventory found actual selected host, firewall and VPN
rows, zero configured Sentinel data connectors and the default Fusion rule.
The presence of `SigninLogs`, `AuditLogs`, `SecurityAlert`, `SecurityIncident` or
`Device*` table schemas did not establish current ingestion; no rows were returned
for those families in the bounded inventory window. Zero alerts is not proof of
health. Successful private queries by the existing CLI reader do **not** establish
WaterGuard managed-identity access or a deployed UI.

Before any new connector, an authorized administrator must verify:

| Source | Documented requirements / actual acceptance still needed |
|---|---|
| Entra sign-in and audit | For the Sentinel connector, Microsoft documents Sentinel Contributor on the workspace, Security Administrator or equivalent on the tenant, and Entra diagnostic-setting read/write. Sign-in ingestion requires Entra ID P1/P2; other log types have their own licensing (ordinary audit can use a Free/O365 license; risky service-principal feeds require Workload ID Premium). Verify the intended licensed users/features, permitted categories, tenant-data export and costs; never infer readiness from one successful MFA sign-in. |
| Defender XDR alerts/incidents | Microsoft documents a valid Defender XDR license, Security Administrator or equivalent in the source tenant, workspace read/write, the XDR solution and same-tenant membership for connector changes. Check whether Defender-portal onboarding already manages the connector before attempting manual configuration or duplicating component connectors. |
| Defender advanced hunting / `Device*` | Raw event collection is a separate choice from incident/alert synchronization. Verify supported products, licensed/onboarded devices, exact tables, connector configuration, volume and costs. A ready VM Defender extension proves neither XDR ingestion nor an active WaterGuard findings adapter. |
| Native Defender for Cloud | Check the actual subscription plan, supported OS/onboarding and intended alert export/connector independently. Do not equate paid Defender for Servers, MDE/XDR entitlements, Sentinel onboarding and data collection. |

Entitlement, admin authorization, tenant export approval and actual current
findings remain **unverified prerequisites**, not simulated successes or grants
this increment makes. Minimize categories and retention after review; installing
new paid/security services, tenant-wide permissions and Perception remain gated.

Microsoft prerequisites checked against
[Entra ID to Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/connect-azure-active-directory)
and [Defender XDR to Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/connect-microsoft-365-defender).
Consult the current product docs and tenant configuration before live changes;
license availability and roles are not inferred from these repository files.

## Connected IQ context and history: source only

The **IQ assets & history** tab connects a versioned asset lookup, direct candidate
relationships and tag-associated process samples through
`GET /api/utilities/utility-demo-001/iq/assets/<assetId>?contextVersion=1.0.0&windowMinutes=15`.
This is the first read slice of Utility IQ, **not the full reasoning/document
retrieval platform or a live rollout**.

`target.iq.CosmosContext` uses only an SDK container's scoped point-read interface
for `context-<version>` with partition key `utility-demo-001`, matching the existing
`target/context` container and immutable publication format. It never queries
across partitions, lists documents, upserts or writes. The document's scope,
version, schema, canonical SHA-256, typed/tag bindings, bounded labels and
effective UTC date are revalidated. No `latest`, inferred active version, seed
fallback or reviewer-authority claim is accepted. Even submitted `approved`
metadata remains independently **approval-unverified**.

`target.iq.UtilityIQ` combines that context with the existing four fixed Monitor
KQL queries: 1-60 minutes of observations, one-day ingestion scan, 250 records per
family. **KQL runs in Log Analytics, not in this Cosmos DB for NoSQL account.**
Returned samples are chronological and retain minimized original citations,
observation/ingestion times, freshness and delivery. Pre-context observations
are marked `outside-context-validity`; other tag associations are
`review-required`. This is not complete history, interpolation, native security
finding retrieval or proven causal correlation. Failed families remain explicit
partial results/HTTP 503, not empty healthy results.

The API reuses the exact private origin, delegated reader and server-side utility
assignment. It accepts only one explicit bounded version/window; arbitrary KQL,
foreign scope and writes are rejected. The UI displays candidate mappings,
relationships, sample/citation tables and the actual fixed KQL plan as text.
Edits, window changes, sign-out and expiry invalidate its results; late responses
cannot restore them. Nothing is persisted in browser storage.

**The production environment factory intentionally does not configure the IQ
backend.** `create_app(..., iq_provider=...)` supplies an explicitly configured
server-side adapter for source integration/validation; the ordinary factory
returns HTTP 503 for IQ queries, without consuming seed data. Enabling it later
requires a separately admitted exact owned Cosmos container/private transport,
bounded runtime access, approved scope/configuration and newly admitted runtime
image. The existing context-publisher grant is **context publication only**, not
portal read authority or case-write authority. No grants, context publication,
cloud queries, deployment or restart occurred for this source slice.

Rich history, reviewed active-context resolution, durable cases/review/audit,
document retrieval and advisory roles remain separate unfinished layers.
The [document knowledge source slice](document-knowledge.md) now provides
bounded local document/entity-reference extraction and hash-bound cited review
previews; it does not enable reviewed publishing or live approved retrieval.

## Non-Perception live preparation: not yet deployed

An explicitly approved cloud-only rollout may supply
`evidencePortal.cloudOnlyDeployment` with `approvalReference`,
`keepSiteParked: true`, `credentialChanges: false`, `casePersistence: false`
and `perception: false`. It requires reviewed monthly costs and all existing
prerequisites except external credential-backup verification, which stays
unverified. It cannot carry a `liveTrial` admission or use cost deferral.
The portal checks that the four owned VMs and retained firewall are parked
before operations and after publication/hosting, and hosting must reuse
verified existing owned Entra access. Only the separately admitted context
read role is added; no secret access or native power operation is performed.
Ordinary native resume, trials and destructive recreation retain their full
backup gate. Cloud-only acceptance uses stored evidence, not fresh plant
telemetry, and does not establish backup/restore or full-demo acceptance.: not yet deployed
Use `deploy --reuse-existing-access` for this admitted hosting-only rollout.: not yet deployed

The runtime can now explicitly bind the existing Cosmos `context` container to
the IQ asset/history view. This is opt-in: both `EVIDENCE_IQ_COSMOS_ENDPOINT` and
`EVIDENCE_IQ_CONTEXT_VERSION=1.0.0` are required. Without them the IQ backend
remains unavailable. Direct REST point reads reuse the Monitor private-address
TLS connection, validate the managed `10.60.2.0/24` endpoint subnet before
obtaining an Entra token, reject redirects, and do not retry or fall back to
public SDK transport. Only `context-1.0.0` in `utility-demo-001` is readable;
responses are bounded to 128 KB and the existing publication/hash checks apply.
Submitted approval metadata still does not prove approval or active-version
authority.

`evidencePortal.iqContextRead` admits exactly `accountName`, `contextVersion`
(`1.0.0`) and `approvalReference`. Preflight checks the actual owned private
Cosmos foundation. The optional `evidence-portal` IaC path grants its existing
query identity metadata/item-read permission on `target/context` only; it
does not grant item queries, case access, writes or publication. Hosting
verification independently checks the configured endpoint/version and exact
Cosmos role definition/assignment.

For a rollout without cost deferral, supply `evidencePortal.monthlyCostPolicy`
in the existing complete on-demand estimate format. It is mutually exclusive
with `costReviewDeferredReference` and must pass the same reviewed, within-budget
monthly checks as protected resume; disposable waivers remain rejected.
Deployment receipts distinguish reviewed estimated costs from a deferral, and
neither establishes a spending cap or live acceptance.

The selected next trial is 60 minutes including recovery/acceptance, followed
by parking the four VMs/firewall. Case persistence and Perception remain off.
This source change is not a deployment or permission grant. Fresh tested image
and IaC artifacts, complete cost review, fresh retained-network admission and
explicit startup of the currently stopped VMs are still required before live
acceptance. Older pause receipts whose original states were all stopped must
not be rewritten to claim they were running.

Paused-firewall source upgrades use `firewall_power.revalidate_paused` only
after verifying the unchanged original plan/receipt, current retained traffic
policy, resource/VM generations, diagnostics and all-deallocated state. The
original receipt stays unchanged. A separate recovery receipt records the
original hashes and independently observed current-source plan; subsequent
guards check that provenance. Target/firewall IaC changes, prior running
intent, drift and replacement of a recovery receipt are rejected.

`scripts/live_demo.py` requires a separate exact four-VM startup admission,
the reviewed monthly policy, and final parking. It records a 60-minute deadline
before recovery, reserves the second half for cleanup, and does not reinterpret
old stopped-state receipts as running intent. All four matching VM generations
are parked in cleanup; the guarded native firewall rollback then parks the
firewall. Exceptions or expired acceptance time do not skip cleanup. A receipt
distinguishes acceptance-signal arrival from independently verified live
acceptance, and explicitly reports incomplete cleanup or a missed planned
deadline. Azure processing time and billing are not capped by this controller.
There is no implicit repeat trial, recurring schedule, case persistence or
Perception invocation.

An unchanged portal origin/API/reader policy can be redeployed with
`deploy(..., reuse_existing_access=True)` after independent existing-access
checks before and after hosting deployment. This path performs no Graph
permission regrant; it fails closed on access drift.

## Source-only case draft preparation: step 11

`target.case_handoff` prepares a minimized, source-cited **offline draft**, not a
live case service, reviewed finding, Utility IQ assessment or Perception adapter.
It accepts one input object containing `caseId`, `workspaceId`, `title`, `summary`
and 1-100 normalized `records` from the evidence contract. Case/workspace IDs
must be canonical GUIDs. The existing evidence normalizer rechecks utility,
asset, source, original record reference and timestamps; freshness/delivery are
recomputed rather than trusting supplied health labels. Duplicate citations,
empty queries, unsupported findings and supplied approval fields are rejected.

With the application on `PYTHONPATH`, prepare a new local file:

```powershell
$env:PYTHONPATH = (Resolve-Path site).Path
python -m target.case_handoff --input <local-input.json> --output <new-local-draft.json>
```

The output omits raw payloads, actor/session details and hidden reasoning, retains
original source locators and includes a SHA-256 of the exact draft content.
Human-authored title/summary are data, not instructions; do not put credentials,
tokens or unnecessary personal data in them. Structural validation and the
content hash do **not** verify source authenticity, remote record existence,
caller authority or an approved equipment relationship. Drafts always require
human review and never authorize external sharing or claim delivery.

Step 11 remains partial: authenticated case-write/review permissions, durable
cloud case/audit storage, conditional transitions and genuine Perception handoff
acceptance are not implemented by this builder. A future rollout must rebuild
and admit its runtime image after this application-source change.

### Case workspace and stateless preparation: source only

The portal source now includes a **Case drafts** view and
`POST /api/utilities/utility-demo-001/case-drafts`. This is stateless derivation
of authorized evidence, **not a case write**: the existing delegated
`Evidence.Read` / `Evidence.Reader` and server-side utility assignment apply.
All other non-read API methods remain denied. No case writer/reviewer role,
cloud store, grant, external send, agent or PLC control is introduced.

The exact request fields are `windowMinutes` (an integer string from 1 to 60),
`title` (1-200 characters), `summary` (1-2000 characters), and `citations`
(1-100 unique objects with `workspaceId`, `table`, `recordId`), with an optional
boolean `includeImpact` (default false). Whitespace-only
titles/summaries are rejected. Requests are capped at 32 KiB; duplicate JSON
fields, arbitrary query parameters, foreign workspaces/tables, measurements and
approval claims are rejected before any cloud query. The HTTPS origin and
bearer-token boundary remain enforced; no cookie authentication or CORS is added.

The server re-queries the four existing bounded evidence families, finds each
selected source locator, then reuses the draft validator with a server-issued
case ID and current UTC time. It does not trust browser-supplied records.
Incomplete source queries fail with HTTP 503; references no longer present in
the window fail with HTTP 409 and require refresh/reselection. The response
retains the original **structure-and-scope-only** validation and unverified
source-authenticity/review flags: retrieval through Monitor is not independent
proof of the underlying observation. Empty evidence is not a finding.

The workspace displays the minimized packet as text and permits an explicit
local JSON download, not case submission or authorized external sharing.
Changing selection, title, summary or window invalidates the prepared packet;
sign-out and session expiry clear the packet and author text. Late responses
cannot restore it. Automatic evidence refresh waits while preparation is in
flight; manual refresh still invalidates it. No draft or token is stored in
browser persistence.

This workspace/route is **implemented and locally tested, not deployed or
live-accepted**. The currently deployed image remains unchanged. Its default
version-one packet does not perform utility-impact assessment; the caller must
explicitly request the candidate version-two assessment described below. Durable review/history and approved
context must be implemented and authorized before claiming a reviewed case.

### Create-only case envelope and creation audit: source only

`target.case_store` adds an **unwired** Cosmos `target/cases` adapter. Its input
is the existing server-side normalized case contract, not a caller-supplied sealed
packet, actor, approval or retention policy. It reuses `build_draft` or the
optional existing version-two impact builder, scoped to the configured workspace.
The resulting record contains only the minimized unreviewed packet and an initial
creation-audit record in **one Cosmos item**, partitioned by `utilityId`.
The packet is stored as canonical JSON text (`packetJson`), so Cosmos numeric
normalization cannot change a sealed value's representation or invalidate its
hash. Case and audit metadata remain structured; this adds no Blob write.
An envelope SHA-256 binds the packet, audit and explicit unresolved-admission
fields; the existing packet hash continues to bind the draft itself.

The adapter uses `create_item` only. An existing draft ID fails explicitly even
for identical content: no upsert, overwrite, implicit idempotency, retry-as-a-new-ID
or automatic conflict resolution. Exact returned content is checked before
issuing a creation receipt. Transport failures or mismatching responses can mean
the item exists; the outcome remains unavailable pending independent exact-ID
verification, not a success-shaped fallback.

The audit uses an application pre-create timestamp, not a claimed database commit
time. Actor and reviewer authority are unavailable, not inferred from source
metadata or `Evidence.Reader`. Runtime write admission and retention are
unresolved. No TTL, owner assignment, approval, review transition, audit append,
deletion or retention guarantee is introduced. Application create-only behavior
is **not WORM storage** and does not prove that other principals cannot mutate
or delete records.

There is no runtime factory, CLI or HTTP write route wired to this adapter.
Stateless preparation still does not save a case. Actual persistence requires
separate authenticated write admission, scoped private Cosmos configuration,
runtime grants, retention/history policy and admitted deployment. None was
enabled, granted, published, deployed or live-tested by this source work.

## Source-only bounded utility-impact draft: step 12

The offline case builder can be paired with `scripts/utility_impact.py`:

```powershell
python scripts\utility_impact.py --input <case-input.json> --context seed\context.json --output <new-impact-draft.json>
```

This reuses the existing context validator and case/evidence contracts. It
compares simulated tank level and chlorine residual with version-one demo alert
bounds from `infra/data.bicep`: tank level below 10 or above 95 percent, and
residual below 0.2 or above 4 mg/L. Values exactly on those bounds are within
the demo bounds. These are **not drinking-water standards, operating advice,
proof of equipment health, or confirmed operational harm**.

The resulting version-two case draft includes original evidence references,
minimal process values/units, recomputed freshness/delivery, context version/hash,
and candidate equipment mappings. Missing mappings, observations before context
validity, and historical/delayed-only evidence stay explicit. Context approval
fields are submitted claims, not verified reviewer authority; even a document
marked approved does not produce an approved impact or causal cyber finding.
The current seed remains review-required. No relationship traversal, security
finding adapter, cloud query/write, case persistence or external sharing is added.

The hash binds the entire resulting case and assessment. Inputs are bounded,
duplicate JSON fields are rejected and existing output files are not overwritten.
Step 12 is **partial, source-only**: independently reviewed/version-valid live
mappings, authorized human review, private case UI and genuine Perception-to-
utility acceptance remain required. Full Utility IQ is not implemented.

### Candidate-impact option in the case workspace: source only

The **Include unreviewed demo-bound impact draft** checkbox adds
`includeImpact: true` to the stateless case-preparation request. The server uses
the **same** pure context validator and impact builder as the offline CLI;
`scripts/publish_context.py` still exposes the same validation function, and its
approved publication/credential/lifecycle gates are unchanged. Runtime modules
do not import the deployment scripts or publication credentials.

`site/Dockerfile` packages `seed/context.json` as
`target/candidate_context.json`. This is an image-bound **candidate**, not an
active Cosmos/Blob version, approval receipt or independently reviewed live
mapping. The API accepts only a currently valid, UTC-qualified, review-required
candidate with no approval claims, using the existing tag/register/unit/typed
entity checks. Callers cannot supply context, bounds, reviewer identity or
approval. Missing, malformed, foreign, future or claimed-approved candidate
context returns HTTP 503 **before** querying cloud evidence. It never falls
back to blank or invented context. Ordinary version-one draft preparation
does not load or require this file.

After re-query, the same source selection becomes a version-two case packet
whose hash binds both citations and assessment. The UI shows cited simulated
tank/chlorine values, version-one demo conditions, candidate mapping/review state,
context version/hash, freshness at preparation and delivery. Historical/delayed
and no-process coverage remain explicit; a host-only case cannot become a
process-impact finding. Invalid/approved/foreign response claims are rejected.
Changing the impact option invalidates the draft just like other edits.

Neither bounds comparisons nor a context hash verify operational harm, water
safety, equipment health, cyber causation, reviewer authority or a Perception
finding. The earlier review/persistence/sharing/deployment gates remain. No
context version is published or activated. Image admission now also compares
`seed/context.json` with the successful immutable build source; changing the
candidate requires a newly tested/admitted image, not receipt rebinding.

## POC combined settings and plant-context publication

### Normal group-based approval and publication

The replacement implementation uses normal Entra security groups, not named
account exceptions or a POC-only role. **First deployed December 12, 2026:**
revision `ca-swutgt-evidence--0000018` ran exact source
`21d3c1180ac9bc68eee3b179b9ad7b37cb41a77c`.
[Actions run 48930085647](https://github.com/srvenkatms/smwtarget/actions/runs/48930085647)
passed all four jobs before publication, including actual OpenPLC and Bicep.
The tested private image is
`acrtgtyrdoxikwabeak.azurecr.io/target-runtime@sha256:68e82a9844412b28481bbda11f4030bf32346b70082b14f253b4c852fb4cddd9`.
The separately inspected IaC preview admitted only the existing app image and
the two configuration/report action profiles. ARM succeeded on the single
submission; asynchronous revision readiness was reconciled read-only.
At **04:32 UTC**, actual private served assets and twelve access-boundary
denials matched the source, both workers remained disabled, all six VMs
remained deallocated, and the firewall remained parked. A separate fresh
browser tab displayed normal group authorization; the user's existing tab
and saved contents were not edited or refreshed.
Fresh human sign-in/role-claim and authenticated action acceptance remain
separate; no real settings/report decision, investigation or notification
was performed by this rollout.

| Group | Application role | Assigned utility actions |
|---|---|---|
| Target Approvers and Publishers | `Target.ApproverPublisher` | View, edit, import reports, approve and publish |
| Target Approvers | `Target.Approver` | View and approve existing saved settings/reports; no editing, import or publication |

Both groups are bound only to `utility-demo-001` by the explicit configuration
and report-review profiles. Membership in another group, a display name or a
browser-provided permission is not authority. The API verifies the signed
delegated token's issuer, tenant, audience, authorized SPA client, scope and
native application roles before resolving these server-side action grants.
Existing reader access and other utilities are not expanded. Nested membership
is not assumed to produce application-role claims.

The actual directory membership/ownership and both groups' native API/SPA
assignments were independently verified: both existing demo users are in the
full group and the approval-only group is empty. Neither group confers Azure, Defender,
directory-administration or Perception permissions. Members need existing
supported Entra group-based application-assignment licensing. A fresh sign-in
may be required once to receive a changed role claim; repeated account switching
is not required to approve one's own saved work.

Authorized self-review keeps the real, identical author/reviewer identities and
`approvalMode: role-authorized-self-approval` in persistent records and audit.
It is **not independent review**. Historical POC configuration approvals remain
explicitly POC; no old publication is rewritten. Configuration review still
requires explicit context confirmation, and report approval still requires
checking the native source, exact report version and reviewed asset mapping.
An approval-only member can approve but cannot publish. Report approval is
readiness only: it does not dispatch an investigation, model, email or command.

`infra/target-role-groups.bicep` declares the two groups, native API application
roles and the existing API/SPA sign-in assignments. It preserves the API's
existing app roles using a verified snapshot; it adds no OAuth permission.
`scripts/target_role_groups.py prepare` checks the exact tenant/subscription,
owned credential-free applications, members' existing licenses, group-name
conflicts and enabled assignment-required principals, then records an immutable
plan. Inspect that plan before `apply --confirmation
"CREATE TARGET APPLICATION ROLE GROUPS"` with the same receipt directory.
The CLI also requires `--azure-cli` and explicit repeatable
`--full-member-object-id` inputs at preparation.
An apply submission is recorded before the single deployment attempt.
After an interrupted or failed attempt, use `verify` and inspect the deployment;
do not blindly repeat or adopt a conflicting group. Verification checks actual
members/owners/assignments and preservation of other registration properties.
The app's tested image and both action profiles were delivered by a separate
guarded app-only rollout; creating directory groups alone does not deploy this behavior.
These tenant objects outlive disposable Azure environment resource groups;
environment teardown must not delete shared group membership or registrations.
Creation and explicit ownership reconciliation are ordered IaC stages because
Graph's [known duplicate-caller-owner issue](https://github.com/microsoftgraph/msgraph-bicep-types/issues/167)
can reject an explicit creator owner on initial group creation. The guarded
preflight requires the signed-in creator to own the existing applications;
readback verifies the groups' exact final ownership.
If roles were added but group creation failed, a fresh preparation may use
`--reconcile-plan` pointing to the original immutable plan. It accepts only the
exact two expected added roles, unchanged applications and original membership,
with no groups yet created. It does not erase or reuse a previous submission.
The initial duplicate-owner failure added only the two expected API roles.
Its immutable plan and read-only reconciliation remain in
`.local/target-role-groups-20261212/`. The corrected two-stage creation and
exact directory readbacks are in `.local/target-role-groups-20261212-recovery/`;
no original failed submission was repeated. App image/preview/readback and
private-boundary receipts are in `.local/target-group-rollout-20261212-r2/`.

### Perception retrieval versus live monitoring

Perception's Attack Investigation Agent starts from an alert or incident and
runs asynchronously. In-progress status is not a completed finding, and a
completed report is a historical investigation artifact, not continuous
real-time plant monitoring. The main operational dashboard should distinguish
plant observation time, investigation progress and completed-report time;
administration remains the setup/approval surface.

**Automatic retrieval and that combined dashboard view are not implemented.**
The documented Graph beta preview supports delegated work/school
`Perception.Read.All` for reading existing sessions, listing outputs and
downloading complete output bytes. It does not support application/app-only
access. An authorized signed-in user's Defender access and separately approved
delegated consent are required; a Target-audience token cannot be sent to Graph.
`Perception.Manage.All` is not needed to read the existing report. No permission
was granted, declined incident-read permission revisited, investigation rerun
or source-verification requirement removed by this access change.
See [the investigation lifecycle](https://learn.microsoft.com/en-us/security/agentic-security/attack-investigation-agent)
and [the preview Graph contract](https://learn.microsoft.com/en-us/graph/api/resources/agenticsecurity-apioverview?view=graph-rest-beta).

### Explicit POC self-approval exception

The owner explicitly selected allowing either demo account to save, approve
and publish its own configuration. The deployed profile gives only those two accounts
the additional `approve-own-poc` permission on `utility-demo-001`; other
configuration utilities and all cyber-report reviewer assignments are unchanged.
Ready revision `ca-swutgt-evidence--0000017` runs source
`8200b978e14e120aa60325a990e0ebb437c2fcc9`;
[exact-source Actions run 48923768804](https://github.com/srvenkatms/smwtarget/actions/runs/48923768804)
passed all four jobs before publication. The deployed image is
`acrtgtyrdoxikwabeak.azurecr.io/target-runtime@sha256:107768c4324d84a6b16cf37853c544603c7f3ad7f790a26f653aea35b0b22dbb`.
The separately inspected IaC preview admitted only the existing app image and
those two demo permission additions. Read-only reconciliation verified readiness
after the single deployment submission; it was not resubmitted.

At **03:21 UTC on December 12**, four real private served assets matched the exact
source, twelve real authentication/origin/method denials passed, and the browser
displayed the POC exception. Both workers remain disabled; all six site VMs are
deallocated and `fw-site` is Succeeded with zero IP configurations.
Receipts remain in `.local\poc-self-approval-20261212\`. No actual human data
approval/publication was performed. The user's existing configuration tab was
not refreshed; save any unsaved edits before refreshing to load the new UI.

On that assigned cloud utility, save the completed settings/context, confirm
**I have reviewed...**, click **Approve saved version**, then
**Publish approved version** using the same account. Another reviewer is not
required for this explicit POC configuration exception. The source reference,
genuine effective date and actual review of saved contents are still required.
Other accounts/utilities and local development retain independent approval.

Authorization comes only from the server-side per-utility assignment, never
from an imported policy or a caller-supplied mode/permission field. A self-review
is persisted as `approvalMode: poc-self-approval` with the **same real actor**
as author and approver, plus an `approve-own-poc` audit action; immutable
publication history/UI retain that distinction. It is not recorded or presented
as independent review. Missing/contradictory mode metadata is rejected.
Edits/restores invalidate this approval just like an independent approval.
Combined-context hashes include this approval mode in their publication
reference; Monitoring/security-review reads accept the explicitly recorded
POC configuration mode without weakening the separate security-report
submitter/reviewer separation. Legacy independent context pins are unchanged.

This permission does not approve any existing data, activate a worker/model,
run an investigation, grant incident-read access, send mail or start a VM.

### Initial independently reviewed configuration rollout

Both are deployed in **Utility configuration** (`/administration/`).
Ready revision `ca-swutgt-evidence--0000016` runs exact source
`ea13ea06705e9e6a4e7551569eaa54050ca99a75`, whose four jobs passed in
[Actions run 48919019459](https://github.com/srvenkatms/smwtarget/actions/runs/48919019459).
The tested private image digest is
`sha256:0af4870b4ab9b81bbdf2a0c7b3b678bcb80b344751d07453e4592e5611059dec`.

1. Either assigned editor prepares the equipment, limits and connections,
   selects **Include plant context**, supplies the mappings' actual UTC
   effective date and a real source-verification reference, then saves.
2. The other person reloads that saved version, checks its settings, inventory,
   relationships and simulator mappings, explicitly confirms the review and
   chooses **Approve saved version**.
3. An assigned publisher chooses **Publish approved version**. This publishes
   settings and included context together, not two separately timed writes.

The explicit `config/demo-configuration-editors.json` profile gives both
WaterGuard admin and srvenkat view/edit/approve/publish on `utility-demo-001` only.
Existing permissions for other utilities and separate cyber-report assignments
are unchanged. Having both roles never allows approval of one's own saved
draft. Editing or restoring after approval requires another independent review.
Backup/import retains context metadata but never imports approval authority.

The context derives its inventory/relationships from the reviewed policy and
uses the existing simulator contract: TankLevelPct and ClResidual on Tank,
PumpState on Pump; each tag occurs at most once. Other metrics remain valid
for legacy settings but must not be included in this combined POC context.
The UI shows the canonical registers/scales/units, not user-editable mappings.
No seed is automatically selected or approved. Effective dates must reflect
actual evidence, not be backdated to make an incident eligible.

Both are retained in the existing configuration Cosmos document's ETag
transaction and immutable publication history. Combined approval records require
an explicit `contextReviewed: true` attestation; caller-supplied approval fields
inside plant-context metadata are rejected. Monitoring/security-review bindings
reconstruct context only from that exact independently approved policy snapshot,
with its publisher-store-validated author/reviewer, policy version and hash.
Future-effective, changed or invalid sources do not fall back to legacy context.
Settings without an included context keep the existing separately published
Cosmos context and static IaC review-pin path.

This adds no write permission to the legacy context container/Blob and makes
no tenant-role or incident-read grant. It does not import/review the genuine
native report, activate either worker/model, run Perception, change equipment,
send email or establish recipient receipt. Those remain separate gates.
The declined incident-read permission specifically blocks initial incident-mail
admission; it is not an implicit prerequisite of final approved-impact dispatch.

The guarded Bicep preview admitted only the existing app update. ARM readback
confirmed the exact requested configuration-role delta, unchanged identities,
other environment values, private ingress, probes/resources and zero-minimum
scaling; both workers remain disabled. The deployment was submitted once.
The first readback stopped on asynchronous readiness; subsequent read-only
reconciliation confirmed the new ready/healthy revision without redeploying.

Private TLS/browser verification showed the new page/capability. Four served
assets match canonical committed source (rather than Windows checkout line
endings), and twelve actual anonymous/invalid-token/method/origin denials passed.
Python HTTP probes intermittently timed out; the native browser and curl client
then succeeded, including the complete source/boundary checks. No root cause,
availability guarantee or live authenticated human approval is claimed.
At 02:41 UTC all six VMs were independently verified deallocated and the owned
`fw-site` firewall Succeeded with zero IP configurations. Local offline
validation passed 1783 Python tests (two skipped, nine deselected) and 79 browser
controller tests. Operator receipts are in `.local/combined-context-20261212/`,
ignored artifacts not guaranteed in a fresh clone. Existing genuine report and
human approval gates remain untouched; full POC acceptance remains 6/22.

## UC-01 native-export review gate

`cyber_review.py` and `cyber_review_api.py` implement the first durable CYB-03
increment. This is **manual native-report import and authenticated independent
review**, not a Perception connector, report generator, investigation trigger,
Monitoring worker or notification sender. The browser case-draft view remains
stateless and unchanged. The separate security-review screen described below
is now deployed on the existing private app.

**Latest December 11 application deployment:** ready revision
`ca-swutgt-evidence--0000015` runs exact source
`d9a419c6dbc532bfa3f8294051f63151c1a94868`, with every job passing in
[Actions run 48893346977](https://github.com/srvenkatms/smwtarget/actions/runs/48893346977).
Its immutable runtime digest is
`sha256:2916466d63059f7191bc331e315292ac9226b15b8ec73023b83274f247cfe0d2`.
Local offline validation passed 1775 tests (two skipped, nine deselected);
focused worker validation passed 430 tests and cyber DOM validation passed 15.
Private readback verified four exact-source assets, 14 real boundary denials
and revision readiness. The app update was submitted once; initial readiness
lag was reconciled read-only, not by repeating deployment.

This version adds explicit initial-incident admission, approved-version
historical impact dispatch, isolated durable tasks, initial/final outboxes
and linked case status. Both workers remain disabled; existing identities,
networking, protected settings/probes/resources and zero-minimum scaling are
preserved. The separate impact-agent definition is source-only, not deployed.
Demo policy draft 1 is saved but unapproved/unpublished; context pins are empty.
The owner declined the app's workspace-only incident-read grant; it has not
been added or bypassed. Authenticated real-report review, paid impact execution
and recipient delivery remain unaccepted.

The separate controlled trial produced five real ingested HMI audit events
and Sentinel/Microsoft XDR incident 1. Fresh native Defender readback then
showed **No access** and **No sessions found**; no native run was submitted
during that lab window.
All six VMs and the firewall were independently verified parked at December
12 00:06:47 UTC, after the planned shutdown deadline. See
[the actual trial and limitations](../Detection.md) rather than interpreting
deployment or fixture results as end-to-end acceptance. Receipts:
`.local/uc01-impact-deploy-20261211/` and `.local/uc01-live-20261211-03/`.
These ignored local artifacts are not guaranteed in a fresh clone.

**Subsequent December 12 native result:** after the owner's operator-role
activation, independently verified Run access and fresh explicit post-window,
uncapped-cost authorization, exactly one native investigation accepted existing
incident 1.
[Session `2a55f5ab-f7a0-4b12-9b40-c6b2b01af803`](https://security.microsoft.com/perception/session/2a55f5ab-f7a0-4b12-9b40-c6b2b01af803?tid=bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf)
completed; its genuine Report Download was preserved without byte changes as
`.local/uc01-native-20261211-01/report.md` (11,049 bytes, SHA-256
`2f964f64129196818badd28cb2dab018f26771a23b17f7764c371d913cfc11bb`).
The native verdict is **True Positive - Security testing, Medium confidence**:
five rejected attempts, no confirmed compromise, testing authorization not
verified from its sources. Source/session semantics, endpoint/cloud/delayed
coverage and a Defender IP-attribution `ViewData` 403 remain documented gaps.
Actual metered cost is unverified; no retry or follow-up was submitted.

This is genuine native execution/report acceptance, **not** independent human
approval or approved Monitoring plant-impact execution. The original source
activity window remains unchanged; the native report's broader probe/follow-on
timeline must not silently replace the reviewed impact window. Policy/context
publication, report import/review, declined app incident-read permission,
disabled runtime and recipient delivery retain their separate gates.
No new grants, VM startup, equipment action or email accompanied this run.
Read-only Azure confirmation at 01:08 UTC again verified all six VMs deallocated
and the firewall parked. Full acceptance remains **6/22**.

**Earlier December 11 review-screen deployment:** ready revision
`ca-swutgt-evidence--0000014` runs exact source
`35360a1cd4c43504bcd1f54329fdb18822e7fe89`, with all jobs passing in
[Actions run 48883901766](https://github.com/srvenkatms/smwtarget/actions/runs/48883901766).
Its immutable runtime digest is
`sha256:ebbdfdbefc26f5c4a91d6d8f95fd405cd736b1bd791d62b58f44baea935fa4c0`.
CI passed 1594 Python tests (one skipped, nine deselected), all 60 dashboard /
administration / cyber-review Node tests, and all 13 HMI Node tests; the
separate actual-OpenPLC, runner-prerequisite and Bicep jobs also succeeded.
Private DNS/TLS serving, the actual browser screen, four exact-source assets
and 12 anonymous/method/origin denials were independently verified.
The existing callback, identity, grants, other settings, resource limits/probes
and zero-minimum scaling are preserved. Monitoring remains disabled at
configuration version 0 / agent version 2; all six site VMs remain parked.
There was no report submission, human source approval, native investigation,
impact dispatch or email. Authenticated real-report acceptance is still absent.

The initial readback guard stopped because Azure returned HTTP ingress's
previously admitted, non-TCP `exposedPort` default as `null` instead of `0`.
Read-only reconciliation verified that exact previewed normalization and all
other protected settings, then confirmed revision readiness; the deployment
was **not repeated**. Two HTTPS verification attempts also timed out before
recovery; an internal listener check and fresh private-client request returned
200, followed by the complete successful boundary check. No latency guarantee
or timeout root cause is claimed. New operator receipts are in
`.local/cyber-review-ui-deploy-20261211/`; they are ignored local artifacts,
not guaranteed in a fresh clone.

**Earlier December 11 API-only deployment:** ready revision
`ca-swutgt-evidence--0000013` runs exact source
`3d82071688fcc5f0215e919eb5713bf07430792e`, validated by all jobs in
[Actions run 48861749208](https://github.com/srvenkatms/smwtarget/actions/runs/48861749208).
Its immutable runtime digest is
`sha256:a26384f7c99c630c4fa80d8874c5f2c128be945725941d191940a174a01f660b`.
Guarded Bicep what-if admitted only the existing Container App update.
Independent readback preserved identity, private ingress, all existing
environment values semantically, resource limits/probes and scaling.
The existing Monitoring runtime remains disabled at configuration version 0,
agent version 2 and minimum replicas 0. No new Azure role, Perception
investigation, policy/source approval, notification or VM startup occurred.
All six existing site VMs were independently rechecked as deallocated.

The explicit app-only grants in `config/demo-cyber-reviewers.json` admit
the existing admin to view/submit and srvenkat to view/review for
`utility-demo-001` only. These are separate cyber grants, not implicit
configuration permissions. Live VPN/private-DNS/TLS serving, exact-source
unchanged UI assets and ten anonymous/method/origin boundary checks passed.
**Authenticated real-report review and downstream acceptance remain
unverified.** Local operator receipts are in
`.local/cyber-review-deploy-20261211/`; these ignored artifacts are not
guaranteed in a fresh clone. Native human-source attestation and reviewed
source bindings remain mandatory, not bypassed by deployment.

### Security investigations on the dashboard

**Deployed December 12, 2026:** ready revision
`ca-swutgt-evidence--0000019` runs exact application source
`5d796ebac8310c360b583acc82c4a1eac7ef80a9`, image
`acrtgtyrdoxikwabeak.azurecr.io/target-runtime@sha256:6b92a01b9bcc8e3a14cc01fd37571078bb7fb74d5bd7ae49936cf723ed000a61`.
[Exact-source Actions run 48935827393](https://github.com/srvenkatms/smwtarget/actions/runs/48935827393)
passed all four jobs, including actual OpenPLC and Bicep.
The existing WaterGuard VPN required a human reconnect; the private-network gate
stopped before any mutation until normal private DNS/routes were restored.
The separately inspected IaC preview and single app submission changed only
the image, with ARM expression/default and probe-order normalization.
Asynchronous readiness was reconciled read-only, without another submission.
At **06:06 UTC**, eight actual served pages/assets matched source and fifteen
real access-boundary denials passed. Both worker gates remained disabled, all
six site VMs deallocated and the firewall parked. The real browser selected
the new sidebar view and returned to Process overview without signing in or
performing a report action. Human sign-in and authenticated report acceptance
remain separate. Temporary image archives were hash-verified and removed;
build/publication/deployment receipts remain in
`.local/target-dashboard-rollout-20261212/` (ignored, not guaranteed in a fresh clone).

When cyber review is enabled, **Security investigations** is a first-class
dashboard option at `/#investigations`, beside the other operational views.
The actual import, review, initial-notification status and linked plant-impact
workspace is embedded there, not in utility administration. The former
`/administration/#security-review` bookmark shows a link to the new location;
settings, equipment and policy publishing remain in administration.

**Investigation overview deployed December 13, 2026 (01:45 UTC December 14):**
ready revision `ca-swutgt-evidence--0000029` runs application source
`d85f0f7d87daca76c717023fccfb7634b257638d`, image
`acrtgtyrdoxikwabeak.azurecr.io/target-runtime@sha256:20c0b2e7f627679477425fc335a420aff3017df7bb1c5c5ff1eb2b4bc998b943`.
[Exact-source Actions run 49192683700](https://github.com/srvenkatms/smwtarget/actions/runs/49192683700)
passed all four jobs: 2,138 Python cases, 121 UI cases, nine actual OpenPLC
cases and Bicep compilation. The exported archive/config relationship and
disconnected resource-limited listener were independently verified before
private publication. A separately inspected Bicep preview and one deployment
submission changed only the existing app image; all environment settings,
agent version pins, identities, ingress, registry bindings and scale limits
were preserved. Workers/notifications remain off and all six site VM instances
remain deallocated.

The private portal serves the exact committed scripts/CSS and new markup;
anonymous access to the investigation projection remains denied. Both the
candidate and installed projection successfully read the two existing saved
cases using the app's managed identity, with unchanged before/after workflow
document fingerprints and a matching browser data contract. These were
read-only server-side checks, not new investigations or authenticated
human-browser acceptance. A refreshed real browser displayed the signed-out
overview; normal investigation sign-in is still required. No model invocation,
case replay, notification, procedure approval or equipment action occurred.
Operational receipts are under `.local/dashboard-rollout-20261214/` (ignored;
not guaranteed in a fresh clone). Earlier deployment checkpoints above remain
historical.

**Authenticated live browser check, December 14, 2026:** normal Entra sign-in
and a subsequent sign-out/sign-in cycle succeeded against revision 29. The real
browser displayed both saved cases, selected their timelines, filtered by
asset/source/status/admission date, rejected a reversed date range, and opened
the actual saved report and audit/Coach workspace read-only. Sign-out removed
case rows and selected details; an anonymous investigation API request returned
401. Before/after production workflow fingerprints remained unchanged.

This is **dashboard acceptance, not full fresh-incident E2E acceptance**. A fresh
production read found published configuration 1 with approved context, but the
procedure library remained revision 0 with no documents or linked knowledge.
Workers and notifications were paused, all six site instances deallocated and
the firewall parked. The old HMI case still correctly reports insufficient
historical plant evidence and unknown email outcomes; the native report still
awaits a human decision. No old uncertain notification was replayed.

Complete all-role acceptance, including procedure-grounded Coach, still requires
genuine procedures to be independently reviewed, published and linked. The basic
audit-derived detection/assessment/email path may instead preserve an explicit
procedure-not-configured outcome; it does not require an invented playbook.
Either fresh live test needs protected bounded activation and fresh telemetry.
Actual recipient confirmation is required for inbox acceptance. No new
trigger, inference, notification, approval or equipment action occurred during
these checks. Ignored operational receipts are under
`.local/e2e-acceptance-20261214/`; they are not guaranteed in a fresh clone.

The existing view now opens with **Active investigations**
and **Investigation history**. It combines admitted HMI failed-sign-in cases
and saved native-report cases under the existing explicit `view` assignment.
Search by case or asset, filter source/status and UTC admission dates, then
select a case for recorded agent progress, current validated findings, pending
report/Coach review, notification service status and a timestamped timeline.
History includes ongoing cases; it is not an archive of resolved incidents.
`Analysis completed` only means the recorded processing and delivery-service
stages finished, not that a person performed a procedure, a source incident
was resolved, plant safety was established or an email reached an inbox.
Unknown, stale and held results require attention rather than appearing as
completed. Unrecorded timestamps are explicitly labelled, never invented.

The overview reads automatically after investigation sign-in and refreshes
only on request. Its GET endpoint does not initialize missing workflow
documents, invoke agents, send notifications, activate workers or close cases.
Refresh failures clear previous results instead of showing an empty healthy
fallback; sign-out/expiry invalidates pending reads and clears case details.
Existing audit/Coach and native import/review actions remain in an expandable
workspace, accessible from the selected case, with their original permissions
and human gates. Privileged manual Response Coordinator records remain in
their separately authorized workspace; the overview shows automatic advisory
progress, not an assertion of human coordination or action approval.
Readiness/setup stays in Administration.

The existing root SPA callback and already preauthorized delegated scopes are
reused; no redirect URI, consent, role or actor grant is added. Normal dashboard
sign-in requests `Evidence.Read` and `Configuration.Manage` together, but each
API independently enforces its existing roles and per-utility assignments.
Evidence-reader access never implies investigation rights. An investigation-only
sign-in requests **only** `Configuration.Manage`, with no evidence-reader or
configuration-editor assignment prerequisite. Tokens stay in memory, callback
transactions are scope-isolated and one-use, and logout/expiry invalidates
pending requests. Switching dashboard views preserves unsaved report edits;
leaving the page or explicitly signing out warns before discarding them.

Manual native report import is supported. Automatic Perception retrieval and
end-to-end coordinated investigation are **not** enabled by this navigation
change. A security finding does not itself establish plant impact.

Open an actual Sentinel incident GUID first. A genuine missing-case response
allows a new import; broken storage/source contracts do not masquerade as an
empty case. Submitters load a specific published policy version to select only
monitored assets with reviewed HMI relationship paths and complete reviewed tag
mappings. Unpublished policy or unreviewed seed context remains an explicit
blocker. Loading choices does not approve any source or produce a health result.

Import an actual UTF-8 native Markdown export or paste report text, enter the
actual Defender/native-session identifiers and UTC window, and save explicitly.
File imports reject malformed UTF-8 and preserve BOM/line-ending bytes until
the user edits the text. Report and asset-label content is displayed literally;
Markdown links, images and HTML are never executed or fetched. The screen shows
the exact saved version/hash, binding, actor/time and bounded history.

An independently assigned reviewer, or an assigned approver with explicit
`review-own` authority, can reject or attest to checking the native sources and
approve that exact saved version. Self-review preserves the actual identities
and is not described as independent review. Unsaved report edits disable
review; stale or uncertain writes preserve edits and require explicit reload,
without automatic retry. New audit decisions retain their note and
source-check attestation across later report versions; older records without
those fields are not backfilled. Logout and rejected/expired authentication
clear report text, notes and identifiers as well as action controls.
**Check approved handoff readiness** only reads the revalidated ready packet:
impact remains **not-performed**, notification **not-sent**. No fixture report,
source approval, paid investigation or live acceptance is implied by this UI.

The optional `cyberReviewAssignments` object in `infra/evidence-rollout.bicep`
and `infra/evidence-app.bicep` becomes
`EVIDENCE_CYBER_REVIEW_ASSIGNMENTS`. Empty/absent disables the API. Its shape is
actor object ID -> `utility-demo-001` -> a list containing `view` and optionally
`submit` and/or `review`. There are **no default actor grants**. The caller also
needs the existing delegated `Configuration.Manage` scope and
`Configuration.Administrator` app role. Configuration-editor assignments alone
do not grant case access, and Evidence.Reader tokens cannot mutate cases.

Enablement requires the existing private Cosmos endpoint and explicit
configuration publication / read-only Monitoring-context support. It does not
enable Monitoring, add role assignments, activate any paid agent or change
replica counts. Use an independently reviewed app-settings readback and what-if
before any future rollout; do not omit other opt-in settings from an existing
deployment. The existing container and exact app identity's scoped
read/create/replace role from `infra/monitoring-store.bicep` are prerequisites;
the app rollout does not provision them or grant access. Case state
uses the `cyber-review` document in each admitted utility partition of
`target/monitoring-workflow`, **not** the scheduler's `workflow` document.
Existing retention/export/teardown limitations apply to these reports too:
managed Cosmos destruction destroys them without a verified external backup.

All paths below are relative to `/cyber-review`. HTTPS must match the reviewed
private portal origin; every POST requires an explicit matching Origin header,
delegated bearer authentication, an explicit cyber action grant and JSON with
a maximum encoded request body of 100000 bytes.
Tokens and reports must not be put in URLs or committed to the repository.

| API | Required cyber grant | Contract |
|---|---|---|
| GET `/api/access` | `view` | Authenticated actor, exact utility and explicit action grants; not an authority grant |
| GET `/api/utilities/utility-demo-001/configuration/{version}` | `view` | Independently published policy/context binding and eligible monitored assets; no source approval or case write |
| POST `/api/utilities/utility-demo-001/cases` | `submit` | Exact fields `expectedRevision` and `report`; revision 0 creates a case keyed by its Sentinel incident GUID |
| GET `/api/utilities/utility-demo-001/cases/{incidentGuid}` | `view` | Saved versions, packet/report hashes, source binding, decision and bounded audit history |
| POST `/api/utilities/utility-demo-001/cases/{incidentGuid}/review` | `review` | Exact fields `expectedRevision`, `packetSha256`, `decision` (`approve`/`reject`), `note`, `nativeSourceChecked` |
| GET `/api/utilities/utility-demo-001/cases/{incidentGuid}/handoff` | `review` | Current approved packet only; explicitly `ready-not-dispatched`, impact `not-performed`, notification `not-sent` |

The `report` object has exactly `sentinelIncidentId`, `defenderIncidentId`,
`nativeSessionId`, `activityStart`, `activityEnd`, `reportMarkdown`, `assetIds`
and `configurationVersion`. Copy actual native source identifiers/export;
**the Sentinel GUID is not a substitute for the Defender incident input**.
The activity window must be ordered UTC, at most one hour, not future-dated
and within 30 days. Markdown is retained as untrusted text, up to 64000 UTF-8
bytes; it is not interpreted as instructions or rendered as executable HTML.

The server binds the packet to its configured workspace, an independently
published policy's version/hash and a pinned reviewed context's version/hash.
Each selected asset must be a monitored policy asset connected to actual
`hmi-01` through relationships present in both that policy and reviewed context,
with no missing monitored-tag mappings.
Connectivity admits an association for human assessment, not an assertion of
impact or causation. The existing seed context alone cannot satisfy approval.
Policy/context availability and mapping are checked again on approval and
handoff, rather than trusting client-supplied approval fields.

The latest report submitter cannot review it. Approval requires the distinct
reviewer's explicit attestation that they checked the incident, native session,
export and asset mapping in the source system. This is recorded as
`human-attestation-not-api-verification`: hashing proves byte/packet integrity,
**not** native origin, factual accuracy or genuine incident existence.
Rejection creates no handoff. Replacing report content, source identifiers,
window, asset selection or source binding invalidates the previous decision.
An identical submission is a no-op; stale writes/decisions conflict and must be
reloaded. A decided version cannot be silently reapproved. Cases retain up to
eight full report versions and 32 audit actions under the existing bounded
Cosmos document limits; capacity exhaustion retains history and fails
explicitly rather than evicting evidence.

**Still required for live acceptance:** actual native investigation and report;
authorized source review/publication; first authenticated real-report review;
supported incident admission, actual initial/final delivery and a deployed,
enabled, source-bound impact execution. The separate consumer described below
is implemented, but reading a ready packet still performs none of those actions.

### Historical impact worker and linked notifications

#### UC-01 without Perception (source-only continuation)

**Latest live-agent checkpoint:** the post-fix, owner-approved bounded test
completed successfully through deployed `target-monitoring` version **3**.
Response `resp_048fb06479ba40d2016b1e383f6f7887d1b006e81ca8a95b99`
has status `completed`, HTTP 200, 3,062 input tokens and 174 output tokens.
Its validated result is `potential-concern`, severity `low`, citing all five
original HMI failed-login records: possible unauthorized attempts, without
confirmed compromise or plant impact. Reviewed Utility IQ enrichment was
included. There is no remaining network or invocation-permission blocker for
this bounded interpretation.

The original request returned 403. A separately approved diagnostic captured
the exact missing action: `Microsoft.CognitiveServices/accounts/AIServices/agents/write`.
After being told that this also permits modifying agent definitions and being
offered a tighter consumer-endpoint route, the owner authorized proceeding with
the project-only POC option and one retest. Scoped
[`monitoring-invocation-access.bicep`](../infra/monitoring-invocation-access.bicep)
created exactly one assignment
`4014f4fc-3642-567e-ae59-abf8cf5aba45` on the `target-monitoring` project to the
existing app identity. It reuses the existing three-action definition role;
the only net new runtime permission is `agents/write`. No role definition,
account-wide or tenant-wide assignment was changed. Full recreation includes
the same assignment. This is explicitly **not** a consumer-only runtime role.
Both affected templates compiled; 219 final artifact/lifecycle/recreation
regression tests passed.
A future tighter endpoint design must preserve equivalent invocation behavior
before removing this POC permission.

The two rejected requests and successful retest each had their own approval;
none was silently retried. Transport/setup failures before any HTTP request
were recorded separately. Post-test readback confirms version 3's definition
hash is still
`12896d0067477626dfb433aabd4a844746773977761786c09f72e215bafd9bd8`,
both original workflow-document hashes match, ready25 app settings are
unchanged, both workers/notifications remain off, minReplicas is zero and all
six site VMs are deallocated. No emails or durable case changes occurred.
This proves live interpretation, **not** the complete initial-email, agent,
historical-assessment and follow-up-email workflow. That rehearsal still needs
a distinct explicitly identified case/notification scope; never reset the
original unknown email attempts or manufacture missing plant observations.
Retained result and post-test receipts:
`.local/foundry-permission-retest-20261212`,
`.local/foundry-invocation-access-20261212` and
`.local/foundry-egress-20261212`.

**Approved network correction:** the owner approved the broader
`CognitiveServicesManagement` service-tag outbound TCP 443 allowance after
reviewing the private/FQDN alternative. Source `271f241` adds
[`evidence-foundry-egress.bicep`](../infra/evidence-foundry-egress.bicep), a
tenant/subscription/resource-group-guarded single-rule entry point, and the same
rule in full recreation. Deployment `target-foundry-egress-20261212` succeeded;
what-if and independent readback verified only the new
`nsg-evidence/required-platform-6` rule, priority 206. All existing rules/tags and
ready25 app settings/identities/disabled workers were preserved. Both affected
templates compiled and 124 infrastructure/lifecycle tests passed.

After the owner confirmed reconnecting the existing VPN, the app reached Foundry:
the authenticated agent-version GET returned 200 and the immutable version 3
definition hash matched. Private pages returned 200, anonymous evidence API
access returned 401, and enriched input validation still passed. Exactly one
subsequently attempted Responses POST returned **HTTP 403**. At that checkpoint
it produced no completed agent response; the separately approved diagnostic
and successful post-fix retest above supersede that blocker. No workflow or
email was invoked.
The original impact/native-review hashes remain unchanged, both workers and
notifications remain off, minReplicas remains zero, and all six site VMs are
deallocated.

The initial read-only RBAC inventory found the app's project-scoped custom role had
`AIServices/agents/read` and `AIServices/responses/write`; the project's managed
identity had no effective account-scope assignments. Those observations alone
did not establish the denying action; the separately approved diagnostic and
minimal project grant described above resolved it. Foundry User and
account-scope inference permissions were not granted. Receipts:
`.local/foundry-egress-20261212` and
`.local/utility-iq-enrichment-20261212`.

**Utility IQ deployment checkpoint, December 12:** ready revision
`ca-swutgt-evidence--0000025` runs Utility IQ enrichment source
`a3685353482fc1f0063d951740176ae2c80e10bf`, image
`sha256:6bbb0222b76f7e472dfd0235500713b0a2e261a334d0a5dcb9e89fadbca5426f`.
It retains Monitoring Agent version **3**. The image-only IaC rollout preserved
identity, assignments, private ingress, scale and both disabled runtime gates.
Live read-only verification joined the original five failed-login records with
published context `1.0.0` / SHA-256
`3bf5aac178a07b3f6285a5dd4d18f81f684d8a5a2addfd70cc68298e4b6f680c`:
five entities, four relationships, three tag mappings and zero published
procedure references. The 9,034-byte enriched request passed the deployed
assessor's input validation; its transport was replaced with a stop-before-send
hook for that check. No paid model request, equipment action, email or durable
case mutation occurred. Both original workflow-document fingerprints match.

Exact-source export run `49012537024` passed all four jobs: 1,871 unit/IaC
tests (one skipped), nine actual OpenPLC tests, 89 browser tests, Bicep builds
and limited-resource listener checks. Separately, 402 focused local tests passed.
Public pages remain private-network-served and anonymous evidence API access
returns 401. At this checkpoint the Foundry outbound connection was blocked;
the later network/test checkpoint above supersedes that blocker. This input
verification does **not** establish live-model or full case/email acceptance.

**Deployed routing checkpoint, December 12:** ready revision
`ca-swutgt-evidence--0000024` runs exact application source
`72af18e52590008c7409d152dc422f3a1acdd075`, image
`sha256:d9d373fe3a8c9ad7eca90fb591c7e48e5a9d6263c7ac923dee8004a3c63ded48`,
and pins `target-monitoring` version **3**, definition SHA-256
`12896d0067477626dfb433aabd4a844746773977761786c09f72e215bafd9bd8`.
The finite reconciler exited successfully using its existing deployment identity.
No new role/model was created. Private serving, exact committed source hashes,
assessor dependency wiring and dry-run validation of the five original login
records passed; both workflow documents were fingerprinted unchanged.

The paid live agent test was **not submitted**: a read-only agent-version
request from the app failed at TCP connect, before authentication.
Foundry resolves there to `20.125.157.138`; subscription-scoped West US 3
service-tag metadata includes it in `CognitiveServicesManagement`, not any
current app NSG allowance. Do not mark model or end-to-end acceptance complete.
An explicit network decision is required: allow that service tag on outbound
TCP 443 (broader than this single account), or use a separately reviewed private
endpoint/FQDN-filtered route. No such allowance, permission expansion or public
app ingress was silently added. Both workers, notifications and site VMs remain
stopped; original unknown emails were not resent.

**Utility IQ context design (subsequently deployed at ready25):** `read_signal_context`
reuses the existing reviewed Cosmos/published-configuration source and reads
no current telemetry. It includes the full approved entity/relationship graph,
tag mappings, provenance and effective date, plus only published exact-version
procedure documents. This avoids dropping HMI/controller links merely because
they lack numeric measurements. The original published policy still supplies
operating limits. An unreviewed/foreign/modified graph or a context effective
after the historical login activity is rejected before a model request.
Unavailable/unapproved procedures are explicit gaps, not invented guidance.
Context/document content is data, never tool authority. A model input that
exceeds the existing budget fails without silent truncation.

Monitoring result metadata records source, configuration/context hashes and
procedure version/status/hash references. Changing/revoking this joined context
suppresses interpretation and downstream admission. The first alert does not
wait for these reads. This is enrichment of the existing Utility IQ reader,
not a new reasoning platform or a Coach workflow. Ready25 contains this
enrichment; the earlier ready24 deployment did not.

**Monitoring-Agent routing implemented in source, December 12:** the existing
failed-login worker now receives the assessor from `MonitoringRuntime`.
After durable case admission it attempts the default initial notification,
invokes the pinned **`target-monitoring`** prompt agent with the original
failed-login finding and reviewed utility context, and only then admits the
separate historical plant assessment. It does not start the scheduled
Monitoring worker or use present-time plant readings to interpret the old signal.
This is a real Responses API `agent_reference` route, not a renamed deterministic
assessment. The prompt remains tool-free; the application sends notifications.

The result is retained as `monitoringAssessment`, with actual agent name/version
and context binding. Security interpretation permits only cited
`potential-concern` or `insufficient-evidence`; a failed-login finding cannot
become a healthy-state claim. At most one model request is admitted per tick,
using the existing daily reservation budget. A persisted in-flight/unknown
request is never automatically resubmitted. Missing/revoked context, invalid
responses and budget exhaustion hold downstream admission without withdrawing
the initial notification. Readers suppress stale interpretations. Original
cases already holding historical tasks are not rerun or reset.

Activation with failed-login detection now requires the explicitly pinned
Monitoring assessor; the previous no-model runtime bypass is rejected.
`infra/monitoring-agent-update.bicep` is the narrow definition-only deployment
entry point: exact WaterGuard tenant/subscription/platform-group guards, the existing
deployer identity and its existing scoped permissions, and one finite,
version-specific reconciler container. It does not rewrite the Foundry
account/project, model deployment, Cosmos store or role assignments.
It reconciles the source manifest without invoking a model.
Existing offline deterministic historical assessment remains available as a
separate implementation, and incomplete plant evidence remains insufficient
even when the Monitoring Agent identifies a security concern. No Coach or
Perception workflow is added by this step. This source change is not deployed:
an approved rollout must reconcile `config/monitoring-agent.json`, select its
returned immutable version in `EVIDENCE_MONITORING_RUNTIME`, and deploy the
application before a separately approved bounded live test. Keep both workers
and notifications disabled until then. No live model call or additional email
was performed during implementation.

**Later live checkpoint, December 12:** application source
`e6cea81052febb1183bbf5a1e1c529e6b9ec7b0d` was deployed and the owner approved
one non-AI historical test. Case `30793880-a762-58f5-b68a-99239e4b376c` retained
the original five failed-login records. Its assessment completed with
`insufficient-evidence`: no actual during-process reading, truncated Linux/
firewall coverage and the bounded input limit remained explicit. Published
operator-procedure references were not configured. The original native report
remained revision 1 / report 1 with both hashes unchanged.
Each initial/final email has exactly one held, unknown attempt; no resend occurred.
The worker was disabled afterward, leaving ready revision
`ca-swutgt-evidence--0000023`, minimum replicas 0 and scheduled Monitoring off.
This deterministic path does not implement the agreed Monitoring-Agent-led flow.

**Email network correction, December 12, 16:23 UTC:** the exact app NSG
`nsg-evidence` previously allowed `AzureFrontDoor.FirstParty`, but the email
endpoint's resolved IPv4 addresses belong to `AzureFrontDoor.Frontend`.
The owner approved the broader Frontend service-tag trade-off. One Bicep
deployment, `target-email-egress-20261212`, created only child rule
`required-platform-5`, priority 205, outbound TCP 443 to
`AzureFrontDoor.Frontend`. All existing rules, app identity/configuration,
disabled workers and private inbound access were independently verified unchanged.
The normal environment template includes the same rule for recreation; the
guarded `infra/evidence-email-egress.bicep` provides the exact-rule update path.
TCP and TLS connection now succeed from the app. Reads of the original
operations `82ac3d76-6804-5062-80e8-01b2833c0dfa` and
`35ecfcec-0959-5c67-bdee-5f9a7cb17a92` still time out at HTTP, so delivery remains
unknown. No new send, outbox replacement, worker activation or new grant occurred.
Do not blindly resend either operation. These later checkpoints supersede the
source-only/revision-20 status in the original implementation description below.

**Subsequent isolated email proof, December 12:** anonymous and short-invalid
status requests returned HTTP 401 immediately; an equally large non-auth header
also returned 401, while authenticated reads of the old operation IDs timed out.
An authenticated root request returned HTTP 404, and the newer API version did
not resolve the old-operation timeout. The configured hostname matched the
actual provisioned ACS resource and linked managed domain. The old status
timeouts are not proof that a fresh send cannot work.

The owner then explicitly approved **one new labeled transport-test email** to
`srvenkat@microsoft.com`, using the existing app managed identity and sender.
Notification `email-plumbing-20261212-01` submitted once; operation
`7bd1c606-d30a-5444-9fec-0095516697cc` returned `Running`, then a read-only status
check returned `Succeeded`. The recipient explicitly confirmed **Received**.
No original outbox was reset or resent, and no workers, agents, new grants or
site resources were activated. This proves email transport/recipient receipt,
not the incomplete Monitoring-Agent-led UC-01 flow. The cause of the old
authenticated operation-status timeout remains unresolved.

`FailedSignInFlow` reuses the existing fixed-utility private Monitor audit reader.
It validates complete, nontruncated source envelopes and original normalized
citations, then applies the existing HMI pattern: at least five distinct
`POST /login` results `401` from the same **reported** source within a rolling
five minutes. This is local HMI evidence, not Entra/MFA or attacker identity.
No incident-read permission, native investigation or synthetic report is used.
The separate audit-derived case UUID and frozen evidence hash are never labeled
as a Sentinel incident ID or reviewed Perception report. The genuine saved
native case/report remains immutable and available for optional later enrichment.

One atomic existing `cyber-impact` transaction admits the case and initial outbox
entry before context/plant assessment. Overlapping polls/CAS retries do not reset
or resend its notification. The existing worker delivers that initial entry
before looking up the reviewed context or querying impact evidence. Unavailable
context records an explicit admission status without blocking the initial alert.
Existing admitted outboxes remain independent of a later audit-query failure.
Cases/tasks/outboxes retain existing capacity/lease/unknown-send safeguards.

Assessment then pins the existing published configuration, reviewed relationship
scope and context hash; it reuses the seven-family historical packet and result
contract. Original trigger rows must still match the historical HMI audit.
Missing/truncated/unauthorized evidence, including the original
`process-during-no-actual-observation`, produces insufficient evidence without
a model. Otherwise the explicitly labeled `deterministic-configured-limits`
method checks monitored limits, cites before/during/after readings and audit
plus available security evidence. It is not AI/agent reasoning, a complete
security investigation, proof of no impact, or cyber-causal attribution.
This default historical path makes no paid model reservation/call and does not
substitute a Perception report/review. The optional agentic path is described below.

Only exact-version procedure references in that published configuration are
retrieved through existing approved knowledge pins. The case retains actual
available text and provenance, or explicit not-configured/unavailable/over-budget
status. These are utility procedure references, not an automatically authorized
incident response plan. No substitute steps, auto-containment or equipment
actions are generated. Assessment and initial/final delivery status appear in
the dashboard's **UC-01: failed sign-ins, without Perception** view; literal
evidence/procedure text is not executed or rendered as trusted HTML.

The existing runtime object optionally accepts
`failedSignInConfigurationVersion` (default/zero disables this admission path).
A positive value explicitly selects a published version; `enabled` and
`notificationsEnabled` remain separate existing gates. In this mode an empty
`agentVersion` allows the deterministic path without constructing a Foundry
assessor; native-report model dispatch and native Sentinel notification admission
are unavailable rather than silently invoking a model/declined source.
An optional `failedSignInWindow: {"start": "<UTC>", "end": "<UTC>"}` restricts
admission to that exact historical window (maximum ten minutes, within thirty
days) and at most one finding. Without it, an enabled worker polls the previous
ten minutes and deduplicates overlapping five-minute findings.

##### Grounded agentic historical follow-up

The optional `failedSignInAssessmentMode` defaults to
`deterministic-configured-limits`. Selecting `pinned-foundry-agent` requires a
positive `failedSignInConfigurationVersion`, an exact immutable
`target-cyber-impact` `agentVersion` and the existing pinned Monitoring assessor.
The existing `enabled` and independent `notificationsEnabled` gates still apply.
No new agent platform, query service, UI or recipient override is introduced.

Admission binds the follow-up mode, agent version and complete reviewed static
Utility IQ/procedure snapshot. The existing worker supplies the original finding,
unchanged before/during/after process, HMI, collection-health and selected
host/network evidence. It does not read current telemetry as historical context.
The server validates cited outcomes against actual observations and configured
limits. Missing/sparse/truncated/unauthorized historical evidence remains a
deterministic insufficient-evidence result **without invoking the follow-up
agent**. The original subsecond incident's missing process observation remains
an evidence gap.

Only approved exact-version procedure text can enter the model packet or retained
guidance; missing/unapproved/over-budget guidance has explicit gaps, not substitute
steps. Procedure references are not an authorized response plan or equipment
actions. The result retains evidence, Utility IQ provenance, procedure references
and snapshot hash. Changed agent/context/procedure bindings suppress results and
final delivery, including changes during a call or before sending. The existing
shared daily budget, durable reservation, lease and unknown-call holds apply;
there is no automatic paid retry or deterministic fallback after an uncertain call.
Existing deterministic tasks are not retroactively upgraded or charged.

This is **source-only**. An approved rollout must reconcile the updated
`config/cyber-impact-agent.json`, pin the returned immutable version and deploy
the application before separately enabling bounded execution. Do not relabel old
results, reset unknown notification attempts or roll back to a worker that does
not understand pending agentic tasks. No worker activation, live model request,
email, native-report change or site startup was performed for this increment.

##### Safe Foundry failure diagnostics

The shared Monitoring/impact transport now records HTTP status, an allowlisted
public service error code and a strictly validated correlation ID from
`x-ms-request-id`, `apim-request-id` or `x-request-id`. These appear in application
warning logs and structured `AssessmentUnavailable` attributes; existing case
error fields and UI are unchanged. Only a bounded 4,096-byte error body is parsed.
Oversized, malformed, unreadable or unrecognized bodies produce explicit
diagnostic-status labels while preserving the original HTTP failure.
Raw bodies, service messages, arbitrary codes/headers, prompts and credentials
are not copied into these diagnostics. No automatic retry or fallback is added.
This change is source-only and does not make a live request or change access.

##### Response Coordinator

The separately pinned, tool-free `target-response-coordinator` agent proposes
cited case briefs and follow-up intervals using current minimized native/audit
source metadata, Monitoring results/gaps and current Coach procedure references.
It does not reinvestigate cyber evidence, generate operating procedures, set
deadlines, approve drafts, send messages or control equipment. Human coordination
spans Monitoring -> Coach -> operator follow-up; it is not a prerequisite for
Coach guidance. Exposure Assessor remains a separate planned role.

The private investigations panel supports claiming/reassigning to the caller,
acknowledgement, follow-up/cancellation, versioned drafts, independent review with
complete-content attestation and <=24-hour expiry, manual action records,
independent verification, closure and reopening. Closure affects only this
coordination record, not the source incident or plant-safety state. Changed
sources suppress active drafts and require explicit rebind; histories are kept.
Human work references are attestations, not independently observed execution.
Deadlines are computed on reads; no reminder scheduler is provided.

Optional `responseCoordinator` in `infra/evidence-rollout.bicep` becomes
`EVIDENCE_RESPONSE_COORDINATOR`; it requires reviewed monitoring context and
explicit investigation assignments. `{"enabled":true}` enables human workflow
only. The AI-enabled shape is exactly:

```json
{
  "enabled": true,
  "agentEnabled": true,
  "projectEndpoint": "<existing owned Target project endpoint>",
  "agentVersion": "<reconciled immutable positive version>",
  "dailyLimit": 1
}
```

For the full shape with AI disabled, use `agentEnabled:false` and empty endpoint
and version. Reconcile `config/response-coordinator-agent.json` through the
existing `infra/cyber-impact-agent.bicep` with
`agentName=target-response-coordinator` and explicit definition approval. This
does not enable inference or create a new model/project. Existing private
Foundry routing and project inference permissions remain prerequisites.

All grants require existing `view`; `coordinate-view` permits GET,
`coordinate` permits ownership/lifecycle/draft changes, `coordinate-review`
permits independent review/verification, and separate `coordinate-agent`
permits a billed proposal request. Each write grant requires `coordinate-view`;
ordinary Coach/configuration/review authority implies none of these.
Routes are `/cyber-review/api/utilities/utility-demo-001/cases/<id>/coordination`
and POST `/<action>`. Every POST has exact `expectedRevision`, `sourceSha256`,
`note` and only the fields for that action. Actors and timestamps are server-set.

AI generation uses explicit POST `/generate-proposal`, owned acknowledged
investigating state and actual source citations. One durable reservation per
case consumes the independent configured UTC daily limit (1..128), including
unknown/stale attempts. No automatic retry/reset/replacement is provided.
Read-only status never creates coordination or dispatches inference. Lost
responses, interrupted attempts and unconfirmed write receipts require reload,
not replay. Completed proposals are suppressed when source/coordination changes;
copying a current proposal only fills an editable local draft.
Model output is not human approval. Source gaps remain visible separately.

The isolated `response-coordinator` Cosmos document has bounded CAS revisions:
128 cases, eight drafts and acknowledgements per case, 32 audit events per case,
366 daily-ledger entries and 1.3 MB total; capacity is rejected, never evicted.
No original case/assessment/notification is modified. The current POC reuses the
existing private app/identity; dedicated per-agent workers/identities, queue
automation, contact/legal policy and external submission are not implemented.
Live procedures must be independently published; no synthetic document or
automatic approval is substituted. Deployed on 2026-12-13 in private application
revision `ca-swutgt-evidence--0000026` from source `df26b17`: Coordinator version
`1` is enabled for explicit requests with a daily limit of one. Coach and
historical-impact version `1` definitions and procedure management/access are
also deployed. Background workers and notifications remain disabled. Managed
identity, ingress and registry boundaries were read back unchanged. This is
deployment readiness, not live-case/Coach or overall POC acceptance.

##### Automatic failed-sign-in demo integration

The integration uses the existing private cyber-impact worker;
it does not create four independently deployed worker applications or implement
the full future queue architecture. `agenticFollowup` is an optional nested
object in `EVIDENCE_CYBER_IMPACT_RUNTIME`; existing disabled/manual settings keep
their behavior. See `config/agentic-demo-runtime.example.json` for a default-off
shape. It is not an activation-ready profile.

Activation requires `enabled` cyber processing, a positive independently
published `failedSignInConfigurationVersion`, `pinned-foundry-agent` assessment
mode, explicitly enabled/pinned Coach, and `agenticFollowup` with exact fields:
`enabled`, `coordinatorAgentVersion`, `exposureAgentVersion`, `dailyLimit` (1–128)
and `activationWindow` (`start`, `end`, strictly increasing and at most one hour).
Use the actual reconciled immutable definition versions; the changed Coach and
Coordinator prompts must not be assumed to be deployed version 1. A fixed
`failedSignInWindow` cannot coexist with automatic advice. Select the existing
approved sender/recipient and explicit `notificationsEnabled` separately.
The existing Bicep keeps an enabled worker at one replica; it must be disabled
again after the bounded demonstration to return to scale-to-zero.

Only audit events at or after the explicit start are admitted. Earlier cases,
tasks, Coach work and notification attempts are not resumed by this mode.
Outside the activation interval no new intake, inference or send is started.
Existing submitted receipts may still receive their bounded read-only checks;
no service success is relabelled as an inbox receipt.

Flow: distinct failed local HMI sign-ins → pinned Monitoring security triage
and persisted case → initial email → approved-procedure Coach selection. The
final email waits for saved Historical, Coach, Coordinator and Exposure results;
outbox admission also checks these prerequisites independently of worker order.
Security-only Coach does
not wait for a plant-impact verdict and is explicitly labelled
`local-failed-login-review-only`; its exact completed triage, context and
procedure bindings remain mandatory. Plant assessment waits until five minutes
after the last failed login so the requested after-window can actually exist.
Missing observations still produce insufficient evidence, never interpolation
or a safe-plant verdict.

By default, incomplete history still completes through the deterministic
evidence gate without a paid Historical request. A separately explicit
`reviewIncompleteHistory: true` is available only with bounded automatic
follow-up. It permits one reserved, pinned Historical agent to review the
unchanged gaps, coverage, original failed-login finding and reviewed Utility IQ.
It does not raise row/input limits, narrow queries, remove gaps or make cleared
over-budget evidence available. Its result is labelled
`pinned-foundry-agent-incomplete-history-review`; server validation rejects
every impact/no-impact claim when any historical gap remains. This verifies an
agent's insufficient-evidence review, not a complete plant-impact assessment.
Incomplete-review requests also supply a strict provider response schema whose
only allowed outcome is `insufficient-evidence`; relying on instructions alone
allowed a no-impact response in the actual December 17 test. Complete-history
requests retain the pinned agent's normal response format. Rejection logs
include a canonical response hash and bounded validation reason, not the raw
model response. The application still independently rejects invalid responses;
it never converts a rejected no-impact verdict into an accepted result.
The existing daily limit, activation, lease and no-retry protections still apply.

After the bounded historical task completes, separate tool-free Coordinator
and Exposure models run automatically. Their state lives under
`responseCoordination` and `exposureAssessment` on the existing task, separately
from human coordination and the plant verdict. Coordinator receives
`admission: automatic-triage` with a null owner and false acknowledgement; it
suggests a brief/interval without assigning, acknowledging, scheduling or
approving anything. Human-requested Coordinator proposals retain their
separate existing permission/admission path.

Exposure reads reviewed Utility IQ inventory/relationships and actual
per-family historical coverage. It explains server-validated gaps with actual
citations; missing, truncated, unavailable and late evidence cannot become a
no-gap result. It does not observe live access-path configurations, scan hosts,
validate vulnerabilities or replace native cyber investigation. Periodic
utility-wide assessment remains outside this case-based slice.

Automatic advice reserves one attempt per model/case before inference. Its
separate shared daily ledger and the existing global assessment ledger both
apply; unknown/interrupted calls are held without replay. An exhausted budget
is explicit, not a fallback. Source/context/pin changes suppress stale results.
The case screen shows advice and gaps literally, separate from human ownership,
acknowledgement, approvals and independently verified manual follow-up.
No model output blocks accounts, changes equipment or sends external reports.

`savedResultsReadback: true` separately constructs configured, pinned result
validators even while `enabled: false` and `notificationsEnabled: false`.
It does not start a worker, instantiate a sender, invoke a model or extend an
activation window. Matching saved results can remain visible after parking and
activation expiry; changed source/context/procedure/pin bindings are still
suppressed. Default paused settings continue to construct no model adapters.

Live procedures require actual authorized human review, publication and
version-pinned configuration linking. The December 17 exercise used the
previously human-approved, published edition `1.0.2`; the repository draft is
not substituted for it. Unit fixtures exercise simulated service/model
responses, not real approval or delivery.

##### December 17 unattended actual-HMI test

**Outcome: blocked, not successful five-agent end-to-end acceptance.** The owner
authorized an unattended repeated-failed-login test without waiting for email
acknowledgement. Two distinct controlled source exercises ran: the original
and one fresh confirmation with complete response diagnostics. No failed
attempt was reset or replayed, no human finding was approved, and no equipment
command was posted.

The integration image was built from exact source
`d52fd6455c4c60d11877b804e63eb790dbe14da7` after the entire
[validation workflow](https://github.com/srvenkatms/smwtarget/actions/runs/50095853658)
succeeded, including actual OpenPLC and Bicep checks. Private app revision 46
used immutable runtime digest
`sha256:69ba090dc5aad2d74c002fee41e87210741b2353cfb437f6753f7fead1666de8`.
Revision 47 retained that image and changed only the paused cyber runtime's
readback window to the already expired `15:42:23Z`-`16:42:23Z` interval.
The actual confirmation execution used its own separate, bounded activation;
the expired readback window did not extend or activate either test.
Workers and email stayed globally disabled; guarded, one-shot management
operations used the unmodified installed production classes for the selected
case only. Identity, ingress, registry and unrelated settings were preserved.

| Item | Original | Fresh confirmation |
|---|---|---|
| Native case | `31acf1e6-277f-5c83-bae7-6d465f4c8fbc` | `49033250-425b-5544-84f9-948fb2cc8d74` |
| Actual HMI activity, UTC | `15:42:25Z`-`15:43:14Z` | `16:41:01Z`-`16:41:50Z` |
| Actual source | Five HTTP-401 login responses and five separately verified cloud HMI audit records | Five new HTTP-401 responses and five new cloud audit records |
| Monitoring 4 | Completed: potential concern, low severity | Completed: potential concern, low severity |
| Coach 2 | Completed: approved-procedure guidance | Completed: approved-procedure guidance |
| Historical 1 | Provider completed; native validation rejected | Provider completed; prohibited no-impact outcome rejected |
| Stored historical state | `unknown / AssessmentUnavailable` | `unknown / AssessmentUnavailable` |
| Coordinator 2 / Exposure 2 | Not invoked | Not invoked |
| Final email | Not admitted or sent | Not admitted or sent |

Actual provider response IDs:

| Case / role | Response ID |
|---|---|
| Original Monitoring | `resp_079ce16f54f1f998016b2403a8166c87d1a170116a0ef49bdc` |
| Original Coach | `resp_0e992a11bbf865bb016b240632544c87d1a408a5e8807bf9d5` |
| Original Historical | `resp_0764de0ba84fd6ef016b240a90dd8087d19d52d31bf9fe2b32` |
| Confirmation Monitoring | `resp_0cae45cac93ea7f0016b24116eac6087d1b8ccd23f45f374df` |
| Confirmation Coach | `resp_0ad8abf12338637e016b2411bdeeac87d1b6e0545f76eef460` |
| Confirmation Historical | `resp_0df5ef4d1bc1a074016b24128e6fe087d189371bcc87b0d3af` |

The fully captured confirmation Historical request has SHA-256
`b98eec13815f2c3705e91bdf06f36edc17ef33e665847a786c0676204a628558`;
its actual provider response has SHA-256
`79b39de6f930c62c41e6f4ab03ab144d01151c23321aa2f63d083d3bd5ff8dbe`.
It returned `no-impact-observed-in-available-evidence` with a 1,444-character,
single-line summary. Validation rejected it specifically because
`Incomplete history cannot support an impact/no-impact assessment`.
The original response was not fully captured; read-only retrieval returned
404 because responses were not stored. Do not infer its exact invalid content
from the later confirmation.

The confirmation's unchanged required history was
`16:36:01.390897Z`-`16:46:50.283586Z`. Queries returned 65 process records,
five audit records, 65 health records, no selected Windows rows, 250 selected
Linux rows, 250 selected firewall rows and 28 VPN rows. Linux and firewall
queries were capped, and the packet exceeded 180,000 bytes. All four historical
evidence arrays were consequently cleared with `recordsRetained: false`.
The model received the original five trigger records, reviewed Utility IQ,
coverage and explicit `linux-truncated`, `firewall-truncated` and
`historical-input-budget-exceeded-no-truncation-fallback` gaps, not the discarded
raw history. Query counts do not prove the model reviewed those records.
No query was narrowed, row/byte bound raised, gap removed or plant-safety
conclusion accepted.

Each initial notification was submitted exactly once after saved Monitoring:

| Case | ACS operation | Native service result | Aggregate SMTP delivery evidence |
|---|---|---|---|
| Original | `421ac734-61d9-5fc6-b1bd-a705125bd55b` | `Succeeded`, attempt 1 | One `Delivered / Success` event at `15:49Z` in `15:45Z`-`15:50Z` |
| Confirmation | `c7072af5-9480-556e-b83d-3719d3f9e708` | `Succeeded`, attempt 1 | One `Delivered / Success` event at `16:48Z` in `16:44Z`-`16:52Z` |

The read-only `DeliveryStatusUpdate` metric came from the owned ACS resource,
split by message status, result and sender domain. It has no message-ID or
recipient dimension: these are supporting resource-level SMTP counts, not
message-specific recipient logs, inbox placement, message opening or human
acknowledgement. No final assessment notice was sent, and no acknowledgement
was awaited.

Normal paused backend history displayed both retained actual cases and their
real stage states without inference, email, state writes or altered unrelated
records. The confirmation site was parked at `16:59:39Z`; the independent
watchdog confirmed parking at `16:59:53Z`. An independent scoped Azure read at
`17:03:57Z` confirmed all six owned VM instances deallocated and the site
firewall `Succeeded` with no IP configurations. Retained original generations
were not started. Manual-human UI acceptance, native Sentinel/Defender routing,
complete historical impact assessment and all-five-agent completion remain
unverified. Both historical attempts remain held; a new bounded test must not
silently reset or replay either one.

The follow-up insufficient-only request-schema hardening was committed as
`c27cc16fdffd2b7f7e711f0313455a997eb8bccf`. Its entire
[exact-source validation and image-export workflow](https://github.com/srvenkatms/smwtarget/actions/runs/50109646212)
succeeded. The authentic exported archive and actual disconnected constrained
listener were independently verified before private publication. The app-only,
preview-guarded Bicep rollout deployed revision `ca-swutgt-evidence--0000048`
using runtime digest
`sha256:48130c37f492b90ca75bc09c0d4a58eeaf843bb5b7038096047375aae83dd654`.
The original identity, ingress, registry, unrelated environment values, disabled
workers/email and already expired saved-results window were preserved; no agent
definition or permission changed. Installed source hashes and normal paused
readback of both actual cases were verified at `17:18:47Z` and `17:19:29Z`,
with no model calls, native-record changes or new notification. This verifies
deployment and retained history, not acceptance of the new schema by a live
inference call. At that verification time no post-fix inference had run.

###### December 17 synthetic-input rerun

The user clarified that the rerun should use synthetic data, not actual HMI
activity. The initially resumed source window was cancelled before a failed
login, case admission, model call or notification. Its guarded lifecycle and
independent watchdog confirmed parking at `18:16:45Z`; the six site VMs were
checked deallocated before synthetic ingestion, and the owned firewall was
independently read as `Succeeded` with no IP configurations.

Exactly five generated `Simulation: true` HMI audit rows were ingested through
the existing private DCR. Their IDs, source, kind, timestamps, payloads and
actual workspace provenance were independently matched before case admission.
No actual HMI request, equipment action, synthetic native-security finding or
human approval was performed. Actual model requests carry an explicit synthetic
notice; outgoing mail is prefixed `[SYNTHETIC TEST]`.

Case `8299daf0-ad73-5720-b05f-b8d55ae59415` completed actual Monitoring 4
(`potential-concern`) and Coach 2 (`guidance`). The initial ACS operation
`43642e2e-c21b-5c49-9681-9c8b9be84f74` returned `Succeeded`, attempt 1.
Historical's request returned HTTP 400 / `invalid_payload`, request ID
`5e29cc62-435f-4a64-93ed-ff7eba16cc2f`; no completed Historical response exists.
The native attempt remains `unknown / AssessmentUnavailable`. Coordinator,
Exposure and final mail were not run for that held case.

The request-level `text.format` override is incompatible with pinned-agent
invocation. The correction moves the insufficient-only schema into a separate
immutable version of `target-cyber-impact`, reconciled declaratively with
`incompleteHistoryOnly=true`. Runtime configuration requires its explicit
`incompleteHistoryAgentVersion` pin before enabling incomplete review.
Admission binds both Historical pins; changing the gap pin suppresses that
task. Completed results record the version actually invoked. Complete-history
requests retain the original version and no request sends a `text` override.
No validator, evidence bound, missing-history flag or no-replay guard is relaxed.
The entire [exact-source `0941556` workflow](https://github.com/srvenkatms/smwtarget/actions/runs/50127803551)
succeeded. Its authentic image export and disconnected constrained listener
were verified before private publication and app-only Bicep deployment as
`ca-swutgt-evidence--0000049`, digest
`sha256:1b76c8bda4959c6b12ca8a2a5730036eaeef4136747209cf1e3652c8da88f00f`.
The actual separate gap-only Historical definition is version 2, SHA-256
`ca74b277c67d2831c3f2147747a24c36c1b434ecdee964dd4b4418816a3742f9`.
Only its explicit runtime pin and the image changed; identity, ingress, other
settings and globally disabled workers/email were preserved.

A separately recorded five-row synthetic run
`81ffc970-75b2-4232-adee-8c329e8f2bc8`, case
`ccca0453-4ca6-5a8d-aa2a-80cb3aa026cf`, completed actual Monitoring 4, Coach 2
and Historical 2. Historical response
`resp_0c3b4563e7ccb16e016b243333474087d19f8873f5db632db6` was provider-completed
and natively validated as `insufficient-evidence`; all seven missing-history
and continuity gaps were preserved. Its pinned request contains no `text`
override. This verifies the HTTP 400 correction, not five-agent completion.
Initial test-email operation `588ad563-3b04-585c-9693-4e9433f604e1` returned
ACS `Succeeded` on its second status poll at `19:17:33Z`, send attempt 1.
Individual inbox delivery or reading is not established.

Both automatic advisory admissions subsequently stopped **before provider
calls**, retaining `unavailable / ValueError`. Read-only native tracebacks
identified their UUID-only citation validation: the exact Historical evidence
also includes eight real owned VPN diagnostic IDs, represented by 64-character
lowercase SHA-256 values rather than collector UUIDs. Focused integration
reproduction fails for both normalized firewall and VPN records without the
correction. The source fix admits these two canonical evidence-ID forms only;
case/workspace IDs and process/health bracketing remain UUID-only, and model
citations still must belong to the exact source packet. Unknown, malformed,
duplicate and out-of-scope citations are not permitted.

The existing held admissions are preserved and ordinary ticks cannot replay
them. No final email was sent for this held case. The receipt-backed HMI
simulation view retains its actual held states; the separate completed run
below does not rewrite it.

##### Completed synthetic-input Azure acceptance (December 17)

The citation correction was committed as
`53a46c3dd83775b16cfb04232b85bd08807cc433`. All four jobs in its
[exact-source workflow](https://github.com/srvenkatms/smwtarget/actions/runs/50137218273)
succeeded. The authentic export and disconnected constrained listener were
verified before private publication and guarded, app-only Bicep deployment as
`ca-swutgt-evidence--0000050`, image
`sha256:6c75aabb0ec382363ea47e9b9ebeeba370e591b297fa758175ef23a62d520f58`.
Every environment value, managed identity and ingress configuration was
preserved. No agent definition, role assignment or service was added.

Fresh run `e3da30c4-a47d-4368-a9a9-0acc0a570412`, case
`a3d35caf-064c-503d-b3dd-647f05ee4eff`, task
`d3f0e67c-3dd5-5791-a930-84b029f2da63`, used five synthetic failed-sign-in
audit records, generated between `19:32:56.863425Z` and
`19:33:36.863425Z`. Azure ingestion and exact source payloads were independently
verified before actual production-class inference. There were exactly five
provider calls, each completed, natively validated and durably saved:

| Actual agent/version | Validated outcome | Actual provider response |
|---|---|---|
| Monitoring 4 | `potential-concern`, low | `resp_0cf558d2f4c5b4f1016b243a364dec87d1ba8ab7acba6834dc` |
| Operator Coach 2 | `guidance` | `resp_0f4bfccc2b6192b1016b243a7c60c487d18ea82504584c9c05` |
| Historical 2 | `insufficient-evidence` | `resp_0e269eb30d7a4ed1016b243b055cf487d1b33c6b2cc335f469` |
| Coordinator 2 | `needs-evidence` | `resp_065b8548b1fed599016b243b42454887d1933d6ec9fc461f46` |
| Exposure Assessor 2 | `reviewed-gaps` | `resp_09a36602790fc692016b243b6a89a487d1bc5086a23e2ca850` |

Historical retained all seven actual missing-history/continuity gaps. Its
valid insufficient-evidence outcome did not prevent Coordinator or Exposure
from running; their completed results do not clear compromise, plant impact
or safety. The previous failure and focused normalized firewall/VPN regression
tests establish the citation-format correction; this new run does not claim
every possible network citation was selected by the model.

Both outgoing messages carried the actual `[SYNTHETIC TEST]` label. Initial
operation `4d2624f7-72f8-5909-afe0-104110979a63` and final operation
`a2e9614e-7331-5313-add3-d782efd7ed4e` each used exactly one send attempt and
returned ACS `Succeeded`, independently read at `19:45:34Z`. This proves
service processing, not individual mailbox delivery or reading. The bounded
ACS delivery-metric query through `19:51:12Z` returned no timeseries; a
read-only management check found no existing ACS diagnostic settings.
No recipient acknowledgement was requested or awaited.

After completion, guarded revision `ca-swutgt-evidence--0000051` selected
only the expired `19:32:54.863425Z`-`19:33:51.863425Z` saved-results window.
At `19:48:56Z`, the ordinary backend independently reread the same completed
case and both successful operations, with no model calls and no native record
changes. Global workers and notification sending remain disabled. The
independent final management read confirmed all six managed VMs deallocated
and the owned site firewall successfully unallocated; no site was started.

The simulation UI independently displayed all nine receipt-backed steps as
completed, five validated agents and `2/2; inbox unverified`. Generation stays
disabled and refresh remains read-only. Saved input/provider-response hashes,
immutable agent pins, actual labelled transport receipts, normal paused
readback and parking evidence passed the final saved-evidence verifier.
This acceptance covers synthetic audit inputs through the real Azure cloud
workflow only. It does not establish actual HMI authentication collection,
human execution/approval, physical plant safety or native Defender routing.

The audit-only run above has no generated plant readings and
therefore is not plant-context acceptance. The full-context fixture
`hmi_failed_logins_with_plant` corrects that test-data omission: 31 complete
plant snapshots and 31 cursor-consistent HMI health rows sampled every 30
seconds, plus five failed logins spanning five minutes. Five minutes before
and after the login activity make exactly 15 minutes. All 67 records retain
the existing collector schema and explicit simulation marker. Plant values
reuse the process model with automatic pump hysteresis and are checked
against the selected reviewed configuration's limits. Synthetic historical
timestamps and late ingestion remain visible; neither live collection nor
real OpenPLC execution is claimed. The observer rejects partial fixtures and
does not mark Historical completed without its actual non-truncated
31-process/31-health/5-audit coverage and a gap-free production history gate.

The first such run, `cb6e54cb-1ee1-4704-95c5-adb7720414d5`, ingested
all 67 records and supplied all three phases without history gaps. Monitoring
and Coach completed, but Historical 1's actual response
`resp_0bfce9105f539a1c016b244500d46087d19ea0417dfc464110`
cited six during-window process snapshots and no before/after process IDs.
The unchanged production contract rejected it with
`Impact result must cite ordered before/during/after operational evidence`.
Task `026b09a8-ef3d-5c10-b8f2-1be9f80a4de2` remains held; Coordinator,
Exposure and final email were not run for it. Complete data availability alone
is not a valid accepted Historical finding.

The complete-history prompt now prioritizes selecting a process event strictly
before the activity, one within it and one strictly after it, plus audit and
available security citations, before composing concise prose. It neither edits
provider results nor relaxes the validator or forces an outcome. Deploy it as
a new immutable complete-history definition; preserve the separate gap-only
version and the held attempt. Any new acceptance exercise needs distinct
source IDs, admission and receipts.

**Complete full-context acceptance, December 17, 2026.** The distinct run
`3bbeee5d-4b58-4e23-82cf-8dad61d2bf53` created case
`3ae29b4a-67f9-5259-92cb-2a1bd1408535` and task
`00c269cd-1f2d-5cda-9048-500e789ecf75`. All 67 exact synthetic records were
independently queried after ingestion. Their observation window is
`20:36:56.944615Z` to `20:51:56.944615Z`; failed sign-ins span
`20:41:56.944615Z` to `20:46:56.944615Z`. The actual Historical request
contained all 31 process snapshots (93 configured-tag observations), 31 health
rows, five audit rows and 28 real selected VPN diagnostics, without truncation
or history gaps. Windows, Linux and firewall queries returned no selected rows,
which is not proof of complete auditing or absence of activity.

| Actual pinned agent | Validated outcome | Original provider response |
|---|---|---|
| Monitoring 4 | `potential-concern` | `resp_0cdbac347f88adf9016b244c9d687c87d19b0c54eaf90caf5d` |
| Coach 2 | `guidance` | `resp_0f3c8ebbb637a51c016b244ce22a3c87d1b07163adda049e89` |
| Historical 3 | `no-impact-observed-in-available-evidence` | `resp_06f057bc40f12704016b244da0b8e887d184f065e1b200e908` |
| Coordinator 2 | `coordination-brief` | `resp_08feee0bc7a46661016b244de6523c87d19f3a575b3de81da8` |
| Exposure 2 | `reviewed-gaps` | `resp_0efd0d101df866d5016b244e1d828887d1ac1065c6b65ca864` |

Historical's unmodified provider output cites process ID
`8228f3a2-3efc-5b41-a07e-d35dde0f56b9` before the activity,
`2342e151-5a21-59c3-9d2f-96699f0cbc23` during it, and
`4c161ba8-20ee-5c7e-bbf7-e7dbc08fca98` after it, plus supplied audit and
security IDs. Independent replay of the pure native validator passed against
the exact saved request; it did not rerun inference or alter citations. The
actual labelled request was 121,068 bytes, below the unchanged 180,000-byte
limit. Source `7de86c2` changed the declarative full-history instructions, not
the production validator or deployed runtime modules.

The immutable complete-history definition is version `3`, SHA-256
`79c3d03f7cb4d3808e92e02d98fe509c75ed714783e49759c28f7f748b3d6fdb`.
Its original IaC reconciler exited once with code 0; the ARM wrapper had
reported `ContainerGroupTransitioning`. The original receipt was recovered
without resubmission, the resource subsequently read `Succeeded`, and the
exact definition was independently read from Foundry before use. App revision
52 changed only this complete-history pin; gap-only version 2 and the tested
source-53 runtime image were retained.

Initial email operation `75f2c97d-43ef-5abc-85ca-b2a09a9d71c5` and final
operation `5c155035-3d26-55f1-83e9-a82f0baaf6e7` both reached ACS `Succeeded`,
with one labelled submission and two status checks each. Final mail followed
all five saved results. There was no resend, recipient acknowledgement or
inbox-delivery claim. Automatic advice used exactly two additional
reservations (the shared day ledger moved from 2 to 4), without resetting it.
The earlier Historical-1 attempt remains held without reset or another inference.

Revision 53 restored an expired, narrowly scoped normal-backend readback.
At `21:10:05Z` it exposed all saved results and both operation statuses with no
worker thread, sender, new inference or native-record changes. Independent
management reads confirmed all six owned VMs deallocated and the site
firewall `Succeeded` with no allocated IP configuration. The observer displays
all nine actual checkpoints, uses compact diagram labels without dropping the
full IDs/outcomes from the timeline and inspector, and does not leave a
completed assessment labelled as awaiting a verdict.

The private saved-evidence acceptance manifest is
`.local\hmi-plant-phase-rerun-20261217\acceptance.json`, SHA-256
`47178be675692a25eedcc5bbd7e1bb6bc322f458ef12ff478b95174801e20407`.
It fingerprints the actual stage receipts; raw host/security evidence is not
published to the repository. This proves synthetic-input Azure cloud
execution, not live HMI/PLC collection, current plant state, compromise,
physical water safety, performed procedures or a human-approved response.

##### Case-based Operator Coach

###### Approved procedure management

**December 14 update:** portal revision 31/source `cb3c661` has the explicit
role-authorized self-review policy and Azure-valid `operation_id` /
`content_sha256` metadata names. The user read, approved and published immutable
recovery edition `hmi-failed-signins-demo / 1.0.2` through the actual UI.
Its review truthfully records self-review by the assigned author/reviewer,
not independent approval. The independent managed-identity exact-version Blob
GET confirmed full saved-content equality and:

- Blob version: `2026-12-14T03:30:04.0880313Z`.
- Canonical content SHA-256:
  `823dbfdee11d0f51bd217297b1a31e9252d5b559411254c274c33ba1739f2af8`.
- Publication operation: `1d7d14a5-02db-4da4-bbcc-56b45feace35`.

The user separately approved saved settings revision 5 (creating revision 6)
and published utility configuration version 2 (current saved revision 7).
Independent production readback verified its 1.0.2 reference, matching draft
and published settings, and published context approval. The library is revision
11. The post-publication draft approval flag is false; publication consumed that
approval, not the approved published snapshot.

The older 1.0.1 publication operation
`08ee02cc-eb0a-490f-80c3-7dd68b372911` remains `unknown` after read-only
reconciliation and a read-only HEAD returned 404; it was not reset or replayed.
No approval was carried into 1.0.2. Workers/email remain off and the fresh
guided HMI-to-agent test has not started.

The deployed administration panel provides **upload -> human review ->
versioned publication** for `utility-demo-001`. It reuses the existing
`/administration/` sign-in, delegated `Configuration.Manage` boundary and
same-origin authenticated API; no additional OAuth flow or redirect URI is
created. Configuration editing/approval/publication and the case-level `coach`
permission do **not** imply procedure authority.

Opt in with `procedureLibrary: {"endpoint":
"https://<owned-Target-account>.blob.core.windows.net"}` in the existing evidence
rollout. This sets `EVIDENCE_PROCEDURE_LIBRARY` and requires explicit cloud
configuration publication, monitoring-context reads and administrator assignments.
An empty object keeps the feature off; enabling it never enables a worker.
Per-utility `configurationEditors` grants require existing `view` plus
`procedure-view`; separately grant only the needed `procedure-upload`,
`procedure-review` and `procedure-publish` permissions. These are server-side
application permissions, not automatically assigned Entra/Azure roles.

Only UTF-8 `.txt`/`.md` sources up to 32 KiB and **8000 complete text characters**
are accepted, with an explicit document ID and semantic version (at most 32
characters). No PDF/DOCX extraction, OCR, truncation or Markdown/HTML execution is
performed. Canonical document JSON must also fit the existing 64,000-byte
knowledge limit. Include all warnings, prerequisites and applicability in the text;
external images/links are not fetched. The exact source-byte SHA-256, full saved
text, canonical document hash, authenticated author and server time are retained.
The original file bytes are not separately archived. UTF-8 BOM decoding is
explicit; CRLF and the remaining content are preserved.

**Live draft checkpoint, December 14, 2026, 02:22 UTC:** the expanded
[HMI failed-sign-in response playbook](procedures/hmi-failed-signins-demo.md)
was uploaded once through the assigned administration UI as
`hmi-failed-signins-demo / 1.0.0` for `utility-demo-001`. The candidate is in
private Cosmos `target/monitoring-workflow`, document `procedure-library`,
at library revision 1. The complete 7,862-byte CRLF source and stored text have
SHA-256 `f7666ab3debadd813f1a5db2badd050462b9a0788f55fb4afb19beebae03c2de`;
the canonical document hash is
`52f84bd1050543cdbd13349ad882ba27e53a6ac9669d2aecee599ea727db67d7`.
An independent managed-identity point read verified the exact saved content.
The source-byte hash refers to that exact upload, not a Git blob with normalized
line endings.

Both `review` and `publication` remain null for this historical 1.0.0 candidate.
At that checkpoint, the UI prevented uploader self-review. It remains an
AI-assisted lab draft, not an approved operational procedure or Coach retrieval
pin; the confirmed publication above belongs to separately reviewed 1.0.2.
Operational
readback receipts are under `.local/hmi-playbook-20261214/` (ignored, not
guaranteed in a fresh clone). The earlier empty-library checkpoints are historical.

Candidates and human decisions live in the isolated `procedure-library`
document in existing private Cosmos `target/monitoring-workflow`. Editions are
immutable, including rejected editions: corrections require another version.
The reviewer must differ from the uploader unless explicitly granted
`approve-own` plus `procedure-review` on this utility. This reuses configuration
self-approval authority, not a new bypass or an implicit procedure grant.
Publication still needs separate `procedure-publish` permission.
Approval requires a full-content attestation, a human
note and the exact saved content hash/revision. Rejection needs a note but not
an approval attestation. The UI displays the full literal saved text, identities,
hashes, decision and publication receipt.
Self-review additionally records `role-authorized-self-approval` alongside the
real author/reviewer IDs and is not independent review. Client-supplied
self-approval flags are rejected. Existing independent reviews remain valid;
a stored self-review without its exact audit marker is invalid.

The authenticated routes under `/administration/api/configuration/utilities/`
are:

| Route | Exact JSON fields |
|---|---|
| `utility-demo-001/procedures` GET | No body; assigned procedure-view only |
| `utility-demo-001/procedures` POST | `expectedRevision`, `documentId`, `version`, `sourceFormat`, `sourceBase64` |
| `utility-demo-001/procedures/<documentId>/<version>/review` POST | `expectedRevision`, `contentSha256`, `decision`, `note`, `contentReviewed` |
| `utility-demo-001/procedures/<documentId>/<version>/publish` POST | `expectedRevision`, `contentSha256` |
| `utility-demo-001/procedures/<documentId>/<version>/reconcile` POST | `expectedRevision`, `contentSha256` |

`sourceFormat` is `text` or `markdown`; base64 preserves upload bytes over the
existing bounded JSON transport. The server supplies all identities, timestamps
and approval pins. Storage is bounded to 32 documents, 8 editions per document
and 1.3 MB of whole history; exhaustion rejects a write rather than evicting data.
There is no editing, deletion or revocation UI in this increment.

Publication reserves one operation durably **before** its single conditional
Blob PUT (`If-None-Match: *`) to
`approved-knowledge/utility-demo-001/<documentId>/<version>.json`. Versioning
must be enabled (already declared in `infra/data.bicep`). An exact version ID,
operation/hash metadata and complete version-specific readback must agree
before a retrieval pin is saved. Missing versioning, conflicts, changed bytes,
lost responses or interrupted finalization never become approved success.
Unconfirmed attempts cannot be republished. Explicit reconciliation requires
publication authority and performs **HEAD + exact-version GET only**, verifies
the original attempt's ownership and retains its original publisher/error.
A foreign existing blob is never adopted. Browser uncertainty or failed refresh
blocks further mutations until an explicit successful reload.

Deployment prerequisites remain explicit: existing private DNS/TLS connectivity,
scoped Cosmos point-read/create/replace access, Blob versioning and approved Blob
publication access. New `infra/procedure-library-access.bicep` is an independently
gated entry point (`publicationAccessApproved=true`, exact tenant/subscription).
It resolves the existing evidence app identity and grants a custom read/write
role **only at the existing approved-knowledge container**, with no delete,
account-key or account-administration actions. Its role definition is assignable
only in the managed data resource group. The shared knowledge-reader role is
unchanged. No role is granted merely by enabling the UI, and no live grant was
performed here. Artifact CI compiles/packages this entry point for recreation.
Azure RBAC grants read/write, not create-only or human-review enforcement; the
private application enforces those conditions. As with the existing custom-role
bootstraps, the subscription role definition is retained after resource-group
teardown, without a surviving container-scoped grant, and reused on recreation.
Candidates, reviews and blobs are managed data: destruction loses them unless
separately exported/backed up and restored under an approved policy. Redeploying
source/IaC does not reconstruct human procedure approvals or uploaded content.

After confirmed publication, explicitly add the shown `{documentId,version}`
reference to utility settings, then review and publish those settings. This
does not happen automatically. Draft/rejected/approved-but-unpublished/unknown
editions are unavailable to Monitoring/Coach. Existing externally pinned
knowledge remains exact-version readable and cannot be shadowed by an upload;
storage failures never trigger fallback. Newly available procedure bindings can
invalidate older assessment/Coach snapshots; no old case is backfilled, retried
or reinterpreted automatically. No model call, email, equipment command or
incident resolution is part of procedure management.

###### Coach selection and runtime

The first Coach slice is an independent, tool-free `target-operator-coach`
definition, not another historical-impact verdict or a general chatbot. It
selects/prioritizes applicable approved procedure references for **completed
audit-derived UC-01 assessments**. Native-report and other process-case coaching
are not added in this increment.

The Coach receives the bound assessment, evidence IDs, affected assets and
reviewed static Utility IQ. It may return only approved document IDs, exact
versions/content hashes and supporting assessment citations, or `not-applicable`.
The server validates every selection and builds a **review checklist**, attaching
each complete approved procedure with its provenance. It never accepts generated
operating steps or excerpts stripped of warnings/prerequisites. Applicability
remains an agent suggestion, not incident-specific response approval; declining
applicability is not a safety or no-action verdict.

Missing assessment evidence or approved procedures produces
`guidance-unavailable` with explicit gaps **without a Coach model call**. Nothing
is interpolated, substituted or labeled safe. Procedure publication and
authorized knowledge pins remain human prerequisites; the last live snapshot
had no published procedures, and no placeholder live runbook is created here.

Optional cyber-impact runtime settings are `operatorCoachEnabled` (default
`false`) and `operatorCoachAgentVersion` (its own immutable positive version).
Activation also requires the existing enabled UC-01 runtime and selected
published policy. Coach work runs after existing assessment delivery processing,
so initial and historical notifications do not wait for coaching. It sends no
additional email and cannot automatically acknowledge/resolve cases or control
equipment.

The existing utility-scoped assessment task retains separate `operatorCoaching`
state, input/result hashes, pinned version and single-call reservation. The
shared daily budget and bounded concurrent-work limit apply. Unknown/interrupted
calls are held without automatic retry or fallback; admission failures are
explicitly unavailable, not fabricated guidance. Changed assessment, agent,
context or procedure bindings suppress stale results, including changes during
calls and subsequent readback. The existing case GET API/dashboard shows
the status and literal approved content; GET never starts or queues coaching.

###### Operator acknowledgement and procedure-review tracking

The source-only case dashboard also supports deliberate human acknowledgement
and reversible procedure-review checkboxes. Existing `view`, `submit`, `review`
and `review-own` permissions do **not** grant this authority. An explicit
utility-scoped `coach` permission in `cyberReviewAssignments` is required; no
live assignment or Azure role is added by this implementation.

Both POST routes live under
`/cyber-review/api/utilities/utility-demo-001/cases/<caseId>/operator-coaching/`:

| Route | Exact JSON fields |
|---|---|
| `acknowledgement` | `expectedRevision`, `coachingSha256` |
| `checklist` | `expectedRevision`, `coachingSha256`, `step`, `reviewed` |

Use the guidance hash and progress revision returned by the existing UC-01 GET.
Checklist steps are one-based; `reviewed` is a boolean, and acknowledgement must
precede review tracking. Only current completed guidance with an actual
checklist is actionable. Foreign cases, stale evidence/context/procedures/agent
pins, held or unavailable guidance, and conflicting revisions are refused.
The authenticated actor and server time are retained; callers cannot supply
either identity or timestamp. The original acknowledgement is never replaced.
Every review/reopen action is retained in a bounded 32-entry audit trail; a full
history refuses another change rather than evicting provenance.

State is stored separately as `operatorCoaching.progress` on the existing task,
bound to the full guidance, historical result and immutable agent/context
snapshot. The dashboard renders recorded actor/time and reviewed counts
literally. After an uncertain mutation, it requires an explicit UC-01 reload
without retrying or assuming failure. Stale guidance hides its progress.
Marking every procedure reviewed is **not** verified procedure execution,
incident resolution, an authorized response plan or a plant-safety verdict.
These routes do not call a model, dispatch notifications, activate workers,
change the source case/report or send equipment commands.

Reconcile `config/operator-coach-agent.json` through the registered
`infra/cyber-impact-agent.bicep` entry point with
`agentName=target-operator-coach`, explicit definition approval and the existing
tenant/subscription/group guards. This uses the existing definition-deployment
identity, creates no role grants and performs **no model smoke invocation**.
Pin the returned version only in a separately approved application rollout.

This source-only POC reuses the existing private application worker, identity
and case store with a separate logical Coach definition/gate. The future
architecture's dedicated per-agent Container Apps/identities is unchanged, not
claimed implemented here. No Azure resource deployment, permission change,
worker activation, live request, email or site startup was performed.

`GET /cyber-review/api/utilities/utility-demo-001/failed-signins` requires existing
utility view authority and never dispatches. `POST` to the same route requires
existing submit authority and exact JSON `windowStart`/`windowEnd`; it validates
actual source evidence and queues only, respecting a configured fixed window.
It accepts no report text, source override, recipient or invented incident
metadata. Activation/real emails require a separate bounded live-operation
decision; a code/test success or dashboard GET does not enable them.

The current application remains revision 20 / source `07c6e63`; this continuation
has not yet been deployed. Live acceptance must show the exact source finding,
unchanged native report, cited result or honest gaps, actual available procedure
references, one initial and one final outbox and actual recipient receipt.
Service submission/`Succeeded` is not inbox receipt. Do not retrigger the five
logins, start site resources, grant declined incident-read or invoke Perception
to obtain that proof.

**Combined evidence application extension deployed (December 12):** the existing
historical reader now also queries the existing selected Windows Security,
Linux authentication/service, firewall and VPN families. It reuses their exact
resource/category/event selections, private Monitor transport and existing
identity permissions; it adds no connector, source or permission. Process,
HMI login/action audit, collection health and these four security families
share the case's unchanged five-minute-before/activity/five-minute-after window,
with an absolute observation window of at most 70 minutes inside 30 days and
a separate ingestion/retrieval cutoff. Each family remains capped at 250 rows.
Historical queries do not substitute current dashboard snapshots.

The assessment input and durable impact result include `security` records with
their original IDs, resource identities, timestamps, table/workspace provenance
and before/during/after phase. The packet also carries the pinned reviewed
relationships. Native host/network resource identities are not relabeled as
physical plant assets: `securityAssociation` explicitly records time/resource
association only, unverified physical mapping and no established causation.
The original saved report, its version/hash and its review are not modified.

Coverage distinguishes successful `no-records-in-window`, returned records,
`partial`/truncated, `unauthorized` (HTTP 401/403) and unavailable/invalid
families. One failed family does not erase the other families or become an
empty healthy feed. Partial/unauthorized/unavailable families gate the existing
handoff to insufficient evidence without a model call. Quiet successful
queries are disclosed, not treated as proof of complete auditing or no attack.
The bounded packet is rejected explicitly if oversized; evidence is not
silently truncated to fit. Available security rows become valid model citations,
and a non-insufficient combined result must cite at least one when present,
in addition to the existing mandatory operational and HMI citations.

Security rows never repair `process-during-no-actual-observation`, prove a
physical impact, or permit widening the original activity window.

The user-requested application-image-only deployment
`target-combined-evidence-20261212` succeeded with one ARM submission. Ready
revision `ca-swutgt-evidence--0000020` runs exact source
`07c6e637d68e905edd1051e8a73cbdd10680d1e6`, immutable image
`acrtgtyrdoxikwabeak.azurecr.io/target-runtime@sha256:ea0a6949a283dbfb60f12704683b98d418ebae1aa65f3d0bab403181909c4b72`.
Exact-source export/test Actions run `48943838332` succeeded. Read-only
reconciliation confirmed readiness and unchanged disabled worker gates;
eight private served assets and fifteen access/method/origin denials were
verified at `2026-12-12T07:01:34Z`. All six site VMs remained deallocated and
the firewall parked. An authenticated read-only reload preserved case revision
1 / report version 1, its original 11049-byte report hash and packet hash,
still awaiting authorized review. No review/attestation, permission change,
runtime activation, model/native investigation, notification or site startup
was performed. Only the two hash-verified temporary deployment archives were
removed; rollout receipts were retained locally.

The matching tool-free agent definition remains source-only and requires a
separately authorized deployment; live execution also requires explicit
runtime activation. The deployed reader is not evidence of an autonomous
analysis/notification flow or full POC acceptance.

The optional `cyberImpactRuntime` app parameter becomes
`EVIDENCE_CYBER_IMPACT_RUNTIME`. Its base keys are `enabled`,
`notificationsEnabled`, `agentEndpoint`, `agentVersion`, `emailEndpoint`,
`senderAddress`, and `recipient`, with the optional UC-01 fields described above.
Empty/absent disables it. Notifications cannot
be enabled while the worker is disabled. The fixed existing recipient and
approved sender/project endpoints are validated; no equipment access, new
source approval, role grant or native Perception invocation is added.
An enabled background worker requires minimum replicas 1, independently of
the scheduled Monitoring runtime; disabling one does not activate the other.

The worker uses isolated `cyber-impact` state in the existing scoped private
workflow container. An explicit reviewer POST dispatches only the current
approved report version/hash. The approval, policy/context binding and report
are revalidated before the model call, result commit and final send. Reads
never dispatch work. Duplicate dispatches reuse a deterministic task. Stale
approvals suppress results and sends. Leases and a bounded daily reservation
count limit work; an interrupted/uncertain paid call becomes held/unknown,
not an automatic paid retry or invented verdict.

Historical retrieval selects observed-time records with a separately bound
retrieval cutoff, including admitted late-ingested records. It does not reuse
the scheduled worker's current-state window. Before/during/after coverage,
source provenance, process/health continuity, HMI action audit, reviewed
context validity and configured limits are checked. Truncation, unavailable,
conflicting or insufficient history produces explicit insufficient evidence
without calling a model. Successful assessments cite exact supplied records
and distinguish an observed configured-limit anomaly from no impact observed
**in the available historical evidence**. Neither proves cyber causation,
current plant state, water safety or equipment health.

`config/cyber-impact-agent.json` declares the separate tool-free ordinary
prompt agent `target-cyber-impact`, using the existing project/model without
changing scheduled `target-monitoring` version 2. The guarded
`infra/cyber-impact-agent.bicep` reconciles its immutable definition with the
existing deployer identity. It creates no model or role and never performs a
paid synthetic smoke or live investigation; definition creation is not live
assessment acceptance.

| Additional API, relative to `/cyber-review` | Admission and effect |
|---|---|
| GET `/api/utilities/utility-demo-001/cases/{incidentGuid}/impact/{reportVersion}` | `view`; exact report version's task/result and final-notification status only |
| POST `/api/utilities/utility-demo-001/cases/{incidentGuid}/impact` | `review`; explicit `expectedRevision`, `reportVersion`, `packetSha256`; enqueue current approved version only |
| GET `/api/utilities/utility-demo-001/cases/{incidentGuid}/security-notification` | `view`; independent initial-message status, even before report import |
| POST `/api/utilities/utility-demo-001/cases/{incidentGuid}/security-notification` | `submit`; empty JSON; re-read actual exact-workspace/exact-rule Sentinel incident and atomically queue one initial message |

Initial notification admission does not require the report, native run or
human review, but it is an explicit action, not an automatic event listener.
It requires the app's separate
`Microsoft.SecurityInsights/incidents/read` permission at the WaterGuard workspace.
The existing conditional log-query role does not provide it. This additional
permission was declined for the current test: no automatic grant, impersonation
or fabricated incident fallback is permitted. The initial route therefore
remains disabled/unavailable until a separately authorized deployment.

Initial and final entries use distinct deterministic message identities and
the existing durable send/poll mechanism. Final assessment and outbox creation
are atomic. Unknown submission outcomes are held for reconciliation, not
blindly resent. A service submission or `Succeeded` operation is **not**
recipient-delivery proof. The linked screen renders report/result text
literally and separates explicit queue/dispatch buttons from status reads.

The current demo utility has no saved/published policy and context review pins
are empty. Keep the impact runtime and notifications off; do not manufacture
human approval or substitute the unreviewed seed to make a demonstration pass.
Offline Python/DOM fixtures are not a real native report, human review,
historical live execution or received email.

## Identity and hosting gates

### Current approved deployment path

The user subsequently directed deployment with the monthly cost review
**deferred**, selected the admin human reader, and approved only dashboard
identity access, own-API SPA preauthorization, human assignment and separate
private ACR-pull/bounded query identities. The monthly estimate is still
unreviewed; no hard spending cap or unattended eight-hour shutdown is claimed.
These current approvals supersede the historical cost-only hold for this
particular rollout, not for arbitrary future services or broader access.

The guarded `evidence-portal` and `evidence-permissions` roots are now admitted
to source-bound Bicep artifacts. From clean committed source and the approved
human context, `scripts\evidence_portal.py` supports independent `publish`,
`deploy` and `verify-private` stages using an exact-target manifest. The manifest
requires separate current hosting/reader/runtime/own-API references and an
explicit `costReviewDeferredReference`; it never marks costs reviewed.

```powershell
python scripts\evidence_portal.py publish --manifest <approved-manifest> --archive <verified-image-archive>
python scripts\evidence_portal.py deploy --manifest <approved-manifest>
python scripts\evidence_portal.py verify-private --manifest <approved-manifest>
```

Publication requires the successful immutable image build, unchanged application
source, verified archive/loaded-image identity, actual limited-listener tests,
and private DNS/TLS for the owned public-disabled registry and data endpoints.
Registry login/push uses a temporary isolated Docker credential directory and
the already selected local engine; it does not replace shared Docker settings
or retain the registry login.
Deployment refuses caller-supplied unverified image digests and consumes only
its private publication receipt. Hosting and scoped runtime roles are Bicep;
the generated origin is then passed to separately approved owned Graph Bicep.
Owned Graph configuration runs in two verified stages: define the API scope,
human role and assignments with `preauthorize=false`, read back the exact scope
and access boundary, then apply `preauthorize=true` for the existing scope.
Graph rejected preauthorization when its permission ID was introduced in the
same application update; that failed update is not scope creation or consent.
The first stage omits preauthorization rather than clearing an existing approved
entry. Neither intermediate stage is live acceptance, and unexpected existing
access remains a blocker.
After a Graph failure with verified hosting outputs, use
`python scripts\evidence_portal.py resume-access --manifest <approved-manifest>`.
This requires the incomplete deployment receipt and independently rechecks the
actual private host, image and bounded runtime grants before either Graph stage;
it does not redeploy hosting or republish the image.
The Log Analytics row attribute uses
`UtilityId<$key_case_sensitive$>`, as shown in Microsoft's
[granular-RBAC REST condition example](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/granular-rbac-use-case#build-restrictive-condition).
Azure rejected the unqualified `record:UtilityId` attribute during the first
hosting rollout even though the actual table contains a string `UtilityId`
column. The explicit dictionary-key marker corrects that syntax without
changing the principal, workspace, allowed tables or utility filter. Artifact
admission rejects the unqualified form; compilation alone cannot prove a live
role assignment or query authorization succeeded.
The two credential-free enterprise applications are assignment-required and
assigned only to the approved human. Only the SPA is preauthorized for this
API's delegated scope; no Graph data permission, client secret, general
tenant-wide consent or application permission is granted.

Successful source admission or deployment is not live acceptance. The helper
reads back actual app ownership, API/SPA scopes, preauthorization and exact
human assignments; private verification checks private DNS/trusted HTTPS and
unauthenticated denial. Actual authorized human sign-in, scoped fresh query
results, stale/feed-loss behavior and effective no-plant isolation remain
separate acceptance evidence. Failed Azure permission/condition deployment
preserves its receipt and never retries with a broader role.

The managed Container Apps infrastructure group is service-created and is not
an arbitrary addition to the original three managed groups. Do not use the
original full-destroy path without explicitly accounting for the hosted
environment and its service-managed infrastructure. Provider registration,
supported human VPN-client import and applicable licence prerequisites remain
explicit manual prerequisites, not pretend IaC.

The portal is a separate cloud application, **not a container on the HMI or
another utility VM**. No host is deployed by this change. Before
deployment, review the hosting SKU/region/cost, private ingress/routing/DNS,
outbound Entra signing-key access, and source permissions. New hosting,
registrations, consent, reader grants and managed-identity permissions require
approval. Do not deploy these files through `finalize` or the HMI update.

Two-stage Microsoft Graph Bicep follows the existing VPN registration pattern:
`infra/entra/evidence-registration.bicep` creates the two owned single-tenant app
registrations; `evidence-permissions.bicep` configures the API v2 access-token
audience, admin-only delegated `Evidence.Read` scope, user-only `Evidence.Reader`
role/approved assignments and exact SPA redirect URI. **Only the separately
approved registration stage has been applied and read-back verified in the
configured target; permissions and hosting remain undeployed.** Use the intended
tenant and explicit reviewed parameters; capture
actual app IDs from the first stage. Admin consent is a separate gated operation,
not implied by application configuration. No client secret is needed for SPA PKCE.

### Separately approved, non-billable registration stage

The user subsequently approved **only** the two owned, single-tenant,
credential-free registrations. `infra/evidence-registration.bicep` now admits
that stage through exact target parameters and a default-false creation gate.
The Graph module declares the signed-in creator as owner. This does not admit
hosting, permissions, tenant consent, enterprise applications, provider
registration or power changes; the paid deployment hold remains.

From clean committed source, using only the separately approved human sign-in:

```powershell
python scripts\evidence_registration.py --manifest <exact-target-manifest> `
  --approval-reference <owned-registration-approval-reference> `
  --confirmation "CREATE swutgt-phase1 TWO OWNED EVIDENCE REGISTRATIONS"
```

The helper verifies actual registration authority, refuses foreign,
credentialled, already-configured or differently owned apps, declares only the
two application objects, and checks actual IDs and creator ownership against
the IaC outputs. Its receipt distinguishes registration success from hosting,
consent and reader/runtime grants. Partial failure preserves created objects
for reviewed idempotent recovery; it never deletes applications or silently
grants wider permissions. The owner is resolved from the approved current human
context, not copied from the original tenant when preparing another target.

### Tested image preparation without local Docker

Owner-dispatched `.github/workflows/validate.yml` with `export-evidence-image=true`
builds the runtime from the dispatched immutable source, runs the actual
disconnected listener at the proposed CPU/memory limits, and exports that tested
image with its image ID and archive SHA-256. The option defaults to false and
does not export on ordinary pushes. Its one-day private repository artifact is preparation,
not private ACR publication or deployment. It has no Azure login or write
permissions. Verify the artifact against the successful run's source and
printed archive hash before loading, repeating the listener checks and
publishing through the private registry network. Do not enable public registry
access to work around unavailable local Docker or artifact storage.

For Docker engines that expose a platform config ID after load rather than the
build engine's OCI index ID, use `verify_evidence_image.py --image <loaded-tag>
--archive <archive> --archive-sha256 <successful-run-hash> --build-image-id
<tested-build-id>`. It verifies the immutable archive hash and OCI descriptor
chain to the saved Linux/amd64 configuration before accepting either identity
representation; the actual disconnected listener checks still run.

An approved hosting manifest must also declare the host, private HTTPS ingress,
certificate references, scoped query identity and assignments. Do not silently
use existing deployment/collector identities or broad subscription Reader.
Source image must be digest-pinned after validation. No production host manifest
is admitted to execution while the budget gate remains blocked. The offline
hosting definitions below are validated separately from lifecycle artifacts.

Required runtime configuration:

| Variable | Meaning |
|---|---|
| `EVIDENCE_API_AUDIENCE` | API application GUID; exact audience of v2 access tokens |
| `EVIDENCE_SPA_CLIENT_ID` | SPA application GUID; required token `azp` |
| `EVIDENCE_WORKSPACE_ID` | Actual workspace customer GUID, not ARM resource ID |
| `EVIDENCE_PORTAL_ORIGIN` | Exact reviewed HTTPS origin; direct TLS uses `.swutgt.internal`, ACA mode uses the generated `ca-swutgt-evidence.<environment>.westus3.azurecontainerapps.io` FQDN; no trailing slash |
| `EVIDENCE_HOSTING_MODE` | `direct-tls` by default; `container-apps` only behind the declared isolated ACA ingress |
| `EVIDENCE_READERS` | Server-side JSON map of approved Entra user object GUIDs to `["utility-demo-001"]`; role alone does not grant utility scope |
| `EVIDENCE_TLS_CERT`, `EVIDENCE_TLS_KEY` | Required only for direct TLS; read-only external certificate/key paths, no keys committed |

Run the existing runtime image with `python -m target.evidence_server`. The
dedicated Gunicorn listener uses TLS on 8443, does not trust forwarded identity
or scheme headers and disables request access logs to avoid logging OAuth codes.
The approved ingress must preserve the exact external Host and validated TLS
scheme, or use an explicitly reviewed adapter; no proxy-trust bypass is provided.
Certificates must be valid/trusted for the private origin. OAuth callback/code
queries must be redacted from any separately configured ingress access logs.
The explicit ACA mode instead listens on HTTP 8080, requires an exact external
Host plus the ACA-overwritten `X-Forwarded-Proto: https`, and does not rewrite the
request from forwarded-host/address/identity headers. It is unsafe on an
arbitrarily reachable HTTP listener: use it only with the declared internal
environment, VPN ingress restrictions and no direct pod-port exposure.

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

Coding and offline tests need no WaterGuard VPN. Human viewing of the deployed
private portal requires VPN/private DNS and an independently assigned application
role. Authorized CI runs can query inside approved private networking without the
operator laptop VPN. Do not change corporate proxy, certificate or DNS settings.

## Proposed live hosting: approval required

The smallest candidate is **one Container App serving the API and both tabs**,
in a new internal workload-profiles environment with only the Consumption
profile. This is a proposal, not a deployed service or permission grant.
The user approved the bounded host/access proposal, then retained the
**$1,500/month budget and directed offline IaC/cost review only, no deployment**
after the actual cost check failed. That later decision controls execution:
no provider registration, app/identity creation, consent or grants have been
performed for this portal.

Read-only inventory confirms the WaterGuard tenant/subscription, the private West
US 3 workspace, the existing Premium registry
`acrtgtyrdoxikwabeak` in `rg-swutgt-u001-data`, and cloud VNet `vnet-cloud` in
`rg-swutgt-platform`. The candidate dedicated subnet `10.60.5.0/27` is currently
unused; recheck overlap, delegation and quota before deployment. The
`Microsoft.App` provider is **NotRegistered**: registering this provider in the
WaterGuard subscription is an explicit part of the requested hosting approval,
not an operation performed by this proposal.

### Hosting and access boundary

- Place the environment, app and two new managed identities in the owned
  platform group. Declare its dedicated cloud subnet, NSG/routes and private DNS
  in IaC. No new UtilitySite VM, store, Search service or paid security feature.
- Set the **environment internal** with public application access disabled.
  App-level external HTTP ingress is needed for VPN/VNet clients to reach that
  internal load balancer; app-level internal ingress would restrict access to
  other apps in the environment. These two settings are not interchangeable.
- Start at 0.25 vCPU/0.5 GiB, zero minimum and one maximum replica, single-revision
  mode. Cold starts are accepted. Validate startup/memory/query concurrency before
  accepting this size; stop for review rather than silently increasing it.
  Revision transitions can temporarily overlap and incur additional usage.
- Use the exact generated platform HTTPS FQDN/certificate with a private DNS
  zone linked to the existing cloud VNet/resolver. Do not expose the application
  to obtain a free custom-domain certificate. No additional ACA environment
  private endpoint, Dedicated profile, planned-maintenance feature or NAT gateway.
- Permit operator VPN HTTPS, required DNS, private Monitor/registry access and
  documented Entra/platform egress. Explicitly deny application traffic to the
  site VNet/PLC; do not break required platform health/control-plane ports.
  Internal hosting still has a platform-managed public IP for **outbound**
  connectivity; that is not a public application endpoint.
- Record the ACA-managed infrastructure resource group as part of environment
  ownership. Azure manages its load balancer and associated resources: do not
  modify or directly delete this group. Extend lifecycle inventory to verify
  its cleanup after approved environment deletion; existing teardown alone
  does not prove this new environment reproducible or fully removed.

### Least-privilege identity proposal

Use a new system-assigned app identity for queries and a separate user-assigned
identity for image pull. The query identity receives only
`Microsoft.OperationalInsights/workspaces/query/read` and
`Microsoft.OperationalInsights/workspaces/tables/data/read` in a custom role,
assigned **only to the owned workspace**, with mandatory ABAC conditions:
`TargetEvidence_CL` rows for `UtilityId=utility-demo-001`, plus only `Heartbeat`,
`Syslog` and `Event`. The API additionally restricts host rows to the four exact
owned VM ARM IDs. The existing workspace is utility-specific; table permission
is not itself a host-row isolation guarantee. Validate the conditions with
positive and excluded-table/utility queries and check for inherited broader
grants. Do not change existing workspace authorization/protection settings.

The pull identity receives **AcrPull only on the existing registry**, whose
current permission mode is `LegacyRegistryPermissions`; it has no Monitor role.
Registry-wide pull is not repository isolation. Do not change the registry's
permission mode as part of this proposal.

Create only the two single-tenant API/SPA registrations already described above,
consent the SPA to this API's delegated `Evidence.Read` scope, and assign
`Evidence.Reader` plus the server-side utility mapping to the explicitly approved
human reader. No Graph data permissions, client secret, tenant-wide user role,
Sentinel URBAC activation, Defender or Perception grants are included.
Application registration/consent and Azure role definition/assignment require
the respective authorized administrators; Entra Security Administrator alone
does not establish those authorities. Verify applicable application MFA policy
and actual sign-in; an absent policy is a blocker, not permission to modify
tenant-wide Conditional Access.

Initial deployment is owner/operator-run from reviewed exact source using
existing authorized permissions. New deployment-role grants, CI federation,
main promotion and existing FIC changes are **not** bundled into this approval.
Keep privileged bootstrap separate from the application's identities. Runtime
identities have no deployment, role-assignment, VM, RunCommand, PLC/write,
workspace-key or security-containment permissions.

### Incremental cost estimate

Public retail estimates in USD, before tax/discounts, assume a 730-hour month.
No subscription free allowance is assumed available. The demo column means
**60 actual billed active hours**, including startup/scale-down time, not merely
60 hours with a browser open.

| Incremental component | 60 billed app hours | App active all 730 hours |
|---|---:|---:|
| 0.25 vCPU/0.5 GiB compute | $1.62 | $19.71 |
| Managed Standard load balancer, $0.025/hour | $18.25 | $18.25 |
| Standard IPv4 outbound IP, $0.005/hour | $3.65 | $3.65 |
| Private DNS, requests and processed/transfer data planning allowance | $4.00 | $4.00 |
| New selected application/system logs, including applicable existing Sentinel ingestion, planning allowance | $10.00 | $10.00 |
| Estimated incremental subtotal | **$37.52** | **$55.61** |

Request a **$60/month incremental review envelope**, not a hard spending cap.
The last two rows are allowances, not measured usage or verified subscription
rates: preflight must validate actual logging/transfer assumptions and the
account's prices. Keep application access logs off and never log OAuth codes or
tokens. Networking continues billing at zero replicas. Existing lab costs and
remaining headroom under the $1,500/month total budget have not been remeasured;
require an actual cost/forecast check before provisioning. Stop for another
decision if the complete estimate exceeds the envelope or total budget.
Cost alerts are delayed and do not guarantee that actual spending stays below it.

Retail includes $0.10/hour management-feature meters. Current official billing
and pricing documentation applies these to Dedicated profiles, environment
private endpoints and planned maintenance; **none is selected here**. Verify
this against the account quote before provisioning: an applicable extra meter
would add about $73/month and invalidate this proposal's envelope. Do not
quietly enable one of these features.

Sources: [billing](https://learn.microsoft.com/azure/container-apps/billing),
[pricing and management-fee applicability](https://azure.microsoft.com/pricing/details/container-apps/),
[managed networking charges](https://learn.microsoft.com/azure/container-apps/custom-virtual-networks),
[ingress](https://learn.microsoft.com/azure/container-apps/ingress-overview),
[granular Monitor permissions](https://learn.microsoft.com/azure/azure-monitor/logs/granular-rbac-log-analytics),
and the [public retail API](https://prices.azure.com/api/retail/prices).

### Historical offline hosting hold (superseded for this rollout)

Commit `c23935aa4f63e026382e81f01c05b40539c36c14` passed exact-source CI run
[45921398088](https://github.com/srvenkatms/smwtarget/actions/runs/45921398088),
including actual OpenPLC, unit/IaC, runner prerequisites and Bicep build.
That proves source validation, **not deployment**.

That original commit uses direct TLS on 8443 and is not the ACA-adapted source.
The follow-up supplies the explicit ingress mode described above and
`infra/evidence-portal.bicep`, with separate environment/DNS/app/pull/read-access
modules. It declares the internal environment, VPN-only HTTPS restrictions,
private DNS, zero-to-one Consumption replica, digest-pinned existing runtime
image, system query identity, separate pull identity and conditional Monitor
role. It uses the existing runtime image's nonroot user; the portal entry point
does not start the HMI, collector or PLC. Selected console/system diagnostics
use Azure Monitor without granting runtime workspace keys.

The root entry point defaults `deployPortal=false` and fails explicitly unless
enabled in the exact WaterGuard tenant/subscription. This is not proof of budget,
MFA, consent, administrator authority or source admission: those remain
prerequisites. Mandatory `workspaceName` and `registryName` parameters must come
from the verified target foundation outputs, not inherited physical names.
The source profile fixes the tenant/subscription and owned data/site groups;
capture and review recreated-resource binding changes rather than broadening
scope. For a different tenant/subscription, follow the
[sequential target preparation guidance](phase-1.md#sequential-redeployment-to-another-tenant-and-subscription),
rebuild the scope-bound runtime image, and reauthorize application readers and
identities. Old images, secrets and consent are not portable merely by changing
an ARM deployment parameter.
These definitions compile in CI **outside the published lifecycle artifact**.
There is no new deployment workflow, CI federation or automatic provider
registration. Do not run hosting or permission stages while the budget hold
remains. Only the separately approved non-billable registration stage above is
admitted; registration does not approve these remaining stages.

Before eventual application, create the approved registration stage, provision
the admitted host with its actual app IDs, then configure exact generated-origin
SPA permissions, separately approved consent and the verified human reader.
The API refuses unassigned/unauthorized requests during configuration; an
infrastructure deployment is not acceptance. Require applicable MFA before
accepting human access. Never trust identity headers or use forwarded addresses
as identity. Validate the new immutable source and registry digest before any
execution; passing the original commit's tests does not admit this follow-up.

Base network updates must retain the host's `evidenceSubnetNsgId` and
`evidenceSubnetRouteId` outputs in the corresponding `infra/main.bicep`
parameters. Both default empty for the existing base environment. Supplying
only one reference fails; silently omitting both after a portal exists is not an
approved base update. Providing both also includes the declared managed
infrastructure group in the base budget filter so its networking costs are not
silently excluded; this does not make alerts a spending cap.
Full host lifecycle orchestration, cleanup receipts for
`rg-swutgt-evidence-managed`, and destructive/recovery acceptance are not yet
established. Do not directly edit/delete Azure's managed infrastructure group.

`scripts/verify_evidence_image.py --image target-runtime:test` starts the actual
listener in a disconnected Docker container limited to 0.25 vCPU and 512 MiB,
checks origin/proxy-header and missing-reader denials, then stops its own process.
It uses only explicit fixture identity IDs, no credentials or source queries.
CI builds the actual runtime image before this check. The local shared Docker
daemon is unavailable and was not started or reconfigured.

Live acceptance must prove private DNS/trusted HTTPS, authorized human access
and denied unassigned readers, bounded actual Monitor data with source/freshness
indicators, feed-failure/stale animation behavior, no site access, application
MFA, and reproducible declared hosting. Genuine Perception remains unavailable
and excluded from this hosting approval; steps 11-13 remain blocked.

### Historical actual-cost review and deployment hold

`scripts\evidence_preflight.py --manifest <reviewed-manifest> --cost-policy
<reviewed-on-demand-policy> --output <new-report-path>` performs repeatable,
read-only readiness inspection using the existing human Azure context. It
requires the exact source target and owned foundation names discovered from
that target, checks provider registration and active transitive application-admin
roles, and refuses foreign or credentialled application registrations.
Registration authority also admits a Member when the live tenant's
`allowedToCreateApps` policy is enabled: absence of an application-admin role
does not prove owned app creation is denied. This does **not** establish
tenant admin consent, preauthorization or enterprise-app assignment authority;
those remain independently verified and approved stages.
Optional `evidencePortal.readerObjectId` selects an explicitly approved enabled
human; its assigned Premium license and applicable unconditional MFA are checked
against live directory data. Report-only/risk-only policies, alternate OR grants
and applicable exclusions are not accepted as unconditional MFA.

The manifest's `evidencePortal` section separately requires `approvalReference`,
`readerApprovalReference`, `runtimeAccessApprovalReference`,
`consentApprovalReference` and `runtimeDigest`. Their presence is not a grant or
proof of image publication. Missing review, old cost waivers and unavailable
Graph data are explicit blockers, never successful empty inventories. The
report keeps `deploymentAuthorized=false` and the command exits nonzero:
actual immutable image/source verification, hosting availability/quota,
source/artifact admission, consent/configuration and live acceptance remain
separate stages. It never registers a provider, changes a role/MFA policy,
deploys a resource or powers down the site.

The read-only Cost Management query on November 27, 2026 covered only the three
owned lab groups. Month-to-date charges were **$217.36**. The complete November
24-25 records averaged **$60.12/day**, projecting approximately **$1,804 for a
30-day month** if that operating pattern continues. Adding the portal's planning
estimate projects roughly **$1,842-$1,860/month before tax**, not within $1,500.

| Existing service | 30-day run rate from those two days |
|---|---:|
| Azure Firewall | $902.88 |
| VPN Gateway | $302.40 |
| Azure DNS | $181.12 |
| Virtual Machines | $214.54 |
| Other owned services combined | $202.73 |

These are observed-cost extrapolations, **not an official forecast, quote or
full-month bill**. The forecast API failed with an unsupported `BillingPeriod`
grouping on both tried API versions. Billing lag, partial days, future usage,
credits, tax and licensing can change the result. Firewall/VPN/DNS alone account
for about $1,386/month at this rate; merely scaling the portal to zero cannot
close the existing gap.

No service was stopped, downgraded or destroyed. Existing resources continue
accruing charges; the budget is not a hard cap. A supported capacity/operating
plan must be costed and explicitly reviewed before changing required security,
access, availability or retention. Do not assume a cheaper firewall SKU,
registry tier, DNS replacement or destructive daily rebuild is equivalent to
the approved architecture. At that earlier gate, the decision was **source
preparation only**; the current narrowly approved rollout defers that review as
recorded above without claiming the estimate fits the budget.

### Explicit synthetic deployment checks

`python -m target.agentic_smoke --synthetic --run-id <new-guid> --payload <encoded-fixture>`
can check all five pinned prompt definitions (four roles, including Monitoring's
separate historical-impact definition) inside the existing managed app. Use the
labelled fixture from `tests/test_agentic_smoke.py::synthetic_fixture`, compressed
with zlib and base64-encoded, with the actual reconciled immutable versions.
It uses the configured project and the app's managed identity; it never reads
utility stores, creates cases, submits email or records human approval.

Every request is labelled synthetic. A temporary per-run receipt records actual
response IDs, validated outcomes and uncertain failures. Inspect a started or
failed receipt without replaying that run; an interrupted console is not evidence
that inference never happened. These checks are not live-incident, inbox-delivery,
approved-procedure or production-readiness acceptance.
