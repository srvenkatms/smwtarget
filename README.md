# WaterGuard

*Cybersecurity investigation and response coordination for small water utilities.*

Connect operational evidence, reviewed utility knowledge, and AI-assisted
assessment to help small water utilities identify suspicious access, understand
potential operational implications, and retrieve approved response procedures.
WaterGuard provides an Azure-based reference implementation with private
access, infrastructure as code, traceable case processing, and human review.
**Process control stays local; cloud agents do not operate equipment.**

WaterGuard is the product name; **Utility IQ** remains its evidence-and-context
layer. Existing `smwtarget`, `target-*` and Azure/API identifiers are unchanged.
Archived references and versioned procedure source retain their original
content and provenance.

[Solution overview](#solution-overview) |
[Business scenario](#business-scenario) |
[Architecture](#solution-architecture) |
[Data isolation](docs/solution-accelerator-overview.md#data-isolation) |
[Costs](docs/accelerator-costs.md) |
[Get started](#get-started) |
[Readiness](#implementation-and-readiness) |
[Documentation](#supporting-documentation)

> **Reference implementation, not production certification.** This independently
> maintained project is not a Microsoft-published or Microsoft-supported
> accelerator. The current lab uses actual OpenPLC with an emulated water
> process. Real ingestion, deployed agent definitions, individual live checks,
> and complete UI-to-agent acceptance are different milestones; the fresh
> all-stage UI test is still pending.

## Solution overview

Small utilities may have limited security staffing and disconnected sources of
information: HMI access logs, process readings, host events, asset inventories,
and operating procedures. An access alert alone does not explain what equipment
is involved, whether observations show operational consequences, or which
approved procedure applies.

WaterGuard connects those sources through **Utility IQ**: reviewed asset
identities, relationships, tag mappings, evidence provenance, and exact-version
procedures. Scoped agents use that context to produce cited assessments and
advisory case updates, while operators retain authority over plant actions.
Utility IQ is this project's domain-context layer, **not an implementation of
Microsoft Foundry IQ**.

### Key capabilities

| Capability | Purpose |
|---|---|
| Read-only evidence collection | Collect PLC observations, HMI audit, selected host activity, and supported network/security evidence with source and freshness information |
| Governed utility knowledge | Review and version equipment context, mappings, and procedures before they can ground an assessment |
| Evidence-grounded assessment | Separate suspicious access, bounded historical plant observations, missing evidence, and confirmed facts |
| Specialized advisory agents | Monitoring triage, historical plant assessment, Operator Coach, Response Coordinator, and bounded Exposure Assessor |
| Human-centered investigations | Review a case timeline, citations, complete approved procedure text, and explicit processing gaps |
| Reproducible operation | Bicep/Python lifecycle, pinned software, scoped identities, guarded startup/parking, and explicit destruction/data-loss boundaries |

Dashboard, Setup, Utility-Sync and the hosted Simulation share responsive primary
navigation: **Dashboard**, **Utility Setup**, **Cases & Investigations**, **Evidence &
Signals**, and **Simulation**. The current page follows dashboard
hash navigation, and sign-out stays separate. The top bar is the only primary
navigation: there is no duplicate left sidebar or reserved sidebar column.
Within **Evidence & Signals**, compact contextual controls open Overview,
Process & feed health and Security activity. **More tools** retains IQ assets &
history, Document review and Case drafts; their existing section hashes and
controller IDs are preserved. The tools menu stays open for its selected view.
This contextual navigation is absent from Dashboard and Cases & Investigations.
The standalone offline simulation is unchanged. Existing feature visibility, utility
permissions and sign-in checks still apply; navigation never activates processing.

Shared sign-in returns to the current supported Dashboard, Evidence or investigation
view, preserving the selected utility and any exact run filter. Return destinations
remain restricted to the existing relative workspace paths and their supported
hashes/query parameters; duplicate or unknown login parameters are rejected. The
browser sends the original return query for server validation instead of dropping
unsupported or duplicate fields.
The cloud listener permits HTTP request lines up to Gunicorn's finite 8,190-byte
ceiling so legitimate Entra callback queries can reach sign-in validation.
Longer request lines are rejected; access logging remains disabled. This parser
allowance does not relax login state, nonce, PKCE or return-destination checks.

Utility-demo-001 continues to read the utility-forwarder evidence path; Utility-Sync
reads its separately labelled Simulation inputs. Sync's saved-run links open the
supported Evidence & Signals view and keep the exact run across same-utility
Dashboard/Evidence navigation (switching utilities clears it). Refreshing a selected
Sync run also reads its existing, separately configuration-view-authorized run journal:
upload receipt, bounded ingestion availability, saved assessment and current notification
gate. Correlated concerns show only actually saved advisory stages and review state.
Missing, denied, failed or aged-out results are not successful processing or healthy
empty states. No refresh initiates a simulation, model, email or review.

Dashboard opens its own summary (`/#dashboard` for `utility-demo-001`;
`/utilities/utility-sync/#dashboard` for Sync), separate from **Evidence & Signals**
on each utility's `#signals` view. Root without a hash defaults to Dashboard.
Legacy `#signals` and selected-run links still open details; Sync without a hash
retains its legacy details view. Navigation, reload and browser back/forward keep
the selected view and exact utility, and each primary link has its own current state.
The detailed view keeps actual readings, recent concerns and coverage; Dashboard
shows the read-only Operations overview: six summary cards, a retained concern
table, compact process observations, source limitations, a seven-UTC-day retained
plant case trend, advisory availability and evidence feed health.
Security Investigations retains its distinct, independently authorized workspace
at `/#investigations`, not the plant-evidence view. Production and offline preview
share the same view resolver and panel renderer. Unsupported Sync hashes show
an unavailable workspace without substituting demo investigations or plant details.
Investigations defaults to **Active cases** (zero, one or many), without selecting
or running a case automatically. Choose a readable case name to inspect what
happened, attention needed and recorded evidence; its next-step button opens only
that saved report or sign-in case. History retains completed processing without
claiming incident closure. Search is visible; technical filters, manual GUID lookup
and report import are under Advanced. Routine report viewing never opens import
fields. Review still requires its separate role, exact saved version and explicit
human confirmation; selecting or viewing a case does not invoke agents or notifications.
Monitoring coverage is separate from concerns recorded in the
selected 15/30/60-minute window. Unqueried, loading, denied and failed queries are
not empty results; no recorded concerns is not a healthy-state verdict. Reported
monitoring details retain the source's full status and limitations, including
worker warnings. Refresh controls still only read saved results; they do not
start an assessment. Evidence & Signals never silently switches demo to Sync.
Both monitoring pages prominently identify the utility name and canonical ID.
Their top **Utility** dropdown lists only the actual `/api/utilities`
evidence-reader grants. Selection navigates to the supported utility's real
workspace, retaining Dashboard versus Evidence & Signals,
clearing prior readings, case/review selection and synthetic-run context. Reload
retains scope through the route, not a local-storage label. Switching never starts
monitoring or changes configuration. Configuration-only IDs such as `utility-01`
are not aliases or evidence-reader grants; Utility Setup keeps its independent
selection. A granted but unsupported monitoring ID is visibly unavailable, never
routed to demo. The current reader contract admits only demo and Sync. Simulation
links carry an explicit admitted utility; native Security Investigations are
unavailable for Sync rather than silently switching back to demo.

Operations overview uses the existing read-only
`GET /api/utilities/{utility}/monitoring-cases` under the same Evidence.Reader
and exact utility assignment as Signals, not cyber-review permissions. It reads
one existing utility workflow document (no create-on-read), bounded to 128
original Monitoring cases / 1,500,000 stored bytes, failing explicitly on
unavailable, invalid or overflowing state. This case read adds no new permission.
The 24-hour / 7-day / 30-day control filters this minimized inventory locally by
last observation, inclusively through the source's `generatedAt`, not by task
creation or inferred incident closure. Coverage shows that exact interval, retained
count and earliest observation; retention before this document is unknown.
The trend counts distinct retained cases by last observation over seven UTC
calendar days independently of that control; it is not an alert or agent-run chart.
Dashboard ignores an exact simulation-run filter (Evidence & Signals retains it).
Recorded severity and pending follow-up/review states are used as-is. Case links
open the actual utility/source/case in Cases; no selection or refresh starts work.

Process and feed health use a separate existing latest **60-minute** evidence read,
explicitly labelled independently of the case window. Tank level, chlorine and
aggregate pump output are recorded lab observations, not safety verdicts. Outflow
and individual pump schedules have no supported contract. Feed statuses and
freshness come from the evidence API; missing records do not mean healthy or
disconnected. A partial source read does not establish a complete fresh-feed total.
Security logs do not establish alert totals or security/combined incident classification.
Security investigations remain separately authorized,
and native security sources are not configured for Sync. Individual advisory agent
findings/run counts/validation rates are unavailable in this inventory. No invented
values fill those panels. Recovery attempts are not additional cases; completed
analysis or human review does not establish incident resolution.
Both utility dashboards refresh saved reads every 30 seconds while active and
authorized; switching, sign-out and view changes invalidate late responses.
Primary navigation, Simulation, Setup and detailed Evidence behavior are unchanged.
The normal Dashboard is compact: labels, values, units, timestamps and short
statuses only. Source provenance, permission errors, window/retention coverage and
unsupported metrics remain accessible under **Details** or tooltips, not repeated
explanatory paragraphs. Missing readings use `--`, with one process read status.
The 7-day chart retains only the supported plant series; a security series is
marked unavailable rather than inferred or populated with sample counts.

Security alerts use `GET /cyber-review/api/utilities/{utility}/security-alerts?windowHours=24`
(also 168 or 720). This **separate cyber-review `view`** read retains its existing
delegated scope/role, exact utility assignment, private origin and resource boundaries.
It reuses `EVIDENCE_NATIVE_SECURITY`; no source configuration, permission, model,
collection or notification workflow is added. Under the existing private Monitor
transport, Sentinel counts distinct `SecurityAlert.SystemAlertId` records linked
through actual `SecurityIncident.AlertIds` to the latest retained incident records
whose analytic rule IDs are exclusively admitted. The incident association scan is
30 days; unassociated alerts and deleted/older incident exports are outside coverage.
Sentinel's window uses alert-record `TimeGenerated`, not incident time or a claim
of original detection time. Defender for Cloud counts actual native alerts associated
with the existing owned Azure resources, using `timeGeneratedUtc`. Each source is
capped at 250 results; truncation shows observed lower bounds, never an exact total.
The window control issues a new absolute bounded source query, unlike the local
retained-case filter. Source bars report their own provenance and status; exact
vendor/product/systemAlertId duplicates are removed from the combined KPI, so bars
are not additive. Different IDs are never guessed equivalent. A queried zero,
absent binding, source denial, unavailable table/read and truncated or partial
inventory remain distinct; none means a healthy feed. No security `view` assignment
or unsupported Sync scope means no authorized count, not substitution of demo data.

For independent local visual acceptance, run
`python scripts/preview_operations.py` and open `http://127.0.0.1:8846/#dashboard`.
This loopback-only, GET-only preview serves the production Flask routes/templates
and browser controllers with conspicuously **fictional** relative-time retained
cases, process evidence, authoritative-shaped native alert dependencies and a local fixture session. It never calls Azure, models
or notification/review services, and rejects writes. Banner links select loaded,
empty, source-outage, utility-denied and signed-out fixtures using a browser cookie.
Additional links exercise partial/denied security sources and an absent native binding;
all use the actual separately authorized production alert API and controller.
The utility-denied fixture grants only demo; visiting Sync shows the actual 403.
The real case page opens a fixture source reference but unavailable detailed
services stay unavailable. The preview process must be stopped after acceptance;
this build does not deploy or change the current cloud release.

`/administration/simulation` has two explicit modes: **Demo animation** keeps
Play/Next/Reset browser-only; **Real utility test** offers one consented Start for
bounded synthetic ingestion, exact ingestion verification, normal Monitoring
assessment/case rules, the actual fresh-case historical/Coach/Coordinator/Exposure
pipeline and at most two eligible initial/final emails. Real diagram stages
use only saved run/task/case/service receipts, never canned decisions. Existing
ingestion-only APIs and saved journals remain available; Utility Setup has no
duplicate generator. Normal, health-only gap and low-chlorine inputs are supported;
other scenarios remain demo-only. Normal/insufficient-evidence outcomes do not
force a case or notification, and an existing case does not force another initial email.

Real execution is **default-off and not activated by deploying source**. Explicit
`EVIDENCE_SYNTHETIC_EXECUTION` (IaC `syntheticExecution`) contains exactly `enabled`,
`utilityId`, `configurationVersion`, `queueOnly`, `recipient` and `followup`.
`followup` contains exactly `activatedAt`, `dailyLimit` (1 or 2), `maximumEmails`
(2), `historicalAgentVersion`, `coachAgentVersion`, `coordinatorAgentVersion` and
`exposureAgentVersion`. All four are explicit immutable same-utility/workspace
model versions; no alternate utility, model or original case is substituted.
It requires reviewed process/health history and approved exact-version procedures,
the
existing same-utility/version synthetic source and reviewed assessor/runtime,
shared session/CSRF, utility `view`/`test-generate` grants, and independently
verified `Configuration.Manage` scope plus `Configuration.Administrator` role.
No grants or resources are created by this feature. Real email additionally
requires an existing sender, configured published notification policy, and the exact
existing approved recipient entered and confirmed for that run. Prerequisites
are checked before upload and immediately before sending; no recipient fallback.
`queueOnly=true` is an explicitly held-outbox alternative, not delivery.

The separately approved targeted capability selects only its admitted task and
new case's initial/final notifications; it does not enable global scheduling/notifications or process
unrelated tasks/outboxes. Synthetic notices are excluded from generic delivery,
including later global activation. Existing leases, daily assessment limits,
generation caps (3/6 records, 20 seconds, 4/day, 60 seconds apart) and case dedup
remain. Worst-case initial plus full-stage model calls are atomically reserved
before upload against the shared daily cap, never refunded after uncertain outcomes.
There is no POST/model/send retry after uncertain execution. Ingestion
observation has a 300-second budget with bounded individual reads; email service
observation has at most three status reads. A stopped/crashed task is reported as interrupted/unknown, not resumed
or repeated. UI polling is read-only and bounded; Pause/closing the page stops
observation, not irreversible server work. Accepted records may also be consumed
by independently enabled normal downstream policies.

Receipts retain exact selected input IDs/values, actual timestamps, immutable case
snapshots and selected outbox/service IDs. Service success is not inbox delivery.
Selecting an older run never substitutes the latest receipt; errors disable writes.
The full path uses the same fresh-case production engine as Sync while preserving
the separately authorized original-case recovery route. It requires exactly one
new case; existing/reused cases are not replayed. It waits for the actual five-minute
historical after-window, independently of initial-email success, then persists four
model stages, their actual tool/model receipts and an immutable advisory draft.
Missing/native coverage stays explicit. Investigation does not wait for delivered email.
Cases exposes `/api/configuration/utilities/<utility>/monitoring-case-workflow/<caseId>`
and its `/review` action for the independently granted `approve` utility role.
A person reviews the exact revision/source/findings; Simulation reads that saved
decision. No automatic approval, adoption, case closure or equipment action occurs.
Bounded read-only observation can continue while an authorized human review is pending;
it stops on a recorded decision, error, pause/sign-out or the 30-minute read budget.
An approved
recipient, targeted activation and live-test/deployment approval are still required
before live use; this implementation does not grant those approvals.

Selected HMI/native cases can show exact equipment labels from reviewed Utility IQ
context at the case's published settings version. Bound saved case labels take
precedence; separately labelled version reads supplement missing metadata without
changing incident readings, timestamps or stored findings. Only exact source/case
asset IDs and reviewed tag mappings are used. Utility display names are not plant
or site names; the current settings contract has no separate plant/site-name or
sensor-display-name fields. Unavailable context stays explicit, with no alternative
asset match or assessment triggered by reading.

Procedure selection shows a readable saved document/version, review and publication
receipt. Identities without verified display names are labelled audit IDs; hashes
and complete internal receipts remain under Technical details. Published editions
have a human-readable link instruction to plant settings. Full source text, including
draft wording or warnings, stays verbatim: publication is not proof of case applicability.

### Same-page utility test data (separate rollout required)

**Generate utility test data** admits only the selected normal, missing-plant-reading,
or utility-low-chlorine scenario for the selected, explicitly activated utility
(`utility-demo-001` or the separately reviewed `utility-sync`). Security, explained-history,
reader-fault and Sentinel design scenarios remain demonstration-only; this generator
does not manufacture native findings or start a second assessor. The low-chlorine
fixture uses half the selected published chlorine minimum, not a browser limit.
Each batch has 3 health-only or 6 plant/health records over 20 seconds. Existing
limits remain four admissions per UTC day, at least 60 seconds apart, and 64
retained journal entries; nothing is silently evicted.

**Show test result** reads the selected durable run and its exact EventIds (one-day
ingestion scan), not simply the latest run or the animation's progress. New
Azure-generated payloads carry validated `SyntheticRunId` and `SyntheticScenario`
labels in addition to `Simulation=true`. The existing WaterGuard **Process**
view displays the actual normalized records and labels. Same-portal links retain
the selected run through shared sign-in. Process and Signals accept an optional
canonical `runId` filter within their existing 15/30/60-minute view windows.
Older, unlabelled runs are not retroactively relabelled; a run outside a view's
window can have no visible records without implying failed ingestion.

**Signals** continues to read the real persisted Monitoring concern model. Its
run filter joins saved citation references to the run's exact process EventIds,
workspace and table; it never injects a signal from a generator receipt. A saved
concern can include other inputs and is not proof of cyber causation. Normal
or gap runs do not promise a concern row. Disabled scheduling is reported as
blocked/not evaluated, not successful dashboard delivery. The generator never
invokes an agent, advances a worker, enables a gate or sends email. Already-enabled
downstream policies may nevertheless consume its real records; the confirmation
explicitly acknowledges this. Actual receipt, assessment, and notification state
remain distinct from deterministic animation.

Activation prerequisites and approvals (none are applied merely by these changes):

- Existing private portal shared-session foundation, confidential-client credential
  reference and `EVIDENCE_WORKSPACE_SESSION=true`; no browser token or CLI credential
  is embedded. Cookie-backed POSTs require the existing same-origin CSRF token.
- `EVIDENCE_CONFIGURATION_PUBLISHING=true`, a published utility configuration/version,
  explicit `Configuration.Manage` and accepted administrator/app-role authority plus
  server-side `view` / `test-generate` grants for the lab utility. `view` can read saved
  runs but cannot generate. Evidence/Signals additionally require independent
  `Evidence.Read`, `Evidence.Reader` and server-side evidence utility access;
  configuration authority or sign-in alone never grants those rights.
- Existing private DCE `dce-target`, DCR `dcr-target-evidence`, stream
  `Custom-TargetEvidence`, Log Analytics `TargetEvidence_CL`, private DNS/connectivity,
  and existing identity's scoped query and Cosmos `target/monitoring-workflow`
  point read/write access. `EVIDENCE_SYNTHETIC_DATA` must explicitly bind the owned
  ingestion endpoint, immutable DCR ID and published configuration version.
  `infra/evidence-synthetic-access.bicep` describes the separately approved
  **DCR-scoped** Monitoring Metrics Publisher grant for the existing portal identity.
  No new service, job, broad write grant or scale increase is needed.
- Build/publish/deploy the pinned portal image only with separate rollout approval.
  Existing `scripts/synthetic_activation.py` is an explicit opt-in rollout, not a
  request to run it here. Any human utility grant still needs separate approval.
  A live ingestion acceptance run needs its own approval. Scheduling, reviewed
  context/policy/agent bindings and notifications must be approved independently
  before expecting real assessments or email; keep current disabled gates unchanged.

One irreversible upload follows durable compare-and-swap admission. Duplicate,
stale, concurrent and uncertain submissions are held; POSTs are never automatically
retried. Closing the page, Reset or sign-out cannot cancel or recall admitted
ingestion. Inspect an unknown outcome before further generation. Result/portal reads
are read-only and report denied or unavailable sources rather than sample data.
The standalone HTML file and existing local harness remain separate offline/lab
tools; neither is exposed as the Azure backend.

### Utility-Sync: separate logical utility, shared lab infrastructure

**Implementation is opt-in; its fresh context draft is not approval, publication,
deployment or live acceptance.** `config/utility-sync.draft.json` defines an
independently reviewed synthetic lab utility, display name **Utility-Sync**.
It does not rename, migrate or copy `utility-demo-001` configuration, approvals,
procedures, observations, cases or run history. The original deployed generator
and its existing receipts remain independent.

After authorized initialization, Setup lists **both utilities**, each with its own
draft, published version and status. Select the utility on the simulation page
before generating. `/utilities/utility-sync/` shows its actual
Process/Signals and exact-run links using the existing shared WaterGuard session.
Its labelled readings are synthetic input, **not demo OpenPLC or physical HMI
observations**. Native audit, host, network, Sentinel and Defender feeds are
not configured for this utility; absence is a coverage gap, not a healthy result.

Server-side admission is deliberately limited to these two utilities.
Authorization still requires the corresponding delegated scope, native role and
exact per-utility grant. Utility filters apply to queries, normalized synthetic
record identities, independently published context/IQ/model inputs, Cosmos
configuration/workflow/run partitions, case IDs, saved results and notifications.
The same run UUID produces different record IDs in each utility. A foreign
utility, mismatched source response or relabelled demo record fails closed.
Local fixture tests exercise these boundaries and preserve the original utility;
they are **not live cloud/model/email acceptance or complete production SaaS
certification**. Infrastructure and the service identity are shared, not
per-customer infrastructure, processes, Entra tenants or independently isolated
database accounts.

Reviewed full processing uses the ordinary utility-scoped worker, never an
extra assessor called by Generate. Monitoring's actual typed Decision result and
input/output fingerprints are saved with source citations and correlated to the
selected run. Normal input need not create a concern. A fresh concern can continue
after its initial lab notification is submitted and the five-minute historical
after-window is available: Historical Plant reads real scoped IQ; Coach runs only
with independently approved procedures; Coordinator and Exposure retain their
ordinary advisory/coverage limits. The supplied draft has **no procedures**, so
Coach is explicitly not eligible and gives no operating guidance. Sparse history
and unconfigured native sources remain explicit evidence gaps.

Persisted Foundry prompt-agent calls use `agent_reference`; their reasoning
settings belong to the immutable agent definition, not the Responses request.
The shared request builder omits the unsupported request-level `reasoning`
override for these calls, including Historical, Coach, Coordinator and Exposure.
Direct-model requests retain explicit medium effort and the existing output-token
bound. If the pinned agent definition has no reasoning configuration, its
effective effort is the service/model default, **not verified medium**; changing
that configuration requires a separately approved agent version.
The documented `include: ["reasoning.encrypted_content"]` selection remains in
stateless Historical exchanges so opaque continuation state is not discarded.
See the [project Responses contract](https://ai.azure.com/api-reference/llm/responses/create-response.md)
and [prompt-agent definition schema](https://ai.azure.com/api-reference/llm/agents/create-agent-agents-create-agent-from-code.md).
Offline transport fixtures are not proof that every remaining option is accepted
by the deployed service.

The documented Foundry `function_call`, `reasoning` and assistant-message
**output** provenance fields are optional:
`agent_reference` must contain the literal reference type and bounded agent name
matching the invoked pinned agent; its optional version must match when present.
An omitted output version is not independent proof of that version: the request
still uses the pinned version. `response_id` must be a bounded string matching the
actual outer response ID. Nulls, unknown nested provenance keys and mismatched
identities remain rejected. Reasoning/function-call unknown keys and unsupported
routing fields (`namespace`, `caller`, `async`) remain rejected.
Each item's provenance is independently checked; adjacent matching function-call
metadata does not establish reasoning-item identity. The existing reasoning
policy still requires an empty summary and absent/null/empty content, rejects
plaintext and unknown fields, and retains opaque `encrypted_content` exactly.
Stateless continuation still requires nonempty opaque state on every reasoning
item. Compaction and other unsupported item/tool types remain rejected.
These output-only provenance fields are removed from every supported item in the
separately hashed **input** projection for stateless tool continuation, not blindly replayed.
`continuationItems` retains the original accepted output envelope;
`continuationOutputSha256` and `continuationInputSha256` bind the original output
and projected input separately. The actual response hash and literal next-request
hash remain unchanged in meaning, and archived transcripts without the new hash
fields remain verifiable without rewriting their evidence.
This follows `OpenAI.OutputItemReasoningItem` / `OpenAI.InputItemReasoningItem`,
`OutputItemFunctionToolCall` / `InputItemFunctionToolCall`, and
`OutputItemOutputMessage` / `InputItemOutputMessage` in the
[Foundry v1 Responses reference](https://ai.azure.com/api-reference/llm/responses/create-response.md)
(`POST /openai/v1/responses`, public reference checked 2026-12-30; document
Last-Modified 2026-12-22). The input schemas omit `agent_reference` and
`response_id`; the output schemas document them. This is a moving v1 reference,
not proof that an unretained response satisfied every schema or local policy.

Rejected follow-up Responses can retain a `protocolRejection` diagnostic in the
existing model-call trace/audit, capped at 2048 bytes. Shape is captured before
strict validation: fixed field names/types, counts, expected IQ-name match,
argument character count, call-ID format validity and a distinct rejection code.
Recognized provenance/routing field names expose only types and fixed enum/boolean
facts, including matches to the invoked agent and outer response identity; no
agent names, versions, namespace strings or caller identifiers are copied.
Reasoning diagnostics add only empty-summary/content and nonempty-opaque-state
booleans, never the plaintext or encrypted values. Rejected actual reasoning
provenance values and summary/content emptiness from the earlier recovery remain
unknown; this source correction and offline fixtures do not establish live
pipeline acceptance or authorize another attempt.
No rejected argument values, arbitrary names/keys, response text or opaque state
are copied into diagnostics; the original response ID/hash remains unchanged.
All other validation gates and `store: false` are unchanged. The two unknown
extra-field names in the earlier actual diagnostic remain unknown: documented
provenance candidates and offline fixtures are not proof of those names or a
successful live continuation. This cannot reconstruct unretained replies.

Fresh continuation admits at most two cases per UTC day and shares the existing
128-reserved-model-call daily utility budget. Identified returned model responses
are distinguished from reserved, skipped and held-unknown attempts; interrupted or
uncertain continuation is not automatically replayed. Saved findings can produce
one separately identified assessment-ready notice to the existing approved lab
recipient only. Submitted/service-success is not recipient delivery. The exact
saved draft requires authenticated human review with `approve`, CSRF and
revision/hash checks. That review does not adopt recommendations, operate equipment,
resolve an incident or close a case. Existing case-specific recovery approvals
do not authorize Utility-Sync recovery.
Archived request hashes and opaque transcripts remain readable in their original
format; old authorizations binding an unsupported reasoning/text override cannot
submit that request again. A source fix or image deployment does not recover the
held Utility-Sync stage. Any future recovery needs separate case-specific approval
and an auditable new attempt preserving the original hold, input/response records
and charged reservations, without resending the already-submitted initial notice.

The separately approved `target.sync_recovery.SyncRecovery` maintenance path is
restricted to Utility-Sync case `a6760cb1-fa43-547d-95aa-5814858c525f` and original
run `cb4a21fb-c381-403f-a5da-8af6dc40ac9a`. It has no browser mutation endpoint
and is never invoked by a worker tick. A read-only preparation binds the actual
immutable deployment pins, original held-record digest, published configuration,
reviewed IQ, all six queryable original EventIds, newly captured historical
packet and initial request bytes. The capture is explicitly **not an exact replay**.
The synthetic read receipt exposes only query-verified `eventIds`; stored plan
identifiers alone are not ingestion proof.
The unchanged historical lookback/window and source-validation rules apply;
historical coverage gaps are not current plant-health claims or invented readings.
Admission expires after five minutes and creates a separate recovery follow-up;
the original hold, traces, charges and submitted initial notice remain unchanged.

The approved recovery permits one attempt with at most three Historical requests
and two read-only IQ rounds, one Coordinator request and one Exposure request.
Coach remains not eligible. Every exact outgoing wire/hash is durably marked
before its external request; new stages reserve additional ordinary daily budget.
There are no HTTP/correction retries or budget resets. A returned validation
rejection is terminal; interrupted, unidentified or uncertain requests are held
without replay. Only validated saved findings can create one duplicate-protected
assessment-ready notice to the existing lab recipient. The existing portal shows
the selected recovery and still requires genuine human review; no review,
equipment action, adoption or closure is automatic.

`target.sync_recovery.SyncRecoverySuccessor` supports only a separately authorized
**second** attempt of that same case/run, after terminal-rejected predecessor
`148ff754-cabd-5408-8a2b-0bd264cf5b7c`. No new approval is embedded or generated.
Its exact authorization requires the actual new approval identity/UTC timestamp,
fixed coordinator/scope/case/run/attempt/limits, predecessor's saved full-record
SHA256 and approved immutable deployment binding SHA256. Prior recovery or
standalone-diagnostic approvals cannot be reused. Missing authority, changed
original hold/initial notice/predecessor/publication/procedure/agent pins,
active or uncertain work, a duplicate or insufficient daily budget
stops before admission. Atomic admission rechecks the chain and budget; outgoing
requests retain the existing durable wire markers. Original records, charges and
notices are never reset, refunded, unheld or overwritten. The selected portal
draft exposes all three attempt IDs, statuses and record hashes; review,
notification and expiry validate the exact chain, never an arbitrary latest row.

The second attempt retains Historical <=3 requests / <=2 read-only IQ rounds,
Coordinator <=1, Exposure <=1 and Coach 0: at most five new model requests.
The cap is **8192 output tokens per request** (at most 40960 new output tokens),
and **128000 serialized request bytes per request**, including the accumulated
Historical conversation (at most 640000 aggregate submitted request bytes).
The initial preparation retains its stricter 90000-byte bound. These are not a
dollar-cost guarantee. HTTP/SDK/correction retries remain zero; an identified
validation rejection is terminal and an uncertain/unidentified response is held
without continuation or replay. Failed Historical work retains its bounded IQ
trace as well as request receipts.

Only validated saved findings may create this attempt's deterministic ready
notice. Its exact recovery ID and one-submission marker are required by the
atomic outbox claim; the sender requires `attempts == 1` and a durable lease.
`deliver(..., message_id=...)` can claim only that exact notice without mutating
other outbox entries. Failed, unknown or interrupted submission is never resent,
including by the ordinary consumer. Other cases, demo behavior and initial-notice
retry policy are unchanged. Service success is not recipient-delivery proof.
This source path is not a new live recovery grant: deployment/execution still
require explicit new approval and fresh private-route, runtime, evidence,
immutable image/rollback and ledger checks.

`target.sync_recovery.SyncRecoveryThird` admits only the actual new coordinator-
relayed user authorization at **2026-12-30T19:13:11.051Z** (`authorized`), referenced
by that user-turn timestamp, not an invented message UUID. It is a trusted
maintenance entrypoint for the same exact case/run, not a worker or HTTP route.
Both terminal-rejected predecessors (`148ff754-cabd-5408-8a2b-0bd264cf5b7c`
and `e8e5e591-f463-58e7-8afe-b6d71893b32a`) must match their exact saved full-record
hashes, original hold/initial notice and unchanged configuration/context/agent
pins. The new authorization must also bind the actual immutable deployment.
The same atomic admission, five-minute manifest, budget and durable wire guards
apply; unknown/active work, changed evidence or pins, another approval, duplicate
or fourth attempt fails closed. All prior records and charges remain unchanged.
Portal selection, review, expiry and notification validate the complete exact
chain and expose all four records, never an arbitrary latest attempt.
The third attempt retains the same five-request/token/per-request-byte/IQ bounds,
Coach omission, zero retries and exact one-submission notice policy above.
Authorization is conditional on successful source validation, immutable image
rollout and fresh private-route/evidence/ledger checks; it does not authorize
another attempt, a diagnostic, human review, adoption, equipment action or closure.

Approved rollout must be staged, with source-pinned image/rollback/what-if checks:

1. `utility_sync_rollout_properties` / `rollout_current_generation(...,
   enable_utility_sync_scopes=True)` adds only the existing publisher group's
   corresponding Utility-Sync configuration/generation and evidence scopes.
   It preserves original users, roles and demo settings. No runtime is enabled.
   The human must then create, explicitly review and publish the fresh draft
   through the normal Setup workflow; do not copy approval metadata.
2. Separately preview `infra/evidence-utility-sync-access.bicep` with the verified
   existing portal identity/workspace and the **independently read existing**
   `includeNetworkDiagnostics` value. Approve only the exact existing query
   assignment's added `UtilityId == utility-sync` row predicate. Retain the
   original utility/table/native-resource conditions; reject any wider query
   grant or principal/resource change. `utility_sync_query_change` validates that
   exact what-if delta against the independently read assignment, principal and
   workspace; it does not execute or approve deployment. Verify the live DCR accepts the new
   utility without changing its transformation or inventing a public route.
3. Only after publication and processing/notification approval, provide
   `utility_sync_settings` to the guarded image rollout. `EVIDENCE_UTILITY_SYNC`
   contains `configurationVersion: 1`, `monitoring`, `synthetic`, and `followup`.
   Monitoring reuses the existing exact model/policy/email bindings, enables its
   own scheduling/notification gates and removes the demo Sentinel source;
   ingestion reuses the same private DCE/DCR with the new published version.
   Followup binds `enabled`, `configurationVersion`, an explicit fresh
   `activatedAt`, and `dailyLimit` (1-2); it reuses existing pinned advisory agent
   versions. The factory refuses an unreviewed/unpublished Utility-Sync context.
   No demo worker flag or historical recovery approval changes.
4. With explicit live acceptance approval, check both durable/external ledgers
   for active or unknown work. Have one owner submit each fresh normal/anomaly
   run once. Verify exact EventIds, actual worker/model/IQ receipts, conditional
   stages, saved Signals/cases, human review and real notification disposition
   independently in each utility. Do not replay old demo runs or infer cloud
   success from local tests.

The Decision provider route `/providers/microsoft/v1/systemone` also requires the
account-scoped `Microsoft.CognitiveServices/accounts/AIServices/providers/action`
data action. The existing `OpenAI/decisions/write` grant alone does not satisfy
that route. `infra/monitoring-provider-invocation-access.bicep` is a standalone,
default-denied access proposal: it creates a custom role with only that data
action and assigns it only to the existing evidence app identity on the existing
Monitoring account. It is not included in the portal or model deployment.
This permission permits provider-model invocation across that shared account,
not just one model or utility; utility isolation remains the application's
responsibility. Obtain explicit approval of that boundary before deployment.
Preview must contain only the new role definition and its exact account-scoped
assignment, with no existing role, model, capacity, network or app changes.
For rollback, remove only the independently verified newly created assignment,
then its new role definition once no assignments reference it; never remove the
pre-existing Decision or agent permissions. Reconcile invocation/workflow state
before fresh input; neither an authorization failure nor a role grant authorizes
replay of prior tasks.

These are scoped implementation capabilities, not a claim that every connector,
agent path, or production operating condition has passed live acceptance.

## Business scenario

**Repeated failed access to the plant HMI.** An operator creates five failed
local HMI sign-ins in a controlled, authorized test. Actual audit records are
ingested and correlated into a new case. Monitoring interprets the access
concern; historical assessment checks available plant observations; Coach selects
an applicable approved procedure; Coordinator and Exposure add bounded advisory
context. A human reviews the findings and decides what to do.

A failed password is not proof of compromise. Missing plant evidence is not
proof that the plant was unaffected. Completing analysis is not incident
resolution or verified procedure execution.

For manual UI acceptance, the user performs the HMI actions; fixtures and
simulated agent responses do not count. A separately owner-authorized unattended
actual-HMI exercise is recorded below. Startup remains separately authorized,
with no automatic test scheduled by this README.

**December 17 actual-HMI test: blocked, not end-to-end acceptance.** Two separate
five-failure exercises reached actual Monitoring and Coach agents. Historical
responses were rejected; the fully captured confirmation returned a prohibited
no-impact outcome despite explicit incomplete-history gaps. Coordinator,
Exposure and the final assessment email therefore did not run. Both initial
email operations succeeded, and ACS reported one SMTP delivery in each test's
notification interval; this is not inbox-placement or human-read proof.
The failed attempts remain held without replay.

## Solution architecture

![WaterGuard reference architecture](docs/images/solution-accelerator-architecture.png)

[Open full-size diagram](docs/images/solution-accelerator-architecture.png) |
[Editable vector diagram](docs/images/solution-accelerator-architecture.svg)

The cloud has no equipment-write path. The current site has four functional utility
roles; two retained original VM generations also exist in the deployed lab.
Do not treat retained instances as extra functional roles or start them as part
of a normal test.

## Implementation and readiness

Status below summarizes documented checkpoints, not a fresh Azure inspection.

| Area | Documented status |
|---|---|
| Private site, evidence collection, and portal | Deployed; selected live HMI, ingestion, identity, and recovery checks recorded |
| Reviewed settings and procedures | Configuration version 2 links human-reviewed/published procedure 1.0.2; exact Blob retrieval verified |
| Five advisory agent definitions | Deployed and version-pinned; definition readback and separate checks do not prove a complete fresh case |
| Real HMI-to-five-agent UI scenario | Guide prepared; fresh owner-authorized run and all-stage acceptance pending |
| Broader document intelligence | Bounded text/Markdown/DOCX candidate extraction exists; multimodal Content Understanding integration is not implemented |
| Search, Foundry IQ, and conversational exploration | Search foundations are not a populated approved corpus; Foundry IQ and general conversational exploration are not implemented |
| Production use / additional utilities | Requires utility-specific onboarding, access/licensing review, evidence acceptance, recovery validation, and operational hardening |

The lab's startup was postponed. Workers/email were paused at the last verified
checkpoint; creating or reading documentation does not activate them.

## Get started

1. **Understand scope and boundaries.** Read the
   [accelerator overview](docs/solution-accelerator-overview.md). The
   [archived full WaterGuard architecture](docs/archive/target-architecture.md) includes future
   capabilities and is not the current deployment inventory.
2. **Prepare the approved environment.** Review tenant/subscription binding,
   regional availability and quota, permissions/licensing, private connectivity,
   external secrets, retention, and costs. Use the existing guarded Bicep/Python
   and GitHub Actions lifecycle; do not copy deployment commands from the legacy
   Route A/B documents.
3. **Configure reviewed utility knowledge.** Establish authorized asset context,
   mappings, policy, and exact-version procedures using the
   private administration UI.
4. **Validate the real scenario.** Require a human
   acknowledgment after each step and independent shutdown verification.

This repository does not currently offer the references' `azd up` or one-click
deployment experience. Deployment is gated rather than implied by an
accelerator label. Budgets are alerts, not hard caps; parking compute does not
remove all retained-service costs, and destruction does not preserve evidence
without a separately verified export/restore plan.

## Supporting documentation

| Document | Use |
|---|---|
| [Accelerator overview](docs/solution-accelerator-overview.md) | Business value, architecture, key features, user journey, and configuration |
| [Getting started](docs/getting-started.md) | Registration, configuration review/publication and deliberate activation |
| [WaterGuard costs](docs/accelerator-costs.md) | Current accelerator/collector/DMZ planning assumptions and licensing; not historical lab totals |
| [Archived document knowledge](docs/archive/document-knowledge.md) | Historical extraction design and review/publication boundaries |
| [Unified IQ Read API](docs/unified-iq-read-api.md) | Bounded evidence/context reads, authorization and existing agent-tool contract |
| [Archived Target-state controls and flow](docs/archive/target-state-controls-and-flow.md) | Historical intended controls, notifications and human-approved guidance |
| [Detection and agent inventory](Detection.md) | Detection scope, processing stages, and known gaps |
| [Archived Target architecture](docs/archive/target-architecture.md) | Future proposals; not the current deployment inventory |
| [Documentation archive](docs/archive/README.md) | Legacy source-lab guides and superseded diagram; not current Target instructions |
| [NOTICE](NOTICE) | Selected runtime reuse and upstream OpenPLC provenance |

## Design references

The document layout and presentation draw on:

- [Microsoft Content Processing Solution Accelerator](https://github.com/microsoft/content-processing-solution-accelerator)
- [Microsoft Conversation Knowledge Mining Solution Accelerator](https://github.com/microsoft/Conversation-Knowledge-Mining-Solution-Accelerator)

These are presentation references only, not changes to the technical solution
or a claim that their code, services, or features have been integrated.

## Implementation checkpoint history

<details>
<summary>Expand dated implementation, deployment, and acceptance notes</summary>

The following preserves the original implementation log. Labels such as
"current", "latest", and "source only" describe their individual checkpoint;
older entries can be superseded by later dated records. They are not a single
current deployment specification. Use the readiness summary and linked
capability-specific records above when assessing what is accepted.

**Human-led UI acceptance:** require a human acknowledgment after every step, actual evidence/agent
acceptance criteria, and verified shutdown. The owner postponed startup until
their next session; no live test is scheduled or authorized by this document.

**Current procedure status, December 14, 2026:** the user reviewed, self-approved
and published immutable recovery edition `hmi-failed-signins-demo / 1.0.2`
through the deployed UI. An independent managed-identity GET verified its exact
Blob version, complete text and canonical content hash. Separately, the user
approved saved utility settings revision 5 (approval produced revision 6) and
published configuration version 2 (current saved revision 7), linking 1.0.2.
Published context approval is verified and the draft matches the published copy.
The metadata correction in portal revision 31/source `cb3c661` has therefore
passed real publication acceptance. The original 1.0.1 publication remains
**unconfirmed** and must not be replayed. Workers/email remain off; the fresh,
user-triggered HMI-to-agent test has not started.

Python tests belong under `tests\`, never the application package. Temporary
diagnostic/deployment helpers stay under ignored `.local\`. Docker excludes both
from its build context, and the actual image check rejects application test files
inside `/app`.

**Historical first draft stored, December 14, 2026:** the expanded
[HMI failed-sign-in playbook](docs/procedures/hmi-failed-signins-demo.md),
`hmi-failed-signins-demo / 1.0.0`, is saved as an unreviewed candidate in private
Cosmos DB through the deployed administration workflow. Exact full-content
readback is verified; review and publication remain unset. An assigned
authorized human must review it before versioned Blob publication and separate
linking through reviewed, published utility settings. Drafts cannot reach Coach.
No worker, email or equipment action was activated.

**POC procedure self-review update:** the deployed policy reuses the same explicit
per-utility `approve-own` authority as configuration approval. Assigned
procedure reviewers may review their own uploads; publisher permission remains
separate. Real identities and an explicit self-review audit marker are retained.
The current playbook edition is 1.0.2; earlier saved editions are immutable.
Self-approval does not confirm Blob publication or link an edition to Coach.

Utility Setup keeps seven numbered steps, with matching **STEP 6** and **STEP 7**
labels on the two review cards. Ordinary entry opens Step 1; the menu shows one
section at a time without discarding unsaved form edits. Existing section hashes
still open their section. **Save plant settings draft** saves only the
selected utility's settings edits, including selected plant context and linked
procedure references; it does not approve, publish or activate either workflow.
**Link published operating procedures** is not required: it links exact
references, not procedure uploads. **Settings file backup & restore** downloads
the current form (including unsaved edits); opening a valid same-utility file
replaces form values, not saved or published versions. Save, review and
publication remain separate.

Utility Setup separates **Review & publish plant settings** (`#publication`,
preserved for existing bookmarks) from **Review & publish operating procedures**
(`#procedure-library`). The procedure menu lists only the selected utility's
authorized saved names and exact editions, grouped by waiting for approval,
approved but not published, confirmed published, and rejected/unconfirmed
versions. No saved edition is automatically selected. Selecting a link displays
only that edition's saved text and permitted review/publication actions; a
confirmed upload selects its exact returned edition, never another document.
Selecting does not approve,
publish, link it into settings, or activate runtime. The current procedure
backend supports only `utility-demo-001` with explicit `procedure-view` and
independently assigned action permissions. Other utilities, denied access,
disabled capability and failed reads remain visible as unavailable states,
not empty authorized libraries or new grants.

**Cases & Investigations** (`/cases/`) is outside Utility Setup and uses the
existing shared WaterGuard session. Its bounded read-only plant inventory uses
the same Evidence.Reader/utility checks and retained workflow point read
(128 original cases, 1.5 MB stored-document bound). Native and HMI inventory
remains independently authorized and Demo-only. A source outage or denied view
does not become a zero count. Source namespace/UUID pairs remain distinct, even
when their UUIDs match. Plant/security source filters are not exclusive case
classifications: these contracts publish no authoritative combined-case scope,
so Plant + Security explicitly reports classification unavailable, not zero
combined cases or a proposed correlation.

Selecting a record reads its original saved evidence and reuses the existing
native, Monitoring or Sync review workflow. It never starts an investigation,
sends a notice, approves findings or merges cases automatically. Current manual
Demo follow-up still supports only its configured original case; other retained
plant records remain listed but show the real workflow restriction. Sync's saved
advisory and exact revision/findings-hash review are available with their existing
configuration permissions. No owner, resolution, combined classification or
unsupported detail is inferred. Legacy Setup case hashes and shared-session
Dashboard investigation hashes route to this workspace; exact source/case sign-in
returns are strictly admitted. Legacy browser-PKCE deployments retain their
existing root investigation route; the new workspace requires shared sign-in.
Technical workflow notification stages remain unchanged: the initial notice
follows saved concern admission, assessment-ready follows saved validated
findings, and human review is a separate authorized decision, never equipment
authority or automatic incident closure.

Saved Cases advisories render their existing narratives, historical readings,
units, limits, UTC times, exact saved equipment labels and human-review notes
without another model call. Missing plant/site or sensor display names are
explicitly identified, not inferred from technical IDs or today's configuration.
Raw records, IDs, hashes and wire diagnostics are under collapsed **Technical
details**. Human review still binds the original saved revision/findings hash;
readability does not approve, resolve or regenerate historical findings.
Status labels are translated only in structured status fields, never by rewriting
ordinary approval or review words inside saved narratives.

Selected cases use a two-column briefing: case title and compact review status,
incident details, first/last observed UTC times, classification, historical
observations, exact saved procedure editions, and suggested next steps. Source
update/analysis timestamps never replace incident observations. Current saved
contracts do not establish authoritative Plant/Security/Both classification, so
the briefing says **Not yet classified**. Coach selections are whole-document
review references, not a saved procedure-derived next-step summary; the missing
summary is explicit rather than filled with general Coordinator advice. Complete
saved narratives, warnings, evidence gaps, reports and workflow/delivery records
remain deliberately expandable. This changes presentation only, not saved cases,
review permissions, procedure bindings or analysis execution.
Every selected case first has a source briefing using only available authorized
inventory titles and observation times. If detailed follow-up is pending, missing,
denied or restricted to the original Demo case, that table remains visible with
explicitly unavailable findings and the actual source error. Successful bound
details replace the inventory view; this does not broaden follow-up access or
enable investigation/review actions for unsupported cases.

Procedure publication does **not** automatically link every document to cases.
Published plant settings pin the same utility's exact playbook editions.
`MonitoringContext._knowledge` reads only those references through approved,
immutable-version/hash-scoped readers. An eligible Operator Coach receives
complete content and selects applicable whole-document references against saved
case evidence; its result retains each exact version, hash and content snapshot.
The current contract does not produce section citations, so the UI does not
invent them or substitute newer editions. Configured-but-unselected references,
unrecorded selection, unavailable content and explicit no-applicable-procedure
results are distinct. The existing Sync advisory records no configured procedure
links and a not-eligible Coach with operational guidance withheld; it is not
presented as procedure-grounded. Future guidance still requires approved
same-utility links, applicable evidence and the existing runtime/access gates.

**Automatic failed-sign-in integration:** an opt-in bounded
runtime now connects Monitoring triage to immediate security-only Coach guidance,
historical plant assessment, automatic Coordinator briefs and read-only Exposure
Assessor coverage review. Initial email follows saved Monitoring triage; the historical
assessment waits for its actual five-minute after-window. Durable reservations,
daily budgets, source/version checks and an explicit at-most-one-hour activation
window prevent duplicate inference or replay of earlier cases and emails.
Automatic briefs never claim human ownership, acknowledgement or approval.
The draft lab procedure is [here](docs/procedures/hmi-failed-signins-demo.md).
The integration was deployed in revision 46/source `d52fd64`; revision 47 added
an expired, paused readback window for both actual test cases. The December 17
test did not complete all five agents. Follow-up hardening is deployed in
revision 48/source `c27cc16`: incomplete-history requests constrain model outcomes
to `insufficient-evidence`, without weakening validation or resetting rejected
attempts. A subsequent synthetic-input test completed actual Monitoring and
Coach, but Historical returned HTTP 400: a pinned Foundry agent cannot receive
the request-level output-format override used by that hardening. The correction
defines a separate immutable gap-only Historical version in IaC, pins it
explicitly for incomplete requests and leaves complete-history assessment on
its original version. This correction was deployed as revision 49/source
`0941556`. A separate synthetic case completed actual Monitoring 4, Coach 2
and Historical 2 (`insufficient-evidence`); the initial test email returned ACS
`Succeeded`. Coordinator and Exposure stopped before inference because their
validators incorrectly required UUIDs for Azure network diagnostic SHA-256
record IDs. The source correction preserves both canonical identifier forms,
exact source bindings, citation membership and UUID-only case/workspace and
process-bracketing checks. That correction is deployed as revision 50/source
`53a46c3`. A new synthetic-input Azure run, case
`a3d35caf-064c-503d-b3dd-647f05ee4eff`, completed actual Monitoring, Coach,
Historical (`insufficient-evidence`), Coordinator (`needs-evidence`) and Exposure
(`reviewed-gaps`). Both labelled test emails returned ACS `Succeeded`, each
with one send attempt. This establishes service processing, not individual
inbox receipt; existing ACS delivery diagnostics are not configured and the
bounded delivery metric query had no data. Revision 51 restores expired,
paused normal-backend readback of that completed case, without new model calls
or record changes. Global workers/email remain disabled; all six managed VMs
and the site firewall remain parked. Earlier held attempts are not reset or
replayed. This is synthetic-input cloud-workflow acceptance, not actual HMI
login, human procedure execution or plant-safety acceptance.

The local simulation harness also has an explicitly configured, receipt-backed
**Repeated failed HMI logins** view. It shows actual synthetic generation,
verified Azure ingestion, each agent and both test-email states in the diagram,
timeline and result inspector. Its HMI Generate control is disabled because
the selected batch is already generated; refresh never replays uploads, models
or mail and never requests recipient acknowledgement. The completed audit-only run shows
all nine actual checkpoints completed and both emails processed, with inbox
receipt explicitly unverified.

**Connected Sentinel generation in the local administrator harness:**

```powershell
python -m tools.accelerator_test --cli-python <azure-cli-python> --azure-config-dir <scoped-config> --receipts .local\accelerator-test-runs --allow-sentinel-test --sentinel-integration-directory .local\sentinel-session --sentinel-publication .local\sentinel-session\publication.json
```

Starting the UI does not generate data. Explicitly selecting **Sentinel to
Monitoring** and clicking **Generate test data** submits 67 synthetic
incident-window records and at most thirteen separate six-record current
telemetry batches. It can create a real native incident and initial test email
to the existing approved recipient. Azure evidence branches to Sentinel and
returns through verified private intake to the **same Monitoring step 4**.
The harness observes the existing worker; it never invokes it twice or
changes worker settings. Installed source, private image, reviewed policy,
Sentinel-only enablement and remaining assessment capacity are checked before
ingestion. Missing prerequisites block the test.

Stages require exact native/packet/task receipts, not animation. Monitoring's
actual evidence-gated outcome is preserved, including `insufficient-evidence`;
model-call counts are not inferred. Security concern and current plant outcome
stay separate. Refresh and **Show test result** only read saved progress.
No automatic replay, Perception invocation, later advisory stages, final
impact email, human approval, VM startup or equipment control occurs.
The simulation animation remains browser-only. Optional same-page real utility
generation controls require the separate activation described above; this source
change alone does not establish live deployment.

The full-context HMI fixture additionally generates 31 complete plant register
snapshots and 31 HMI collection-health records at 30-second sampling intervals.
Its five failed logins span five minutes, with five minutes of plant history
before and after: 67 explicitly synthetic records over exactly 15 minutes.
It reuses the plant process model and reviewed operating limits; audit cursors
track the generated failures. The observer requires actual Historical coverage
of all three source families, not merely a generated fixture, before showing
the plant-context assessment as completed. This does not start the site or
turn synthetic readings into actual PLC observations.

The first full-context attempt (`cb6e54cb-1ee1-4704-95c5-adb7720414d5`)
verified all 67 Azure records and complete Historical coverage. Historical 1
nevertheless cited process samples only during the login activity; the native
validator rejected that response and held the case before Coordinator,
Exposure or final email. That attempt is preserved, not reset or replayed.
The complete-history prompt now puts strict temporal citation selection before
prose generation. Before/during/after validation remains unchanged; the
corrected acceptance uses a new immutable definition and a distinct actual run.

**Full-context synthetic Azure acceptance (December 17, 2026):** run
`3bbeee5d-4b58-4e23-82cf-8dad61d2bf53`, case
`3ae29b4a-67f9-5259-92cb-2a1bd1408535`, completed all five actual agents.
Its 67 verified rows include five rejected logins, 31 plant snapshots and 31
health records across 15 minutes. Historical 3 cited actual before/during/after
process IDs and returned `no-impact-observed-in-available-evidence`;
Coordinator 2 returned `coordination-brief`, not the audit-only run's
`needs-evidence`. Both labelled test emails were submitted once and reached
ACS `Succeeded`; individual inbox receipt remains unverified. Normal backend
readback succeeded on revision 53 with no worker, sender or new model calls.
The simulation UI shows all nine receipt-backed checkpoints, including plant
data, with compact completed-state labels. All six site VMs remained
deallocated and the site firewall unallocated; no actual HMI login, equipment
action, recipient acknowledgement or human approval was performed.

**Sentinel-specific synthetic test preparation (December 17):** the external
harness now supports a separate **Sentinel flow** preparation view. Its five
failed logins span 20 seconds, rather than backfilling the previous five-minute
burst outside Sentinel's live lookback. The 15-minute plant/health fixture is
staged: 47 initial records and 20 after-window records that must not be uploaded
before their timestamps. Read-only Azure inspection verified the native HMI
rule enabled, source-matching and configured to create incidents, but found
**zero Sentinel automation rules**. No fixture records were uploaded, no
incident/notification/worker run is claimed, and this is **not another passed
Sentinel E2E test**. Notification/playbook and authenticated private-worker
dispatch were not yet implemented at that preparation checkpoint.

**On-demand Sentinel integration:** the new
[`sentinel_lifecycle.py`](scripts/sentinel_lifecycle.py) separates disposable
keyless Consumption playbook/private-worker compute from retained Sentinel, Blob
and IQ resources. The managed-identity playbook starts and observes a private
Container Apps delivery job, which independently reserves an initial notification
and dispatches a non-expiring private queue message. It needs no WS1 plan, Azure
Files host share or storage keys.
The worker re-reads the exact native incident, alerts and entities, joins reviewed
IQ context with actual process/audit/health history, and saves an immutable packet
plus a Cosmos case index before acknowledging work. It does not expose a public
worker, invoke models, approve a cyber report or bypass human review.
The actual-intake runner and read-only simulation progress view distinguish
native detection/dispatch/IQ receipts from preparation and from the separately
gated AI/advisory stages. On December 18, the policy-compatible Consumption/job
runtime and one exact-rule native automation rule were deployed and enabled.
The first genuine synthetic run created a native incident, automatically
started the private Azure delivery job, and independently verified all 67
process/audit/health records in its saved IQ packet and Cosmos case index.
The email branch failed local single-line summary validation before its HTTP
send; its durable reservation remains held and is not replayed. That defect
and the test's native-alert correlation were corrected. Fresh run
`7cb89ed5-4af2-4acf-b8f0-94318a4750c9` passed native intake at 07:52 UTC:
Sentinel incident creation, automatic playbook/private-job execution, initial
ACS service success, all 67 saved records and the matching Cosmos index.
Inbox receipt, AI assessment and genuine human review are not implied.
Compute-only removal and recreation also completed: native histories were
retained, the original packet hash and Cosmos index survived, and the private
worker/workflow/exact-rule automation are ready and enabled again. This does
not promise evidence survival after deleting the retained data groups.
Azure's incident-alert ARM response omits custom details, so the actual runner
independently correlates exact linked `SecurityAlert` IDs and native custom
details rather than searching serialized incident metadata.
The live simulation includes the Sentinel/private-IQ flow, but labels its
design demonstration separately from actual Azure receipts.
The earlier incompatible Standard host was removed without a policy exemption.
Tenant policy and private data access remain unchanged. The v4 VPN profile
includes Blob DNS; verified GitHub-compiled IaC avoids local compiler memory
exhaustion.

**Proactive Sentinel-to-Monitoring handoff:** after the packet, receipt and case
index are durable, intake now writes an immutable reference-only outbox and sends
it to the private `sentinel-monitoring` queue before acknowledging intake.
An explicitly configured, enabled regular Monitoring worker can admit that
reference as a priority task without waiting for its periodic assessment slot
or requiring changed process measurements. It verifies the exact saved packet
hash and reviewed configuration/context, and supplies native Sentinel findings
to the existing assessment pipeline. Shared leases, bounded retries, daily
model budget, evidence validation, notification controls and human review still
apply. `scheduledEnabled: false` supports security-event-only operation without
admitting or executing ordinary periodic tasks. This is near-real-time after
intake, not a hard real-time detection guarantee. A Monitoring pause is never
implicitly lifted by source, image or foundation updates.
On December 18, explicit event-only activation deployed reviewed configuration
`3`, pinned Monitoring Agent `4`, and ready app revision
`ca-swutgt-evidence--0000058` from tested source `85eb4d5`. Ordinary periodic
Monitoring and its downstream email opt-in remain disabled; the Sentinel-owned
initial notification is separate. Only the configured native HMI detection
rule is currently connected, not every tenant alert.
**Latest live acceptance remains blocked:** a subsequent native incident did
invoke the worker and Monitoring task, but all three assessment attempts
rejected IQ Reader's response above the separate 64,000-byte tool limit.
Lossless model-facing row encoding preserves the complete result within the
same limit for the retained native fixture. The fix is deployed in ready
revision `ca-swutgt-evidence--0000059` from source `268efc9`; a fresh successful
live AI assessment remains unverified. After VPN reconnection, a fresh run
passed native intake and reached model answers, but those answers failed
citation validation; another attempt selected an outside window. Bounded
validation feedback and explicit window-rejection recovery are now deployed in
ready evidence revision `60` and intake revision `5`, using tested source
`2f7224c`. Fresh native acceptance stopped before generating/uploading any
records because the operator VPN was disconnected and private DNS unavailable.
After human VPN reconnection, another fresh run passed all native intake stages,
but Monitoring still rejected foreign citations and its last attempt hit a
model rate limit. A wire-only indexed citation protocol now maps short `rN`
references strictly to original admitted evidence, with a matching immutable
agent definition and explicit runtime opt-in. Tested source `9b2ac92` is now
deployed in ready evidence revision `61` and intake revision `6`, with immutable
Monitoring agent version `5` and the indexed protocol explicitly pinned.
Private DNS/TLS and unchanged pre-existing workflow records were verified after
another human VPN reconnection. The latest labelled synthetic run read back all
67 submitted records but ended with a native-incident correlation timeout; it
did not establish a successful Monitoring assessment. After another human VPN
reconnection, trusted private connectivity and read-only native health/query
inspection confirmed that the five audit events straddled a scheduled window:
one login in the first window and four in the next, below the five-login threshold.
No new Monitoring task was admitted for that cohort; it was not replayed.
The subsequent window-fixed synthetic run `e368a8e3-0d53-45f0-9363-378696a3b0e3`
passed all five native intake stages for incident `df08f4c7-4939-49d6-97bb-47877ecd9d43`.
Monitoring task `040ea5c3-e851-5fa5-b6da-ae981e164e76` completed on its first
attempt at 14:47:49 UTC with a validated `potential-concern`, medium-severity
assessment and 29 verified original reading citations. Prior tasks, notification
summaries and periodic scheduler were unchanged; exactly one new assessment
reservation was used. The earlier 90-minute gap was delayed health-log publication,
not demonstrated alert-processing delay. This verifies the fresh synthetic
Sentinel-to-Monitoring path, not real equipment actions, cyber causation,
recipient inbox delivery or the complete five-agent advisory workflow.

**Earlier agent deployment (2026-12-13):** private application revision
`ca-swutgt-evidence--0000026` runs the verified source `df26b17` image.
Coordinator, Operator Coach and historical-impact definitions were reconciled
as version `1`. Coordinator is enabled for explicit owner-authorized requests
with one reservation per UTC day; automatic Monitoring/Coach workers and
notifications remain disabled. Procedure management and its container-scoped
read/write permission are deployed, without publishing or approving documents.
Identity, VPN-only ingress and private registry boundaries were preserved.
Live case/Coach acceptance and Exposure Assessor remain unfinished.

**Response Coordinator, first slice:** a separate, tool-free pinned prompt agent
can propose cited case briefs and human follow-up intervals. Explicit
`coordinate-agent` authority, a separate model gate, daily reservation limit and
one durable attempt per case are required. Proposals never set deadlines, create
approved drafts, send messages or operate equipment. Human ownership,
acknowledgement, immutable drafts, independent review/verification and exact
source/revision binding are implemented in the existing private investigations
workspace.
Deployment and live acceptance are separate from source implementation.

**Operator Coach, first slice:** an independently pinned Coach can
select and prioritize approved procedure references for an existing UC-01
assessment. The case displays a cited review checklist with complete approved
text, never AI-written equipment commands. Missing evidence/procedures, stale
bindings and unknown calls remain explicit. Explicitly authorized operators can
acknowledge the exact guidance and mark complete procedures reviewed or reopen
them, with revision checks and actor/time audit history. These are human review
records, not verified execution, case resolution or equipment control. The
Coach is opt-in and sends no additional emails.

**Current deployment checkpoint (December 12):** routing and Utility IQ
enrichment are deployed at ready revision `ca-swutgt-evidence--0000025`,
application source `a3685353482fc1f0063d951740176ae2c80e10bf`, with immutable
`target-monitoring` version **3**. The private app, exact committed source,
assessor dependency wiring and original five-record input validation were
verified; original case/report documents are unchanged. Both workers and
notifications remain disabled, and all six site VMs are deallocated.
**Live Monitoring Agent test passed:** after
explicit owner approval, scoped IaC source `271f241` added only the
`CognitiveServicesManagement` outbound TCP 443 rule. Existing NSG rules and
app settings were preserved; recreation includes the same reviewed allowance.
This service tag covers other endpoints too, not just this Foundry account.
After the owner reconnected the existing VPN, private serving and authenticated
agent-definition readback passed, including the exact version 3 definition hash.
The initial request and separately approved diagnostic returned HTTP 403,
identifying missing `AIServices/agents/write`. The owner approved the disclosed
project-only permission expansion and a bounded retest. One assignment to the
existing app identity adds that action in `target-monitoring` only, without
changing role definitions or granting account/tenant-wide access. This POC
permission also allows changing agent definitions; it is not consumer-only.
The retest completed: **potential concern, low severity**, citing all five real
failed-login records, with no confirmed compromise or plant-impact claim.
The pinned definition and original case/report documents remain unchanged.
No emails were sent or workers/site VMs started. Full notification-flow
acceptance remains separate from this successful live interpretation test.

**Grounded historical follow-up, source only:** UC-01 can now explicitly opt
into the existing pinned `target-cyber-impact` agent after signal interpretation.
It receives unchanged historical evidence, reviewed Utility IQ and approved
versioned procedure references, or explicit guidance gaps. Missing historical
evidence still produces insufficient evidence without a model call. Agent,
context or procedure changes suppress stale results; unknown calls are not
retried or replaced with a deterministic verdict. Existing tasks/defaults stay
deterministic. This change does not deploy the updated agent/application,
activate workers or send emails.

**Utility IQ enrichment deployed:** Monitoring signal intake now joins the
full reviewed asset graph/tag mappings, context provenance and effective time,
and only the utility's published, exact-version procedure references. The
existing Cosmos/published-configuration reader is reused; no new query platform
or agent is introduced. Missing procedures remain explicit and initial
notification remains independent of enrichment. The deployed dry run joined
the actual published context: five entities, four relationships and three tag
mappings, producing a validated 9,034-byte agent request without sending it.
No procedure references are published, so no operator procedure was invented.
Exact-source CI passed 1,871 unit/IaC tests, nine actual OpenPLC tests and 89
browser tests; all Bicep entry points compiled. This is not live-model or
complete notification-flow acceptance.

**Earlier source-only checkpoint (subsequently deployed above):** failed-login intake now
uses the existing pinned `target-monitoring` agent before admitting historical
plant assessment. The initial notification remains the default first step and
does not wait for the model or plant evidence. The application reuses the
scheduled Monitoring runtime's assessor without starting that scheduler.
Missing agent configuration fails activation; unknown model outcomes are held
without retry or deterministic bypass. Historical assessment still uses the
existing evidence gates and deterministic limits; this is not a Coach-agent
implementation. The updated prompt definition and application have **not been
deployed or activated**. A later approved rollout must reconcile the definition
and pin its returned immutable version before live acceptance. No new email,
live agent call or site activation was performed for this source change.

**Email egress correction (December 12, 16:23 UTC):** the owner-approved
`AzureFrontDoor.Frontend` outbound TCP 443 rule is deployed on `nsg-evidence`.
Existing rules, private inbound access and app configuration were preserved.
The app now establishes TCP/TLS connections to the ACS email endpoint.
After the owner separately approved one isolated test, exactly one new email
was sent: operation `7bd1c606-d30a-5444-9fec-0095516697cc` reported `Succeeded`
and the recipient confirmed **Received**. Reads of the two original operation
IDs still time out; neither original notification was resent.
Both workers remain disabled at revision `ca-swutgt-evidence--0000023`.
The service tag permits other Front Door endpoints too, not only ACS.
Recreation includes the same allowance; the scoped
[`evidence-email-egress.bicep`](infra/evidence-email-egress.bicep) entry point
updates only that rule, with exact tenant/subscription/resource-group guards.
This verifies isolated email transport and receipt, not Monitoring-Agent or
UC-01 end-to-end acceptance.

**Security investigations deployed (December 12):** open
**Security investigations** on the main dashboard (`/#investigations`) to
import/review genuine reports and inspect linked notification/impact status.
Utility administration remains for settings. This does not enable automatic
Perception retrieval, start an investigation or send notifications.
Ready revision `ca-swutgt-evidence--0000020` runs exact application source
`07c6e637d68e905edd1051e8a73cbdd10680d1e6`, including the combined historical
plant, HMI, host and network evidence reader. The image update does not enable
analysis/notification workers; the separate agent definition remains source-only.

**UC-01 continuation, source only:** the basic failed-HMI-login path no longer
requires a Perception report. It reuses existing approved audit/history readers,
reviewed utility context and the case/outbox infrastructure for an initial
security notification followed by a deterministic historical configured-limit
assessment and approved procedure references, or explicit missing-evidence/
guidance status. It does not claim a native Sentinel incident read, AI reasoning,
compromise or causation. The existing native report is separate and unchanged.
This continuation is not deployed or activated by revision 20.

**Group-based approval deployed (December 12):** both srvenkat and WaterGuard admin
belong to **WaterGuard Approvers and Publishers**. Either can save, approve and
publish settings/context, and import and review a genuine report, on
`utility-demo-001` without switching to the other account.
**WaterGuard Approvers** is a separate, initially empty approval-only group.
Self-review records the real author/reviewer and is not independent review;
existing POC publication history is not relabeled.
Existing reader and other-utility access, published data and disabled runtime
gates are preserved in the dashboard update.
Save unsaved edits before refreshing; sign in again once to obtain new group
role claims. Human sign-in/action acceptance after this update remains separate.
No report approval, investigation, monitoring activation or email was performed.

The POC's end-to-end objective remains **notify the plant team of a security
concern promptly, then update the same case with evidence-based operational
implications and approved operator playbook guidance**. Initial notification
must not wait for Perception. A security finding does not automatically imply
plant impact; distinguish observed impact, no observed impact within available
coverage and insufficient evidence. Automatic report retrieval, coordinated
multi-agent case execution and full alert-to-guidance acceptance remain incomplete.

**Perception foundation staged (December 9):** Microsoft's Attack Investigation
Agent is deployed, with read-only permissions and no explicit View/Run
assignments or sessions. The service reports Active, not paused. Target-only
data scoping, billing verification and the operational-impact handoff remain
open; no investigation was started. Subsequent setup enabled unified RBAC for
the single WaterGuard Sentinel workspace. The final agent assignment allows that
existing workspace only, with ordinary workload sources and automatic future
data sources disabled. MDE access is withheld until WaterGuard device isolation
is established, rather than leaving ungrouped-device access exposed.
This is configured access, not an accepted incident-to-investigation flow.
The workspace is Connected/Primary and unified RBAC is Active.
Following the owner's December 9 demo exception, authenticated public **query**
access is enabled only on the exact WaterGuard Sentinel workspace. The previously
failing workspace-qualified Advanced Hunting count now succeeds, as does the
public Log Analytics API count; anonymous access is denied. These human counts
returned zero recent rows, not fresh-ingestion or agentic-user acceptance.
Ingestion, AMPLS settings, private portal/VM networking and existing grants
remain unchanged. The incident-to-investigation-to-reviewed-impact flow is
still incomplete.
The scoped **WaterGuard POC operator** data-read assignment is not an agent Run grant.
See the [cyber lane status](Detection.md#cyber-lane-and-operational-impact-handoff).

**Monitoring POC deployed (December 8):** the private portal now includes
concern-only **Signals**, with last 15/30/60-minute selection. The real Foundry
Monitoring Agent version 2 produces the expected three POC outcomes, and the
approved test email's service send operation succeeded.
**Live utility monitoring remains paused pending utility policy/source approval;**
recipient receipt is unconfirmed. Further production reliability/resilience
work is deferred. See [the monitoring POC status](Detection.md#mon-03-through-mon-06-deployment-and-activation-boundaries).

**December 9 setup correction:** the actual `utility-demo-001` now grants admin
author/publisher access and srvenkat independent reviewer access, using the
explicit [demo access profile](config/demo-configuration-editors.json) and guarded
Bicep rollout. Other utility grants, the immutable image, app identities and
private ingress were preserved; current revision is `ca-swutgt-evidence--0000012`.
This fixes a missing authorization prerequisite, not policy/source approval:
monitoring remains disabled/version 0. Private operator access, genuine review,
agentic-user investigation acceptance, security notification and reviewed operational-impact
handoff still prevent full demo readiness.

**Security-signals increment deployed (December 4):** bounded Windows, Linux,
firewall, VPN and HMI visibility, source filters and scoped log access are live
in Target. Reads using the actual app managed identity are verified. The four
Sentinel candidate rules were **enabled with owner approval at 20:12 UTC**.
The app-only rollout preserved identities, private ingress and configuration.
It did not enable new connectors, grant tenant permissions, change utility VMs
or PLC controls, or copy telemetry into Cosmos. Full POC acceptance remains open.

See [Detection.md](Detection.md) for the concise security, plant-threshold and
collection-health inventory, plus the proposed detection-to-agent reaction flow.
The [utility administration development increment](Detection.md#development-increment-utility-configuration-foundation)
adds an opt-in per-utility configuration UI/API and local reviewed-version store.
The [cloud draft slice](Detection.md#deployable-unit-private-inactive-configuration-drafts)
is deployed in the existing private portal with Cosmos persistence.
Signed-in edit/save/reload works for independent utility drafts; live monitoring
and notifications are not activated.

Reproducible **Phase 1** infrastructure and utility-site software, with an
Azure-emulated water plant and private evidence collection. **Four utility VMs
are deployed; Search schema and reviewed context are initialized, and actual
Linux application-health and actual private cloud-record checks passed.
External human HMI login/control is verified; full fault/lifecycle acceptance
remains incomplete.** Deployment is intentionally gated on
region/quota review, tenant access and actual identity/security prerequisites.
The user has approved full deployment and waived the cost ceiling for a
disposable lab; the $1,500/month budget remains an alert, not a hard cap.
This does not mark unknown security prerequisites or live acceptance complete.
Full rebuild staging now supports generation-specific private workspaces, avoiding
silent recovery of old evidence. Declarative custom VPN application/group setup
is provided for an authorized Entra application administrator. After the user
activated that role, the custom VPN app and its two approved human-group
assignments were deployed and independently verified. Actual WaterGuard VPN sign-in,
its Entra MFA claim, private desktop DNS and TCP connectivity are verified.
Windows desktop sign-in and full four-VM teardown/recreation remain unverified.
Run `45258059966` published both real tested images privately, provisioned all
four utility VMs, verified private secret equality using the intended identities,
and completed plant/HMI/edge bootstrap activation. Its Search credential error
was fixed: finalizer `45277096215` initialized the Search schema, published the
reviewed immutable Blob/Cosmos context, and passed inventory/private DNS/TLS
checks. The exact syslog transport repair subsequently completed on all three
Linux VMs. The edge collector/relay passed actual service health. The plant
boundary and HMI port-binding errors were then repaired with confined ambient
capabilities. Actual checks returned fresh OpenPLC readings, verified HMI HTTPS,
and healthy collector/relay processes. Finalizer `45293984649` proved fresh
plant/HMI-health records, all four AMA heartbeats, three Linux Syslog sources
and Windows events, then removed its temporary runner and registration.
Human operator sign-in/action was still outstanding at that finalizer; the
external HMI demonstration below subsequently closes that bounded gap.
The first sixteen-minute cloud-loss test (`45303978946`) correctly failed:
the collector reused TCP connections beyond the boundary's idle deadline,
causing alternating PLC read failures while HMI collection continued. The
temporary cloud block was removed, the queue drained, and the actual
missing-data alert triggered and resolved. A fresh-per-sample connection
correction and exact-source legacy-edge `repair-collector` operation are
implemented. Owner run `45314605326` deployed the exact read-only collector
correction and reboot hook. Run `45314991702` proved deployed relay write/raw-port
denials and unauthenticated HMI denial; run `45316328160` proved real simulator
and OpenPLC loss rejection and recovery without PLC writes. Clean cloud replay
`45324789201` passed the full sixteen-minute fault: all 190 original queued UUIDs
(95 plant/process and 95 HMI/health) matched private cloud counts and digest.
The fault rule was removed, the queue drained, and native/cleanup jobs succeeded.
Full lifecycle/internal-desktop acceptance remains pending.
The user-requested overnight deallocation and morning resume preserved all four
VM identities. Recovery `45410773840-1` subsequently verified actual
simulator/OpenPLC/Modbus reads, HMI HTTPS, collector/relay with an empty outbox,
native protection on all four hosts and fresh private process/HMI/host records.
Its identity principals matched the saved power receipt; temporary runner
VM/NIC/disk and registration cleanup was independently verified. This closes
infrastructure/software/private-ingestion pause/resume evidence, not human
control, native security-event coverage or full teardown/recreation.
The fresh Windows sign-in still returned AADSTS54005 on 2026-11-24 at 14:36Z.
Its earlier token/MFA result is not yet available in the scoped Entra readback;
the previously verified 50000-before-54005 chain must not be assumed for it.
The guarded `finalize` operation completes only data configuration and verification
without rebuilding or replacing site resources.

**Working external HMI demonstration verified on 25 November 2026:** the
[HMI-only rollout](https://github.com/srvenkatms/smwtarget/actions/runs/45677596292)
installed the live tank/pump/sensor/Modbus graphics and verified actual service
health and fresh private Azure process/host records. The operator manually
signed in, changed the simulated dose setpoint from 1.2 to 1.3, observed the
chlorine response, and restored it to 1.2.
[Read-only Azure verification](https://github.com/srvenkatms/smwtarget/actions/runs/45704129674)
matched the login, both intent/completion audit pairs and actual PLC process
observations, including restored dosing output. Temporary-runner removal was
independently verified. These are the first four working-demo steps, not full
Phase 1, internal Windows/RDP, physical equipment or agentic-layer acceptance.

**Read-only cloud portal, steps 6-9:** contracts, API and process/security
views are implemented for offline validation and a
disconnected fixture preview. Live hosting, app consent/assignments and private
query/display acceptance are not deployed or claimed. Perception/native Defender
finding adapters remain explicitly unavailable; the integrated demo still requires
genuine Perception findings and reviewed handoff.

Four VMs provide the plant (actual OpenPLC plus simulated equipment), separate
local HMI, Windows operations desktop and **one** DMZ collector/relay host.
Bicep declares the firewall, two VPN gateways, private networking/ingestion,
scoped identities, host/resource diagnostics, evidence/context stores and
deterministic monitoring. Business PC is real-site context, not another VM.
Cloud collection cannot issue equipment commands; local operators control the PLC.

The approved operator paths are **external operator -> Entra/MFA VPN -> private
HMI `https://10.50.2.4/`**, and **internal operator -> browser on the local
operator machine -> private HMI**, without a VPN for the internal site path.
RDP is optional desktop administration, not a prerequisite for HMI access.
The HMI uses separate local operator
credentials, not the Entra password. WaterGuard VPN/MFA and direct private HTTPS
are verified, including the actual external HMI sign-in and bounded simulated
control/audit demonstration. Normal client TLS trust was observed after the
user's manual CA import; corporate-use permission is not inferred.
RDP authentication remains a separate unresolved issue.
The declarative `configure-operator` operation installs only the reviewed public
HMI CA on the owned Windows VM and verifies HTTPS from that desktop; it never
copies private keys/passwords or bypasses certificate validation.
[Run 45298709946](https://github.com/srvenkatms/smwtarget/actions/runs/45298709946)
installed that public CA and proved normal certificate-validated HTTPS from the
Windows desktop itself. Human sign-in was explicitly not claimed.
`scripts\operator_preview.py` captures the deployed signed-out page with verified
private TLS and disables scripts/inputs in the clearly labelled local preview.
It is not a live operator session. Once the approved Azure VPN is connected,
`pwsh -File scripts\open_operator.ps1` opens the private desktop using real
Entra web-account authentication. Inside that desktop, open the HMI URL.
`pwsh -File scripts\open_operator.ps1 -ShowHmiCredentials` displays the separate
lab credentials only in a local protected-recovery dialog, never in logs or
plaintext files. Password copying is an explicit user action.
For the approved direct route, `pwsh -File scripts\open_operator.ps1 -DirectHmi`
requires normal TLS verification before opening the browser. The public-only CA
can be exported with `-ExportHmiCa`; installing it into the client trust store
requires corporate/local permission and is not automated. Never bypass a
certificate warning. The VPN exception is only TCP443 to the HMI; it grants no
VPN access to PLC port 502 or the edge-only audit listener on 8443.
The owner-local `scripts\prepare_operator_vpn.py --zip <downloaded-package>`
validates the genuine exported Entra profile against the owned gateway and
prepares a separate client copy with the declared private resolver and site DNS
suffix. Authentication, transport and server validation are preserved. Treat
the ZIP/XML as private client material: never commit or print their contents.
Preparation preserves the original XML declaration, namespace order and provider
bytes rather than reserializing the export; unsupported existing client settings
are rejected instead of discarded. Import the generated
`.local\operator-vpn\azurevpnconfig-preserved.xml`, not an older serialized copy.
The corrected profile was actually imported and connected: `vm-tgt-operator`
resolved to `10.50.2.5` and private RDP connectivity passed. Entra logs confirm MFA
succeeded, but both desktop attempts then failed token issuance with AADSTS50000,
followed by AADSTS54005 on retry. Windows/HMI login is not claimed; no MFA bypass,
password reset, shared-token revocation or speculative tenant change was used.

Owner run `45322467357` configured and independently read actual real-time
protection on all three licensed Linux hosts: healthy sensors, active antivirus,
passive mode disabled and exact managed-policy receipt hashes. Windows native
protection was already independently verified. This does not establish native
security-event ingestion or replace remaining human/lifecycle acceptance.
The user subsequently selected Target-only native evidence retained in Defender.
On 2026-11-24, exported native hunting results verified all four exact ARM/MDE
identity and VM-generation mappings, then 1,895 process, 580 file and 47 network
events after the recovery baseline. Independent ARM readback still matched the
original VM generations and managed identities. This accepts the selected
native endpoint evidence,
not Log Analytics export, Sentinel incidents or human control. No new connector,
license, consent or role was enabled.

Start with [the scope image](docs/reference/phase-1-scope.png).
[Archived WaterGuard architecture](docs/archive/target-architecture.md) preserves the full **future**
design; Utility IQ reasoning/query, advisory agents/portal, Foundry and Perception
are **not** implemented/enabled in Phase 1.

`infra\` contains Bicep; `site\` contains the pinned PLC and Python runtime;
`scripts\` provides guarded lifecycle, verification and reviewed seed/index
publishing; `.github\workflows\validate.yml` checks offline code and real OpenPLC.
The reusable **Bicep build** workflow (`.github\workflows\bicep-build.yml`) runs
the checksum-pinned compiler in GitHub Actions for all twelve deployment entry
points. CI invokes it on pushes; provisioning invokes it before Azure bootstrap
with mandatory artifact publication, then deploys the same commit/hash-verified
compiled ARM templates on both runners. Build-only CI does not upload artifacts.
Building requires no Azure credentials and creates no Azure resources.
Compiled-template artifact publication was subsequently verified by actual
Actions runs. The full provision also verified the container-image archive and
actual private registry publication; foundation-only trials do not perform those steps.
The selected routine shutdown mode is **deallocate only the four utility VMs,
then resume them without rebuilding the network**. Firewall, both VPN gateways,
disks and evidence stores remain and continue billing.
Full teardown/recreation from IaC remains available. The manual
`.github\workflows\environment.yml` entry point orchestrates provision/teardown,
but requires owner-authorized OIDC/private-runner setup and all deployment
gates. Foundation creation and teardown have run; the complete four-VM site
has not yet passed live acceptance.
Fresh rebuild preflight blocks soft-deleted Log Analytics workspaces instead
of silently recovering old logs. Same-name recreation can require the 14-day
recovery window to expire; no permanent purge is performed.
Preferred candidate region is West US 3. The user confirmed **$1,500 per month**;
this does not authorize exceeding the budget or dropping other security requirements.
The November 19 actual-default cost estimate
for the selected D2s_v4 planning defaults, including the vault endpoint/DNS, is **$1,950.05/month before usage/security licensing**, above that limit;
the same-region modest-usage scenario is **$2,032.54/month** before
security add-ons and other unresolved costs.
Historical on-demand scenarios for the selected VM plan
price full teardown/rebuild with D2s_v4 VMs, billing-granularity
reserves and explicit outstanding external/license costs. Those historical
estimates do not account for the newly selected retained-infrastructure pause
mode; the user's disposable cost-ceiling waiver is not a hard cap.
The user selected four D2s_v4 VMs and subsequently requested
deployment with owner-triggered manual authorization instead of independent
GitHub Environment review. This does not mark unverified cost/security prerequisites
as complete; their manifest flags remain unchanged.
The selected temporary management runner
has bootstrap/cleanup IaC and a per-attempt workflow, reusing the existing
firewall/VPNs with no peering or standing runner identity. It is an extra
short-lived management VM, **not a fifth utility VM**. Hosted control-plane jobs
create/remove it; private publishing runs on that one-job host. Dedicated
GitHub App/OIDC configuration and generated bootstrap credentials are now
established. User-authorized custom subscription deployment roles are also
configured. Actual Actions token exchange is verified. Full reviewed inputs,
effective private publisher access and tenant MFA acceptance remain outstanding.
Private runner readiness, registration, network checks and automatic cleanup
have run successfully. Earlier retained-runner proposals are
historical, unselected alternatives, not required always-on charges.

The authentication bootstrap
declares a separate, retained Actions identity and exact owner/commit-bound
OIDC trust in Bicep. It grants **Reader only**, not permission to deploy the lab.
The user approved using the existing Azure login for this one-time bootstrap;
normal lab deployments still run through Actions. Generated repository
credentials have Windows CurrentUser-encrypted local recovery material, which
is not an independent backup or a verified external-secret restore policy.
The dedicated runner App is installed only on this private repository, with
Administration write and Metadata read; its API access was verified without
registering a runner or creating a lab VM.
After a separate explicit permission decision, `infra\deployment-access.bicep`
granted exact resource-operation management and conditioned runtime-role
delegation for the allowed subscription. These are **subscription-wide
permissions**, not an Azure-enforced boundary around the three lab groups.
No Owner/Contributor, tenant role or managed-identity trust-write grant was made.

Copied source documents (`docs/archive/architecture.md`, `docs/archive/acceptance.md`,
`docs/archive/operations.md`, the source README and attack-path DOCX under `docs/reference`)
describe **legacy Route A/B reference labs**, not WaterGuard deployment manifests or
current acceptance. Original source documents and the scope screenshot are
preserved. The original Level 1 build-requirements DOCX is **unavailable and was
not copied**. Runtime reuse/provenance is documented in [NOTICE](NOTICE).

</details>
