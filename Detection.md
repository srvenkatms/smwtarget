# WaterGuard detections

*Cybersecurity investigation and response coordination for small water utilities.*

Concise working design, seeded 7 December 2026. **Detection is broader than
Sentinel:** it covers cyber signals, plant/process conditions and loss of
visibility. Deterministic rules detect known conditions; Monitoring can also
identify contextual concerns, notify and continue investigating.
This document does not deploy rules, enable agents or change plant thresholds.

**Current model design (December 22, documentation only):** use
`Microsoft-Decision-1.1 / 1` through the Microsoft decision API for Monitoring,
and `gpt-6-luna / 2026-09-22` through Responses for the other four custom agents.
See the [model design and availability checks](docs/solution-accelerator-overview.md#model-and-decision-design).
No code, IaC, model deployment or agent pin has been migrated; the current
`target-monitoring-mini` deployment still uses GPT-4.1-mini. The dated
deployment and capacity records below describe the earlier model as it
actually ran; they are not the new design or proof of either target model's acceptance.

**December 13 automatic UC-01 integration - deployed, not activated:**
the explicit bounded runtime connects Monitoring triage to immediate
security-only Coach guidance; historical plant analysis waits for the actual
five-minute after-window, then separate Coordinator and Exposure advisory
models run. Original work is excluded by the activation window; model
reservations, budgets, stale suppression and unknown-call holds are durable.
Automatic advice does not perform human acknowledgement, approval or actions.
See [integration and activation contract](docs/evidence-portal.md#automatic-failed-sign-in-demo-integration).
Corrected source `37147f2a82bf34598153c768553e7b302dbc36ed` passed
[exact-source CI](https://github.com/srvenkatms/smwtarget/actions/runs/49165531633):
2,128 Python cases, 114 browser cases and nine actual OpenPLC cases; Bicep
compilation also passed. Its verified private image is deployed as ready
revision `ca-swutgt-evidence--0000028`. All five real-provider synthetic
contracts across four roles completed with actual response IDs and validated
outcomes: Monitoring 3, historical impact 1, Coach 2, Coordinator 2, Exposure 2.
The earlier quota rejection, invalid Exposure response and mispinned diagnostic
fixture remain recorded; none was converted into successful case evidence.
This is not live case, approved-procedure or recipient-delivery acceptance.
Earlier dated checkpoints below remain historical.

**December 13 model capacity and Exposure correction (historical):**
the five sequential definitions shared one GPT-4.1-mini deployment.
Direct testing exposed its 10,000-TPM
limit. The guarded [model-only update](infra/monitoring-model-update.bicep)
changed only its GlobalStandard capacity to 50 (50,000 TPM, 50 RPM), within
the verified West US 3 quota; model/version, content policy, app settings,
identities and network were unchanged. The full foundation and narrow update
reuse the same pinned [model declaration](infra/monitoring-model-deployment.bicep).
Capacity is a pay-per-token rate allocation, not provisioned-throughput
purchase or a spend cap; daily call limits remain separate. Preflight actual
shared quota and measured packet/token requirements before choosing capacity
for another environment. Do not blindly replay rejected or unknown cases.
Exposure now receives server-computed expected gaps/outcome and must preserve
them exactly; all original citation and consistency checks remain. The
matching corrected application image and Exposure version 2 are deployed;
the preceding synthetic rejection remains recorded.

**Actual live readiness:** the private context reader accepts published utility
configuration version 2 and reports its context approval verified. Saved revision
7 matches that published snapshot; the post-publication draft approval flag is
false, not an outstanding approval gate. On December 14 the procedure library
advanced to revision 11 with the human-reviewed, self-approved and published
`hmi-failed-signins-demo / 1.0.2` recovery edition. Exact-version Blob retrieval,
full-content equality and its published configuration link were independently
verified. Monitoring,
historical/Coach background processing and notifications remain off; the site
network remains parked. An admitted fresh activation window, resumed verified
collection and actual case/inbox acceptance are still required. No live trigger,
recipient receipt or retained-evidence replay was manufactured.

**Approved procedure management (deployed; 1.0.2 publication accepted):** an opt-in administration panel
accepts complete UTF-8 text/Markdown, requires an assigned human reviewer, and
publishes an exact immutable Blob version. Upload, review and publication have
separate explicit permissions. The source update additionally permits self-review
only with the existing explicit per-utility `approve-own` grant plus
`procedure-review`; this is audited as self-review, not independent review.
Publication still requires separate `procedure-publish` authority.
Unknown publication outcomes are held for
read-only reconciliation, never automatically retried. Only confirmed versions
explicitly linked through published utility settings can reach Coach. Human
approval, publication and settings linking are now verified for edition 1.0.2;
that does not establish a fresh live Coach result.
See [procedure management](docs/evidence-portal.md#approved-procedure-management).

**Current guided-test gate:** procedure 1.0.2 is approved, published and linked
through published utility configuration version 2. Bounded runtime activation
and the user's HMI trigger are still pending. The older 1.0.1 attempt remains
unknown after reconciliation; do not repeat that publication PUT or substitute
it for the confirmed 1.0.2 pin. Basic Monitoring can still report
procedure-not-configured when no approved references are assigned.

**Operator Coach first slice (deployed; live acceptance separate):** independently pinned procedure
selection now produces a cited review checklist on existing UC-01 cases. The
server attaches complete approved documents, not generated operating commands.
Missing evidence/procedures avoid a model call; durable reservations, binding
checks and case GET rendering keep failures/staleness explicit. A separate
explicit `coach` grant permits human acknowledgement and reversible procedure
review tracking with actor/time audit and fresh guidance/progress bindings.
This does not verify execution, resolve incidents or operate equipment.
See [Coach scope and configuration](docs/evidence-portal.md#case-based-operator-coach).

**Grounded follow-up (deployed; live acceptance separate):** UC-01 now has
an explicit opt-in pinned historical agent using the existing durable worker,
unchanged evidence windows, reviewed Utility IQ and approved procedure references.
Missing historical readings still gate out model calls; changed bindings and
unknown calls cannot produce a fallback verdict. Existing deterministic tasks
stay unchanged. Activation and live acceptance remain separate.
See [configuration and safeguards](docs/evidence-portal.md#grounded-agentic-historical-follow-up).

**December 12 application integration deployed:** ready revision
`ca-swutgt-evidence--0000020`, source
`07c6e637d68e905edd1051e8a73cbdd10680d1e6`, now
assembles the existing selected Windows/Linux security and firewall/VPN records
alongside plant observations, HMI login/action audit and collection health for
the same bounded case window. IDs, original observation/ingestion times,
resource/table/workspace provenance, reviewed relationships and per-family
coverage remain explicit. Native host/network identities are not inferred to
be physical equipment. Missing/partial/unauthorized sources and the original
in-window process-observation gap cannot be replaced by other logs.
The existing saved native report remains unchanged; source changes do not
approve it, enable the worker, invoke an agent or send an email. The matching
agent definition remains source-only; this was an application-image-only update.
See [combined historical evidence](docs/evidence-portal.md#historical-impact-worker-and-linked-notifications).
Earlier deployment/readiness entries below are dated historical checkpoints,
not evidence that combined analysis or the full POC has been accepted live.

## Use cases

### UC-01: Suspicious HMI access - did it affect plant operations?

**December 12 direction: park Perception; finish the basic UC-01 flow.**
The primary path is now audit-derived failed-login detection, initial security
notification, historical plant-context assessment and operator procedure
references. It does not require an imported native report or a report-review
decision. The earlier native-report workflow remains optional enrichment, with
its own truthful source-review gates; it is not being forged or auto-approved.
This report-independent continuation is source-only, not yet accepted live.

| Stage | What we demonstrate | Evidence of success |
|---|---|---|
| 1. Baseline | Capture normal simulated plant operation and verify fresh audit/process collection | Timestamped tank level, flow, pump state and HMI audit |
| 2. Controlled trigger | Five failed sign-ins to the demo HMI from one reported address within five minutes; no password guessing or control changes | Five distinct failed-login audit records in Log Analytics |
| 3. Security detection | Validate the existing failed-login pattern from the approved HMI reader; existing Sentinel detection remains separate | Original event IDs, explicitly audit-derived case and initial email receipt; no claim of a new native Sentinel incident read |
| 4. Bound context | Use published utility settings and reviewed HMI-to-monitored-asset relationships | Pinned configuration/context versions and hashes; initial notification does not wait for this read |
| 5. Plant-context assessment | Read the same historical process/audit/health and selected host/network sources; explicit opt-in pinned agent or existing deterministic limits | Server-validated historical citations and outcomes, or explicit insufficient evidence without a model call; no causal claim |
| 6. Operator references | Retrieve only the published exact-version procedures allowed by existing knowledge pins | Actual approved procedure text/provenance, or explicit unavailable/not-configured status; no invented response plan |
| 7. Final communication | Show the linked security and operational findings and notify the operator | Case view and received impact-summary email |

**Expected hypothesis, not a predetermined result:** failed access attempts
occurred, but no operational impact is observed if the collected evidence
supports that conclusion. Failed sign-ins are not proof of successful intrusion.
No successful compromise or plant damage is required. Coincident process
changes do not by themselves establish cyber causation; missing/stale evidence
must produce an explicit limitation, not a healthy-state claim.

**Primary-path readiness:** existing approved HMI/Monitor and scoped workflow
read/write access, published reviewed context, explicit worker/notification
activation, provisioned sender and approved recipient. No new Sentinel incident
read grant or Perception invocation is required for the audit-derived path.
Existing genuine historical evidence must not be relabeled as fresh or complete.
The original subsecond incident has no actual in-window plant observation, so
its assessment must remain insufficient; initial notification remains possible.

**Optional native-enrichment readiness, not a primary-path prerequisite:** verify that Perception supports the actual
HMI-derived Sentinel incident/alert and that srvenkat has the required access.
If unsupported, select a supported benign WaterGuard security scenario while
preserving the same end-to-end objective; do not substitute a fabricated report.
Collection freshness, reviewed asset mappings, policy/context publication,
review/impact integration and notification delivery must also be ready.
Rejection at human review must not dispatch plant-impact assessment.
If a stage is blocked, report partial progress, not end-to-end success.

**Earlier native-enrichment approach:** establish
the required output/evidence, implement the approved-report-to-impact handoff,
verify actual native investigation compatibility, then prepare the repeatable
trigger and initial notification. Initial security delivery must not wait for
Perception or plant-impact assessment.

**Tracking:** CYB-01 covers incident routing and initial security notification;
CYB-02 covers native investigation; CYB-03 covers human review and approved
handoff; MON-07 covers plant-impact assessment; MON-06 covers linked impact
notification; MON-08 covers case visibility/acknowledgement; MON-10 records
end-to-end acceptance.

This defines the test target only. It does not authorize VM startup, event
generation, paid investigation, broader permissions or equipment changes.
Equipment control remains human-operated and cloud assessment remains read-only.

**Earlier UC-01 access check, not current authorization:** the separate WaterGuard
admin's user-activated Security Administrator role was independently verified.
After a fresh in-app sign-in, the native agent shows **Run access** and enables
Edit. The ordinary operator still is not offered in the explicit View/Run
picker, despite the existing Target-only data-read assignment; the precise
qualification failure is unresolved. The exploratory role draft was discarded:
no new role, broader workload access or dynamic run access was saved.
A refreshed December 12 00:01 UTC browser check subsequently showed
**No access** and **No sessions found**. Read-only diagnosis found that admin
had Global Reader but no active Security Administrator; expiry versus another
role-removal cause was not established. The later operator activation and
authorized native run below supersede this historical denial, not its evidence.

The optional `/cyber-review` JSON API now persists manual native-report exports,
version/hash/source bindings and independent approval/rejection in isolated
private Cosmos state. Separate cyber grants are required; changed versions or
bindings cannot reuse approval. A successful handoff is explicitly
**ready-not-dispatched**: reading it never runs the separate impact worker or
sends mail. The security-review screen
is now deployed under the existing administration sign-in as **ready revision
`ca-swutgt-evidence--0000015`**. Use **Security report review**, not equipment
setup, to import an actual report or independently review its saved version.
The actual browser screen, four exact-source assets and 14 live
anonymous/method/origin denials were verified. Exact-source Actions run
`48893346977` passed every job for source
`d9a419c6dbc532bfa3f8294051f63151c1a94868`. Explicit
`config/demo-cyber-reviewers.json` grants admin submission and independent
srvenkat review for the demo utility only. Authenticated real-report review
acceptance remains unverified. See [the review-gate contract](docs/evidence-portal.md#uc-01-native-export-review-gate).
That application deployment did not itself generate an incident, invoke a
native investigation or send mail. The separate controlled trial is below.
The full POC acceptance remains **6/22**.

**Deployed but inactive implementation, not live acceptance:** the app includes
explicit approved-version dispatch, historical process/action evidence,
durable task/case state and
initial/final email outboxes. Initial security admission is an explicit action
against the real, exact-rule Sentinel incident; it does not depend on a report
or review and is not an automatic Sentinel event subscription. The linked
screen reads statuses separately from dispatch. Neither implementation nor
fixtures prove real report review, model execution or recipient delivery.
The separate `target-cyber-impact` prompt definition and its guarded IaC are
in source only; that definition has not been deployed or invoked.

**Current live prerequisites:** demo utility draft revision 1 is saved but
unapproved/unpublished, and reviewed context pins are empty. The app lacks
`Microsoft.SecurityInsights/incidents/read` at the WaterGuard workspace; the owner
declined that narrowly scoped grant, so it must not be added or bypassed.
Runtime and notifications remain disabled. One native metered investigation
was separately authorized after the subscription estimator returned
USD 2.69-18.82; actual cost is not capped, and USD 100 is a planning budget,
not an enforceable ceiling. The subsequent execution below used fresh explicit
post-window authorization; neither authorization permits another run.
**Actual December 11 controlled trial:** exactly five failed HMI sign-ins
returned HTTP 401. Five distinct audit events from one source address reached
Log Analytics at 23:20:39 UTC. The exact HMI rule created Sentinel incident
`e07f9720-02fe-4986-a47f-b8b17319f0a3` at 23:27:10 UTC, with provider
**Microsoft XDR**, provider incident ID **1**. This verifies detection, not
compromise, plant impact or notification delivery. No equipment action,
native investigation, report import, approval, impact dispatch or email ran
during that lab window.

The original observer's exact client-start cutoff excluded three audit events
because their source timestamps preceded the client clock by fractions of a
second. A separate bounded read verified all five original event IDs without
another trigger or changing their source times. The actual source activity
was 23:20:30.127575-23:20:30.806057 UTC; a correlation allowance is not a
license to widen an impact-assessment activity window.

The observer/initial parking encountered a scoped Azure token-provider
timeout. Its independent watchdog subsequently parked all six VMs and the
firewall; independent readback at **December 12 00:06:47 UTC** verified all
six deallocated, firewall `Succeeded` with no IP configurations, and no
pending deployment. Parking completed at 00:05:47 UTC, **after** the original
23:43:46 UTC deadline. Neither on-time shutdown nor a hard spend cap is
claimed: a local watchdog cannot guarantee either during host, authentication
or provider interruptions. End-to-end UC-01 did not finish within the requested
hour. Ignored operator receipts are in `.local/uc01-live-20261211-03/`; they
are not guaranteed in a fresh clone.

**Subsequent native investigation, December 12 UTC:** the owner activated the
ordinary WaterGuard operator's Security Administrator role; Graph and the native
browser independently verified that operator's identity, role and Run access.
After explicit renewed authorization covering the expired lab window, that
operator and uncapped cost, exactly one native Start accepted existing incident
1 at approximately 00:31:12 UTC. No VM startup, repeated sign-ins, permission
changes, follow-up prompt or email accompanied this run.
[Native session `2a55f5ab-f7a0-4b12-9b40-c6b2b01af803`](https://security.microsoft.com/perception/session/2a55f5ab-f7a0-4b12-9b40-c6b2b01af803?tid=bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf)
showed **Completed** at 01:07:10 UTC observation; its completion display was
01:06 UTC, not an exact second-level timestamp.

The genuine native Report classifies the incident **True Positive - Security
testing, Medium confidence**. It corroborates five rejected login attempts,
does not confirm compromise, and could not verify test authorization from its
available sources. It records unresolved source/session semantics, missing
endpoint/cloud/delayed coverage and a Defender IP-attribution `403` for missing
`ViewData`; no additional permission was granted. Its simulated-process
observations and internal agent review are **not** the independent human review
or approved Monitoring plant-impact assessment.

The native Report **Download** produced an unmodified 11,049-byte Markdown
export, preserved at `.local/uc01-native-20261211-01/report.md`, SHA-256
`2f964f64129196818badd28cb2dab018f26771a23b17f7764c371d913cfc11bb`.
The original download and preserved copy are byte-identical. Actual metered
cost has not been reported or verified. Read-only Azure confirmation at
01:08 UTC again found all six VMs deallocated and the firewall `Succeeded`
with zero IP configurations. Policy/context publication, actual independent
report import/review, approved impact execution and notification delivery
remain unaccepted; the declined app incident-read grant remains unchanged.
Full POC acceptance remains **6/22**.

## Step 1: Non-agentic detection and notification

**Source -> deterministic rule -> alert -> operator notification.**
Establish and verify this foundation before adding agent assessment. Monitoring,
Perception and model availability are not dependencies for rule-based alert delivery.
The plan below does not mean notification delivery is already implemented
or accepted for every rule.

### Implementation plan

| Work | Required definition / outcome |
|---|---|
| Alert catalogue | Stable alert ID, source/table, affected utility/assets, purpose and existing/proposed status |
| Rule specification | Condition, threshold/units, severity, evaluation frequency, persistence, recovery, maintenance suppression and duplicate/late-data handling |
| Notification routing | Approved operator/on-call recipients and channels by severity, acknowledgement and escalation policy |
| Delivery implementation | Azure Monitor Action Groups for process/health alerts; separately configured Sentinel automation for security notifications. Creating a Sentinel incident alone does not notify the operator |
| Acceptance | Safe tests proving triggering, actual delivery, recovery, deduplication and visible notification failures; no equipment changes or attack generation implied |

First complete the source/rule/notification catalogue, recording undecided
thresholds, recipients and channels explicitly rather than guessing. Then
implement the agreed gaps through IaC and verify end-to-end delivery.

### Initial source coverage

| Source | Initial rules / review scope |
|---|---|
| Plant process records (`TargetEvidence_CL`) | Existing tank/chlorine bounds; review additional flow/pump consistency rules |
| Plant/HMI collection (`TargetEvidence_CL`) | Existing missing-data rule; review per-feed freshness coverage |
| HMI audit (`TargetEvidence_CL`) | Existing repeated login failures; specify unexpected control-change criteria |
| Windows events (`Event`) | Existing repeated failed logins |
| Linux logs (`Syslog`) | Existing repeated SSH password failures |
| Azure Firewall (`AzureDiagnostics`) | Existing repeated denied OT access |
| VPN diagnostics (`AzureDiagnostics`) | Identify actionable failure patterns; normal connections/disconnections are context, not attacks |

### Log Analytics inputs, Sentinel use and ingestion evidence

**Recorded status as of December 11, not a fresh live-health check.** Sentinel
analytics rules query the WaterGuard Log Analytics workspace; no separate raw-log
copy is required. Being queryable does not mean a configured rule detects it.

| Data | Log Analytics table | Sentinel can query? | Current Sentinel detection | Data already flowing into Log Analytics? |
|---|---|---|---|---|
| Plant tank, flow, chlorine, pump/control telemetry | `TargetEvidence_CL` | Yes | None; process monitoring/impact evidence | Previously verified; current flow not checked |
| HMI sign-in audit | `TargetEvidence_CL` | Yes | Repeated failed sign-ins | HMI audit ingestion previously verified; the failed-sign-in demo still needs proof |
| Recorded HMI operator/control actions | `TargetEvidence_CL` | Yes | Unexpected-change rule not implemented | Previously verified through stored action-audit readback |
| Selected Windows security events | `Event` | Yes | Repeated failed Windows sign-ins | Historical records verified December 4 |
| Selected Linux authentication logs | `Syslog` | Yes | Repeated SSH password failures | Historical records verified December 4 |
| Azure Firewall traffic decisions | `AzureDiagnostics` | Yes | Repeated blocked OT/HMI access | Historical records verified December 4 |
| VPN diagnostics | `AzureDiagnostics` | Yes | No dedicated rule | Historical records verified December 4 |
| Monitoring-agent heartbeats | `Heartbeat` | Yes | No dedicated rule | Not independently confirmed in the receipts reviewed |

**Historical ingestion is not proof of current flow.** All six site VMs were
last verified deallocated on December 9, and that day's five-minute
`utility-demo-001` custom-table count returned zero rows. A fresh scoped
per-feed count and latest-event timestamp are required before labeling a feed
as flowing now. Audit delivery alone does not establish that the specific
failed-sign-in sequence or its Sentinel incident has been demonstrated.

Historical local evidence includes
`.local/native-azure-data-20261202/stored-hmi-audit-readback.json`,
`.local/security-signal-inventory-20261204/security-sources-readback.json`
and `.local/security-signal-inventory-20261204/query-behavior-readback.json`.
These ignored operator receipts are not guaranteed to exist in a fresh clone;
table/schema existence or synthetic query fixtures are not ingestion proof.

### Detection inventory

| Family | Condition / evidence | Mechanism and status |
|---|---|---|
| Plant thresholds | Tank level below 10% or above 95%; `ClResidual` below 0.2 or above 4 | Existing Azure Monitor log-search rule `target-process-bounds`; five-minute evaluation and lookback, any matching process observation triggers |
| Collection health | No recent plant or HMI observation within ten minutes | Existing Azure Monitor rule `target-collection-freshness`; evaluates every five minutes over a fifteen-minute query window; firing/resolution previously verified |
| HMI authentication | At least five distinct failed local HMI login completions from one reported address in five minutes | Sentinel rule; enabled with owner approval on 4 December |
| Windows authentication | At least five deduplicated selected Security Event 4625 records on the operator VM in five minutes | Sentinel rule; enabled with owner approval on 4 December |
| Linux authentication | At least five deduplicated SSH password failures from one reported address on one current owned host in five minutes | Sentinel rule; enabled with owner approval on 4 December |
| Network access | At least five distinct firewall denials from one parsed IPv4 source to plant Modbus or HMI HTTPS/audit ports in five minutes | Sentinel rule; enabled with owner approval on 4 December; not all network traffic or lateral access |
| Operator/configuration changes | Unexpected setpoint, mode or override changes, checked against audit, authorization and maintenance context | Proposed; a normal operator change is not automatically an attack |
| Process consistency | Persistent excursions, unexpected rate of change, pump/flow/level mismatch or sensor-quality issues | Proposed; requires reviewed units, relationships, tolerances and persistence criteria |
| Cyber/process correlation | A supported security finding linked to affected plant assets and process observations | Proposed; verified mappings and evidence required, not assumed causation |

Existing threshold values above are **lab configuration**, not approved
water-quality/safety limits. Confirm units, operating ranges and applicable
procedures before expanding them. The current bounds rule does not require
a sustained excursion. Cloud detection never replaces local PLC protection
or local HMI alarms.

Five existing security feeds are Windows, Linux, firewall, VPN and HMI. VPN
connections provide context; no dedicated VPN attack rule is currently defined.
Plant data is simulated tank, chlorine, flow, pump/dosing and control-state
telemetry, not customer, billing or ERP data.

## Step 2: Agent assessment and guidance

For rule-triggered alerts, Step 1 delivers the initial notification and Step 2
adds assessment and guidance without blocking that delivery. Monitoring can also
originate a contextual concern and notification through the agreed flow below.

**Integration implementation in progress; live utility monitoring is not activated:**

### Agreed Monitoring-led contextual flow

**Proposed starting point: configurable one-minute pull through Utility IQ.**
This discovers concerns without requiring a deterministic rule to fire first.

```text
Proposed one-minute trigger
  -> Utility IQ: load monitored assets, approved limits and relationships
      - Cosmos: reviewed context and versions
      - Log Analytics: new observations + recent trends
      - Approved knowledge: applicable playbooks
  -> Monitoring Agent evaluates the combined context
  -> Concern -> Notify operator -> Continue assessment -> Update alert
```

Cosmos supplies context, not proof of current plant state. Retrieve observations
through scoped IQ tools from Log Analytics; no telemetry copy into Cosmos is
required. Reuse reviewed context while its version remains valid. Batch evidence
by asset, check freshness and maintenance context, and invoke assessment on new
relevant evidence or a due freshness review, not once per sensor sample.

Scheduled pull is the initial contextual-monitoring path. Event-driven tasks
can supplement it for native alerts, relevant audited changes or reviewed cyber
findings, but require an explicit authenticated integration; Log Analytics does
not automatically push every row. Use bounded overlapping windows, evidence and
concern deduplication, and durable checkpoints after processing/admission.
The one-minute interval is a candidate to validate for ingestion delay and cost,
not a deployed setting or end-to-end latency guarantee.

Once Monitoring identifies a concern, the agreed logic remains:

```text
Evidence + asset context + approved operating limits
  → Monitoring Agent identifies a concern
  → Sends “potential issue; investigation in progress”
  → Retrieves additional evidence and assesses impact
  → Updates the same alert with findings and playbook guidance
```

A scheduled or event-triggered invocation supplies fresh, scoped evidence and
reviewed context; the agent does not wake itself. The initial notification cites
observations and labels the concern as preliminary, not a confirmed cause or
cyberattack. Further assessment updates the same durable alert/case rather than
creating repeated notifications for the same concern. The Operator Coach supplies
applicable approved, versioned playbook guidance.

This is an additional detection path, not merely enrichment of existing rule
alerts. If Monitoring fails before identifying a concern, this path cannot
promise a notification; if assessment fails after notification, the alert remains
visible with assessment unavailable. Deterministic known-limit alarms and local
PLC protection remain independent of AI availability.

### Rule-triggered assessment flow

1. A deterministic rule produces an alert with source ID, affected asset,
   condition, severity and evidence times.
2. An approved notification path sends an initial **rule-based alert**, without
   waiting for agent analysis. It reports the observed condition, not a confirmed
   cause, cyberattack or AI recommendation. Existing process/health rules reference
   an email Action Group; recipient configuration and delivery need verification.
3. A private scheduled dispatcher reads authorized alert APIs and submits
   scoped tasks through the internal task API. Durable admission, checkpoints
   and stable deduplication keys prevent lost or duplicate work.
4. A durable queue delivers the task to the appropriate agent worker. Bounded
   retries, task expiry and visible failed-work handling expose delivery/model
   failures rather than silently reporting success.
5. Route by investigation responsibility, not every alert to Monitoring:
   process/collection-health alerts go to Monitoring for trends, evidence quality
   and operational impact; supported cyber investigations go to Perception only
   after approval and integration acceptance, otherwise an authorized analyst.
   Findings and applicable Coach guidance update the linked case/alert context,
   with acknowledgement/follow-up tracked.

### Cyber lane and operational-impact handoff

| Lane | Detection / initiation | Investigation and output |
|---|---|---|
| Contextual process monitoring | Scheduled Utility IQ pull; no prior rule alert required | Monitoring identifies a concern, notifies and continues assessment |
| Rule-based process/health | Azure Monitor rule fires | Independent initial notification; Monitoring assesses the condition and impact |
| Cybersecurity | Sentinel/Defender detection | Configured notification and investigation routing; Perception for supported inputs after acceptance, otherwise authorized analyst |
| Plant impact of a cyber finding | Reviewed security finding and verified utility/asset mapping through IQ | Separate bounded Monitoring task; linked operational-impact assessment |

Sentinel remains the security detector/incident source; Perception investigates
supported findings rather than replacing Sentinel or handling every alert
automatically. Security notification must not wait for Perception completion.
Do not assume the four custom Sentinel rules are valid Perception inputs until
their actual trigger contracts and integration are tested. Preserve source
incident and WaterGuard case identifiers; a proposed linkage is not synchronized
cross-service incident state.

**December 9 owner decision: Sentinel must be in the cyber POC loop.**
Selected Windows, Linux, firewall, VPN and HMI security records already feed
the Log Analytics workspace used by Sentinel. Sentinel evaluates its configured
analytics rules over those records; collection alone does not create an incident.
The required cyber path is:

```text
Selected security evidence -> Log Analytics / Sentinel analytics
  -> Sentinel security incident + independent notification
  -> Supported, scoped Perception investigation
  -> Reviewed finding + original incident reference
  -> Monitoring operational-impact assessment for mapped Target assets
```

Sentinel access is optional in the Microsoft product, but the Sentinel-to-Perception
connection is a required acceptance item for this WaterGuard cyber POC. The initial
Defender-only staging is superseded by the scoped Sentinel setup below, not by
an accepted cyber integration. Verify the
WaterGuard workspace access, native permission prerequisites, supported incident
mapping and playbook input before enabling the connection. Preserve existing
Sentinel Azure RBAC and collection; do not activate tenant-wide access or broaden
workspace permissions merely to satisfy this diagram. A manual,
reviewed handoff can be the first POC test; automatic incident dispatch and
write-back are separate capabilities, not implied by granting data access.
If the supported native path cannot meet the scope, record the blocker rather
than bypassing Sentinel or broadening access.

Acceptance requires one supported WaterGuard Sentinel incident and its permitted
evidence to produce a traceable Perception result, followed by a reviewed,
asset-mapped operational-impact handoff. No supported incident type or successful
test is assumed for the four custom rules. Process-only monitoring tests can
proceed independently; no pump readings or ordinary process alarms must be
rerouted through Sentinel to make this cyber path work.

The four custom Sentinel rules were enabled on 4 December. Perception's live
integration, security notification routing and live contextual Monitoring
acceptance remain incomplete.

**December 9: Perception POC deployment preparation requested.** Perception is
Microsoft-managed tenant configuration, not another Foundry deployment or
Container App. The current Microsoft setup guide requires E5/E7 eligibility,
Security Administrator authority, pay-as-you-go setup and Defender RBAC active
for at least one workload; it no longer requires every workload to be active.
**Attack Investigation Agent is deployed as a staged foundation**, using the
signed-in `srvenkat` account after the owner activated Security Administrator.
Its detail page confirms the three read permissions (security data basics,
emails associated with alerts, and Security Copilot), no explicitly assigned
View/Run users or groups, no plugins and no sessions. Dynamic user access,
all-device-group access and Sentinel access were cleared during initial setup.
The tenant's listed Triage Agent describes phishing-email submissions and
automatic incident resolution, so it was not deployed for this utility POC.

This is **not ready for live investigation**: exact WaterGuard data scope, effective
run restrictions and the handoff to Monitoring still require verification.
Clearing all-device-group access leaves ungrouped-device access; it does not
establish Target-only scope. The device-group page reported no groups; its
creation wizard was inspected and canceled without saving. ARM readback
confirmed the four previously verified endpoint VM generations still exist;
the additional HMI/gateway replacement VMs were not silently added to scope.
The owner's subsequent request to finish setup before scenario testing advanced
the Sentinel configuration:

- The native Agent assignment was narrowed from its broad defaults, first to
  MDE and the existing WaterGuard Sentinel workspace, then to the **WaterGuard Sentinel
  collection only**. Independent reload/reopening confirmed ordinary workload
  sources **None selected** and future sources unchecked. MDE is deliberately
  withheld until Target-only device access is established.
- The Sentinel selector reopened with **All existing workspaces**, **1 of 1
  selected**, showing only `law-target-full-d1fe7993eaa1c` in the exact WaterGuard
  subscription and `rg-swutgt-u001-data`. It did not persist the requested
  Custom selection radio state; do not describe that radio state as verified.
  **All existing and future workspaces** was not selected.
- Unified RBAC was activated for that exact WaterGuard workspace. ARM readback
  confirmed Microsoft's **MTP Unified RBAC** principal now has User Access
  Administrator at that workspace, not a new subscription-wide grant.
  The existing portal identity's condition-bound Monitor read assignment
  remains present. Actual post-activation private querying is not yet verified.
- Independent SIEM settings readback shows the exact WaterGuard workspace
  **Primary / Connected**; the workload settings separately show unified RBAC
  **Active**. The new **WaterGuard POC operator** assignment grants only srvenkat
  the same workspace-scoped read permissions, with no ordinary sources or
  automatic future sources. It was independently reopened and canceled unchanged.
  This is human data access, not per-agent View/Run permission.

No device group was saved: the draft used No automated response, but no
eligible cloud scopes were listed and restricted device access was not
established. No investigation, response action or equipment startup occurred.
No automatic investigation initiation is claimed.

The native **Investigate attack** playbook lists one Attack Investigation Agent,
**Incident or alert** input and a **Manual** trigger. Microsoft's
[agent-specific guide](https://learn.microsoft.com/en-us/security/agentic-security/attack-investigation-agent)
requires a single Defender-portal alert/incident ID, up to 30 days old.
Custom Sentinel tables must be available through **Advanced Hunting**; their
presence in Log Analytics alone does not establish agent access. An exact
Target-workspace incident metadata read returned zero incidents with no next
page; no ID or investigation result was invented to fill this gap.

**Earlier private-query blocker, now superseded by an approved exception:** a five-minute, `utility-demo-001` count against
`TargetEvidence_CL` failed with "Failed to resolve table or column expression
named 'TargetEvidence_CL'". The documented
`workspace("cd517900-4f94-4115-b407-70638447aebe").TargetEvidence_CL` form failed
with "Unknown function: 'workspace'." The qualified count still failed after
the scoped human assignment. These were human setup queries, not agent runs.
Microsoft's [Private Link support guidance](https://learn.microsoft.com/en-us/azure/sentinel/move-to-defender#private-link-support)
explicitly excludes Defender-portal/API queries of private-only Sentinel
workspace data, including Advanced Hunting. At that time, ARM readback confirmed
WaterGuard public query and ingestion **Disabled**. This established a documented
compatibility blocker, not the precise internal cause of each semantic error.
Extra roles or an operator VPN connection do not make that SaaS query path
supported. Do not enable public access, copy data elsewhere or change the
tenant's platform to bypass it without an explicitly reviewed architecture decision.
Private ingestion is supported; workspace connection and incident metadata
access are not proof of raw-data query access.

**December 9 owner-approved public-query exception:** deployment
`target-workspace-query-access-20261209` enabled authenticated public query
access on `law-target-full-d1fe7993eaa1c` only. Independent ARM readback verified
public ingestion still **Disabled**, unchanged workspace configuration,
customer ID, private-link association, scoped roles/conditions and complete
AMPLS settings (query/ingestion modes remain **PrivateOnly**). The service
refreshed its etag, modification time and stale next-quota-reset timestamp;
the daily quota remains 1 GB with `RespectQuota` status.

An authenticated public Log Analytics API query and the exact previously
failing workspace-qualified Advanced Hunting query both succeeded, counting
only `utility-demo-001` over five minutes. Each returned `Rows=0`; this proves
human query access, not fresh ingestion while the VMs are parked or effective
agentic-user access. The same public API rejected an unauthenticated query
with HTTP 401. Public query access is **not anonymous log access**: authorized
identities can now query from outside the private network, subject to existing
authentication and permissions. No grants, ingestion access, application/VM
networking, billing settings or investigation execution were changed.

The exception and approval reference are persisted in
[`config/workspace-query-access.json`](config/workspace-query-access.json).
The shared workspace module applies it only when the full workspace resource
ID matches; an Azure-evaluated preview of a different workspace confirmed both
public query and ingestion remain Disabled. The guarded subscription template
[`infra/workspace-query-access.bicep`](infra/workspace-query-access.bicep)
requires explicit approval, the allowed tenant/subscription and independently
read existing tags/features in `settings`. Always preview against a fresh
baseline and reject unrelated effective changes; its existing SKU, retention
and quota defaults are not a general-purpose workspace adoption mechanism.
To restore private querying, set `publicQueryEnabled` false, recompile, preview
and apply the same guarded rollout while preserving the approval record.
That rollback removes this supported Defender custom-log query path.
Private ingestion/AMPLS and the portal/VM network must not be opened as part
of either rollout. No native investigation or reviewed impact handoff is
accepted by these query checks.

**Actual demo utility authorization corrected:** the deployed configuration
had admin view/edit on `utility-demo-001`, but its publisher and srvenkat's
reviewer grants existed only on `utility-01`. The explicit
[`config/demo-configuration-editors.json`](config/demo-configuration-editors.json)
profile now supplies admin view/edit/publish and srvenkat view/approve for the
real demo utility, preserving all other grants. Supply this object explicitly
as `configurationEditors` to `infra/evidence-rollout.bicep`; it is not an
automatic default or an alias between utility IDs. Existing hosting parameters
must still be independently read and previewed before reuse.
Guarded deployment `target-demo-configuration-access-20261209` succeeded, and
independent ARM readback verified both grants in revision `0000012`, with the
same image, identities, other environment values, private ingress and scale.
Author self-approval and reviewer publication remain denied; publication
requires independent approval. No real policy was approved or published,
source-review pins added, or monitoring enabled. Runtime remains disabled,
configuration version 0, agent version 2 and minimum replicas 0. All six site
VMs were independently confirmed deallocated. The full POC remains **6/22**;
security notification routing and authentic reviewed operational-impact
handoff remain incomplete.

PAYG readback shows Active on the approved WaterGuard subscription, backed by an
existing `Microsoft.Security/serviceEntitlements/perceptionpayasyougo` resource
in **McapsGovernance**, outside the three managed WaterGuard resource groups.
It was inspected, not changed or adopted into WaterGuard teardown. The cost page
reports billing-account-scope requests unsupported for MS Internal accounts;
this is not zero cost or a successful cost review. Credits/Flexible Plans
returned no plans from the available source and warned other plans could not
be loaded; that is not proof of no entitlement.
See the [current adoption gate](docs/target-architecture.md#51-perception-availability-and-adoption-gate).
The managed service reports the agent **Active**; this deployment status is
not proof that Target-scoped runtime acceptance is complete.

| Capability | Responsibility |
|---|---|
| Monitoring Agent | Identify contextual process/evidence-quality concerns, notify and continue assessing operational impact; also investigate rule alerts, without replacing deterministic alarms |
| Operator Coach | Retrieve approved, versioned playbooks and provide cited guidance |
| Response Coordinator | Case ownership, acknowledgement, follow-up and approved escalation |
| Exposure Assessor | Approved periodic/configuration reviews; not invoked for every alert |
| Perception | Separate Microsoft-managed cyber investigation for supported inputs, only after tenant/licensing/integration acceptance; otherwise an authorized analyst handles cyber triage |

**For the rule-triggered path, two outputs are complementary:** a rule says "tank level is below
the configured limit"; Monitoring assesses the trend, pump/flow observations and
data freshness to explain what is supported and what remains unknown. The Coach
then supplies the applicable approved procedure. The initial rule-based alert
still reaches the operator if the agent fails; a successful agent adds an assessment rather
than presenting the original threshold crossing as an AI discovery.

Cyber and process are separate lanes. A reviewed cyber finding can admit a
bounded Monitoring task to assess plant impact; Perception is not assumed to
understand custom PLC records or automatically access Utility IQ.
Conversely, a Monitoring concern with relevant security evidence can request
authorized cyber triage without labeling a process anomaly as an attack.
Keep both source incident and operational concern references, verified utility
and asset mapping, and the evidence time window in each reviewed handoff.
Test process monitoring independently first, then a supported combined scenario;
this is an acceptance sequence, not a deployed automatic cross-service workflow.

Utility IQ supplies reviewed asset meaning, relationships and limits, not the
wake-up signal. Log Analytics retains observations; Cosmos holds reviewed
context and case/workflow state. No copy of every log into Cosmos is required
before detection. Agents use scoped evidence/context tools, not PLC credentials.

## Multi-utility configuration and administration UI

**Required design; initial development increment below, not live multi-utility
support:** one system supports multiple small water
utilities, each with a stable utility ID (for example `utility-01`, `utility-02`).
Every monitoring evaluation uses exactly one authorized utility's context.
These example IDs do not rename the existing `utility-demo-001` or its evidence.

| Per-utility configuration | Administration UI responsibility |
|---|---|
| Utility profile and access | Create/manage utility records and explicitly authorized administrator/operator memberships; show the selected utility prominently |
| Assets and evidence sources | Manage reviewed asset/tag mappings, units, relationships and allowed workspace/resource/table mappings; validate ownership and collection coverage |
| Monitoring policy | Configure approved operating limits, controlled rule templates, cadence, trend/freshness windows, maintenance periods and enable/pause state |
| Knowledge and context | Assign approved, versioned playbooks and reviewed context; show publication version and missing prerequisites |
| Notification policy | Manage approved recipients/channels, severity routing, acknowledgement deadlines and escalation |
| Operations and history | Show configuration audit/history, active version, monitoring health and utility-scoped concerns/cases |

Use **draft -> validate/test -> approve -> publish**, with audited actors,
versioned effective configuration, concurrency protection and controlled rollback.
Templates may be shared explicitly, but effective limits, asset mappings and
recipients must be resolved and approved per utility; never silently inherit
another utility's settings. UI configuration must be exportable and reproducibly
restorable through the controlled configuration/IaC publishing process.

The backend derives permitted utilities from authenticated user/service grants
and checks every request; a selector, URL or model-supplied utility ID is not
authorization. Apply utility scope to evidence/context retrieval, knowledge
access, cache keys, task queues/messages, checkpoints, deduplication keys, cases
and notification routing. Identical asset names across utilities must not collide.
Revalidate approved scope in workers; no cross-utility retrieval or notification.
Store secret references rather than credentials in configuration or browser state.

The scheduler admits separate tasks for each enabled utility using its published
policy/version and per-utility concurrency/cost limits. One utility's backlog or
failed context lookup must not starve others. Pausing cloud monitoring does not
stop VMs, alter PLC limits or disable local protection; make loss of cloud
visibility explicit and record the pause.

## Developer tasks: Monitoring-led flow and reviewed cyber-impact integration

**Implementation has started; see the development increment below.** The table
defines full task acceptance, not a claim that those tasks are complete. Scope is the agreed
Utility IQ pull -> contextual concern -> notification -> continued assessment
flow. Reuse existing scoped evidence, context and case contracts where suitable;
do not implement a duplicate platform. Utility configuration and its admin UI
are included below. CYB-01 through CYB-03 explicitly track the separate
Sentinel -> Perception -> human review lane and its handoff to Monitoring.
Unrestricted KQL authoring and changes to existing native detections remain
outside these tasks. Tracking does not authorize paid investigations,
equipment startup, broader permissions or network changes.

For an authorized live test, replacement-window adoption now records an explicit
allowlist of cloud-only configuration, workspace, detection and portal changes.
Those files are not consumed by the existing site startup templates. Changes to
site/bootstrap, firewall, secret-role, tenant/subscription or environment inputs,
and unknown infrastructure files, still require a separate upgrade review.
This does not deploy cloud changes or relax the parking and identity checks.

Component assignments below identify logical components to extend/build, not
claims that those components are deployed. Concrete hosting/provider choices
remain subject to implementation review.

**Status** tracks acceptance of the full task. **Implemented** identifies the
delivered scope; an in-progress parent task can contain completed, deployed units.
The completed-unit table below records those units separately without marking
unfinished publishing or monitoring work complete. Updated December 11 to
track the cyber-impact integration explicitly, retaining December 9's verified
human query-access results. Live monitoring is not activated; a successful
human query is not agentic-user or end-to-end investigation acceptance.

| ID | Status | Implemented | Component to handle / build | Developer task / deliverable | Depends on | Acceptance criteria |
|---|---|---|---|---|---|---|
| UTL-01 | In progress | Per-utility grants and private Cosmos draft store deployed; two-utility isolation verified. Membership administration and reviewed source mappings remain outstanding | Utility registry, authorization API and configuration store | Define stable utility identity, authenticated memberships, per-utility configuration ownership and reviewed source mappings; preserve the existing demo ID | None | Two utility fixtures can use the same local asset names without collision. Deny unauthorized utility selection, source mapping and cross-utility reads/writes; no implicit shared settings |
| UTL-02 | In progress | Cloud saves, independent approval, immutable versions and restore-to-draft implemented/deployed. First human review/publication acceptance, reviewed reference/recipient constraints and verified external backup/restore remain outstanding | Versioned configuration API and controlled publishing pipeline | Implement draft validation, approval/publication, audit, concurrency checks, rollback and export/restore for utility policy, context/playbook assignments and notification settings | UTL-01 | Invalid units/limits, foreign assets and unapproved recipients cannot publish. Effective versions are immutable/referenced by tasks; conflicts are visible and restore reproduces the approved configuration without embedded secrets |
| UTL-03 | In progress | Guided configuration, save feedback and cloud review/publication/history screens deployed; reviewer granted access for utility-01. First reviewer acceptance and membership/source management remain outstanding | Private utility administration UI | Build authorized utility selection and profile/access, assets/sources, monitoring policy, knowledge, notification and publication/history screens using controlled templates | UTL-02, MON-01 | Administrators manage only granted utilities; operators cannot publish configuration without that permission. Switching utilities clears stale displayed data and in-flight responses. Draft/active/pause status is explicit; backend denial is enforced even with tampered requests |
| MON-01 | ✅ Completed | Source-level policy/input/result contracts and validation delivered; two-utility scope, published snapshot binding, units, gaps, citations and tool limits covered. Live adapters/evaluation/activation remain MON-02 onward; runtime prerequisites are listed below | Shared monitoring policy/configuration and API schemas | Define versioned monitoring policy and typed evaluation/concern contracts: utility/assets, approved limits and units, context version, freshness/trend windows, maintenance, severity, evidence references and allowed tools | UTL-01 | Reject invalid scope/units; represent missing context and inconclusive outcomes explicitly. Identify pending operator recipients/channel, model/runtime choice and approved limits; do not invent them |
| MON-02 | In progress | Read-only join/API and source adapters deployed in revision 0000010; exact-source build, private serving and authorization-boundary checks passed. Live settings/mapping/document approval, optional scoped knowledge-role approval and signed joined-data acceptance remain pending | Utility IQ API and scoped Cosmos, Log Analytics and knowledge adapters | Add a scoped Utility IQ monitoring-context tool joining reviewed Cosmos context, bounded Log Analytics observations/trends and authorized playbook references | MON-01 | Return source IDs, observation/ingestion times, units, quality and context/document versions. Deny foreign assets; expose partial/stale/missing sources. Cache only version-valid context; no telemetry-copy prerequisite |
| MON-03 | In progress | Durable Cosmos admission/checkpoints, leases, bounded retries/backlog and explicit opt-in worker implemented. Active scheduling acceptance remains gated on reviewed utility sources | Monitoring scheduler/dispatcher, task API, durable queue and checkpoint store | Implement configurable scheduled pull and durable evaluation admission: proposed one-minute cadence, asset batching, overlap, checkpoints, idempotent tasks and bounded queue/backlog | MON-01 | Restart, duplicate tick, late arrival and overlapping-run tests neither lose admitted work nor duplicate evaluations. Checkpoints advance only after durable admission; no new data still permits a due freshness review. No model call per sample |
| MON-04 | In progress | Real tool-free Foundry Monitoring Agent version 2 deployed; deployment-identity calls returned concern, no-concern and insufficient-evidence for three synthetic fixtures. Reviewed utility activation remains separate | Monitoring Agent evaluation worker and bounded IQ tools | Implement the Monitoring Agent's initial contextual evaluation with bounded IQ tools and structured outcomes: no concern, potential concern, or insufficient evidence | MON-02, MON-03 | A contextual fixture produces a cited concern without a prior native alert; normal/maintenance and missing-data fixtures avoid unsupported attack/healthy-state claims. Validate model output and authority; evidence/document text cannot grant tools or notification permissions |
| MON-05 | In progress | Concern identity/deduplication and atomic notification/follow-up outboxes implemented. Basic read-only Signals UI/API brought forward from MON-08; no human acknowledgement/resolution workflow claimed | Case/alert API, Cosmos case state and transactional outbox or equivalent | Persist concern/alert identity and lifecycle through the authorized case API; atomically create notification and follow-up work using an outbox or equivalent durable mechanism | MON-01 | Duplicate/concurrent concern submissions update one alert; creation/restart cannot lose notification or assessment work. Track concern, delivery and assessment states separately; preserve rule/source links without incorrectly merging unrelated incidents |
| MON-06 | In progress | ACS email service/managed domain and exact-resource role provisioned; approved single-recipient adapter implemented. Actual recipient receipt and delayed-follow-up delivery acceptance remain unverified; cyber initial routing tracked in CYB-01 | Notification worker and approved channel adapter | Connect the initial concern to approved operator notification delivery; deliver linked reviewed cyber-impact assessment updates from MON-07 with cited observations, severity, case ID and investigation/review status | MON-04, MON-05; cyber-impact updates also require MON-07 | Approved test recipient receives the initial message before a deliberately delayed assessment completes. A later impact update preserves the originating incident/case and approved finding references; it does not present an unreviewed report as verified. Failed/unknown receipt is visible; retries are bounded and idempotent where supported, with uncertain sends held for review. Continuing concern does not notify on every poll |
| MON-07 | In progress | Historical cyber-impact worker, approved-version dispatch, isolated state and linked final outbox implemented/deployed in revision 0000015, disabled. Separate agent definition remains source-only; real reviewed-report execution and Coach integration are not accepted | Monitoring assessment worker, Operator Coach and case-update API | Continue assessment as durable follow-up work; for the cyber lane, consume only CYB-03's approved finding and reviewed utility/asset mapping, retrieve additional scoped evidence, assess plant impact/uncertainty and update the linked case with authorized Coach playbook references | MON-02, MON-04, MON-05; cyber input also requires CYB-03 | Assessment can run independently of delivery success; failure leaves the initial alert intact with assessment unavailable. Ground findings/guidance in evidence and approved document versions; distinguish cyber findings from inferred plant effects. Unreviewed/rejected reports or foreign/unknown asset mappings cannot trigger cyber-impact assessment. Missing evidence/playbook is explicit. No PLC/host actions |
| MON-08 | Not started | | Private Target operator portal and authenticated case/acknowledgement API | Extend the private operator view and case workflow for preliminary concerns, delivery/assessment status, cited findings/guidance and authenticated acknowledgement; display cyber incident, investigation report, review decision and linked impact assessment separately | MON-05; cyber review/status integration also requires CYB-03 | Show pending/failed assessment separately from notification delivery, security review and human acknowledgement; acknowledgement is neither finding approval nor resolution. Deny unauthorized access/updates; preserve source links and never render AI output as verified equipment action |
| MON-09 | Not started | | Bicep infrastructure, deployment pipeline and operational monitoring | Declare the selected scheduler, workers, queues/state, identities, private connectivity, model configuration and diagnostics in IaC; externalize secrets and monitor failures/queue age | MON-01, MON-03, MON-05 | Offline build/configuration checks pass; enabled-resource tenant/subscription guards and least privilege remain intact. Define cost/concurrency/token limits and replay-safe recovery; deployment needs separate approved prerequisites. Recreation preserves or explicitly restores reviewed policy and required durable state |
| MON-10 | In progress | Five actual HMI failures, their ingested audit events, real Sentinel/XDR incident1 and one completed native investigation/export verified. Full flow still blocked by unpublished policy/context, missing independent report review and declined app incident-read grant. No approved impact assessment or delivery acceptance; shutdown recovered after deadline; native actual cost unverified | Integration/acceptance test harness and evidence reporting | Execute end-to-end acceptance for both monitoring and Sentinel incident -> Perception investigation -> human review -> plant-impact assessment -> notification; document measured latency/cost, delivery evidence and remaining limits | MON-06, MON-07, MON-08, MON-09, UTL-03, CYB-03 | Prove concern discovery -> initial delivery -> same-alert assessment/guidance. For the cyber lane, use a genuine supported Target incident/alert, actual native report, authenticated review and linked impact result/recipient receipt; reject unreviewed/rejected findings, foreign mappings and duplicate handoffs. Record access/permission failures and insufficient evidence without fabricated success. Retain no-concern, stale context, replay, restart, poison work, model/tool outage and failed notification cases as full acceptance targets, subject to the POC priority below. Test utility isolation and measure notification/assessment latency separately; no one-minute guarantee or full POC claim |
| CYB-01 | In progress | Exact HMI rule produced real Sentinel incident e07f9720-02fe-4986-a47f-b8b17319f0a3, Microsoft XDR provider ID1, from five verified audit events. Explicit initial-admission/outbox code deployed but disabled; app incident-read grant declined. No automatic Sentinel subscription or independent security delivery accepted | Sentinel detection/incident routing and scoped case adapter | Establish the Target incident -> supported Defender incident/alert reference -> cyber case path and independent initial security notification, preserving source identity and utility/asset scope | UTL-01, MON-05 | A genuine approved Target detection produces a traceable incident/case and approved-recipient notification independently of Perception completion. Verify the supported Defender input reference; do not substitute a PLC event ID, KQL row or Sentinel ARM GUID. Foreign scope and duplicate delivery are handled explicitly; no tenant-wide connector or detection change assumed |
| CYB-02 | Completed (manual UC-01 trial) | Operator activation restored verified Run access. One freshly authorized native investigation of actual XDR incident1 completed as session 2a55f5ab-f7a0-4b12-9b40-c6b2b01af803. Genuine Markdown export and SHA-256 preserved above; True Positive / Security testing / Medium, no confirmed compromise. Coverage and ViewData 403 limitations remain explicit. Actual cost unreported, no hard cap or rerun authorized; MDE withheld pending device isolation | Native Perception Investigate attack playbook and supported integration adapter | Verify approved human/agent permissions, supported input and bounded run/cost scope; initiate an authorized Target investigation and retrieve the actual report/status using supported interfaces | CYB-01 | A separately authorized run accepts a genuine supported Target incident/alert and yields a traceable native report or explicit failure with evidence-access gaps. Preserve incident, investigation and report identifiers/version or content hash. No fabricated report, custom raw-log injection, unrelated-device access or response action; deployment/human query success is not run acceptance |
| CYB-03 | In progress | Private manual-export review and explicit approved-version dispatch/status UI/API deployed in ready revision 0000015; exact-source CI, private assets and 14 real boundary denials verified. Durable isolated Cosmos CAS, literal reports, version/hash/history and independent grants preserved. Provenance human-attested, not API-verified. No authenticated real-report approval or dispatch accepted; policy/context remain unreviewed | Authenticated security-review API/UI, versioned finding store and scoped handoff adapter | Present the native report for human review; record approval/rejection and reviewed utility/asset mappings, then admit only an approved version as a linked MON-07 plant-impact task | CYB-02, UTL-02, MON-05 | Persist reviewer identity/time, decision, report provenance/hash/version, approved findings and mapping version. Missing/foreign mappings and unreviewed/rejected reports cannot dispatch impact work; changed reports require renewed review and duplicate handoffs do not duplicate assessment. Human acknowledgement is not approval; preserve cyber findings separately from plant-impact conclusions and keep equipment read-only |

**Cyber-path dependencies:** CYB-01 -> CYB-02 -> CYB-03 -> MON-07 ->
MON-06's linked impact update, with review/status visibility in MON-08 and
end-to-end proof in MON-10. The initial security notification in CYB-01 must
not wait for investigation or impact assessment. CYB dependencies apply only
to the cyber lane; ordinary monitoring does not wait for a cyber incident.

### MON-03 through MON-06 deployment and activation boundaries

**POC priority (owner clarification):** demonstrate utility data -> Foundry
concern summary -> Signals -> approved email. Do not expand this increment into
production-grade reliability, resilience, retry/recovery or scale engineering.
Those are deferred, not prerequisites for the POC demonstration. Keep essential
authentication, utility scoping, source provenance and read-only equipment
boundaries; a service failure must still be shown honestly.
The original restart/recovery/scale acceptance detail below is future work,
not an additional POC deployment gate.

**Deployed at 22:33 UTC December 8:** source
`86131c85a513bc00c5c3dee31816a090469abe53`, successful build
[`48176022506`](https://github.com/srvenkatms/smwtarget/actions/runs/48176022506),
private app revision `ca-swutgt-evidence--0000011`, image
`sha256:8e11580cebb4697bdf0fdc7d2b31b59dfa732c6907031bff2f5dec41e02db88f`.
The deployed UI/API includes Signals and the email integration. Actual private
serving, committed assets and anonymous method/authentication denials were
verified; the browser shows the new Signals view. Existing human grants,
identity, ingress and app sizing were preserved. Runtime is explicitly paused,
configuration version 0, agent version 2; no source approvals or equipment
operations occurred. A signed-in, approved live-utility concern-to-email cycle
is **not** claimed. This is POC component deployment, not full MON-03–MON-06 or
full-POC acceptance.

The user extended the deployment request through MON-06, including notifications.
The basic Signals view is included by MON-05: choose **last 15, 30 or 60 minutes**,
read plain-English preliminary concerns, and expand source citations. Routine
readings/no-concern evaluations do not appear as cards. Missing, stale, unreviewed,
paused, capped or unavailable monitoring visibility remains separate. An empty
list never establishes utility health. Reading Signals does not invoke a model.

The historical December 8 foundation used a new Foundry account/project in
West US 3, with a public AI endpoint, key authentication disabled and a
`gpt-4.1-mini` deployment.
The model uses Global Standard capacity; the resource location is not a promise
of region-bound inference. Private Cosmos, Monitor and Blob access remains with
the WaterGuard worker's identity. Foundry receives bounded admitted context, not PLC
credentials, arbitrary query authority or direct access to private stores.
The ordinary prompt agent has no equipment, configuration or notification tools.

`infra/monitoring-foundation.bicep` declares the account/project, model,
source-controlled data-plane agent reconciler, managed identities/scoped roles,
ACS email/managed domain and `target/monitoring-workflow` Cosmos container.
The first account/project deployment enables real quota discovery; the model
and agent are then explicitly admitted. Account -> project -> model writes are
serialized because the provider rejected concurrent sibling writes.
Three bounded deployment smoke fixtures are synthetic, never live utility
approvals, cases or notifications. They do not establish utility acceptance.
At 22:17 UTC December 8 the real `target-monitoring` **version 2** returned the
expected potential-concern, no-concern and insufficient-evidence outcomes using
the deployment managed identity. Its structured output schema belongs to the
immutable agent definition: Foundry rejected a per-request `text` override.
The deployment-script service was rejected by the tenant's shared-key-disabled
storage policy. No exemption or shared-key enablement is introduced: the
reconciler instead runs in a digest-pinned, keyless, outbound-only ACI group,
using the deployment identity. It exits after reconciliation/smoke checks,
with a 15-minute process deadline and no restart. ARM provisioning success is
not agent success: require container exit code zero and its version/fixture
receipt before selecting that immutable version for the app. Stopped reconciler
metadata remains in the managed platform group for readback/recreation.

`monitoringRuntime` is an explicit evidence-rollout parameter. It pins the
published configuration version, immutable agent version and provisioned
endpoints/sender. Its `enabled` switch defaults off. Enabled runtime requires
an always-on minimum replica; scale-to-zero is not represented as a reliable
scheduler. Daily assessment attempts, including retries/unknown outcomes, are
durably limited to 128 per utility/UTC day. Requests are at most 32 KB with
1,200 output tokens; capacity/model failures never substitute a healthy result.
The confirmed budget is $1,500 **Monthly**, still an alert rather than a hard
spending cap. Deployment smoke calls are separate, bounded deployment costs.

The only approved initial email recipient is `srvenkat@microsoft.com`, not the
WaterGuard tenant's reviewer login. An active policy with other recipients is
blocked rather than silently rerouted. Messages state preliminary concern,
severity, case ID, cited observations and pending further assessment.
HTTP 202 and a successful service send operation mean **submitted**, not
recipient-delivered or acknowledged. Unknown sends are held, not automatically
resent. Submitted operations receive at most three status checks, one per
worker tick. Asynchronous failures/unknown outcomes are held; service completion
still does not establish recipient delivery.
At 21:36 UTC on December 8 the one approved, clearly labeled synthetic transport
message was submitted and its service operation reported `Succeeded`.
That check used the current scoped tenant CLI credential, **not the app managed
identity**; human receipt and runtime-identity transport remain unverified.
No live concern/case was created by the test.
This increment does not implement MON-07's Coach/continued assessment
or MON-08's human acknowledgement/resolution.

**Activation remains separate:** `utility-demo-001` needs a genuinely published
monitoring policy and independent context/mapping/procedure reviews. Utility-01
and utility-02 are not telemetry aliases. No approvals are manufactured, no
equipment is started, and native rule/security routing is not changed.
Retained workflow capacity limits stop visibly; no automatic deletion/retention
policy or backup/restore acceptance is implied. Destroying the managed data
group loses workflow state without an independently verified export/restore.
Custom RBAC definitions are subscription metadata, restricted to the platform
group; deleting groups alone does not establish their removal. Clean full
teardown/recreation acceptance, including recoverable services, remains open.

### Completed units of work - December 7-8

Green checkmarks identify completed units; unfinished parent tasks remain in progress above.

| Parent task | Completed unit | Status | Completion evidence |
|---|---|---|---|
| UTL-01 | Private, separately authorized utility drafts | ✅ **Completed** | Deployed Cosmos store; two utilities retain independent limits with the same asset ID |
| UTL-02 | Cloud draft save/reload, current-draft audit and stale-save protection | ✅ **Completed** | Signed-in save/reload verified; stale writes rejected rather than overwriting newer settings |
| UTL-03 | Non-developer equipment, measurement/limit, connection and preference forms | ✅ **Completed** | Guided UI deployed; signed-in editing verified; user confirmed saving worked |
| UTL-02 / UTL-03 | Visible save-error explanations and version-conflict recovery guidance | ✅ **Completed** | Deployed revision `ca-swutgt-evidence--0000008`; user confirmed recovery worked on December 7 |
| UTL-02 / UTL-03 | Cloud review/publish/history implementation and scoped reviewer deployment | ✅ **Completed** | Revision `ca-swutgt-evidence--0000009`; exact-source build, signed API/UI regressions, private source/mode and reviewer-role readbacks passed. First human review/publication remains pending |
| MON-01 | Version 1 utility configuration validation | ✅ **Completed** | Focused schema/API tests cover utility scope, supported units, limits and bounded settings |
| MON-01 | Typed monitoring input/result and evidence-gap contracts | ✅ **Completed** | `monitoring_contract.py`; focused cases cover published-policy binding, units, source citations, two-utility isolation and explicit missing/stale/uncertain outcomes |
| MON-02 | Read-only context/data/procedure integration and opt-in API implementation | ✅ **Completed** | Source adapters and signed-token/API integration checked with bounded fixtures; no Azure enablement, source-review approval or live acceptance claimed |
| MON-02 | Private cloud deployment of the read-only backend | ✅ **Completed** | Revision `ca-swutgt-evidence--0000010`; exact-source image build/publication, app-only IaC preview, ready-revision readback, private assets and anonymous/method denials verified. No new grants, source approvals or monitoring activation |

Completed units do not complete unfinished parent tasks. MON-01 is complete as a
source-level contract deliverable, not a running monitoring service.
First human cloud review/publication acceptance, live multi-utility evidence onboarding,
the one-minute Monitoring Agent and notification delivery remain outstanding.

All MON tasks must enforce the multi-utility requirements above. Runtime tasks
consume published configuration from UTL-02; drafts cannot affect evaluation,
retrieval or delivery. Test fixtures can support development before the UI exists.

MON-02, MON-03 and MON-05 can proceed independently after their stated
prerequisites. MON-06 and MON-07 are separate durable work paths: notification
is requested immediately after concern persistence, while assessment continues
without waiting for a delivery receipt. Live notification/model provisioning,
new spend and plant testing require their own approved prerequisites; creating
this backlog authorizes none of those operations.

### Development increment: utility configuration foundation

Implemented in source; the **cloud draft subset is deployed** as described
below. Cloud review/publishing is an explicit additional opt-in described after
the draft-unit deployment history.

- Separate opt-in administration app with utility selection and profile,
  monitoring policy, asset/limit, relationship, playbook-reference and notification
  editors. Equipment, measurement limits and connections use named form fields
  and dropdowns, not JSON editors. Stable equipment IDs and existing units are
  retained behind the form; new equipment receives an automatic ID.
- Strict schema version 1 for simulated utilities, supported measurement
  tags/units, bounded windows and explicit recipients. No inherited utility
  defaults, copied telemetry or implicit notification activation.
- Server-side per-actor/per-utility `view`, `edit`, `approve`, `publish` grants;
  configuration operations require delegated `Configuration.Manage` scope and
  `Configuration.Administrator` role. Existing Evidence.Reader grants do not
  authorize configuration changes. Assignments are server-managed, not editable
  through this UI yet.
- Durable **local development SQLite**, optimistic revision checks, different
  author/approver, immutable published development snapshots, audit history,
  export/import and restoration into a new draft requiring review.
- Utility switching clears prior data and invalidates late responses. Failed
  reads are errors, never new-utility success. Draft changes do not replace the
  published development configuration.

This configuration increment is **partial UTL-01/02/03**; MON-01's additional
contract deliverable is recorded below.
The existing evidence app, context readers and cloud queries remain scoped to
`utility-demo-001`; configuring a second utility does not onboard its live data.
Source ownership verification, membership administration UI, first approved cloud
configuration acceptance, scheduler/agent workers, notifications and model
selection are outstanding.
Playbook/context references are structurally checked, not independently verified
as approved documents. The standalone development server publishes
**local-development only**; cloud publishing requires its separate explicit
opt-in. All modes state runtime activation is not connected.

#### Development entry point

`target.utility_admin.create_admin_app` remains a separate factory; the cloud
slice below adds an explicit opt-in mount, not automatic enablement.
`python -m target.utility_admin_server --help` describes a
loopback-only HTTPS development listener. It uses existing `EVIDENCE_API_AUDIENCE`,
`EVIDENCE_SPA_CLIENT_ID`, `EVIDENCE_WORKSPACE_ID`, `EVIDENCE_PORTAL_ORIGIN`,
`EVIDENCE_READERS` and direct-TLS settings; the read-only reader map does not
confer configuration privileges. The reviewed private hostname/certificate must
resolve to the listener or a separately reviewed local proxy; no HTTP/auth bypass
is provided. The new delegated configuration scope/role and SPA redirect must be
explicitly provisioned/approved before actual browser sign-in can work.

Keep the database, TLS key and assignment file in ignored local storage with
appropriate OS access controls. Supply an explicit assignment JSON, for example
the following shape with real canonical Entra object IDs substituted:

```json
{
  "<editor-object-id>": {
    "utility-01": ["view", "edit"],
    "utility-02": ["view", "edit"]
  },
  "<different-approver-object-id>": {
    "utility-01": ["view", "approve", "publish"]
  }
}
```

```powershell
$env:PYTHONPATH = 'site'
.\.venv\Scripts\python.exe -m target.utility_admin_server `
  --database .local\utility-admin.sqlite `
  --assignments .local\utility-admin-assignments.json `
  --cert .local\admin-cert.pem --key .local\admin-key.pem
```

The listener is not started automatically. Local development persistence is not
a production backup/restore or retention guarantee. Focused signed-token/API,
transaction/concurrency and browser-script tests exercise this increment without
Azure access or real notification/model calls.

### Deployable unit: private, inactive configuration drafts

**Draft-only deployment history: December 7, revision 0000008.** This unit lets an explicitly
assigned administrator create/save/reload independent simulated-utility drafts
through the existing private portal. It does not implement the Monitoring Agent.

Open [Utility configuration](https://ca-swutgt-evidence.orangewave-0309e8b9.westus3.azurecontainerapps.io/administration/)
over the existing VPN. The deployed application revision is
`ca-swutgt-evidence--0000008`, from source
`1ee3fe37503ac1bac7de83cc4de7f23adb89b698`;
[build and runtime validation](https://github.com/srvenkatms/smwtarget/actions/runs/47945259246)
passed. The POC priority is functional configuration management, not completion
of the production-hardening backlog.

- `EVIDENCE_CONFIGURATION_EDITORS` explicitly opts the evidence app into an
  `/administration/` mount. Its JSON has the assignment shape above, but this
  cloud slice accepts **only `["view", "edit"]` per utility**. Absent configuration
  leaves the original portal unchanged; expanded/invalid grants fail startup.
- `infra/utility-configuration.bicep` declares a separate
  `target/utility-configuration` container partitioned by `/utilityId`, plus a
  managed-identity role/assignment scoped to that container. There are no
  context/cases write grants, query/delete grants, public endpoints or account-key
  fallback. The adapter requires private TLS before acquiring/sending a token.
- `infra/evidence-permissions.bicep` adds opt-in `Configuration.Manage` and
  `Configuration.Administrator`, an explicit administrator assignment and the
  `/administration/` SPA redirect on the **existing WaterGuard apps**. It preserves
  the evidence scope/role when enabled. Configuration tokens do not authorize
  evidence queries, and Evidence.Reader tokens do not authorize draft writes.
- `infra/evidence-rollout.bicep` accepts explicit `configurationEditors` for the
  mounted app. Preserve that input and `enableConfigurationDrafts=true` in
  subsequent approved deployments: their backward-compatible defaults are off,
  not automatic adoption of the new feature. App identity, networking, probes,
  scaling and existing reader assignments must be independently compared before
  rollout and read back afterward.
- Cosmos saves use point create or conditional replacement with the exact server
  ETag, plus expected revision checks. Conflict/outage/uncertain write outcomes
  remain visible; no automatic retry or empty-success fallback. Each document
  contains the current draft and latest 100 action records, **not immutable
  configuration history or a complete external audit trail**.
- Cloud monitoring must stay disabled. Approve, publish and version-restore
  operations are unavailable; models, schedules, native rules, recipients and
  equipment remain untouched. Export/import edits drafts only. The existing
  evidence API still admits only `utility-demo-001`; extra draft IDs do not
  onboard sources or grant access to other utilities' telemetry.

**Deployment prerequisite resolved:** the owner signed the CLI into the existing
WaterGuard app-owner account. Its owned-application permissions were sufficient for
the scoped deployment; no tenant-wide role was granted. Storage, identity and
the existing private app were updated through IaC. App identity, ingress,
scaling, resources, probes and original evidence bindings were preserved.
Graph extension resources do not support ARM what-if; their actual additions
were read back rather than represented as previewed changes.

**Live functionality verified:** the deployed app's managed identity created two
disabled example drafts, `utility-01` and `utility-02`, using the same `tank-01`
asset name with different minimum limits (10 and 20 percent). A fresh store
reloaded the saved values and rejected a stale revision. Those initial audit
entries identify the managed-identity validation writer, not a human author.
The signed-in browser then edited and saved `utility-01` as
`POC Water Utility 01 - UI verified` at revision 3; reload retained the change
and its audit entry identified the authenticated administrator. Anonymous and
invalid-token configuration requests returned HTTP 401. Monitoring stayed
disabled and publication controls unavailable. These are agent-executed live
checks, not a claim that the owner has completed their own acceptance.

**Non-developer settings screen:** the form is organized into utility details,
equipment and normal limits, equipment connections, monitoring preferences and
notification preferences. Equipment types, measurements, units and connection
types are guided choices. Normal ranges are validated before saving. Existing
equipment IDs, context/procedure editions and nonstandard saved intervals are
preserved. Removing connected equipment requires removing its connections first.
Optional procedure references and settings-file backup/restore are collapsed.
The inactive cloud page hides the unavailable review/publish controls and shows
plain-language save status and a readable recent-changes list. Switching utilities
or reloading warns before discarding unsaved edits.
Save failures and unfinished-form errors include their reason beside **Save changes**,
not only above the long form. A version conflict explains that newer settings
already exist and asks the operator to copy edits before reloading; the page does
not automatically reload, retry or overwrite a newer draft.

The initial guided screen was deployed as an image-only update; existing access grants,
identity, ingress, resources, probes and scaling were preserved. In the signed-in
live browser, changing the example tank's name to `Water tank` saved revision 4,
survived reload and retained its 10–95 percent limits. Switching to `utility-02`
showed its independent 20–95 percent limits; switching back retained revision 4.
There were no visible JSON editors, publishing controls stayed hidden, and the
monitoring switch stayed disabled and unchecked. No equipment, notification,
identity or storage activation was part of this UI update.

The subsequent save-feedback update was also image-only. Existing private app
logs recorded a configuration revision conflict at 23:15:01 UTC on December 7,
matching the reported failed save. The newer draft was not overwritten. Focused
tests cover visible conflict/storage/validation errors and preservation of edits;
the live private page serves the exact tested script. Investigating and deploying
this feedback update did not write utility drafts or reload the user's open page.
For an already-stale page, copy unsaved edits before reloading saved settings,
then review the current values, reapply the intended edits and save.

**Try it:** select `utility-01` or `utility-02`, change the utility name or a setting,
choose **Save changes**, then **Reload saved settings**. Use **Add equipment**
and **Add measurement** to set up a tank and its normal water-level range without
writing code. Switch utilities
to see separate values. `utility-demo-001` remains the existing evidence identity;
its configuration draft was not registered or substituted by these checks.
Saving settings does not start the one-minute Monitoring Agent flow or send email.

Drafts should survive an app restart because Cosmos, not the container filesystem,
is the intended store. This is not a destruction/backup guarantee: destroying the
managed data resources destroys these drafts unless a separately verified export
and restore procedure is used.

### Deployable unit: review and publish settings

**Deployed December 7, revision `ca-swutgt-evidence--0000009`.** Source
`d1c77f4932f18a7e47d90289d2c0bd67b58d8878` passed the
[exact-source validation and runtime build](https://github.com/srvenkatms/smwtarget/actions/runs/47961968368).
The private settings screen adds
**Review & publish**, an explicit review-confirmation checkbox, publication
status and read-only published-version history. Existing unsaved-edit warnings
and visible save/conflict feedback remain in place.

1. The editor saves the draft.
2. A different assigned reviewer signs in, reviews the saved settings, confirms
   the review and chooses **Approve saved settings**.
3. The publisher reloads saved settings and chooses **Publish approved settings**.
   Later draft edits do not change the published version.

The owner designated the existing enabled tenant account
`srvenkat@MngEnvMCAP933483.onmicrosoft.com` as the reviewer for `utility-01`,
after confirming that `srvenkat@microsoft.com` is not registered in this tenant.
The deployed reviewer permissions are only `view/approve` for that utility;
the existing admin has `view/edit/publish` for `utility-01`. Other utility grants
remain unchanged and draft-only. No tenant-wide role, evidence
reader grant, invitation or new user is required. Configuration-only users also
need sign-in assignment on the existing SPA; that assignment does not confer
evidence API access.

**First user review is pending.** The new private page and deployed source/mode
were verified, and anonymous configuration/history/publication requests were
denied. The API and SPA assignment readbacks show exactly the additional reviewer
assignments; existing app definitions, consent, evidence access, identity,
networking, probes, resources and scaling were preserved. Focused signed-token/API
and browser-script tests exercise approval, publication, concurrency and restore.
No live approval/publication or settings write was performed by this rollout.
The shared browser requires a fresh authorized sign-in; available Windows account
tiles are not proof of membership in the WaterGuard tenant.

Copy any unsaved edits before a **full browser refresh** to load the new page;
the old page's **Reload saved settings** button does not update its JavaScript.
When the Microsoft account picker appears, choose **Use another account** for
the exact designated tenant login rather than an unrelated connected account.
Use the reviewer login for step 2 above, then
`admin@MngEnvMCAP933483.onmicrosoft.com` for step 3. No password should be put in
chat, source or configuration.

Deployment must explicitly set `enableConfigurationPublishing=true` on
`infra/evidence-rollout.bicep`, which binds
`EVIDENCE_CONFIGURATION_PUBLISHING=true`, and preserve explicit
`configurationEditors`. Without this opt-in, cloud operation remains draft-only
and only exact `view/edit` grants are admitted. Enabled mode supports separate
per-utility `view/edit/approve/publish` permissions, enforced by the API in
addition to the existing delegated scope/application role.

The existing private Cosmos container retains each utility's draft, independent
approval and immutable published snapshots in **one partition-scoped document**.
Approval binds the exact revision and configuration hash. A conditional ETag
replacement atomically records each action and publication; no cross-document
partial publication is possible. Reads do not migrate legacy drafts; the first
successful write upgrades that utility's envelope from schema 1 to schema 2.
Editing or restoring invalidates approval. Restoring a historical version creates
a new draft requiring review/publication; it does not silently roll back the
published pointer.

This POC retains up to **16 published versions per utility**, with a
**1,200,000-byte document/response bound** and the existing 60,000-byte
configuration bound. Capacity failures are explicit; published versions are
never silently removed. The latest 100 action records are a bounded application
audit, not a complete external audit trail. Application code enforces immutable
versions; this is not WORM storage against a privileged Cosmos writer.
After a schema-2 write, do not disable publication or roll back to draft-only
code: that code intentionally fails closed rather than discarding history.
Use publication-capable code or a separately reviewed migration. Resource
destruction still destroys data unless separately exported/restored.

**Publishing does not activate monitoring, send notifications, approve referenced
external documents or operate equipment.** Monitoring remains disabled.
Context/playbook references still receive structural validation only; source
ownership, membership administration and runtime consumers remain separate work.
No live approval of operating limits has been manufactured for testing.

### MON-01: monitoring check contracts - December 8

**Completed in source, not a live-data reader or Monitoring Agent.**
`site/target/monitoring_contract.py` defines typed evaluation input, source/context
references, observations, evidence gaps and candidate results. It reuses the
existing version-1 utility policy validator rather than creating another set of
limit/unit, maintenance, notification or equipment settings.

In plain language, this defines **what a monitoring check receives and what it
may return**. MON-02 will fetch the actual cloud readings and context; MON-04
will perform the assessment. Nothing in this increment queries Azure, connects
to a PLC, selects a model, starts a schedule, sends mail or changes the live UI.
No application rollout, storage migration or new cloud resource is required.

| Contract | Required content / enforced boundary |
|---|---|
| Published policy binding | Exact assigned utility, published configuration version and SHA-256 of the entire selected snapshot; later draft changes cannot silently change a check's policy |
| Evaluation identity/window | Canonical evaluation ID, UTC evaluation time and exact configured trend window; no future or out-of-window observations |
| Context reference | Exact configured context edition plus `reviewed`, `missing`, `stale` or `unreviewed`; a content hash is required except when missing |
| Readings | At most 512 observations and 512,000 compact JSON bytes; unique IDs, configured asset/tag, supported units, finite value, explicit quality, observation/ingestion times and configured-workspace process-record reference |
| Data quality | Query completeness is explicit. Good readings must match the supported physical range/discrete state. Bad finite readings may be retained as evidence, never presented as good data |
| Tools | Only the future scoped `utility-iq.read-context` contract name; this is not a registered tool, authorization grant or network implementation |
| Candidate result | Exact evaluation/policy identity, bounded summary, supported outcome/severity, admitted observation IDs and the unchanged derived gap list; no notification/equipment-action fields |

MON-02 adds `knowledgeStatus` to the input when procedures are assigned:
`complete`, `partial` or `unavailable`. Missing coverage is rejected when the
policy has procedure references. Policies without procedures may omit this
field or use `not-required`. Partial/unavailable knowledge adds an explicit
gap and cannot yield `no-concern`.

Supported outcomes:

- **`no-concern`**: no derived context/source/reading gaps, severity `none`, and
  fresh good citations covering every configured measurement. This is a bounded
  candidate conclusion about this check, not a certificate that the plant is safe.
- **`potential-concern`**: preliminary severity `low`, `medium`, `high` or
  `critical`, supported by admitted observations or explicit gaps. A missing-data
  concern may have no readings; gaps must remain visible.
- **`insufficient-evidence`**: no operational conclusion, severity `none`.
  This also permits an unavailable/inconclusive evaluator without fabricating a
  concern or claiming healthy equipment.

Coverage gaps are derived, not trusted from a model: missing/stale/unreviewed
context; partial/unavailable query; no configured measurements; and each
measurement's missing, stale, uncertain or bad latest reading. Contradictory
equal-time readings are uncertain regardless of list order. A newer bad reading
cannot be hidden by an older good sample. Freshness uses observation time, not
ingestion time; the exact configured age boundary remains fresh.
Maintenance/handover text is context only and does not suppress these gaps.

**Trust boundary for MON-02:** `validate_input` receives the trusted published
snapshot, selected version and authorized workspace separately from the packet.
The adapter must establish those through authenticated reads and reviewed
source/context mappings. Incoming `reviewed`/`complete` strings, a hash or a
record ID alone do not prove publication, review authority, query completeness
or source ownership. The existing Utility IQ candidate mapping/approval flags
must not be relabeled as reviewed to satisfy this contract. The validator checks
shape, binding and consistency, not a model's factual reasoning. All summaries,
notes and retrieved documents remain data, never tool or notification authority.

**Runtime prerequisites still pending, not invented by MON-01:**

- Human approval/publication of the intended utility settings and limits, plus
  reviewed telemetry-to-asset/context/procedure mappings. Draft/example settings
  are not operating authority.
- Approved operator recipients and delivery channel/adapter. The policy currently
  models email preferences only; saved addresses do not prove recipient approval,
  delivery or a working notification channel.
- Model/provider/deployment, prompts, hosting/runtime and budget/concurrency
  choices; authenticated scheduler/worker access and activation approval.
  Severity labels here do not establish approved severity-routing thresholds.

Focused tests include two utilities with the same `tank-01` but different limits,
foreign scope/version/workspace and unit rejection, malformed times/values,
duplicate citations, stale/missing/partial/bad data, equal-time ambiguity,
authority expansion and all three result shapes. Live flow/latency acceptance
belongs to MON-10. The full POC completion count is unchanged.

### MON-02: Utility IQ monitoring-context reader - December 8

**Read-only backend deployed December 8; full joined-data acceptance is pending.**
The integration reads existing cloud stores and produces MON-01 input; it does
not perform an assessment or start the Monitoring Agent. The backlog row remains
**In progress** until real source/review prerequisites and live acceptance are met.

`MonitoringContext` in `site/target/monitoring_context.py` joins:

1. **Published settings:** one private Cosmos point read for the exact requested
   utility/configuration version, retaining independent author/approver metadata
   and the snapshot hash. It never substitutes a draft, latest version or example.
2. **Equipment context:** the selected Cosmos context edition, validated against
   a separately configured utility/edition/hash/reviewer/reference pin. Stored
   `status: approved` text alone is not authority. Hash/reviewer/reference changes
   fail closed. There is no cross-version cache or automatic "active version"
   claim.
3. **Readings/history:** a private Monitor query for the policy's exact absolute
   UTC trend window and initial utility. Observation and ingestion times cannot
   exceed that evaluation boundary. Normalized source citations, units, sample
   quality and timestamps are preserved. No telemetry is copied to Cosmos.
4. **Procedures:** when assigned, the private Blob adapter reads only the approved
   utility/document/edition, exact Azure Blob version and independently pinned
   content hash. It never follows document links, runs document instructions,
   substitutes another edition or treats extraction candidates as approved.

The read-only API is:

```text
GET /api/utilities/utility-demo-001/iq/monitoring-context?configurationVersion=<published-number>
```

It requires the existing **Evidence.Read / Evidence.Reader** authorization and
server-side evidence assignment, not a configuration-editor token. No permission
is added to the example utilities or the reviewer account. The existing private
cloud Monitor adapter still rejects every utility except `utility-demo-001`.
Two-utility isolation is exercised using separate test sources, not by relabeling
the initial utility's live telemetry.

The output contains the published snapshot, MON-01 evaluation input, context
review state, bounded history/citations, mapping gaps, procedure references/text,
source errors and truncation metadata. `ready` means the joined input passed
coverage checks; it is **not** an equipment-health verdict or activation state.
`partial` retains explicit missing/stale/uncertain/unreviewed coverage. A disabled
reader returns HTTP 503; an unpublished requested version returns HTTP 409.
Authentication/scope failures remain HTTP 401/403. No sample-success fallback is
used. Source outages are logged and represented in the partial response.

**Important mapping boundary:** without an independent matching context-review
pin, matching readings are labeled `candidateReadings` / `review-required` and
are excluded from trusted evaluation observations. Reviewed mappings also
require matching configured equipment types/units; observations before the
context's effective date are excluded with explicit partial coverage.
Missing required measurements remain gaps rather than inheriting another
equipment item's readings.

Queries scan at most one ingestion day and return at most 250 process events.
Reaching the event cap is conservatively marked partial. At most 512 mapped
observations and 512 candidate readings are returned; any history reduction is
explicit. The joined response is bounded to 1,000,000 compact JSON bytes and
oversize results fail rather than silently dropping procedure/evidence content.
This returns ordered samples for later trend evaluation, not interpolation,
complete historical coverage or guaranteed one-minute freshness.

#### Reproducible opt-in configuration and pending live prerequisites

`infra/evidence-rollout.bicep` / `infra/evidence-app.bicep` add:

- `enableMonitoringContext=false` by default. Enabling binds
  `EVIDENCE_MONITORING_CONTEXT_ENABLED=true` and requires publication support and
  configuration storage scope for the initial evidence utility.
- Optional `monitoringContextReviews`, binding
  `EVIDENCE_MONITORING_CONTEXT_REVIEWS`: utility -> context edition ->
  `{contentSha256, reviewer, approvalReference}`. These are independently
  approved deployment inputs, not values submitted by an API caller or inferred
  from a document. Empty pins leave context unreviewed.
- Optional `monitoringKnowledge`, binding `EVIDENCE_MONITORING_KNOWLEDGE`:
  `{endpoint, grants}`. Grants are keyed by utility with entries containing
  `documentId`, `version`, `blobVersion`, `contentSha256`, `reviewer` and
  `approvalReference`. No account keys, SAS tokens or credentials belong here.

Approved procedure artifacts have exact JSON fields `schemaVersion: "1"`,
`utilityId`, `documentId`, `version` and bounded `content` (up to 8,000 characters).
The adapter admits only an owned WaterGuard private Blob endpoint and reads
`approved-knowledge/<utility>/<documentId>/<version>.json?versionid=<exact-version>`.
The separately approved hash binds the original artifact bytes. Retrieval is
at most 64,000 bytes and uses managed identity after private DNS/TLS admission.
Publishing/reviewing these artifacts is a prerequisite, not performed by this
reader. This is exact-reference retrieval, not Search indexing/querying.

`infra/monitoring-knowledge-read.bicep` is a separately guarded, packaged
deployment entry point for **Storage Blob Data Reader** on the existing
`approved-knowledge` container only. It defaults to no approval, targets the
allowed tenant/subscription/data group, and creates no account-level role,
write/delete permission, endpoint or paid service. The container role is broader
than a single blob: application-level utility/version pins still constrain
reads. Do not apply it without the scoped read-role approval.

**Still required before live acceptance:** select/publish actual settings for
the evidence utility; independently review its context/equipment mappings and
procedure versions; approve/provision the optional scoped procedure read role
if needed; deploy the genuinely reviewed source pins when available; and
verify returned real source citations and missing/outage cases. The example
`utility-01` / `utility-02` settings do not satisfy these requirements. No human
approval or publication has been manufactured, and neither the source increment
nor the deployment below rechecked or changed saved live settings. No new grants,
procedure uploads, plant startup or monitoring activation was executed.

Focused source/join/API cases cover exact version reads, unchanged publication
after draft edits, matching asset names across two fixture utilities, context-pin
changes, source outages/foreign citations, freshness, equal-time ambiguity,
observation caps, procedure version/hash failures and configuration-vs-evidence
authorization. MON-03 scheduling and MON-04 evaluation remain separate tasks.
Final offline verification passed 348 related tests and compiled both the
evidence rollout and scoped knowledge-read Bicep entry points.

#### Private backend rollout - December 8

The user-requested deployment updated only the existing
`ca-swutgt-evidence` app to ready revision **`ca-swutgt-evidence--0000010`**.
The read-only context reader is enabled; this does not enable scheduled
monitoring, assessments, notifications or equipment operations.

- Image source: `652af25b1001c8b42f19fe7ae79fcb00a9efdc7b`.
- Exact-source validation/image export:
  [run 48138550401](https://github.com/srvenkatms/smwtarget/actions/runs/48138550401),
  all jobs succeeded.
- Private image digest:
  `sha256:54e6c5ee3bc9c781824600f5ee62f528801af6892e9a91e915633de7b1a141aa`.
- Declarative `evidence-rollout.bicep` preview admitted one existing app
  modification: the tested image and `enableMonitoringContext=true`. Existing
  publication support, utility assignments, identity, ingress, probes, resource
  limits and scaling were preserved by readback.
- Context-review and knowledge pins remain unconfigured. No source approval,
  configuration publication, role assignment, new service or paid security
  enablement was performed by this rollout.
- Private DNS/HTTPS, exact committed UI assets and existing configuration mode
  were verified. Anonymous context/configuration/history/publication requests
  remain denied; a context-reader mutation request returns HTTP 405.

**Deployment is not full MON-02 acceptance:** a signed read joining a genuinely
published evidence-utility configuration and reviewed sources remains
unverified. Unpublished selections must return HTTP 409, and missing/unreviewed
sources must remain explicit rather than becoming healthy-state claims.
The existing settings UI is unchanged; MON-03 scheduling and MON-04 evaluation
are not included. Monitoring remains **off**.

## Timing, quality and acceptance

- Current rules evaluate every five minutes; collection, ingestion, dispatch
  and model delays add latency. This is near-real-time, not seconds-level
  protection or a guaranteed response time.
- Version each rule's scope, threshold/units, severity, persistence, lookback,
  maintenance handling, playbook and escalation policy. Review utility/current
  generation scoping before extending the existing process/health queries.
- Address late arrivals and split bursts with reviewed overlap/deduplication;
  existing five-minute security windows can miss them. Preserve observation
  time separately from ingestion/replay time; stale replay is not current state.
- Missing/stale evidence means unknown visibility, not a healthy plant.
  Planned VM/firewall pauses need explicit maintenance handling; historical
  Azure records remain subject to retention and are not live telemetry.
- Verify true/false cases, duplicate/replayed events, recovery, actual alert
  creation, notification delivery/acknowledgement and dispatcher/model failures.
  Rule enablement alone is not end-to-end acceptance.
- No automatic PLC writes, equipment operation, host isolation or external
  reporting. Operator guidance is advisory and must cite approved procedures;
  critical notifications continue when AI/context retrieval fails.

Sources: [process/health IaC](infra/data.bicep),
[security rules](infra/security-detections.bicep),
[security evidence and limitations](docs/evidence-portal.md),
[agent dispatch design](docs/target-architecture.md#92-agentic-flow-triggers-dispatch-and-reaction).
