# Target detections

Concise working design, seeded 7 December 2026. **Detection is broader than
Sentinel:** it covers cyber signals, plant/process conditions and loss of
visibility. Deterministic rules detect known conditions; Monitoring can also
identify contextual concerns, notify and continue investigating.
This document does not deploy rules, enable agents or change plant thresholds.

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

**Proposed integration, not deployed:**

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
incident and Target case identifiers; a proposed linkage is not synchronized
cross-service incident state.

The four custom Sentinel rules were enabled on 4 December. Perception,
security notification routing and the one-minute contextual Monitoring flow
are not implemented or verified end to end.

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

Utility IQ supplies reviewed asset meaning, relationships and limits, not the
wake-up signal. Log Analytics retains observations; Cosmos holds reviewed
context and case/workflow state. No copy of every log into Cosmos is required
before detection. Agents use scoped evidence/context tools, not PLC credentials.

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
