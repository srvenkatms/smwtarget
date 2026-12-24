# WaterGuard - Summary

*Cybersecurity investigation and response coordination for small water utilities.*

WaterGuard helps small water utilities connect cybersecurity concerns to
plant context: **what happened, which equipment may be involved, and which
approved guidance people should review**. It combines operational readings,
operator activity and supported security evidence with reviewed equipment
knowledge and procedures. It supports cybersecurity investigation, not autonomous
plant control or general plant optimisation.

## Onboarding water utilities to WaterGuard

WaterGuard includes **Infrastructure as Code (IaC)** for repeatable
deployment and configuration. It supports a net-new Azure environment and
provides a foundation for onboarding into an existing architecture through
reviewed adaptation of networking, identities, evidence destinations and access
controls. Existing environments require compatibility and permission checks;
Setup is not an automatic infrastructure-import or provisioning tool.

Authorized users use the **Setup UI** to describe the utility's equipment,
relationships, evidence sources and operating context. They enter assets such
as tanks, pumps, programmable logic controllers (**PLCs**, the plant controllers)
and human-machine interfaces (**HMIs**, the operator screens). They map source
identifiers and measurement tags to those assets, and record units, scales,
operating limits and procedure references.
These reviewed entities, relationships and mappings form the utility's
**semantic model**. **Utility IQ**, WaterGuard's evidence-and-context layer,
uses that meaning to connect a reading or security event to the right equipment
and approved guidance.

Users save a draft, review its mappings and supporting documents, and approve
and publish a version. Assessments use the selected published version, not
unreviewed edits. Setup also captures monitoring preferences and notification
recipients; publication alone does not provision infrastructure or activate workers.

## User interfaces: setup, monitoring and cases

WaterGuard's **web portal** gives authorized users three connected work
areas, with access scoped to their utility and role:

| Interface | What users see and do |
|---|---|
| **Setup and onboarding** | Register equipment and relationships, map evidence sources, review procedures, set monitoring preferences and notification recipients, and approve and publish the utility's semantic model. |
| **Monitoring dashboard** | View read-only plant observations, evidence timestamps, feed freshness and coverage, monitoring concerns and available security findings. Inspect the supporting evidence and move into the relevant investigation or case. |
| **Case and human-review workspace** | Bring together the concern, timeline, source evidence, agent findings, proposed guidance and notification status. Authorized reviewers approve or reject the exact recommendation version and record follow-up, acknowledgements and outcomes through the controlled case workflow. |

The user journey is **set up the utility -> monitor evidence and concerns ->
review a case -> approve guidance -> track follow-up**. The cloud dashboard is
not the local HMI: it does not operate pumps, change PLC settings or replace
real-time plant protection.

### Setup and onboarding

The screenshots below use the application's actual UI templates with
**synthetic documentation examples**, not live utility readings, saved cases or
completed agent runs. They illustrate the interfaces without exposing tenant
data; each image is labelled accordingly.

![Setup UI showing utility selection, equipment, measurement limits and navigation to plant context, monitoring, notifications and publication. Synthetic documentation example.](images/ui-setup-onboarding.png)

*Setup turns equipment details, relationships and reviewed source mappings into
the utility's versioned semantic model. Example limits are illustrative, not
operating guidance.*

### Monitoring dashboard

![Monitoring dashboard showing synthetic tank level, chlorine residual, pump and dosing observations, a read-only process diagram and evidence-feed freshness.](images/ui-monitoring-dashboard.png)

*The dashboard connects process observations with evidence freshness and
coverage. Its navigation also exposes monitoring signals, security activity,
IQ context and investigation views; it is not an equipment-control screen.*

### Case investigation and human review

![Case workspace showing synthetic investigation findings, evidence gaps, notification state, an exact-version review confirmation and approve, reject or request-changes controls.](images/ui-case-human-review.png)

*Reviewers inspect findings and gaps, check the exact saved version and record a
human decision. The illustrated findings-review screen does not issue equipment
commands or automatically resolve the case; notification delivery and approval
remain separate states.*

## How it works

1. **Collect and detect.** A read-only collector/relay sends selected plant
   readings and HMI activity to Azure over controlled private connectivity,
   buffering records during outages. Supported host/network feeds add security
   evidence. Microsoft Sentinel detects security concerns in its connected
   evidence and creates alerts/incidents when configured rules match.
   WaterGuard's Monitoring role also assesses scoped plant and security
   evidence. Local PLC control and protection operate in real time independently
   of Azure; cloud monitoring is **near-real-time**, subject to collection,
   ingestion, detection schedules and processing delays. Missing or stale
   evidence stays visible. Sentinel detections and deterministic health checks
   do not depend on AI completing.
2. **Open a case and send an early alert.** For a validated new concern, the
   application creates or correlates a WaterGuard case and queues an initial
   notification to authorized responders without waiting for deeper investigation
   or email delivery. The case brings together evidence, assessments, notifications
   and human decisions; it links to a Sentinel incident where applicable rather
   than replacing that source incident. An early alert is not a confirmed attack
   or approved operating instruction.
3. **Investigate and request review.** Utility IQ supplies evidence for the
   authorized utility and time window, plus approved equipment mappings and
   procedures. Historical Plant Assessment examines observations before, during
   and after the concern. Operator Coach selects approved guidance, Response
   Coordinator drafts a case brief, and Exposure Assessor explains visibility
   gaps. Separately, Microsoft's **Perception Attack Investigation Agent** can
   investigate supported security incidents when authorized and enabled;
   reviewed findings can supplement the case. The application validates and
   saves the assessment, then queues an **assessment-ready notification**
   to authorized reviewers.
4. **Approve before notifying operators.** Authorized people review the case,
   evidence and exact recommendation version in the portal. Approval releases
   that version and queues a notification to the designated operators.
   Rejection or requested changes hold the recommendation; unapproved guidance
   is not released. Agents cannot approve their own recommendations.
5. **Record follow-up and outcome updates.** The application records decisions,
   released versions, recipients, acknowledgements and outcomes, and queues
   authorized outcome updates under the utility's notification policy.
   Email submission or delivery is not proof of human acknowledgement or
   completed action. Authorized local staff retain equipment control.

## Notifications at each stage

| Stage | Recipient | Purpose |
|---|---|---|
| Initial concern | Authorized responders | Early warning while investigation proceeds |
| Assessment ready | Authorized reviewers | Review findings, evidence gaps and proposed guidance |
| Recommendation approved | Designated plant operators | Receive only the human-approved recommendation version |
| Follow-up and outcomes | Policy-authorized recipients | Receive recorded outcome updates; not an automatic claim of resolution |

The application manages notification queues, delivery records and duplicate
prevention; agents do not send messages themselves.

## Source model configuration

Monitoring uses **Microsoft-Decision-1.1** for typed preliminary decisions, with
application-owned evidence reads, citations and summaries. The five other
custom agents use **GPT-6.1 Sol** reasoning through version-pinned Foundry agents.
This describes source configuration; deployment readiness and the listed UI
use cases still need their own verification.

Sentinel incidents have two independent lanes: admitted incident evidence can
reach utility Monitoring, while the separately authorized Microsoft-managed
**Perception Attack Investigation Agent** investigates in Microsoft's security
platform. Its native findings remain in the Defender/Perception security portal;
automatic result retrieval into this app is not implied. Monitoring does not
wait for Perception.

For detailed information about the project, solution, architecture and other
artifacts, read the [WaterGuard overview](solution-accelerator-overview.md).
