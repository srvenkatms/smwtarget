# Small Water Systems Cybersecurity Solution Accelerator - Summary

The accelerator helps small water utilities connect cybersecurity concerns to
plant context: **what happened, which equipment may be involved, and which
approved guidance people should review**. It combines operational readings,
operator activity and supported security evidence with reviewed equipment
knowledge and procedures. It supports cybersecurity investigation, not autonomous
plant control or general plant optimisation.

## How it works

1. **Collect and monitor.** A read-only collector/relay sends selected plant
   readings and HMI activity to Azure through controlled private connectivity,
   buffering records during outages. Supported host/network feeds add security
   evidence. Local PLC control and protection operate in real time independently
   of Azure; cloud monitoring is **near-real-time**, subject to collection,
   ingestion, detection schedules and processing delays, not a guaranteed
   instant response. Missing or stale evidence stays visible.
2. **Detect security concerns.** Microsoft Sentinel analyzes its connected
   security evidence and creates alerts/incidents when configured rules match.
   The accelerator's Monitoring role also assesses scoped plant and security
   evidence for potential concerns. Sentinel detections and deterministic
   health checks do not depend on an AI assessment completing.
3. **Investigate with context.** Utility IQ combines evidence for the authorized
   utility and time window with approved equipment mappings and procedures.
   Historical Plant Assessment examines observations before, during and after
   the concern. Operator Coach selects approved guidance, Response Coordinator
   drafts a case brief, and Exposure Assessor explains visibility gaps.
   Separately, Microsoft's **Perception Attack Investigation Agent** can
   investigate supported security incidents when authorized and enabled;
   reviewed findings can supplement the utility case.
4. **Create a case and notify.** For a validated new concern, application
   workflow creates or correlates a case, preserves evidence references and
   queues an initial notification to authorized responders while deeper
   investigation proceeds. It records processing progress, findings and
   uncertainties, then queues an assessment-ready notification for reviewers.
   An early alert is not a confirmed attack or approved operating instruction;
   an email submission is not proof of receipt.
5. **Approve and follow up.** Authorized people review the case, evidence and
   exact recommendation version in the portal. Approval releases that version
   to operators; rejection or requested changes hold it. The application records
   decisions, acknowledgements and outcomes. Agents cannot approve their own
   recommendations or command equipment; authorized local staff retain control.

## Onboarding water utilities to the accelerator

Authorized users use the **Setup UI** to describe the utility's equipment,
relationships, evidence sources and operating context. They enter assets such
as tanks, pumps, PLCs and HMIs; map source identifiers and measurement tags to
those assets; and record units, scales, operating limits and procedure references.
These reviewed entities, relationships and mappings form the utility's
**semantic model**: the meaning that lets Utility IQ connect a reading or
security event to the right equipment and approved guidance.

Users save a draft, review its mappings and supporting documents, and approve
and publish a version. Assessments use the selected published version, not
unreviewed edits. Setup also captures monitoring preferences and notification
recipients; publication alone does not provision infrastructure or activate workers.

The accelerator includes **Infrastructure as Code (IaC)** for repeatable
deployment and configuration. It supports a net-new Azure environment and
provides a foundation for onboarding into an existing architecture through
reviewed adaptation of networking, identities, evidence destinations and access
controls. Existing environments require compatibility and permission checks;
Setup is not an automatic infrastructure-import or provisioning tool.

Read the [Solution accelerator overview](https://github.com/srvenkatms/smwtarget/blob/srvenkatms-phase-1-iac/docs/solution-accelerator-overview.md).
