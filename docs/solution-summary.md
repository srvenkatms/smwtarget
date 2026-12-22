# Small Water Systems Cybersecurity Solution Accelerator - Summary

The accelerator helps small water utilities connect cybersecurity concerns to
plant context: **what happened, which equipment may be involved, and which
approved guidance people should review**. It combines operational readings,
operator activity and supported security evidence with reviewed equipment
knowledge and procedures. It supports cybersecurity investigation, not autonomous
plant control or general plant optimisation.

## How it works

- **Collect:** a read-only site collector/relay forwards selected evidence to
  Azure over controlled private connectivity, with bounded local buffering.
- **Understand:** Utility IQ assembles source-referenced evidence and approved,
  versioned knowledge for an authorized utility and time window, exposing
  missing or stale information.
- **Assess:** five advisory roles cover Monitoring triage, Historical Plant
  Assessment, Operator Coach, Response Coordinator and Exposure Assessor.
  Application code controls tool access, validates results and manages cases
  and notifications. Microsoft-managed Perception is a separate, gated integration.
- **Review:** authorized people publish knowledge and approve recommendations
  before release to operators. Equipment actions remain with local staff;
  cloud agents have no equipment-command path.

Entra authorization, scoped identities and data access, network controls and
audit records protect the solution. Multi-utility isolation is a target design,
not a completed service capability. The documented model target is
Microsoft-Decision-1.1 for Monitoring and GPT-6 Luna for the other four roles;
that migration is deferred, and the deployed model remains GPT-4.1-mini.
The current site is Azure-emulated with actual OpenPLC; implementation and
individual checks do not establish complete production or end-to-end acceptance.

## Read the solution accelerator document

All links below point only to the solution accelerator overview in `smwtarget`:

| Topic | Link |
|---|---|
| Complete solution | [Solution accelerator overview](https://github.com/srvenkatms/smwtarget/blob/srvenkatms-phase-1-iac/docs/solution-accelerator-overview.md) |
| Architecture and evidence flow | [Solution architecture](https://github.com/srvenkatms/smwtarget/blob/srvenkatms-phase-1-iac/docs/solution-accelerator-overview.md#solution-architecture) |
| Knowledge and context | [Role of IQ](https://github.com/srvenkatms/smwtarget/blob/srvenkatms-phase-1-iac/docs/solution-accelerator-overview.md#role-of-iq-layer) |
| Advisory roles and model design | [Role of Agentic Layer](https://github.com/srvenkatms/smwtarget/blob/srvenkatms-phase-1-iac/docs/solution-accelerator-overview.md#role-of-agentic-layer) |
| Hosting and connectivity | [Physical architecture](https://github.com/srvenkatms/smwtarget/blob/srvenkatms-phase-1-iac/docs/solution-accelerator-overview.md#physical-architecture) |
| Access and isolation boundaries | [Data isolation](https://github.com/srvenkatms/smwtarget/blob/srvenkatms-phase-1-iac/docs/solution-accelerator-overview.md#data-isolation) |
