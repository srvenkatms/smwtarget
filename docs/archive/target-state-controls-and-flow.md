# WaterGuard - Target-state controls and flow

*Cybersecurity investigation and response coordination for small water utilities.*

This archived document describes the **intended design, not verified deployment status**.
Controls, integrations and workflow stages require their own configuration,
licensing, authorization and acceptance.

See the [WaterGuard overview](../solution-accelerator-overview.md#physical-architecture)
for the physical architecture diagram and broader solution design.

## Utility Center - Target State

The utility center uses controlled access, protected endpoints and separated
responsibilities to safeguard plant operations while sharing evidence with Azure.

| Control | Target state |
|---|---|
| **VPN access from outside** | Authorized staff connect through an encrypted VPN tunnel before accessing private applications or approved desktops. PLCs and HMIs are not directly exposed to the internet. The site-to-Azure tunnel carries approved evidence traffic separately from human remote access. |
| **Microsoft Entra ID** | Named accounts and role-based permissions determine which utilities, applications and administrative functions each person can access. |
| **MFA** | Require multifactor authentication for remote and privileged access through appropriate Entra policies and licensing. |
| **Firewall and network separation** | Separate control, supervisory, DMZ and management zones. Firewall policies, NSGs and routing permit only approved connections between them and Azure. |
| **Microsoft Defender** | Protect supported workstations and servers with appropriately licensed and onboarded Defender capabilities. Defender for Cloud provides Azure security findings; endpoint protection and coverage require separate verification. |
| **Separation of work and duties** | Keep business activity separate from plant operations. Distinguish operator, administrator, reviewer and publisher permissions. Cloud collection remains read-only; authorized local operators retain equipment control. |

## Accelerator Azure - Target State

The Azure accelerator connects utility onboarding, evidence collection, proactive
assessment, notifications and human-approved guidance. Each step maps to the
physical components in the overview diagram.

| Step | Physical components | Target-state responsibility |
|---|---|---|
| **1. Register and onboard the utility** | Setup UI in Container Apps; Entra ID; Cosmos DB and Blob | Register utility details, equipment, evidence sources, operating limits, procedures, reviewers and notification recipients. Review and publish the configuration. Network/resource provisioning remains a separate controlled IaC operation. |
| **2. Collect evidence and build context** | Site collector/relay through VPN; Log Analytics, Sentinel and supported Defender interfaces; Unified IQ API in Container Apps | Gather approved plant and security records. Combine them with published utility knowledge, preserving source references, timestamps and coverage gaps. |
| **3. Proactively monitor and assess** | Scheduled worker in Container Apps; Microsoft-Decision-1.1 and GPT-6 Luna in Foundry | Use deterministic checks and Microsoft-Decision-1.1 for Monitoring triage; use Luna Responses for Historical Plant Assessment, Operator Coach, Response Coordinator and Exposure Assessor. Investigate relevant history and draft recommendations grounded in approved procedures. Missing evidence must not mean normal operation; an anomaly does not prove an attack. |
| **4. Notify during the investigation** | Application workflow; Cosmos DB case/outbox records; email service | Send an initial concern notification to authorized responders, followed by an assessment-ready notification to reviewers. Keep preliminary alerts distinct from approved recommendations. |
| **5. Approve and share with operators** | Reviewer portal; Entra roles; case workflow and notification service | An authorized human approves, rejects or requests changes. Only approved recommendations are released to plant operators. Record the approved version, recipients, acknowledgements and subsequent outcome updates. |

**The key boundary:** early warnings can reach authorized responders immediately;
operational recommendations pass through human approval before release to
operators. Equipment actions remain with authorized local staff.

The [model design and availability checks](../solution-accelerator-overview.md#model-and-decision-design)
use `Microsoft-Decision-1.1 / 1` for Monitoring and `gpt-6-luna / 2026-09-22`
for the other four roles. The Microsoft decision API is not the OpenAI
Decisions API.
Model deployment and code/API migration remain separate, deferred work.
