# Small Water Systems Cybersecurity Solution Accelerator

### Connect utility evidence to informed cybersecurity decisions

Bring operational telemetry, security evidence, asset knowledge, and approved
procedures into a unified investigation experience. Help water-system operators
and security teams understand a concern, assess its operational relevance, and
coordinate an evidence-grounded response while keeping equipment control local.

[Solution overview](#solution-overview) |
[Architecture](#solution-architecture) |
[Physical architecture](#physical-architecture) |
[Costs and utility isocostlation](#costs-and-utility-isolation) |
[Getting started](#getting-started) |
[Documentation](#supporting-documentation)

## Solution overview

Small water systems need practical cybersecurity support that reflects how
their plants operate. Access events, endpoint findings, process readings,
equipment inventories, and operating procedures often sit in separate systems.
Connecting them gives operators a more useful question than "Was there an
alert?": **"What does this concern mean for our utility, and what approved
guidance should we review?"**

The accelerator organizes that journey around four activities:

| Connect | Understand | Assess | Coordinate |
|---|---|---|---|
| Collect and retain source-attributed operational and security evidence | Relate observations to reviewed equipment, mappings, and procedures | Develop cited security and historical operational assessments | Present guidance, ownership, and follow-up for human review |

It serves plant operators, utility managers, security analysts, authorized
administrators, and deployment partners through a shared, utility-specific
evidence and knowledge model.

## Why this accelerator exists

Small water utilities provide an essential public service, but they may have
limited cybersecurity staff, older control equipment and systems that must
remain available around the clock. Remote access, shared accounts, weak
passwords and poorly separated networks can create opportunities for attackers.

Attackers may seek money through ransomware or extortion, steal information,
or disrupt an essential service for political reasons or publicity. Some attacks
are opportunistic: a utility can be affected because its equipment is accessible,
not because attackers specifically selected its community. An attack does not
have to begin with the plant controller. A compromised office computer, operator
workstation or remote-access account can create a route toward operational
systems when protections are weak. [CISA's water-sector alert](https://www.cisa.gov/news-events/alerts/2023/11/28/exploitation-unitronics-plcs-used-water-and-wastewater-systems)
and [WaterISAC's Aliquippa advisory](https://www.waterisac.org/tlpclear-water-utility-control-system-cyber-incident-advisory-icsscada-incident-municipal) explain why internet exposure,
passwords and controlled remote access matter.

The challenge is not simply detecting an unusual login. The utility needs to
understand **what happened, which equipment may be involved, whether plant
operations changed, and what approved response its staff should consider**.

### Real incidents from around the world

These are documented examples from water and wastewater organisations of
different sizes, not a list of attacks against small utilities alone. The
reported effects differ: a data breach, manual operation and physical disruption
must not be treated as the same outcome.

| Incident | What was reported | Why it matters here | Source |
|---|---|---|---|
| **Maroochy Shire, Australia - February-April 2000** | Unauthorised interference with a wastewater control system disrupted pumping operations and caused raw sewage to be released into the community. | Control-system access and operator visibility need protection; cyber incidents can have physical and environmental consequences. | [MITRE case summary](https://attack.mitre.org/campaigns/C0020/) |
| **Municipal Water Authority of Aliquippa, United States - November 2023** | A remote booster-station controller was compromised. The authority took the affected system offline and operated it manually. CISA reported no known risk to drinking water or water supply at the time. | Remove unnecessary internet exposure, protect remote access and retain a workable local operating and recovery path. Manual operation is not evidence that water was contaminated. | [WaterISAC incident advisory](https://www.waterisac.org/tlpclear-water-utility-control-system-cyber-incident-advisory-icsscada-incident-municipal); [CISA alert](https://www.cisa.gov/news-events/alerts/2023/11/28/exploitation-unitronics-plcs-used-water-and-wastewater-systems) |
| **Southern Water, United Kingdom - disclosed January 2024, updated February 2024** | The operator confirmed data theft from part of its IT environment, affecting customer and employee information. Its update stated that operations and services to customers had not been impacted. | Protecting customer and staff information is part of water-sector cybersecurity, even when treatment and supply continue operating. An IT breach must not automatically be described as a plant-control compromise. | [Southern Water customer update](https://www.southernwater.co.uk/latest-news/cyber-attack-update-for-customers/) |
| **Small water utility, Denmark - December 2024** | Denmark's Centre for Cyber Security reported that attackers manipulated water pressure, interrupting household supply; increased pressure also caused a pipe to burst. The assessment linked the incident to weak security at the plant. | Even a small utility can face operational disruption. Security records and plant-pressure history help establish what changed, while recovery still depends on protected local systems and staff. | [Official water-sector threat assessment, February 2025, p. 9](https://samsik.dk/wp-content/uploads/2026/01/20250204_-the-cyber-threat-against-the-danish-water-sector-february-2025-.pdf) |

These examples show why the solution must connect **cybersecurity evidence,
plant context and human response**, rather than assuming every alert is a
confirmed attack or every attack causes a water-supply failure.

### What the accelerator proposes

This accelerator combines stronger protection at the utility site with
cybersecurity monitoring and investigation in Azure. It brings security activity
together with plant readings, equipment knowledge and approved procedures so
that potential incidents can be flagged and investigated in the utility's
operating context.

Plant data supports the cybersecurity investigation; this is not a general
plant-optimisation or predictive-maintenance system. An unusual reading may
justify investigation, but it does not by itself prove a cyberattack.

### Utility-site readiness

The solution includes a site-side collector/relay and private connectivity to
Azure. These are part of the overall setup, not components the utility is
expected to have already. Cloud monitoring does not replace plant security.

#### Prerequisites and solution setup

- **Identify the data.** Agree which plant readings, operator actions and
  host/network logs will be collected. Confirm approved read-only access, asset
  mappings and timestamps, and record any missing sources.
- **Install the collector/relay.** Place it in a controlled edge or DMZ zone to
  collect and forward the agreed data, with bounded buffering during outages.
- **Establish a private tunnel to Azure.** Configure a site-to-site VPN,
  restricted routes and firewall rules, and private endpoints/DNS for the Azure
  ingestion services. Configure and verify both the site and Azure ends.
- **Keep access and operations safe.** Protect collector credentials and use
  least-privilege identities. Require MFA for human remote access. Collection
  must not send equipment commands; local plant control must work without Azure.

#### Recommended security improvements

Assess each site's risks and address the applicable gaps:

- **Separate the networks.** Keep office systems, remote-access services and
  plant-control systems in controlled network zones. Allow only the connections
  needed for approved operations.
- **Secure access.** Remove direct internet exposure from plant equipment and
  administration interfaces. Replace default/shared credentials with named
  accounts and least-privilege access. Use MFA-protected remote access; older
  equipment may need a secured access gateway rather than direct changes.
- **Protect workstations and controllers.** Use supported endpoint protection
  on compatible workstations, harden device configurations, and apply
  vendor-approved updates. Test changes with the operations team before
  introducing them into operational systems.
- **Make activity visible.** Record operator logins and actions, selected plant
  readings, remote-access activity, firewall events and supported security
  findings. Maintain consistent timestamps so records can be compared.
- **Prepare for recovery.** Keep protected backups of configurations and
  essential systems, test restoration, and establish incident-response and
  continuity procedures that staff can follow.

Plan and verify changes with plant operators to avoid disruption. Controls
required by applicable obligations or the site's risk assessment are mandatory.
The private tunnel protects the collection path; it does not secure every plant
device. These measures reduce cyberattack risk but cannot guarantee prevention.

### How plant evidence reaches Azure

A controlled **collector/relay in the site's edge or DMZ layer** gathers selected
plant readings, operator activity and host/network records through approved,
read-only interfaces. It forwards them to Azure over tightly controlled private
connectivity, with defined buffering limits, retention rules and access
permissions.

This collection path is not a cloud-control channel. Cloud agents must not send
commands to pumps, controllers or operator screens, and local control must not
depend on a cloud assessment being available.

Once the evidence reaches Azure, the layers described below combine it with
approved utility knowledge and security signals, flag potential incidents,
support deeper investigation and present findings for human review.

## Solution architecture

### Layered architecture

The diagram and table below show the solution's **logical layers**: what each
part does, what belongs together, and where responsibilities are kept separate.
Azure service names help explain how those responsibilities can be supported.
This is not a map of deployed resources, network connections or physical
locations. A logical layer does not have to be a separate application or Azure
deployment.

![Small Water Systems Cybersecurity Solution Accelerator architecture: Utility IQ groups evidence access, governed knowledge, scheduling and context assembly; advisory agents and application workflow/case management remain outside IQ; the utility workspace publishes approved setup knowledge back into IQ and supports human review.](images/solution-accelerator-architecture.png)

[Open full-size diagram](images/solution-accelerator-architecture.png) |
[Editable vector diagram](images/solution-accelerator-architecture.svg)

| Layer | Responsibility |
|---|---|
| Utility operations | **This is where the water plant runs and operators control the equipment.**<br>At the plant:<br>1. Sensors measure things such as tank level and pump status.<br>2. Controllers (PLCs) run the local equipment logic.<br>3. Operators use local screens (HMI) to view readings and make authorized changes.<br>4. Plant readings and recorded operator actions become evidence for later review.<br>**Equipment control stays at the plant, not with the cloud agents.** |
| Collection and connectivity | **The edge collector/relay and supporting log-collection services carry site evidence to the cloud without giving the cloud control of equipment.**<br>This layer:<br>1. Collects selected plant readings, equipment status, HMI login attempts, operator actions, host logs, remote-access records, and firewall events through approved collection paths.<br>2. Buffers records when needed before forwarding them.<br>3. Sends them through approved private connections.<br>4. Keeps cloud collection read-only; it does not send equipment commands back to the plant.<br>**Its job is to move records, not operate the plant.** |
| Evidence and governed knowledge (Azure data sources) | **Stores collected evidence and the reviewed utility knowledge used by IQ.**<br>1. **Log Analytics Workspace:** collected plant readings, equipment status, operator activity, host logs and network events.<br>2. **Azure Blob Storage:** evidence files, approved documents and procedures, published context snapshots and investigation artifacts.<br>3. **Azure Cosmos DB:** structured utility context, cases, workflow state and human-review records.<br>4. **Azure AI Search:** an index for finding approved source content.<br>Authorized staff use Setup to enter equipment details, relationships, source mappings, operating limits and procedure references, review supporting documents, and approve and publish versioned knowledge for IQ.<br>**Collected evidence, approved knowledge and case/assessment records remain distinct. Drafts are not approved knowledge, and each assessment references the published versions it used.** |
| Utility IQ - context and orchestration | **Supplies the agentic layer with approved utility knowledge and relevant evidence.** Builds a source-referenced context package for a **Utility ID + time window**, flags missing or stale information, and initiates the assessment.<br>**IQ prepares context; agents assess it; the application workflow manages cases and human review.** See IQ Knowledgebase below for the intended design and source coverage. |
| Advisory agents | **The five custom agents assess the information IQ supplies and help people understand what to review next.**<br>Each has a different job:<br>1. Monitoring assesses the supplied plant and security evidence for concerns.<br>2. Historical Plant Assessment looks at plant readings around an event.<br>3. Operator Coach identifies relevant approved procedures and guidance.<br>4. Response Coordinator helps summarize the case and suggest human follow-up.<br>5. Exposure Assessor highlights gaps in the supplied evidence and visibility.<br>**Perception Attack Investigation Agent (Microsoft-managed):** separately investigates security incidents using supported security evidence. Reviewed findings can supplement the utility assessment. It requires separate authorization; automatic invocation and result retrieval are not currently integrated with Target.<br>**The five custom agents run in Microsoft Foundry, outside IQ; the Perception investigation agent runs in Microsoft's security platform. Assessments retain evidence references. Agents do not control equipment or approve their own recommendations.** |
| Application workflow and case management | **This part manages the assessment process and keeps the investigation record up to date.**<br>It:<br>1. Checks each agent response and the evidence references it includes.<br>2. Connects related findings to cases without creating duplicates.<br>3. Tracks processing progress, execution limits and retries, and stores case and workflow records in Cosmos DB.<br>4. Handles notifications and records human reviews, decisions and outcomes.<br>**It sits outside IQ: IQ prepares the information, while this part manages the processing and case history.** |
| Utility workspace | **This is the application people use to set up the utility and work on investigations.**<br>Authorized users can:<br>1. Use Setup to enter plant details, map evidence sources and provide documents.<br>2. Review, approve and publish that knowledge back into IQ.<br>3. Open an investigation to see its timeline, evidence and suggested guidance.<br>4. Record decisions, assign follow-up and track outcomes.<br>**People remain responsible for approving knowledge and deciding what action to take.** |
| Accelerator security and operations | Protects and operates the accelerator across all layers through Entra ID sign-in and approved MFA policies, role-based and utility-scoped access, managed identities and protected secrets, controlled connectivity, audit trails, health monitoring and deployment controls. Bicep and versioned scripts support repeatable deployment and lifecycle management. **Tenant policies, licensing and recovery acceptance remain explicit prerequisites, not automatic guarantees.** |

## Role of IQ layer

IQ is the knowledge and context layer serving the agents. It assembles the
information needed for an assessment; agents interpret that information, while
the separate application workflow manages cases and human review.

### IQ Knowledgebase

IQ brings approved utility knowledge and relevant evidence together into a
**source-referenced context package** for the agentic layer. This describes the
intended architecture, not a claim that every source integration, retrieval path
or scheduled assessment is implemented or enabled.

#### Data sources

| Source | What IQ uses |
|---|---|
| **Log Analytics Workspace** | Plant readings, equipment status, operator activity, host logs and network events for the selected utility and time window. |
| **Azure Cosmos DB** | Published equipment details, relationships, source mappings and operating limits, plus relevant case history and human-review records. |
| **Azure Blob Storage** | Approved documents and procedures, published context snapshots and relevant evidence artifacts. |
| **Azure AI Search** | An index for locating approved source content; retrieved content retains its source and version references. |
| **Sentinel and supported Defender interfaces** | Relevant incidents, alerts and findings where access and integration are available. Native evidence can remain in those services. |

#### Building context for agents

IQ selects the authorized utility and investigation time window, retrieves
relevant records, and maps them to equipment and published utility knowledge.
It flags missing or stale information and supplies the agents with the evidence,
source references and knowledge versions used. Agents receive scoped context,
not unrestricted access to every utility's data.

The context scope is **Utility ID + start time + end time**, not a single
timestamp or a unique package identifier. An event timestamp can anchor the
window. Each package also has its own identifier, creation timestamp and
published knowledge-version references so assessments remain traceable.

#### Governed and runtime knowledge

The IQ Knowledgebase brings together two types of knowledge:

- **Governed knowledge** explains the plant: its equipment, relationships,
  operating limits and approved procedures. People check, approve and publish
  this information before it is used in assessments.
- **Runtime knowledge** records what happens while the solution works:
  which steps have run, what an investigation has found, and what people
  decided. It grows as workflows and cases progress.

| Knowledge type | In plain language | Who maintains it | Stored in |
|---|---|---|---|
| **Governed knowledge** | Approved equipment details, relationships, source mappings, units, operating limits and procedures. Each assessment uses the approved published versions, not drafts. | Authorized staff use Setup to check, review, approve and publish the information. | Cosmos DB for reviewed utility details; Blob for approved documents and procedures; Search for the approved-source index |
| **Runtime knowledge** | **Workflow records** track completed steps, waiting work, errors, retries and notifications. **Case records** hold the concern, evidence references, agent assessments, suggested guidance, owners, human decisions and outcomes. | The application workflow records processing progress and agent assessments; authorized people contribute reviews, decisions and follow-up. | Cosmos DB |

Workflow and case-management processes remain outside the IQ layer; they create
and update the runtime knowledge throughout an investigation, not just at the end.
An agent assessment or case outcome does not automatically become approved plant
knowledge. Any proposed change to governed knowledge must go through review,
approval and publication.

**Governed knowledge describes the plant. Runtime knowledge records the work
and what was learned during an investigation.** Raw plant and security records
stay in their source services; runtime records keep references to that evidence.

## Role of Agentic Layer

The agents help people understand the evidence, review relevant procedures and
decide what needs attention. They do not run the plant. **Monitoring flags a
potential incident; Historical Plant Assessment investigates it by requesting
more context from IQ.** The application carries out the handoff, executes
permitted tool calls, sends notifications, checks responses and saves results.
This section describes the agreed design; the implementation gaps are listed
below.

### Agentic layer architecture

![Agentic layer architecture: Monitoring triggers a historical-assessment handoff and an initial notification; Historical Plant Assessment requests more context through a controlled IQ reader tool; application code enforces access, delivers notifications and saves validated findings for human review.](images/agentic-layer-architecture.png)

[Open full-size agent diagram](images/agentic-layer-architecture.png) |
[Editable vector diagram](images/agentic-layer-architecture.svg)

The boxes show responsibilities. For a validated Monitoring concern, the
historical-assessment handoff and initial-notification queueing happen together;
the investigation does not wait for notification delivery. Other follow-up
stages depend on their required inputs and explicit enablement. Agents remain
outside IQ, and application code executes the handoffs and controlled tool calls.

### Each agent's job, inputs and results

| Agent and job | Inputs and permitted reads | What the agent returns | How the result is used |
|---|---|---|---|
| **Monitoring:** flag a potential incident from plant data, security data, or both | IQ supplies approved plant details, relationships and limits, plus the relevant plant readings and security records for the selected period. | A short assessment, severity and supporting evidence references: no concern, a potential concern, or insufficient evidence. | For a validated new concern, Monitoring triggers an initial potential-incident notification and a handoff to Historical Plant Assessment. The application records the concern, queues delivery and starts the handoff without waiting for the deeper assessment or notification delivery. |
| **Historical Plant Assessment:** investigate the concern and test the initial finding | Starts with Monitoring's finding, evidence references, utility, affected assets and time window. Calls a controlled, read-only IQ reader tool for plant readings before, during and after the event, operator activity, relevant security records, approved plant knowledge and relevant case history. Can request further context within configured limits. | Findings and evidence references that support, narrow or challenge the original concern, plus remaining gaps. Historical operational outcomes distinguish an observed anomaly, no impact observed in available records, and insufficient evidence. | The application checks and saves the findings and gaps in the case for guidance and human review. No observed plant impact does not clear a security concern, prove cyber causation or establish current plant condition or water safety. |
| **Operator Coach:** find the approved guidance that fits the case | An assessment, affected equipment and approved procedures. A limited failed-login review can use Monitoring's security triage without waiting for the historical plant assessment. | Selected procedure references, their exact versions and supporting evidence IDs, or a result saying none of the supplied procedures applies. | The application builds the review checklist and attaches the complete approved procedures, including warnings and prerequisites. The agent does not invent or rewrite operating steps. |
| **Response Coordinator:** prepare a useful case brief | The case's source information, available assessment and Coach references, evidence gaps, and the relevant human coordination state. | A cited summary and suggested human follow-up interval, or a request for more evidence. | The application saves the advisory brief. People still assign ownership, acknowledge findings and decide on follow-up; the agent does not schedule work, send messages or approve a response. |
| **Exposure Assessor:** explain gaps in the available historical records | Reviewed utility context, evidence references and application-checked coverage for process, audit, health, Windows, Linux, firewall and VPN records. | A plain-language explanation of visibility gaps, preserving the gap list and outcome already calculated by the application. | The application saves the bounded coverage assessment. This is not a vulnerability scan or proof that the plant is secure; complete records in one window do not prove complete auditing. |

### How the agents work together

Monitoring flags concerns; Historical Plant Assessment uses IQ context to investigate, while eligible advisory agents provide guidance, case summaries and visibility-gap assessments.
The application controls handoffs, validates results, queues initial alerts without waiting for investigation completion, and records findings for human review; Response Coordinator advises, but does not run the workflow.

### Who reads and who updates records

- **Reading source evidence:** Monitoring receives an IQ-prepared input.
  Historical Plant Assessment can request more evidence through its read-only
  IQ reader tool. Application code executes permitted Log Analytics and supported
  security-source reads; the agent has no unrestricted source credentials,
  free-form source access or permission to operate equipment.
- **Reading the IQ Knowledgebase:** the same controlled reader can return
  approved published plant knowledge and relevant runtime records for the
  investigation. Other advisory agents receive the selected inputs their stages
  need, not unrestricted database access or every case in the utility.
- **Updating runtime knowledge:** the application validates returned results,
  then writes assessments, case history, workflow progress and notification
  status to Cosmos DB. Agents return structured results; they do not write to
  Cosmos DB themselves. Human reviews and decisions are also saved by the
  application.
- **Sending the initial notification:** Monitoring's validated concern is the
  trigger, but the application owns notification records, delivery, retries and
  duplicate prevention. The message is an early warning, not a confirmed-incident
  verdict or proof of delivery.
- **Updating governed knowledge:** agent findings do not publish new plant facts,
  limits or procedures. Authorized staff must use Setup, review, approval and
  versioned publication for those changes.

### Assessment and knowledge-publication flow

The target-state flow connects utility onboarding, evidence collection, proactive
assessment, notifications and human-approved guidance. Setup and the application
workflow run in Container Apps; IQ prepares evidence and context, while Foundry
agents assess it. Knowledge publication and recommendation approval are separate
human decisions.

```mermaid
flowchart TB
    SETUP["Setup UI in Container Apps<br/>Register utility, equipment and sources<br/>Procedures, reviewers and recipients"]
    PUB["Human knowledge review and approval<br/>Publish a configuration version"]
    SITE["Registered utility<br/>Plant, HMI and selected host records"]
    EDGE["Site collector / relay<br/>Read-only collection over VPN"]
    L["Log Analytics<br/>Plant and activity history"]
    S["Sentinel + supported Defender findings<br/>Authorized security interfaces"]
    SETUP --> PUB
    SITE --> EDGE --> L

    subgraph IQ["Utility IQ"]
        G["Published utility knowledge<br/>Cosmos context + Blob documents / Search index"]
        W["Scheduled worker<br/>Separate polling interval and evidence window"]
        R["Scoped source readers<br/>Registered utility, assets and time window"]
        B["Build plant + security context<br/>Approved knowledge, citations and timestamps<br/>Explicit missing or stale evidence"]
        W --> R --> B
        G --> B
    end

    M["Foundry: Monitoring agent<br/>Assess supplied plant and security evidence"]
    V["Application validates decision and citations"]
    D{"Monitoring decision"}
    C["Application creates / correlates concern case<br/>Duplicate and execution safeguards"]
    N["Initial concern notification<br/>Responders via durable ACS email outbox"]
    STATUS["Record no concern or insufficient evidence<br/>Preserve coverage gaps"]
    F["Foundry: historical assessment + advisory agents<br/>Investigate and draft cited recommendations<br/>Additional evidence through IQ Read API"]
    A["Application validates and saves assessment<br/>Queue assessment-ready alert to reviewers"]
    REVIEW{"Human review in portal<br/>Approve this recommendation version?"}
    HOLD["Hold recommendation<br/>Record rejection or requested changes"]
    RELEASE["Application releases approved version only<br/>Notify operators via portal / ACS email"]
    OPS["Plant operators<br/>Receive approved recommendations<br/>Authorized equipment actions remain local"]
    OUTCOME["Record acknowledgements and outcomes<br/>Queue authorized outcome updates"]
    CS["Cosmos DB<br/>Cases, checkpoints, outboxes and audit"]

    PUB -->|"Approved published knowledge"| G
    L --> R
    S --> R
    B -->|"Scheduled assessment"| M
    M --> V --> D
    D -->|"Potential concern"| C
    D -->|"No concern / insufficient evidence"| STATUS
    C -.-> N
    C --> F --> A --> REVIEW
    REVIEW -->|"Approve"| RELEASE
    REVIEW -->|"Reject / request changes"| HOLD
    RELEASE --> OPS --> OUTCOME
    C -.-> CS
    STATUS --> CS
    A -.-> CS
    HOLD --> CS
    OUTCOME --> CS

    classDef advisory fill:#f3e8ff,stroke:#8b6bb1
    classDef human fill:#fff0d6,stroke:#c5a16b
    class M,F advisory
    class SETUP,PUB,REVIEW,OPS human
```

- **Publish plant knowledge.** Authorized staff use Setup to review, approve and
  publish the utility details and procedures that IQ can use.
- **Start a monitoring cycle.** The worker starts at the configured run interval.
  The interval says how often to run; the evidence window says which period of
  records to examine. Windows can overlap to catch records that arrive late.
- **Gather the information.** IQ combines approved utility knowledge with plant
  records from Log Analytics and supported security evidence from Sentinel and
  Defender. IQ gets these records for the agent; the model does not query the
  services itself.
- **Check for gaps and repeated records.** IQ flags missing or outdated information,
  removes duplicate source records and tracks what it has retrieved. Missing
  evidence does not mean that nothing happened.
- **Ask Monitoring to assess it.** The agent checks whether unusual plant activity
  has related security evidence, and whether security activity has related plant
  changes before, during or after it. Related timing and equipment do not prove
  that one event caused another. Follow-up periods that have not finished stay
  pending.
- **Check the response and update the case.** The separate application workflow
  checks the agent's response and evidence references, avoids duplicate cases,
  tracks processing progress and retries, and stores the case and workflow records.
- **Notify before and after assessment.** A validated concern queues an initial
  alert to authorized responders without waiting for deeper investigation or
  successful email delivery. Assessment-ready notifications go to authorized
  reviewers; preliminary alerts do not release unapproved operator guidance.
- **Approve before sharing recommendations.** An authorized human reviews the
  evidence and recommendation version in the portal. Rejection or requested
  changes hold that recommendation. Only an approved version is released to
  plant operators; agents cannot approve their own guidance.
- **Follow up and record outcomes.** The application records approvals, released
  versions, recipients, acknowledgements and subsequent outcome updates.
  Delivery attempts are not proof of receipt, and equipment actions remain local.
- **Include native investigation findings when available.** Sentinel runs its own
  detection rules independently. Perception needs separate authorization; its
  reviewed findings can help an assessment, but a monitoring cycle does not
  automatically start a Perception investigation.

These steps describe the logical design, not separate required deployments or
confirmation that every integration is currently enabled.

## Physical Architecture

The physical architecture shows resource boundaries, network connections and
application responsibilities. The utility zone is Azure-emulated: its four
service-role VMs represent the plant, HMI, operations desktop and a single
collector/relay. Warm shading distinguishes this utility zone from the blue
Azure application and managed-service areas.

![Physical architecture with official Azure icons: vertically stacked site VPN, site firewall and DMZ collector/relay above the plant, HMI and operations desktop; the operator's Setup UI connects through human VPN and HTTPS to Container Apps, with private endpoints, DNS, evidence and knowledge services, Foundry and email connections.](images/physical-architecture-azure.png)

[Open full-size diagram](images/physical-architecture-azure.png) |
[Editable vector diagram](images/physical-architecture-azure.svg)

The diagram uses [official Microsoft Azure architecture icons](https://learn.microsoft.com/en-us/azure/architecture/icons/).
For an animated walkthrough, open the
[data, decision and notification simulation](simulations/data-decision-simulation.html).

See [Target-state controls and flow](target-state-controls-and-flow.md) for the
detailed utility-site controls and Azure workflow responsibilities (intended
design, not verified deployment status).

## Costs and utility isolation

### How utility data is isolated

**Current implementation:** the evidence runtime is explicitly bound to
`utility-demo-001` and one workspace. It validates delegated Entra tokens
(issuer, tenant, audience, authorized client, role/scope and actor), checks
server-side utility assignments, rejects other-utility evidence routes,
filters Log Analytics records by utility and validates returned source scope.
Cosmos point reads pin the utility partition and published context version.
Workflow/configuration/procedure boundaries preserve utility identifiers,
source hashes and independent review authority. Negative unit tests exercise
foreign utility routes and partitions; these are not a live multi-tenant
penetration-test certification.

Private endpoints, private DNS/TLS and managed identities restrict access to
the core stores. **A private network is not cross-customer authorization.**
Cosmos `/utilityId` partitions, Blob path prefixes and Log Analytics `UtilityId`
columns organize data; none alone restricts an identity that has broader
account/container/workspace permissions. Resource-group separation also needs
correctly scoped RBAC and review of inherited roles. The current Foundry
endpoint is publicly addressable with Entra authorization and controlled
egress; the `GlobalStandard` model deployment must not be presented as
West-US-3-only inference or as a completely private-endpoint-only system.

For independently owned utilities, the recommended starting design is:
**share the software/control plane, but isolate each utility's data plane**.
Use separate workspace/Sentinel boundaries, utility-specific ingestion
identities and rules that bind source identity to utility attribution,
separately scoped Blob containers/accounts and Cosmos containers/accounts as
required, and per-utility execution/notification identities, queues, budgets,
recipients and approved knowledge. Do not let a caller choose another
utility merely by changing a request path, query parameter, partition or
collector-supplied label. Add server-enforced Search authorization before
sharing retrieval. Review administrators, exports, backups, logs, deletion,
data residency and provider retention as part of the same boundary.

Multiple configuration assignments in Setup are not evidence that these
multi-utility ingestion, runtime, data-plane and lifecycle controls have been
implemented. Live cross-utility negative tests and capacity/restore tests are
required before offering that service.

### Ballpark running costs

**USD planning reference, December 20, 2026; rounded estimates including
continuous polling, not an invoice or all-in quote. Security licensing and
consumption additions below were checked December 22, 2026.**

| Cost | Ballpark | Basis |
|---|---:|---|
| Single-utility cloud starting estimate | **About $730/month, before production additions below** | $464 base + $40 continuous workers + $60 network/storage allowance + $10 transaction/workflow allowance + $154 example usage; not a production-sized or all-in quote |
| Shared-service estimate within that baseline | **About $565/month total** | VPN, DNS, registry, Search, two continuously allocated containers and network/storage allowance; included in $730, not an additional charge |
| Multi-utility production | **Price after isolation and capacity sizing** | Shared software does not eliminate each utility's protected data stores, ingestion identities, connectivity, retention or operating costs; no validated per-utility production price yet |
| Per AI assessment request | **About $0.02 in model tokens, plus allocated infrastructure** | GPT-4.1-mini: 35,000 input + 2,000 output tokens across the exchange; not a complete five-agent investigation |
| Sentinel log ingestion | **About $4.30/GB** | Simplified PAYG including applicable Log Analytics ingestion; do not count it twice |

#### Real-site production cost model

Production connects to the utility's **existing PLC, HMI and operations
workstations**; it does not need Azure VMs that imitate those systems. Install
the collector/relay on an approved DMZ edge host and establish the private
site-to-Azure connection. Local control remains at the plant; cloud collection
is read-only.

The **$730/month is only a low-volume cloud starting estimate**. A complete
production budget must add or resize the following, counting existing
infrastructure and entitlements only where they actually meet the requirements:

| Production requirement | What must be budgeted |
|---|---|
| Site edge host and installation | Approved hardware or virtual capacity for collector/relay, local offline buffering, OS entitlement, power, patching and replacement/support. Include initial installation and commissioning separately from recurring operation. |
| Secure connectivity and network enforcement | Site VPN/firewall appliance or supported existing capacity, ISP circuit/data charges, Azure gateway capacity, firewall/egress inspection, private endpoints/DNS and transfer charges. Count the baseline VPN/network allowance once, then price the required capacity and any redundancy. |
| Cloud capacity and per-utility isolation | API/workflow replicas and concurrency, Search capacity, Cosmos/Blob throughput and storage, ingestion boundaries and identities. Size from measured peak traffic and investigation load; two small containers are not a validated production capacity plan. |
| Availability and recovery | Agree availability targets and recovery time/data-loss objectives, then price the necessary replicas/zones, redundant site connectivity or edge hosts, backup/export retention, secondary-region services where required, and restore/failover exercises. |
| Evidence retention and security | Actual log GB/day, retention/archive/query volume, backup storage, Entra/Defender entitlements and Perception consumption below. The example 1 GB/day is a workload assumption, not a production limit or measured site volume. |
| Operations and support | Health/collection monitoring, alert response and on-call coverage appropriate to the service commitment, incident handling, patching, certificate rotation, access reviews and ongoing operational support. |

**Production total:** the correctly sized cloud bill, incremental site
infrastructure/connectivity, security licensing/consumption and ongoing
operations/support. **One-time costs:** site survey, integration, deployment,
commissioning, security review and recovery/acceptance exercises. Hardware may
be purchased upfront or amortized, but must not be counted twice.

**No defensible all-in production dollar total is available yet.** It requires
the site's source/endpoint counts, measured data and investigation volumes,
retention, isolation boundaries, existing equipment/licences, availability and
recovery targets, region and support agreement. The baseline is not evidence
that these production controls have been implemented or accepted.

#### Security licensing and consumption additions

The totals above exclude the following additions. Apply them only where the
selected capability is needed and not already covered by an existing licence or
agreement; do not charge again for the same entitlement. Prices exclude taxes
and agreement-specific discounts. No tenant licensing inventory or Perception
usage estimate was verified for this calculation.

| Addition | USD planning rate | How to estimate |
|---|---:|---|
| Microsoft Entra ID P1 | **$7/user/month, paid yearly** | For users covered by Conditional Access and related P1 features. May already be included in Microsoft 365 E3 or Business Premium. |
| Microsoft Entra ID P2 (alternative to P1) | **$10/user/month, paid yearly** | Where risk-based identity protection or P2 capabilities are required. Includes P1; do not add both prices. May already be included in Microsoft 365 E5. |
| Defender for Servers Plan 1 | **About $5/server/month** | West US 3 published meter: $0.00672/server-hour, about $4.91 at 730 billable hours. Count the actual supported production server workloads requiring coverage; do not assume four servers or count PLCs as servers. |
| Defender for Servers Plan 2 (alternative to Plan 1) | **About $15/server/month** | West US 3 published meter: $0.02/server-hour, $14.60 at 730 billable hours. Includes Plan 1 features; do not add both plans for the same server. |
| Defender for actual user workstations / other security workloads | **Existing entitlement or separate quote** | Server pricing does not license ordinary user PCs or protect every PLC. Confirm supported OS, endpoint count and the required Defender product; these rates do not cover every Defender workload. |
| Perception Attack Investigation Agent | **Variable PAYG; estimate pending** | Budget by expected agent outcomes, such as completed investigations, using the tenant's Perception estimator. Add any missing qualifying Defender P2 workload entitlement separately; tenant enablement alone does not mean free use. |

**Production licensing calculation:** count users needing new Entra P1 or P2
licences and supported servers/endpoints requiring their own Defender coverage.
For example, five users needing new P1 licences add **$35/month**; server
coverage then adds about **$5 or $15 per server/month**, depending on the chosen
plan, before Perception and other missing licences. Use actual production
counts and existing entitlements, not the number of Azure-emulated site VMs.

Perception's [cost guidance](https://learn.microsoft.com/en-us/security/agentic-security/agentic-security-manage-costs)
uses outcome-based estimates. In Defender, open **Cost & usage > Estimate costs**,
enter expected monthly investigations and other outcomes, and export the range.
Its estimator requires tenant access; no defensible dollar amount was obtained
here. Do not substitute Security Copilot SCU pricing or assume Microsoft 365
included capacity covers Perception. Confirm qualifying workloads and current
terms against the [Perception prerequisites](https://learn.microsoft.com/en-us/security/agentic-security/agentic-security-get-started).
A Perception budget sends notifications; it is not a hard spending cap.

#### Base usage assumptions and exclusions

Example usage is **1 GB/day of logs and 48 assessments/day** for 30 days,
with continuously running services priced at **730 hours/month**. Production
workloads must be measured and sized separately. No Azure-emulated PLC, HMI
or operations-desktop VMs are included in this production cost model.

**Polling included:** collector reads every ~10 seconds; relay checks its local
outbox every ~2 seconds (no upload when empty). Their compute is part of the
site host, not an extra per-poll Azure fee. Uploaded records are included in
the assumed log volume, not added twice. The $40 worker estimate prices two
0.25-vCPU/0.5-GiB containers continuously at active Consumption rates for 730
hours, before free grants: $0.000024/vCPU-second and $0.000003/GiB-second.
This covers the API/Monitoring host and Sentinel intake worker without double
counting their cohosted loops; polling does not invoke AI on every check.

The **$10/utility/month allowance** covers queue/Blob/Cosmos polling transactions
and playbook/job executions, not a measured bill. A 15-second loop alone makes
about 173,000 checks per 30 days; multiple loops and requests per check add more.
The **$60 shared allowance** covers private endpoints, load balancer/IPs,
light storage and traffic. Both allowances need adjustment to actual usage,
required production capacity and retention. They are planning allowances, not
verified fixed Azure tariffs or production service commitments.

**Still excluded from the base totals:** the security additions above, physical
site hardware/connectivity, support, substantial retention/backup or HA/DR.
Perception consumption and unquoted security licences remain unpriced, not zero.
More replicas, retries, traffic, storage or larger model exchanges increase costs.
Shared infrastructure does not mean shared customer data.

Public pricing/billing references:
[Azure Retail Prices API](https://learn.microsoft.com/rest/api/cost-management/retail-prices/azure-retail-prices),
[DNS](https://azure.microsoft.com/pricing/details/dns/),
[VPN Gateway](https://azure.microsoft.com/pricing/details/vpn-gateway/),
[Container Registry](https://azure.microsoft.com/pricing/details/container-registry/),
[AI Search](https://azure.microsoft.com/pricing/details/search/),
[Sentinel billing](https://learn.microsoft.com/azure/sentinel/billing),
[Azure OpenAI pricing](https://azure.microsoft.com/pricing/details/azure-openai/),
[Container Apps billing](https://learn.microsoft.com/azure/container-apps/billing),
[Entra ID plans and prices](https://www.microsoft.com/en-us/security/business/identity-access/microsoft-entra-id#Plansandpricing),
[Defender for Cloud pricing](https://azure.microsoft.com/en-us/pricing/details/defender-for-cloud/),
[Azure retail pricing meters](https://prices.azure.com/api/retail/prices),
[Perception cost estimator (sign-in required)](https://aka.ms/perceptioncostestimator).
Defender server rates above use the nontrial West US 3 `Standard P1 Node` and
`Standard P2 Node` meters, not the discounted MDATP-benefit meter.

## Getting started

### Onboard a utility: registration and configuration

Onboarding establishes the utility's identity, access, equipment knowledge and
evidence connections. An authorized administrator registers the utility and
prepares its access; the utility team then uses Setup to configure, review and
publish its information. Registration, configuration publication and runtime
activation are separate operations.

1. **Register the utility and assign access.** An administrator establishes a
   stable utility ID in the application's authorized utility scope and assigns
   the appropriate Entra users/groups and permissions. Identify the people
   responsible for setup, review, publication, investigations and plant
   operations. The Setup utility selector lists assigned utilities; it is not
   a self-service subscription or infrastructure-provisioning screen.
2. **Prepare the utility's connections.** Through controlled infrastructure as
   code, establish the required site VPN, collector/relay, approved source
   access, private connectivity and data permissions. Verify subscription scope,
   licensing, retention and costs using the
   [deployment and lifecycle guide](phase-1.md). Keep credentials outside saved
   utility settings.
3. **Open Setup and enter utility details.** Connect through the authorized human
   VPN, sign in with Entra ID and required MFA, and open Setup
   (`/administration/`). Select the assigned utility, enter its display name and
   identify the plant-context edition to configure.
4. **Describe equipment and verify source mappings.** Add tanks, pumps,
   controllers, HMI and gateway assets as appropriate. Record equipment
   relationships and normal measurement limits. Verify supported source-to-asset
   mappings, units, scales, validity times and provenance against the real
   installation. Check that plant and security records are attributed to the
   correct utility; unavailable sources remain explicit coverage gaps.
5. **Provide approved operating knowledge.** Upload or reference procedures and
   supporting documents through the authorized document-library process. Review
   and publish them, then link the exact approved document versions to the
   utility configuration. An uploaded file or saved draft is not approved
   operating guidance.
6. **Set monitoring and notification preferences.** Configure the assessment
   interval, evidence lookback window and freshness threshold separately.
   Record notification recipients and the expected acknowledgement time.
   Establish who receives early concern alerts, who reviews recommendations
   and which operators receive approved guidance.
7. **Save, review and publish a version.** Save the utility settings and relevant
   plant context. An authorized reviewer checks equipment, mappings, limits,
   procedures and notification arrangements; an authorized publisher then
   publishes the reviewed configuration. Retain the published version and its
   review history so assessments can be traced to the knowledge they used.
8. **Verify readiness and activate deliberately.** Confirm connectivity, fresh
   evidence, source references, utility isolation and visible coverage gaps.
   Exercise concern, insufficient-evidence, notification and approval/rejection
   paths using the [end-to-end walkthrough](real-ui-e2e-lab-guide.md). Authorized
   deployment operations select the exact published configuration version and
   explicitly enable the worker and notification delivery. Saving or publishing
   settings alone does not start monitoring, send email or operate equipment.

See the [application and administration guide](evidence-portal.md) for the Setup
and publication workflow.

Deployment evidence and operational run records belong in the linked lifecycle
and validation documents rather than in this solution overview.

## Supporting documentation

| Guide | Purpose |
|---|---|
| [Architecture design](target-architecture.md) | Detailed components, data flows, identity, network design, and agent responsibilities |
| [Deployment and lifecycle](phase-1.md) | Environment preparation, configuration, deployment, recovery, and scoped teardown |
| [Application and administration](evidence-portal.md) | Evidence views, access policy, knowledge publication, investigations, and review |
| [Document knowledge](document-knowledge.md) | Extraction, source provenance, review candidates, and publication considerations |
| [Detection and assessment](../Detection.md) | Detection definitions, agent processing, and engineering records |
| [End-to-end walkthrough](real-ui-e2e-lab-guide.md) | Operator-led validation and evidence review |
| [Source notices](../NOTICE) | Runtime reuse and upstream attribution |
