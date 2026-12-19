# Small Water Systems Cybersecurity Solution Accelerator

### Connect utility evidence to informed cybersecurity decisions

Bring operational telemetry, security evidence, asset knowledge, and approved
procedures into a unified investigation experience. Help water-system operators
and security teams understand a concern, assess its operational relevance, and
coordinate an evidence-grounded response while keeping equipment control local.

[Solution overview](#solution-overview) |
[Architecture](#solution-architecture) |
[Physical architecture](#physical-architecture) |
[Costs and utility isolation](#costs-and-utility-isolation) |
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
systems when protections are weak. [CISA's water-sector alert][water-cisa-2023]
and [WaterISAC's Aliquippa advisory][water-aliquippa] explain why internet exposure,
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
| **Maroochy Shire, Australia - February-April 2000** | Unauthorised interference with a wastewater control system disrupted pumping operations and caused raw sewage to be released into the community. | Control-system access and operator visibility need protection; cyber incidents can have physical and environmental consequences. | [MITRE case summary][water-maroochy] |
| **Municipal Water Authority of Aliquippa, United States - November 2023** | A remote booster-station controller was compromised. The authority took the affected system offline and operated it manually. CISA reported no known risk to drinking water or water supply at the time. | Remove unnecessary internet exposure, protect remote access and retain a workable local operating and recovery path. Manual operation is not evidence that water was contaminated. | [WaterISAC incident advisory][water-aliquippa]; [CISA alert][water-cisa-2023] |
| **Southern Water, United Kingdom - disclosed January 2024, updated February 2024** | The operator confirmed data theft from part of its IT environment, affecting customer and employee information. Its update stated that operations and services to customers had not been impacted. | Protecting customer and staff information is part of water-sector cybersecurity, even when treatment and supply continue operating. An IT breach must not automatically be described as a plant-control compromise. | [Southern Water customer update][water-southern-2024] |
| **Small water utility, Denmark - December 2024** | Denmark's Centre for Cyber Security reported that attackers manipulated water pressure, interrupting household supply; increased pressure also caused a pipe to burst. The assessment linked the incident to weak security at the plant. | Even a small utility can face operational disruption. Security records and plant-pressure history help establish what changed, while recovery still depends on protected local systems and staff. | [Official water-sector threat assessment, February 2025, p. 9][water-denmark-2024] |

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

### What needs to change at the utility site

Cloud monitoring does not replace basic protection at the plant. Each utility
should assess its existing environment and address the gaps that apply:

- **Separate the networks.** Keep office systems, remote-access services and
  plant-control systems in controlled network zones. Allow only the connections
  needed for approved operations.
- **Secure access.** Remove direct internet exposure from plant equipment and
  administration interfaces. Use named accounts, appropriate permissions, and
  controlled remote access with MFA where supported. Older equipment may need
  protection through a secured access gateway rather than changes to the device
  itself.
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

These controls must be implemented and verified for each site; deploying cloud
components does not automatically secure an existing plant. They reduce exposure
and improve the evidence available during an investigation, but do not guarantee
that attacks cannot occur. CISA's [water-sector guidance][water-cisa-2023]
provides supporting recommendations on remote access, MFA, passwords and
controller-configuration backups.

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

[water-maroochy]: https://attack.mitre.org/campaigns/C0020/
[water-aliquippa]: https://www.waterisac.org/tlpclear-water-utility-control-system-cyber-incident-advisory-icsscada-incident-municipal
[water-cisa-2023]: https://www.cisa.gov/news-events/alerts/2023/11/28/exploitation-unitronics-plcs-used-water-and-wastewater-systems
[water-southern-2024]: https://www.southernwater.co.uk/latest-news/cyber-attack-update-for-customers/
[water-denmark-2024]: https://samsik.dk/wp-content/uploads/2026/01/20250204_-the-cyber-threat-against-the-danish-water-sector-february-2025-.pdf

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
| Collection and connectivity | **The edge collector/relay carries plant information to the cloud without giving the cloud control of equipment.**<br>It:<br>1. Collects the selected plant readings and activity records.<br>2. Buffers records when needed before forwarding them.<br>3. Sends them through approved private connections.<br>4. Keeps cloud collection read-only; it does not send equipment commands back to the plant.<br>**Its job is to move records, not operate the plant.** |
| Evidence services | **These services keep the records that help explain what happened.**<br>They provide different parts of the picture:<br>1. Log Analytics stores plant readings and activity history.<br>2. Sentinel provides security alerts and incidents.<br>3. Supported Defender connections provide security findings from Microsoft's security services.<br>4. IQ reads the relevant records for the selected utility and time window, keeping references to their sources.<br>**These are the source records; an agent's explanation is a separate assessment.** |
| Governed knowledge within IQ | **This is the information people have checked and approved about the utility.**<br>Authorized staff:<br>1. Use Setup to enter equipment details, relationships, source mappings, operating limits and procedure references.<br>2. Check the details and review the supporting documents.<br>3. Approve and publish a version that IQ can use in assessments.<br>4. Publish later changes as new versions so an assessment can be traced to the information it used.<br>**Cosmos DB holds the reviewed utility details, Blob holds approved documents and procedures, and Search helps find approved source content. Drafts are not treated as approved knowledge.** |
| Utility IQ - context and orchestration | **IQ gathers the information the Monitoring Agent needs, then asks it to assess that information.**<br>At each configured interval, IQ:<br>1. Gets the approved plant details: equipment, relationships, normal operating limits and procedures.<br>2. Gets plant readings and activity records from Log Analytics, plus security alerts from Sentinel, for the selected time window.<br>3. Checks whether information is missing or outdated and clearly marks those gaps.<br>4. Gives this information to the Monitoring Agent and starts the assessment.<br>**IQ prepares the information. The agent explains what it may mean.** This is the proposed design, not a claim that the combined retrieval is already implemented. |
| Advisory agents | **These AI agents assess the information IQ supplies and help people understand what to review next.**<br>Each has a different job:<br>1. Monitoring assesses the supplied plant and security evidence for concerns.<br>2. Historical Plant Assessment looks at plant readings around an event.<br>3. Operator Coach identifies relevant approved procedures and guidance.<br>4. Response Coordinator helps summarize the case and suggest human follow-up.<br>5. Exposure Assessor highlights gaps in the supplied evidence and visibility.<br>**They run in Microsoft Foundry, outside IQ, and point back to the evidence they used. They do not control equipment or approve their own recommendations.** |
| Application workflow and case management | **This part manages the assessment process and keeps the investigation record up to date.**<br>It:<br>1. Checks each agent response and the evidence references it includes.<br>2. Connects related findings to cases without creating duplicates.<br>3. Tracks processing progress, execution limits and retries, and stores case and workflow records in Cosmos DB.<br>4. Handles notifications and records human reviews, decisions and outcomes.<br>**It sits outside IQ: IQ prepares the information, while this part manages the processing and case history.** |
| Utility workspace | **This is the application people use to set up the utility and work on investigations.**<br>Authorized users can:<br>1. Use Setup to enter plant details, map evidence sources and provide documents.<br>2. Review, approve and publish that knowledge back into IQ.<br>3. Open an investigation to see its timeline, evidence and suggested guidance.<br>4. Record decisions, assign follow-up and track outcomes.<br>**People remain responsible for approving knowledge and deciding what action to take.** |
| Security and operations | **These controls protect the whole solution and help the team run it consistently.**<br>They cover:<br>1. Sign-in through Entra ID, with MFA providing an additional identity check.<br>2. Approved private connections and only the permissions each person or service needs.<br>3. Audit records showing activity and review decisions.<br>4. Infrastructure as code that defines resources and supported configuration so the environment can be deployed and managed repeatedly.<br>**These controls apply across the layers, not just to one screen or agent.** |

## Role of IQ layer

In this design, IQ prepares the information the Monitoring Agent needs. It brings
together approved plant details and procedures, plant readings from Log Analytics,
and security alerts from Sentinel. At each configured interval, it flags missing
or outdated information and asks the agent to assess what is available.

The Setup UI supplies reviewed and published utility knowledge. IQ prepares the
inputs; agents assess them, and the separate workflow manages cases and follow-up.

### IQ Knowledgebase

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

### Interactive data-flow simulation

[Open the animated data, decision and notification simulation](simulations/data-decision-simulation.html).
Choose a scenario, play or single-step the flow, inspect synthetic evidence and
IQ requests, and watch case decisions and notification delivery evolve.
The scenarios include a plant anomaly, a security concern without observed
plant impact, an explained change, missing evidence, normal operation and an
unavailable historical reader. A delivery-failure option shows investigation
continuing independently of notification delivery.

This is a **local illustration of the proposed workflow**, using deterministic
demonstration rules and simulated records, agents and messages. It makes no
Azure calls, sends no email and controls no equipment. It is not the deferred
Log Analytics synthetic-data generator or a live end-to-end test.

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

- **Monitoring flags the concern.** A scheduled cycle supplies IQ's selected
  evidence. Monitoring identifies a potential incident and returns its
  explanation, severity and evidence references. A missing-information result
  must not be presented as a confirmed incident.
- **Trigger the investigation and initial notification together.** After
  validating and recording a new concern, the application hands it to Historical
  Plant Assessment and queues the initial notification. The message says
  **"Potential incident - assessment pending"**, identifies the utility and
  affected assets, and links to the case. Historical assessment does not wait
  for notification delivery or a final finding. Notification failures and retries
  remain visible, and repeated processing must not create duplicate cases or alerts.
- **Historical Assessment asks IQ for more context.** The agent decides which
  additional information it needs and calls the approved IQ reader tool. The
  application enforces the utility, permitted assets and sources, time window,
  query size and number of tool calls before executing the read.
- **Historical Assessment tests the finding.** It examines the returned records
  and can ask for more within those limits. Its job is not to confirm Monitoring
  automatically: evidence may support the concern, narrow it or leave it
  inconclusive. Missing records remain gaps; an unfinished follow-up window
  stays pending.
- **Save findings and prepare eligible follow-up.** The application checks the
  findings and updates the case. Coach selects applicable approved procedures;
  its limited failed-login guidance can run earlier without claiming plant
  impact. Response Coordinator receives available case findings for a brief,
  while Exposure Assessor receives checked historical coverage. These are
  separate stages, not an unrestricted five-agent conversation.
- **Keep execution controlled.** Application code checks evidence references,
  versions and stage prerequisites, tracks attempts and limits, and records
  failures or uncertain call outcomes instead of inventing a successful result.
- **People review the outcome.** The workspace presents saved findings and
  guidance. Human decisions and follow-up are recorded through authorized
  application actions.

For the monitoring path, the logical handoff is **Monitoring -> Historical Plant
Assessment -> IQ reader -> Historical Assessment findings**. The initial
notification runs alongside that investigation. A separately authorized,
reviewed native report can also be an intake for historical assessment.

Despite its name, **Response Coordinator is an advisory agent, not the software
that runs the other agents**. The worker and application workflow control that.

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

### Utility Center - Target State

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

### Accelerator Azure - Target State

The Azure accelerator connects utility onboarding, evidence collection, proactive
assessment, notifications and human-approved guidance. Each step maps to the
physical components in the diagram.

| Step | Physical components | Target-state responsibility |
|---|---|---|
| **1. Register and onboard the utility** | Setup UI in Container Apps; Entra ID; Cosmos DB and Blob | Register utility details, equipment, evidence sources, operating limits, procedures, reviewers and notification recipients. Review and publish the configuration. Network/resource provisioning remains a separate controlled IaC operation. |
| **2. Collect evidence and build context** | Site collector/relay through VPN; Log Analytics, Sentinel and supported Defender interfaces; Unified IQ API in Container Apps | Gather approved plant and security records. Combine them with published utility knowledge, preserving source references, timestamps and coverage gaps. |
| **3. Proactively monitor and assess** | Scheduled worker in Container Apps; advisory agents in Foundry | Periodically assess plant and security evidence together. Flag potential concerns, investigate relevant history and draft recommendations grounded in approved procedures. Missing evidence must not mean normal operation; an anomaly does not prove an attack. |
| **4. Notify during the investigation** | Application workflow; Cosmos DB case/outbox records; email service | Send an initial concern notification to authorized responders, followed by an assessment-ready notification to reviewers. Keep preliminary alerts distinct from approved recommendations. |
| **5. Approve and share with operators** | Reviewer portal; Entra roles; case workflow and notification service | An authorized human approves, rejects or requests changes. Only approved recommendations are released to plant operators. Record the approved version, recipients, acknowledgements and subsequent outcome updates. |

**The key boundary:** early warnings can reach authorized responders immediately;
operational recommendations pass through human approval before release to
operators. Equipment actions remain with authorized local staff.

## Costs and utility isolation

### Cost model: platform overhead plus each utility's consumption

**Planning review: December 19, 2026; USD public retail, not an invoice or
all-inclusive quote.** The current deployment serves one simulated utility.
It is not a proven multi-customer service. Separate the real-site accelerator
from the Azure-emulated plant lab: a real utility does not need Azure copies
of its PLC, HMI and operator desktop simply to use the accelerator.

Use this allocation model:

```text
Monthly total = shared platform + sum(each utility's dedicated resources and usage)
Allocated utility cost = agreed share of platform + that utility's metered usage
```

Shared capacity is **step-fixed**, not unlimited: gateway connections, model
quota, Search units, worker replicas and throughput eventually require
additional capacity. An equal platform split is suitable for a planning
example; production chargeback should attribute log GB, tokens, storage,
requests and dedicated capacity to the responsible utility.

| Cost component | Billing behavior | Sharing decision |
|---|---|---|
| Cloud VPN gateway, DNS resolver/zones and shared network infrastructure | Provisioned hourly/monthly floor; connection, traffic and query charges can add usage | Share within an approved trust/residency boundary and supported capacity. Each site still needs its own isolated tunnel/routes and local connectivity. |
| Container Registry Premium | Registry-day floor plus extra storage/replication/build usage | Share immutable software images; never embed customer secrets or private utility documents in shared images. |
| Container Apps API, workers and dispatch jobs | Allocated vCPU/GiB-seconds, HTTP requests and any applicable environment/network fees | A shared runtime is a future design option, not current multi-utility acceptance. Always-on worker replicas create a floor even at low incident volume. |
| Foundry prompt agents and Global Standard model | Primarily input/output tokens for the current tool configuration; retries and repeated tool transcripts also consume tokens | Software definitions/model capacity can be shared, but evidence, authorization, workflow state and usage budgets must remain utility-scoped. This is not a provisioned-throughput reservation. |
| Log Analytics and Sentinel | Billable ingested GB and applicable retention/other features | Prefer a separate workspace per independent utility/customer. A workspace need not have an idle capacity commitment; do not buy a commitment tier without volume evidence. |
| Blob, queues and Cosmos serverless | Retained GB, requests/transactions and Cosmos RUs; backups/versions add retained data | Pool only where the trust model permits. Independent utility storage boundaries and scoped identities provide stronger isolation than a shared partition/prefix alone. |
| AI Search | Search-unit hours even if no advisory search runs; extra features can add usage | The deployed Basic foundation is provisioned. Sharing requires enforced index/document authorization; that multi-utility search path is not implemented. |
| Site edge, firewall and local hosts | Hardware/support/connectivity, licensed hosts and any Azure-emulated equivalents | Utility-specific. Do not assign the lab's Azure site gateway/firewall/VM copies to every real utility by default. |
| Entra, Defender and operations | Licensing/eligible protected resources, support, incident response, backup/DR and CI | Identify each customer's entitlements explicitly. Foundry tokens and Azure infrastructure do not include these obligations. |

### Concrete retail planning inputs

The following is a **partial shared-platform subtotal**, using the deployed
tiers, 730 hours/month for hourly meters and 730/24 days for daily meters.
It deliberately excludes the emulated site's second VPN gateway.

| Shared component | Rate/basis | Monthly USD |
|---|---|---:|
| One cloud VpnGw1AZ | $0.21/hour | $153.30 |
| One DNS Private Resolver inbound endpoint | $180/endpoint-month | $180.00 |
| One Premium registry | $1.6666/day | $50.69 |
| One Basic Search unit | $0.101/hour; one replica and partition | $73.73 |
| Twelve private DNS zones | $0.50/zone-month, first pricing band | $6.00 |
| **Known shared subset, not total platform cost** | | **$463.72** |

Add private-endpoint hours/traffic, the Container Apps managed load balancer,
public IPs, API/worker/job compute and requests, Cosmos/Blob/queue operations
and storage, secret storage, backup, extended retention, licensing, support,
CI and any HA/DR capacity. Subscription free grants/benefits are not
repeated for every utility. Search replicas, worker replicas and dedicated
customer resources can make this subtotal grow; the single-replica lab is
not a production-availability design.

For an explicitly hypothetical utility, assume **1 billable GB/day** for
30 usage days and **48 assessments/day**, each using an aggregate 35,000
uncached input and 2,000 output tokens across its model/tool exchange.
At the retrieved Sentinel simplified pay-as-you-go meter of **$4.30/GB**
and GPT-4.1-mini Global prices of **$0.40/million input tokens** and
**$1.60/million output tokens**, the known usage is **$129.00 logs +
$24.77 model = $153.77/month**. These are assumptions, not measured utility
volumes or the current worker schedule. Actual token totals include retries,
repeated history/procedure input and all participating agents.

| Utilities sharing the unchanged example subset | Shared subset per utility | Example logs/model per utility | **Incomplete subtotal per utility/month** |
|---:|---:|---:|---:|
| 1 | $463.72 | $153.77 | $617.49 |
| 10 | $46.37 | $153.77 | $200.14 |
| 50 | $9.27 | $153.77 | $163.04 |

These are allocation arithmetic, **not quotes or proof that existing capacity
supports 10 or 50 utilities**. The omitted costs above must be priced before
offering an all-in price. If Sentinel simplified pricing applies, do not add
the separate Log Analytics ingestion price again for the same included data.
Classic billing, retention, eligible free sources and additional features must
be checked against the customer's actual meters; a current zero Sentinel
charge does not prove it will remain free.

The collector normally produces one process record and one HMI-health record
per roughly ten-second cycle, plus actual HMI audit events. At a hypothetical
1,000 billable bytes/record, those two periodic records alone would be about
0.52 GB in 30 days, not 1 GB/day. Selected Windows/Linux/security and diagnostic
logs can dominate the volume. Measure `_BilledSize` by utility, source and
table rather than treating JSON size or polling frequency as billed GB.
The relay's two-second **queue check** uploads nothing when empty; it does not
multiply the collector's sampling rate or create five copies of every record.

### Current lab costs versus production costs

Read-only inspection found two allocated VpnGw1AZ gateways, one DNS inbound
resolver, one Premium registry, one Basic Search unit, seven private endpoints,
twelve private DNS zones and the private Container Apps environment. Six
D2s_v4 VMs are deallocated: four utility roles plus two retained prior-generation
HMI/edge machines. Their retained disks still cost money. The site firewall
has no allocated IP configurations; its full active deployment fee must not
be attributed to the parked state. Eighteen one-shot reconciliation containers
were terminated, not eighteen always-running services.

If active for 730 hours, the emulated site's additional VPN gateway alone
adds $153.30. An allocated Standard firewall adds $912.50 at the retrieved
$1.25/hour base rate, before data/capacity charges. The four active utility
roles, at the observed D2s_v4 PAYG rates for three Linux machines and one
Windows machine, add $347.48 before disks and other charges. These are
**lab-emulation additions**, not unavoidable accelerator charges for every
physical utility. No resource was resized, removed or newly licensed for
this cost review. VM parking alone is not zero-cost shutdown; the configured
$1,500 budget is an alert, not an enforced spending cap. The historical
`scripts/cost_estimate.py --hours` candidate subtotal is not this current
inventory's full estimate.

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

Public pricing/billing references:
[Azure Retail Prices API](https://learn.microsoft.com/rest/api/cost-management/retail-prices/azure-retail-prices),
[DNS](https://azure.microsoft.com/pricing/details/dns/),
[VPN Gateway](https://azure.microsoft.com/pricing/details/vpn-gateway/),
[Container Registry](https://azure.microsoft.com/pricing/details/container-registry/),
[AI Search](https://azure.microsoft.com/pricing/details/search/),
[Sentinel billing](https://learn.microsoft.com/azure/sentinel/billing),
[Azure OpenAI pricing](https://azure.microsoft.com/pricing/details/azure-openai/),
[Container Apps billing](https://learn.microsoft.com/azure/container-apps/billing).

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
