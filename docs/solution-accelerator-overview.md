# Small Water Systems Cybersecurity Solution Accelerator

### Connect utility evidence to informed cybersecurity decisions

Bring operational telemetry, security evidence, asset knowledge, and approved
procedures into a unified investigation experience. Help water-system operators
and security teams understand a concern, assess its operational relevance, and
coordinate an evidence-grounded response while keeping equipment control local.

[Solution overview](#solution-overview) |
[Architecture](#solution-architecture) |
[Key features](#key-features) |
[Business scenario](#business-scenario) |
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

## Solution architecture

![Small Water Systems Cybersecurity Solution Accelerator architecture: Utility IQ groups evidence access, governed knowledge, scheduling and context assembly; advisory agents and application workflow/case management remain outside IQ; the utility workspace publishes approved setup knowledge back into IQ and supports human review.](images/solution-accelerator-architecture.png)

[Open full-size diagram](images/solution-accelerator-architecture.png) |
[Editable vector diagram](images/solution-accelerator-architecture.svg)

This reference architecture describes component responsibilities and data flows
independently of a particular deployment.

| Layer | Responsibility |
|---|---|
| Utility operations | This is the plant itself: operator screens (HMI), controllers (PLCs), sensors and pumps. Equipment stays under local control, while readings and signed-in operator actions provide a record of what happened. |
| Collection and connectivity | The edge collector/relay gathers plant readings and activity records, buffers them when needed, and sends them through approved private connections. It reads plant data; it does not send equipment commands from the cloud. |
| Evidence services | These services keep the records used in an investigation. Log Analytics holds plant readings and activity history, Sentinel provides security alerts and incidents, and supported Defender connections provide security findings. |
| Governed knowledge within IQ | This is what the utility has checked and approved about its plant. Authorized staff use Setup to enter details, review them and publish a version for use. Cosmos DB holds the approved utility details, Blob holds documents and procedures, and Search helps find approved source content. |
| Utility IQ - context and orchestration | IQ brings the plant's approved knowledge and current evidence together. At each configured interval, its worker gathers relevant plant and security records, checks what is available or missing, and gives the agents an evidence package to assess. |
| Advisory agents | These AI agents run in Microsoft Foundry, outside IQ. They assess the supplied evidence, look at plant history, suggest approved guidance, help coordinate follow-up, and highlight gaps in visibility. Their assessments point back to the evidence used; they do not control equipment. |
| Application workflow and case management | This sits outside IQ and manages what happens after an agent responds. It checks the response and its evidence references, groups related findings without creating duplicate cases, tracks progress and retries, stores case records in Cosmos DB, and handles notifications and the investigation history. |
| Utility workspace | This is where people use the solution. Setup lets authorized staff maintain and publish approved utility knowledge back into IQ. The investigation screens let operators and analysts inspect evidence, review guidance, record decisions and track follow-up. |
| Security and operations | These protections apply across the solution: Entra ID and MFA check who can sign in, private connections protect access, and each user or service gets only the permissions it needs. Audit records track activity, while infrastructure as code makes the environment repeatable to deploy and manage. |

Utility IQ is the accelerator's utility-specific context and evidence-joining
layer. Source systems retain authority over their records, and local operators
retain authority over equipment commands. The colored architecture shows logical
responsibility boundaries; the companion flow diagram below shows assessment
execution and the governed setup-publication path, not deployment enablement.

## Utility IQ layer

Utility IQ is the accelerator's **context and orchestration layer**, not only a
static knowledge store. In this reference design, it groups the scheduled worker,
reviewed utility semantic model, authorized source readers, context builder and
agent invocation behind one utility-specific interface. Advisory agents remain
outside IQ. Agent-output validation, case correlation and deduplication,
workflow checkpoints, notifications and case/workflow persistence belong to
the separate application workflow and case-management layer.

Its reviewed knowledge describes assets, relationships, tag meanings, operating
limits and approved procedure references. Its source readers retrieve dynamic
plant evidence from Log Analytics and security alerts/incidents from Sentinel.
IQ associates these inputs by utility, verified asset mappings and event-time
window, preserving source identities, configuration versions and coverage gaps.
The source systems remain authoritative; IQ does not need another copy of all logs.

The utility workspace also supplies a **setup and publication UI**. Authorized
staff configure utility assets, source mappings, context and procedures, then
validate, review, approve and publish versioned knowledge into IQ. Only the
approved published versions ground assessments; drafts and case outcomes do not
silently become governed knowledge. Context and case records can share Cosmos DB
as a backing service without sharing responsibility or publication authority.

### Assessment and knowledge-publication flow

```mermaid
flowchart LR
    L["Plant Log Analytics<br/>Telemetry and audit evidence"]
    S["Sentinel<br/>Security alerts and incidents"]
    P["Perception<br/>Separate Microsoft-managed investigation"]

    subgraph IQ["Utility IQ - Context and Orchestration Layer"]
        direction TB
        G["Governed knowledge<br/>Cosmos: published utility context<br/>Blob / Search: approved sources and index"]
        W["Scheduler / worker<br/>Configured run interval and evidence window"]
        R["Authorized source readers<br/>Utility, assets and evidence window"]
        B["Build combined evidence package<br/>Context + plant + security<br/>Citations, timestamps and coverage gaps"]
        O["Invoke agent<br/>Validated evidence package"]

        W --> R --> B --> O
        G --> B
    end

    subgraph AG["Foundry Advisory Agents - Outside IQ"]
        M["Monitoring<br/>Assess plant and security together"]
        F["Other advisory agents<br/>Eligible assessment and guidance stages"]
    end

    subgraph WF["Application Workflow / Case Management - Outside IQ"]
        V["Validate agent outputs and citations<br/>Execution safeguards"]
        CS["Cosmos DB: case and workflow records<br/>Case correlation and deduplication<br/>Workflow checkpoints, notifications and audit"]
        V --> CS
    end

    subgraph UI["Utility Workspace"]
        SETUP["Setup and publication UI<br/>Utility, assets, source mappings and documents"]
        PUB["Validate / review / approve<br/>Versioned publication"]
        REVIEW["Private investigations UI<br/>Evidence, human review and follow-up"]
        SETUP --> PUB
    end

    L -->|"Query results"| R
    S -->|"Query results"| R
    PUB -->|"Approved published knowledge"| G
    P -.->|"Reviewed findings when available"| B
    O -->|"Scheduled assessment"| M
    O -.->|"Eligible workflow stages"| F
    M -->|"Cited assessment"| V
    F -->|"Findings and guidance"| V
    CS --> REVIEW
    REVIEW -->|"Review decisions and outcomes"| CS
```

The worker starts a monitoring cycle at the configured **run interval**. It
assembles and validates the IQ evidence package before invoking Monitoring;
the model does not independently query Log Analytics or Sentinel. The
**evidence window** is a separate setting and can overlap successive runs to
account for delayed records. IQ owns source-evidence deduplication and retrieval
checkpoints; the application workflow owns case deduplication, execution
safeguards and processing checkpoints. A missing source remains an explicit
coverage gap, not evidence that nothing happened.

Monitoring assesses both directions: whether a plant deviation has related
security evidence, and whether security activity has associated operational
changes before, during or after it. An unfinished follow-up window remains
pending. Related assets and timing support correlation, not proof of causation.
Sentinel runs its own detection rules independently; Perception remains a
separately authorized native investigation whose reviewed findings can enrich
the evidence package, not an investigation automatically started on every tick.
The diagram groups logical responsibilities, not separate required deployments
or a statement of which integrations are currently enabled.

## Governed Knowledge

Cosmos DB stores reviewed utility context alongside the workflow and case records
created by the accelerator. Together, they connect the utility's approved
configuration to investigation processing, findings, and human decisions.

| Record type | What it contains | Created and maintained by | Stored in |
|---|---|---|---|
| **Reviewed utility context** | Equipment, relationships, tag meanings, units, operating limits, and approved procedure references | **Setup-screen configuration:** authorized staff configure, review, approve, and publish; the accelerator validates and stores versions | Cosmos DB |
| **Workflow records** | Tasks, processing stages, reservations, attempt outcomes, errors, notification status, and checkpoints | **Accelerator-managed:** created and updated automatically as processing progresses | Cosmos DB |
| **Case records** | The concern, evidence references, findings, guidance, ownership, reviews, and outcomes | **Workflow-created and updated:** agents contribute assessments; authorized people contribute review and follow-up decisions | Cosmos DB |

The workflow creates and progressively updates the case, not only when processing
finishes.

In short: **context describes the utility; a case describes an investigation; workflow records track its processing.** Raw telemetry remains in the evidence store, and approved procedure documents remain in Blob.

## Key features

### Operational and security evidence in context

Connect process readings, HMI access and action audit, selected host activity,
and supported security findings. Preserve original observation time, source
identity, ingestion provenance, and freshness so that analysts can distinguish
recorded activity from delayed or incomplete evidence.

### Reviewed utility knowledge

Organize equipment inventories, relationships, tag mappings, operating limits,
and procedures around a common utility model. Document extraction creates
traceable candidates with source references. Authorized review and versioned
publication establish the knowledge that can ground an assessment.

### Specialized AI-assisted assessment

| Agent | Contribution |
|---|---|
| Monitoring | Interpret evidence-supported concerns using reviewed utility context |
| Historical plant assessment | Examine observations around an event and explain operational findings and evidence gaps |
| Operator Coach | Select and prioritize applicable approved procedures, preserving complete guidance and exact references |
| Response Coordinator | Prepare cited case briefs and human follow-up suggestions |
| Exposure Assessor | Assess supplied historical coverage and asset context, highlighting visibility gaps |

Version-pinned agent definitions, durable workflow records, and explicit
evidence references connect each assessment to its inputs and processing stage.

### A shared investigation workspace

Give operators and analysts a case timeline, source citations, processing
status, complete procedure guidance, and recorded review decisions. Keep
observations, interpretations, proposed actions, acknowledgments, and verified
outcomes distinct throughout the investigation.

### Governed response coordination

Configure authoring, review, approval, and publication permissions for each
utility. Bind decisions to exact document and configuration versions, retain
reviewer identity, and record the applied review policy. Notification and
follow-up settings are managed through the utility's authorized configuration.

### Reproducible deployment and operation

Define Azure resources and supported configuration through Bicep and Python
lifecycle tooling. Use external secret references, private connectivity,
scoped identities, software version pins, and explicit retention and recovery
policies to support repeatable deployment and controlled environment changes.

## Business scenario

### Investigate repeated failed access to the plant HMI

A utility receives repeated failed sign-in events from its local operator
interface. The operations team needs to understand the activity, identify
relevant equipment, review available plant observations, and select the
appropriate response procedure.

| Step | Solution experience |
|---|---|
| Observe | Collect HMI access records and preserve their source, event time, and outcome |
| Establish context | Associate the activity with the reviewed HMI, related assets, and applicable utility knowledge |
| Triage | Assess the access concern and cite the records supporting the interpretation |
| Assess operations | Review historical plant observations around the event and identify findings or missing evidence |
| Provide guidance | Present applicable approved procedures and cited coordination or coverage insights |
| Review and follow up | Record human review, assign authorized follow-up, and retain the case history |

The outcome is an evidence-grounded investigation and a human-reviewed response
path. Suspicious access, confirmed compromise, observed process changes, and
unknown operational impact remain separate conclusions.

## Knowledge and evidence workflow

**Collect -> validate -> review -> publish -> ground -> assess -> review.**

Evidence and document processing have complementary responsibilities:

- **Evidence processing** retains original observations, validates their source
  and scope, and supplies authorized historical records to an investigation.
- **Knowledge processing** extracts review candidates, validates known asset
  references, and publishes approved documents and context as versioned artifacts.
- **Grounded assessment** joins the permitted versions and observations, records
  the supporting citations, and surfaces uncertainty for human review.

Raw document text does not authorize actions or approve its own publication.
Equipment commands remain on the authenticated local operator path.

## Getting started

1. **Define the utility profile.** Identify assets, relationships, evidence
   sources, operators, reviewers, procedures, retention needs, and expected
   investigation outcomes.
2. **Prepare the Azure environment.** Review subscription scope, regional service
   availability, quota, identity permissions, licensing, private connectivity,
   and costs using the [deployment and lifecycle guide](phase-1.md).
3. **Configure deployment inputs.** Supply environment-specific settings through
   reviewed configuration and external secret references rather than embedding
   tenant identifiers, endpoints, credentials, or resource names in the design.
4. **Publish utility knowledge.** Establish authorized asset context and approved
   procedures through the [administration workflow](evidence-portal.md).
5. **Validate the operator journey.** Exercise evidence collection, investigation,
   agent outputs, review, and recovery using the
   [end-to-end walkthrough](real-ui-e2e-lab-guide.md).

### Configuration areas

| Area | Utility-specific inputs |
|---|---|
| Azure environment | Authorized tenant/subscription, region, resource naming, and deployment identities |
| Networking | Address spaces, private access, DNS, approved routes, and source connectivity |
| Evidence | Connectors, source mappings, collection policy, retention, and quality checks |
| Knowledge | Inventory, relationships, units, limits, document references, and approved versions |
| Identity and review | Reader, author, reviewer, approver, publisher, and operator permissions |
| Assessment | Agent versions, processing policy, runtime controls, and evaluation criteria |
| Operations | Notification recipients, budgets, recovery procedures, and export/restore policy |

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

## Presentation references

The following repositories inform the **document layout and presentation**:

- [Microsoft Content Processing Solution Accelerator](https://github.com/microsoft/content-processing-solution-accelerator)
- [Microsoft Conversation Knowledge Mining Solution Accelerator](https://github.com/microsoft/Conversation-Knowledge-Mining-Solution-Accelerator)

Their inclusion does not change this solution's architecture or imply Microsoft
authorship, support, or endorsement.
