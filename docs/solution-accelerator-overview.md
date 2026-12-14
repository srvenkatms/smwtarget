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

![Small Water Systems Cybersecurity Solution Accelerator architecture: utility-site collection feeds evidence services; reviewed documents and asset context ground Utility IQ and advisory agents; a private workspace supports human review and response coordination.](images/solution-accelerator-architecture.png)

[Open full-size diagram](images/solution-accelerator-architecture.png) |
[Editable vector diagram](images/solution-accelerator-architecture.svg)

This reference architecture describes component responsibilities and data flows
independently of a particular deployment.

| Layer | Responsibility |
|---|---|
| Utility operations | Local HMI, PLCs, sensors, pumps, and other assets provide operational observations and authenticated operator activity |
| Collection and connectivity | A segmented edge collector/relay buffers and forwards read-only observations and audit records through approved private paths |
| Evidence services | Log Analytics retains selected telemetry and history; supported Sentinel and Defender interfaces provide their source-authoritative security evidence |
| Governed knowledge | Blob holds approved source documents and procedures; [Cosmos DB](#cosmos-db-utility-context-and-case-state) maintains the structured utility model, versioned configuration, document-governance records, and durable investigation/workflow state |
| Utility IQ | Joins authorized evidence with asset relationships, tag mappings, effective versions, and approved procedure references |
| Advisory agents | Specialized Foundry agents support monitoring triage, historical plant assessment, operator guidance, coordination, and exposure-context review |
| Utility workspace | A private application presents observations, investigations, citations, procedure guidance, review decisions, and follow-up |
| Security and operations | Entra ID, MFA, private networking, scoped identities, audit, and infrastructure as code support the solution across layers |

Utility IQ is the accelerator's utility-specific context and evidence-joining
layer. Source systems retain authority over their records, and local operators
retain authority over equipment commands.

### Cosmos DB: utility context and case state

Cosmos DB is the solution's structured operational store. It maintains **what
the utility's equipment and approved configuration mean**, together with **what
has happened in an investigation and what processing or review remains**.
These are related responsibilities, but they are not the same kind of record.

| Record category | Information held in Cosmos DB | How the solution uses it |
|---|---|---|
| Utility context | Asset identities and roles, equipment relationships, tag-to-asset mappings, units, context versions, effective dates, and provenance hashes | Relate an observation to the correct HMI, controller, or process asset using an explicitly identified context version |
| Utility configuration | Working drafts, published settings and context, monitoring policy, operating limits, notification settings, revision numbers, and approval/publication metadata | Supply the reviewed configuration used for an assessment while keeping saved drafts distinct from published settings |
| Procedure governance | Procedure drafts, review decisions, document identifiers and versions, content hashes, publication state, and exact Blob references | Track a procedure from submission through authorized review and publication, and resolve the permitted edition for guidance |
| Cases and assessments | Case identities, source-finding and evidence references, observation windows, processing status, assessment outputs, and context/procedure version references | Maintain the investigation timeline and connect each interpretation to its supporting evidence and knowledge |
| Workflow and delivery state | Tasks, processing leases and reservations, attempt state, scheduling checkpoints, usage counters, notification records, and follow-up state | Coordinate work across application restarts, control duplicate processing, and distinguish completed, failed, and unknown outcomes |
| Human review and coordination | Ownership and acknowledgment records, proposed briefs, review decisions, procedure-review status, actor identities, revisions, and timestamps | Show who reviewed or decided what, which version they reviewed, and which follow-up remains outstanding |

**Reviewed knowledge and operational state stay distinct.** A procedure draft
or a model-generated case assessment does not become approved utility knowledge
merely because it is stored in Cosmos DB. Publication and human-review records
establish the relevant authority and version.

**Records are utility-scoped and version-aware.** Context, configuration, and
workflow records use distinct record structures and utility identifiers.
Application authorization and scoped data access enforce utility permissions;
partitioning supports the access pattern but does not replace authorization.
Mutable configuration and workflow documents use revision checks and
conditional updates with ETags to detect concurrent edits.

**Cosmos DB complements the evidence and document stores.** Raw process readings,
HMI events, and selected host history remain in Log Analytics; native security
services retain authority over their own evidence. Approved source documents
and procedure editions remain in Blob. Cosmos DB connects those records through
structured identifiers, citations, versions, and workflow state rather than
replacing every source with another copy of its data.

For example, an HMI access case can reference the original sign-in evidence,
the reviewed HMI-to-controller relationship, the configuration used by the
assessment, and the approved procedure edition. Cosmos DB tracks the resulting
assessment, guidance review, and follow-up; the application performs the context
joins and policy checks.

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
