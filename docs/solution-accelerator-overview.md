# Small Water Systems Cybersecurity Solution Accelerator

## Positioning

**An evidence-to-guidance reference accelerator for small water systems: connect
utility telemetry and reviewed knowledge to cited cybersecurity assessments,
approved procedure retrieval, and human-reviewed response coordination.**

The solution is intended to help a small utility answer:

- What access or security concern was actually observed?
- Which known assets and operational relationships are relevant?
- What do the available historical plant observations show, and what is missing?
- Which approved procedure applies, and who must review the next decision?

It is a starting point for engineering and validation, not a managed security
service, a compliance certification, or an autonomous industrial control system.
It is independently maintained, not a Microsoft-published/supported accelerator.

### Short repository description

> Azure-based cybersecurity reference accelerator for small water systems,
> combining utility evidence, reviewed asset context, and version-pinned AI
> agents for cited assessments, approved procedure guidance, and human review.
> Infrastructure as code; no cloud control of equipment.

## Business problem and intended users

Small water systems may rely on a small operations team and external technical
support rather than a dedicated security operations center. Relevant evidence
can be scattered across local HMI logs, process observations, endpoint and
network records, equipment inventories, and operating procedures.

The objective is to connect that evidence without turning every access failure
into an attack claim or every security concern into an assertion of plant impact.

| User | Intended outcome |
|---|---|
| Plant operator | Review the concern, relevant observations, and complete approved procedure without surrendering local control |
| Utility manager / incident owner | Understand status, missing information, human decisions, and follow-up responsibility |
| Security analyst or service provider | Review source-cited access/security evidence and bounded historical operational assessment |
| Authorized utility administrator | Publish reviewed context/procedures and configure scoped access, retention, and runtime gates |
| Deployment engineer / partner | Adapt the reference implementation through reviewed IaC and utility-specific onboarding |

The current deployment validates one lab utility, not a production multi-tenant
service or automatic onboarding of arbitrary utilities.

## Solution experience

The product framing is **configure -> observe -> assess -> review**, not
"a collection of VMs" and not a general-purpose chatbot.

| Surface | User experience | Current boundary |
|---|---|---|
| Utility administration | Review inventory, mappings, limits, recipients, and procedures; save, approve, and publish versions | A saved draft is not active policy; permissions and exact versions are enforced |
| Evidence and process view | Read authorized cloud observations, source coverage, and freshness | Not the local HMI; stale data must not appear live |
| Security investigations | Open the case, inspect processing stages and timeline, review citations and procedure guidance | Viewing does not start inference, acknowledge findings, or resolve an incident |
| Local operator HMI | Authenticate locally, observe actual PLC reads, and separately authorize local actions | No cloud agent credentials, write tool, or automatic equipment action |

General conversational exploration across a corpus is a possible future
experience, not an implemented screen or a prerequisite for the current case flow.

## Capability layers

### 1. Connect and retain evidence

Collect read-only PLC observations and authenticated HMI audit through the
segmented edge collector/relay. Join supported selected host/network/security
sources through scoped readers. Keep observations, ingestion time, source
identity, missing coverage, and replay/freshness limitations explicit.

Log Analytics holds selected telemetry/history. Native Defender evidence remains
in Microsoft-managed services unless a supported export is configured; it is not
an ordinary evidence database provisioned by this accelerator.

### 2. Establish reviewed utility knowledge

Inventory, relationships, tag mappings, limits, and operating procedures must
become reviewable, versioned artifacts, not implicit model instructions.

There are two distinct existing paths:

- **Document candidates:** bounded text/Markdown/DOCX extraction identifies known
  references and retains source/chunk hashes and offsets. These candidates are
  unapproved and are not an indexed corpus or runtime guidance.
- **Approved procedures and context:** explicitly authorized human review and
  publication produce exact-version approved Blob documents and reviewed
  Cosmos-backed configuration/context. Only published permitted references may
  enter the case's grounded guidance.

The explicit POC self-review grant records real author/reviewer identity and
labels self-review truthfully; it does not claim independent review.
See [document candidates](document-knowledge.md) and
[approved procedure management](evidence-portal.md#approved-procedure-management).

### 3. Ground assessments through Utility IQ

Utility IQ is the project's scoped semantic join over reviewed utility context,
relationships, tag mappings, bounded historical evidence, and approved procedure
references. Its purpose is to establish what evidence means for this utility,
while preserving scope, effective time, source hashes, and missing information.

It is **not Microsoft Foundry IQ**, a newly deployed knowledge platform, a
generic semantic-search service, or a reason to copy all telemetry into Cosmos.
The existing Search index foundation is not proof of a populated approved corpus.

### 4. Run specialized, bounded advisory stages

| Role | Responsibility | Must not claim or do |
|---|---|---|
| Monitoring triage | Interpret an evidence-supported access/process concern with reviewed utility context | Generic autonomous cyber investigation or proof of compromise |
| Historical plant assessment | Assess bounded observations before/during/after a case and report evidence limitations | Current safety, cyber causation, or missing-data-as-normal |
| Operator Coach | Select and prioritize complete approved procedures with exact references | Invent operating steps or operate equipment |
| Response Coordinator | Prepare cited advisory case briefs and human follow-up suggestions | Fabricate ownership/approval, send unapproved messages, or resolve cases |
| Exposure Assessor | Review supplied historical coverage/context and preserve deterministic visibility gaps | Active scanning, exploit validation, or a complete vulnerability assessment |

The current runtime uses pinned, tool-free Foundry prompt agents and custom
durable case/reservation controls. It does not use Microsoft Agent Framework
merely because a reference accelerator does. A configured definition or a
synthetic contract check is not proof of a fresh all-stage live execution.

Native Sentinel/Defender/Perception findings and investigation capabilities
remain separate, source-authoritative integrations with their own permissions,
licensing, supported interfaces, data-scope, and acceptance gates. They must not
be replaced by a custom agent pretending to be the native cyber investigator.

### 5. Review and operate safely

Humans review the case, evidence, complete procedure, and advisory outputs.
Versioned audit records distinguish a proposed brief, a human acknowledgment,
approved response, notification transport status, and actual equipment action.
None is automatically proof of another.

Cloud access is read-only with respect to the plant. Existing private networking,
scoped identity, deployment guards, activation windows, cost review, independent
parking checks, and exact-scope destruction remain part of the accelerator.
Not every licensing or tenant approval can be automated through IaC.

## Golden-path business scenario

**Scenario: repeated failed sign-ins on the local HMI.**

1. The owner authorizes a bounded real test and the administrator verifies actual
   collection, published knowledge, pinned agent readiness, and shutdown safeguards.
2. The user manually creates five local HMI 401s within five minutes.
3. The actual ingested events are cited by a fresh audit-derived case.
4. Monitoring triages the concern. Coach can supply security-only procedure
   guidance without waiting for historical plant analysis.
5. After the required actual observation window, historical assessment uses
   available evidence; Coordinator and Exposure add bounded advisory results.
6. A human reviews the real results and missing evidence, records acceptance,
   and the administrator verifies shutdown.

This path does not require inventing a Perception report. It also does not
accept native Sentinel incident routing or a Defender investigation by proxy.
The [UI lab guide](real-ui-e2e-lab-guide.md) supplies the detailed actions,
acknowledgments, source checks, and stop conditions.

**Readiness:** deployed foundations, approved procedure publication/retrieval,
agent-definition readback, and individual checks are recorded. The fresh
owner-triggered, all-five-stage UI acceptance remains pending. Documentation
work does not resume the parked site or enable model calls/email.

## Reference patterns and deliberate differences

The two user-supplied repositories were reviewed for framing and design patterns.
This project uses original domain-specific documentation; their code, images,
deployment machinery, and service dependencies are not imported by this change.

| Reference pattern | Application to small water systems | Status / difference |
|---|---|---|
| [Content Processing Solution Accelerator](https://github.com/microsoft/content-processing-solution-accelerator): extract, map, evaluate, save; cross-document summaries and gap analysis | Turn inventories, topology documents, and SOPs into traceable review candidates, validate references/schema, then authorize versioned publication | Bounded extraction and governed context/procedure paths exist; multimodal OCR, Azure AI Content Understanding, automatic cross-document analysis, and extraction confidence scoring are not implemented |
| Content Processing: visible workflow stages and human validation | Show evidence intake, triage, assessment, guidance, gaps, and review status per case | Existing case/status surfaces and durable reservations; no claim of the upstream Agent Framework workflow engine |
| [Conversation Knowledge Mining Solution Accelerator](https://github.com/microsoft/Conversation-Knowledge-Mining-Solution-Accelerator): grounded exploration and insights across unstructured/structured sources | Ground explanations in reviewed utility relationships, historical observations, and approved documents | Utility IQ and case-specific retrieval exist; no general chat, SQL analytics layer, Foundry IQ integration, or LLM-planned dashboard is implied |
| Both: clear overview, business scenario, architecture, deployment path, and supporting documentation | Present a reusable solution with a concrete operator journey and explicit readiness | Adopted in this README/overview; no one-click deployment or `azd up` support has been added |

The Conversation Knowledge Mining repository's current overview describes Search
and SQL-backed exploration; its mention of Foundry IQ does not establish that
this repository implements the same product or architecture.

## Deployment and customization

Use the [Phase 1 lifecycle](phase-1.md), not either reference repository's
deployment commands. Current tooling is Bicep/Python and guarded GitHub Actions.
Preserve the exact authorized tenant/subscription and environment scope.

Adaptation to another utility requires reviewed identities, inventory and
relationships, source connectors, mapping/units/limits, procedures, access
assignments, retention/backup policy, recipient authorization, and acceptance
evidence. Do not copy the existing lab's identities, approvals, or incident data
as if they were valid for a new utility.

Production OT onboarding additionally needs site engineering and operational
approval; the Azure-emulated OpenPLC environment is a reference test source,
not a drop-in connector to arbitrary field PLCs.

## Remaining accelerator-productization work

This is a roadmap, not a commitment that these features exist or permission to
provision them:

1. Complete the fresh real UI-to-agent acceptance and preserve its actual evidence.
2. Finish outstanding lifecycle/recovery and access acceptance, with tested
   export/restore and clear retained-data costs.
3. Generalize and validate utility-specific onboarding without weakening
   environment isolation or copying approvals across utilities.
4. Evaluate optional richer content extraction, approved-corpus indexing, and
   conversational exploration against provenance, review, safety, and cost gates.
5. Complete production operating guidance, sustained-load/resilience evaluation,
   security/licensing prerequisites, support ownership, and release criteria.

There is no claim of production readiness, compliance, comprehensive attack
detection, or quantified efficiency gains without supporting acceptance evidence.
