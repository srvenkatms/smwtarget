# WaterGuard - Model-only migration plan

*Cybersecurity investigation and response coordination for small water utilities.*

Status: implementation and rollout authorized December 23, 2026. Source now
contains the Decision adapter, five Sol-compatible Responses agents and pinned
model IaC. Merge, build and deployment are requested; completion requires
separate actual build/deployment receipts. Live use-case acceptance remains
deferred to the cases already listed in the Generate test data UI. Do not
generate a separate evaluation suite or invoke deployment-smoke scenarios.
The accompanying [system-instruction reference](agent-system-instructions.md)
matches the current source policies.

## Implemented source and deployment boundary

Monitoring uses the Microsoft Decision resource API and an exact SHA-256 pin
of its application-packaged policy, not a fictional immutable Foundry agent
version. The five generative roles retain actual published immutable Foundry
versions. Monitoring performs at most two application-owned process IQ reads:
the admitted current window and, when supplied, the separately admitted
incident process window. Native security findings remain independently retained.
The existing broader bidirectional investigation requirement is not claimed complete.

Decision input, including policy/questions, is losslessly packed and capped at
32,000 UTF-8 bytes as a conservative upper bound below its 32K token context.
The existing IQ byte/read caps remain enforced. Over-budget or invalid results
fail explicitly; evidence is never truncated. Typed probabilities are validated,
but their scores are not workload-calibrated. No automatic control or newly
invented probability threshold is introduced.

The five Sol roles use `medium` reasoning and **8,192 total output tokens per
call**, including reasoning tokens. This is an explicit increase from the old
900-2,000-token allowances; existing visible JSON limits, byte caps, call counts,
activation windows and daily limits do not increase. Incomplete responses fail
explicitly. Opaque encrypted continuation state is retained only for authorized
tool continuation, not shown as reasoning text.

IaC retains `target-monitoring-mini` for explicit rollback and declares the two
new version-pinned Global Standard deployments in the existing West US 3
account, capped at 50 capacity units each. This is pay-as-you-go throughput, not
provisioned throughput. Sol pricing is not inferred from the old Luna estimate.
Model deployment writes are serialized because the provider takes an
account-level lock even for separate deployment names.
The Decision inference grant contains only the provider-advertised
`Microsoft.CognitiveServices/accounts/OpenAI/decisions/write` operation and is
scoped to the owned Foundry account and existing portal identity.

Recreate through the Monitoring foundation/model IaC and reconcile the five
generative agent definitions with `cyber-impact-agent.bicep`; publish the
separate incomplete-history Cyber Impact version as before. Decision policy is
copied into the runtime by `site/Dockerfile`. The old
`monitoring-agent-update.bicep` entry point explicitly rejects Decision prompt
publication. Select the compatible image and actual published versions together.
Preserve the previous image and runtime settings for an explicit rollback;
there is no automatic model fallback. Private registry/VPN access is required
for image publication; never turn on public registry access to complete a rollout.

The remaining sections preserve the original design rationale and migration
checklist; proposed wording below is not a live deployment inventory.

## Scope and proposed mapping

Use Microsoft-Decision-1.1 for Monitoring and a GPT-6.1 reasoning model for every
other repository-owned agent. For this plan, interpret the unspecified GPT-6.1
variant as **GPT-6.1 Sol** (`gpt-6.1-sol / 2026-09-29`), rather than silently
choosing Terra or retaining the older GPT-6 Luna design.

| Agent | Proposed model and version | Interface |
|---|---|---|
| Monitoring | `Microsoft-Decision-1.1 / 1` | Microsoft Decision API; application-owned evidence preparation and result adapter |
| Historical Plant Assessment | `gpt-6.1-sol / 2026-09-29` | Existing version-pinned Foundry prompt agent through Responses, with bounded IQ tools |
| Cyber Impact Assessment | `gpt-6.1-sol / 2026-09-29` | Existing version-pinned Foundry prompt agent through Responses |
| Operator Coach | `gpt-6.1-sol / 2026-09-29` | Existing version-pinned Foundry prompt agent through Responses |
| Response Coordinator | `gpt-6.1-sol / 2026-09-29` | Existing version-pinned Foundry prompt agent through Responses |
| Exposure Assessor | `gpt-6.1-sol / 2026-09-29` | Existing version-pinned Foundry prompt agent through Responses |

This includes Cyber Impact Assessment even though the earlier overview's
four-role generative-model table did not list it. Microsoft-managed Perception
is outside this repository's model selection; do not activate it or claim to
replace its underlying model.

Current source baseline:

- All six JSON manifests select `target-monitoring-mini`.
- `infra/monitoring-model-deployment.bicep` declares that alias as
  `gpt-4.1-mini / 2025-04-14`.
- The existing Monitoring adapter calls the project Responses API using
  `agent_reference`; it expects generated JSON and application-hosted tool calls.
- The architecture/cost documents still describe a proposed GPT-6 Luna design.
  Their historical availability observations are not evidence of GPT-6.1
  capacity or pricing.

## Important compatibility difference

**Decision 1.1 is not a drop-in generative model replacement.** Microsoft
documents a separate resource-level
`/providers/microsoft/v1/systemone` endpoint with `state` and typed `questions`.
It returns choices/probabilities or numerical scores, not a written explanation
or the existing four-field Monitoring response. It cannot be assumed to run the
current prompt agent's Responses tool loop.

The minimum implementation must therefore change Monitoring's model adapter
and evidence-read orchestration, not just its JSON `model` string. Keep its
existing external result shape and safety checks. Do not silently add an extra
generative Monitoring agent or a second inference call to manufacture a
narrative. If a rich new Monitoring explanation is required beyond a truthful
application-rendered summary, treat that as a separately agreed addition;
existing investigation agents can continue their existing roles without
automatically introducing a new handoff.

## Planned implementation

### 1. Declare two pinned model deployments

Extend the existing Bicep model declarations and update/foundation entry points
to declare separate Microsoft and OpenAI model deployments. Proposed aliases:
`target-monitoring-decision-1-1` and `target-reasoning-6-1`. Keep explicit versions
and disabled automatic version upgrades. Do not rename or overwrite the old
deployment in place.

Keep the existing tenant/subscription/resource-group guards. The existing
resource region is West US 3; do not silently move it, create a second region,
change deployment locality or assume that a catalog listing reserves capacity.
Validate the exact model/version, supported SKU, subscription quota, capacity,
deployment API and region/data-zone constraints before any later provisioning.
The earlier Decision/Luna read-only observations do not cover GPT-6.1.

Use the existing managed identity. Determine the minimum resource-scoped
Decision inference permission and token audience for the Microsoft endpoint;
the existing project Responses permissions alone are not proof of Decision API
access. Do not add broad tenant roles, API keys, public access or unrelated
network changes.

### 2. Add the Decision-specific Monitoring adapter

Reuse validated utility/configuration/context bindings, observation provenance,
coverage/freshness checks, source hashes and deterministic limit checks.
Translate the current assessment task into bounded typed decision questions
with explicit criteria, supported outcomes and explicit uncertainty handling.
Define the adapter contract for both ordinary plant evaluations and the
separate admitted failed-login security-signal input.

Move the current model-selected read steps to bounded application orchestration
where necessary: Decision 1.1 does not perform the existing IQ function-call
exchange. Preserve current/incident window authorization, configured assets,
source-family permissions, required incident process reads, coverage gaps and
the current maximum of two IQ reads. The security-signal path must still make
no IQ reads. Do not widen queries or enable new data sources.

Use the owned resource endpoint and documented Microsoft Decision Entra token
audience, rather than sending the new request to the project Responses route.
Validate every returned question/answer and score; define handling for missing,
invalid, ambiguous or low-confidence results. Calibration and activation
thresholds require later representative evaluation, not invented constants.
Model scores cannot override required evidence/coverage checks.

Preserve the external `outcome`, `severity`, `summary`, `evidenceIds` contract,
derived gaps and the independently retained security decision. Construct
citations only from the actual admitted input records; never present Decision
as having authored citations or a prose rationale. Produce a clearly
application-rendered summary from validated results and evidence, not an
invented model explanation. A failed call or unsupported result must remain
explicit and must not become a no-concern result.

Budget the complete Decision input, including questions and instructions,
against its documented 32K-token context limit. This token limit is distinct
from the application's existing byte limits. Preserve evidence using lossless
packing where supported; fail explicitly if it cannot fit, rather than
truncating observations or raising limits silently.

### 3. Switch all five generative agents to GPT-6.1 Sol

Update the model deployment alias in:

- `config/plant-assessment-agent.json`
- `config/cyber-impact-agent.json`
- `config/operator-coach-agent.json`
- `config/response-coordinator-agent.json`
- `config/exposure-assessor-agent.json`

Preserve each agent's role, instructions, tool allowlist, output schema,
citation requirements, procedure selection and human-review boundaries.
Remove `temperature: 0` where unsupported by the selected reasoning model.
Propose one explicit `medium` reasoning-effort setting, subject to the selected
model and Foundry agent/request configuration actually supporting it; do not
add undocumented manifest fields or per-role model routing.

Make only the required Responses compatibility changes. Existing adapters
often require exactly one output message; reasoning models can also return
reasoning items alongside the final message or function call. Accept only the
documented item types, validate the final structured result, and preserve
opaque provider reasoning items for tool continuation only when required and
supported. Do not expose or log internal reasoning text. Retain the current
stateless/privacy posture, allowed tools, call counts and transcript caps.
Unexpected output or budget overflow still fails explicitly.

The current total output caps range from 900 to 2,000 tokens for these roles.
Reasoning tokens also consume that allowance. Do not assume those caps are
adequate, silently raise spending limits or mistake an incomplete response for
a valid result. Select bounded total-token budgets and reasoning effort during
the later compatibility review while preserving visible JSON size limits;
any required budget increase must be explicit before activation.

### 4. Keep publication, runtime selection and rollback consistent

Update the existing reconcile/lifecycle configuration only as necessary to
distinguish the Decision deployment from version-pinned generative agents.
Do not attempt to reconcile the old generative Monitoring manifest as a
Decision-backed prompt agent without actual provider support.

Before any later activation, publish immutable versions for the five changed
prompt agents and select their corresponding runtime pins with the compatible
application image and Decision configuration. Do not manufacture version IDs
or update a pin before publication. Keep the previous image, agent pins and
model deployment available for an explicitly selected rollback; no automatic
silent model fallback.

Update directly related model references in the architecture, evidence-portal,
cost and lifecycle guidance when implementation occurs. Keep dated historical
observations intact and distinguish the new proposal from actual deployment.
Do not carry GPT-6 Luna token prices forward as GPT-6.1 Sol prices.

## Verification gates for later implementation

These are planned checks, not completed tests:

1. Compile affected Python and Bicep, validate manifests and regenerate the
   local prompt reference if any source instructions change.
2. Update focused adapter/contract tests for Decision answer mapping,
   source-bound citations, retained security status, bounded IQ preparation,
   reasoning response items, tool continuation, incomplete responses and
   explicit budget failures. Do not execute tests while the user's deferral
   remains in effect.
3. Before any separately approved deployment/inference, verify model availability,
   required identity permissions, region/locality, quota, price and bounded token
   budgets. Then obtain the required authorization for paid calls and live
   acceptance; a source build is not live acceptance.

## Explicitly unchanged

No new workflows, agents, triggers, dashboards, case behavior, notification
rules, control permissions, automatic remediation or Perception enablement.
No scope expansion to implement the full bidirectional investigation
requirement during a model-only migration. Preserve that requirement, but do
not claim it is completed by choosing different models.

Source changes alone are not evidence of a merge or successful deployment.
Live version pins, ready app revision and image digest must be read back after
the authorized rollout. Do not equate this checklist with completed acceptance.

## Sources checked December 23, 2026

- [Microsoft-Decision-1.1 API, typed questions, model/version and authentication](https://learn.microsoft.com/en-us/azure/foundry/foundry-models/how-to/use-foundry-models-microsoft-decision)
- [Microsoft-Decision-1.1 model catalog](https://ai.azure.com/catalog/models/Microsoft-Decision-1.1)
- [GPT-6.1 Sol catalog: version 2026-09-29 and reasoning capabilities](https://ai.azure.com/catalog/models/gpt-6.1-sol?capabilities=agentsv2)
- [Azure-sold model catalog and supported APIs](https://learn.microsoft.com/en-us/azure/foundry/foundry-models/concepts/models-sold-directly-by-azure)
- [Reasoning-model output tokens, incomplete responses and tool continuation](https://learn.microsoft.com/en-us/azure/foundry/openai/how-to/reasoning)
