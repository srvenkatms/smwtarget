# Small Water Utility Target

Reproducible **Phase 1** infrastructure and utility-site software, with an
Azure-emulated water plant and private evidence collection. **Not deployed or
live-accepted.** Deployment is intentionally gated on full cost approval,
region/quota review, tenant access and actual identity/security prerequisites.

Four VMs provide the plant (actual OpenPLC plus simulated equipment), separate
local HMI, Windows operations desktop and **one** DMZ collector/relay host.
Bicep declares the firewall, two VPN gateways, private networking/ingestion,
scoped identities, host/resource diagnostics, evidence/context stores and
deterministic monitoring. Business PC is real-site context, not another VM.
Cloud collection cannot issue equipment commands; local operators control the PLC.

Start with [Phase 1 scope, prerequisites, lifecycle and acceptance](docs/phase-1.md)
and [the scope image](docs/reference/phase-1-scope.png).
[Target architecture](docs/target-architecture.md) preserves the full **future**
design; Utility IQ reasoning/query, advisory agents/portal, Foundry and Perception
are **not** implemented/enabled in Phase 1.

`infra\` contains Bicep; `site\` contains the pinned PLC and Python runtime;
`scripts\` provides guarded lifecycle, verification and reviewed seed/index
publishing; `.github\workflows\validate.yml` checks offline code and real OpenPLC.
Preferred candidate region is West US 3. The user confirmed **$1,500 per month**;
this is not authorization to deploy, exceed the budget or downgrade security.
The partial always-on retail baseline already leaves little room for required
services. Full cost approval remains outstanding.

Copied source documents (`docs/architecture.md`, `docs/acceptance.md`,
`docs/operations.md`, the source README and attack-path DOCX under `docs/reference`)
describe **legacy Route A/B reference labs**, not Target deployment manifests or
current acceptance. Original source documents and the scope screenshot are
preserved. The original Level 1 build-requirements DOCX is **unavailable and was
not copied**. Runtime reuse/provenance is documented in [NOTICE](NOTICE).
