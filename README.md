# Small Water Utility Target

Reproducible **Phase 1** infrastructure and utility-site software, with an
Azure-emulated water plant and private evidence collection. **Not deployed or
live-accepted.** Deployment is intentionally gated on
region/quota review, tenant access and actual identity/security prerequisites.
The user has approved full deployment and waived the cost ceiling for a
disposable lab; the $1,500/month budget remains an alert, not a hard cap.
This does not mark unknown security prerequisites or live acceptance complete.
Full rebuild staging now supports generation-specific private workspaces, avoiding
silent recovery of old evidence. Declarative custom VPN application/group setup
is provided for an authorized Entra application administrator. After the user
activated that role, the custom VPN app and its two approved human-group
assignments were deployed and independently verified. Live VPN/MFA sign-in
and full four-VM teardown/recreation acceptance remain unverified.
An approved, separately gated [foundation-only trial](docs/phase-1.md#approved-foundation-only-trial)
does not authorize the four utility VMs or mark those full-lab gates complete.
The first trial was rejected by Azure template validation. A separately approved
fresh trial reached partial networking creation but failed Azure prerequisites;
recovery teardown verified the disposable groups/budget absent. Neither achieved
live acceptance. A third approved trial progressed further but failed Cosmos
assignment ordering, the site VPN ASN and DCR linked-workspace authorization.
Automatic teardown and independent readback verified cleanup. Ordering/ASN
fixes are now in source. The user subsequently approved workspace-only DCR
authorization, staging, integration and one fresh bounded foundation trial.
The staged implementation creates only the private workspace first and waits
for an administrator's exact-workspace grant before continuing. It does not
expand subscription-wide key access or enable the four utility VMs.
That approved trial successfully applied the scoped grant but stopped at a
role-metadata verification bug before full foundation creation. Automatic
cleanup and independent readback verified removal; the source fix is published
separately and another paid trial requires fresh approval.
The next explicitly approved attempt failed before foundation creation because
its approval tag exceeded Azure's length limit. Cleanup was verified; the
preflight now checks that limit before spending.
The following trial created the foundation successfully but stopped at a
false human-VPN configuration check; cleanup also exposed a cross-group NIC
dependency. Source fixes address both. Recovery cleanup verified all three
managed groups and budget absent at 2026-11-22 19:06:52 UTC. Private foundation
acceptance and the four-VM live site remain unverified.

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
The reusable **Bicep build** workflow (`.github\workflows\bicep-build.yml`) runs
the checksum-pinned compiler in GitHub Actions for all ten deployment entry
points. CI invokes it on pushes; provisioning invokes it before Azure bootstrap
with mandatory artifact publication, then deploys the same commit/hash-verified
compiled ARM templates on both runners. Build-only CI does not upload artifacts.
Building requires no Azure credentials and creates no Azure resources.
Compiled-template artifact publication was subsequently verified by actual
Actions runs. Publication of the much larger container-image archive remains
unverified; the foundation-only trial does not build or publish that archive.
The selected routine shutdown mode is **deallocate only the four utility VMs,
then resume them without rebuilding the network**. Firewall, both VPN gateways,
disks and evidence stores remain and continue billing. See
[VM-only pause/resume](docs/phase-1.md#vm-only-pause-and-resume).
Full teardown/recreation from IaC remains available. The manual
`.github\workflows\environment.yml` entry point orchestrates provision/teardown,
but requires owner-authorized OIDC/private-runner setup and all deployment
gates. Foundation creation and teardown have run; the complete four-VM site
has not yet passed live acceptance.
See [disposable lab operation](docs/phase-1.md#disposable-lab-operation).
Fresh rebuild preflight blocks soft-deleted Log Analytics workspaces instead
of silently recovering old logs. Same-name recreation can require the 14-day
recovery window to expire; no permanent purge is performed.
Preferred candidate region is West US 3. The user confirmed **$1,500 per month**;
this does not authorize exceeding the budget or dropping other security requirements.
The [actual-default cost estimate](docs/phase-1.md#actual-default-indicative-monthly-estimate-2026-11-19)
for the selected D2s_v4 planning defaults, including the vault endpoint/DNS, is **$1,950.05/month before usage/security licensing**, above that limit;
the same-region modest-usage scenario is **$2,032.54/month** before
security add-ons and other unresolved costs.
[On-demand scenarios for the selected VM plan](docs/phase-1.md#selected-vm-plan-disposable-lab-cost-scenarios-2026-11-19)
price full teardown/rebuild with D2s_v4 VMs, billing-granularity
reserves and explicit outstanding external/license costs. Those historical
estimates do not account for the newly selected retained-infrastructure pause
mode; the user's disposable cost-ceiling waiver is not a hard cap.
The user selected four D2s_v4 VMs and subsequently requested
deployment with owner-triggered manual authorization instead of independent
GitHub Environment review. This does not mark unverified cost/security prerequisites
as complete; their manifest flags remain unchanged.
The selected [temporary management runner](docs/phase-1.md#temporary-management-runner)
has bootstrap/cleanup IaC and a per-attempt workflow, reusing the existing
firewall/VPNs with no peering or standing runner identity. It is an extra
short-lived management VM, **not a fifth utility VM**. Hosted control-plane jobs
create/remove it; private publishing runs on that one-job host. Dedicated
GitHub App/OIDC configuration and generated bootstrap credentials are now
established. User-authorized custom subscription deployment roles are also
configured. Actual Actions token exchange is verified. Full reviewed inputs,
effective private publisher access and tenant MFA acceptance remain outstanding.
It is **not deployed or live-validated**. Earlier retained-runner proposals are
historical, unselected alternatives, not required always-on charges.

The [authentication bootstrap](docs/phase-1.md#one-time-authentication-bootstrap)
declares a separate, retained Actions identity and exact owner/commit-bound
OIDC trust in Bicep. It grants **Reader only**, not permission to deploy the lab.
The user approved using the existing Azure login for this one-time bootstrap;
normal lab deployments still run through Actions. Generated repository
credentials have Windows CurrentUser-encrypted local recovery material, which
is not an independent backup or a verified external-secret restore policy.
The dedicated runner App is installed only on this private repository, with
Administration write and Metadata read; its API access was verified without
registering a runner or creating a lab VM.
After a separate explicit permission decision, `infra\deployment-access.bicep`
granted exact resource-operation management and conditioned runtime-role
delegation for the allowed subscription. These are **subscription-wide
permissions**, not an Azure-enforced boundary around the three lab groups.
No Owner/Contributor, tenant role or managed-identity trust-write grant was made.

Copied source documents (`docs/architecture.md`, `docs/acceptance.md`,
`docs/operations.md`, the source README and attack-path DOCX under `docs/reference`)
describe **legacy Route A/B reference labs**, not Target deployment manifests or
current acceptance. Original source documents and the scope screenshot are
preserved. The original Level 1 build-requirements DOCX is **unavailable and was
not copied**. Runtime reuse/provenance is documented in [NOTICE](NOTICE).
