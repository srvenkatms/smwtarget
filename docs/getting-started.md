# WaterGuard - Getting started

*Cybersecurity investigation and response coordination for small water utilities.*

[Back to the WaterGuard overview](solution-accelerator-overview.md).

## Workspace sign-in

The dashboard opens **Signals** by default. Explicit view bookmarks, including
`/#investigations`, `/#security-review` and `/#process`, take precedence.
The sign-in explanation and button are grouped in the header; that same area
shows the authenticated session and sign-out action.

When the separately configured shared-session mode is enabled, sign in once to
WaterGuard, then navigate between the dashboard, investigations and
`/administration/` without another sign-in. The session expires after the earlier
of the access-token lifetime or one hour; it is not an unlimited Microsoft login.
**Sign out of WaterGuard** revokes the server session across these workspaces,
including copied cookies. Other Microsoft applications and the private local
HMI have separate sessions. A failed sign-out is reported as unconfirmed.

Being signed in does not grant workspace access. Evidence requires
`Evidence.Reader`, the delegated `Evidence.Read` scope and the existing
server-side utility reader assignment. Administration and investigations retain
their separate role, scope and utility-permission checks. Permission denial is
shown separately from session status; another sign-in does not grant missing
rights. An investigation-history outage likewise does not sign out an otherwise
authenticated user or imply that no incidents exist.

For `utility-demo-001`, the approved evidence policy can also bind
`role:Target.ApproverPublisher` to that utility in `EVIDENCE_READERS`. This uses
the existing **Target Approvers and Publishers** group's application role, not
Azure administrator status or a client-supplied group name. Members still need
the native `Evidence.Reader` role and delegated scope. Existing explicit-user
readers remain valid; approval-only members and other utilities gain nothing.
`infra/evidence-reader-group.bicep` adds only the existing API's reader role to
the existing publisher group, with explicit approval and tenant/subscription
guards; it preserves direct assignments. New group provisioning includes that
same reader association in `infra/entra/target-role-groups.bicep`.

The approved app rollout uses
`rollout_current_generation(..., enable_publisher_evidence=True)` separately
from worker, synthetic-data or session activation. It preserves all existing
reader entries and other settings, adds only the demo publisher-role entry and
verifies the resulting revision. Subsequent image rollouts retain the complete
policy in `settings.evidenceReaders`. When recreating hosting, pass the same
approved mapping as `evidencePortal.evidenceReaders` in the deployment manifest
(`evidenceReaders` in `infra/evidence-portal.bicep`); an empty
mapping retains only the original explicit reader. Neither the group association
nor the utility policy activates generation, monitoring or notifications.

The separately gated **Utility-Sync** implementation adds one logical synthetic
utility on the same lab infrastructure. After its authorized creation/review/
publication, Setup lists it alongside the original utility; selection loads only
that utility's configuration/status. This is not a rename of the demo utility or
new Entra-tenant provisioning. Its same-page simulation selection and
`/utilities/utility-sync/` evidence/Signals view retain exact utility/run scope.
An authorized shared publisher/reader group may access both; membership without
the native role, delegated scope and exact utility grant is insufficient.
The fresh draft has no real plant connections, inherited approval or procedures.
Its context must be explicitly approved before live processing can be activated.
See the [staged isolation and rollout requirements](../README.md#utility-sync-separate-logical-utility-shared-lab-infrastructure).

Shared-session mode is **off until its prerequisites and deployment are
independently approved and completed**. Existing credential-free browser-PKCE
deployments retain page-specific memory-only sessions and page-specific logout.
Committing this implementation does not change a deployed application's mode.

## Onboard a utility: registration and configuration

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
   licensing, retention and [costs](accelerator-costs.md). Keep credentials outside saved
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
   paths with a human-led walkthrough. Authorized
   deployment operations select the exact published configuration version and
   explicitly enable the worker and notification delivery. Saving or publishing
   settings alone does not start monitoring, send email or operate equipment.

Deployment evidence and operational run records belong in the linked lifecycle
and validation documents rather than being duplicated here.

## Shared-session deployment prerequisites

This is a staged, opt-in change, not an image-only authentication upgrade.
No new role, consent, credential or deployment is authorized by this document.

1. Independently verify the existing owned portal client, exact tenant and
   subscription, private portal origin, Entra/MFA policy and delegated API
   consent. After explicit approval,
   `infra/workspace-session-registration.bicep` declares the confidential
   Web callback at `<portal-origin>/auth/callback`; it does not add API roles,
   delegated consent, owners or a password. Review its Graph what-if/diff against
   the existing owned application. Preserve existing SPA redirects during
   migration. The legacy registration script deliberately rejects credentialed
   clients and must not be used to overwrite this configuration.
2. Separately approve creation/rotation of a confidential-client credential.
   Deliver it through the protected secret-provisioning process into
   `waterguard-workspace-client` in an owned private RBAC-enabled Key Vault in
   the managed data or retained-Target-secrets resource group. Credential issuance
   remains an external prerequisite, **not automated by the callback template**.
   `infra/workspace-session-credential.bicep` can store that credential in the
   existing private retained Target vault using an ARM secure parameter, expiry
   and credential-key metadata. Supply its secure parameter directly in memory
   through the protected deployment process, never an argument or disk file.
   This does not require adding a human data-plane role or changing the vault's
   network/RBAC policy. If the deployment identity is denied, stop rather than
   self-grant additional access.
   Do not put credential values in source, parameter files, shell arguments,
   browser storage or deployment receipts. Verify the app can reach that
   private vault and Entra token endpoints without broadening network access.
3. With the existing application identity already established, explicitly
   approve and preview `infra/workspace-session-foundation.bicep`. Its typed
   tenant/subscription guards restrict the deployment to Target. It declares
   `target/workspace-sessions` on the existing owned private Cosmos account,
   uses TTL-compatible consistent automatic indexing with only `/_ts/?`
   explicitly included and `/*` excluded, keeping session/token payload fields
   unindexed (Cosmos always indexes system `id` and `_ts` in consistent mode).
   It retains the one-hour default TTL and per-item TTL overrides and grants
   only point read/create/replace on that container. A separate secret-scoped
   role grants that identity read access to the named Key Vault secret. It does not activate
   sessions, workers, models, notifications or equipment actions.
4. Build and verify the image before a separately approved application rollout.
   Set `enableWorkspaceSession=true` and a **version-pinned Key Vault URI**
   in `workspaceSessionClientSecretUri`; application settings use
   `EVIDENCE_WORKSPACE_SESSION=true` and the protected
   `EVIDENCE_WORKSPACE_CLIENT_SECRET` secret reference. The Python rollout
   helper's explicit `workspace_session_secret_uri` option produces the bounded
   activation diff and cannot combine this with worker/Sentinel/synthetic
   activation. Normal image-only rollouts preserve the existing reference
   without retrieving its value. Fresh recreation first establishes the base
   application identity, then its foundation grants, then enables sessions;
   initial deployment cannot assume a not-yet-created identity has secret access.
5. After approved deployment, verify real Entra login, permission-denied and
   unavailable-source states, reload/navigation across workspaces, CSRF denial,
   expiry and global sign-out. Local tests and Bicep compilation do not establish
   tenant consent, credential validity, live network reachability or acceptance.

The browser receives only an opaque Secure/HttpOnly/SameSite cookie and
same-origin CSRF metadata, never a bearer token in shared-session mode.
MSAL performs the server-side authorization-code flow. Login correlation expires
after ten minutes; conditional Cosmos revisions prevent callback replay and
prevent sign-out during exchange from being undone by a late callback.
No refresh token is retained. Private storage/identity failures fail explicitly;
there is no memory-only or public-store fallback.
Authenticated requests use a primary conditional patch to confirm a live session so a
stale Cosmos replica cannot restore revoked access. These bounded authentication
metadata writes do not extend absolute session expiry or write utility evidence.
Parallel readers do not compete over revision ETags. OAuth exchanges, sign-out
acknowledgements and business actions are not automatically replayed.

Session records contain sensitive transient authentication material, not
retained utility evidence. They expire and should **not** be exported/restored
with evidence backups. Destruction/recreation of the managed session container
invalidates existing sessions; users must sign in again. Credential rotation and
reprovisioning must re-establish approved protected references and scoped grants,
not restore old session tokens.
Account-level Cosmos backups may still include transient records under the
account's backup policy. Any account restore must discard/recreate the session
container before the application is enabled, rather than revive backed-up logins.
