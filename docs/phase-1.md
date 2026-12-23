# WaterGuard - Phase 1 implementation and lifecycle

*Cybersecurity investigation and response coordination for small water utilities.*

**Status: implementation exists; the four-VM site is not live-accepted.**
Historically, the user approved full deployment in West US 3, confirmed the
**$1,500 monthly** alert budget, and separately waived the disposable cost ceiling.
The later decision retains that budget and holds new deployment: see
[on-demand planning and recovery inputs](#on-demand-planning-and-recovery-inputs).
Alerts are not a hard spend cap, and no security reductions are authorized.
Provider registration, scoped permissions and exact-source Actions trust have
been staged explicitly; none substitutes for live acceptance.
Run `45258059966` completed the actual foundation, including Sentinel onboarding,
published both tested images privately, and deployed all four utility VMs.
Both intended-identity private recovery checks and all three Linux software
activation commands succeeded. Its Search initialization error was repaired.
Finalizer `45277096215` actually initialized the Search schema, published the
immutable reviewed Blob/Cosmos context, and passed inventory/private DNS/TLS and
operator hostname checks. All three exact syslog transport repairs subsequently
completed, and the edge collector/relay passed actual health inspection.
The boundary and HMI errno 13 failures were subsequently repaired without
changing the hosts' privileged-port threshold of 1024. Actual 23:35Z inspections
returned fresh OpenPLC readings, certificate-verified HMI HTTPS, healthy edge
processes, and PID1 UID/GID 10001 with only NET_BIND_SERVICE and no-new-privileges
on both listeners. Finalizer `45293984649` subsequently passed actual private
cloud queries at 2026-11-24 00:21Z: recent plant/HMI-health records, all four
heartbeats, all three Linux Syslog sources and Windows events. Its temporary
VM/NIC/disk/registration cleanup succeeded. Human and fault/lifecycle acceptance
remain pending. Bootstrap activation alone is not service-health or ingestion acceptance.
Operator configuration `45298709946` subsequently installed only the reviewed
public CA on Windows and passed a normal certificate-validated HTTPS request
from that desktop to the HMI. No browser warning bypass or private-key/password
transfer was used; human sign-in was explicitly false in its saved receipt.
The example manifest remains deliberately blocked; protected approved inputs
are separate. Native security coverage, human
VPN/RDP sign-in and full teardown/recreation acceptance remain unproven.

Runner readiness executes the pinned listener's version and configuration help
as `targetagent`, the same account used for registration and service execution.
Root startup can create root-owned `_diag` files after installation ownership
was established and prevent the unprivileged listener from starting. Real Ubuntu
CI exercises the secret-free configuration path and repeated startup under the
service account, not just a successful root version check.
The minimal Ubuntu image also installs the distribution's `python-is-python3`
package and verifies the `python` launcher before registration. Real package CI
imports the private job's pre-install authorization/template modules without
pip dependencies or `setup-python`; it does not forge deployment authorization
or claim actual private endpoint acceptance.
The same listener check supports both root guest-agent execution and the
unprivileged private job, without nested `runuser` or additional sudo grants.
Image publication uses the existing protected preparation gate while private
backup equality is still pending; otherwise publication would deadlock before
the stopped intended-identity VMs exist. It does not mark backup verification
complete, grant runner secret reads or permit utility activation.

The next full attempt exposed concurrent Log Analytics metadata writers:
Sentinel onboarding and the AMPLS workspace association ran in parallel, and
Azure rejected the latter with `Conflict: newer data exists`. Evidence-table
creation, Sentinel onboarding and workspace private-link association are now
explicitly serialized in Bicep. Compiled-artifact validation rejects a missing
ordering dependency before Azure login.

For this class of **failed foundation before any VMs exist**, owner-dispatched
provision supports `foundation_reference=<original-run-id>-<attempt>`. It
preserves the original workspace rather than tearing down healthy networking.
It verifies the original failed owner/main/private run, its successful
approval-bound workspace bootstrap, the same failed foundation-only ARM
parameters, all three owned approval-matching groups, zero VMs, the single
original workspace, and the already-approved scoped grants. Successful
environments, active/foreign runs, another attempt/workspace/approval, existing
VMs or missing grants block recovery. No grant is expanded or workspace purged.
New image artifacts, temporary runner, private-equality receipt and activation
remain bound to the new dispatch; only workspace naming retains the original
foundation generation. All normal approval and private-identity gates remain.
Original-run inspection uses the bootstrap job's ephemeral repository
`GITHUB_TOKEN` with `actions: read`. It does not add Actions permission to the
runner-registration App, grant a human token to CI, or expand Azure roles.
The original owner-dispatched run must have failed, but its same VM-free
foundation may now be `Succeeded` after an earlier repair. An active ARM
operation, `deploySite=true`, any existing VM, or a successful full site still
blocks adoption. This permits repairing a later image-publication failure
without destroying a successfully repaired foundation.

The private runner subsequently passed real DNS/TLS/firewall/OT-isolation
checks and all three OpenPLC tests, but image publication failed at ACR login.
The publisher's actual group membership and registry-scoped AcrPush were
verified; no extra role was granted. Pinned Azure CLI 2.88 requests a separate
ACR token audience by default, which can require a new exchange after the
short-lived GitHub federation assertion expires. Publication now selects the
exact public-cloud ARM login audience, `https://management.core.windows.net/`,
for that child process only. The valid ARM alias `https://management.azure.com/`
is not the same MSAL cache scope and must not be used to claim cached-token
reuse. VM managed identity can mint a fresh token for that alias; the
short-lived Actions federation assertion cannot necessarily do so later.
The registry's already-enabled ARM authentication policy is explicit in Bicep.
No shared CLI config, secret arguments, registry admin
credentials or public endpoint are used. Native CLI warnings remain visible
instead of suppressing the explanation behind its generic login error.
Real pinned-CLI CI compares the resolved ACR scope with the actual public-cloud
login scope, rather than only checking an override string. Live publication remains
unproven until an actual push succeeds.

Run `45258059966` subsequently proved actual ACR login and both private pushes.
SDK data configuration now validates the exact tenant/subscription first and,
locally, supplies only the subscription to `AzureCliCredential`. In owner-bound
Actions it uses `ClientAssertionCredential` with fresh assertions from that
job's protected GitHub OIDC endpoint, using the same logged-in application and
existing exact-source federation. Search, Blob and Cosmos no longer need to
exchange an expired Azure CLI assertion for a new data audience. No access token
is passed through command arguments, written to disk, or delivered to site VMs.

For a failed run that already deployed and activated the site, dispatch
`operation=finalize`, `provision_reference=<original-run-id>-<attempt>` and the
same optional `foundation_reference` used by that original provision. This
creates only a temporary private management runner; it does not rebuild images,
redeploy foundation/site resources, replace VMs, restart software or rotate
runtime secrets. Before spending, and again privately, it verifies the failed
owner/main/private run, its successful ARM deployment interval and exact
nonsecret parameters/customData, all four unchanged owned VM identities, and
the original successful private-equality/activation command sources, arguments
and recovery fingerprints. Only then can it initialize Search, publish the
reviewed versioned context, and check inventory/private endpoints. Partial,
foreign or replaced sites fail closed. Normal provision still refuses existing
VMs; foundation recovery still requires zero VMs. Human and fault/lifecycle
acceptance remain separate.

The temporary private runner includes checksum-pinned GitHub CLI 2.105.0 and
checks it during readiness, before registration. Existing-site finalization
revalidates the original Actions run using the workflow's separate read-only
metadata token; that check requires `gh` on the private runner as well as on
hosted preflight. The real Ubuntu prerequisite CI exercises that installed CLI.

Provision/finalization also performs read-only Linux guest inspections through
the existing declarative managed Run Command: active bootstrap/Docker/syslog/AMA,
exact pinned running containers, OpenPLC health, actual FC3 reads through the
freshness-enforcing plant boundary, certificate-verified HMI HTTPS, and edge
outbox backlog. Inspections neither start/restart software nor issue PLC writes,
read runtime secret values, or log container environment variables. A healthy
edge process or empty outbox is explicitly not independent proof of cloud
ingestion. Windows host evidence, actual cloud records, human sign-in/actions,
outages/replay and the remaining acceptance matrix are still separate.
An already-authorized Azure operator can diagnose through that same reviewed
`site-command.bicep` with `operation=inspect`, after exact tenant/subscription
and owned-VM checks, using a unique `local-...` reference rather than inventing a
GitHub run identity. Only the source-controlled read-only inspector executes;
no credentials, arbitrary script, service restart or site replacement is
submitted. Preserve failed run records rather than overwriting their commands.

The original bootstrap configured `unix:///dev/log` (stream) for the native
datagram syslog socket. The first containers originally remained `Created` with
Docker exit 125 while all three bootstrap units auto-retried; completed activation
commands were not proof of running applications. The exact transport repair
completed on all three hosts. Fresh bootstrap uses `unixgram:///dev/log`.
Real Docker CI reproduces rejection of the old transport and starts the runtime
with the actual bootstrap's corrected option.
The separate declarative `repair-logging` guest operation is **not read-only**
and is never automatically invoked by `finalize`. It accepts only the exact
original bootstrap hash, its single reviewed transport correction, and an
actually observed `/dev/log` protocol-type failure. It preserves the original
script, stops/starts only `target-bootstrap`, and verifies the completion marker;
it changes no VM identities, images, config/secrets, networking, data volumes or
Azure grants. Already-correct healthy software is not restarted. Its success
still requires separate runtime/cloud-record acceptance. Finalization recognizes
only that exact legacy bootstrap source in the original cloud-init; every other
parameter and cloud-init byte must still match. No arbitrary software change or
replaced VM is adopted through that exception.

The second observed fault is low-port binding by non-root containers: Docker's
`--cap-add` does not provide the required ambient capability across non-root
execution with `no-new-privileges`. The listener launcher uses the image's
`setpriv` to drop to UID/GID 10001 before Python executes, retaining only
`NET_BIND_SERVICE` in every capability set and keeping `no-new-privileges`.
Only that trusted launcher starts with SETUID/SETGID/SETPCAP; those capabilities
are removed before application execution. Real Docker CI checks both ports
443/502 with the namespace threshold explicitly set to 1024, plus the actual
application UID, capability sets and no-new-privileges flag. Host sysctls,
network rules, image pins and application privileges are not relaxed.
The separate `repair-binding` operation accepts only the exact logging-fixed
and reviewed listener-fixed source hashes, and requires the observed restarting
listener permission fault before replacing source and restarting its bootstrap.
It preserves the previous script, VM identity, secrets and persistent data.
It is not automatic finalization and does not replace runtime or cloud acceptance.
The observed-fault binding repairs completed on both affected hosts at 23:33Z;
subsequent read-only inspections passed on all three Linux roles at 23:35Z.

The private runner also forwards only the exact Log Analytics query hostname
`api.loganalytics.azure.com` to the owned resolver. `verify_ingestion.py` requires
private endpoint-subnet DNS and verified TLS before sending any bearer token,
disables proxy/redirect/public fallback, and queries the original workspace
using renewable scoped credentials. It requires actual process and HMI
collection-health records within five minutes, all four AMA heartbeats within
15 minutes, and selected Linux/Windows native host records within 24 hours.
Missing, partial, stale or future-dated evidence fails acceptance; neither an
empty edge queue nor a running agent substitutes for records. It prints only
source/count/time summaries, not payloads, and does not fabricate operator audit
events or automatically grant query access. Actual human HMI action/audit,
VPN/MFA and fault/replay/lifecycle acceptance remain outstanding until performed.
Run `45290270466` repeated all three actual Linux health checks successfully
but stopped before querying: the verifier incorrectly requested the query
hostname as an Entra resource (`AADSTS500011`). Authentication now uses the
registered `https://api.loganalytics.io/.default` scope, while the actual query
still uses private TLS at `https://api.loganalytics.azure.com`. These are
deliberately different; no consent, role grant or public-network fallback is
added. The actual private cloud query succeeded in `45293984649`; its summaries
reported 15 recent plant/process and 29 HMI-health records, 15 heartbeats for
each owned VM, and selected Linux/Windows host records. This is source-specific
collection proof, not a human action audit or full Defender/security acceptance.

### Windows operator HTTPS trust

Full provision/finalization configures the owned Windows operations desktop
through the same declarative managed Run Command. `operator_access.py` validates
the protected recovery record and its independently recorded fingerprint, and
exports only the public CA certificate as DER plus SHA-256. No CA/server/client
private key, HMI password/session key, or retained-vault secret read permission
is delivered to Windows or ARM parameters. The guest validates that exact
fingerprint and a valid public CA, adds only that certificate to
`LocalMachine\Root` idempotently, then checks the private HMI with normal Windows
certificate/hostname validation and TLS 1.2. It never accepts arbitrary certificates,
changes host-wide TLS policy, or simulates a human login.

For an already-verified existing site, owner-dispatch `operation=configure-operator`
with the same original `provision_reference` and `foundation_reference` used
by finalization. The hosted job validates the immutable Bicep artifact, recovery
integrity, original four VM identities and original private equality/activation
proofs before configuring only the Windows public trust store. It creates no
temporary runner, new VM, directory grant or new paid service. A successful
Windows HTTPS probe is still not proof of VPN/MFA, RDP or HMI operator sign-in.
**Live verified:** owner-dispatched
[run 45298709946](https://github.com/srvenkatms/smwtarget/actions/runs/45298709946),
source `6c640e0b5497e672eb18e355e83bdec93fcb25c6`, completed successfully.
The nonsecret `operator-https-45298709946-1` artifact records the original
provision reference, source SHA, public-CA SHA-256, `changed=true`,
`trusted=true`, `verifiedHttps=true` and `humanSignInVerified=false`.
Provision/bootstrap/cleanup jobs were skipped: no site rebuild or temporary
runner was needed.

### Explicit powered-site cloud-loss acceptance

The owner-only `accept-cloud-loss` operation adopts the original
`provision_reference` and `foundation_reference` without redeploying the site.
It uses the guarded temporary private runner and independent cleanup. Normal
provision/finalize never injects this fault automatically.

The fixed guest check verifies the pinned, running collector and relay, their
distinct nonroot users, host networking, private ingestion DNS and a draining
outbox before changing anything. It temporarily rejects only relay UID **10002**
TCP/443 to the declared private-endpoint subnet `10.60.2.0/24` for
**960 real seconds**. Collector UID 10001, local Modbus/HMI traffic, host
security/monitoring agents and VM management are not blocked or stopped.
The exact rule is removed in `finally`; an independently armed systemd timer
also removes that exact rule after twenty minutes if the command is terminated.
Recovery verification precedes disarming that timer.

Both real PLC process reads and authenticated HMI-health collection must span
at least fifteen minutes, without collection errors, while original events
remain in durable SQLite. Positive packet counters must prove an actual
private-cloud delivery failure. After restoration, the outbox must drain.
Independent private Log Analytics queries must match **every** queued process/
HMI-health EventId by count, per-source counts and a SHA-256 over all sorted
original IDs. Raw at-least-once copies are reported separately from deduplicated
identities; exactly-once ingestion is not claimed. A drained outbox alone cannot
pass. Pre/post service and native-host cloud checks also run.

This is a bounded **relay cloud-data-path failure**, not an Azure region,
whole-site or security-agent outage. These Azure-hosted utility VMs must remain
powered. It does not simulate successful human control or prove that this
emulated plant survives loss of its Azure compute.

The same explicit operation subsequently reads actual Linux `mdatp health` and
Windows Sense/onboarding/Defender status through fixed, declarative guest
commands. No agent, subscription plan, threat file or security alert is created.
Licensed, healthy active protection is required for native-host health success;
the nonsecret receipt still explicitly declines native security-event ingestion
acceptance. A missing/unhealthy agent fails visibly. Cloud-loss and native-health
receipts are preserved separately so a later security failure cannot erase an
already completed replay proof. These new acceptance commands are implemented;
live results must be recorded only after their actual owner workflow succeeds.

### Explicit deployed boundary verification

The owner-only hosted `verify-boundaries` operation adopts the same original
site references and deploys only fixed guest probes; it needs no private runner
or new network access. The actual relay UID 10002 must first read real FC3 data,
then receive explicit Modbus IllegalFunction responses for same-value FC6/FC16
setpoint attempts and forbidden FC1/FC4 reads. Control words must remain
unchanged; loss of connectivity does not count as a protocol rejection. Raw
PLC port 1502 and admin port 8080 must also be unreachable from the edge.

The HMI probe uses verified private TLS with no operator credentials/session.
Unauthenticated values, empty-body setpoint and audit requests must receive
HTTP 401/403, not a redirect or successful response. A forged client-verification
HTTP header must not replace the audit listener's real mTLS. These requests
generate only actual unauthenticated access-denial audits, never a fabricated
human login or successful operator action. This operation is implemented;
live proof remains pending its actual owner dispatch.

### Explicit simulator/PLC fault verification

The first live cloud-loss attempt (`45303978946-1`, source `0f58c40`) held
the relay fault from 01:36:35Z to 01:52:36Z on 24 November 2026, but correctly
failed its local-source continuity requirement. A bounded diagnostic of that
exact window found 48 process-collection failures and zero HMI collection
failures: the collector retained a TCP connection across its ten-second sleep,
while the boundary's ten-second idle deadline closed that connection.
The source correction opens and closes one read-only connection per sample;
the boundary's serialized upstream OpenPLC connection and timeout remain intact.
No error tolerance or weakened acceptance condition is introduced.

Independent edge readback confirmed the temporary cloud rule absent and outbox
empty. The actual collection-freshness alert has a new start of 01:49:37Z
within that outage and was resolved by the 02:05:37Z update. This proves an
actual alert lifecycle, not email delivery, complete replay, or human control.

For the already-deployed, immutable-image legacy edge only, explicit
`repair-collector` applies the exact reviewed collector module as a read-only
bind mount and installs a declarative bootstrap `ExecStartPost` hook to restore
that mount after reboot. It does not rebuild the site, restart the relay or
PLC/HMI, change the original image/configuration pins, or remove the SQLite
outbox. The original module, correction, deployed image and bootstrap are
hash-gated; unknown artifacts are preserved and rejected. Failure to recreate
the corrected container attempts the canonical original collector before
raising. New deployments build the correction directly into their image.
For repaired legacy guests, image digest alone is not full code attestation:
the repair receipt must additionally report collector override SHA-256
`515ca7616966a90074d722d63041f4733a747672877d2c04fd723ac58cff1313`.
Live repair `45314605326-1` succeeded and its exact-source receipt was downloaded.
Deployed boundary verification `45314991702-1` independently confirmed actual
read-only relay access, IllegalFunction replies to FC6/FC16/FC1/FC4, unchanged
controls, inaccessible raw PLC/admin ports, verified TLS and unauthenticated
HMI HTTP 401/403 denials. A subsequent clean sixteen-minute replay test remains
pending.

The separate owner-only `accept-plant-loss` operation first checks the real HMI
audit for a successful login in the past sixteen minutes and refuses to inject
a fault when one is present. This is a point-in-time safety check, not a session
lock: do not begin an operator session while this explicit test is running.
It then stops only the named simulator, waits past the five-second sensor
freshness limit, and requires the actual protocol boundary to refuse a healthy
snapshot. It restores the simulator and requires real FC3 reads to recover,
then independently repeats the stopped-component check for OpenPLC.

Each component has a pre-armed three-minute independent restart timer and
`finally` restoration; a timer is disarmed only after actual boundary reads
recover. No PLC write or successful human control action is generated. This
is a software fault test in the Azure-emulated plant: simulator restart
reinitializes modeled physics and PLC restart reloads the declared program/
defaults. It is not a claim of physical-state continuity or retained operator
setpoints across a PLC restart. Live run `45316328160-1` proved both actual
eight-second component stops, rejection of unavailable snapshots and real
read recovery. Its downloaded receipt explicitly records no PLC writes and
no human-control proof.

### Actual native endpoint protection and operator access

Independent read-only run `45315586836-1` verified Windows Sense, onboarding,
normal antivirus mode and real-time protection. The Linux check initially
expected older snake-case scalar JSON fields; the actual Microsoft binary
returns camel-case fields with typed `value` wrappers. The parser now supports
both exact formats, rejects missing/nonboolean/contradictory signals, and never
mistakes the `displayValue` formatting flag for the protection state.
An actual HMI-host diagnostic confirmed a healthy licensed sensor but passive
antivirus and disabled real-time protection. This is not yet full protection.

The explicit owner-only `configure-native` operation declares only
`antivirusEngine.enforcementLevel=real_time` in the supported Linux managed
configuration file. It requires the exact supported Ubuntu OS, already healthy
licensed MDE, available real-time protection and no conflicting protection
applications. It refuses to overwrite a different existing managed policy,
does not install agents, enable subscription plans, change tenant permissions,
add exclusions or generate threats, and requires actual protection to become
active before issuing a success receipt. Its policy persists on the VM disk;
run this operation after a new full provision to reproduce that configuration.
See [Microsoft's Linux managed configuration reference](https://learn.microsoft.com/en-us/defender-endpoint/linux-preferences).
Native security-event coverage remains separate from installed-agent health.
Actual owner run `45322467357-1` subsequently configured all three Linux hosts.
The downloaded receipts independently report licensed healthy sensors, real-time
protection enabled, passive mode disabled and matching actual/declared policy
hashes. No native security-event ingestion is claimed.

### Native security-event routing: confirmed gap

Read-only ARM inspection at 2026-11-24T16:52:22Z confirmed Sentinel onboarding
`default` on `law-target-full-d1fe7993eaa1c`, **zero workspace data connectors**,
and `dcr-target-hosts` associated with all four original utility VMs. Its actual
streams are `Microsoft-Event` and `Microsoft-Syslog`, matching `infra/data.bicep`
and `infra/compute.bicep`. No data-plane query, new runner, connector, grant,
license, plan or endpoint policy change was made for this inspection.

| Evidence path | Actual declaration and acceptance boundary |
|---|---|
| Selected Windows OS logs | AMA collects Security IDs 4624/4625/4634/4672/4688/1102 and selected System/Application severities into `Event`, not `SecurityEvent`. The existing cloud check proves recent owned-VM `Event` rows, not a particular Security audit event or successful human login. |
| Selected Linux OS logs | AMA sends selected facilities/severities into `Syslog`; these are genuine host logs, not Defender process/file/network records. |
| Native Defender evidence | Existing server entitlement and healthy onboarded sensors are proven separately. No Defender XDR workspace connector or raw-event export is declared; the subsequently selected native-only event coverage is verified below. |
| Native Entra evidence | Real VPN/RDP sign-in records were read through scoped Graph diagnostics, not exported into this workspace. No Entra data connector or tenant diagnostic export is declared. |
| Sentinel foundation | `enableSentinel` creates `Microsoft.SecurityInsights/onboardingStates`, not data connectors. Security-table schemas and workspace onboarding do not prove records, detections or incidents. |

The empty connector inventory is consistent with the implementation's explicit
separate-approval boundary, not evidence of a failed AMA installation. The
deployment identity's declared management allowlist includes Sentinel onboarding
but not `Microsoft.SecurityInsights/dataConnectors/write` or Entra diagnostic
administration. Do not expand these rights implicitly.

The Phase 1 image retains endpoint evidence in **Defender-native stores**, with
only selected supported exports to Log Analytics. It does not require copying
every raw Defender table into this workspace, onboarding the real-site business
PC, adding Office/Identity products or inventing security alerts. The user
subsequently selected native-only endpoint evidence, verified below. Any future
service-to-workspace integration still requires separate selection/approval,
actual prerequisites, declarative implementation and source isolation.

Defender XDR integration requires qualifying existing entitlement, tenant
Security Administrator or equivalent authorization, workspace read/write
permission and the supported solution/integration. Raw event-table selection
is distinct from incident/alert synchronization. Entra sign-in export requires
P1/P2 entitlement, approved categories and tenant diagnostic authorization.
Existing server P2 and satisfied MFA are not proof of these integrations.
Recheck existing privileges before proposing grants; no new license or
tenant-wide role is assumed necessary or approved. Tenant-level exports must
not mix comparison-lab/other-tenant evidence into the WaterGuard utility workspace.
Defender-portal onboarding can enable integrations automatically; it is distinct
from the ARM Sentinel onboarding state inspected here and has not been claimed.

See [AMA Windows Event routing](https://learn.microsoft.com/azure/azure-monitor/vm/data-collection-windows-events),
[Defender XDR integration prerequisites and event selection](https://learn.microsoft.com/azure/sentinel/connect-microsoft-365-defender),
and [Entra connector prerequisites](https://learn.microsoft.com/azure/sentinel/connect-azure-active-directory).
Connector/export selection remains unapproved; it is not implied by the
native-only readback below. No correction requiring connector enablement,
licensing, grants or public-query fallback was performed.

### Selected native endpoint evidence verified

The user selected **Target-only native endpoint evidence retained in Defender**,
not a workspace export. Existing subscription server Standard/P2 entitlement
and enabled tenant MTP/WINDEFATP plans were read back without changes. The
existing authorized Global Reader successfully executed the native hunting
queries in the WaterGuard tenant; the CLI token's absent hunting-read scope was
not bypassed or expanded.

The first four-row CSV verified `DeviceInfo` bindings using both exact ARM
resource IDs and Azure VM generation IDs, with one distinct MDE device ID per
VM. The second CSV verified actual native `DeviceProcessEvents`,
`DeviceFileEvents` and `DeviceNetworkEvents` after 2026-11-24T14:33:45Z, the
verified recovery baseline:

| Owned VM | Process records | File records | Network records | Latest native event (UTC) |
|---|---:|---:|---:|---|
| Edge/gateway | 588 | 158 | 4 | 2026-11-24T18:20:04.0107830Z |
| HMI | 632 | 165 | 3 | 2026-11-24T18:17:00.7479800Z |
| Operator | 95 | 104 | 36 | 2026-11-24T18:13:29.9633713Z |
| Plant | 580 | 153 | 4 | 2026-11-24T18:17:00.0249780Z |
| **Total** | **1,895** | **580** | **47** | |

At 2026-11-24T18:26:08Z, independent ARM readback still matched all four original
VM generation GUIDs and managed principals from provision `45258059966-1`.
The source CSV SHA-256 is
`d1cdd90c6c4b2d7901dd316e5ad93689a2c252542fbaab701ebb7b33711e4ec6`;
the identity CSV is
`0ca9fa948f7fdfc9ed28503c1be4052492d6bb578aa869aedd54bfc1ea932990`.
The corrected event-query SHA-256 is
`ba64d98c50f25d4d0bdf7c01b08de52ea0caed0f1ff578e879fb9b51b790c8af`.
The original failed timestamp-format query supplied no event acceptance;
the successful query uses documented `tostring` on UTC native timestamps.
The earlier identity CSV's localized timestamps remain unconverted because
its display timezone was not supplied.

This closes the selected native endpoint-event readback, not Sentinel
connectors/detections/incidents, every possible endpoint event, or human HMI
control. No threats were generated, and no connector, consent, grant, license
or agent/tenant policy was changed. Raw evidence remains in the Microsoft-managed
Defender service. Private operational receipts and the two four-row CSVs are
retained outside Git; no command lines, account details or unrelated tenant
records were collected.

To repeat after recreation, generate a new expected inventory from the four
owned ARM resource IDs and **new Azure VM generation GUIDs**. An existing
authorized native reader must query `DeviceInfo`, reject missing/ambiguous
bindings, and use the resulting unique MDE IDs with a new acceptance time window
for the three native tables. Validate the filtered CSV schema, source IDs,
positive counts and UTC timestamps, then recheck ARM generations/principals.
Never reuse these generation-specific IDs or receipts for a recreated site.

The deployed signed-out HMI was captured over verified private HTTPS on
24 November 2026 at 03:15:53Z and rendered in the Browser panel. The capture
disables scripts and inputs and is explicitly not live control. Azure VPN
Client and RDP are installed on the operator's current desktop. The corrected
WaterGuard profile was imported and connected; short-name DNS resolved
`vm-tgt-operator` to `10.50.2.5` and private TCP3389 connectivity passed.
After connecting the approved VPN, `scripts\open_operator.ps1` checks the exact
WaterGuard hostname/IP and opens Entra web-account RDP. Its optional
`-ShowHmiCredentials` dialog first validates CurrentUser-DPAPI recovery and its
independent GitHub fingerprint; it does not log credentials or write them to
plaintext files. Only a user click copies the lab password, and closure clears
that clipboard value when possible. Actual MFA, desktop sign-in and an audited
HMI action still require the user, never simulated success.
The owner-local `prepare_operator_vpn.py` consumes only the genuine
`AzureVPN/azurevpnconfig.xml` from the gateway export, verifies its Entra
tenant/audience/issuer against the owned gateway, and prepares a separate copy
with private resolver `10.60.3.4` and suffix `.site.swutgt.internal`, matching the
network declarations. It preserves authentication, transport and server
validation, rejects conflicting or unsupported existing client settings and
never prints the profile's provider material. Its byte-preserving preparation
retains the original XML declaration and namespace order: full reserialization
produced blank fields in the native import dialog. Import the generated
`.local\operator-vpn\azurevpnconfig-preserved.xml`, not an older serialized copy.
For the approved private evidence rollout, use
`python scripts\prepare_operator_vpn.py --profile .local\operator-vpn\azurevpnconfig-preserved.xml --cloud-dns`.
This checks the existing genuine profile against the owned gateway and creates
`.local\operator-vpn\azurevpnconfig-private-evidence.xml` without overwriting the
user-edited original. The distinct connection name is **smwtarget swutgt Private
evidence**. It adds `.azurecr.io` and `.azurecontainerapps.io` and emits
`dnssuffixes` before `dnsservers`; compatibility with the installed client's
serializer has not been independently established.

On November 27, 2026, installed Azure VPN Client **4.0.8.0** logged
`Unknown arguments : -i azurevpnconfig-private-evidence.xml -f` at
18:29:27 UTC, despite the launcher returning exit code 0. **Do not repeat that
rejected invocation.** A file in the client's `LocalState` directory is not
proof of import. The inspected native phonebook contained only the old
**smwtarget swutgt Phase 1** WaterGuard entry, not the new **Private evidence**
entry. This establishes rejection of the command, not an XML/schema error;
the installed serializer's expectations and prior GUI-import outcome remain
unverified.

For the next human step, use Azure VPN Client **+ → Import**, select the exact
`azurevpnconfig-private-evidence.xml` above, then **Save**. Keep the existing
profile. Report whether **smwtarget swutgt Private evidence** appears in the
profile list or provide the exact displayed import/save error, without account
or authentication details. A generic "connected" confirmation is insufficient.
Only after the new profile is demonstrably saved should the human disconnect
the old WaterGuard connection and connect using the new profile, completing MFA.
Actual effective NRPT rules, private
registry/data-endpoint addresses and trusted TLS must succeed before publication;
correct XML alone is not acceptance. No shared/global DNS rule is installed.
Keep exported/prepared ZIP/XML outside Git.
Actual WaterGuard VPN sign-in and its satisfied MFA claim were independently found
in Entra logs. The two subsequent fresh RDP attempts each passed MFA/Conditional
Access but failed token issuance with AADSTS50000 before the retry returned
AADSTS54005. The exact VM hostname has one enabled AzureAd-joined device, a
system-assigned identity and a successful AADLoginForWindows extension. This
does not establish successful Windows/HMI sign-in or identify the remaining
token-issuance cause. No password reset, MFA bypass, shared-account/token
revocation or speculative tenant setting change was executed.

Clean owner replay `45324789201-1` at source
`78fd0b368b2ccf3146ec6a107e3bbad4f910f2b2` subsequently passed the actual
960.0000769-second relay-only cloud fault with 27 rejected packets. Its original
190 queued records (95 plant/process and 95 HMI/health), covering more than
900 seconds, matched private cloud deduplicated UUID counts and SHA-256
`28c005d95dca250bd3b2262e5f3f3b55f33b47736d27db3d402351653103dbfa`.
The rule was removed and outbox drained; fresh native-health and independent
cleanup jobs succeeded. Human control and full teardown/recreation are separate
and remain unproven.

## Authoritative scope

[The Phase 1 image](reference/phase-1-scope.png) and the Phase 1 assignment take
precedence over the future inventories in [WaterGuard architecture](target-architecture.md).
The full future architecture is preserved, not deployed wholesale.

| Implemented declaration/runtime | Boundary |
|---|---|
| Plant Linux VM | Actual pinned OpenPLC, simulated tank/chlorine/flow and pump/motor physics, independent Modbus allowlisting proxy |
| Separate Linux HMI VM | Local named password sessions, HTTPS, CSRF, bounded setpoints, durable intent/result and access audits |
| Windows Server 2022 operations desktop | Emulates a workstation; private RDP, Entra VM login extension, selected audit policy and AMA; not Windows client/M365 licensing |
| ONE Linux DMZ edge VM | Separate collector/relay containers and UIDs, SQLite outbox; no NIC or OS forwarding; collector only reads FC3 |
| Managed transport | ONE Standard firewall; two VpnGw1AZ/BGP gateways, private Entra OpenVPN entry, inspected cross-zone routes; no peering or VM public IP |
| Ingestion and evidence | Private DCE/DCR/AMPLS, selected Windows events/Linux syslog, firewall and both VPN diagnostics, 30-day workspace |
| Foundations | Private Blob with versioning/soft delete, separate Cosmos context/case containers, private Search and index-schema initializer, private Premium ACR |
| Deterministic monitoring | Tank/chlorine bounds and missing process/HMI collection scheduled-query alerts; no advisory model |
| Publishing | Validated reviewed context, immutable versioned Blob and Cosmos records, scoped publisher roles; no automatic active-version promotion |

Business PC is real-site context, **not a fifth initial VM**. No Container Apps,
Utility IQ reasoning/query service, Foundry, advisory agents, Perception enablement,
advisory portal, attack workload, App Proxy or Bastion is created.
The HMI is a local plant control screen, not an advisory portal.

`Simulation=true` labels the Azure-emulated utility environment; HMI/host/network
events are generated by actual software, not fabricated vendor/security records.
Raw evidence is not universally copied into Cosmos. Defender-native evidence is
Microsoft-managed; there is no "Defender DB" resource in this deployment.

## Sequential redeployment to another tenant and subscription

The source now has one reviewed target profile: `config\environment.json`.
Its generated `infra\target-profile.bicep` retains literal ARM tenant/subscription
allowlists, and `site\target\target_scope.json` binds the runtime image's API
issuer and native asset filters. The protected owner-authorized workflow checks
agreement before Azure login; artifact packaging/verification checks it again.
Arbitrary runtime target overrides are not accepted.

Prepare a **review-only** candidate with actual new IDs:

```powershell
python scripts\target_profile.py check
python scripts\target_profile.py prepare --tenant-id NEW-TENANT-GUID --subscription-id NEW-SUBSCRIPTION-GUID --destination .local\new-target-review
```

Both IDs must differ. Preparation does not activate the candidate, alter
authentication or deploy. Review and commit its four source binding files
together, refill its cleared deployment template, and rebuild target-bound
images. Run `scripts\verify_target_profile.py --bicep PATH-TO-VERIFIED-BICEP`
for synthetic alternate-target compilation without Azure access.
The current profile remains unchanged. This first mode is sequential, public
Azure only, with the same three group names, utility ID, network ranges and
West US 3 candidate region; it does not prove parallel isolation or another
region/cloud's readiness.

| Coverage | Redeployment requirement |
| --- | --- |
| Network, four VMs, stores, scoped RBAC, diagnostics, bootstrap and supported configuration | Reviewed IaC plus exact target preflight, quota/SKU availability and full cost approval. |
| Evidence API/dashboards and Entra application definitions | Explicit foundation workspace/registry names, rebuilt image, target-specific application IDs/readers, approved consent/MFA and private-hosting acceptance. Hosting remains outside the admitted lifecycle artifact. |
| Secrets, credentials and GitHub/Azure deployment identity | External target-specific inputs and separately approved identity/federation setup; these are not source-controlled secret values. |
| Retained evidence, disks, indexes and historical context | Separate export/restore and provenance policy. Source templates and local encrypted input packages do not prove cloud backup or cross-tenant data migration. |
| Defender/Perception, tenant permissions and licenses | Explicit supported onboarding, permission/licensing decisions and genuine availability checks; not automatically provisioned or simulated. |

A new target must supply `TARGET_RUNTIME_VAULT_RESOURCE_ID`,
`TARGET_RUNTIME_OPERATOR_USERNAME` and `TARGET_RUNTIME_AUTOMATION_CLIENT_ID`
outside source. The vault must be in that target subscription's retained-secrets
group, and runtime restoration verifies the canonical dedicated automation
identity. Existing v1 recovery records retain their original scope and cannot
be silently inherited. Set the corresponding reviewed repository variables
and `AZURE_CLIENT_ID` only after separately approved identity setup.
Old approvals, budget waivers, object IDs, certificates, secret references and
image bindings are not carried into a prepared deployment template.
Windows candidate-file modes are not an ACL isolation guarantee.

No new environment has been activated or live-accepted. VPN is unnecessary for
these offline checks; it is needed before private human HMI/dashboard access and
private evidence export/restore verification.

## On-demand planning and recovery inputs

**Current decision supersedes earlier disposable-cost-waiver statements:**
retain the $1,500/month budget and prepare offline IaC only. Building these
tools does not authorize deployment, shutdown, data export, deletion, new
permissions, scheduling or Perception activation. The existing observed run
rate exceeds that budget; see the current cost review in
[the evidence portal guidance](evidence-portal.md).

Use the existing VM-only pause/resume below for an independently approved
power operation. This saves VM compute, not firewall/VPN/DNS, disks, stores,
private endpoints or licensing. Full removal/rebuild could remove additional
idle charges, but depends on preserved data, retained credentials/images,
private connectivity, new identities and genuinely verified cloud restore.
`scripts\environment.py` remains the guarded full IaC entrypoint; this helper
does not call it or bypass its admission, cost or exact-scope destruction gates.
The portal addon lifecycle/managed-group cleanup remains separate and unproven.
The site firewall also carries local cross-subnet HMI/PLC/edge and DNS paths:
removing it is not a cloud-only outage and breaks those paths while the site
runs. The retained-site networking idle/recreate source mode below handles that
maintenance boundary, but has not been live-accepted. Hosting teardown remains
outside that mode. Full-group destroy deletes retained evidence; do not use it
as a retained-data pause operation.

### Guarded retained-site network idle/recreate

`scripts\session_lifecycle.py plan` is an **offline** blueprint, not permission
to remove resources. Add `--cost-policy .local\on-demand.reviewed.json` to review
the existing explicit monthly session/retention/rebuild cost calculation.
No reviewed retention/session rates have been established by this source change,
so no operating schedule is claimed to meet the $1,500/month ceiling.

This first mode parks all four unchanged utility VMs, then deletes exactly the
site/cloud IPsec connections, both VPN gateways, the site firewall instance,
and the cloud DNS resolver's sole inbound endpoint followed by its resolver.
The diagnostic settings attached to removed gateways/firewall are recreated
from the existing diagnostic modules with the original retained workspace.
It retains all three groups, VM disks/identities/NICs, VNets/subnets, public IPs,
NSGs/routes, firewall policy/rules, private endpoints/DNS zones, stores/logs,
indexes/context, external credentials/images and all portal infrastructure.
Retained resources continue charging, including any managed portal load
balancer/outbound IP. This is **not** a cloud-loss test with a running plant.

After independent maintenance approval, an authorized human can capture a
read-only plan using the existing account without changing shared login:

```powershell
python scripts\session_lifecycle.py inspect --manifest .local\deployment.reviewed.json --output .local\network-inspected.json
```

Inspection requires committed clean source, exact tenant/subscription and group
approval/location, all four VM generations, complete owned network resources,
the supported Entra VPN configuration and owned diagnostic destination.
It records no tunnel key or account login identity. Review its independently
printed SHA-256; any new output must be a new unlinked file. Initial idle uses
an inspection no more than one hour old. Save the plan and its exact source
commit with the recovery inputs; a different source revision is not accepted
as an automatic recovery authority.

**Do not run these operations while the offline-only budget hold remains.**
Once separately approved, idle requires the exact confirmation
`IDLE swutgt-phase1 STOP ALL LOCAL OPERATIONS <PLAN-SHA256>` and recreation
requires `RECREATE swutgt-phase1 NETWORK ONLY <PLAN-SHA256>`. Supply the plan
through `--plan`, its independently recorded hash through `--expected-sha256`,
the reviewed manifest through `--manifest`, and the full phrase through
`--confirm`; recreation additionally requires `--cost-policy`.
The credential/data-retention policy must be reviewed before idle. Recreation
requires every existing prerequisite flag, a complete positive-hour/rate monthly
estimate within budget, and the external retained `TARGET_TUNNEL_KEY`.
Disposable cost waivers are not accepted. No consent, role grants, provider
registration, software activation or new host/image deployment is performed.

The single `.local\network-idle.json` receipt is written before mutations and
updated after observed completion. Partial idle/recreation keeps the original
running intent; retry or approved network recreation uses the same plan/hash.
Independent VM-only pause/resume refuses an active networking receipt. Before
every deletion, the tool checks retained resource IDs, network policy/address
fingerprints, VM generations/identities and that **all VMs remain deallocated**.
Extra connections and DNS endpoints block this mode. This local guard does not
prevent an Azure administrator from making independent changes outside it.

Recreation uses only admitted `infra\session-network.bicep`, reusing the same
network-service and tunnel definitions as the normal deployment without
redeploying VNets, stores, disks, identities or the portal. It checks retained
configuration, firewall `10.50.0.4`, DNS `10.60.3.4`, both connected tunnels and
the diagnostic destination before restarting only VMs that originally ran.
Previously stopped VMs remain deallocated. A failed/late operation keeps an
incomplete receipt and may still incur Azure charges; inspect before retrying.
Resource existence and power state are not application or VPN acceptance.
Verify private VPN/MFA, HMI/PLC/collector/relay health, fresh ingestion and feed
alert recovery separately after recreation. **VPN is needed at that live-check
stage, not for offline planning.**
Recreated gateways may require freshly exported/validated client profiles;
retaining their public IP resources does not prove old VPN profiles still work.

This is source/fixture validation only: no network resource was removed or
recreated, no live preservation/recovery or cost savings were proved, and no
complete cloud backup/cross-tenant data restore is implied.

Copy `config\on-demand.example.json` to a protected local policy and explicitly
fill every blank. Use reviewed rates for the selected retention/operating mode;
VM-pause rates must include all retained networking. Session hours and
rebuild/cleanup hours are disjoint and charged for **each** session. Retained
monthly costs are not multiplied by the duty cycle. Additional monthly costs
must include retries, failed deletion tails, CI, archive/restore, licenses,
traffic, taxes and other commitments not already counted. This extends the
earlier component cost reference, not an actual quote or automatic spend cap.

```powershell
python scripts\cost_estimate.py --on-demand-policy .local\on-demand.reviewed.json
```

The calculator refuses missing/nonfinite/negative inputs and impossible
monthly hours. Budget comparison uses the unrounded estimate; a caller's
cost-coverage flag is not deployment approval. Existing cost/security
prerequisites remain unchanged.

### Encrypted local preservation and restore rehearsal

`scripts\recovery_inputs.py` packages exact-scope deployment JSON, validated
context, immutable image references and optional caller-supplied export files.
It neither queries Azure nor exports a database. The source SHA and supplied
export provenance are caller assertions, not proof that those bytes cover the
live environment. It preserves context review status and historical manifest
values; old approval flags or waivers **must not** be treated as new authorization.
Images are references, not image layers; preserve their registry or independently
save/verify the existing supported image archive. Keep existing external-secret
recovery separate; do not add passwords, private keys or signed URLs to core JSON.

Supply `TARGET_RECOVERY_KEY_B64` from an existing protected secret mechanism:
base64 of an independently retained 32-byte AES-256 key. The helper never creates,
prints or stores it. Losing that key loses the archive. Store the encrypted bundle
and its SHA-256 fingerprint independently, outside the environment being deleted;
a bundle kept only in the same local disk/workspace is not an independent backup.
Use an existing protected parent directory. Decrypted restoration writes a
**new, nonexisting** directory; protect its plaintext using real filesystem ACLs.
POSIX modes are set, but they do not establish Windows ACL isolation.

```powershell
python scripts\recovery_inputs.py bundle --manifest .local\full-deployment.approved.json --context .local\context.approved.json --source-commit <exact-40-character-sha> --output .local\recovery-inputs.enc --export audit=.local\exported-audit.json
python scripts\recovery_inputs.py verify --archive .local\recovery-inputs.enc --sha256 <independently-retained-fingerprint>
python scripts\recovery_inputs.py restore-local --archive .local\recovery-inputs.enc --sha256 <independently-retained-fingerprint> --destination .local\restore-rehearsal --confirm "RESTORE LOCAL FILES ONLY"
```

Optional exports use unique lowercase `NAME=PATH` arguments; supported names
exclude Windows device names. Packaging is bounded to 64 MiB of input bytes,
64 exports and uncompressed archive entries. Verification checks independent
fingerprint, authenticated encryption, exact scope, safe unique paths, content
hashes and core schemas before any restore writes. Existing files, symlink/
junction paths, ambiguous JSON and compressed/special archive entries are
rejected. A failed local write leaves a reported partial destination, without
a success receipt; inspect it rather than overwriting it on retry.

**Local verified bytes are not verified Azure recovery.** The receipt explicitly
keeps cloud restore false. Full Blob/Cosmos/Search/log exports, completeness/
watermarks, retention/restore policy, private cloud restoration and fresh
process/security evidence acceptance remain outstanding. Defender-native state
is Microsoft-managed and cannot be recreated by restoring this bundle.
Do not destroy retained evidence or claim recoverability on this basis.

## Native firewall on-demand pause and protected resume

### Routine pause guidance for the deployed lab

The December 4 read-only inventory confirms Standard Firewall, two VpnGw1AZ
gateways, Basic Search at one replica/one partition, Premium ACR, a DNS resolver,
serverless Cosmos and a Consumption-profile WaterGuard app with minimum replicas 0.
No shutdown, deletion, tier change or retention change was performed for this
cost review.

For short breaks, manually stop the utility VMs in Azure and verify
**Stopped (deallocated)**. Shutting down inside the guest can leave compute
allocated and billable. Retain the original HMI/gateway recovery disks; their
deallocated VMs still incur disk charges. Once all dependent site VMs are
deallocated, the next meaningful retained-data saving is a separately approved,
guarded firewall deallocation using this section's workflow. This interrupts
inspected site connectivity; it is not permission to bypass the firewall.
Resume must restore/verify the firewall and its expected private IP/routes
before site testing.

Close WaterGuard browser tabs when idle so their requests do not keep the app
active; it already supports scale-to-zero. This does not stop retained
networking, storage or other fixed charges. Keep evidence, private endpoints,
security collection configuration and retention intact. The four custom
Sentinel rules were owner-enabled on December 4; they need not be disabled
for an ordinary VM pause. A stopped lab has an expected collection gap,
not proof that equipment is healthy or that threats are absent.

Both VPN gateways continue billing while provisioned, even with no clients.
They have no VM-style deallocation option. The DNS resolver/endpoints,
private endpoints, retained public IPs, Premium ACR, Search and disks also
remain cost items. Search is already at its minimum Basic capacity and
[cannot be paused](https://learn.microsoft.com/en-us/azure/search/search-faq-frequently-asked-questions);
deleting it deletes its indexes. Serverless Cosmos avoids provisioned
throughput while idle, but stored data still costs money.

For a longer break, a separately reviewed IaC removal/recreation plan for
always-on networking or unused services can save more, but disconnects
VPN/private DNS and introduces restore prerequisites and downtime. Do not
delete gateways, Search, stores or recovery disks ad hoc, downgrade ACR out of
private-endpoint support, remove security boundaries, or shorten evidence
retention just to reduce the bill. Such a plan is not a routine safe stop or
an already-proven full restore. No current billing export was used, so this
guidance is not a dollar savings estimate; budget alerts are not a spending cap.

### Guarded firewall lifecycle

`scripts\firewall_power.py` implements a smaller idle mode than network
deletion/recreation: park the four dependent utility VMs and **deallocate the
existing Standard firewall without deleting it**. Keep both gateways/tunnels,
DNS resolver, firewall policy/rules, public IPs, VM identities/disks and all
evidence/portal resources. Those retained services continue charging.

Microsoft [supports firewall deallocation/allocation](https://learn.microsoft.com/en-us/azure/firewall/firewall-faq#how-can-i-stop-and-start-azure-firewall).
For this policy-backed VNet firewall without a management NIC, the declared
deallocated state has an empty `ipConfigurations` list. Allocation restores the
same subnet and retained public IP. `infra\session-firewall.bicep` uses the same
`firewall-service.bicep` module as normal network deployment, changes only the
firewall, and defaults to refusing an unapproved power change. No imperative
firewall settings command, rule deletion or bypass route is used.

Using existing authorized human access and clean committed source:

```powershell
python scripts\firewall_power.py inspect --manifest <reviewed-manifest> --plan .local\firewall-plan.json
python scripts\firewall_power.py pause --manifest <reviewed-manifest> --plan .local\firewall-plan.json --plan-sha256 <independently-reviewed-sha256> --confirmation "PAUSE swutgt-phase1 FIREWALL AND DEPENDENT VMS <independently-reviewed-sha256>"
python scripts\firewall_power.py resume --manifest <reviewed-manifest> --plan .local\firewall-plan.json --plan-sha256 <independently-reviewed-sha256> --confirmation "RESUME swutgt-phase1 PROTECTED FIREWALL <independently-reviewed-sha256>" --cost-policy .local\on-demand.reviewed.json
```

Inspection is read-only and requires a new plan file; the first pause requires
that plan to be at most one hour old. Original VM running intent, exact source,
ownership, retained inventory/traffic policy, VM generations and diagnostics are
checked using the same inspected-network contract as network recreation.
Non-blueprint firewall settings, management NICs, extra IP configurations or
inline rules require separate review; this mode does not overwrite them.
`.local\firewall-power.json` is saved before mutations and preserves incomplete
operations. Finish an interrupted VM pause before allocation. Originally
stopped VMs remain deallocated on resume. Independent VM-only/network lifecycle
paths refuse an active firewall receipt; the local receipt is not a lock against
an Azure administrator or direct base redeployment.

A completed VM-only pause can be wrapped by firewall pause without discarding
`.local\site-power.json`. The helper verifies its approval, four unchanged VM
identities and actual deallocated states. Firewall resume then leaves those VMs
parked; a subsequent VM-only resume uses the preserved original running intent.
Partial, foreign or drifted VM receipts are refused. Retained-network
idle/recreate still rejects an independent VM-only pause.

For a site using the managed custom human VPN application, the maintenance
manifest must explicitly supply its reviewed `vpnAudience`. Live Graph readback
must identify the existing managed single-tenant credential-free VPN app; the
gateway must match the declared audience. The inspected plan binds that
audience, and network recreation passes it through IaC instead of reverting to
the default Microsoft client audience. No application or authentication setting
is created or changed by firewall power operations.

Diagnostic inspection accepts Azure's optional **disabled** `Audit` category
alongside enabled `allLogs`; it still requires the exact retained workspace,
enabled `AllMetrics`, and no additional enabled logs or external destinations.

Resume requires the existing within-budget, fully reviewed monthly on-demand
cost policy and prerequisites; an old disposable-cost waiver is not accepted.
Include retained VPN/DNS/stores/disks/portal networking for the whole month,
all demo/development windows, allocation/cleanup time and other required costs.
An eight-hour window is not a monthly schedule or a complete cost approval.
This mode never grants a role, starts paid Perception or changes tenant MFA.

Allocation can change the private IP. The helper leaves VMs parked unless it
observes `10.50.0.4`, unchanged retained routes/policy, successful network
provisioning, connected tunnels and unchanged diagnostic sinks. It never
automatically rewrites routes around the firewall. Pausing blocks traffic
through it and is a maintenance outage, **not a runnable no-firewall test**.
An isolated no-firewall topology is not implemented or enabled.

**Source implementation is not live acceptance.** Actual Azure deallocation,
allocation, billing reduction, private reachability and fresh PLC/HMI/edge/cloud
health remain separate live checks. Receipts keep `liveHealthVerified=false`
and `cloudRestoreVerified=false`; evidence destruction/restore is not performed.

## VM-only pause and resume

The user selected faster restart instead of deleting expensive networking for
routine downtime. `scripts\site_power.py` deallocates only the four owned utility
VMs. It retains firewall, both VPN gateways, VNets/DNS/private endpoints, managed
disks, ACR/Search and evidence stores. **Those resources continue billing**;
this is not a zero-cost shutdown. The temporary one-job runner is not included.
Full exact-scope teardown/recreation remains available separately.

Using an existing authorized human Azure context:

```powershell
.\.venv\Scripts\python.exe scripts\site_power.py pause --manifest .local\full-deployment.approved.json
.\.venv\Scripts\python.exe scripts\site_power.py resume --manifest .local\full-deployment.approved.json
```

The caller needs VM deallocate/start permission. No new Actions permissions,
tenant grants or authentication are inferred; this mode is an administrator CLI
operation, not an added workflow operation. Power changes use Azure operational
actions, not infrastructure/configuration changes or resource deletion.
The controller requires exactly the four expected VM IDs, deployment ownership
and approval tags, and stable power-state readback. It rejects a foundation-only
or partial site and all temporary/foreign VM targets.

Keep `.local\site-power.json` until resume. The atomically written receipt binds
VM IDs and managed-identity generations and records which VMs were running.
Interrupted pause/resume can be retried without losing that original intent;
successful state is recorded only after actual power readback. Resume starts
only previously running VMs and refuses recreated identities or a missing
receipt. It does not redeploy infrastructure, publish data, change services or
bypass private-secret/software-activation checks.

Power requests are submitted asynchronously. Each requested transition has a
five-minute observation budget and accepts known transitional states only while
waiting. A delayed ARM response or backend operation can exceed that budget;
timeout preserves the incomplete receipt and does not cancel the Azure action.
Resume after the state stabilizes, retaining the original running intent.

Deallocation powers off the Azure-emulated plant, HMI, desktop and edge; this is
**a complete emulated site outage**, not just cloud collection loss. RAM/process
state is not preserved. Retained disk/data is not an independent backup.
Collection-health alerts remain enabled and may fire during the expected outage.
Resume verifies VM power only, not PLC/HMI/agent health; normal live verification
is still required.

The owner-dispatched `verify-recovery` operation checks only the existing
activated generation: actual simulator/OpenPLC/Modbus reads, HMI HTTPS,
collector/relay containers, all four native protection reports and fresh
private cloud records. It uses the same temporary private-runner and independent
cleanup as other private checks, without restarting services, republishing
context or injecting faults. Its partial receipt retains completed findings
and managed-identity principals if a later check fails. Compare those principals
to the saved power receipt before accepting this particular pause/resume.
Neither human control nor native security-event ingestion is inferred.

Entra tenant membership or a directory administrator role does not automatically
authorize a Windows VM login. The normal operator/administrator groups receive
their VM-scoped login roles in `compute.bicep`. For an explicitly approved
additional existing user, `scripts\operator_user_access.py` uses
`operator-user-access.bicep` to grant **VM User Login only** on `vm-tgt-operator`.
It requires a human context, the complete owned four-VM inventory, an enabled
same-tenant member and a separate approval reference; exact role/scope readback
and unchanged VM identities are required. No directory role, administrator
login, VPN assignment, Conditional Access change or successful sign-in is
implied. Supply the username and approval externally and retain its access
receipt; the VM-scoped assignment is removed when that VM is destroyed.

`diagnose-operator-login` reads the owned desktop's actual `dsregcmd /status`
device join/authentication result, tenant binding and a hash of its device ID,
along with RDP/NLA/service state. The hosted, exact-source Actions operation
uses the existing declarative guest-command process; it creates no management
VM, resets no registration and changes no service, account or policy.
Raw registration output is withheld; an unavailable `DeviceAuthStatus` is
reported as `NOT_REPORTED`, never assumed successful. Device authentication
and a successful extension are distinct checks, neither proving human login.
The same readback reports the actual device-key signing test and certificate
validity, preserving missing results explicitly rather than inferring them
from the enabled directory device.

Actual overnight pause and morning resume on 2026-11-24 preserved the four VM
IDs and managed-identity principals. Recovery run `45410773840-1`, source
`cbcefe06bfe98e70ab908329d10c3e729733f92f`, verified healthy simulator/OpenPLC,
read-only Modbus values, HMI HTTPS/audit service, collector/relay and empty
outbox. All four native protection reports were healthy with real-time
protection enabled. Private cloud queries found 29 plant/process and 29 HMI
health records last seen at 14:33:45Z, plus all four recent AMA heartbeats,
Linux Syslog and Windows events. All four report principals matched the saved
power receipt. Hosted cleanup succeeded, and an independent ARM/GitHub readback
confirmed that run's management VM/NIC/disk and registration were absent.
This accepts infrastructure/software/private-ingestion pause/resume recovery;
it does not accept human HMI control, native security-event ingestion or
full teardown/recreation. The fresh Windows sign-in at 14:36Z still returned
54005; its exact correlation matched local AAD event 1098, but its prior
token/MFA outcome has not been returned by the scoped Graph query.

## Approved foundation-only trial

The user approved **one foundation-only cycle** on 2026-11-20: planned
**at most eight hours including creation and teardown**, a **$75 planning
allowance, not an enforceable spend cap**, human P2S VPN disabled, and destruction
of the three disposable groups and their trial evidence. Notification recipient
and the November 1-December 1, 2026 budget reporting period were separately
confirmed. This does **not** approve a month of runtime, a second cycle, the full
utility deployment, backup provisioning, additional secret generation or tenant
application/permission changes.

The `foundation-trial` operation uses existing Bicep foundation resources:
three lab groups; both VNets, security rules and inspected routes; Standard
firewall, two VpnGw1AZ gateways and their S2S connections and public IPs;
private DNS resolver/inbound endpoint, six private endpoints and nine DNS zones;
private Blob/containers, serverless Cosmos context/case stores, Basic Search and
Premium ACR; workspace/table, DCE/DCR/AMPLS, deterministic alerts/action group,
resource diagnostics, scoped publisher assignments and the resource-group-filtered
Azure budget. It adds one temporary D2s_v4 management VM/NIC/128-GiB disk with no
public IP. The retained vault's lab-side endpoint is included; the vault itself
already exists outside teardown scope. **No four utility VMs, human VPN entry,
Sentinel/Defender plan, tenant grant or advisory service is enabled.**

Mandatory checks still precede paid creation: exact owner/private-repository/
main-commit authorization and OIDC, immutable compiled-template integrity,
explicit trial scope/loss/allowance/expiry approval, confirmed budget contacts/
dates, retained-vault references, target tenant/subscription, registered
providers, recoverable-workspace inventory, VM images/SKU/quota and absent lab
groups/budget. Deployment records use a deterministic name derived from this
trial approval. An existing record, including a failed attempt, consumes the
single-use approval and blocks another paid attempt. Do not remove that record
to manufacture retry authorization.

`TARGET_FOUNDATION_TRIAL_JSON` follows the existing deployment manifest with a
separate `foundationTrial` object:

```json
{
  "scope": "foundation-only",
  "approvalReference": "<specific user trial approval>",
  "startBefore": "<timezone-qualified spending-admission expiry>",
  "plannedHours": 8,
  "planningAllowanceUsd": 75,
  "hardCap": false,
  "lossConfirmation": "DELETE swutgt-phase1 INCLUDING ALL RETAINED EVIDENCE"
}
```

Keep all eight full-lab prerequisite flags unchanged. Full `provision` still
requires them and approved seed context. Only the trial controller can select
its separate foundation path; it explicitly rejects site/plan actions and forces
`enableHumanVpn=false`. Ordinary callers preserve the previous VPN default.

Live checks are deliberately performed **after the private path exists**:
both S2S directions connected; every owned service hostname resolves exclusively
into the cloud private-endpoint subnet and completes hostname-verified TLS;
the existing Actions publisher identity can read scoped Blob/Cosmos/Search
metadata; and the management NIC's effective deny rules/firewall routes exist.
Short-lived publisher tokens travel only through secure ARM parameters and
protected guest-agent environment parameters, never cloud-init, CLI arguments,
logs or receipts. Redirects/proxies are disabled for these authenticated probes.
The management VM is not registered as a GitHub runner: a hosted controller uses
declarative managed Run Command, avoiding the self-hosted job queue/orphan risk.
No new data-read role or runtime secret-value access is granted.

These are not full live acceptance: utility behavior, image-archive publication/
ACR push, actual diagnostic ingestion/alert delivery, runtime secret reads,
Windows sign-in and human VPN/MFA remain unproven. A successful receipt explicitly
does not mark them complete.

The existing conservative eight-hour **full-four-VM** core reserve ($33.36),
despite omitting those utility VMs here, plus the management/GitHub reserve
($8.259753) gives approximately **$41.62** direct planning cost. The difference
up to $75 is contingency, not proof of an all-in price. Vault transactions,
actual traffic/usage, taxes and failed/delayed deletion can add charges.
Budget alerts do not stop spending. Failed cleanup can leave approximately
$2.30/hour of infrastructure baseline plus usage.

The creation/check job times out after five hours; a separate hosted
`always()` cleanup job reserves two hours and runs even after a partially failed
deployment once admission was recorded. This targets cleanup before hour six
with a two-hour reserve, **not an eight-hour Azure TTL**: hosted queue delays,
platform cancellation/outages and deletion failures can exceed it. Cleanup
requires exact WaterGuard ownership and this attempt's trial tag on every existing
group, deletes only `rg-swutgt-u001-site`, `rg-swutgt-u001-data`,
`rg-swutgt-platform` and their scoped budget, then verifies absence. Retained
authentication, vault and GitHub recovery remain. A cleanup failure is a billable,
actionable failure, not success. Log Analytics may block fresh same-name
recreation for 14 days; no purge or retained-evidence survival is promised.
Rerunning only the failed cleanup job retains the original admitted reference;
it can delete that original attempt's tagged groups without granting new creation.
Do not rerun creation to repair cleanup.

**Manual fallback (automatic cleanup remains enabled):** in GitHub Actions,
select **Disposable Phase 1 environment**, **Run workflow** on `main`, then
`operation=teardown-foundation-trial`. Enter the original trial's `run ID-attempt`
as `trial_reference` and type
`DELETE swutgt-phase1 INCLUDING ALL RETAINED EVIDENCE` as `loss_confirmation`.
The original owner-triggered main workflow must already be completed; an active
run is rejected to avoid deleting resources while creation is still running.
Exact WaterGuard ownership and the original trial tag on every existing group are
required. An expired spending approval does not block cleanup. This operation
does not provision resources, register a runner, restore secrets or enable a
second trial. It deletes only the three lab groups and their matching budget,
retains the external vault/authentication and verifies absence in a receipt.
The full-lab `teardown` operation remains separate. The fallback must be merged
and the exact-main trust activated before it is executable; source publication
does not itself change trust or authorize deletion.

The user separately authorized integration/merge, exact-main trust activation
and trial execution. [PR #3](https://github.com/srvenkatms/smwtarget/pull/3) merged
at `7c27e9595ff82f67f8885cdd992fb9af2b03cf64`; the single existing trust was
independently verified against that SHA. Source CI
[44826000282](https://github.com/srvenkatms/smwtarget/actions/runs/44826000282)
passed all four jobs, including actual OpenPLC and Linux prerequisites.

The sole trial [44846629574](https://github.com/srvenkatms/smwtarget/actions/runs/44846629574)
was dispatched at 2026-11-21 00:52:06 UTC. Its creation step began at 00:56:50,
but Azure rejected the nested network template at 01:02:49: the resource copy
name `routes` collided with its property-copy name `routes`. Bicep compilation
alone had not caught this ARM validation error. **Private acceptance was not
reached; no successful lab provisioning or zero-charge result is claimed.**
Automatic exact-scope cleanup completed at 01:03:30. Independent scoped readback
at 01:25:31 verified all three lab groups and their budget absent, retained
authentication/vault present, and vault public access still disabled.

The bounded source correction renames only the Bicep resource symbol to
`workloadRouteTables`, preserving actual route-table names, routes and references.
Compiled-artifact packaging/verification and local compilation now reject this
resource/property loop-name collision, including inside nested deployments.
This targeted check is not comprehensive Azure validation. The correction is
published on the existing branch; main/trust remain at the tested trial SHA
above until separately authorized integration. **No second trial is authorized
or dispatched.** Full-lab acceptance flags remain unchanged.
The separate trial manifest's spending-admission deadline is expired at the
completed cleanup timestamp. This closes the consumed approval even if ARM
validation did not retain a deployment record, while leaving exact-scope cleanup
available. It is not credential rotation or a change to full-lab approval flags.

The user subsequently requested merging the manual fallback and starting one
fresh trial. [PR #5](https://github.com/srvenkatms/smwtarget/pull/5) merged at
`031e9064fc57bdab1c60604d3fe8ce6d0be76a5c` after all four CI jobs passed;
the single existing FIC was independently verified at that exact SHA.
Fresh trial [44975200529](https://github.com/srvenkatms/smwtarget/actions/runs/44975200529)
started at 2026-11-22 02:15:05 UTC, with creation beginning at 02:19:55.
Azure rejected the deployment at 02:26:54: the existing deployment identity
lacks `Microsoft.Network/virtualNetworks/join/action` required by DNS Resolver,
and public-IP creation returned `SubscriptionNotRegisteredForFeature` for
`Microsoft.Network/AllowBringYourOwnPublicIpAddress`. The declared public IPs
use ordinary Standard/static addresses, not custom prefixes; the feature error's
underlying cause is not established. No permission expansion or feature
registration was performed.

Automatic cleanup stopped at 02:27:29 because the Azure CLI budget model omitted
the actual ARM scope filter. The corrected ownership check reads the exact budget
ARM resource and requires its filter to equal only the three managed groups;
foreign/missing filters still fail closed. Under the existing trial cleanup
authorization, administrator recovery verified original attempt tags and used
that corrected check. At **02:35:04 UTC**, all three groups and their budget
were verified absent; the retained private vault and authentication remained.
Partial resources included VNets, NSGs, route tables and firewall policy, not a
successful full foundation. Private checks were not reached. Reported budget
spend of zero is delayed accounting, not proof of no charges. The consumed trial
is closed; no additional paid attempt is authorized.

The user subsequently explicitly approved adding only
`Microsoft.Network/virtualNetworks/join/action` to the existing IaC-managed
resource-management role, with disclosure of its subscription-wide scope.
Administrator Bicep deployment applied that one action. Live readback at
2026-11-22 02:49:00 UTC verified the exact added-action set, no removed actions,
unchanged data actions/scopes, and unchanged existing role-assignment/ABAC and
delegation semantics. Reapplying Bicep updates role timestamps; those are not
permission differences. This resolves the declared DNS Resolver permission gap,
not live Resolver acceptance. No lab deployment or feature registration followed.

The actual compiled artifact from run 44975200529 was independently inspected:
public-IP API `2023-11-01`, SKU `Standard`, properties exactly
`{"publicIPAllocationMethod":"Static"}`; no emitted `ipAddress` (including null),
custom/public prefix, IP tags, zones or SKU tier. These declarations are
consistent with the [public-IP schema for that API](https://learn.microsoft.com/en-us/azure/templates/microsoft.network/2023-11-01/publicipaddresses).
No evidence-supported emitted-property/API mismatch explains the BYO feature
demand, and no ordinary-allocation workaround is established.
For subscription-administrator/Azure Support escalation, include subscription
`cdc3a3af-3639-47eb-89d6-31497f8b169f`, correlation ID
`25882e9a-44c5-49d2-af7a-f9afdbe91292`, error
`SubscriptionNotRegisteredForFeature: Microsoft.Network/AllowBringYourOwnPublicIpAddress`,
and failed nested deployment targets `rg-swutgt-platform/platform-network`
and `rg-swutgt-u001-site/site-network`, with expected public-IP names
`pip-vpn-cloud`, `pip-vpn-site`, `pip-site-firewall`. The preserved subscription
operation errors identify those nested deployment targets, not a surviving
individual public-IP operation after group deletion. Feature registration
was not authorized during that investigation.

The user later explicitly approved attempting only registration of
`Microsoft.Network/AllowBringYourOwnPublicIpAddress`, not public-IP creation or
a further paid trial. At 2026-11-22 02:58:57 UTC the administrator registration
call succeeded, and independent feature readback returned **Registered**.
The [feature registration API](https://learn.microsoft.com/en-us/rest/api/resources/features/register?view=rest-resources-2021-07-01)
is a subscription-level POST prerequisite, not a lab ARM resource deployment.
It was executed explicitly with the guarded subscription and existing tenant
context; no shared subscription default, deployment identity permissions or
provider registrations were changed. For recreation, read the feature state
and require `Registered`; do not register features implicitly in lab lifecycle.
The reported registration prerequisite is now satisfied, but successful
public-IP allocation has **not** been re-tested. No public IP, firewall, VPN,
lab group or additional trial was created by registration.

The user then requested merge and deploy. [PR #6](https://github.com/srvenkatms/smwtarget/pull/6)
merged at `1aa1ed443dd8b0f57cffdd4dfa1f31e519c50628`, with exact-main FIC
readback and one fresh trial [44978987479](https://github.com/srvenkatms/smwtarget/actions/runs/44978987479)
dispatched at 2026-11-22 03:05:07 UTC. The deployment got past the former
network prerequisites: cleanup inventory later included all three public IPs,
both gateway resources and the firewall. This is not proof every resource
finished provisioning or that private connectivity worked.

ARM returned three further concrete failures at 03:54:57 UTC:
the Cosmos publisher assignment raced creation of the `context` container;
the site VPN ASN `65520` was rejected as `InvalidAsn`; and both DCRs failed linked
authorization for `Microsoft.OperationalInsights/workspaces/sharedKeys/action`.
The source fixes explicitly depend on `sqlContainers[0]` before creating the
Cosmos role assignment, and replace only the site ASN with `65010`, a private
ASN used by [Azure's BGP configuration examples](https://learn.microsoft.com/en-us/azure/vpn-gateway/configure-bgp).
Cloud ASN `65521` and all routing/security intent remain unchanged.

No `listKeys`/`sharedKeys` call occurs in repository infrastructure or scripts;
the actual DCR PUT error requires the action on the linked workspace despite
the template containing only `workspaceResourceId`. There is no established
keyless template workaround for that service authorization check. The action
permits retrieval of workspace shared keys, so it must **not** be added silently
to the subscription-wide deployment role.
The smallest Azure-enforced scope is the exact WaterGuard workspace
`rg-swutgt-u001-data/providers/Microsoft.OperationalInsights/workspaces/law-target-yrdoxikwabeak`.
A separately approved administrator Bicep bootstrap can define a custom role
containing only that action and assign it at the workspace resource (not the
subscription). An assignable subscription scope on the role definition does not
grant keys; the role assignment must remain workspace-scoped. This requires
creating the workspace before the administrator grant, then creating DCRs;
the existing all-at-once foundation flow would need an explicitly reviewed
staging change. Its current role-delegation allowlist does not permit this new
role, and should not be broadened just to bypass administrator approval.
No shared keys would need to be retrieved/logged by automation, and private
ingestion/public-access restrictions must remain unchanged. That grant/staging
change is **not implemented or approved**.

The user subsequently approved all listed pending steps on 2026-11-22:
workspace-only grant/staging, integrating the tested Cosmos/VPN corrections,
exact-main trust and one new same-boundary foundation trial. The new
`workspace-bootstrap.bicep` creates only the owned data resource group and its
private workspace. Its successful deployment, exact approval/run tags and
single-workspace inventory must be verified before continuation; a consumed
bootstrap cannot start another trial.
`workspace-access.bicep` is an administrator entry point: by default it only
defines the one-action custom role; `grantAccess=true` assigns it to the
dedicated deployment identity at the deterministic WaterGuard workspace resource.
Existing subscription management/delegation permissions remain unchanged.
The role definition is retained; deleting the workspace removes its scoped grant.

The admitted Actions trial waits at most 20 minutes for that exact scoped
assignment and read-only effective-permissions verification. No keys are
retrieved. Role-assignment inventory disables Azure CLI's optional Graph
principal-name and role-name enrichment: verification uses immutable IDs and
must not require a new Graph token after the short-lived OIDC assertion expires.
From the existing approved human Azure context, after the active
trial bootstrap is verified, run:

```powershell
python scripts\foundation_trial.py grant-workspace-access `
  --manifest .local\foundation-trial.approved.json --run-reference RUN_ID-ATTEMPT
```

The command rejects foreign/inactive/non-owner runs, wrong workspace ownership,
consumed attempts and broader role definitions. All grant mutations use Bicep.
Timeout/failure leaves continuation blocked and independent automatic teardown
enabled. Human VPN and utility VMs remain disabled for this trial.

An early local staging regression initially lacked its new bootstrap mock and
inadvertently created the private workspace/data group with test-only tags.
The exact single-resource inventory and test approval/run tags were verified
before deleting only that group; absence was verified at **2026-11-22 06:25:51 UTC**.
No utility VMs, firewall, gateways or shared-key grant were created by that test.
The fixture was corrected and the whole unit suite now blocks unstubbed Azure
commands before any CLI process can start.

The user then explicitly approved distinct workspace names per trial rather
than waiting for the 14-day recovery window. Trial names are derived from the
single-use approval, passed consistently to workspace bootstrap, foundation
and administrator grant, and checked against the exact bootstrap inventory.
Deleted-workspace preflight still rejects a collision with that precise name;
other recoverable workspaces remain untouched. The normal full-lab path retains
its conservative recovery guard. No purge or recovery was performed, and this
naming decision is recorded separately from the key-action/trial approvals.

[PR #7](https://github.com/srvenkatms/smwtarget/pull/7) merged at
`72899491a763371389b2a6154948187a0df2e00c` on 2026-11-22 06:35:03 UTC,
after all four CI jobs passed. The existing single FIC was updated and read
back at that exact main SHA. The approved
[trial 44994559471](https://github.com/srvenkatms/smwtarget/actions/runs/44994559471)
was dispatched at 06:37:30 UTC. Workspace bootstrap succeeded; administrator
Bicep successfully created the single-action custom role and its exact-workspace
assignment. Existing subscription management/delegation roles were not expanded,
and no shared keys were retrieved.

The next verification failed at 06:46:48 UTC: Azure CLI returned null
`condition`/`conditionVersion` fields in the role permission object, causing the
strict whole-object comparison to reject the otherwise exact single action.
The source fix ignores only those two fields when null, still rejecting broader
actions, non-null conditions, unexpected permission fields and malformed entries.
The full foundation deployment/private acceptance was not reached. Automatic
teardown completed at **06:48:44 UTC**; independent readback at **06:49:19 UTC**
verified all three groups/budget absent and retained vault/authentication intact.
The scoped grant disappeared with its workspace; its unassigned custom role
definition remains. The consumed trial admission is expired. No second trial
was dispatched under that approval; a retry requires a fresh approval.

The user later explicitly approved merging the metadata fix, exact-main trust
and one new bounded foundation trial. [PR #8](https://github.com/srvenkatms/smwtarget/pull/8)
merged at `2de5baf7062a2024a433822b5a1820e695be26b1` at
2026-11-22 16:43:20 UTC after all four CI jobs passed. The single FIC was read
back at that exact main SHA.
[Trial 45045591519](https://github.com/srvenkatms/smwtarget/actions/runs/45045591519)
was dispatched at 16:45:21 UTC but its workspace bootstrap failed with
`InvalidTagValueLength`: the session-generated deployment approval reference
exceeded Azure's 256-character tag-value limit. No workspace grant was applied,
and the full foundation/private checks were not reached.

Automatic cleanup completed at **16:55:20 UTC**; independent readback at
**16:55:54 UTC** verified all three groups/budget absent, no workspace-key role
assignments, and retained vault/authentication intact. That trial's admission
was closed. The code now rejects oversized/blank approval tags before spending
and constrains them in Bicep as well; cleanup still accepts the original
invalid admission so this input error cannot block teardown. Full approval
provenance remains in session receipts rather than being squeezed into tags.
The user subsequently requested deployment again within the agreed scope,
authorizing one fresh same-boundary trial after this fix.

[PR #9](https://github.com/srvenkatms/smwtarget/pull/9) merged at
`450ace926e2e99079e3fa6efbe3d1f29971986e8` at 2026-11-22 17:01:03 UTC
after all four CI jobs passed. Exact-main FIC readback and a short valid approval
tag were verified before dispatching
[trial 45047182776](https://github.com/srvenkatms/smwtarget/actions/runs/45047182776)
at **17:02:40 UTC**.
The workspace-only grant passed verification; the full foundation ARM deployment
succeeded and the temporary management VM completed its readiness command.
The next check stopped at 17:55:49 UTC because Azure returned a nonempty
`vpnClientConfiguration` containing only default protocols `OpenVPN`/`IkeV2`
and empty authentication/certificate/connection arrays. There was no client
address pool or Entra/RADIUS authentication configuration. The source now checks
these settings rather than treating any nonempty response object as enabled
human VPN. Configured pools, authentication, certificates, connection settings
and unsupported protocols still block the trial.

Automatic cleanup failed at **18:21:54 UTC** because the site management subnet
was referenced by the temporary runner NIC in the platform group. Repeating
the same group order from the administrator context also failed. Recovery
verified exact trial tags and budget scope, then removed **data, platform,
site**, in that order: data endpoints reference cloud subnets, and the platform
runner NIC references a site subnet. This order is now enforced by the lifecycle
with regression coverage; it does not broaden deletion scope or detach
network protections. The prior private guest acceptance was not reached.

Recovery teardown and independent readback completed at **19:06:52 UTC**:
all three managed groups and the budget were absent, retained private vault
and exact-main authentication remained intact, and no workspace was purged
or recovered. The consumed trial admission was expired. No fresh trial was
automatically dispatched after that failure.

The user subsequently selected **implementation without another paid trial**.
The consolidated VPN/cleanup fixes passed all four CI jobs. Offline integration
now exercises the staged foundation orchestration through the actual guest
verification code and receipt, using stubbed Azure/DNS/TLS/service responses.
It covers Azure's disabled-P2S defaults, both connected tunnels, three scoped
authenticated metadata reads, effective management NSG/firewall routes, and
missing-tunnel/failed-command/missing-route rejection without a success receipt.
The suite-wide Azure process guard remains active. These checks validate code
paths, not live reachability or successful full Phase 1 operation. No additional
deployment, trust change or workspace-key grant was performed for this work.

Automatic teardown began at 03:55:02 and completed at **04:34:29 UTC**.
Independent readback at **05:19:56 UTC** verified all three lab groups/budget
absent and the retained private vault/authentication intact. The consumed
spending admission is expired; no additional deployment or permission grant
was attempted. Private acceptance was not reached.

## Prerequisites that remain real gates

Do not turn receipt flags on speculatively. Record a review reference and prove:

1. Correct tenant/subscription access, provider registration and scoped resource/
   role deployment permission; never change/fall back to a shared default subscription.
   Preflight also requires subscription-level
   `Microsoft.OperationalInsights/deletedWorkspaces/read` permission. A failed
   or incomplete deleted-workspace inventory blocks deployment, not an assumed
   empty recycle bin. Granting this permission is not automated or authorized here.
   When `enableSentinel` is true, `Microsoft.SecurityInsights` must also be
   registered before any paid foundation creation. Following the user's explicit
   `register` instruction, registration completed and independent readback
   confirmed `Registered` on 2026-11-23. Provider registration is a subscription prerequisite, not
   an ordinary deployable Bicep resource; the lifecycle does not bypass its
   declarative-only mutation guard. An authorized subscription administrator
   must perform the explicit registration and verify completion if it is missing
   in a future subscription:

   ```powershell
   az provider register --namespace Microsoft.SecurityInsights --subscription cdc3a3af-3639-47eb-89d6-31497f8b169f --wait
   az provider show --namespace Microsoft.SecurityInsights --subscription cdc3a3af-3639-47eb-89d6-31497f8b169f --query registrationState -o tsv
   ```

   This registers the namespace; it does not itself onboard a workspace,
   configure security connectors or prove native security coverage.
   Full run `45095668848` subsequently exposed an additional backend dependency:
   Sentinel's `onboardingStates` PUT attempts
   `Microsoft.OperationsManagement/solutions/write` for the exact
   `SecurityInsights(<generation-workspace>)` solution. The approved Actions
   subscription-wide management role does not contain that action.
   Template-visible permissions alone did not prove this service-side dependency.
   The user subsequently explicitly approved registration of
   `Microsoft.OperationsManagement` and a dedicated role containing only
   `solutions/write`, assigned only on `rg-swutgt-u001-data`. Registration has
   been independently verified. Both namespaces are now preflight requirements.
   The existing administrator `infra/workspace-access.bicep` entry point defines
   the dedicated role with `enableSentinel=true`; its `grantAccess=true` stage
   recreates the group-scoped assignment alongside the exact-workspace DCR
   grant after the owned generation workspace is created. It does not expand
   the subscription-wide management/delegation roles or allow Actions to grant
   itself this new role. `fullDeployment.sentinelAccessApprovalReference` is
   mandatory when Sentinel is selected. Bootstrap verifies the actual role's
   sole action, exact principal/scope and effective Actions permission before
   paid foundation continuation. Teardown removes the grant with its data group;
   the unassigned role definition remains for the next administrator stage.
   This is not proof of successful onboarding or native security ingestion.
2. Full cost estimate within the confirmed **$1,500 monthly** budget and explicit
   deployment approval, unless the manifest records the user's separately
   approved disposable cost-ceiling waiver. Period confirmation alone does not
   satisfy either approval path.
   Firewall/VPN/DNS/ACR/Search keep billing with VMs deallocated. Budget alerts do
   **not** enforce a hard spend cap.
3. West US 3 service/SKU/private-link support, subscription quotas/capacity, VM
   images, trusted launch support, policy and all address-range/client-network overlaps.
   Preflight evaluates SKU restrictions for the actual region; the current VMs
   are regional, so Zone-only restrictions do not reject them. Location-level
   subscription/eligibility restrictions still block. A future zonal deployment
   must also check its requested zones. An unrestricted SKU is not proof of
   sufficient quota, capacity or completed prerequisite review.
4. Existing Entra VPN enterprise application with assignment required, approved
   groups and Conditional Access requiring MFA, applicable assigned Entra licenses
   and supported Azure VPN Client profiles/routes/DNS. The default Microsoft-
   registered audience `c632b3df-fb67-4d84-bdcf-b95ad541b5c8` does **not** require
   the old manual Azure VPN Client registration/admin-consent step. This does
   not prove effective group assignment, MFA policy or user entitlement.
   `infra/tenant-vpn.bicep` now declares a retained single-tenant custom audience,
   the Microsoft-registered client preauthorization, assignment-required service
   principal and assignments only to the operator and administrator groups.
   It creates no client secrets, directory roles or Conditional Access policies.
   `scripts/vpn_access.py` requires an existing Entra Application Administrator
   or Cloud Application Administrator context before attempting changes and
   independently verifies the resulting group restrictions. Azure Owner,
   Global Reader and token scopes alone are not that authority.
   An optional reviewed `vpnAudience` manifest field is forwarded unchanged to
   Bicep for both foundation and site deployment. Omitting it preserves the
   existing Bicep default. The separate administrator template creates a custom
   app; the ordinary lifecycle never creates or grants tenant privileges.
   The main environment template configures gateway authentication. Enterprise-
   app assignments use the separate administrator entry point; tenant
   Conditional Access remains external. These prerequisites are not simulated
   as complete.
5. Windows Server Entra VM sign-in requirements and supported RDP client. The
   Windows Server extension does not prove Windows client join/Intune support or
   Windows Server per-desktop Conditional Access; MFA is enforced at the VPN.
   The supported Windows 11 client's **Use a web account to sign in** option
   (`enablerdsaadauth:i:1`) does not require that client to be joined to the
   target tenant. It does require a network-resolvable name matching the
   Windows device hostname; an IP address is not supported for this mode.
   `operator-dns.bicep` therefore declares a private `site.swutgt.internal` zone,
   automatic site-VM registration and cloud-VNet resolution through the existing
   DNS resolver. The zone and both links live in the data group so the existing
   data→platform→site teardown removes cross-VNet DNS references before deleting
   either VNet. The Windows computer name is aligned with its VM resource name
   (`vm-tgt-operator`, 15 characters) so registration and device naming agree.
   Private verification checks that actual
   computer name and its exclusive `10.50.2.5` DNS answer before reporting success.
   After provisioning, verify the actual `vm-tgt-operator` record and
   configure `site.swutgt.internal` as an Azure VPN Client DNS suffix before
   connecting to `vm-tgt-operator` with the web-account option. No public DNS,
   unreviewed static hostname or new DNS record-write permission is added.
   Follow the [supported Windows VM sign-in requirements](https://learn.microsoft.com/entra/identity/devices/howto-vm-sign-in-azure-ad-windows).
6. Retained RBAC-enabled Key Vault with durable, versioned certificate/auth
   secrets reachable through an approved path, external backup and rotation policy.
   Its secret values are not copied into git or ARM custom data.
7. Source-specific native-agent and bootstrapping egress. The baseline allowlist
   must be verified against actual AMA/Entra/Windows Update and endpoint-protection
   requirements; add only reviewed dependencies in IaC, never broad internet allow.

**Endpoint protection/Sentinel security coverage is not automatically complete.**
AMA is not Defender for Endpoint. Windows Server requires a server-appropriate
Defender for Servers/Endpoint entitlement and supported onboarding package.
No subscription-wide Defender plan or onboarding is enabled here. Native Entra/
Defender/Sentinel connectors and applicable raw-event exports require actual
licensing, supported tenant permissions and separately approved configuration.
`enableSentinel` explicitly gates paid workspace onboarding; security connectors
are not invented. Full endpoint/native security acceptance is blocked until these
are selected, approved and implemented against real prerequisites.
The latest subscription readback found an already-enabled Defender for Servers
Standard/P2 plan. This implementation did not enable or change that plan.
Existing subscription entitlement is not evidence that each new site VM has
successfully onboarded or produced native security events.
Read-only inspection on 2026-11-24 found `MDE.Linux` extensions on the plant,
HMI and edge, and `MDE.Windows` on the operations desktop, all with
`provisioningState=Succeeded`. All four AMA extensions and the Windows Entra
login extension also reported success. These were already present under the
existing Standard/P2 subscription plan; this inspection did not install agents
or change the plan. Extension success and the scoped assessment readback do not
establish actual sensor health, protection mode or native security-event
ingestion; those remain separate acceptance work.
Existing WDATP integration and unified server solution settings are enabled;
Linux exclusion is disabled. Regional quota for the four D2s_v4 VMs plus the
temporary runner and the pinned Marketplace images were independently checked.
This is not general service-capacity or native-agent acceptance.
The supported subscription `mdeOnboardings` readback (`2021-10-01-preview`)
also found existing Windows and Linux onboarding packages. In-memory decoding
of their base64-text envelopes confirms consolidated
`*.endpoint.security.microsoft.com` references in both and the separate exact
`events.data.microsoft.com` cyber-data destination; neither references the
legacy `winatp-gw` gateways. No package contents were logged, persisted or
executed. `defender-onboarding-cyber-data` allows only HTTPS:443 to that exact
documented destination from the four utility addresses, not the runner or VPN
pool. No regional destination is guessed and no wildcard, tenant-wide
connectivity switch or all-legacy URL list is added. See Microsoft's
[required common telemetry destination](https://learn.microsoft.com/en-us/defender-endpoint/standard-device-connectivity-urls-commercial).
This establishes the current supplied configuration's egress review, not
automatic per-VM installation, agent health or successful native ingestion.

The site firewall now includes operator-only Windows Update and certificate
validation egress, HTTPS-only Defender streamlined core/security-intelligence
destinations for the four utility hosts, and the Linux-only Defender internal
configuration endpoint. Sources exclude the temporary runner and human VPN
pool. Azure Firewall Standard does not intercept TLS; certificate validation
is not disabled. The Microsoft-managed `WindowsUpdate` FQDN tag can permit its
required HTTP endpoints even when configured as HTTPS:443. This is not a
general HTTP/internet allow.
Operator-only TCP/1688 to Microsoft's two documented Azure Global KMS addresses
also permits Windows activation through the existing Azure firewall public IP,
without bypassing inspection or adding a direct Internet route. Marketplace
entitlement is not a claim that guest activation has completed; verify it on the
live Windows VM. The exact addresses follow
[Azure KMS activation requirements](https://learn.microsoft.com/troubleshoot/azure/virtual-machines/windows/custom-routes-enable-kms-activation)
and must be reviewed if Microsoft changes them.

These rules follow [Windows Update FQDN-tag behavior](https://learn.microsoft.com/azure/firewall/fqdn-tags)
and [Defender's commercial streamlined endpoint requirements](https://learn.microsoft.com/defender-endpoint/streamlined-device-connectivity-urls-commercial).
Native acceptance still requires verifying the actual Defender for Cloud
onboarding connectivity selection, current agent versions and resulting events.
Legacy connectivity destinations, optional live response and web-protection
features are not silently enabled or claimed. Additional deployment-tool
endpoints must be reviewed if a different installation method is selected.
AMA remains associated with its private DCE/AMPLS; no public Log Analytics
ingestion fallback or blanket Azure Monitor allow is added. See
[AMA private networking requirements](https://learn.microsoft.com/azure/azure-monitor/agents/azure-monitor-agent-network-configuration).

### Full deployment, cost waiver and clean rebuild generations

The latest direct user approval prioritizes a working disposable full Phase 1
over a cost ceiling. Record it separately, without turning an incomplete
estimate or unverified security flag into a success:

```json
{
  "costApproval": {
    "mode": "disposable-without-cost-ceiling",
    "approvalReference": "<direct user approval reference>"
  },
  "fullDeployment": {
    "workspaceGeneration": "workflow-run",
    "workspaceAccessApprovalReference": "<workspace-only DCR grant approval>",
    "sentinelAccessApprovalReference": "<data-group-only solution-write approval when Sentinel is enabled>",
    "workspaceNamingApprovalReference": "<generation-specific naming approval>"
  },
  "vpnApplicationApprovalReference": "<custom VPN app and approved-group assignment approval>"
}
```

The cost waiver bypasses only the estimate ceiling/completeness and
`costEstimateReviewed` prerequisite. The configured $1,500/month scoped budget
and notifications remain; every identity, licensing, networking, secret-backup
and region prerequisite remains enforced. This is not a hard spending cap.

For Actions provision, `workflow-run` is replaced with the immutable run ID and
attempt in both hosted and private jobs. Both foundation and utility deployment
use the same `law-target-full-<generation hash>` workspace. After teardown, a new
run uses a new name. Preflight still rejects a soft-deleted workspace matching
the new name; unrelated old recoverable evidence is left untouched. Legacy
manifests without `fullDeployment` remain conservatively blocked by any
recoverable workspace in the managed data group. No purge or recovery occurs.

The full hosted bootstrap creates only that generation's workspace first,
verifies exact approval/run ownership and a single-resource inventory, and
waits up to 20 minutes for the approved administrator's workspace-only DCR
grant. Apply it with:

```text
python scripts/foundation_trial.py grant-workspace-access --manifest <materialized-full-manifest> --run-reference <run-id>-<attempt>
```

This command now supports both admission types without changing the one-action
role or expanding its assignment scope. The full path does not disable human
VPN or utility VMs and preserves the explicitly chosen Sentinel setting.
Generation naming and staging are implemented, not a claim of live rebuild
acceptance.

Full provision separates predeployment review from private runtime acceptance.
`preparation_gates` enforces every existing prerequisite except
`externalSecretBackupVerified`, then independently validates the current
GitHub recovery payload against its preserved fingerprint, certificate/key
pairs, expiry and password hash. It does not set that pending flag true.
Only an approved `fullDeployment` manifest can use this preparation path;
legacy manifests and foundation-only trials do not gain a utility staging
exception. Cost and all other security gates retain their existing semantics.

After the foundation/private runner and immutable image publication, the
`stage` lifecycle action creates the four VMs, their system-assigned identities
and existing exact HMI/edge secret assignments. Linux cloud-init installs the
dependencies but leaves `target-bootstrap` disabled and stopped, including on
reboot. It starts neither OpenPLC, the HMI nor the collector/relay. The Windows
desktop and approved host-monitoring/identity extensions can provision at this
stage; that is not utility software or PLC ingestion activation.

`site-command.bicep` then invokes the HMI and edge guests individually through
managed Run Command. Each guest verifies that its exact versioned vault URI
resolves only into the private endpoint subnet and performs normal
certificate-verified HTTPS retrieval using **its own system-assigned identity**.
Canonical payload hashes must equal the independently preserved, cryptographically
validated recovery source. No secret contents or bearer tokens enter command
parameters, cloud-init, receipts or logs; the temporary runner receives no
vault data-plane permissions.

Both reads must succeed before `externalSecretBackupVerified` is set in a new
effective manifest. The original approved inputs remain unchanged. The receipt
binds the two versioned URIs, payload/source hashes, intended principals, image
digests, approval and deployment generation. Activation rechecks that binding
and the current VM identities, and the HMI/edge repeat their own secret comparison
before enabling software. Failed or stale verification prevents activation;
failed activation is surfaced and leaves a potentially partial environment
requiring inspection and the existing exact-scope teardown. This is no promise
of atomic rollout or automatic rollback.

Private equality plus independently preserved recovery material proves the
predeployment backup/consumption prerequisite, not an actual evidence backup,
destructive secret-loss recovery drill or full site acceptance. The later
teardown/recreation test remains mandatory. Utility evidence is lost when its
stores are destroyed unless separately exported and restored.

### Scope-bound maintenance verification and quota headroom

#### Retained HMI/gateway paired replacement

`scripts\replacement_lifecycle.py` provides a separate, exact-generation
replacement path when the original HMI and gateway command resources cannot
be reconciled. It does **not** delete either original VM, disk, command history,
queued local audit/outbox evidence, or retained cloud evidence. Generation `r1`
creates `vm-tgt-hmi-r1` and `vm-tgt-gateway-r1` through the registered replacement
Bicep entry points. The originals remain deallocated. Their NIC addresses move
to `10.50.2.14` and `10.50.4.14`; the candidates inherit service addresses
`10.50.2.4` and `10.50.4.4`. Existing certificate SANs, the PLC writer allowlist,
private routes and the collector audit URL therefore remain unchanged.

The controller rejects changed original identities/disks, unexpected NIC
dependencies, occupied reserved addresses, pre-existing candidates and unknown
or in-flight maintenance resources. It checks regional SKU/image/quota
availability and an incremental monthly cost allowance, including two retained
new disks and two additional Defender P2 host allocations. This uses a reviewed
baseline plus explicit allowances, **not** a fresh billing forecast or spending
cap. No security plan, licensing or public ingress is enabled by this path.

Prepare nonsecret local evidence, then preview only the two original NICs, two
candidate machines and retained firewall:

```powershell
.\.venv\Scripts\python.exe scripts\replacement_lifecycle.py prepare `
  --cli-python <existing-Azure-CLI-python> --directory .local\<new-evidence-directory> `
  --baseline <preserved-original-generation-plan.json> `
  --manifest <approved-full-deployment-manifest.json> `
  --recovery <preserved-version-specific-recovery-fingerprints.json> `
  --cost-review <reviewed-monthly-cost-model.json>
.\.venv\Scripts\python.exe scripts\replacement_lifecycle.py review `
  --cli-python <existing-Azure-CLI-python> --directory .local\<new-evidence-directory>
```

Arm `watch` in an independently surviving process before invoking `apply` in
another process, with the same CLI and evidence directory. `apply` additionally
requires the original baseline and
`--confirm "REPLACE HMI AND GATEWAY <printed-plan-sha256>"`. The watchdog's fresh,
matching heartbeat is checked before writes. A worktree-wide operating-system
lock prevents different replacement windows from overlapping. The 90-minute
deadline includes provisioning, verification and parking; no further maintenance
operation starts with less than 20 minutes remaining.

VM creation is separate from permission grants: new identities must exist
before a second, exact-identity RBAC preview can be admitted. Software is staged
inactive. Both new VM identities must privately retrieve the pinned secret
versions and match the preserved recovery hashes before either activates.
The single reusable `target-maintenance-v1` command on each replacement gets
a fresh request ID for every operation. Previous output is archived before
reuse. Acceptance requires terminal ARM **and** guest success, a zero exit
code, fresh execution time and matching request/generation/hash. `Pending`
with exit code zero remains failure to verify.

The run checks confined pinned containers, bootstrap/Docker/syslog/AMA services,
HMI TLS and the gateway's authenticated private mTLS audit path, then parks
the candidates and firewall even on ordinary failure. An unresolved provider
operation is **not** preempted by shutdown: it blocks parking, is recorded and
observed separately, and requires intervention if still unresolved after the
bounded observation period. A timeout is not provider cancellation.
This watchdog is a recovery attempt, not a parking guarantee. Additional-VM
command guards remain enforced during cleanup; a blocked attempt stays alive
and records `parking-blocked`, the affected VM and its unchanged retry limit.
After the existing 30-minute post-deadline provider-observation bound it records
`parking-failed` durably and requires intervention, without interrupting the
unresolved command or extending the approved operating window.

Successful binding is recorded separately in `.local\replacement-active.json`;
superseded four-VM receipts are not rewritten. The old four-VM deployment and
inventory-based power/network tools must not be used to overwrite or silently
adopt this generation. Use `prepare-window --from-plan <previous-plan.json>`
with a new evidence directory, arm its `watch`, and invoke `resume` with
`--confirm "RESUME REPLACEMENT PAIR <new-plan-sha256>"` for another bounded paired
health window. This repeats private comparisons without accumulating command
names. `park` can explicitly finish a matching interrupted window once its
provider operations become terminal.

An incomplete initial run is not silently adopted. After successful parking,
`prepare-window --retry-incomplete` additionally requires both recorded
replacement identities, a successful exact-identity permission deployment and
terminal command inventory. The resulting fresh window repeats both private
comparisons before activation. Bootstrap fingerprints are computed from the
exact planned cloud-init bytes, not Windows checkout line endings.

A parked VM can project `instanceView.executionState=Pending` despite its
resource remaining `Succeeded`. That is not fresh execution success. Startup
alone can be admitted using an archived terminal-success response with the
same resource configuration/request and VM generation, after verified parking.
Any `Updating` provider resource or changed request still blocks startup.
The controller then waits for a fresh terminal online view before reusing the
command; the archived witness never authorizes a command update.

This is replacement and private service-path verification, **not** a complete
plant/operator/native-security demo or proof that queued evidence was migrated.
Whole-site generation adoption, portal native-host resource bindings, fresh
PLC-to-cloud ingestion and operator/security acceptance remain separate gates.
The explicit adoption/test path below addresses these gates without changing
historical receipts or enabling the legacy four-VM deployment.
No automatic rollback reclaims a service IP from an existing candidate NIC:
even a deallocated VM retains its NIC reservation. Preserve the plan and all
receipts for any separately reviewed address rollback.

#### Two-site end-to-end testing after replacement

The two experiences stay separate: a human uses the private HTTPS HMI through
the authorized Entra/MFA VPN, while the Azure evidence portal observes collected
process data and HMI audits. The monitoring app has no plant route or control
API. It is near-real-time collection, ingestion and UI polling, not a hard
real-time control loop; measure actual event ingestion timestamps.

For a newly authorized test, use `prepare-window --full-site` with the current
active replacement plan and a new evidence directory, then arm the independent
`watch` and invoke `resume` as above. The plan explicitly binds the unchanged
plant/operator generations and both replacements, requires exactly six VM
resources with the originals retained, and checks closed additional provider
commands. Both fresh private comparisons and paired service checks precede
plant/operator startup. The controller waits for explicit running power states
and closed plant/operator provider commands
before human observation begins. A temporarily absent startup power state is
reported and polled for at most ten minutes, never treated as running;
ambiguous power states still fail closed. Provider-command closure has a
separate five-minute bound. The observer waits
at most 30 minutes and stops at least 25 minutes before the parking deadline.
Only DNS-resolution errors in read-only observation get bounded recovery:
the observer records an explicitly unavailable cloud-query state and retries
every five seconds for at most 60 seconds, capped by the unchanged observation
end. Each attempt still performs the normal private-endpoint check. It never
substitutes cached results, a hosts override or a public endpoint; public-address,
authorization and other query failures are not retried. Persistent DNS failure
still ends observation and triggers guarded parking. This handles a measured
transient original-name lookup failure, not proof that its underlying DNS cause
or human-operated acceptance has been resolved.
HTTPS transport can also wrap a `socket.gaierror` inside `URLError`; the query
helper preserves that DNS classification for the same bounded recovery. Other
transport failures remain fail-fast and report only their reason type and
numeric errno, never raw exception content that could contain credentials.
Failed observations durably clear current cloud-query availability rather than
leaving the last successful status looking current. A historical generic
transport error without its underlying reason is not proof of a DNS failure.
Each observer query also writes an exclusive, flushed diagnostic receipt
(`*-monitor-query-<attempt-id>.json`). It records the last request phase
(request setup, private validation, token acquisition, HTTP open/headers, body
read or result validation), monotonic total/phase elapsed seconds, and exception
type/numeric errno when present. Wrapped transport errors retain their safe reason type.
Only canonical GUID values from `x-ms-request-id` and
`x-ms-correlation-request-id` are admitted as Azure request identifiers;
missing or malformed identifiers are omitted. No exception messages,
credentials, tokens, complete headers, query/response bodies or input values
are included. A receipt-write failure is explicit and terminal, not a successful
query or a DNS retry; the observer still attempts its durable unavailable
status. These diagnostics do not identify the cause of earlier timeouts and
do not alter private validation, query timeouts, retry policy or deadlines.
Exit triggers guarded parking of all four active VMs and the firewall;
controller exit alone is not proof that provider cleanup completed.
Historical pause, trial and provisioning receipts are not rebound.
If cloud observation fails after paired verification, a new window can use that
fully parked run as its predecessor only through an unchanged, verified plan
chain back to the active generation. This preserves the latest command witnesses
and cumulative window allowance without rewriting the active or historical
receipts; an unverified run, changed predecessor or pending provider operation
still blocks preparation.

The HMI HTTPS server uses one Gunicorn threaded worker with four request threads.
A three-second socket idle timeout bounds stalled TLS handshakes and incomplete
requests; this is not a total request deadline or protection against every slow
client. A local Docker regression exercises the actual server with a verified
fixture certificate, an idle TLS preconnection, a partial TLS record, and a
saturated thread pool. The previous single synchronous worker blocked a normal
`/session` GET while one completed TLS connection sent no HTTP request, then
recovered when that connection closed. This reproduces a blocking defect locally;
it does not establish the cause of an earlier Azure/VPN timeout or prove the
updated image deployed. Concurrent audit writers serialize the capacity check
and insert in one SQLite write transaction; durable intent-before-control remains
required. No private routing, authentication, operator controls or parking policy
is relaxed.

Actual operator evidence follows **human HMI action -> durable local audit ->
authenticated collector pull -> durable edge outbox -> private Monitor ingestion ->
`TargetEvidence_CL`**, queryable in the Sentinel-onboarded workspace. Correlate
`Kind == "hmi-audit"` intent/completion by `Payload.requestId`, named actor,
tag/value and observation time with the read-only PLC process samples.
`scripts/verify_hmi_control.py` checks the separately authorized human dosing
change and restoration; it performs no control writes. Seeded Cosmos
`target/context` describes assets/registers and is not operator activity.
This flow does not create Cosmos cases or authorize new Cosmos permissions.
Local fixtures are not a successful live human-operated demonstration.

### One-time paired runtime repair (separate approval required)

The replacement updater preserves the existing **one shared image for both
replacement hosts** contract: HMI web/audit and gateway collector/relay all move
together. It never targets retained original VMs or adds a per-role override.
The original-generation HMI updater continues to reject replacement VMs.
This is maintenance software, not a daily-startup build, reinstall or reseed.
Offline implementation/testing is not permission to publish an image or run it.

After separate release and powered-window approval, prepare a fresh
`replacement_lifecycle.py prepare-window --full-site` plan with
`--migration-image-approval <JSON path>`. The release JSON has exactly `image`
(immutable private `target-runtime@sha256:` reference), `sourceSha` (reviewed
40-character image-source commit) and `approvalReference`. Supply actual tested
release evidence; a source hash alone is not CI success or live acceptance.
The controller requires unchanged runtime source relative to that commit, and
each guest independently checks the pulled image's application/context file
hashes in an isolated, credential-free, network-disabled container.
On Windows, atomic receipt replacement retries temporary reader locks for at
most one second. Persistent write failures still propagate and a stale parking
watchdog still blocks startup; this does not relax its lease or parking deadline.

The new plan binds both exact VM IDs, principals, OS disks, private NICs/IPs,
network snapshot, previous/new image, bootstrap/configuration fingerprints,
private-recovery payload and source bundle. Run its normal `review` action,
arm the independently matching watchdog, then use its **separate**
`MIGRATE REPLACEMENT PAIR <plan SHA-256>` confirmation with `resume`.
Do not reuse an expired plan or the ordinary resume confirmation.
This maintenance-only window starts the pair and firewall, not plant/operator;
it performs no operator controls or equipment-read acceptance.

For owner-controlled VM shutdown, explicitly prepare the new window with
`--manual-shutdown-approval <owner-approval-reference>`. This mode is never
inherited silently from a previous window. It removes only the automatic
cost-parking watchdog requirement: software-operation deadlines, guest forward
and rollback expiry, real command closure, shared-image and exact-generation
checks remain enforced. Do not arm `watch` for this mode; it is rejected.
Success or failure leaves the controller in `awaiting-manual-shutdown`, without
automatically stopping VMs or claiming parking, image adoption or human acceptance.
The owner must use Azure **Stop** and verify **Stopped (deallocated)** for all
six retained/current VMs. VM compute charges continue until deallocation;
disk/storage charges remain afterward and the firewall is billed separately.
After owner VM shutdown, explicitly run the window's `park` action:
it refuses any VM power writes in manual mode, verifies
all six exact identities are already deallocated, then completes the existing
declarative firewall parking and verified migration/rollback adoption.
An unresolved deployment, failed rollback or changed identity still blocks
completion. Manual shutdown does not make an expired or unconfirmed-command
window usable again, and does not authorize a new live run.

Migration preparation preserves the original network inventory in
`network-before.json`, bound by the immutable migration fingerprint. After
verified firewall deallocation, finalization permits only removal of the
declared firewall IP-configuration reference from `AzureFirewallSubnet`.
It still compares every other network field exactly, including routes, NSGs,
NIC bindings and policy rules. A missing or altered original snapshot blocks
this comparison; never replace the migration fingerprint with a new baseline.
For older plans without that file, an independently reconstructed snapshot
is usable only if its complete fingerprint exactly matches the original
immutable fingerprint and its provenance is preserved. Parking and local
adoption do not extend expired guest-update authority.

After owner recovery of an existing running pair, a failed-but-terminal managed
command is not a successful startup witness. For separately approved verification
only, use `prepare-verification --from-plan <historical-plan>
--manual-shutdown-approval <new-approval>` with the usual CLI/evidence-directory
arguments, then `verify --confirm "VERIFY RUNNING REPLACEMENT PAIR <plan-sha256>"`.
This creates a new, single-use, source-bound window of at most 30 minutes. It
requires the exact recorded running generations, ready agents and truly terminal
commands; it reviews and submits only the existing `verify-secret` and `health`
maintenance operations. No activation, image update, VM power operation,
firewall/RBAC change, active-lineage adoption or automatic shutdown is allowed.
Private verification refreshes the existing guest verification receipt but
never exposes the secret. An unsuccessful check is reported as failure, not
repaired silently. Software/guest health does not prove plant readings or human
control acceptance. Existing normal installation/startup/parking admission
remains separate, and prior expired plans remain immutable historical evidence.

Both guests stage before either is changed. Old containers/images remain
available; new containers inherit the exact existing configuration,
confinement, environment and persistent mounts. Runtime secrets are not
reinstalled or emitted in receipts. Each role's shared configuration, bootstrap
image marker and existing verified-secret binding move together. Guest absolute
UTC expiry is checked after preparation and before forward mutations; rollback
has a separate, bounded deadline. Overlapping/unresolved guest transactions,
stale generations, foreign containers and uncertain provider operations fail
closed. Rollback failure is explicit, never reported as restored.

A durable pending marker blocks ordinary preparation/resume until both roles
have verified health and the existing parking path has demonstrably deallocated
all retained/current VMs and unallocated the firewall. Only then is a **new**
accepted-plan directory/pointer created, with matching declarative customData,
image/boot/health bindings and archived command witnesses. Historical plans and
receipts are not rewritten. A completely verified pair rollback instead keeps
the old shared image; incomplete evidence leaves startup blocked for reviewed
reconciliation. Parking remains available. Preserve accepted-plan artifacts
alongside the original deployment records for reproduction.

Normal later windows inherit the accepted image, not the one-time migration
operation. Offline regressions cover partial-host failure, lost Docker responses,
late commands, rollback failure, immutable adoption and real Linux file/lock
operations. They do **not** prove live equipment reads, human action/restoration
or fresh ingestion. Historical `/values` 503 remains a separate diagnostic;
successful HTTPS alone is not PLC health. This is a functional POC, not a
production high-availability project. Acceptance must demonstrate working
equipment reads, a human operator change/restoration reaching Log Analytics,
and normal stop/start without rebuilding/reseeding/manual repair.

An explicitly authorized **HMI-first** test instead uses
`prepare-window --full-site --hmi-first` with a fresh evidence directory and
the same parked predecessor, independently armed watchdog and exact-hash
resume confirmation. This mode is pinned in the plan; it is not inherited
unless explicitly requested again. It runs the existing four-role site and
unchanged collector, but the observer performs only unauthenticated GETs of
the private HMI landing page with normal certificate/hostname verification,
proxies disabled and redirects refused. An unsuccessful HMI check fails
immediately and triggers the same guarded parking. Cloud queries are not
performed by this observer and therefore cannot cause an early shutdown.
The existing cloud observer remains the default with its unchanged fail-fast
policy. Both modes retain the 30-minute observation bound, 25-minute cleanup
reserve, 90-minute plan limit, identity/generation/provider-command guards
and independent watchdog. HMI-first readiness means only private HTTPS
reachability: cloud availability, fresh PLC collection, human login/control,
restoration and agent acceptance are explicitly unverified. Separate authorized
read-only Azure/Cosmos checks may report their actual outcome without becoming
this mode's local-availability gate; they must never relabel missing or stale
cloud evidence as fresh. A receipt-write failure is not ignored.

Portal-only template changes can be reviewed during this explicit adoption:
committed differences to replacement, firewall, configuration or bootstrap
sources still block it. `evidence-rollout.bicep` updates only the existing
private app, using the exact successful tested/published image and existing
settings. `evidence_portal.rollout_current_generation` checks the current
parked generation, admits only the app/module preview, and verifies unchanged
identity, ingress, reader and context bindings afterward. It creates no grants.
`EVIDENCE_REPLACEMENT_GENERATION` selects an exact owned host generation;
native host queries map its resource IDs back to logical roles. Original host
records are not relabeled as replacement records.

The human signs in to the HMI and, for the existing simulated dosing test,
changes `ClDoseSetpoint` from `1.2` to `1.3`, waits for an observed rising
residual, then restores `1.2`. The agent never signs in or submits controls.
Acceptance requires actual cloud login audit, matching durable intent/result
pairs, baseline/process response/restoration and ingestion timestamps for those
same event IDs. Missing human action or records is explicitly incomplete,
not inferred from running services. Browser dashboard acceptance, Entra/VPN
session evidence, native security and Perception remain separate proofs;
Perception is not enabled by this test path.

The original private-evidence VPN profile routes only site, registry and
container-app DNS. An operator-side Monitor verifier additionally needs
`.loganalytics.azure.com` and `.monitor.azure.com` resolved through the existing
`10.60.3.4` resolver. The latter covers the canonical aliases
`api.monitor.azure.com` and `api.privatelink.monitor.azure.com`; resolving only
the initial query name is insufficient for the Windows client path.
`prepare_operator_vpn.py --profile <existing-owner-local-profile> --cloud-dns
--monitor-dns` prepares a separately named Monitoring test profile without
overwriting the original or changing authentication, server validation, routes
or gateway settings. The corrected connection is **smwtarget swutgt Monitoring
test v2**, in `.local\operator-vpn\azurevpnconfig-private-monitoring-v2.xml`.
The original private-evidence and first Monitoring test profiles are retained;
the helper also accepts the exact first Monitoring test profile as input.
The user imports/connects v2 in Azure VPN Client. Before starting a fresh bounded
window, verify normal Windows resolution of all three query/alias names returns
only the owned private endpoint addresses and an authenticated private Monitor
query succeeds. An explicit successful query to `10.60.3.4` alone does not prove
the normal Windows resolver is working. Public query DNS is never accepted as a
fallback. Preparing a profile does not apply it or restart parked VMs.

Native Cosmos Data Explorer also requires `.documents.azure.com` through the
same resolver, covering both global and regional account endpoints.
Explicitly adding `--cosmos-dns` to the `--cloud-dns --monitor-dns` preparation
command produces the separate **smwtarget swutgt Azure data v3** profile at
`.local\operator-vpn\azurevpnconfig-private-azure-data-v3.xml`. Existing profiles
are retained; the user imports the new profile once and connects it manually.
Authentication, provider framing, certificate validation and gateway settings
are preserved. The helper does not change global DNS, connect the VPN or grant
Cosmos data-plane roles. Verify normal client resolution of both account
endpoints is private after connection; a direct query to the resolver alone is
not sufficient. Native Data Explorer must use existing authorized Entra access,
not re-enabled keys or public networking. Failed reads and blank error tabs
are not evidence that a container is empty. The `context` container holds
versioned utility context, not raw telemetry; the provisioned `cases` container
does not imply an implemented or accepted case-publishing workflow.

Azure limits each VM to 25 managed Run Command resources. A new run reference
creates another resource; a Pending result with exit code zero is not success.
Do not delete historical commands or overwrite their execution evidence merely
to free a slot. `verification_reuse.inspect_existing` admits only an existing,
exactly bound verifier/activation wrapper with unchanged secret-version/hash
parameters, intended VM identity, and no unarchived output/error. Preserve its
configuration, fingerprint and prior state in a separate receipt before reuse.
Other command configurations require independent review, not automatic adoption.

**Live provider limitation observed 2026-11-30:** Azure rejected updates of
existing commands as well as creation when the VM already held 25 records.
Reusing a name therefore does not unblock a VM at the limit. Keep the count
below 25 for updates; a creation that fills the last slot can block the later
activation update. Plan headroom for the entire verification/restoration
sequence, not just its first command.

Azure also rejected deletion while the VM was deallocated with
`OperationNotAllowed: Cannot modify extensions in the VM when the VM is not
running.` Any necessary cleanup requires independently archived source,
parameters and execution evidence, explicit approval for exact resource IDs,
and sufficient authorized running/parking time. Approval to delete records
while parked does not authorize powering on VMs or extending a maintenance
window. These helpers do not automatically prune command history.

An explicitly approved maintenance window may reuse the existing verifier name
through `site-command.bicep` when quota headroom exists, setting a fresh 32-hex
`verificationRequest`.
The resulting guest proof binds that request and must have successful execution
and fresh start/end timestamps; neither an old success nor Pending is accepted.
`verificationMaintenanceApproved=true` additionally permits stopping only the
HMI/audit or collector/relay containers and their WaterGuard bootstrap/UI units.
Unexpected running workloads abort maintenance before any stop. No containers,
data or command records are deleted. Secret configuration, identities and
permissions are unchanged; reused command records are updated after archival.
The installed verifier's inactive-bootstrap/private-DNS/hash checks remain intact.
This intentionally changes service running state, not the secret or identity scope.

Only after both comparisons pass may separately approved existing activation
commands restart utility software. Restore the HMI UI through its retained
bootstrap hook, not a substituted image. A failed comparison means no activation
and final VM/firewall parking. Reuse does not extend an earlier test window,
authorize a new trial, prove a successful live comparison, or mark the original
backup prerequisite true. The normal deployment-generation verification path
is unchanged when `verificationRequest` is empty.

Custom VPN application setup is a separate retained authentication prerequisite:

```text
python scripts/vpn_access.py deploy --manifest <full-manifest>
python scripts/vpn_access.py verify --manifest <full-manifest>
```

Use Bicep 0.36.1+ (CI pins 0.49.2) and an already authorized Entra application
administrator in the configured tenant. The Graph extension is pinned to
Microsoft's v1.0:1.0.0 types. The returned `vpnAudience` must be reviewed and
placed in the deployment manifest. Application setup does not grant its caller
tenant privileges or change existing MFA policy. Its receipt explicitly does
not claim a live VPN/MFA sign-in.
For the locally installed checksum-verified Windows compiler, set these
process-only values before invoking the administrator command:

```powershell
$env:PATH = "$(Get-Location)\.local\tools\bicep-0.49.2;$env:PATH"
$env:AZURE_BICEP_USE_BINARY_FROM_PATH = "true"
```

This selects the new compiler without changing shared Azure authentication or
CLI configuration. An unrelated existing application with the same key, or an
application containing credentials, is rejected before applying the template.
Graph requires the delegated VPN scope to exist before it can be preauthorized.
The template therefore completes the scope/role/group configuration module
before applying the Microsoft-registered client's preauthorization in a
dependent module. It does not create both in one Graph update.

**Verified 2026-11-22:** after the user's Cloud Application Administrator
activation was independently observed, the administrator entry point deployed
the managed credential-free custom VPN app and an assignment-required service
principal. Readback verified only the approved operator and administrator
groups, the human-only app role and Microsoft-registered VPN client's exact
scope preauthorization. The first update failed because Graph required the
scope to exist first; the dependent-module fix was compiled and successfully
deployed. No tenant MFA policy or directory-role assignment was changed by
the script. The nonsecret receipt records `liveVpnMfaSignInVerified: false`;
successful resource configuration is not a native VPN sign-in.

The app, existing Entra groups, retained vault and deployment federation are
outside the disposable three-group teardown. Rebuilding redeclares the same
retained custom app by its immutable `uniqueName`; resource-group deletion does
not delete Graph objects. Full acceptance still requires actual site operation,
private ingestion, native security evidence, human VPN/MFA sign-in and a
verified teardown followed by a working recreation.

### Retained runtime secret store

`infra/retained-secrets.bicep` defines a separate
`rg-swutgt-retained-secrets` and deterministic Standard Key Vault. It enables
RBAC, 90-day soft delete and purge protection, disables public access and trusted
service bypass, and creates no secret values. The group and vault are excluded
from normal lab teardown. Purge protection is intentionally irreversible while
enabled; deletion can prevent same-name recreation for the retention window.

The store bootstrap gives the dedicated Actions identity vault read and
private-endpoint approval on this one vault, through an exact two-operation
custom role. The separately approved `infra/runtime-secret-access.bicep` adds
management-plane secret read/write on this vault only. It cannot delete/purge
secrets, change vault configuration or read secret values through the data plane.
These grants are separate from its existing subscription deployment roles and
require an administrator bootstrap.

The lab foundation defines the vault private endpoint and
`privatelink.vaultcore.azure.net` zone/link in the disposable data group.
Both versioned HMI/edge secret references must resolve to the same vault,
outside all three disposable groups, before deployment can pass. The private
runner DNS and private-endpoint verification include the owned vault host.
Destroying the lab removes this access path, not the vault or values. Without
the lab or another explicitly approved private path, data-plane access remains
unavailable; public access is never temporarily opened for setup or recovery.

The user selected **GitHub Actions secrets as the Azure-independent recovery
source**. `scripts/setup_runtime_recovery.ps1` generates a lab-only RSA CA,
HMI server certificate with IP SAN `10.50.2.4`, edge client certificate,
operator password/hash and HMI session key. Certificates expire after 365 days;
renewal/rotation is a separate explicit operation, not an implicit setup retry.
The operator name is the existing approved operator account; no Entra password
is reused. The CA private key and operator password are recovery-only, never
part of the VM runtime payloads.

Run setup from this checkout with PowerShell 7 and the development environment:

```powershell
.\scripts\setup_runtime_recovery.ps1
```

Setup records `.local/authentication/runtime-recovery.dpapi` with Windows
CurrentUser encryption **before** sending any value to GitHub. It stores one
`TARGET_RUNTIME_RECOVERY_JSON` repository secret and a nonsecret
`TARGET_RUNTIME_RECOVERY_SHA256` variable. Plaintext is passed through protected
process stdin, not command arguments or files. Retries reuse the encrypted
record, refuse a changed fingerprint and never silently rotate existing
GitHub material. Secret metadata cannot prove its contents; an actual workflow
restore is mandatory. GitHub secrets cannot be viewed/exported through the UI
or API. Protect the local Windows profile and encrypted file separately;
this choice protects against Azure teardown, **not** GitHub account/repository
loss or compromise.

The owner-only `restore-runtime-secrets` operation in `environment.yml`
verifies the exact-main workflow authorization and immutable Bicep artifact,
then compares the GitHub recovery fingerprint and validates certificate/key
pairs, trust, IP SAN, validity and the operator password hash. It invokes only
`infra/runtime-secrets.bicep` against the retained vault. Secure Bicep parameters
are written to a mode-0600 temporary file and removed after the command;
publication output/errors containing potential sensitive values are suppressed.
Only nonsecret versioned URIs, hashes and certificate expiry enter the receipt.
This operation does not create the lab foundation or execute lab cleanup.

Publication uses the ARM management plane, not a public Key Vault data-plane
exception. Microsoft's [network-security guidance](https://learn.microsoft.com/en-us/azure/key-vault/general/network-security#restrictions-and-limitations)
explicitly distinguishes ARM secret deployment from firewall-restricted
data-plane operations. Public access and trusted-service bypass remain disabled;
`enabledForTemplateDeployment` is not enabled. Runtime reads still require the
private endpoint and each VM's narrowly scoped managed identity.

**Verified 2026-11-20:** the recovery source was merged into `main` at
`e8e0b2e689f0e6fbc108a65201d03ae81bff01bd`. With explicit user approval,
the existing exact-SHA trust was updated and
[run 44820589505](https://github.com/srvenkatms/smwtarget/actions/runs/44820589505)
successfully validated the GitHub payload against its original fingerprint,
built/published/verified the immutable Bicep artifact and created both enabled,
versioned runtime secrets in the retained vault. Independent ARM metadata
readback matched both receipt URIs and certificate expiry. No public data-plane
access was enabled; foundation/provision/cleanup jobs were skipped.

This proves GitHub-to-ARM publication, **not** private data-plane value equality,
VM consumption or recovery after actual value loss. Those remain unproven.
`externalSecretBackupVerified` stays false pending the remaining recovery
acceptance; vault existence, soft delete, purge protection or local DPAPI alone
are not proof. All cost/security approvals and paid lab deployment gates remain
unchanged.

The cost tables below now include the sixth endpoint and ninth DNS zone.
Standard vault transaction pricing is explicit, but certificate lifecycle,
actual operation counts and demonstrated GitHub recovery remain unresolved. The
existing incomplete estimate remains a blocker. The vault has been created;
its lab-side endpoint/DNS code is published on the implementation branch and
has not yet been integrated into `main` or deployed.

## Disposable lab operation

The requested operating mode is **provision everything in the managed lab,
use it, tear it down completely, and rebuild from IaC on demand**. Scheduled
VM/firewall stop/start is not the selected lifecycle. Both utility-site and
collection/storage resources remain in the one configured subscription.

Teardown deletes the four utility VMs/disks and any temporary management runner
still inside the managed groups, firewall, both VPN gateways/public IPs,
DNS resolver, private endpoints/zones, ACR, Search, Cosmos, Blob, monitoring,
identities and other resources inside the three managed resource groups. It
also removes the lab budget and its deterministic external-secret role
assignments. The script checks that these groups, budget and assignments are
absent before reporting success. It does not merely shut down the VMs.

Git source, approved inputs, external Key Vault secret versions, tenant identity/
licensing prerequisites and independent image/evidence archives are **outside**
this disposable scope. They must survive to support
recreation. This is not permission to delete shared tenant resources. Their
costs, previously incurred usage and any applicable retention/minimum charges
do not disappear with teardown; there is no promise of a zero total Azure bill.

From an approved private client/runner, after satisfying the existing gates:

```powershell
python scripts\environment.py provision --manifest .local\deployment.json --context-file .local\reviewed-context.json
python scripts\environment.py teardown --manifest .local\deployment.json --confirm "DELETE swutgt-phase1 INCLUDING ALL RETAINED EVIDENCE"
```

`provision` builds the two images (or loads an independently preserved reviewed
archive using `--image-archive`), runs actual OpenPLC/container regressions,
deploys foundations, requires private endpoint access, publishes digest-pinned
images, deploys all four VMs, initializes Search/reviewed context and runs
inventory/private-DNS/hostname-verified TLS checks. The verifier rejects public,
mixed-subnet, non-HTTPS and certificate-invalid endpoints; a reachable TCP port
alone cannot pass. Live acceptance is still separate. It refuses
to replace existing VMs; explicitly tear down before a fresh rebuild.
An owned foundation-only partial deployment can be retried.

### Log Analytics soft deletion and fresh rebuilds

The workspace name remains deterministic:
`law-target-${uniqueString(subscription().id, resourceGroup().id)}` in the
fixed managed data group. Deleting/recreating that group does not rotate the
workspace name. Azure retains a soft-deleted workspace for **14 days**;
the [official recovery procedure](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/delete-workspace)
uses the same ARM **Create Or Update** operation and same subscription/group/
name/location to restore retained data and agent connections. A normal Bicep
redeployment is therefore **not** a safe way to demand empty logs.

Before any lifecycle `plan`, `foundation` or `deploy`, including both provision
phases, preflight makes a read-only subscription-wide
[deleted-workspace inventory request](https://learn.microsoft.com/en-us/rest/api/loganalytics/deleted-workspaces/list?view=rest-loganalytics-2023-09-01).
It works even after the data group is gone and avoids an inherited CLI default
resource-group filter. Any recoverable workspace in the **exclusively managed
data group** conservatively blocks deployment, irrespective of name/tags;
unrelated groups/subscriptions are not treated as collisions. This deliberately
does not duplicate ARM's `uniqueString()` algorithm in Python. Read errors,
malformed responses and incomplete/paginated inventories fail closed before
paid foundation creation. An existing active foundation can still be retried
when no recoverable workspace is present.

**Remaining limitation:** an immediate fresh same-name rebuild after teardown
is blocked until Azure's recovery window expires and preflight succeeds.
Earlier reuse requires a separately reviewed naming-generation design or
explicitly authorized permanent deletion; neither is implemented or authorized.
The lifecycle never purges or recovers a workspace automatically, including
during teardown. Group-absence verification is not proof of purged log data or
immediate name reuse. The check is point-in-time, not an atomic ARM
create-only condition; do not mutate/delete workspaces concurrently outside
the serialized lifecycle. Inventory propagation can also lag deletion; live
teardown/rebuild acceptance is still outstanding.

### Image pins and evidence loss

The input manifest is never overwritten. Resolved image pins are saved in a
sibling `<manifest-name>.provisioned.json`; deployment outputs remain separate.
Existing nonempty image pins must match published bits. To preserve identical
bits across deletion of ACR, export both `:build` images independently before
teardown and use the archive on rebuild. Otherwise a source rebuild can produce
new transitive-dependency bytes; the actual-image tests run again, and changed
reviewed pins require a new explicit review rather than automatic replacement.

Teardown is **data-destructive**. A permitted fresh rebuild creates empty stores
and republishes reviewed seed/index foundations, not previous telemetry, audits,
cases or logs.
Required evidence must be independently exported and restore-tested first;
there is no automatic export/restore implementation. Provisioning failures do
not trigger automatic destructive rollback. Inspect and explicitly tear down
partial deployments: paid foundations can keep billing after a failed run.

### Read-only full rebuild/restore review

Ownership inventory on 2026-11-24, starting at 18:33:45Z, found 107 ARM-listed
entries in `rg-swutgt-u001-site`, 47 in `rg-swutgt-u001-data` and eight in
`rg-swutgt-platform`. All three groups passed the existing exact ownership
guard; no runner VM/NIC/disk remained. These counts are not counts of nested
data objects. The four original VMs have three 30-GiB Linux OS disks and one
127-GiB Windows OS disk; deletion loses their state, local audit and backlog.
The owned data services are `sttgtyrdoxikwabeak`,
`cosmos-target-yrdoxikwabeak`, `search-target-yrdoxikwabeak`,
`acrtgtyrdoxikwabeak` and `law-target-full-d1fe7993eaa1c`.

Read-only protection/permission metadata confirmed 14-day Blob/container soft
delete and versioning, Cosmos periodic backups every 240 minutes with 24-hour
retention, and 30-day private-only workspace retention. The current caller has
blob read/write on `approved-knowledge` and `context-versions`, but no blob data
actions on `evidence` or `case-files`. Source schema/approved seed recreation is
supported; arbitrary historic evidence export/reimport is not implemented or
accepted. No new evidence/backup/secret data was read during this review.
Storage-account recovery is best effort and same-name recreation can preclude
it; Cosmos periodic restore is support-assisted into a new account without
restoring networking/RBAC. Neither is an implemented cross-service backup.

The retained vault/authentication groups, secret values, sole reviewed
federation, Entra application/groups and existing licensing remain exclusions.
Only the two original HMI/edge secret-reader assignments are explicit
out-of-group teardown targets. The supported full workflow uses a new
workspace-generation name; it does not purge/recover old workspaces.
Current reviewed execution remains main `3e20b99`; planning does not rotate trust.
Routine VM-only pause/resume is unchanged; a destructive test is separate.

A 2-4 hour infrastructure outage is a planning allowance, not a promise: the
original roughly 55-minute provisioning attempt failed finalization and needed
later repairs. The $1,950.05/month fixed planning floor is about $2.67/hour
before usage/security and unresolved charges, not a test cost cap.
The original 1.33-GB image artifact expires at 2026-11-24T20:28:27Z; no archive
download or independent inner-tar verification was performed by this review.
Fresh infrastructure/seed recreation with explicitly accepted unexported-data
loss cannot close historical evidence restore acceptance. The exact inventory
and bounded approval plan are preserved as private session deliverables.
No deletion, purge, recovery, new grant or workflow dispatch follows implicitly.
The user selected **defer destructive rebuild; preserve the current environment**
on 2026-11-24. No teardown/export/backup operation is authorized by that decision;
existing infrastructure continues billing and rebuild/restore acceptance stays
unverified. RDP/profile/support decisions remain unchanged.

### Approved external VPN and internal operator HMI access

On 2026-11-24, the user approved direct private HMI access and clarified the
intended paths: **external operator -> Entra/MFA VPN -> HMI HTTPS**;
**internal operator -> local operator machine/browser -> HMI HTTPS**, without
VPN for that internal site path. RDP is not required for either HMI workflow.
This does not claim the unresolved Windows RDP authentication issue is fixed
or that the Azure-emulated desktop has been interactively accepted.

`infra/hmi-vpn-access.bicep` adds exactly a supervisory NSG child rule and a
separate firewall collection group. Both permit only VPN pool `10.250.0.0/24`
to HMI `10.50.2.4`, TCP443. Existing internal operator `10.50.2.5` access is
unchanged. No public HMI endpoint, VPN-to-PLC port 502, VPN audit port 8443,
proxy, tunnel, new identity or weakened TLS/HMI authentication is added.
The same module is included in normal site recreation; the supervisory parent
NSG also imports the rule so later parent redeployment preserves it.

`scripts/hmi_vpn_access.py --manifest <approved-manifest> --approval-reference
<explicit-direct-access-approval>` performs ownership checks and ARM what-if
only. `--deploy` requires committed tracked changes, rejects any what-if mutation
outside the two exact child IDs, applies that Bicep entry point without
redeploying the VMs/network foundation, and verifies all existing supervisory
rules/firewall groups and four managed identities are unchanged. Drift,
occupied priorities and incomplete inventories stop the operation. Receipts
separately record rule deployment and **unverified** human control.

An external client needs the approved VPN connected and trusted HMI public CA.
Use `pwsh -File scripts\open_operator.ps1 -ExportHmiCa` to export only the
validated public certificate. Corporate/local permission is required before
manual trust installation; the helper changes no trust store. Then
`pwsh -File scripts\open_operator.ps1 -DirectHmi` checks the real private
signed-out page with normal TLS validation and opens the browser. The existing
`-ShowHmiCredentials` protected local dialog supplies the separate HMI credentials;
no credentials belong in query strings, logs or plaintext files.
Real operator sign-in and a deliberately chosen audited control action remain
human acceptance steps. Local audit persistence, session/CSRF checks and the
existing edge collection path are unchanged.

**Live rule configuration:** targeted ARM deployment `vpn-hmi-https` succeeded
at 2026-11-24T20:59:22Z. The first readback rejected Azure-added read-only
`size`/`ipv6Rule=false` metadata; normalization was corrected without ignoring
true IPv6 or actual address/port drift. Exact rules and unchanged existing
supervisory/firewall rules and four managed identities were verified at
21:27:39Z. This did not redeploy VMs, rotate main/federation, change tenant
authentication, or establish human HMI acceptance.

The current external client TCP443 check failed: source `100.75.192.28` on
`MSFT-AzVPN-Manual`, with `10.50.0.0/15` and `10.60.0.0/16` routes on that
interface and no WaterGuard `10.250.0.0/24` client address. The approved WaterGuard VPN
must be connected and its actual route/source rechecked; do not broaden the
firewall to that other VPN address. A certificate cannot fix a TCP timeout.
The public-only CA was exported and attached to the user conversation with
SHA-256 `9d181678729e340a20f8c9b43e2a013b2ecd47f45ac6fee313c0fdf2725fcf5e`.
The user's timeout/certificate question is **not** permission to install trust.
No client trust store was modified; corporate/local permission and real
TLS/login/audited-action acceptance remain pending.

After the user connected the approved WaterGuard VPN, readback found
`10.250.0.2` on `smwtarget swutgt Phase 1` with the correct `10.50.0.0/16`
and `10.60.0.0/16` routes. TCP443 passed. At 2026-11-24T21:31:24Z, a direct
HTTPS probe using the independently fingerprint-verified public CA validated
the server certificate/IP and returned HTTP200 with the real signed-out HMI
page. This probe used a process-local TLS trust context, **not** an OS/browser
trust change or certificate-validation bypass.
The user then said they were unsure whether corporate/local policy permits
Current User CA installation. Trust installation is therefore **not approved**
and has not been performed. The network timeout is resolved on the WaterGuard VPN;
normal browser trust, real HMI sign-in and an audited operator action remain
unverified. Do not retry the same permission question or bypass the warning.

At 21:47:44Z, after the user manually completed the certificate wizard, read-only
checks found the exact public CA in Current User Root and verified the real HMI
login page using normal Windows TLS validation, without a per-request CA or
agent trust-store changes. This proves technical trust presence, not corporate
policy permission. The live browser also loaded the actual login form.
After the protected local credential handoff, the user supplied plant readings
at 21:53:59Z (tank 56.78%, pump off, low/high 40%/90%). These are a human-reported
read observation, not permission to change controls.

The bounded `verify-hmi-login` workflow operation independently checks only
successful `/login` POST audit events for the configured HMI operator, utility,
and explicit `hmi_login_start`/`hmi_login_end` UTC window. The window must be at
most one hour within the last day and is checked before a paid runner is created.
Use the original `provision_reference`; the existing lifecycle creates one
temporary private runner and independently cleans it up. It does not redeploy
the foundation/site, log in for the operator, read session cookies/tokens,
change DNS, or write PLC controls. Public client DNS is not a query fallback.
The receipt distinguishes successful login audit from unverified operator
control, preserves failure when matching records are missing, and verifies
unchanged original VM identities.

The private query subsequently succeeded in workflow `45498781028` using
source `ded13ed661cd99bf8abe309964b0a82954450cd4`. The matching named operator
login was observed at **2026-11-24T21:53:41.760089Z**, result HTTP200, source
`10.250.0.2`, event `845171b8-4efe-48df-87b1-52784344e4d2`, request
`d5cae8e1-7196-4408-b56b-b933be4ac70a`. This closes the successful human login
audit gap, not control acceptance. Independent readback at 22:32:23Z found no
temporary Azure runner resources or GitHub runner registrations, and unchanged
original VM principals and HMI/network rules.

For this operation both original references are required:
`provision_reference=45258059966-1` and
`foundation_reference=45224138126-1`. The earlier dispatch `45497580193`
incorrectly derived a different workspace name and was rejected by the strict
site-parameter check before runner creation. No foundation redeployment or
weakening of that check was required.

### Graphical local HMI source

The graphical page in `site/target/templates/hmi.html` replaces only the plain
register-page presentation. Tank height, pump/motor rotation, outlet flow,
dosing and sensor labels follow authenticated `/values` observations. Outlet
consumption can continue with the pump off; motor animation is inferred from
the pump output register, not independent motor feedback. Missing or invalid
readings never become default zeros. A browser-session trend shows actual
observations and gaps, not generated historical data.
Blue dashed arrows explicitly connect tank level to the sensors and their
feedback to the PLC. They illustrate the simulated measurement relationship,
not installed field wiring or live packet capture.

The same picture labels Modbus TCP502 from the HMI application and the read-only
DMZ collector to the plant protocol filter, then local TCP1502 to OpenPLC.
FC03 reads holding registers; the HMI uses FC06 for confirmed setpoint writes.
The browser uses HTTPS443, never direct Modbus. These are logical request paths,
not observed packets or a claim that every shown connection is currently active.

Reads poll every five seconds without overlap, with an eight-second request
timeout. A failed/invalid read, session expiry, hidden tab, offline event or more
than twelve seconds without a successful read stops animations and disables
commands. Last values remain visibly stale. Reduced-motion preferences are
respected. No CDN, new static/API listener, authentication mode, public route or
cloud control path is introduced.

Existing named local authentication, TLS, session/CSRF checks and durable
intent-before-write audit remain authoritative. Tag selection, refresh and page
load send no commands. An explicit valid value and confirmation are required;
freshness is checked again after confirmation, and commands are never retried
automatically. A write acknowledgement is not proof of process-recovery
acceptance. Fixture tests use isolated fake transport, not real operator login
or PLC writes.

The initial source update was **not a live rollout receipt**. The bounded
25 November rollout and human demonstration below now provide separate live
evidence. Do not run full provision/finalize or
redeploy the foundation merely to change graphics. The future cloud
security/activity UI is a distinct, read-only application; its content and
freshness boundaries are described in the
[target UI responsibilities](target-architecture.md#operator-and-security-ui-responsibilities).

### Bounded graphical HMI rollout

The manual `update-hmi` operation is separate from full `provision`/`finalize`.
It requires the original provision reference `45258059966-1`, foundation
reference `45224138126-1`, and the exact approval
`REPLACE vm-tgt-hmi WEB UI <reviewed workflow commit SHA>`. Obtain the human's
explicit interruption/rollback consent before dispatch; coordination or generic
completion instructions do not provide that consent.

The hosted build tests the actual images and the isolated HMI template/private
API, then hashes its image archive. One existing-policy temporary private runner
verifies that archive and publishes only the runtime image under a source-specific
tag, returning its immutable registry digest. The compiled
`infra/hmi-update.bicep` declares only a managed command on the existing
`vm-tgt-hmi`; it cannot select another VM. No foundation, full site deployment,
context/Search publication, additional role, DNS/firewall change or control
write is part of this operation.

Before replacement, the guest checks original configuration, IMDS VM generation,
current HMI/audit image and confinement, previous-image availability, and normal
certificate-verified private HTTPS. It clones the existing HMI Docker
configuration, changing only its image. Authentication/session keys, CSRF,
TLS material, environment and audit/data mounts remain unchanged. The audit
container must retain its identity, configuration and running process; retained
audit row count and maximum ID must not decrease. No passwords, session tokens,
audit bodies or operator login enter the receipt.

Only the HMI web container is interrupted. On a checked failure, the guest
restores the previous pinned service and verifies HTTPS/configuration/audit
preservation before reporting verified rollback. The previous image stays
cached. Docker/VM failure or unavailable readback can prevent verified rollback;
the operation then remains failed/unverified and requires explicit recovery.
Allow roughly ten minutes for bounded checks and rollback, not a guaranteed
three-minute outage limit. Image pull occurs before interruption. Existing
session keys are preserved, but the normal fifteen-minute session expiry still
applies.

Successful replacement installs an isolated `target-hmi-ui.service` ordered
after the original bootstrap. Its failure does not trigger the original shared
bootstrap's restart loop or repeatedly recreate the audit container. A failed
later-boot replacement restores the original image where possible, records
`/opt/target/hmi-ui-failed`, and blocks automatic retry/graphical acceptance.
Foreign or different maintenance state is not overwritten; this bounded initial
update does not authorize a subsequent update or recovery. Installing this
mechanism is not proof of an actual reboot test.

The host records success only with complete guest evidence and unchanged original
four-VM generation/principal/network snapshots. Failed ARM commands receive an
exact command readback; missing, still-running or mismatched-image rollback
evidence is explicitly unverified. The independent hosted cleanup job runs even
after failure and verifies removal of the exact temporary Azure runner resources
and GitHub registration. Its absence must also be independently checked before
claiming live completion.

The same HMI-only compiled command supports `inspectOnly=true` for guarded
read-only diagnosis of the original pinned services' command, user, mounts and
confinement. It excludes environment contents, secrets, audit bodies, login
and process writes; it does not create a private runner or replace a container.

**Initial live attempt, not acceptance:** user-approved run `45555964378` from
source `b33a064` stopped at the original-service/confinement guard before the
replacement transaction. Its receipt reports unchanged four-VM/network
snapshots; hosted cleanup succeeded, and independent Azure/GitHub reads found
no temporary runner. No rollback was required by that pre-transaction failure,
but the receipt correctly does not claim verified rollback without guest
evidence. The scoped read-only diagnosis confirmed Docker reports canonical
`CAP_`-prefixed capability names. The guard accepts exactly equivalent prefixed
or bare names without changing the cloned configuration; extra or missing
capabilities still fail before replacement. The actual Docker CI fixture now
includes those capabilities.
After a successful HMI update, the same private runner performs existing
read-only recovery checks: actual Linux services/process read, native protection,
and independent private cloud ingestion. Their separate receipt is not human
login/control acceptance; failure does not silently undo an otherwise verified
HMI image or claim overall recovery success.
Preview, offline tests and CI do not establish the deployed graphical page,
human login/control acceptance, internal Windows access or deferred rebuild.
The dated external HMI demonstration below closes only its explicitly verified
login/control gaps; internal Windows access and deferred rebuild remain separate.

### Verified external graphical HMI demonstration

The first four working-demo steps were verified on **25 November 2026**:
post-resume actual service/private-ingestion health, the deployed graphical
HMI, external human sign-in, and a specifically approved human local command
with matching Azure audit/process evidence.

[HMI-only run `45677596292`](https://github.com/srvenkatms/smwtarget/actions/runs/45677596292)
succeeded from source `5b901356fc856f52ec7938d092b29179d25597db`, after its
four-job offline/Bicep/actual-Docker/OpenPLC CI passed. Only the original HMI web
service changed image, to
`acrtgtyrdoxikwabeak.azurecr.io/target-runtime@sha256:28bf4c3fe0dea1cd54b0813790f1c6d6eca58197dcf389b5664256fcb05f7a5d`.
The original `6c7eae3e...` runtime remains cached for rollback; rollback was not
needed. HTTPS, exact graphical template, settings, unchanged audit container
and isolated boot hook were verified. All four original VM generations,
principals and networking stayed unchanged. The post-update recovery receipt
verified actual plant/HMI/collector/relay services, installed native protection,
fresh process/HMI-health records, Linux syslog, Windows events and four
heartbeats in private Log Analytics. This does not claim fresh native security
event coverage or an actual boot-hook reboot test.

An intervening attempt (`45671232204`) was rejected before guest-command
creation because the HMI had reached Azure's 25 managed-command resource limit.
The successful retry archived and released exactly three completed successful
exact-source **read-only inspection records**, preserving their full receipts
in the Actions artifact. No guest audit data, retained cloud evidence,
activation/mutation command, other VM or security/network configuration was
deleted.

[Read-only audit run `45704129674`](https://github.com/srvenkatms/smwtarget/actions/runs/45704129674)
succeeded from verifier source `441e9dd9e487842083fa1fcb21ec4df83c691470`
and green exact CI `45702497930`, querying only the approved utility/operator
window `20:50:32Z` through `21:14:23Z`. It matched:

| Evidence | Actual UTC observation |
|---|---|
| Human `/login` success, VPN source `10.250.0.2` | `21:04:12.035549Z`; event `02122534-de1d-42ca-9619-413e4f06b80e` |
| `ClDoseSetpoint=1.3` intent and successful completion | `21:05:06.673366Z` / `21:05:06.699897Z`; request `0ae09286-d517-40b2-88e5-08ac7cc175e1` |
| Actual PLC setpoint and dosing output both 1.3 | `21:05:07.240511Z` |
| Chlorine rose from the pre-command 1.2 baseline to 1.21 | `21:06:07.460672Z`, while setpoint/output were 1.3 |
| Restoration to 1.2, paired intent and completion | `21:09:52.483406Z` / `21:09:52.519185Z`; request `dba79cfc-d6a1-4e25-a680-360897eae5ad` |
| Actual restored PLC setpoint and dosing output both 1.2 | `21:09:58.233923Z`; chlorine remained 1.22 while settling |

All process samples remained in automatic mode. The durable receipt reports
`loginAuditVerified=true`, `operatorControlVerified=true`,
`agentSignedIn=false`, `agentControlPosted=false`,
`chlorineSettledVerified=false`, and `physicalEquipmentAcceptance=false`.
The slow chemistry is intentional; a restored dosing output is not a claim
that chlorine instantly settles or that physical equipment was tested.

Both workflows' hosted cleanup passed. Independent Azure/GitHub inventories
also found no temporary VM/NIC/disk or runner registrations after the rollout
and after the audit run; the latter readback was saved at `23:39:56Z`.
Receipts are retained locally and in bounded-retention Actions artifacts,
not an off-site evidence backup/export/restore policy.
The user can disconnect laptop WaterGuard VPN after the manual private-HMI session;
private-runner Azure verification does not depend on that client VPN.

This closes the four-step external working demonstration only. Whole-edge/local
operator continuity, internal Windows/RDP sign-in, full teardown/recreation and
retained-evidence export/restore remain separate outstanding acceptance.
No cloud process/security UI, Perception integration, agent login/control,
foundation/context redeployment or new role grant is implied.

### Manual GitHub Actions provision/teardown

For the specifically approved **human-operated simulated dosing demo**,
`verify-hmi-login` additionally accepts `hmi_dose_demo=true`. This is a read-only
query option, not control authorization or a command sender. In the exact
bounded login window it requires the named VPN operator's paired durable intent
and successful completion for `ClDoseSetpoint=1.3`, followed by restoration to
`1.2`. Each request needs its own matching simulated cloud process observation
(setpoint and dose output), after completion and before the next command, within
three minutes. A recent 1.2 baseline, unchanged automatic mode, and an observed
rising chlorine sensor reading while the 1.3 command is active (within 15 minutes)
are also required. The simulator's chlorine response changes by 0.1% of the
remaining difference each second; it does not settle to a new target in a minute.
Chlorine settling is explicitly not claimed when the dose output is restored.
Hold each state
long enough for actual collection and process response; missing records, partial
operations, unexpected commands or missing restoration fail acceptance.
The operator must separately consent, confirm the baseline is 1.2, and submit
both commands manually. No agent signs in or writes PLC registers.
Physical equipment acceptance is explicitly false.

The bounded HMI updater reserves three Azure managed RunCommand slots for the
update and its read-only service/native-health checks. Azure permits at most
25 command resources per VM. Only when capacity is insufficient, it archives
and releases the minimum required completed successful **read-only HMI
inspection metadata**. Exact HMI generation/principal/configuration, child
resource ID, reviewed script fingerprint, empty parameters, completed state
and healthy HTTPS result are required. All selected records are saved and
round-trip checked before any exact-ID deletion, then reread for concurrent
changes. Archives and a partial/complete cleanup receipt accompany the HMI
Actions artifact. Unknown, active, failed, mutation or other-VM commands are
never pruned. This does not erase guest audit data, Azure logs, disks, service
configuration or the original activation; insufficient safe history fails closed.

`.github/workflows/environment.yml` supplies manual `preflight`, `provision` and `teardown`
operations, serialized so teardown cannot overlap another lifecycle run.
The owner/default-branch OIDC path and actual finalization are live-proven as
summarized above; this is not full operator/fault/rebuild acceptance.
It runs only from the private repository's default branch; publishing a feature
branch alone does not merge or activate it there.
The existing validation workflow still performs no Azure deployment.

Run `preflight` first after default-branch integration and exact commit-trust
rotation. It independently tests the actual Actions OIDC exchange/target identity
and mandatory compiled-template publication, without creating Azure resources or
running deployment/cleanup. It does not waive manifest approvals or prove
deployment-write access, native licensing, runtime configuration, or publication
of the larger image archive. A failed upload remains a deployment blocker.

**Bicep builds run in GitHub Actions**, not on the temporary deployment VM.
Both validation and provisioning call `.github/workflows/bicep-build.yml`.
Its isolated, read-only job installs the checksum-pinned Bicep compiler,
explicitly builds `main.bicep`, `runner.bicep`, `runner-command.bicep` and
the isolated one-time `authentication.bicep` and separately authorized
`deployment-access.bicep` bootstraps, plus `retained-secrets.bicep`,
`runtime-secrets.bicep` and `runtime-secret-access.bicep`, and
verifies their compiled ARM JSON against a commit-bound SHA-256 manifest.
Build-only CI/default manual builds do not upload artifacts. Provisioning
explicitly requires `publish-artifact: true`, publishing the templates/manifest
as a one-day private artifact; failed publication blocks bootstrap, with no
success-shaped fallback. No Azure credentials, OIDC permission or paid Azure
foundation are needed to build. Each template is bounded to 8 MiB.
The hosted bootstrap and private provisioning jobs download that same artifact
and verify the manifest against the build job's separate hash output and the
authorized immutable workflow commit before Azure login; template resolution
rechecks integrity before deployment. An Actions deployment with a missing,
modified or cross-commit artifact fails closed, without recompilation fallback.
Teardown/cleanup need no build artifact, so expired artifacts cannot prevent
exact-scope deletion. A standalone **Bicep build** manual dispatch is available
once this workflow is integrated on the default branch; push validation already
exercises it on the implementation branch.

The first actual Actions execution compiled the original three entry points with Bicep
0.49.2 and passed artifact integrity checks, but GitHub rejected publication:
**"Artifact storage quota has been hit."** This is an observed platform
blocker, not an Azure or compiler failure. The repository artifact inventory is
empty; shared/account usage or accounting delay remain unconfirmed causes.
GitHub says usage recalculation takes
6-12 hours; neither immediate recovery nor available allowance is assumed.
No existing artifacts were deleted and no billing/storage limits were changed.
Both compiled templates and the larger image archive require available storage
before the deployment handoff can be live-proven. Build-only success does **not**
establish deployable artifact publication or Azure readiness.

Bicep remains the Azure infrastructure source of truth; Terraform is not used.
The shared CLI wrapper rejects imperative Azure infrastructure/settings writes
and permits deployment only from the repository entry points or their verified
builds. This is a code-level invariant, not an Azure RBAC security boundary.
Existing ownership-checked deletes, image publication, validated seed content
and Search data-plane index initialization remain workflow-controlled lifecycle/
application operations. Native tenant/license/secret prerequisites are still
explicit external inputs, not newly automated by the build workflow.

The user explicitly selected **owner-triggered manual authorization** on
2026-11-19 rather than independent reviewer approval. Both initial dispatch and
reruns must be initiated by the owner; other actors, non-manual events,
other repository/owner IDs, non-`main` refs and mismatched workflow/checkout
commits fail before the private lifecycle job can proceed. Input materialization
rechecks authorization. Actions and checkout commits are pinned.
This is **not independent review or proof of a fresh interactive MFA ceremony**:
an owner-authorized API token can dispatch as the owner. There is no GitHub
Environment, required-reviewer or protected-branch feature dependency. Private
Free-plan repository secrets lack the former Environment's reviewer boundary;
limit repository/Actions/workflow write access and treat those credentials as
privileged. Native human-VPN MFA and all manifest cost/security gates remain.
Read-only inspection found zero repository runners, no live manifest and no
lifecycle workflow on `main`; publishing this branch alone cannot activate it.

Before enabling lifecycle runs, an authorized owner must:

1. Review/integrate the lifecycle code on `main` and restrict repository and
   workflow administration to approved identities. Do not equate manual dispatch
   by the owner with a second person's approval.
2. Provide an Entra OIDC federated deployment principal with audience
   `api://AzureADTokenExchange` and issuer `https://token.actions.githubusercontent.com`.
   Set repository variable `AZURE_CLIENT_ID`. Configure the repository's OIDC
   subject customization with ordered claim keys `repo`, `repository_visibility`,
   `actor_id`, `event_name`, `workflow_ref`, `workflow_sha`; retain immutable
   owner/repository IDs. The current read-only subject prefix is
   `repo:srvenkatms@66653353/smwtarget@1464531534`. The exact trusted subject must
   append `:repository_visibility:private:actor_id:66653353:event_name:workflow_dispatch:workflow_ref:srvenkatms/smwtarget/.github/workflows/environment.yml@refs/heads/main:workflow_sha:<APPROVED_40_CHARACTER_COMMIT>`.
   Confirm the actual issued subject before accepting this trust as live-proven.
   Never substitute a broad branch-only trust or keep an old Environment trust.
   Each new workflow commit needs separately reviewed trust rotation; the
   deployment identity must not be able to edit its own federated credentials.
   Federated credentials have no native expiry field and removing them does not
   revoke already-issued access tokens. This is owner authorization of a reviewed
   workflow, not a one-use, per-operation, independently reviewed approval lease.
   See the official [OIDC claims](https://docs.github.com/en/actions/reference/security/oidc),
   [repository subject customization API](https://docs.github.com/en/rest/actions/oidc)
   and [Entra exact-subject trust requirements](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation-create-trust).
   Review its exact subscription,
   resource-group, budget and secret-role deployment permissions; no tenant-wide
   permissions are granted by the workflow. Verify effective publisher-group
   membership/data-plane permissions for this identity as well. OIDC is not a
   substitute for the human VPN's Entra/MFA prerequisites.
3. Configure a dedicated GitHub App installed **only on this repository** with
   repository **Administration: write** (and mandatory Metadata: read).
   Supply repository variable `TARGET_RUNNER_APP_ID` and secret
   `TARGET_RUNNER_APP_KEY`. This is a privileged permission, not merely a runner
   label; protect/rotate the private key externally. GitHub App registration,
   owner installation and private-key creation remain explicit one-time
   owner-controlled prerequisites, not completed by this code. No Enterprise
   plan or organization transfer is required for repository self-hosted runners.
   The workflow validates installation-token access before paid foundation
   creation, then uses a fresh installation token after the long bootstrap.
   The selected temporary runner is described below; an always-on externally
   hosted runner is no longer required.
4. Set repository secrets `TARGET_MANIFEST_JSON` (the fully reviewed deployment
   manifest), `TARGET_CONTEXT_JSON` (approved seed document),
   `TARGET_WINDOWS_PASSWORD` and `TARGET_TUNNEL_KEY`. Set repository variable
   `TARGET_SSH_PUBLIC_KEY`. Runtime certificate/auth values remain versioned in
   external Key Vault, not in git. Hosted jobs use disposable hosted workspaces;
   the private VM/OS disk is deleted by independent hosted cleanup. Inputs are
   not uploaded as artifacts. The manual workflow creates its own per-run image
   archive; `TARGET_IMAGE_ARCHIVE` is no longer a workflow input. The Python
   lifecycle's explicit `--image-archive` remains available for reviewed restores.
5. Dispatch the operation. Teardown additionally requires the exact evidence-loss
   confirmation shown above, but deliberately does not require new spending
   approval to remove an existing lab. Provision still enforces the full
   manifest approvals, actual costs, region/access and security prerequisites.

Before the explicit authentication-setup request, neither custom OIDC federation
nor runner connectivity had been established by adding this workflow.
Azure sign-in/provider registration were separately
verified; no workflow was dispatched to provision/delete resources.

### One-time authentication bootstrap

The user authorized setup of Actions authentication/credentials, then explicitly
approved using the existing Azure administrator login for a **one-time Bicep
identity bootstrap**. This breaks the initial dependency: Actions cannot deploy
its own first Azure identity before federation exists. It does not authorize
the lab to skip its reviewed manifest, cost/licensing/MFA checks, default-branch
authorization or mandatory artifact publication.

`infra/authentication.bicep` declares only:

- Retained `rg-swutgt-authentication` in West US 3, tagged separately from the lab.
- User-assigned managed identity `id-swutgt-github-actions`, with no client secret.
- One federated credential with the exact repository/owner IDs, private
  visibility, owner actor, manual event, `environment.yml@refs/heads/main` and
  reviewed workflow commit. No wildcard or branch-only alternative is created.
- Subscription **Reader**, solely to establish read-only Azure authentication.
  No Contributor/Owner/User Access Administrator, data-plane role or tenant-wide
  Entra permission is granted; the identity cannot edit its own trust.

Infrastructure-write and RBAC-delegation permissions are **not granted by
this authentication bootstrap**. The user subsequently explicitly authorized
narrowly defined subscription-scoped deployment roles after disclosure of the
broader access; those are declared separately in `deployment-access.bicep`
below. Reader alone does not make the lab deployable. No subscription
Owner/Contributor role was substituted.

The authentication group is intentionally outside the three managed lab
groups, so full lab teardown does not erase its rebuild identity. It contains
no VM, disk, gateway, firewall, Key Vault or evidence store. Removing this
identity requires a separate explicit operation, including cleanup of its
subscription Reader assignment; lab destroy does not do so.

After checking the exact tenant/subscription and ownership of any pre-existing
authentication group/identity, the one-time administrator command is:

```powershell
$env:AZURE_CONFIG_DIR = Join-Path $PWD '.local\azure-auth'
$approvedSha = git rev-parse HEAD
az deployment sub create --subscription cdc3a3af-3639-47eb-89d6-31497f8b169f `
  --location westus3 --name smwtarget-authentication `
  --template-file infra\authentication.bicep `
  --parameters allowedTenantId=bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf `
    allowedSubscriptionId=cdc3a3af-3639-47eb-89d6-31497f8b169f `
    location=westus3 approvedWorkflowSha=$approvedSha
```

The authenticated administrator must match the configured tenant, not just
select a subscription argument. Use `--what-if`/ARM validation when reviewing
changes. The SHA must actually be the approved lifecycle commit, not an arbitrary
new checkout. A normal merge/squash to `main` can produce a different SHA:
rotate the same named federated credential explicitly, rather than broadening
trust. Until the matching reviewed code is on `main` and an actual Actions token
exchange succeeds, the subject mapping is configured but **not live-proven**.

Only the WaterGuard repository's OIDC customization is changed, using the ordered
claims above and `use_immutable_subject: true`; its previous configuration is
saved locally for reviewed recovery. `AZURE_CLIENT_ID` contains the resulting
nonsecret identity client ID. Current settings can be read with:

```powershell
gh api repos/srvenkatms/smwtarget/actions/oidc/customization/sub
gh secret list --repo srvenkatms/smwtarget
gh variable list --repo srvenkatms/smwtarget
```

`scripts/setup_repository_credentials.ps1` generates the Windows bootstrap
password, tunnel key and SSH key once, records encrypted recovery material
before publication, then supplies only the necessary password/key values to
GitHub secrets through stdin (not command arguments or logs). The public SSH
key is a repository variable. Existing credentials without that recovery file
cause a block rather than implicit rotation. A resumed partial setup preserves
existing secrets without claiming their unreadable values were verified equal.
The SSH private key is retained only inside
`.local/authentication/repository-credentials.dpapi`, protected by Windows
**CurrentUser DPAPI**. This depends on the current Windows user/profile and is
not an off-machine backup, portable export or verified restore policy. Do not
delete that file/profile without a separately protected recovery plan. These
values do not configure HMI/edge runtime certificates/authentication in an
external Key Vault, and no secret-backup prerequisite flag is marked complete.

GitHub App registration/private-key generation and selected-repository
installation require the owner's GitHub browser session; the CLI login does
not authorize those website actions. Use the private owner-only App described
above, Administration write plus mandatory Metadata read, no webhook/OAuth
permissions, and install it only on `srvenkatms/smwtarget`. Neither an App
registration nor an installation is implied by an Azure identity or repository
secret creation. Never paste passwords/private keys into conversation history.

`scripts/setup_runner_app.py` implements the supported owner-browser manifest
flow without exposing the private key in browser snapshots, process arguments
or terminal output. Its bounded listener binds only to `127.0.0.1`, requires an
exact Host header and unguessable callback state, rejects redirects when calling
the GitHub API, encrypts the newly issued App key with CurrentUser DPAPI before
publication and stops after completion/timeout. It preserves recovery in
`.local/authentication/runner-app.dpapi`. A read-only installation token first
checks the **actual complete selected-repository inventory**, not just a
narrowed token; a separate exact-repository Administration token checks runner
API access. Both temporary tokens are revoked. Missing/foreign/all-repository
installations block before key publication. Existing key secrets are not
silently replaced. The helper is an owner setup tool, not a workflow service
or retained runner, and must not be exposed publicly. After successful setup,
clear the temporary loopback Setup URL from the App's General settings.

**Actual setup receipt, 2026-11-19:**

| Item | Observed state |
|---|---|
| Azure authentication bootstrap | ARM validation and Bicep deployment succeeded; only the separate authentication group/identity, exact FIC and Reader assignment were created |
| Deployment identity | `id-swutgt-github-actions`; initially Reader, then two separately user-authorized custom subscription roles with constrained runtime delegation; no direct data-plane or tenant-wide grants |
| Repository OIDC | Ordered custom claims and immutable owner/repository subject format configured and read back |
| Runner App | `smwtarget-runner-srvenkatms`, App ID **5842547**, installation **183891209**; only `srvenkatms/smwtarget` selected; Administration write and Metadata read verified against the actual API |
| Repository variables | `AZURE_CLIENT_ID`, `TARGET_RUNNER_APP_ID`, `TARGET_SSH_PUBLIC_KEY` configured |
| Repository secrets | `TARGET_RUNNER_APP_KEY`, `TARGET_WINDOWS_PASSWORD`, `TARGET_TUNNEL_KEY` configured; metadata read back, plaintext values never read back or logged |
| Recovery material | Local CurrentUser-DPAPI records created; decrypt/resume checked; **not** an independent backup/verified external-secret restore policy |
| Still absent | Reviewed `TARGET_MANIFEST_JSON`, approved `TARGET_CONTEXT_JSON`, external versioned HMI/edge runtime secrets and their scoped permissions |
| Still unproven | Actual Actions OIDC exchange from matching `main`, end-to-end secret consumption, private runner/VM bootstrap and lab acceptance |

No lab VM, network, firewall, gateway, store or paid security service was
created by this setup. No manifest approval flag was changed. The GitHub
artifact-publication quota error is not resolved by credential setup.
A later different workflow commit or merge still requires exact trust rotation.

#### Separately authorized subscription deployment access

The user explicitly selected **"Yes, grant narrowly defined subscription-scoped
deployment roles"**, after being told that full group recreation needs broader
permissions that can affect other environments in the subscription.
`infra/deployment-access.bicep` creates two custom roles and assigns them only
to the existing Actions managed identity in the allowed subscription:

- **smwtarget Phase 1 Resource Management:** explicit write/delete operations
  for the declared lab resource types, ARM validate/what-if, required networking
  joins/private-endpoint approvals and effective-route/NSG inspection. There
  are no wildcard actions, direct data-plane actions, managed-identity/FIC
  writes, role-definition management, Key Vault writes, provider registration,
  workspace purge or deleted-workspace permanent-delete operations. Existing
  Reader supplies management-plane reads.
- **smwtarget Phase 1 Runtime Role Delegation:** role-assignment read/write/delete,
  with mandatory Azure ABAC condition version 2.0 on the actual assignment.
  Both writes (Request attributes) and deletes (Resource attributes) are
  restricted to the eight role IDs used by the lab and to Group/ServicePrincipal
  types. It cannot grant Owner, Contributor, User Access Administrator, Reader
  or either custom automation role, or remove those assignments. The allowed
  roles are VM User Login, VM Administrator Login, Storage Blob Data Contributor,
  Search Service Contributor, AcrPush, Monitoring Metrics Publisher, AcrPull
  and Key Vault Secrets User.

ARM validation and actual deployment succeeded; the two role definitions and
the condition-bearing assignment were read back. Every management operation was
checked against Azure's provider operation metadata. This is configuration
evidence, not a live Actions-token positive/negative authorization test.

**These grants are subscription-wide, not Azure-enforced isolation to the three
lab groups.** In particular resource-group deletion and allowed resource writes
can affect other environments, and the delegation condition limits role IDs and
principal types, not assignment resource-group names. The owner acknowledged
this scope; the immutable owner/workflow trust and exact-scope lifecycle
safeguards remain required. Do not present them as protection against a stolen
subscription deployment token or unrestricted workflow writer. The role lacks
direct trust-edit permissions, but can still delete a resource group containing
the identity; it is a privileged deployment identity, not a harmless Reader.
Implicit Log Analytics restoration still uses workspace write, so the existing
fresh-rebuild preflight remains essential even though purge operations are not
granted.

These retained bootstrap roles/assignments are not removed by lab teardown.
Changing/removing them requires the administrator's separate Bicep/revocation
operation; the deployment identity cannot modify their definitions or grant
itself an unconditioned replacement. No operator/publisher group was invented
or joined, no external Key Vault secret was fabricated, and no deployment
prerequisite flag was marked complete. The automation identity's effective
membership in the reviewed publisher group and data-plane rights on the
created stores must still be established/verified.

The authorized administrator bootstrap, after verifying the exact existing
identity and subscription, is:

```powershell
az deployment sub create --subscription cdc3a3af-3639-47eb-89d6-31497f8b169f `
  --location westus3 --name smwtarget-deployment-access `
  --template-file infra\deployment-access.bicep `
  --parameters allowedTenantId=bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf `
    allowedSubscriptionId=cdc3a3af-3639-47eb-89d6-31497f8b169f
```

References: [UAMI federated credentials in Bicep](https://learn.microsoft.com/en-us/azure/templates/microsoft.managedidentity/userassignedidentities/federatedidentitycredentials),
[GitHub OIDC customization API](https://docs.github.com/en/rest/actions/oidc),
[supported App registration URL parameters](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-using-url-parameters),
[supported App manifest registration](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest),
[Azure constrained role delegation examples](https://learn.microsoft.com/en-us/azure/role-based-access-control/delegate-role-assignments-examples),
[supported authorization-condition attributes](https://learn.microsoft.com/en-us/azure/role-based-access-control/conditions-authorization-actions-attributes).
The $1,500/month budget and all approval flags remain unchanged. Review the
complete expected cost for the intended provisioned hours/rebuild cycles,
including failed-cleanup exposure and external retained dependencies, before
approving deployment. The always-on estimates below are not an approved
on-demand usage estimate, and budget alerts are not an automatic teardown/cap.

### Temporary management runner

The user explicitly selected **implement and validate the temporary private
runner**. `infra/runner.bicep`, `infra/runner-command.bicep`,
`scripts/runner.py` and `scripts/runner_guest.py` implement that path. This is
an additional **temporary management VM**, not a fifth utility function.
No live deployment or acceptance is claimed.

The owner-authorized workflow uses a hosted bootstrap job to check all existing
manifest/seed/password/key gates, provider/image/SKU/deleted-workspace checks,
ten-vCPU regional/family headroom, stale runners and legacy DNS links. It builds
and exercises the actual runtime/OpenPLC images **before paid foundation
creation**, exports at most 8 GiB and uploads a private per-run artifact with a
SHA-256 handoff and one-day retention. Artifact upload/quota failure also
precedes paid foundation creation. GitHub's shared allowance/payment/usage
settings must permit this archive; Free's artifact allowance is not 8 GiB.

The hosted job creates foundations through Azure's public control plane, then
creates a regional D2s_v4 Ubuntu 24.04 management VM, NIC and 128-GiB E10
Standard SSD in the existing **platform group**. Its NIC is in Site subnet
`10.50.3.0/24`, fixed IP `10.50.3.4`, with no public IP, inbound access, NIC
forwarding or managed identity. The separate deployment leaves the main
foundation's management subnet/NSG/UDR stable on redeployment. The existing
ONE Standard firewall and TWO VPN gateways are reused: **no extra VNet,
firewall, gateway, public IP, private endpoint or peering is added**.
The transient host is included in the existing three-group budget scope.

Management NSG egress permits only private-service TCP 443, approved DNS,
Azure guest-agent fabric and firewall-routed public HTTP(S). Other private
egress, including OT and human-VPN clients, is denied. A runner-source-only
firewall dependency list includes GitHub/artifacts, signed OS repositories,
PyPI and Azure identity/control plane; it does not broaden the four utility
VMs' application allowlist. Management and gateway return UDRs force private
flows through the existing firewall. Live verification checks effective NSG
attachment/firewall routes, positive private HTTPS/DNS and negative OT TCP
probes, repeated after site creation. Negative probes alone are not proof that
a live service was reachable by another authorized client.

**Split DNS:** private zones link only to Cloud. The four utility VMs keep
their existing DHCP DNS path to Cloud resolver `10.60.3.4`. The management NIC
uses Azure fabric DNS for public bootstrap; local dnsmasq then forwards only
the exact owned service names (including ACR data/Cosmos regional endpoints)
to Cloud and other names to Azure fabric DNS. This preserves unrelated GitHub
artifact Blob/CNAME resolution without forwarding the whole Blob namespace,
opening public WaterGuard access or using a third-party public resolver. A private
upstream NXDOMAIN must not fall through to public DNS. Existing Site private-
zone links from an older foundation **block before paid deployment**: removing
a Bicep declaration cannot delete them in incremental mode. Perform a separate
loss-confirmed full teardown/review before changing that legacy topology;
no link is deleted implicitly. The Log Analytics recovery-window restriction
still applies after that teardown.
The exact `site.swutgt.internal` / `site-registration` link with registration
enabled is the intended Windows device-registration path, not a legacy
`privatelink.*` service override. The guard allows only that exact Site-linked
exception; other Site links remain blocked. In-place foundation recovery
exercised this distinction before any new infrastructure changes.

The guest checksummed pins are Actions runner **2.338.2**, Bicep **0.49.2**,
Azure CLI **2.88.0** and Docker **29.1.3** for Noble. Supporting Ubuntu packages
come from signed apt metadata; this is not a byte-for-byte lock of all
transitive OS dependencies. Package disappearance/hash mismatch is an explicit
failure, not an unpinned fallback. Real Ubuntu CI exercises package installation
and binaries; real dnsmasq integration checks owned/private, unrelated public
and private-NXDOMAIN behavior. Guest-agent delivery, boot/systemd, actual Azure
firewall dependencies and live private routing still require Azure acceptance.

After guest readiness, a fresh App installation token requests a repository
registration token, valid for up to one hour. This uses conventional
`--ephemeral --disableupdate --no-default-labels` registration, **not JIT
registration**. The registration secret is delivered as an ARM secure
parameter/managed Run Command **named protected environment parameter** and
consumed through the pinned runner's `ACTIONS_RUNNER_INPUT_TOKEN`, not CLI
arguments, cloud-init, ordinary artifacts or stdout. The App private key never
goes to the VM. Azure's guest agent and the runner's own credential files are
trusted secret-bearing components; do not claim no secrets ever reside on
the ephemeral disk or that root/Docker-capable code is isolated from them.
VM/disk deletion is not a retroactive token revocation: an already leaked
registration token can remain valid until expiry. Keep this dedicated repo
free of untrusted workflows; runner labels are routing, not authorization.
Pinned runners must be reviewed/updated within GitHub's update window;
automatic unreviewed runner updates are deliberately disabled.

One job uses the unique `target-private-<run-id>-<attempt>` label/name, verifies
the image hash, reloads/retests the archive and completes private publication,
four-VM deployment and seed/index/inventory checks. An always-run **hosted**
cleanup job verifies exact group/type/name/run tags before deleting that
attempt's VM/NIC/disk and separately unregisters only its idle GitHub runner.
Azure deletion does not depend on obtaining the cleanup App token. Stale or
busy runners are never automatically reused or removed. Rerun **all** jobs or
dispatch anew, not just failed private jobs; stale handoffs fail explicitly
instead of queueing on a deleted host.

Cleanup is not guaranteed after forced cancellation, runner/control-plane
outages or credential failure. An interrupted VM creation can leave a disk
before its tag-extension deployment completes; untagged/foreign resources
cause an actionable failure, not guessed ownership or deletion. Inspect the
original run and recover under explicit review; a full separately confirmed
three-group teardown can remove the managed environment. Partial foundations
are **not automatically rolled back or deleted** and continue billing.
Hosted full teardown does not need the temporary runner, new GitHub runner
registration, private data access or a new spending approval, but retains the
exact evidence-loss confirmation and ownership guards.

Official implementation evidence:
[ephemeral/update runner controls](https://docs.github.com/en/actions/reference/runners/self-hosted-runners),
[repository runner token APIs](https://docs.github.com/en/rest/actions/self-hosted-runners),
[managed Linux Run Command protected environment parameters](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/run-command-managed),
[pinned runner secret-environment parsing](https://github.com/actions/runner/blob/v2.338.2/src/Runner.Listener/CommandSettings.cs),
[current Microsoft-registered VPN audience](https://learn.microsoft.com/en-us/azure/vpn-gateway/point-to-site-entra-gateway).

## Costs

`python scripts\cost_estimate.py --hours 730` reproduces the candidate retail
baseline supplied by the coordinator from the official Azure Retail Prices API
on 2026-11-19 (USD, West US 3, Consumption). Three Linux B2s, one candidate Windows
B2ms, ONE Standard firewall, TWO VpnGw1AZ and Search Basic total **$1,450.51** for
730 hours, **before** disks, private endpoints, private DNS Resolver, ACR Premium,
Cosmos/Blob, logs/Sentinel, licensing, traffic, backups and tax.
The user subsequently selected **four D2s_v4 VMs for planning**, three Linux
and one Windows. Bicep and the example manifest now use those sizes instead
of the former B2s/D2s_v5 defaults. This does not select the historical B2ms
substitute or approve deployment; use the complete estimates below.
Thus the confirmed $1,500 monthly limit presents a material budget risk, not an
approved affordable deployment. Do not silently downgrade security/topology.
That historical command reports only the original partial comparison; it is
**not** the complete estimate below and must not be used to approve deployment.

### Actual-default indicative monthly estimate (reconciled 2026-11-20)

**The current defaults exceed $1,500/month before licensing or significant
usage.** Public-retail provisioned-resource baseline is **$1,950.05/month**,
**$450.05 (30.0%) above budget**. The explicit modest-usage scenario below is
**$2,032.54/month before Sentinel, Defender, Entra licensing, external secret
custody/export/restore and tax**. No subscription discount, credit, free trial,
reserved-instance saving or negotiated license benefit is assumed.

This is a 730-hour USD planning estimate, not a subscription quote, service/SKU
availability claim or spending cap. West US 3 rates were retrieved directly from
the [official Azure Retail Prices API](https://prices.azure.com/api/retail/prices)
on **2026-11-19**, using Consumption prices. Private DNS and Private Link have
global meters, explicitly distinguished below. WaterGuard subscription access is
now verified, but account-specific negotiated rates/credits and invoice terms
have not been retrieved; public retail is not a subscription quote.
The retained Standard vault transaction meter was checked on **2026-11-20**;
its new lab-side private endpoint and DNS zone use the earlier verified
Private Link/Private DNS rates. The vault exists, but the lab network and
this sixth endpoint do not yet exist.

| Actual template component / quantity | Public-retail unit rate | 730-hour/month amount |
|---|---|---:|
| Three Ubuntu `Standard_D2s_v4` VMs | $0.096/VM-hour | $210.24 |
| One Windows `Standard_D2s_v4` VM, Windows license included | $0.188/VM-hour | $137.24 |
| ONE Azure Firewall Standard | $1.25/hour, processing additional | $912.50 |
| TWO `VpnGw1AZ` gateways | $0.21/gateway-hour | $306.60 |
| One Search Basic unit | $0.101/hour | $73.73 |
| One ACR Premium registry, no replicas/tasks/connected registry | $1.6666/day x 730/24 | $50.69 |
| One DNS Private Resolver **inbound endpoint** | $180/endpoint-month, hourly prorating | $180.00 |
| Nine Private DNS zones, including vaultcore | $0.50/zone-month, first-25 tier | $4.50 |
| Six private endpoints: Blob, Cosmos, Search, ACR, AMPLS, retained vault | $0.01/endpoint-hour | $43.80 |
| One retained Standard Key Vault | Transaction-based; no Standard vault hourly instance charge | $0.00 fixed base; operations below |
| Three Standard static IPv4 public IPs: two VPN, one firewall | $0.005/IP-hour | $10.95 |
| Three 32-GiB E4 LRS Linux OS disks plus one 128-GiB E10 LRS Windows OS disk | $2.40/E4-month, $9.60/E10-month | $16.80 |
| Two scheduled log-query alerts, each five-minute frequency | $1.50/rule-month | $3.00 |
| **Provisioned-resource baseline** | Calculated before rounding rows | **$1,950.05** |

OS-disk sizing is an explicit **estimate assumption**, not a newly changed disk
declaration: `compute.bicep` selects Standard SSD LRS but inherits capacity from
the Marketplace image. Confirm actual image/disk metadata when versions can be
selected; a larger image costs more. There are no separate data/shared disks.
ACR registry price assumes images fit its included 500-GiB Premium storage;
excess is $0.10/GB-month. The `730/24` ACR line is a normalized monthly
comparison, not verified short-lifetime daily proration; the disposable
scenarios below instead reserve whole days. Search storage stays within its single Basic unit's
supported capacity; another unit costs another $73.73/month. Private endpoint
NICs/DNS links are not counted as extra endpoints/zones.

Only an inbound resolver endpoint is declared: **zero outbound endpoints and
zero forwarding rulesets**, so the separate $180/outbound-endpoint-month and
$2.50/ruleset-month meters do not apply. Likewise no VNet peering, load balancer,
NAT gateway, Bastion, public HMI IP, fifth/business VM, Foundry, advisory agent
compute or model tokens are declared. Ordinary VNets/subnets/NSGs/UDRs, managed
identities and RBAC assignments have no separate base hourly fee; services,
traffic and logs using them still incur their own charges.

### Explicit usage, retention and security assumptions

| Usage assumption for one planning month | Rate / calculation | Added cost |
|---|---|---:|
| 100 GB aggregate firewall-processed traffic | $0.016/GB | $1.60 |
| 200 GB aggregate Private Link processed ingress + egress, counting each billed traversal | $0.01/GB first tier | $2.00 |
| 100 GB aggregate site-to-cloud VNet-to-VNet VPN transfer, both in West US 3 | Same-region VNet-to-VNet transfer is uncharged per the VPN pricing FAQ; P2S/internet and cross-region traffic are separate | $0.00 |
| 1 million aggregate billable private DNS queries, including vault resolution | $0.40/million | $0.40 |
| Retained Standard vault: 10,000 secret transactions, including reads/publication/retries in this example | $0.03/10,000 operations | $0.03 |
| Four OS disks, 1 million billable 256-KiB-or-less transactions each | $0.002/10,000 operations | $0.80 |
| Blob Hot LRS: 100 GB average billed bytes, **including** versions/soft-deleted copies | $0.0184/GB-month | $1.84 |
| Blob: 100,000 writes/list-create + 100,000 reads + 100,000 other operations | $0.05, $0.004, $0.004 per 10,000 respectively | $0.58 |
| Managed boot diagnostics: 5 GB average LRS storage reserve | $0.0184/GB-month planning rate | $0.09 |
| Cosmos serverless: 10 million request units across both containers | $0.25/million RUs | $2.50 |
| Cosmos: 5 GB total billed data/index storage | $0.25/GB-month | $1.25 |
| Cosmos periodic backup: conservatively reserve 20 GB billed snapshot storage | $0.12/GB-month | $2.40 |
| Log Analytics: 30 GB total billable ingestion, about 1 GB/day, all process/HMI/AMA/firewall/VPN feeds combined | $2.30/GB; no shared free allowance credited | $69.00 |
| **Usage scenario addition** | Calculated before rounding rows | **$82.49** |
| **Baseline + usage scenario; Sentinel/Defender not enabled** | $1,950.0524 + $82.492 | **$2,032.54** |

The earlier B2s/D2s_v5 scenario of $1,909.08 included a $3.50 inter-VNet reserve
and was corrected to $1,905.58 before the new VM selection. Four D2s_v4 add
$119.136/730h in compute versus those former defaults.
The [official VPN pricing FAQ](https://azure.microsoft.com/en-us/pricing/details/vpn-gateway/)
explicitly excludes same-region VNet-to-VNet transfer charges, except P2S.
Both declared VNets are in West US 3, so that line is corrected, not a topology
change. Firewall processing and Private Link processing are still charged.

The Cosmos backup reserve models the declared four-hour/24-hour periodic policy:
six 5-GB snapshots, with two copies free and four potentially billed. Verify actual
serverless periodic-backup eligibility, measured backup bytes and redundancy
against the selected account's billing configuration; this reserve is not an
export/restore guarantee. The 5-GB managed boot-diagnostics reserve is separate
from the declared evidence Storage account; actual managed-storage usage must
be measured. Disk operations are not shared-disk extra-mount charges.

Log Analytics has 30-day configured retention, so no additional long-term
retention is assumed; the API lists Analytics Logs retention at $0.10/GB-month
where billable beyond included retention. The workspace's 1-GB/day ingestion
cap is **not a hard monthly spending cap**, does not cap other services and can
lag/drop evidence when reached. It does not prove that the combined sources
will fit 30 GB/month. At the configured ten-second polling interval there are
about **262,800 process records and 262,800 HMI health records** per 730-hour
month, before action/error audits, host/network logs or replay duplicates.
Actual `_BilledSize`/billable ingestion and diagnostic volume are required.

| Explicit security or usage alternative; **not selected/enabled by this estimate** | Public-retail reference / budget impact |
|---|---|
| Sentinel Pay-as-you-go | API `Sentinel / Pay-as-you-go Analysis` is **$4.30/GB**; 30 GB is **$129/month**. Validate the workspace's actual unified vs legacy billing to avoid double counting Log Analytics. If this is the unified combined ingestion/analysis rate, replace the $69 ingestion line: scenario becomes **$2,092.54**. If analysis is additive under the applicable legacy arrangement, add $129 instead: **$2,161.54**. Neither includes separately metered data-lake/automation/extended-retention use. |
| Defender for Servers Plan 1 | West US 3 API `Standard P1 Node`: **$0.00672/node-hour**, approximately **$19.62/month for all four VMs**; actual entitlement and supported onboarding still required. |
| Defender for Servers Plan 2 | API `Standard P2 Node`: **$0.02/node-hour**, **$58.40/month for all four VMs**. No MDATP-benefit discount credited. With the unified-Sentinel interpretation above: **$2,150.94/month**, **$650.94 above budget**, before unresolved items. This is an illustration, not selection or onboarding approval. |
| Entra MFA/Conditional Access and human VPN/VM users | Exact eligible licenses and user count unknown; existing entitlement is **not assumed free** and no per-user quote is fabricated. |
| Retained Key Vault, certificates, independent evidence/image exports and restore | Standard vault is now provisioned separately. Its secret-operation meter is included for the explicit 10,000-operation example only. Actual reads/writes/retries, retention-time activity, CA issuance/renewal and independent export/restore destinations remain unresolved. The Standard B1 $3.20/hour API meter is a Managed HSM pool, not this Standard vault; do not add it. |
| Higher usage/capacity | Extra Blob versions/soft-deleted copies, Cosmos RUs/storage/backups, ACR storage above allowance, Search replica/partition units, additional diagnostics/retention and traffic increase cost at their applicable meters. No universal evidence-volume forecast exists yet. |

The single site link and assumed fewer than 129 concurrent P2S clients remain
inside the VPN pricing page's included tunnel/connection allowances; the API's
$0.015/S2S-connection-hour and $0.01/P2S-connection-hour meters are not added for
these included connections. More connections require recalculation. Traffic
amounts are aggregate **billable traversals**, not assumed unique payload bytes.
P2S internet egress, cross-region/zone charges if applicable, public internet
egress above applicable shared allowance, support and tax are **not priced
as zero**: actual paths/volume/account terms remain required inputs.
No optional firewall capacity-unit prescaling is declared. The current firewall
pricing page explicitly says capacity-unit charges apply only when prescaling
is enabled; its separate Standard meter ($0.07/unit-hour) is therefore not
silently added to this topology. Any approved prescaling change needs repricing.
Action-group email volume is assumed within the published included allowance;
SMS, voice, webhooks/Logic Apps and additional automation are not declared.

### Selected VM plan: disposable-lab cost scenarios (2026-11-19)

**VM selection for planning only; not a complete quote or deployment approval.**
On 2026-11-19 the user explicitly selected **four `Standard_D2s_v4` VMs:
three Linux and one Windows**, replacing the former B2s/D2s_v5 defaults in
Bicep and the example manifest. All other component counts,
security controls and SKUs stay as declared. Authenticated checks found the
original sizes Location-restricted in West US 3; D2s_v4 had no reported SKU
restrictions, with regional and Dsv4-family usage both 0 of 100 vCPUs. Eight
cores would cover these four VMs, but metadata is not an allocation, capacity,
Trusted Launch/image or complete service-availability guarantee.

The official Retail Prices API returned Linux D2s_v4 **$0.096/VM-hour** and
Windows D2s_v4 **$0.188/VM-hour**, license included: combined compute
**$0.476/hour**, not the price of the complete environment. Reproduce with
`armRegionName eq 'westus3' and armSkuName eq 'Standard_D2s_v4' and
serviceName eq 'Virtual Machines' and priceType eq 'Consumption'`; exclude Spot/
Low Priority. No subscription discount or extra license benefit is credited.

#### Billing granularity and minimums

| Component | Verified rule and treatment in this estimate |
|---|---|
| VM compute | Pay-as-you-go duration, not a monthly reservation. The Linux/Windows pricing FAQs illustrate full-minute billing; exact candidate-meter sub-minute granularity/minimum was not established. The scenarios reserve whole VM-hours and do not rely on finer billing. Starting/stopping and stopped-but-allocated time is billable; disks/network can keep billing after VM deallocation. |
| Standard firewall, both VPN gateways, six private endpoints | Official pricing FAQs bill a partial hour as a full hour. Round each resource's lifetime **per cycle**, not just the monthly sum. |
| Three static public IPs | Hourly until the IP resource is deleted, even if its associated VM is stopped. Reserve all hours and do not credit the pricing FAQ's initial assignment-hour allowance. |
| Search Basic | Dedicated minimum is one replica times one partition, billed at the prorated hourly rate. No serverless migration, pause, agentic retrieval, enrichment or model usage is assumed. |
| DNS Resolver inbound endpoint | Published $180/month explicitly prorates to hours on early discontinuation. Use `180 * H / 730` as the planning normalization, not an asserted invoice-calendar formula. |
| Four Standard SSD disks | Published monthly tier prices prorate hourly, while transactions are separately metered. Size is still the explicit 3xE4 + 1xE10 assumption, not validated Marketplace metadata. |
| ACR Premium | Official price is per day, with storage included up to 500 GiB. The checked page does **not** establish a 24-hour minimum or precise sub-day rounding: reserve whole touched days rather than invent hourly proration. |
| Nine Private DNS zones | Official per-zone charge is calculated daily; partial months prorate. Reserve the full $4.50/month **per cycle** below until calendar dates/rebuild count are agreed; this is a conservative reserve, not a claimed monthly minimum. |
| Retained Standard vault | Secret operations are $0.03/10,000, not an H-hour reservation. Count activity across the entire month, including publication, verification, restart/retry and recovery after lab deletion. No Managed HSM, HSM-protected key or automated certificate/secret-renewal service is selected. |
| Two five-minute log-query alerts | Unit rate is $1.50/rule-month. Short-lifetime proration was not established by the checked billing references; reserve the full $3 **per cycle**, rather than assuming it shrinks with VM-hours. |
| Cosmos serverless, Blob Hot, logs and processing | Actual RUs, byte-time, operations, ingestion and processed/transferred GB. Cosmos serverless has no minimum provisioned-throughput charge. Hot Blob has no Cool/Cold/Archive early-deletion minimum; a different archival tier can introduce 30/90/180-day minimums. |

These are not all commitments that vanish at teardown. Entra/other user
licenses, an independently retained runner/network, archives and secrets remain
separate inputs. Do not select reserved/commitment tiers to obtain a short-run
price: their commitment can outlive deletion.

#### Full priced inventory and explicit usage envelope

`H` is the rounded **provisioned lifetime**, not just usable lab time, and
`f = H / 730`. Each table scenario assumes **one** full creation/deletion cycle
inside one 31-day planning window. Reserve **two hours inside H** for
provisioning/bootstrap/verification and cleanup: 8 provisioned hours allow at
most 6 useful hours under that assumption. This is not a measured SLA; gateway/
bootstrap/deletion failures can take longer and keep charging.

All components are conservatively charged for H even though deployment phases
overlap and VMs may start after the foundations. Resource deletion, not a
workflow timeout, ends the lifetime. The serialized workflow does not authorize
an overlapping second environment. A 730-hour row is an always-on reference;
actual calendar/billing periods can be 672-744 hours.

| Priced provisioned component | Calculation before rounding |
|---|---|
| Three Linux + one Windows D2s_v4 | `H * (3 * 0.096 + 0.188)` |
| ONE Standard firewall; TWO VpnGw1AZ | `H * (1.25 + 2 * 0.21)` |
| ONE Search Basic unit | `H * 0.101` |
| SIX private endpoints; THREE static IPv4s | `H * (6 * 0.01 + 3 * 0.005)` |
| ONE resolver inbound endpoint | `180 * f` |
| THREE E4 + ONE E10 OS disks | `16.80 * f` |
| ONE ACR Premium | `1.6666 * D`, reserving `D = 2, 3, 8, 31` whole touched days for the four H scenarios respectively; this includes a boundary-day buffer for short runs |
| NINE Private DNS zones; TWO log-query alerts | Full-month reserve `4.50 + 3` per cycle; not a statement that these services require a month-long purchase |
| Retained Standard vault secret operations | `0.000003 * N`, where N is the actual reviewed total monthly operation count, not scaled automatically by H or reset by lab teardown |

The usage envelope below is a **priced assumption, not measured load**.
It includes a fixed per-cycle bootstrap allowance so a rebuild is not priced
as idle hours only. Storage byte-time scales differently from request counts:
reserve average active Blob/Cosmos/backup/boot bytes of `100*f`, `5*f`,
`20*f`, `5*f` GB respectively, then multiply by the active fraction f.
This models a growing working set in a fresh environment, not automatic
restoration of previous evidence. A different working set must be repriced.

| Usage / one cycle | Volume assumption | Charge before rounding |
|---|---|---|
| Firewall processing | `250*f + 10` GB, including initial pulls/updates | Volume times $0.016/GB |
| Private Link processing | `500*f + 20` GB aggregate billed ingress/egress traversals, including vault traffic | Volume times $0.01/GB |
| Same-region VNet-to-VNet VPN data | `250*f + 10` GB | No same-region transfer fee per official FAQ; P2S/internet/export paths remain separate unresolved inputs |
| Private DNS queries | `1,000,000*f + 10,000` aggregate, including owned vault resolution | Volume times $0.40/million |
| Four disks' billable operations | `4,000,000*f + 200,000` | Volume times $0.002/10,000; no hourly transaction-cap discount credited |
| Blob Hot byte-time and operations | Active byte-time as above; each of writes, reads and other operations `100,000*f + 1,000` | `$1.84*f*f + $0.58*f + $0.0058` |
| Managed boot-diagnostics byte-time | Active byte-time as above | `$0.092*f*f` |
| Cosmos requests | `10,000,000*f + 1,000,000` RUs | `$2.50*f + $0.25` |
| Cosmos data/index and periodic-backup byte-time | Active byte-time as above, retaining the earlier four potentially billed backup-copy reserve | `($1.25 + $2.40)*f*f` |
| Combined process/HMI/AMA/firewall/VPN logs | `30*f + 0.1` GB, including bootstrap; no free ingestion credited | Volume times $2.30/GB |

Thus modeled core usage is `82.28*f + 5.582*f*f + 0.8898` USD for one cycle.
Vault secret operations are a separate `0.000003 * N` monthly term. N is not
yet selected or measured; the monthly scenario's illustrative 10,000-operation
assumption is not automatically assigned to every short run. Existing aggregate
Private Link/DNS volume reserves include the vault, not extra duplicated
traversals; reprice those reserves if measured traffic exceeds them.
Sub-cent charges remain in the sum; rows are rounded only for display. Log
volume must still be measured against the configured daily cap and actual
`_BilledSize`; replay/errors can exceed this envelope. Cosmos backup reserve
does not prove account support, retained-copy cost after deletion or restore.

| Provisioned H/month, one cycle | Provisioned footprint + granularity reserves | Core usage envelope | **Core priced subtotal, before vault operations** | **Headroom before vault operations/other unresolved inputs** |
|---:|---:|---:|---:|---:|
| 8 | $31.57 | $1.79 | **$33.36** | **$1,466.64** |
| 40 | $116.16 | $5.42 | **$121.58** | **$1,378.42** |
| 160 | $435.49 | $19.19 | **$454.68** | **$1,045.32** |
| 730 | $1,951.02 | $88.75 | **$2,039.78** | **-$539.78** |

**These are not all-in totals or a claim that the first three rows fit budget.**
Unresolved items below consume the displayed headroom; 730 hours already
exceeds the limit before them. The 730-hour footprint differs from the normalized
monthly baseline because it reserves 31 whole ACR days rather than 730/24 days.
The on-demand usage envelope explicitly
includes bootstrap and larger traffic reserves; it is not the earlier one.

Rebuild count matters. As a conservative example, the same **40 total hours**
split into **five 8-hour cycles** reserves 10 ACR days, five lots of the $7.50
DNS/alert reserve and five bootstrap allowances. Keeping the same monthly
data-growth envelope gives **$166.80** core priced subtotal, not $121.58, and
at most **30 useful hours** if each cycle consumes two overhead hours. Runner
build time, monthly vault operations, exports and license/retention tails still
need adding. If H means
useful hours instead, add the measured setup/cleanup hours **before** calculating
these costs. Failed cleanup can erase any apparent saving; there is no timed
automatic teardown or hard spending cap implied by these figures.

#### Security alternatives and costs that survive lab deletion

Nothing in this estimate enables or waives required security coverage.
If the earlier $4.30/GB Sentinel meter is the verified **combined** rate,
replace the $2.30 ingestion line: uplift is `2 * (30*f + 0.1)`.
If it is additive analysis, the uplift is instead `4.30 * (30*f + 0.1)`.
For four billed nodes, Defender P1 is `0.02688 * H`; P2 is `0.08 * H`.
No free trial, entitlement discount or P1/P2 simultaneous charge is assumed.

| H | Combined-rate Sentinel uplift only | Four-node Defender P2 uplift only | Lab + combined-rate Sentinel + P2, **still before unresolved inputs** |
|---:|---:|---:|---:|
| 8 | $0.86 | $0.64 | $34.86 |
| 40 | $3.49 | $3.20 | $128.27 |
| 160 | $13.35 | $12.80 | $480.83 |
| 730 | $60.20 | $58.40 | $2,158.38 |

| Required remaining input | Why it is **not zero** or prorated automatically |
|---|---|
| Temporary private runner and GitHub usage (`R`) | Outside this lab-only table; see the selected temporary-runner incremental reference below. Its VM/disk are deleted after the private job, with hosted bootstrap/cleanup and no additional firewall/gateway/peering. This replaces the earlier unselected 730-hour retained-runner proposals, not the existing lab firewall/VPN charges. Actual build/queue/retry/cleanup time still bills. The owner-triggered model does not waive native human-VPN MFA or other gates. |
| Entra/user/endpoint entitlements (`L`) | Need user counts, eligible CA/MFA and Windows/endpoint rights, existing-versus-new entitlement and purchase/cancellation term. Monthly/annual user licenses do not become an 8/730 fraction just because the lab runs eight hours. Defender billing scope can include other protected nodes, including a runner, and subscription-plan enablement is not implicitly reverted by deleting the lab. |
| Durable secrets/certificates (`K`) | Retained Standard vault exists; its `0.000003 * N` secret-operation term is separate and still requires an approved N. The selected self-signed lab CA/GitHub-secret recovery adds no Azure CA or backup resource reservation. K still covers renewal/rotation and recovery/access operations; Actions minutes and receipt storage belong in R, not a second copy of vault operations. GitHub recovery is not yet demonstrated and no zero overall recovery cost is assumed. |
| Independent image/evidence archives and restore (`A`) | Need actual image/evidence GB, retention, redundancy, access tier, write/read/list/restore, encryption and network/export volume. Storage persists for the full selected retention, not just H. Cool/Cold/Archive early-deletion/retrieval charges may apply. Exact-image archives are necessary if identical bits are required after ACR deletion; evidence export/restore is not implemented. |
| Billing tails, external traffic and account charges (`T`) | Retained/soft-deleted snapshots/versions, locks or incomplete cleanup, extra processing/capacity, P2S/internet/cross-region export, exhausted shared notification allowance, support, tax and actual account rates need confirmation. Do not credit Azure-wide free allowances already consumed elsewhere. |

The approval equation is **core priced subtotal plus `0.000003 * N`, R, L, K, A
and T**, not the subtotal alone. No numerical value has been assigned to these
unknowns and
they must not be interpreted as $0. For a strict $1,500/month plan, their
reviewed total must fit the unallocated headroom, including failures and
calendar effects. The Azure budget currently filters managed groups only;
that filter does not automatically include external prerequisites or licenses.

Deletion also has operational tails: Log Analytics soft deletion retains its
name for 14 days. The [fresh-rebuild guard](#log-analytics-soft-deletion-and-fresh-rebuilds)
blocks recoverable workspaces before foundation deployment rather than
implicitly restoring old evidence. No purge/recovery is authorized. Validate
each service's residual billing and recreation behavior instead of promising
instant zero billing or immediate empty same-name recreation.

Granularity references checked **2026-11-19**, in addition to the API/rate
filters above:
[Linux VM FAQ](https://azure.microsoft.com/en-us/pricing/details/virtual-machines/linux/),
[Windows VM FAQ](https://azure.microsoft.com/en-us/pricing/details/virtual-machines/windows/),
[VM billing states](https://learn.microsoft.com/en-us/azure/virtual-machines/states-billing),
[firewall FAQ](https://azure.microsoft.com/en-us/pricing/details/azure-firewall/),
[static IP FAQ](https://azure.microsoft.com/en-us/pricing/details/ip-addresses/),
[dedicated Search billing](https://learn.microsoft.com/en-us/azure/search/search-sku-manage-costs),
[Cosmos serverless minimums](https://learn.microsoft.com/en-us/azure/cosmos-db/serverless),
[Blob tier minimums](https://learn.microsoft.com/en-us/azure/storage/blobs/access-tiers-overview),
[workspace deletion/recreation](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/delete-workspace).
ACR/alerts' unresolved short-duration billing and the external-input ledger are
deliberate limits of this estimate, not claims of verified zero/minimum charges.
Only the selected VM defaults have changed. The region, topology, security
controls and every cost/security approval flag remain unchanged.

### Temporary-runner incremental cost reference

This is the selected **implementation direction**, not an approved all-in
estimate or an availability/cleanup promise. Let `C` be complete provision/
teardown cycles/month and `R` actual management-VM hours. Budget **R = 5*C**
as an explicit, unmeasured planning reserve, not a shutdown timer or SLA.
The lab's earlier `H` already includes foundation/bootstrap/deletion overlap;
these incremental management-host charges do not buy extra free lab hours.

| Incremental assumption per cycle | USD reserve |
|---|---:|
| Linux D2s_v4, 5h x $0.096 | $0.4800 |
| E10 128-GiB disk, $9.60/month x 5/730; 2 million transactions x $0.002/10k | $0.065754 + $0.4000 |
| Runner-only public traffic: 100 GB firewall processing; additional 10 GB private processing, all x $0.016/GB | $1.7600 |
| 20 GB public egress x $0.087/GB, no shared free allowance credited | $1.7400 |
| 10 GB additional existing-PE processing x $0.01/GB; 10k additional DNS queries | $0.1000 + $0.0040 |
| One-node P2 reference, 5h x $0.02; **not enabled or verified licensing** | $0.1000 |
| Up to 435 rounded hosted Linux minutes per complete provision/teardown cycle x $0.006; no shared allowance credited | $2.6100 |
| Up to 8-GiB image plus 40-MiB compiled-template one-day GitHub artifacts: explicit planning allowance, **not a verified storage unit quote or cap** | $1.0000 |
| **Incremental runner/GitHub planning subtotal, using unrounded disk cost** | **$8.259753 per cycle** |

435 minutes reserves two 10-minute authorization jobs, a 10-minute Bicep build,
180-minute bootstrap, 45-minute cleanup and 180-minute hosted teardown. Job-timeout settings do not
cap Azure queue/orphan/failed-deletion exposure. Hosted minutes round **each
job** up; artifact storage accrues GB-hours, independently of VM teardown.
GitHub self-hosted execution itself is free, not its Azure VM/disk/network.
The normal validation workflow adds up to 100 hosted minutes, **$0.60 per
validation run**, outside the operation subtotal. Count review commits/retries
and any other account usage explicitly. No credit is assumed from Free's
shared $12 included compute/500-MB artifact allowance.

The following illustrative monthly reference adds the earlier **combined-rate
Sentinel/four-node P2 lab reference**, the `$8.259753*C` runner subtotal, and
**$11.424/month** for the earlier independent 100-GB private Hot Blob archive
reference (bytes/operations, one PE/zone and processing). That archive is
**priced but UNSELECTED and not provisioned** by the temporary-runner code;
it is not a free, implemented backup/restore service. Do not double count it
if another reviewed external archive replaces it.

| Total lab H/month, one cycle | Lab/security + temporary-runner + archive reference | Headroom to $1,500 **before remaining inputs** |
|---:|---:|---:|
| 8 | $53.96 | $1,446.04 |
| 40 | $147.05 | $1,352.95 |
| 160 | $498.41 | $1,001.59 |
| 730 | $2,170.26 | -$670.26 |

Use unrounded inputs; each additional rebuild adds runner cost and the lab's
earlier per-cycle rounding/bootstrap/usage reserves, not just another fraction
of a single-cycle row. Still unresolved, **never $0 by omission**: actual
Entra/server/security license assignments, purchase minimums and connector
coverage; Key Vault/certificates/App-key storage and rotation; archive
retention/restore requirements; actual GitHub artifact unit charges/payment
settings, account usage and validation count; runner bootstrap/queue/cleanup
duration, service/capacity availability, excess traffic/logs, tax and account
discounts. These must be priced/approved in the real manifest before its
unchanged cost/security flags can pass. Neither these rows nor Azure budget
alerts enforce $1,500. Full-month 730h operation still exceeds the limit.

Billing sources:
[GitHub runner minute rates/rounding](https://docs.github.com/en/billing/reference/actions-runner-pricing),
[GitHub artifact GB-hour billing/shared allowances](https://docs.github.com/en/billing/concepts/product-billing/github-actions)
and the Azure component/granularity sources above.

### Independent runner preparation and pricing (2026-11-19)

**Historical, UNSELECTED retained alternatives.** The user subsequently selected
the temporary management runner above instead. All network/retention assumptions
and outstanding implementation statements in this section concern the earlier
retained proposals, not requirements of the implemented temporary-runner path.
Neither retained option was provisioned or approved for spending.

The proposed runner is an Ubuntu 24.04 x64 D2s_v4 host (2 vCPU/8 GiB), Docker,
Python 3.12, Azure CLI, Bicep and a reviewed/pinned GitHub runner release.
Reserve a **128-GiB E10 Standard SSD** for OS/build layers; actual image sizes,
free space and OpenPLC build time must be measured before accepting that size.
This host is **outside the four utility VMs**, in a separately managed runner
group/VNet in the same allowed subscription. Neither it nor its independent
archive/network may be deleted by the lab's three-group teardown.

The runner must reach GitHub/Azure control-plane endpoints when the lab is
absent, and regain private access to ACR/Blob/Cosmos/Search/DCE after foundation
creation. Do not rely on the disposable firewall, gateway or DNS resolver for
its own bootstrap. The following **unselected alternatives** retain an
independent Standard firewall for FQDN-controlled egress, no public VM IP,
no inbound internet SSH and no NAT-only substitution for firewall controls:

| Private connectivity proposal | Required design review; neither is implemented |
|---|---|
| **A: additional VNet-to-VNet VPN** | Retain a runner-side VpnGw1AZ and connect to the disposable cloud gateway when it exists. This keeps the current no-peering approach but adds a third gateway outside lab scope. Runner firewall/UDRs/NSGs must restrict CI to approved private service ports/DNS, not plant/HMI access. Separate Entra/MFA P2S administration can use the retained gateway, subject to tenant prerequisites, distinct reviewed address pools and symmetric routing. |
| **B: new local VNet peering** | Peer the runner VNet to the disposable cloud VNet; retain runner firewall inspection and restrict publisher access. This **changes the current no-peering topology** and needs explicit architecture approval. Gateway transit/remote OT routes are not part of this proposal. Private HTTPS application rules use firewall SNAT, but return paths, DNS and negative reachability tests still require proof. Independent human administration while the lab VPN is absent is unresolved; do not silently add public SSH or bypass human-MFA requirements. |

Use reviewed nonoverlapping CIDRs, not invented production address assignments.
The current firewall's source allowlists do not already authorize this runner.
Any cross-boundary rules, return paths and lifecycle reconnect/disconnect must
be declared in IaC and reviewed before implementing either option. The current
ONE lab firewall/TWO lab gateways stay unchanged: the additional firewall and
option A gateway are **independent overhead**, not secretly substituted for them.
Including the lab, A proposes five VMs, two firewalls, three gateways and five
public IPs; B proposes five VMs, two firewalls, two gateways and four public IPs.
Both add the archive PE/zone priced below. Five 2-vCPU VMs need 10 regional/
family vCPUs, not the lab-only eight; quotas/capacity must be revalidated.

Budget **730 retained hours/month**, even when the lab only runs eight hours.
This is conservative: no working autoscaler, scheduler or safe stop/start
controller exists yet, so no compute/network savings are credited.
GitHub recommends one-job ephemeral runners: propose short-lived registration
and a fresh VM/OS per job, retaining only the independently owned network/archive.
Cleaning a checkout alone does not isolate a host previously used by Docker/
sudo-capable jobs. The full-month VM/disk reserve is conservative, not a claim
that a reused persistent agent is the implemented isolation mechanism.
A GitHub-hosted bootstrap job can call Azure's public control plane without private
data access, establish the runner, and hand off to the protected private job.
That bootstrap must have its **own protected approval/OIDC boundary before
creating paid resources**, not an ungated first step. Its
restricted OIDC principal, runner registration/JIT credential delivery, cleanup
and failure recovery still need implementation; do not put PATs/registration
tokens in git, command logs or persistent cloud-init.

| Retained infrastructure, USD/730h | A: VPN | B: peering |
|---|---:|---:|
| One Linux D2s_v4, $0.096/hour | $70.08 | $70.08 |
| One 128-GiB E10 OS disk | $9.60 | $9.60 |
| One additional Standard firewall, $1.25/hour | $912.50 | $912.50 |
| Firewall Standard static IPv4, $0.005/hour | $3.65 | $3.65 |
| One additional VpnGw1AZ, $0.21/hour | $153.30 | Not declared |
| Gateway Standard static IPv4, $0.005/hour | $3.65 | Not declared |
| **Retained infrastructure subtotal** | **$1,152.78** | **$995.83** |

The firewall, not the $70.08 VM, dominates this conservative independent design.
An additional Standard firewall is an **unselected design assumption**, not a
newly confirmed user requirement or proof that every suitable runner must cost
this much. A lower-overhead egress/connectivity design needs a separate security
review; none is silently treated as equivalent or implemented for savings.
Private DNS/link/route/NSG objects have no additional base fee beyond the
explicitly priced zones/traffic. No paid DDoS plan, firewall prescaling, NAT
gateway, Bastion or second resolver endpoint is silently included or enabled.
If required by final security/availability review, add and price them first.

Explicit **runner-package usage/security/archive reserve**, in addition to
that retained infrastructure:

| Assumption, one planning month | Added cost |
|---|---:|
| 100 GB aggregate public firewall-processed traffic, including the 20 GB egress below, at $0.016/GB | $1.60 |
| 20 GB public internet egress at $0.087/GB, no shared free allowance credited | $1.74 |
| 2 million Standard SSD billable transactions at $0.002/10,000 | $0.40 |
| One-node Defender P2 reference at $0.02/hour; **not enabled or licensed by this estimate** | $14.60 |
| Independent private Hot LRS Blob: 100 GB average billed bytes including versions/soft-deleted copies ($1.84), 100k each write/read/other operations ($0.58), one PE ($7.30), one zone ($0.50), 120 GB aggregate PE processing ($1.20), 10k DNS queries ($0.004) | $11.42 |
| B only: 10 GB aggregate private payload/cycle, both peering ends at $0.01/GB each | $0.20 |

The 10-GB cross-lab allowance is for CI publishing/control traffic. The archive's
120 GB is separately billed local-runner-VNet PE processing, not automatically
120 GB across the lab connection. Actual evidence export/replay can exceed the
cross-lab allowance and must add peering, firewall and endpoint processing at
the applicable meters; export/restore automation is not implemented.

The Blob allowance includes up to 5 GB of host/runner logs within its 100 GB,
plus image/evidence archives; it is **not** five extra free GB or a verified
retention/backup policy. Preserve credentials outside logs; do not archive
Azure authentication caches. A private, scoped uploader and version/retention/
restore controls must be implemented and tested. If an independent Log Analytics/
Sentinel/AMPLS monitoring stack is required for the runner, its ingestion,
endpoints/zones and retention are an **additional unresolved cost**, not free.
The four lab VMs' selected security coverage is not waived by this proposal.

Runner DNS must use independent public/control-plane resolution and its own
archive's private DNS while the lab is absent. Only the disposable service
names should forward to the lab resolver (`10.60.3.4`) after it is reachable.
Do not forward all Blob DNS to an absent lab resolver: that would also break
the runner's independent archive. Exact Target/private endpoint DNS names,
CNAMEs, query paths and no-public-fallback behavior must be validated.
That includes public GitHub artifact Blob names alongside the independent
private Blob zone; overlapping DNS namespaces are not assumed solved.

The modeled **runner package is $1,182.54/month for A or $1,025.79 for B**.
These include the specific archive and runner P2 reference above, so do not
double count those same bytes/node in the earlier A/L ledger. They exclude
the explicitly unresolved items below. A has no same-region VNet-to-VNet
transfer fee; processing/internet charges still apply.

For comparison with the lab, the next table uses the earlier **one-cycle
combined-rate Sentinel + four-node P2 reference**, plus the retained runner
package. That billing/licensing interpretation remains unselected/unverified;
it is not proof of actual connector coverage. All amounts use unrounded inputs.

| Lab provisioned H/month | A: known lab + runner reference | Headroom to $1,500, **before unresolved inputs** | B: known lab + runner reference | Headroom, **before unresolved inputs** |
|---:|---:|---:|---:|---:|
| 8 | $1,216.82 | $283.18 | $1,060.07 | $439.93 |
| 40 | $1,309.91 | $190.09 | $1,153.16 | $346.84 |
| 160 | $1,661.27 | -$161.27 | $1,504.52 | -$4.52 |
| 730 | $3,333.12 | -$1,833.12 | $3,176.37 | -$1,676.37 |

Forty lab hours still leave only the stated headroom, **not an approved
all-in plan**. At 160 hours both references already exceed budget. Multiple
rebuilds add the earlier per-cycle bootstrap/rounding and, for B, peering
traversals. If legacy Sentinel analysis is additive, add the difference
`2.30 * (30*f + 0.1)` for one cycle instead of claiming the combined rate.
If B needs a retained VPN for independent human administration, add the
gateway/IP costs shown for A; its apparent savings are not established until
that management/security decision is resolved.

Still required, never $0 by omission: actual GitHub plan/seat/organization
eligibility, public bootstrap/approval-job compute and artifact/cache usage;
Entra/user entitlements; external Key Vault tier/operations/private access,
certificates/issuance/rotation and GitHub App credentials; independent human
management for B; archive retention beyond the 100-GB reserve/restore; any
additional monitoring/security stack; failed-cleanup overlap; tax, actual
account rates, capacity and availability. Self-hosted execution itself is free
under GitHub's checked billing documentation, **not the Azure host/network or
private-repository GitHub-hosted jobs**. Do not credit shared included usage
already consumed by other work.

**Private-repository approval model was explicitly changed by the user.**
GitHub's required-reviewer documentation restricts that feature to **public**
repositories on Free/Pro/Team. This repo is private and personally owned, as
verified read-only. The user elected to keep this ownership and explicitly
accepted owner-triggered manual authorization instead of independent review.
The updated workflow therefore does not depend on paid private Environment
features; this is a weaker approval model, **not an equivalent independent
reviewer control**. Do not make the repo public, buy a plan or transfer ownership.
Default-branch integration, exact custom OIDC/RBAC setup, private runner and all
existing manifest/security gates still remain prerequisites.

Official evidence checked **2026-11-19**: the prior regional Retail API filters
cover VM/E10/firewall/VPN/IP/Blob/security rates.
Internet egress uses West US 3 product **`Rtn Preference: MGN`**, meter
`Standard Data Transfer Out`, first paid tier 100 GB, **$0.087/GB**; this is
not the different $0.08 Internet-routing-preference meter. Peering uses Global
`Virtual Network Peering`, Intra-Region ingress/egress, **$0.01/GB each end**.
Also see [GitHub runner requirements/egress](https://docs.github.com/en/actions/reference/runners/self-hosted-runners),
[runner registration API](https://docs.github.com/en/rest/actions/self-hosted-runners#create-a-registration-token-for-a-repository),
[GitHub billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions),
[private-repo required-reviewer limits](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments#required-reviewers),
[VNet VPN connections](https://learn.microsoft.com/en-us/azure/vpn-gateway/vpn-gateway-howto-vnet-vnet-resource-manager-portal),
[private peering/service chaining](https://learn.microsoft.com/en-us/azure/virtual-network/virtual-network-peering-overview)
and [firewall private-range/SNAT behavior](https://learn.microsoft.com/en-us/azure/firewall/snat-private-range).
This proposal does not change current topology, approval flags or deployment
state; runner/network IaC and live reconnect/teardown acceptance remain unimplemented.

### Evidence and remaining cost decisions

Rate evidence can be reproduced with
`https://prices.azure.com/api/retail/prices?$filter=<URL-encoded-filter>`,
following every `NextPageLink` and reading `retailPrice`, `unitOfMeasure`,
`tierMinimumUnits`, `productName`, `skuName` and `meterName`:

- Regional compute/network/storage: `armRegionName eq 'westus3' and
  serviceName eq '<service>' and priceType eq 'Consumption'`, where service is
  `Virtual Machines`, `Azure Firewall`, `VPN Gateway`, `Storage`,
  `Azure Cosmos DB`, `Azure Monitor` or `Virtual Network`.
- ACR: `armRegionName eq 'westus3' and contains(productName, 'Container Registry')
  and priceType eq 'Consumption'`; service name is **Container Registry**, not
  `Azure Container Registry`. Select Premium Registry Unit, not replicas/tasks.
- Search: regional service **Azure Cognitive Search**, product **Azure AI Search**,
  SKU Basic, meter Basic Unit (not Basic CC). DNS:
  `contains(productName, 'Azure DNS') and priceType eq 'Consumption'`, selecting
  global/blank-region Private/Private Resolver meters, not Defender for DNS.
- Private Link: `contains(productName, 'Private Link') and priceType eq
  'Consumption'`; select **Global**, Standard Private Endpoint and first-tier
  Standard Data Processed ingress/egress, not Fixed Private Endpoint T1.
- Regional log/security filters: `armRegionName eq 'westus3' and
  contains(productName, '<product>') and priceType eq 'Consumption'`, with
  `Log Analytics`, `Sentinel` and `Defender for Servers`. Select nontrial,
  nonbenefit meters; free/tier/commitment meters do not apply automatically.

Official billing/allowance references, checked with the API on 2026-11-19:
[DNS/resolver](https://azure.microsoft.com/en-us/pricing/details/dns/),
[VPN connections/transfer](https://azure.microsoft.com/en-us/pricing/details/vpn-gateway/),
[Private Link](https://azure.microsoft.com/en-us/pricing/details/private-link/),
[ACR](https://azure.microsoft.com/en-us/pricing/details/container-registry/),
[managed disks](https://azure.microsoft.com/en-us/pricing/details/managed-disks/),
[Cosmos periodic backup](https://learn.microsoft.com/en-us/azure/cosmos-db/periodic-backup-restore-introduction),
[Monitor](https://azure.microsoft.com/en-us/pricing/details/monitor/),
[Sentinel](https://www.microsoft.com/en-us/security/pricing/microsoft-sentinel/),
[Defender](https://azure.microsoft.com/en-us/pricing/details/defender-for-cloud/).
Dynamic pricing pages may display `$-` without a region/currency selection; the
numeric values above come from the API, not guessed page placeholders.

**Deployment decision remains blocked:** obtain actual account rates/credits and
tax, image disk metadata, measured/approved traffic and log volumes, security
plan/user entitlements and connector coverage, exact Sentinel billing, external
secret/backup/export/restore costs and complete approval evidence. The known
always-on baseline alone already exceeds the confirmed limit. The disposable
selected VM plan supplies an operating-hours comparison, not a completed all-in cost
approval. A reviewed VM/usage decision and priced external/security inputs are
still needed for actual deployment; selecting the planning VM sizes does not
approve usage/spend. Topology, other SKUs, security controls and approval flags
remain unchanged.

## Offline validation

From the repository root in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
New-Item -ItemType Directory -Force .local | Out-Null
.\.venv\Scripts\python.exe -m pytest --basetemp .local\pytest
.\.venv\Scripts\python.exe scripts\lifecycle.py validate
.\.venv\Scripts\python.exe scripts\publish_context.py seed\context.json
docker build -t target-openplc:test site\openplc
.\.venv\Scripts\python.exe -m pytest -m openplc
```

The validation workflow repeats unit/IaC checks and builds/runs **actual** OpenPLC on
a Docker-enabled runner, including concurrent-client transaction isolation.
No Azure credentials or provisioning are used by that workflow. A skipped Docker suite is
not runtime proof. The pinned OpenPLC concurrency patch is retained verbatim.

## Deployment and recreation (only after approval)

Copy `config\deployment.example.json` into ignored `.local\deployment.json`, fill
all explicit values and receipt references. Environment variables
`TARGET_WINDOWS_PASSWORD` and `TARGET_TUNNEL_KEY` come from an external secret
manager; use unique lab bootstrap values, rotate them, never commit them.
Protect local temp storage: secure parameters briefly pass through a temporary
file and ARM secure parameter transport, not command-line secret values.
Pin `linuxImageVersion` and `windowsImageVersion` to Marketplace versions
actually available in the approved region; `latest` is rejected. Pinned images
and external secret versions must remain available for repeatable recreation.

```powershell
python scripts\lifecycle.py preflight --manifest .local\deployment.json
python scripts\lifecycle.py plan --manifest .local\deployment.json
python scripts\lifecycle.py foundation --manifest .local\deployment.json
python scripts\lifecycle.py outputs
```

Foundation deployment still creates paid resources and is not authorized by
offline validation. Connect with the authorized VPN client after tenant policy
is proven, configure DNS `10.60.3.4` and routes `10.50.0.0/16`, `10.60.0.0/16`
in its supported profile, then publish reviewed runtime images from that private
client into the foundation ACR:

```powershell
python scripts\images.py build
python scripts\images.py publish --manifest .local\deployment.json
```

Copy the printed digest references from `.local\images.json` into the deployment
manifest. Bootstrap accepts only **digests**, not mutable tags. ACR is never
opened publicly to make publishing work.

Each external Key Vault secret is one JSON object. The HMI secret contains
`HMI_SESSION_KEY` (>=32 chars), `HMI_USERS` (JSON-string mapping unique local
operator names to Werkzeug password hashes), `server.pem`, `server.key`, `ca.pem`.
The edge secret contains `client.pem`, `client.key`, `ca.pem`. Certificates must
chain to the dedicated collector CA, with server-auth IP SAN `10.50.2.4` and
collector client-auth usage; install the approved HMI CA in the operator trust
store before use. Store versioned secret URIs and matching resource IDs in the
manifest. Secrets are fetched with each VM's identity and scoped secret RBAC.

```powershell
python scripts\lifecycle.py deploy --manifest .local\deployment.json
python scripts\initialize_search.py --manifest .local\deployment.json
python scripts\verify.py --manifest .local\deployment.json --private-network
```

Review a copy of `seed\context.json`, set approval fields/status, increment its
version for every change and run:

```powershell
python scripts\publish_context.py .local\reviewed-context.json --publish --manifest .local\deployment.json
```

Publishing is idempotent for identical reviewed versions and rejects conflicts.
Blob and Cosmos are not one distributed transaction: partial publication is
visible and a retry reconciles the identical version. No active pointer is
advanced; future consumers must explicitly select an approved matching digest.
Case containers/index foundations remain empty; no advisory workflow is run.

Linux cloud-init installs Docker and starts a systemd bootstrap that retries
transient identity/RBAC readiness failures, pulls digest-pinned images and
reconciles only named WaterGuard containers. Collector and relay run with different
UIDs and a group-write outbox. They share one host identity/security boundary;
this is not isolation from root/host compromise. The plant raw OpenPLC runtime
and IPC listeners are reachable only inside the protected host boundary; NSGs
expose only the proxy's 502 conduit to HMI/edge.
The boundary refuses reads/commands if the sensor input frame is older than five
seconds; a stalled simulator is not reported as fresh healthy sensor evidence.
HMI audit/outbox stores are bounded at 100,000 rows and fail explicitly rather
than silently dropping old evidence. Approved archive/rotation is required before
local audit capacity is exhausted; local disk exhaustion remains an acceptance test.
`ObservedAt` retains source observation time independently of Monitor's
`TimeGenerated` handling. Health/bounds rules use that field, so replayed old
backlog cannot make stale collection look fresh. Query repeated deliveries by
stable `EventId`; delivery is at-least-once, not exactly-once.

Cloud-init runs on first provisioning, not every customData update. To change
bootstrap/images, use reviewed VM replacement or a full destroy/recreate, not a
claim that updating customData updates a running VM. Recreating preserves
declarations/source, not evidence.

## Exact-scope destruction and evidence loss

Run only after loss review and independent export/backup/restore verification:

```powershell
python scripts\lifecycle.py destroy --manifest .local\deployment.json --confirm "DELETE swutgt-phase1 INCLUDING ALL RETAINED EVIDENCE"
```

The command verifies tenant/subscription, exact group names and ownership tags,
prints resource IDs/loss, and deletes only the three managed resource groups,
their named subscription budget and deterministic scoped external secret-role
assignments. External Key Vault secret values and tenant identity policy are
never deleted. No wildcard/subscription-wide resource deletion or purge is used.
The cleanup computes assignment names from the still-present VM identities and
exact secret scopes, so a partially failed ARM deployment need not have successful
outputs to be cleaned up. Preserve manifest/outputs for audit and recovery;
deployment history is not secret/evidence backup. Manually deleting identities
outside this lifecycle can leave orphaned assignments needing explicit cleanup.

Workspace retention, Blob soft delete/versioning and Cosmos periodic backups
are **not a promise of survival after account/resource-group deletion**. There
is no automatic cross-environment evidence export/restore policy in this phase.
If retention across teardown is required, destruction is blocked until approved
independent exports and tested restore exist. Re-run foundation/image publishing/
VM deployment/seed/verification to recreate an empty environment from source.
ACR images are also destroyed. For identical pinned bits, export both reviewed
images using `python scripts\images.py export --archive <independent-file-path>`
and test `docker image load --input <archive>` outside the managed resource groups,
then republish them after recreation. A fresh source rebuild may have different
base-package/transitive-dependency bytes and must be retested with new digests.

## Live acceptance matrix (not executed by unit tests)

| Requirement | Evidence required before accepting deployment |
|---|---|
| Four actual roles | Inventory, cloud-init/systemd/container status, real OpenPLC health, actual HMI sign-in/action/result and plant response |
| Read-only cloud path | Collector and relay-origin Modbus FC6/16/debug rejected by plant proxy; raw 1502/admin ports rejected off-host; HMI bounded local setpoint allowed |
| Private ingress | Off-VPN negative tests for HMI/RDP/SSH/data; only required managed VPN endpoints public; no peering bypass |
| Human access | Approved VPN user/MFA succeeds; nonmember, MFA failure and analyst-to-operator/admin denials; named VM/HMI authorization separately tested |
| Networking | Effective routes/NIC NSGs, both BGP/tunnel directions, symmetric firewall logs, gateway no-forwarding and DNS resolving into endpoint subnet |
| Host/security | Actual selected Event/Syslog, effective Windows audit policy, actual resource diagnostics; licensed onboarding and selected native connectors explicitly proven or marked blocked |
| Cloud outage | Block site-to-cloud tunnel/ingestion for >=15 minutes while Azure site VMs stay powered; local HMI/PLC/physics continue, outbox grows, monitoring goes stale, repair replays stable IDs |
| Edge loss | Stop both edge services; local control continues and collection-health alert fires; restart replays committed evidence |
| Sensor/PLC loss | Stop simulator/PLC independently; verify fault/staleness is not reported as healthy fresh sensor data; recover explicitly |
| Data and monitoring | Authenticated records present/deduplicated by EventId, process-bound and missing-source alerts fire; no action audit attributed merely from Modbus or Windows logon |
| Lifecycle | Exact resource inventory before/after teardown, explicit evidence loss, fresh recreation and reviewed seed/index initialization repeated |

This is **Azure-emulated OT**: loss of the Azure region/VMs is loss of the simulated
site too. "Offline site operation" means loss of cloud collection connectivity
while the Azure-hosted site remains running, not survival of an Azure outage or
a claim about a physically independent real utility.
