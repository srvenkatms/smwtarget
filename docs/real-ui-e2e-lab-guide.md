# WaterGuard - Real HMI-to-agent UI lab guide

*Cybersecurity investigation and response coordination for small water utilities.*

## What this test proves

You will manually submit failed sign-ins in the deployed HMI. The test then
follows their actual audit records through Azure ingestion, a new investigation,
and real, version-pinned agent executions. No scripted login attempts, fixture
pages, synthetic findings, or simulated agent responses count as manual-human
UI acceptance. The separately authorized unattended exercise below used actual
HMI HTTP requests and actual cloud agents, not fixtures.

The water process and sensors are Azure-emulated OT, as designed; the lab uses
actual OpenPLC. This test does not connect to a physical water utility.
Local HMI authentication is separate from the Entra/MFA-protected VPN and cloud
dashboard. Failed HMI passwords do not test Entra sign-in or MFA enforcement.
This scenario uses an audit-derived HMI investigation; it is not acceptance of
native Sentinel incident routing or a Defender/Perception investigation.

**Manual-UI status:** not performed. The owner subsequently authorized an
unattended actual-HMI test without waiting for notification acknowledgement.
That test does not replace the human steps in this guide. This document is not
a startup authorization or a scheduled automation.

## December 17 unattended result

The original case `31acf1e6-277f-5c83-bae7-6d465f4c8fbc` and one fresh,
separately recorded confirmation `49033250-425b-5544-84f9-948fb2cc8d74` each
began with five actual TLS/CSRF/origin-preserving HMI login requests returning
HTTP 401. Their distinct actual audit records were independently read from
Azure before case admission; no real user credentials or equipment commands
were used.

| Stage | Actual result in both cases |
|---|---|
| Monitoring version 4 | Completed; potential concern, low severity |
| Initial security email | Submitted once per case; ACS operation `Succeeded` |
| Coach version 2 | Completed; selected approved edition `1.0.2` |
| Historical version 1 | Provider responded, but native validation rejected the result |
| Coordinator / Exposure | Not invoked; blocked by rejected Historical assessment |
| Final assessment email | Not admitted or sent |

The captured confirmation response claimed
`no-impact-observed-in-available-evidence` despite explicit Linux/firewall
truncation and input-budget gaps. The application correctly preserved
`unknown / AssessmentUnavailable` rather than adopting it. Neither historical
attempt was reset, replayed or replaced by a fabricated successful assessment.
The response-contract hardening is deployed in revision 48/source `c27cc16`.
It permits only `insufficient-evidence` when an explicit incomplete-history
review is requested. Installed source and normal paused backend history were
verified, without inference or writes. A later synthetic-input check is recorded
separately below; it does not change either retained actual-HMI result.

ACS delivery metrics report one `Delivered / Success` event in each initial
notification's bounded interval. These are aggregate provider SMTP metrics,
not per-message recipient logs, inbox-placement proof or human acknowledgement.
The two initial alerts are not an initial-plus-final notification pair.

Normal paused backend history retained both cases and their actual stage
statuses without inference or writes. The guarded confirmation lifecycle parked
the site at `16:59:39Z`; its independent watchdog confirmed parking at
`16:59:53Z`. Global workers and notification sending remain disabled.
Human UI acceptance, findings approval and procedure execution remain unperformed.
See the [detailed evidence record](evidence-portal.md#december-17-unattended-actual-hmi-test).

## Separately requested synthetic-input test

The user subsequently requested synthetic data rather than another actual-HMI
exercise. The resumed site was parked without submitting failed logins.
Five labelled generated audit rows, not real HMI requests, produced new case
`8299daf0-ad73-5720-b05f-b8d55ae59415`. Actual Monitoring and Coach completed;
one `[SYNTHETIC TEST]` initial email was processed by ACS. Historical returned
HTTP 400 because of an unsupported request-level format override. That attempt
is held, not replayed; Coordinator, Exposure and final mail did not run.

The fix uses an independently pinned immutable gap-only Historical version
instead of overriding a pinned agent's response format. Corrected deployment
and a new synthetic acceptance run remain pending. See the
[synthetic evidence record](evidence-portal.md#december-17-synthetic-input-rerun).
Synthetic inputs with real model/notification calls still do not constitute
manual-human UI acceptance, an actual intrusion or a plant-safety assessment.

## How to use this guide

Complete one numbered step, send its **Done** acknowledgment, and wait for that
step's evidence to be checked before continuing. An acknowledgment is not itself
proof that a backend operation completed. Never repeat an uncertain write.

You perform the HMI actions. The lab administrator performs bounded startup,
runtime configuration, independent evidence checks, and shutdown using the
existing guarded lifecycle and IaC. There is no lab-start button in the HMI:
publishing settings or opening a dashboard does not start VMs or agents.

Do not change setpoints, pump override, mode, or dosing during this scenario.
Do not enter your Microsoft password into the HMI.

## Pages to use

| Purpose | Actual page |
|---|---|
| Local HMI: you create the failed sign-ins here | <https://10.50.2.4/> |
| Cloud evidence and investigations | <https://ca-swutgt-evidence.orangewave-0309e8b9.westus3.azurecontainerapps.io/> |
| Utility settings and procedure history | <https://ca-swutgt-evidence.orangewave-0309e8b9.westus3.azurecontainerapps.io/administration/> |

These are private endpoints requiring the approved WaterGuard VPN/private route.
Do not use the already-open tabs labeled **local design preview**, **offline
fixture**, a `file://` page, or `127.0.0.1`. They are not this live test.
Stop on a certificate warning; do not bypass TLS verification or expose a
private service publicly.

Before a private-data simulation rerun, connect **smwtarget swutgt Sentinel
data v4** in Azure VPN Client and complete any Entra/MFA prompt. Opening a
dashboard does not connect the VPN. The prepared profile uses resolver
`10.60.3.4`; Monitor, Blob, and Cosmos must resolve exclusively into
`10.60.2.0/24`, and the actual ingestion endpoint must pass private TLS.
If the VPN disconnects, public DNS answers or a name-resolution error are
connectivity failures, not evidence that the simulation or detector failed.
Reconnect the approved profile and repeat read-only connectivity checks;
do not change global DNS, add hosts-file overrides, enable public endpoints,
or replay an uncertain upload. Use a fresh run only after checking the prior
run's retained outcome. Restored DNS is not end-to-end simulation acceptance.

## Last verified configuration: December 14, 2026

This is a checkpoint, not a claim that tomorrow's runtime is already active.
Re-read the live state before starting; do not overwrite a newer reviewed version.

| Item | Verified checkpoint |
|---|---|
| Utility | `utility-demo-001` |
| Published utility configuration | Version `2`; saved revision `7` matches it |
| Published context approval | Verified |
| Procedure | `hmi-failed-signins-demo`, edition `1.0.2` |
| Procedure Blob version | `2026-12-14T03:30:04.0880313Z` |
| Procedure canonical SHA-256 | `823dbfdee11d0f51bd217297b1a31e9252d5b559411254c274c33ba1739f2af8` |
| Monitoring triage agent | `target-monitoring`, version `3` |
| Historical plant assessment agent | `target-cyber-impact`, version `1` |
| Operator Coach agent | `target-operator-coach`, version `2` |
| Response Coordinator agent | `target-response-coordinator`, version `2` |
| Exposure Assessor agent | `target-exposure-assessor`, version `2` |
| Application | Ready revision `31`, source `cb3c661` |

The human already reviewed, self-approved, published, and linked edition 1.0.2.
Do not repeat those mutations just to run this test. The older 1.0.1 publication
remains unconfirmed and must not be reset or replayed. A false draft-approval flag
after publication does not invalidate the approved published configuration.

## Step 1 - Authorize the real test window

When you return, explicitly authorize starting the existing lab for this test.
For example:

> Start the real HMI-to-agent UI test now, with a maximum 90-minute lab window
> and automatic shutdown. I will submit the HMI attempts. No equipment changes.
> Keep emails off.

The administrator must recheck the authorized tenant/subscription, budget,
unchanged VM identities, pending provider operations, current source/templates,
VPN/private DNS, published settings/procedure pins, and agent/model readiness.
An earlier plan or activation timestamp must not be reused.

The configured budget is $1,500/month, not a hard cap. The last planning estimate
was $1,444.91/month; reported month-to-date WaterGuard charges were $328.75 and may
lag. These are historical figures, not a new quote or permission to spend.

- [ ] **Acknowledgment:** "Done 1 - I authorize the bounded real test now."

## Step 2 - Wait for actual startup and processing readiness

The administrator resumes only the active HMI/gateway replacement pair plus
plant and operator VMs, with the site firewall. The two retained original
HMI/gateway instances stay deallocated.

Before handing you the HMI, the administrator must verify:

- Fresh actual plant/process and HMI-health records reach the cloud.
- Published configuration and exact approved procedure retrieval still verify.
- The failed-sign-in runtime selects that published configuration, actual pinned
  Monitoring/impact/Coach/Coordinator/Exposure agents, and a fresh activation
  window of at most one hour inside the bounded lab session.
- Historical assessment uses the pinned agent, not the deterministic fallback.
- All five stages are enabled for this scenario; no inference has been generated
  merely to substitute for your upcoming trigger.
- The independent parking watchdog is armed. Enough time remains for collection,
  analysis, and shutdown. Email remains disabled.

The legacy process-limit monitoring worker can remain paused: it is not the
failed-sign-in triage path. Do not equate any single "enabled" label with complete
end-to-end readiness.

The restart-only lifecycle admits explicitly listed cloud-agent, portal and
native-security configuration changes without upgrading the retained site
images. Changes to replacement templates, bootstrap, firewall service or
environment configuration still require a separate upgrade review.

**Do not create failed sign-ins until the administrator says this gate passed.**

- [ ] **Acknowledgment:** "Done 2 - the administrator confirmed real-test readiness."

## Step 3 - Open the real pages

Keep the approved VPN connected. Open the HMI and cloud dashboard URLs above in
separate tabs. On the dashboard choose **Sign in with Entra**, completing your
normal sign-in. Do not paste credentials or access tokens into chat.

On the HMI, find **Operator access**, with **HMI username**, **HMI password**, and
**Sign in to local HMI**. If an operator session is already present, sign out
before the failed-login scenario. Do not apply a local command.

If either page is unavailable, stop and diagnose the actual connection. Do not
switch to a preview tab.

- [ ] **Acknowledgment:** "Done 3 - the real HMI and authenticated dashboard are open."

## Step 4 - Record the baseline

On the dashboard click **Refresh evidence** and check **Feed freshness and
coverage**. Open **Security investigations** and refresh its recorded status.
Verify **Automatic processing: enabled** and **Notifications: paused**.
The administrator separately confirms all required agent gates and the active
window; the dashboard label alone does not establish them.

Record the UTC start time and existing investigation IDs. Existing historical
cases are not new test results. Confirm fresh source evidence is available
before proceeding.

- [ ] **Acknowledgment:** "Done 4 - fresh feeds and the pre-test case baseline are recorded."

## Step 5 - Submit five failed sign-ins yourself

In the **real HMI**:

1. Use a deliberately nonexistent test username, for example
   `ui-e2e-test-1430`, replacing `1430` with your test's current time.
   Do not use an actual operator account.
2. Enter an intentionally invalid test password, not a real credential.
3. Click **Sign in to local HMI** once and wait for the failure response.
4. Re-enter the invalid password: the form clears it after each submission.
5. Repeat until you have made **five** confirmed failed submissions, from the
   same browser/connection, within **five minutes**. Then stop.

The HMI may display **Signed out or session expired. Sign in again.** for an
HTTP 401. The administrator must confirm the actual `/login` 401 audit records;
the wording alone is not proof of the detector input.

Do not double-click, use a script, submit additional batches, or substitute a
timeout/403/connection error for a confirmed failed login. If a submission times
out, stop and reconcile the audit count before attempting anything else.

- [ ] **Acknowledgment:** "Done 5 - I submitted five failed HMI sign-ins and stopped."

## Step 6 - Verify those exact events reached Azure

Refresh cloud evidence. The administrator independently verifies five distinct
event IDs for the test window, with source `hmi`, kind `hmi-audit`, path
`/login`, method `POST`, result `401`, the intended attempted username, and the
same reported source address. Their observations must fit the five-minute
detector interval.

Record observed and ingested UTC times and the event IDs. Missing or late
records are a collection/visibility issue to investigate, not permission to
generate more failed logins.

- [ ] **Acknowledgment:** "Done 6 - the exact five HMI events are verified in Azure."

## Step 7 - Open the new investigation

Open **Security investigations**, refresh its recorded status, and find a
**new** `hmi-failed-signins` case for the recorded activity window. Click its
title to see **Agent and assessment progress** and **Case timeline**.
Record its case ID.

If it has left the active list, use **History**: completed analysis may no longer
appear under active investigations. Match the case and evidence IDs, not just
the title or number of stored cases.

Refreshing reads recorded results; it does not invoke models or start workers.

- [ ] **Acknowledgment:** "Done 7 - I opened the fresh case for my five events."

## Step 8 - Verify all five real stages

Refresh status as needed. Historical plant assessment cannot start before the
actual five-minute after-window following the last failed login has elapsed.
Cloud ingestion and model processing add time; do not promise a fixed completion
minute or extend the approved session automatically.

| Stage | What to verify for this case |
|---|---|
| Monitoring triage | A validated result from the actual pinned Monitoring agent, citing the new failed-login evidence |
| Historical plant assessment | An actual pinned agent result using the bounded before/during/after evidence, with limitations preserved |
| Operator Coach | Real selection output and the complete approved `1.0.2` procedure with matching version/hash, not invented steps |
| Response Coordinator | An actual cited advisory brief; no fabricated human owner, acknowledgment, or action approval |
| Exposure Assessor | An actual bounded coverage result, preserving missing evidence and uncertainty |

The administrator checks persisted task/result provenance and exact versions,
not only UI labels. Open **Open audit evidence and Coach review** for the complete
case evidence and guidance. Read the entire attached procedure, including its
warnings and applicability.

`unknown`, `stale`, unavailable, invalid, missing-procedure, and budget-held
results are not an all-stage pass. A truthful needs-evidence result must be
recorded as such; distinguish successful model execution from complete evidence
coverage or useful procedure selection. Never automatically retry an inference
whose outcome is unknown.

**Analysis completed** does not mean the incident is resolved, the plant is safe,
or a person performed the referenced procedure.

- [ ] **Acknowledgment:** "Done 8 - I reviewed all five actual stage results and their evidence or explicit gaps."

## Step 9 - Capture the test result

Record the case ID, event IDs, UTC times, configuration/context versions,
procedure Blob version/hash, and each actual agent version/status. Retain the
UI observations and administrator readback references in the normal test record.
Do not include passwords, tokens, or secret configuration.

Use one of these truthful conclusions:

- **Passed:** actual HMI events were ingested, correlated to the fresh case, all
  required real stages returned validated results, and Coach retrieved the
  correct approved procedure.
- **Partial:** some links worked, but an explicitly listed stage, citation,
  procedure, or evidence family is missing/unavailable.
- **Failed/blocked:** the fresh flow could not be established; record the exact
  last successful gate and error, without replacing it with a fixture run.

Email is **not tested** in this run. Testing email later requires explicit
enablement for the approved recipient; service acceptance alone is not proof
that a human received a message.

- [ ] **Acknowledgment:** "Done 9 - the actual outcome and any gaps are recorded."

## Step 10 - Shut down and verify

Ask the administrator to end the window. They must pause the actual workers and
notifications, observe any in-flight operations without replaying them, and
verify all six site VM instances are deallocated and the site firewall is parked.
Do not merely close the browser or assume that a timer proves shutdown.

Keep the retained data and approved documents. Do not delete resource groups,
reset workflow history, or destroy the environment as part of this test.
Retained storage, private endpoints, and other services may still incur costs
after compute/firewall parking.

- [ ] **Acknowledgment:** "Done 10 - shutdown was independently verified."

## Stop conditions

Stop and report the last completed step if VPN/TLS fails, fresh feeds are
missing, the runtime is paused, an approval/version/hash differs, a request has
an unknown outcome, the wrong case appears, or the approved time/budget is
insufficient. Do not silently relax scope, security checks, citations, or source
freshness to get a green result.

## Run record

| Field | Fill during the actual test |
|---|---|
| Owner / UTC date | |
| Authorized session and activation end times | |
| Baseline and trigger UTC times | |
| New case ID and five event IDs | |
| Published configuration / context versions | |
| Procedure edition / Blob version / SHA-256 | |
| Five agent versions and actual statuses | |
| Missing evidence / errors / unknown outcomes | |
| Outcome: passed / partial / failed-blocked | |
| Shutdown verified at / verification reference | |
