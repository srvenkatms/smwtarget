# HMI failed-login response

Document ID: hmi-failed-signins-demo
Version: 1.0.1
Utility: utility-demo-001
Initial status: DRAFT. Current approval/publication is recorded in the procedure library.
Origin: AI-assisted draft prepared for the Target water-utility lab.

## Purpose and applicability

Review rejected HMI sign-ins without disrupting service or inventing safety
assurance. Simulated lab only; real adoption needs engineering/security/safety review.

The lab detection pattern is five distinct failed local HMI sign-ins from one
reported source address within five minutes. This describes the existing lab
scenario, not an instruction to change detection, lockout or access policy.
HMI local authentication and dashboard Entra authentication are separate
boundaries; do not assume the former has Entra MFA or account lockout.
Failed sign-ins alone do not establish compromise or operational impact.

## Prerequisites and responsibilities

- Use assigned access to the private dashboard and actual source evidence.
- The duty operator verifies operational observations and contacts the
  designated OT/security owner using the utility's verified contact list.
- The OT/security owner determines investigation and response authority.
  Plant-affecting actions require the responsible operations/safety authority.
- Before approval, the utility owner must identify the actual contacts,
  escalation channel, acknowledgement expectations and applicable emergency
  operating procedure. This draft supplies none of those site-specific facts.
- Agent outputs are advisory: they do not assign owners, acknowledge incidents
  or authorize actions.
- If an immediate operational hazard is observed, use the separately approved
  local emergency operating procedure and duty chain. Do not wait for cloud AI.

## 1. Acknowledge and establish the evidence boundary

1. Record the admitted case ID, utility, source HMI, activity start/end in UTC
   and processing status.
2. Record the human owner through the authorized workflow. Viewing a case or
   reading AI guidance is not acknowledgement.
3. Distinguish an audit-derived case from a provider-verified Sentinel incident
   or imported native report. Record only identifiers actually present.
4. Check observation/ingestion times and collection health. Delayed, missing,
   partial or truncated evidence cannot establish absence of activity or safety.
5. Do not assume a historical investigation describes current plant state.

## 2. Verify the rejected-sign-in pattern

1. Preserve distinct audit event IDs, UTC times, target, outcome and reported
   source address.
2. Confirm that the records actually show rejected authentication. A
   successful HTTP response on a session/status route does not by itself
   prove an authenticated session or successful login.
3. Independently confirm any approved maintenance/test with its named owner
   through a verified channel. Familiar addresses/usernames are not authorization.
4. Look only within authorized, supported evidence for successful sign-ins,
   HMI actions or related host/network findings. Record missing coverage.
   Do not guess credentials, scan hosts or expand access to fill a gap.
5. Treat source addresses as observed evidence, not automatically verified
   actor identity or safe candidates for blocking.

## 3. Check operational context without changing it

1. Read the actual historical process observations, HMI action audit and
   collection health for the case's unchanged assessment window.
2. Verify that reviewed utility settings and HMI-to-asset mappings apply to
   that time. A draft, unrelated configuration or seed mapping is not proof.
3. Use actual before/during/after observations. Never interpolate a missing
   in-window reading or substitute host logs.
4. Separate the supported conclusions: suspicious access observed;
   operational change observed; or evidence insufficient. Coincidence does
   not establish cyber causation. No observed change is not proof of safety.
5. HMI commands and displayed values are not physical equipment readback.
   This Azure-emulated lab cannot establish real-world water quality or safety.

## 4. Escalate with facts and preserve evidence

1. Notify the verified OT/security contact of the rejected attempts, affected
   HMI, time window, current evidence limits and whether authorized testing
   was independently confirmed. Do not assert a breach without evidence.
2. If successful unauthorized access, unexplained control actions or an
   operational concern is actually evidenced, escalate through the approved
   security and plant-duty chain. This draft is not containment authorization.
3. Retain event IDs/timestamps, case/report/configuration/context versions,
   query provenance and delivery receipts in approved stores. Never alter logs.
4. Minimize personal data. Do not copy passwords, tokens, cookies, connection
   strings or unredacted secrets into a case, email or AI prompt.
5. External sharing requires verified recipients, an approved channel and any
   applicable disclosure approval. An AI draft is not permission to share.

## 5. Communicate and track uncertainty

1. Report suspicious access while assessment is pending; never invent an impact verdict.
2. Follow-up communication states the supported historical finding, exact
   evidence gaps and pending human decisions. Preserve "insufficient evidence"
   when data is missing, partial, delayed or outside the observation window.
3. Record service acceptance separately from the recipient's actual inbox
   confirmation. Neither proves human acknowledgement or completed response.
4. Reconcile unknown/interrupted sends or model calls using existing receipts.
   Never blindly replay a case or resend uncertain email.
5. Suggested intervals are not reminders. Humans must explicitly adopt deadlines.

## Prohibited automatic actions

This playbook does not authorize an agent or script to change PLC logic,
setpoints, pump/motor state, HMI controls, firewall/NSG rules, VPN access,
identities, passwords, account state or equipment power; isolate a host; or
delete evidence. Any such action needs its own approved scope, human authority,
plant-safety assessment and recovery plan. Do not disable protective monitoring
or disrupt water operations merely because rejected sign-ins were observed.

## Closure and controlled lab acceptance

- Record verified test-owner confirmation or keep unexplained activity pending.
  Record evidence gaps, human ownership and the source owner's disposition.
- Coordination drafts need independent review; claimed follow-up needs
  independent verification. Closing coordination or finishing AI analysis
  does not resolve the source incident, verify remediation or prove safety.
- A separately approved exercise may generate at most five rejected sign-ins
  with dedicated known-invalid test credentials. Never test a real user's
  credentials or change controls. Use the guarded bounded lifecycle; verify
  fresh collection first and parking afterward.
- Verify actual rejected events, case admission, supported assessment or
  insufficiency, and notification results. Approval and inbox receipt stay human facts.

## Review and publication gate

Treat this as a draft until its exact saved hash has a valid review record.
An authorized human checks the full text, applicability, contacts, safety and
evidence requirements. Explicit per-utility approve-own permits POC self-review,
recorded with actual identities and its audit mode; it is not independent review.
Other uploaders need another reviewer. Publication needs separate permission and
confirmed versioned Blob storage. Coach also needs the confirmed pin linked
through reviewed, published settings. Upload grants no approval.
Corrections need a new immutable edition. This updates draft 1.0.0's review policy.
