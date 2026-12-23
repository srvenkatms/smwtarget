# WaterGuard - Getting started

*Cybersecurity investigation and response coordination for small water utilities.*

[Back to the WaterGuard overview](solution-accelerator-overview.md).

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
   licensing, retention and costs using the
   [deployment and lifecycle guide](phase-1.md). Keep credentials outside saved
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
   paths using the [end-to-end walkthrough](real-ui-e2e-lab-guide.md). Authorized
   deployment operations select the exact published configuration version and
   explicitly enable the worker and notification delivery. Saving or publishing
   settings alone does not start monitoring, send email or operate equipment.

See the [application and administration guide](evidence-portal.md) for the Setup
and publication workflow.

Deployment evidence and operational run records belong in the linked lifecycle
and validation documents rather than being duplicated here.
