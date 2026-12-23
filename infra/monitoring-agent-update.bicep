targetScope = 'resourceGroup'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param rolloutApproved bool = false

var target = loadJsonContent('../config/environment.json')
var approved = rolloutApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId && resourceGroup().name == target.resourceGroups[2]
var manifest = loadJsonContent('../config/monitoring-agent.json')
var image = 'mcr.microsoft.com/azure-cli@sha256:8550807cc15963832b087e566033e82f4b0f9cedd99f2ad2b7d31dd7217be5b3'
var wrapper = 'import base64,json,os,signal,subprocess,sys; signal.alarm(600); sys.path.insert(0,"/tmp"); import target_agent_reconcile as r; subprocess.check_call(["az","login","--identity","--client-id",os.environ["MANAGED_IDENTITY_CLIENT_ID"],"--allow-no-subscriptions","--output","none"]); auth=json.loads(subprocess.check_output(["az","account","get-access-token","--resource","https://ai.azure.com","-o","json"],text=True)); result=r.reconcile(os.environ["PROJECT_ENDPOINT"],json.loads(base64.b64decode(os.environ["AGENT_MANIFEST"])),auth["accessToken"]); print("TARGET_AGENT_RECEIPT="+json.dumps(result),flush=True)'
var command = 'printf \'%s\' "$RECONCILER" | base64 -d > /tmp/target_agent_reconcile.py && python3 -c \'${wrapper}\''

resource deployer 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = {
  name: approved ? 'id-swutgt-monitor-deployer' : fail('Approved exact Target tenant, subscription and platform group required.')
}
resource agent 'Microsoft.ContainerInstance/containerGroups@2023-05-01' = {
  name: manifest.interface == 'microsoft-decision-v1' ? fail('Decision Monitoring is an application-packaged policy, not a Foundry prompt agent. Use monitoring-model-update and the policy-pinned evidence image rollout.') : 'aci-swutgt-monitor-update-${uniqueString(string(manifest), loadTextContent('../scripts/foundry_reconcile.py'), command, image)}'
  location: 'westus3'
  tags: { managedBy: 'smwtarget', environment: 'swutgt-phase1', component: 'monitoring-agent-reconcile' }
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${deployer.id}': {} }
  }
  properties: {
    osType: 'Linux'
    restartPolicy: 'Never'
    containers: [{
      name: 'reconcile'
      properties: {
        image: image
        resources: { requests: { cpu: 1, memoryInGB: 1 } }
        environmentVariables: [
          { name: 'PROJECT_ENDPOINT', value: 'https://ai-swutgt-monitor-${uniqueString(resourceGroup().id)}.services.ai.azure.com/api/projects/target-monitoring' }
          { name: 'AGENT_MANIFEST', value: base64(string(manifest)) }
          { name: 'RECONCILER', value: base64(loadTextContent('../scripts/foundry_reconcile.py')) }
          { name: 'MANAGED_IDENTITY_CLIENT_ID', value: deployer.properties.clientId }
        ]
        command: ['/bin/sh', '-c', command]
      }
    }]
  }
}
output reconcilerName string = agent.name
