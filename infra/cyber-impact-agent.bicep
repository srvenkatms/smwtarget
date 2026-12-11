import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
@description('Definition reconciliation only. Does not invoke the agent, enable the worker, grant roles, or approve evidence.')
param definitionApproved bool = false

var target = loadJsonContent('../config/environment.json')
var approved = definitionApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId && resourceGroup().name == target.resourceGroups[2]
var suffix = uniqueString(resourceGroup().id)
var manifest = loadJsonContent('../config/cyber-impact-agent.json')
var reconcilerImage = 'mcr.microsoft.com/azure-cli@sha256:8550807cc15963832b087e566033e82f4b0f9cedd99f2ad2b7d31dd7217be5b3'
var reconcilerCommand = 'printf \'%s\' "$RECONCILER" | base64 -d > /tmp/target-agent-reconcile.py && python3 /tmp/target-agent-reconcile.py'

resource account 'Microsoft.CognitiveServices/accounts@2025-06-01' existing = {
  name: 'ai-swutgt-monitor-${suffix}'
}
resource project 'Microsoft.CognitiveServices/accounts/projects@2025-06-01' existing = {
  parent: account
  name: 'target-monitoring'
}
resource deployer 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = {
  name: 'id-swutgt-monitor-deployer'
}
resource agent 'Microsoft.ContainerInstance/containerGroups@2023-05-01' = {
  name: approved ? 'aci-swutgt-cyber-${uniqueString(string(manifest), loadTextContent('../scripts/foundry_reconcile.py'), reconcilerImage, reconcilerCommand)}' : fail('Explicit definition approval and the exact existing Target platform scope required.')
  location: 'westus3'
  tags: { managedBy: 'smwtarget', environment: 'swutgt-phase1', component: 'cyber-impact' }
  identity: { type: 'UserAssigned', userAssignedIdentities: { '${deployer.id}': {} } }
  properties: {
    osType: 'Linux'
    restartPolicy: 'Never'
    containers: [{
      name: 'reconcile'
      properties: {
        image: reconcilerImage
        resources: { requests: { cpu: 1, memoryInGB: 1 } }
        environmentVariables: [
          { name: 'PROJECT_ENDPOINT', value: 'https://${account.name}.services.ai.azure.com/api/projects/${project.name}' }
          { name: 'AGENT_MANIFEST', value: base64(string(manifest)) }
          { name: 'RECONCILER', value: base64(loadTextContent('../scripts/foundry_reconcile.py')) }
          { name: 'MANAGED_IDENTITY_CLIENT_ID', value: deployer.properties.clientId }
          { name: 'AZ_SCRIPTS_OUTPUT_PATH', value: '/tmp/agent-receipt.json' }
        ]
        command: ['/bin/sh', '-c', reconcilerCommand]
      }
    }]
  }
}
output reconcilerName string = agent.name
output projectEndpoint string = 'https://${account.name}.services.ai.azure.com/api/projects/${project.name}'
