import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
@description('Definition reconciliation only. Does not invoke the agent, enable the worker, grant roles, or approve evidence.')
param definitionApproved bool = false
@allowed(['target-cyber-impact', 'target-plant-assessment', 'target-operator-coach', 'target-response-coordinator', 'target-exposure-assessor'])
param agentName string = 'target-cyber-impact'
@description('Reconcile a separate immutable Historical version whose schema permits insufficient-evidence only. Never changes the complete-history version.')
param incompleteHistoryOnly bool = false

var target = loadJsonContent('../config/environment.json')
var approved = definitionApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId && resourceGroup().name == target.resourceGroups[2] && (!incompleteHistoryOnly || agentName == 'target-cyber-impact')
var suffix = uniqueString(resourceGroup().id)
var selectedManifest = agentName == 'target-plant-assessment' ? loadJsonContent('../config/plant-assessment-agent.json') : agentName == 'target-exposure-assessor' ? loadJsonContent('../config/exposure-assessor-agent.json') : agentName == 'target-response-coordinator' ? loadJsonContent('../config/response-coordinator-agent.json') : agentName == 'target-operator-coach' ? loadJsonContent('../config/operator-coach-agent.json') : loadJsonContent('../config/cyber-impact-agent.json')
var historical = loadJsonContent('../config/cyber-impact-agent.json')
var gapFormat = union(historical.definition.text.format, {
  name: 'cyber_impact_gap_review'
  schema: union(historical.definition.text.format.schema, {
    properties: union(historical.definition.text.format.schema.properties, {
      outcome: { type: 'string', enum: ['insufficient-evidence'] }
    })
  })
})
var manifest = incompleteHistoryOnly ? union(historical, {
  description: 'Gap-only historical review. The output schema cannot assert impact or no impact; complete-history assessment uses its separately pinned version.'
  definition: union(historical.definition, {
    instructions: '${historical.definition.instructions} This immutable version is exclusively for explicitly admitted incomplete-history review. Its only permitted outcome is insufficient-evidence. Explain the supplied gaps without inventing missing observations.'
    text: { format: gapFormat }
  })
}) : selectedManifest
var reconcilerPrefix = agentName == 'target-plant-assessment' ? 'aci-swutgt-plant-' : agentName == 'target-exposure-assessor' ? 'aci-swutgt-exposure-' : agentName == 'target-response-coordinator' ? 'aci-swutgt-coordinate-' : agentName == 'target-operator-coach' ? 'aci-swutgt-coach-' : 'aci-swutgt-cyber-'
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
  name: approved ? '${reconcilerPrefix}${uniqueString(string(manifest), loadTextContent('../scripts/foundry_reconcile.py'), reconcilerImage, reconcilerCommand)}' : fail('Explicit definition approval and the exact existing Target platform scope required.')
  location: 'westus3'
  tags: { managedBy: 'smwtarget', environment: 'swutgt-phase1', component: agentName == 'target-plant-assessment' ? 'plant-assessment' : agentName == 'target-exposure-assessor' ? 'exposure-assessor' : agentName == 'target-response-coordinator' ? 'response-coordinator' : agentName == 'target-operator-coach' ? 'operator-coach' : 'cyber-impact' }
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
