import { HmiDetectionProperties } from 'hmi-detection.bicep'

param enabled bool = false
resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: 'law-target-full-d1fe7993eaa1c'
}
var nativeId = '${workspace.id}/providers/Microsoft.SecurityInsights'
var workflowId = '${resourceId('rg-swutgt-sentinel-runtime', 'Microsoft.Web/sites', 'la-swutgt-sentinel')}/hostruntime/runtime/webhooks/workflow/api/management/workflows/sentinel-intake'
resource detection 'Microsoft.SecurityInsights/alertRules@2024-03-01' = if (enabled) {
  name: guid(workspace.id, 'hmi-repeated-login-failure-v1')
  scope: workspace
  kind: 'Scheduled'
  properties: { ...HmiDetectionProperties, enabled: true }
}
resource rule 'Microsoft.SecurityInsights/automationRules@2024-03-01' = {
  name: guid(workspace.id, 'target-hmi-sentinel-iq-v1')
  scope: workspace
  properties: {
    displayName: 'Target HMI incident: notify and dispatch private IQ intake'
    order: 100
    triggeringLogic: {
      isEnabled: enabled
      triggersOn: 'Incidents'
      triggersWhen: 'Created'
      conditions: [{
        conditionType: 'Property'
        conditionProperties: {
          propertyName: 'IncidentRelatedAnalyticRuleIds'
          operator: 'Equals'
          propertyValues: ['${nativeId}/alertRules/cc350529-ac4a-5943-9c92-5922b5d79f58']
        }
      }]
    }
    actions: [{
      order: 1
      actionType: 'RunPlaybook'
      actionConfiguration: { logicAppResourceId: workflowId, tenantId: tenant().tenantId }
    }]
  }
}
output automationRuleId string = rule.id
