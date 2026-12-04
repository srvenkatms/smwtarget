param workspaceName string
param enabled bool = false
@allowed(['', 'r1', 'r2', 'r3'])
param replacementGeneration string = ''

var target = loadJsonContent('../config/environment.json')
var operatorId = resourceId(target.resourceGroups[0], 'Microsoft.Compute/virtualMachines', 'vm-tgt-operator')
var firewallId = resourceId(target.resourceGroups[0], 'Microsoft.Network/azureFirewalls', 'fw-site')
var linuxIds = [for role in ['plant', 'hmi', 'gateway']: resourceId(target.resourceGroups[0], 'Microsoft.Compute/virtualMachines', 'vm-tgt-${role}${role != 'plant' && !empty(replacementGeneration) ? '-${replacementGeneration}' : ''}')]
var rules = [
  {
    key: 'hmi-repeated-login-failure-v1'
    title: 'Target lab: repeated failed local HMI sign-ins'
    description: 'At least five distinct HTTP 401 login completions from one reported address in five minutes. Local HMI authentication only, not Entra/MFA or confirmed compromise; human triage required.'
    severity: 'Medium'
    query: loadTextContent('detections/hmi-login-failures.kql')
  }
  {
    key: 'operator-repeated-login-failure-v1'
    title: 'Target lab: repeated failed Windows operator sign-ins'
    description: 'At least five selected Windows Security Event 4625 records on the owned operator VM in five minutes. Does not establish an attacker, account identity or utility impact; human triage required.'
    severity: 'Medium'
    query: replace(loadTextContent('detections/operator-login-failures.kql'), '__OPERATOR_RESOURCE_ID__', operatorId)
  }
  {
    key: 'linux-repeated-login-failure-v1'
    title: 'Target lab: repeated failed Linux SSH passwords'
    description: 'At least five deduplicated sshd Failed password records from one reported address on one owned current-generation Linux host in five minutes. Does not count Invalid user companion messages; not confirmed compromise. Human triage required.'
    severity: 'Medium'
    query: replace(loadTextContent('detections/linux-login-failures.kql'), '__LINUX_VM_IDS__', string(linuxIds))
  }
  {
    key: 'firewall-denied-ot-access-v1'
    title: 'Target lab: repeated firewall-denied OT access'
    description: 'At least five distinct legacy firewall network-rule denials from one parsed IPv4 address to the plant Modbus or HMI HTTPS/audit service in five minutes. Conservative deduplication; not all blocked access, NSG denials or lateral traffic is covered. Human triage required.'
    severity: 'Low'
    query: replace(loadTextContent('detections/firewall-ot-denials.kql'), '__FIREWALL_RESOURCE_ID__', firewallId)
  }
]
resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}
resource scheduled 'Microsoft.SecurityInsights/alertRules@2024-03-01' = [for rule in rules: {
  name: guid(workspace.id, rule.key)
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: rule.title
    description: rule.description
    severity: rule.severity
    enabled: enabled
    query: rule.query
    queryFrequency: 'PT5M'
    queryPeriod: 'PT5M'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionEnabled: false
    suppressionDuration: 'PT5H'
    eventGroupingSettings: { aggregationKind: 'SingleAlert' }
    incidentConfiguration: {
      createIncident: true
      groupingConfiguration: {
        enabled: false
        lookbackDuration: 'PT5M'
        matchingMethod: 'AllEntities'
        reopenClosedIncident: false
      }
    }
  }
}]
