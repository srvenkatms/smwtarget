var tags = { managedBy: 'smwtarget', environment: 'swutgt-phase1', component: 'sentinel-retained' }
resource worker 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-swutgt-sentinel-worker'
  location: 'westus3'
  tags: tags
}
resource playbook 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-swutgt-sentinel-playbook'
  location: 'westus3'
  tags: tags
}
output workerIdentity object = { id: worker.id, principalId: worker.properties.principalId, clientId: worker.properties.clientId }
output playbookIdentity object = { id: playbook.id, principalId: playbook.properties.principalId, clientId: playbook.properties.clientId }
