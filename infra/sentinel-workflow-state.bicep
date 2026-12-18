param snapshot object

resource workflow 'Microsoft.Logic/workflows@2019-05-01' = {
  name: 'la-swutgt-sentinel'
  location: snapshot.location
  tags: snapshot.tags
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: snapshot.identity.userAssignedIdentities
  }
  properties: union(snapshot.properties, { state: 'Disabled' })
}

output workflowId string = workflow.id
