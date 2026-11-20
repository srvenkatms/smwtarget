param location string
param approvedWorkflowSha string

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-swutgt-github-actions'
  location: location
  tags: {
    managedBy: 'smwtarget'
    environment: 'swutgt-authentication'
    component: 'actions-identity'
  }
}

var subject = 'repo:srvenkatms@66653353/smwtarget@1464531534:repository_visibility:private:actor_id:66653353:event_name:workflow_dispatch:workflow_ref:srvenkatms/smwtarget/.github/workflows/environment.yml@refs/heads/main:workflow_sha:${approvedWorkflowSha}'

resource trust 'Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials@2023-01-31' = {
  parent: identity
  name: 'owner-main-reviewed-workflow'
  properties: {
    issuer: 'https://token.actions.githubusercontent.com'
    audiences: ['api://AzureADTokenExchange']
    subject: subject
  }
}

output clientId string = identity.properties.clientId
output principalId string = identity.properties.principalId
output identityResourceId string = identity.id
output trustedSubject string = trust.properties.subject
