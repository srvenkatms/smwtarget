targetScope = 'subscription'
extension microsoftGraphV1

@minLength(1)
param approvalReference string

@minLength(36)
@maxLength(36)
param ownerObjectId string

resource apiApplication 'Microsoft.Graph/applications@v1.0' = {
  uniqueName: 'smwtarget-evidence-api'
  displayName: 'smwtarget private read-only evidence API'
  signInAudience: 'AzureADMyOrg'
  notes: 'managedBy=smwtarget; environment=swutgt-authentication; approval=${approvalReference}'
  owners: {
    relationships: [ownerObjectId]
  }
}

resource spaApplication 'Microsoft.Graph/applications@v1.0' = {
  uniqueName: 'smwtarget-evidence-portal'
  displayName: 'smwtarget private evidence portal'
  signInAudience: 'AzureADMyOrg'
  notes: 'managedBy=smwtarget; environment=swutgt-authentication; approval=${approvalReference}'
  owners: {
    relationships: [ownerObjectId]
  }
}

output apiAppId string = apiApplication.appId
output spaAppId string = spaApplication.appId
