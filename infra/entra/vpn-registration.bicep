targetScope = 'subscription'
extension microsoftGraphV1

param approvalReference string

resource application 'Microsoft.Graph/applications@v1.0' = {
  uniqueName: 'smwtarget-phase1-human-vpn'
  displayName: 'smwtarget Phase 1 human VPN'
  signInAudience: 'AzureADMyOrg'
  notes: 'managedBy=smwtarget; environment=swutgt-authentication; approval=${approvalReference}'
}

output appId string = application.appId
