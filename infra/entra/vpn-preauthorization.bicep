targetScope = 'subscription'
extension microsoftGraphV1

param apiConfiguration object
param scopeId string

resource application 'Microsoft.Graph/applications@v1.0' = {
  uniqueName: 'smwtarget-phase1-human-vpn'
  displayName: 'smwtarget Phase 1 human VPN'
  api: union(apiConfiguration, {
    preAuthorizedApplications: [{
      appId: 'c632b3df-fb67-4d84-bdcf-b95ad541b5c8'
      delegatedPermissionIds: [scopeId]
    }]
  })
}
