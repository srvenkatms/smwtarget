targetScope = 'subscription'
extension microsoftGraphV1
import { TargetTenant, TargetSubscription } from '../target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param configureWorkspaceCallback bool = false
@minLength(1)
param approvalReference string
@description('Exact owned private Container Apps origin, independently verified before approval.')
param portalOrigin string

var approved = configureWorkspaceCallback && !empty(trim(approvalReference)) && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
resource portal 'Microsoft.Graph/applications@v1.0' = {
  uniqueName: approved ? 'smwtarget-evidence-portal' : fail('Separate explicit owned-client Web callback approval required.')
  displayName: 'smwtarget private evidence portal'
  web: {
    redirectUris: [
      startsWith(portalOrigin, 'https://ca-swutgt-evidence.') && endsWith(portalOrigin, '.westus3.azurecontainerapps.io') && length(split(portalOrigin, '/')) == 3 && length(split(portalOrigin, '.')) == 5 && !contains(portalOrigin, '@') && !contains(portalOrigin, '?') && !contains(portalOrigin, '#') ? '${portalOrigin}/auth/callback' : fail('Exact reviewed private portal origin required.')
    ]
    implicitGrantSettings: {
      enableAccessTokenIssuance: false
      enableIdTokenIssuance: false
    }
  }
}
output clientId string = portal.appId
