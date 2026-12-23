targetScope = 'subscription'
extension microsoftGraphV1

param ownerObjectId string

var groups = [
  { uniqueName: 'smwtarget-approvers-publishers', displayName: 'Target Approvers and Publishers' }
  { uniqueName: 'smwtarget-approvers', displayName: 'Target Approvers' }
]

// Graph injects the caller on creation; update ownership only after creation to avoid duplicate owners.
resource ownedGroups 'Microsoft.Graph/groups@v1.0' = [for group in groups: {
  uniqueName: group.uniqueName
  displayName: group.displayName
  mailEnabled: false
  mailNickname: group.uniqueName
  securityEnabled: true
  owners: { relationships: [ownerObjectId] }
}]
