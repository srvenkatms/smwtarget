@description('Temporary management VM only; invoke through the gated runner controller.')
param location string
@minLength(3)
@maxLength(30)
param runReference string
param linuxImageVersion string
param sshPublicKey string
param customData string
param approvalReference string
param adminUsername string = 'targetrunner'
var tags = {
  managedBy: 'smwtarget'
  environment: 'swutgt-phase1'
  component: 'temporary-runner'
  targetRun: runReference
  approval: approvalReference
}
var vmName = 'vm-tgt-runner-${runReference}'
resource nic 'Microsoft.Network/networkInterfaces@2023-11-01' = {
  name: 'nic-tgt-runner-${runReference}'
  location: location
  tags: tags
  properties: {
    enableIPForwarding: false
    dnsSettings: { dnsServers: ['168.63.129.16'] }
    ipConfigurations: [{
      name: 'management'
      properties: {
        privateIPAllocationMethod: 'Static'
        privateIPAddress: '10.50.3.4'
        subnet: { id: resourceId('rg-swutgt-u001-site', 'Microsoft.Network/virtualNetworks/subnets', 'vnet-site', 'snet-management') }
      }
    }]
  }
}
resource vm 'Microsoft.Compute/virtualMachines@2024-07-01' = {
  name: vmName
  location: location
  tags: tags
  properties: {
    hardwareProfile: { vmSize: 'Standard_D2s_v4' }
    securityProfile: { securityType: 'TrustedLaunch', uefiSettings: { secureBootEnabled: true, vTpmEnabled: true } }
    osProfile: {
      computerName: 'target-runner'
      adminUsername: adminUsername
      customData: customData
      linuxConfiguration: {
        disablePasswordAuthentication: true
        provisionVMAgent: true
        ssh: { publicKeys: [{ path: '/home/${adminUsername}/.ssh/authorized_keys', keyData: sshPublicKey }] }
      }
    }
    storageProfile: {
      imageReference: { publisher: 'Canonical', offer: 'ubuntu-24_04-lts', sku: 'server', version: linuxImageVersion }
      osDisk: {
        name: 'osdisk-tgt-runner-${runReference}'
        createOption: 'FromImage'
        diskSizeGB: 128
        managedDisk: { storageAccountType: 'StandardSSD_LRS' }
        deleteOption: 'Delete'
      }
    }
    networkProfile: { networkInterfaces: [{ id: nic.id, properties: { deleteOption: 'Delete' } }] }
  }
}
resource disk 'Microsoft.Compute/disks@2024-03-02' existing = {
  name: 'osdisk-tgt-runner-${runReference}'
}
resource diskTags 'Microsoft.Resources/tags@2021-04-01' = {
  scope: disk
  name: 'default'
  properties: { tags: tags }
  dependsOn: [vm]
}
