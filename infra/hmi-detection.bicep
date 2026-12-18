@export()
var HmiDetectionProperties = {
  displayName: 'Target lab: repeated failed local HMI sign-ins'
  description: 'At least five distinct HTTP 401 login completions from one reported address in five minutes. Local HMI authentication only, not Entra/MFA or confirmed compromise; human triage required.'
  severity: 'Medium'
  query: loadTextContent('detections/hmi-login-failures.kql')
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
  customDetails: {
    ReportedSourceAddress: 'ReportedSourceAddress'
    FailedAttempts: 'FailedAttempts'
  }
}
