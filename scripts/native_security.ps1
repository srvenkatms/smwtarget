$ErrorActionPreference = 'Stop'
$sense = Get-Service -Name Sense
$onboarded = Get-ItemPropertyValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status' -Name OnboardingState
$protection = Get-MpComputerStatus
@{
    role = 'operator'
    healthy = ($sense.Status -eq 'Running' -and $onboarded -eq 1 -and
        $protection.AntivirusEnabled -and $protection.RealTimeProtectionEnabled)
    senseRunning = ($sense.Status -eq 'Running')
    onboarded = ($onboarded -eq 1)
    antivirusEnabled = [bool]$protection.AntivirusEnabled
    realTimeProtectionEnabled = [bool]$protection.RealTimeProtectionEnabled
    runningMode = [string]$protection.AMRunningMode
    nativeSecurityEventIngestionVerified = $false
} | ConvertTo-Json -Compress
