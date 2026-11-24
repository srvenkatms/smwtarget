$ErrorActionPreference = 'Stop'
$status = & "$env:WINDIR\System32\dsregcmd.exe" /status
if ($LASTEXITCODE -ne 0) { throw 'Device-registration status read failed; output withheld.' }
$text = $status -join "`n"
function Read-StatusField([string]$Name) {
    $matches = [regex]::Matches($text, "(?m)^\s*$([regex]::Escape($Name))\s*:\s*([^\r\n]+)")
    if ($matches.Count -gt 1) { throw 'Ambiguous device-registration status; output withheld.' }
    if ($matches.Count -eq 0) { return $null }
    return $matches[0].Groups[1].Value.Trim()
}
$joined = Read-StatusField 'AzureAdJoined'
if ($joined -notin @('YES', 'NO')) { throw 'Missing device-join state; output withheld.' }
$tenant = $null
$deviceHash = $null
if ($joined -eq 'YES') {
    $tenant = ([guid](Read-StatusField 'TenantId')).ToString()
    $device = ([guid](Read-StatusField 'DeviceId')).ToString()
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $deviceHash = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($device)))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}
$authentication = Read-StatusField 'DeviceAuthStatus'
if ($null -eq $authentication) { $authentication = 'NOT_REPORTED' }
elseif ($authentication.StartsWith('FAILED')) { $authentication = 'FAILED' }
elseif ($authentication -ne 'SUCCESS') { throw 'Unsupported device-authentication status; output withheld.' }
$rdp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
$terminal = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
@{
    role = 'operator'
    operation = 'diagnose-operator-login'
    computerName = $env:COMPUTERNAME.ToLowerInvariant()
    azureAdJoined = ($joined -eq 'YES')
    tenantId = $tenant
    deviceIdSha256 = $deviceHash
    deviceAuthStatus = $authentication
    termServiceRunning = ((Get-Service TermService).Status -eq 'Running')
    remoteDesktopEnabled = ($terminal.fDenyTSConnections -eq 0)
    nlaRequired = ($rdp.UserAuthentication -eq 1)
    humanSignInVerified = $false
} | ConvertTo-Json -Compress
