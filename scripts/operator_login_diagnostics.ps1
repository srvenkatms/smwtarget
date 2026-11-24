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
$keyTest = Read-StatusField 'KeySignTest'
if ($null -eq $keyTest) { $keyTest = 'NOT_REPORTED' }
elseif ($keyTest -notin @('PASSED', 'FAILED')) { throw 'Unsupported device-key diagnostic; output withheld.' }
$certificateValid = $null
$certificateThrough = $null
$validity = Read-StatusField 'DeviceCertificateValidity'
if ($null -ne $validity) {
    $window = [regex]::Match($validity, '^\[\s*(.*?)\s*--\s*(.*?)\s*\]$')
    if (-not $window.Success) { throw 'Unsupported device-certificate validity format; output withheld.' }
    $start = [DateTimeOffset]::Parse(($window.Groups[1].Value -replace '\s+UTC$', 'Z'),
        [Globalization.CultureInfo]::InvariantCulture)
    $end = [DateTimeOffset]::Parse(($window.Groups[2].Value -replace '\s+UTC$', 'Z'),
        [Globalization.CultureInfo]::InvariantCulture)
    if ($end -le $start) { throw 'Invalid device-certificate validity window; output withheld.' }
    $now = [DateTimeOffset]::UtcNow
    $certificateValid = ($start -le $now -and $now -le $end)
    $certificateThrough = $end.ToUniversalTime().ToString('o')
}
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
    deviceKeySignTest = $keyTest
    deviceCertificateValidNow = $certificateValid
    deviceCertificateValidThrough = $certificateThrough
    termServiceRunning = ((Get-Service TermService).Status -eq 'Running')
    remoteDesktopEnabled = ($terminal.fDenyTSConnections -eq 0)
    nlaRequired = ($rdp.UserAuthentication -eq 1)
    humanSignInVerified = $false
} | ConvertTo-Json -Compress
