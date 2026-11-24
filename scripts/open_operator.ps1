param([switch]$ShowHmiCredentials, [switch]$DirectHmi, [switch]$ExportHmiCa)
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'This launcher requires Windows. External access also requires the approved Azure VPN.' }
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))

if ($ShowHmiCredentials -and $ExportHmiCa) { throw 'Choose credential display or public CA export, not both.' }
if ($DirectHmi -and ($ShowHmiCredentials -or $ExportHmiCa)) { throw 'Open HMI separately from credential display/public CA export.' }
if ($ShowHmiCredentials -or $ExportHmiCa) {
    Add-Type -AssemblyName System.Security
    Add-Type -AssemblyName System.Windows.Forms
    $backup = Join-Path $root '.local\authentication\runtime-recovery.dpapi'
    $entropy = [Text.Encoding]::UTF8.GetBytes('smwtarget:1464531534:runtime-recovery-v1')
    $plain = [Security.Cryptography.ProtectedData]::Unprotect(
        [IO.File]::ReadAllBytes($backup), $entropy, 'CurrentUser')
    try { $json = [Text.Encoding]::UTF8.GetString($plain) }
    finally { [Array]::Clear($plain, 0, $plain.Length) }
    $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $root '.venv\Scripts\python.exe'))
    $start.WorkingDirectory = $root
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.ArgumentList.Add('-c')
    $start.ArgumentList.Add('import sys,json;sys.path.insert(0,"scripts");from runtime_recovery import validate,digest;r=json.load(sys.stdin);validate(r);print(digest(r))')
    $process = [Diagnostics.Process]::Start($start)
    $process.StandardInput.Write($json)
    $process.StandardInput.Close()
    $digest = $process.StandardOutput.ReadToEnd().Trim()
    $null = $process.StandardError.ReadToEnd()
    $process.WaitForExit()
    if ($process.ExitCode -ne 0) { throw 'Protected HMI recovery validation failed; sensitive output suppressed.' }
    $variables = @(& gh variable list --repo srvenkatms/smwtarget --json name,value | ConvertFrom-Json)
    if ($LASTEXITCODE -ne 0 -or @($variables | Where-Object name -eq 'TARGET_RUNTIME_RECOVERY_SHA256').Count -ne 1) {
        throw 'Cannot verify the independent HMI recovery fingerprint.'
    }
    $expected = ($variables | Where-Object name -eq 'TARGET_RUNTIME_RECOVERY_SHA256').value
    if ($digest -ne $expected) { throw 'Protected HMI recovery fingerprint mismatch.' }
    $record = $json | ConvertFrom-Json
    if ($ExportHmiCa) {
        $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($record.hmi.'ca.pem')
        try {
            $path = Join-Path $root '.local\hmi-public-ca.cer'
            [IO.File]::WriteAllBytes($path, $certificate.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert))
            Write-Output "Public-only HMI CA exported to $path"
            Write-Output 'Import into Current User Trusted Root only with corporate/local permission. No trust store was changed.'
        } finally {
            $certificate.Dispose()
            $record = $null
            $json = $null
        }
        return
    }
    $form = [Windows.Forms.Form]::new()
    $form.Text = 'Target HMI credentials - local protected recovery'
    $form.Width = 660
    $form.Height = 240
    $form.StartPosition = 'CenterScreen'
    $notice = [Windows.Forms.Label]::new()
    $notice.Text = 'Use these only at https://10.50.2.4/ through the approved Target VPN or Windows desktop. This is NOT your Entra password.'
    $notice.SetBounds(15, 15, 610, 45)
    $user = [Windows.Forms.TextBox]::new()
    $user.Text = $record.operatorUsername
    $user.ReadOnly = $true
    $user.SetBounds(15, 65, 610, 25)
    $password = [Windows.Forms.TextBox]::new()
    $password.Text = $record.operatorPassword
    $password.UseSystemPasswordChar = $true
    $password.ReadOnly = $true
    $password.SetBounds(15, 100, 610, 25)
    $copy = [Windows.Forms.Button]::new()
    $copy.Text = 'Copy HMI password (cleared when this window closes)'
    $copy.SetBounds(15, 140, 610, 35)
    $copy.Add_Click({
        try { [Windows.Forms.Clipboard]::SetText($password.Text) }
        catch [Runtime.InteropServices.ExternalException] {
            [Windows.Forms.MessageBox]::Show('Clipboard is busy. Password was not copied; try again.') | Out-Null
        }
    })
    $form.Controls.AddRange(@($notice, $user, $password, $copy))
    try { $null = $form.ShowDialog() }
    finally {
        try {
            if ([Windows.Forms.Clipboard]::ContainsText() -and
                [Windows.Forms.Clipboard]::GetText() -eq $record.operatorPassword) {
                [Windows.Forms.Clipboard]::Clear()
            }
        } catch [Runtime.InteropServices.ExternalException] {
            Write-Warning 'Clipboard cleanup was blocked. Clear the clipboard manually.'
        }
        $password.Text = ''
        $form.Dispose()
        $json = $null
        $record = $null
    }
    return
}

if ($DirectHmi) {
    Add-Type -AssemblyName System.Net.Http
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $handler.UseProxy = $false
    $http = [Net.Http.HttpClient]::new($handler)
    $http.Timeout = [TimeSpan]::FromSeconds(10)
    try {
        $response = $http.GetAsync('https://10.50.2.4/').GetAwaiter().GetResult()
        try {
            $page = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            if ([int]$response.StatusCode -ne 200 -or $page -notmatch '<title>Target local HMI</title>') {
                throw 'Private HMI did not return its expected signed-out login page.'
            }
        } finally { $response.Dispose() }
    } catch {
        throw "Private HMI HTTPS check failed. Connect the approved Target VPN and verify permitted public-CA trust; do not bypass certificate warnings. $($_.Exception.Message)"
    } finally { $http.Dispose() }
    Start-Process 'https://10.50.2.4/'
    Write-Output 'Private HMI opened after normal TLS verification. Real HMI login and an audited action remain to be verified.'
    return
}

try { $resolved = @([Net.Dns]::GetHostAddresses('vm-tgt-operator') | ForEach-Object IPAddressToString) }
catch [Net.Sockets.SocketException] {
    throw 'Target desktop DNS is unavailable. Connect the Target Azure VPN profile with site.swutgt.internal as its DNS suffix.'
}
if ($resolved.Count -ne 1 -or $resolved[0] -ne '10.50.2.5') {
    throw 'Target desktop DNS is not ready. Connect the Target Azure VPN profile with site.swutgt.internal as its DNS suffix.'
}
$client = [Net.Sockets.TcpClient]::new()
try {
    $connection = $client.ConnectAsync('vm-tgt-operator', 3389)
    if (-not $connection.Wait(5000) -or -not $client.Connected) {
        throw 'Private Target RDP is unavailable. Complete your approved Azure VPN sign-in and MFA first.'
    }
} finally { $client.Dispose() }
$rdp = Join-Path $root '.local\target-operator.rdp'
$settings = @(
    'full address:s:vm-tgt-operator'
    'enablerdsaadauth:i:1'
    'authentication level:i:2'
    'enablecredsspsupport:i:1'
    'screen mode id:i:1'
    'desktopwidth:i:1280'
    'desktopheight:i:800'
    'redirectclipboard:i:1'
)
if (Test-Path -LiteralPath $rdp) {
    if ([IO.File]::ReadAllText($rdp).Trim() -ne ($settings -join [Environment]::NewLine).Trim()) {
        throw 'An existing different Target RDP file is preserved. Review it before opening this generated connection.'
    }
} else {
    [IO.File]::WriteAllLines($rdp, $settings)
}
Start-Process mstsc.exe -ArgumentList @($rdp)
Write-Output 'RDP opened with web-account authentication. Complete your real Entra sign-in; no login success is claimed.'
Write-Output 'Inside the desktop, open https://10.50.2.4/. Use the separate protected HMI credentials, not your Entra password.'
