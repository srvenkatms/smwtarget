param(
    [string]$Python = (Join-Path $PSScriptRoot '..\.venv\Scripts\python.exe')
)
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'This bootstrap requires Windows CurrentUser DPAPI for encrypted recovery material.' }
$repo = 'srvenkatms/smwtarget'
$gh = (Get-Command gh -ErrorAction Stop).Source

function Invoke-GhInput([string[]]$Arguments, [string]$InputValue) {
    $start = [System.Diagnostics.ProcessStartInfo]::new($gh)
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::Start($start)
    $process.StandardInput.Write($InputValue)
    $process.StandardInput.Close()
    $output = $process.StandardOutput.ReadToEnd()
    $errors = $process.StandardError.ReadToEnd()
    $process.WaitForExit()
    if ($process.ExitCode -ne 0) { throw "GitHub credential setup failed (exit $($process.ExitCode)); plaintext input suppressed." }
    return $output
}

$account = (& $gh api user | ConvertFrom-Json)
if ($LASTEXITCODE -ne 0 -or $account.id -ne 66653353) { throw 'Expected the repository owner account.' }
$repository = (& $gh api "repos/$repo" | ConvertFrom-Json)
if ($LASTEXITCODE -ne 0 -or $repository.id -ne 1464531534 -or -not $repository.private -or -not $repository.permissions.admin) {
    throw 'Expected private Target repository and administrator access.'
}
$existing = @(& $gh secret list --repo $repo --json name | ConvertFrom-Json)
if ($LASTEXITCODE -ne 0) { throw 'Cannot inspect existing repository credentials.' }
$existingVariables = @(& $gh variable list --repo $repo --json name,value | ConvertFrom-Json)
if ($LASTEXITCODE -ne 0) { throw 'Cannot inspect existing repository variables.' }

$directory = Join-Path $PSScriptRoot '..\.local\authentication'
$backup = Join-Path $directory 'repository-credentials.dpapi'
$entropy = [System.Text.Encoding]::UTF8.GetBytes('srvenkatms/smwtarget:1464531534:bootstrap-v1')
Add-Type -AssemblyName System.Security
if (Test-Path -LiteralPath $backup) {
    $plain = [System.Security.Cryptography.ProtectedData]::Unprotect(
        [System.IO.File]::ReadAllBytes($backup), $entropy,
        [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    $credentials = [System.Text.Encoding]::UTF8.GetString($plain) | ConvertFrom-Json
    [Array]::Clear($plain, 0, $plain.Length)
} else {
    if ($existing.name -contains 'TARGET_WINDOWS_PASSWORD' -or $existing.name -contains 'TARGET_TUNNEL_KEY' -or
        $existingVariables.name -contains 'TARGET_SSH_PUBLIC_KEY') {
        throw 'Credentials already exist without this recovery file. Refusing implicit rotation or replacement.'
    }
    $keyJson = & $Python -c 'import json; from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey; from cryptography.hazmat.primitives import serialization as s; k=Ed25519PrivateKey.generate(); print(json.dumps({"private": k.private_bytes(s.Encoding.PEM,s.PrivateFormat.OpenSSH,s.NoEncryption()).decode(), "public":k.public_key().public_bytes(s.Encoding.OpenSSH,s.PublicFormat.OpenSSH).decode()}))'
    if ($LASTEXITCODE -ne 0) { throw 'SSH key generation failed.' }
    $key = $keyJson | ConvertFrom-Json
    $credentials = @{
        windowsPassword = 'Aa1!' + [Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(36))
        tunnelKey = [Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(48))
        sshPrivateKey = $key.private
        sshPublicKey = $key.public
    }
    New-Item -ItemType Directory -Force $directory | Out-Null
    $plain = [System.Text.Encoding]::UTF8.GetBytes(($credentials | ConvertTo-Json -Compress))
    $cipher = [System.Security.Cryptography.ProtectedData]::Protect(
        $plain, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    $stream = [System.IO.File]::Open($backup, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)
    try { $stream.Write($cipher, 0, $cipher.Length) } finally { $stream.Dispose() }
    [Array]::Clear($plain, 0, $plain.Length)
}

foreach ($entry in @(
    @{ name = 'TARGET_WINDOWS_PASSWORD'; value = $credentials.windowsPassword },
    @{ name = 'TARGET_TUNNEL_KEY'; value = $credentials.tunnelKey }
)) {
    if ($existing.name -contains $entry.name) {
        Write-Output "$($entry.name): already present; not overwritten or claimed equal."
    } else {
        Invoke-GhInput @('secret', 'set', $entry.name, '--repo', $repo) $entry.value | Out-Null
        Write-Output "$($entry.name): configured without plaintext output."
    }
}
$ssh = @($existingVariables | Where-Object name -eq 'TARGET_SSH_PUBLIC_KEY')
if ($ssh.Count -gt 0 -and $ssh[0].value -ne $credentials.sshPublicKey) {
    throw 'Existing public key differs from the encrypted recovery record; refusing replacement.'
}
if ($ssh.Count -eq 0) {
    Invoke-GhInput @('variable', 'set', 'TARGET_SSH_PUBLIC_KEY', '--repo', $repo) $credentials.sshPublicKey | Out-Null
}
$actual = @(& $gh secret list --repo $repo --json name | ConvertFrom-Json)
if ($LASTEXITCODE -ne 0 -or $actual.name -notcontains 'TARGET_WINDOWS_PASSWORD' -or $actual.name -notcontains 'TARGET_TUNNEL_KEY') {
    throw 'Repository secret metadata verification failed; secret values cannot be read back.'
}
Write-Output 'Bootstrap secret names and SSH public key configured. Secret values were not logged.'
Write-Output 'Recovery file uses Windows CurrentUser DPAPI, bound to this user/profile. It is not an independent backup or verified restore policy.'
