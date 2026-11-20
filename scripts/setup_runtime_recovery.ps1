param(
    [string]$Python = (Join-Path $PSScriptRoot '..\.venv\Scripts\python.exe')
)
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'Runtime setup requires Windows CurrentUser DPAPI.' }
$repo = 'srvenkatms/smwtarget'
$gh = (Get-Command gh -ErrorAction Stop).Source
$root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))

function Invoke-ProtectedInput([string]$Executable, [string[]]$Arguments, [string]$Value) {
    $start = [System.Diagnostics.ProcessStartInfo]::new($Executable)
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    $start.WorkingDirectory = $root
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::Start($start)
    $process.StandardInput.Write($Value)
    $process.StandardInput.Close()
    $output = $process.StandardOutput.ReadToEnd()
    $errors = $process.StandardError.ReadToEnd()
    $process.WaitForExit()
    if ($process.ExitCode -ne 0) {
        throw "Runtime recovery setup failed (exit $($process.ExitCode)); sensitive output suppressed."
    }
    return $output
}

$account = (& $gh api user | ConvertFrom-Json)
if ($LASTEXITCODE -ne 0 -or $account.id -ne 66653353) { throw 'Expected the Target repository owner.' }
$repository = (& $gh api "repos/$repo" | ConvertFrom-Json)
if ($LASTEXITCODE -ne 0 -or $repository.id -ne 1464531534 -or
    -not $repository.private -or -not $repository.permissions.admin) {
    throw 'Expected the private Target repository with administrator access.'
}
$existing = @(& $gh secret list --repo $repo --json name | ConvertFrom-Json)
if ($LASTEXITCODE -ne 0) { throw 'Cannot inspect repository secret metadata.' }
$variables = @(& $gh variable list --repo $repo --json name,value | ConvertFrom-Json)
if ($LASTEXITCODE -ne 0) { throw 'Cannot inspect repository variable metadata.' }

$backup = Join-Path $root '.local\authentication\runtime-recovery.dpapi'
$entropy = [Text.Encoding]::UTF8.GetBytes('smwtarget:1464531534:runtime-recovery-v1')
Add-Type -AssemblyName System.Security
if (Test-Path -LiteralPath $backup) {
    $plain = [Security.Cryptography.ProtectedData]::Unprotect(
        [IO.File]::ReadAllBytes($backup), $entropy, 'CurrentUser')
    try { $recordJson = [Text.Encoding]::UTF8.GetString($plain) }
    finally { [Array]::Clear($plain, 0, $plain.Length) }
} else {
    if ($existing.name -contains 'TARGET_RUNTIME_RECOVERY_JSON' -or
        $variables.name -contains 'TARGET_RUNTIME_RECOVERY_SHA256') {
        throw 'Existing runtime recovery inputs have no local record; refusing implicit rotation.'
    }
    $recordJson = Invoke-ProtectedInput $Python @('-c',
        'import sys; sys.path.insert(0,"scripts"); from runtime_recovery import generate,canonical; print(canonical(generate()))') ''
    New-Item -ItemType Directory -Force (Split-Path $backup) | Out-Null
    $plain = [Text.Encoding]::UTF8.GetBytes($recordJson)
    try {
        $cipher = [Security.Cryptography.ProtectedData]::Protect($plain, $entropy, 'CurrentUser')
        $stream = [IO.File]::Open($backup, 'CreateNew', 'Write')
        try { $stream.Write($cipher, 0, $cipher.Length) } finally { $stream.Dispose() }
    } finally { [Array]::Clear($plain, 0, $plain.Length) }
}

$digest = (Invoke-ProtectedInput $Python @('-c',
    'import sys,json; sys.path.insert(0,"scripts"); from runtime_recovery import validate,digest; r=json.load(sys.stdin); validate(r); print(digest(r))') $recordJson).Trim()
if ($digest -notmatch '^[a-f0-9]{64}$') { throw 'Runtime recovery validation failed.' }
$existingDigest = @($variables | Where-Object name -eq 'TARGET_RUNTIME_RECOVERY_SHA256')
if ($existingDigest.Count -gt 0 -and $existingDigest[0].value -ne $digest) {
    throw 'Existing runtime recovery fingerprint differs; refusing replacement.'
}
if ($existing.name -notcontains 'TARGET_RUNTIME_RECOVERY_JSON') {
    Invoke-ProtectedInput $gh @('secret', 'set', 'TARGET_RUNTIME_RECOVERY_JSON', '--repo', $repo) $recordJson | Out-Null
}
if ($existingDigest.Count -eq 0) {
    Invoke-ProtectedInput $gh @('variable', 'set', 'TARGET_RUNTIME_RECOVERY_SHA256', '--repo', $repo) $digest | Out-Null
}
$actual = @(& $gh secret list --repo $repo --json name | ConvertFrom-Json)
if ($LASTEXITCODE -ne 0 -or $actual.name -notcontains 'TARGET_RUNTIME_RECOVERY_JSON') {
    throw 'Runtime recovery secret metadata verification failed.'
}
Write-Output 'Runtime recovery input stored in GitHub; local CurrentUser-DPAPI record preserved first.'
Write-Output 'Lab-only CA, HMI IP certificate and edge client certificate expire after 365 days; explicit renewal is required.'
Write-Output 'Operator credentials use the approved single operator account; plaintext was not logged.'
Write-Output 'No Key Vault values were published. Actual GitHub recovery still requires the controlled restore workflow.'
