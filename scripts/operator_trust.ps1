param(
    [Parameter(Mandatory = $true)][string]$CertificateBase64,
    [Parameter(Mandatory = $true)][string]$CertificateSha256
)
$ErrorActionPreference = 'Stop'
$bytes = [Convert]::FromBase64String($CertificateBase64)
$sha = [Security.Cryptography.SHA256]::Create()
try {
    $digest = ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant()
}
finally {
    $sha.Dispose()
}
if ($digest -cne $CertificateSha256) {
    throw 'Public HMI CA fingerprint differs from the reviewed recovery certificate'
}
$certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
    $bytes, '', [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
$constraints = @($certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' })
if ($certificate.HasPrivateKey -or $constraints.Count -ne 1 -or
    -not $constraints[0].CertificateAuthority -or
    $certificate.NotBefore.ToUniversalTime() -gt [DateTime]::UtcNow -or
    $certificate.NotAfter.ToUniversalTime() -le [DateTime]::UtcNow) {
    throw 'Only the currently valid public CA certificate may be trusted'
}
$store = [Security.Cryptography.X509Certificates.X509Store]::new('Root', 'LocalMachine')
$store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
try {
    $existing = @($store.Certificates | Where-Object { $_.Thumbprint -eq $certificate.Thumbprint })
    $changed = $existing.Count -eq 0
    if ($changed) {
        $store.Add($certificate)
    }
    if (@($store.Certificates | Where-Object { $_.Thumbprint -eq $certificate.Thumbprint }).Count -ne 1) {
        throw 'Public HMI CA was not installed exactly once'
    }
}
finally {
    $store.Close()
}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$response = Invoke-WebRequest -UseBasicParsing -Uri 'https://10.50.2.4/' -TimeoutSec 20
if ($response.StatusCode -ne 200) {
    throw 'Private HMI HTTPS did not return success from the operations desktop'
}
@{
    role = 'operator'
    operation = 'trust-hmi-ca'
    publicCaSha256 = $digest
    trusted = $true
    changed = $changed
    verifiedHttps = $true
    humanSignInVerified = $false
} | ConvertTo-Json -Compress
