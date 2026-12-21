# Run in a disposable Windows VM. This checks the actual ZIP without provisioning USB.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$Sha256,
    [ValidatePattern('^[a-fA-F0-9]{64}$')][string]$SignerCertificateSha256,
    [switch]$TestDownload
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $Archive).Hash -ne $Sha256) {
    throw 'Untrusted Windows ZIP. Check the signed release hashes.'
}
$root = Join-Path ([IO.Path]::GetTempPath()) ("Velru test " + [guid]::NewGuid())
$original = $env:PATH
try {
    Expand-Archive -LiteralPath $Archive -DestinationPath $root
    $exe = Join-Path $root 'velru-flasher.exe'
    if ($SignerCertificateSha256) {
        $sig = Get-AuthenticodeSignature -LiteralPath $exe
        if ($sig.Status -ne 'Valid' -or !$sig.TimeStamperCertificate) { throw 'Missing valid timestamped Authenticode signature' }
        $hash = [Security.Cryptography.SHA256]::Create().ComputeHash($sig.SignerCertificate.RawData)
        if ([BitConverter]::ToString($hash).Replace('-', '') -ne $SignerCertificateSha256) { throw 'Unexpected signer' }
    }
    $env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
    & $exe check-trust
    if ($LASTEXITCODE -ne 0) { throw 'Failed checking embedded release trust' }
    $image = Join-Path $root 'sample.iso'
    [IO.File]::WriteAllText($image, 'local verification fixture')
    $digest = (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash
    & $exe verify-iso $image --sha256 $digest
    if ($LASTEXITCODE -ne 0) { throw 'Local digest check failed' }
    [IO.File]::AppendAllText($image, 'changed')
    & $exe verify-iso $image --sha256 $digest
    if ($LASTEXITCODE -ne 1) { throw 'Modified ISO did not fail safely' }
    if ($TestDownload) {
        & $exe download-iso
        if ($LASTEXITCODE -ne 0) { throw 'Signed launcher download failed' }
    }
    $dll = Join-Path $root 'verifier\libgcrypt-20.dll'
    $cleanDll = [IO.File]::ReadAllBytes($dll)
    [IO.File]::AppendAllText($dll, 'modified')
    & $exe check-trust
    if ($LASTEXITCODE -ne 1) { throw 'Modified verifier did not fail safely' }
    [IO.File]::WriteAllBytes($dll, $cleanDll)
    & $exe check-trust
    if ($LASTEXITCODE -ne 0) { throw "Failed to verify restored package" }
    Write-Output 'Portable Windows checks passed'
} finally {
    $env:PATH = $original
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}
