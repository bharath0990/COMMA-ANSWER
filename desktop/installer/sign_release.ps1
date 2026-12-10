[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$File,

    [string]$PfxPath = $env:CA_CODESIGN_PFX_PATH,

    [string]$PfxPassword = $env:CA_CODESIGN_PFX_PASSWORD,

    [string]$CertThumbprint = $env:CA_CODESIGN_CERT_THUMBPRINT,

    [string]$TimestampUrl = "http://timestamp.digicert.com",

    [switch]$VerifyOnly
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $File)) {
    throw "Target binary not found: $File"
}

$resolvedFile = (Resolve-Path -LiteralPath $File).Path

function Find-SignTool {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    $kitRoot = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
    if (Test-Path $kitRoot) {
        $found = Get-ChildItem -Path $kitRoot -Filter "signtool.exe" -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\' } |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($found) { return $found.FullName }
    }
    return $null
}

if (-not $VerifyOnly) {
    if ([string]::IsNullOrWhiteSpace($PfxPath) -and [string]::IsNullOrWhiteSpace($CertThumbprint)) {
        throw "No legitimate code-signing certificate supplied (-PfxPath or -CertThumbprint). Refusing to generate a self-signed or fake certificate."
    }

    $signTool = Find-SignTool
    if ($signTool) {
        $args = @("sign", "/fd", "SHA256", "/tr", $TimestampUrl, "/td", "SHA256")
        if (-not [string]::IsNullOrWhiteSpace($PfxPath)) {
            if (-not (Test-Path -LiteralPath $PfxPath)) {
                throw "PFX file not found: $PfxPath"
            }
            $args += @("/f", (Resolve-Path -LiteralPath $PfxPath).Path)
            if (-not [string]::IsNullOrWhiteSpace($PfxPassword)) {
                $args += @("/p", $PfxPassword)
            }
        }
        else {
            $args += @("/sha1", $CertThumbprint.Trim())
        }
        $args += $resolvedFile
        & $signTool @args
        if ($LASTEXITCODE -ne 0) {
            throw "signtool.exe exited with code $LASTEXITCODE"
        }
    }
    else {
        if (-not [string]::IsNullOrWhiteSpace($PfxPath)) {
            if (-not (Test-Path -LiteralPath $PfxPath)) {
                throw "PFX file not found: $PfxPath"
            }
            $secPwd = if ([string]::IsNullOrEmpty($PfxPassword)) {
                $null
            } else {
                ConvertTo-SecureString $PfxPassword -AsPlainText -Force
            }
            $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2
            if ($secPwd) {
                $cert.Import((Resolve-Path -LiteralPath $PfxPath).Path, $secPwd, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
            } else {
                $cert.Import((Resolve-Path -LiteralPath $PfxPath).Path)
            }
        }
        else {
            $cleanThumb = ($CertThumbprint -replace '\s+', '').ToUpperInvariant()
            $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
                Where-Object { $_.Thumbprint -eq $cleanThumb } |
                Select-Object -First 1
            if (-not $cert) {
                throw "Certificate thumbprint $cleanThumb not found in CurrentUser\My or LocalMachine\My."
            }
        }

        if ($cert.Issuer -eq $cert.Subject) {
            throw "Refusing to sign with an untrusted self-signed certificate. Supply a legitimate CA-issued code-signing certificate."
        }

        $res = Set-AuthenticodeSignature -FilePath $resolvedFile -Certificate $cert -HashAlgorithm SHA256 -TimestampServer $TimestampUrl
        if ($res.Status -ne "Valid") {
            throw "Authenticode signing failed for ${resolvedFile}: $($res.Status) - $($res.StatusMessage)"
        }
    }
}

$sig = Get-AuthenticodeSignature -FilePath $resolvedFile
Write-Output ("File: {0}" -f $resolvedFile)
Write-Output ("SignatureStatus: {0}" -f $sig.Status)
Write-Output ("StatusMessage: {0}" -f $sig.StatusMessage)
if ($sig.SignerCertificate) {
    Write-Output ("Subject: {0}" -f $sig.SignerCertificate.Subject)
    Write-Output ("Issuer: {0}" -f $sig.SignerCertificate.Issuer)
    Write-Output ("NotAfter: {0}" -f $sig.SignerCertificate.NotAfter.ToString("u"))
}
if ($VerifyOnly -and $sig.Status -eq "NotSigned") {
    exit 0
}
if ($sig.Status -ne "Valid") {
    throw "Signature verification did not return Valid for $resolvedFile (Status: $($sig.Status))"
}
