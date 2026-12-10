[CmdletBinding()]
param(
    [string]$Version = "1.8.0",
    [string]$LicenseBaseUrl = "",
    [string]$SigningKeyId = "",
    [string]$PublicKeyPemPath = "",
    [switch]$LockReleaseConfig,
    [switch]$ProductionRelease,
    [switch]$AllowUnsignedStaging,
    [string]$PfxPath = $env:CA_CODESIGN_PFX_PATH,
    [string]$PfxPassword = $env:CA_CODESIGN_PFX_PASSWORD,
    [string]$CertThumbprint = $env:CA_CODESIGN_CERT_THUMBPRINT,
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [string]$OutputBaseName = ""
)

$ErrorActionPreference = "Stop"

$hasCert = (-not [string]::IsNullOrWhiteSpace($PfxPath)) -or (-not [string]::IsNullOrWhiteSpace($CertThumbprint))

if ($ProductionRelease) {
    if ([string]::IsNullOrWhiteSpace($LicenseBaseUrl)) {
        throw "-ProductionRelease requires a real HTTPS -LicenseBaseUrl."
    }
    $trimmedUrl = $LicenseBaseUrl.Trim().TrimEnd('/')
    if ($trimmedUrl -notmatch '^https://' -or $trimmedUrl -match 'commaanswer\.example|localhost|127\.0\.0\.1|CHANGE_ME') {
        throw "Refusing -ProductionRelease with non-HTTPS or placeholder LicenseBaseUrl: $LicenseBaseUrl"
    }
    if ([string]::IsNullOrWhiteSpace($SigningKeyId)) {
        throw "-ProductionRelease requires -SigningKeyId (e.g., ca-lease-v1)."
    }
    if ([string]::IsNullOrWhiteSpace($PublicKeyPemPath) -or -not (Test-Path -LiteralPath $PublicKeyPemPath)) {
        throw "-ProductionRelease requires an existing -PublicKeyPemPath file."
    }
    $LockReleaseConfig = $true
    if (-not $hasCert -and -not $AllowUnsignedStaging) {
        throw "-ProductionRelease requires an Authenticode certificate (-PfxPath or -CertThumbprint), or pass -AllowUnsignedStaging for unsigned pre-signing prep."
    }
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$srcDir = Join-Path $repoRoot "src"
$releaseDir = Join-Path $repoRoot "dist\release"
$installerOutDir = Join-Path $repoRoot "dist\installer"
$issPath = Join-Path $PSScriptRoot "CommaAnswer.iss"
$signScript = Join-Path $PSScriptRoot "sign_release.ps1"
$cscPath = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"

if (-not (Test-Path -LiteralPath $cscPath)) {
    throw "Required .NET Framework 4.8 C# compiler not found: $cscPath"
}

function Find-Iscc {
    $candidates = @(
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "${env:ProgramFiles}\Inno Setup 6\ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    )
    foreach ($p in $candidates) {
        if (Test-Path -LiteralPath $p) { return $p }
    }
    $cmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    throw "Inno Setup 6 compiler (ISCC.exe) not found. Install JRSoftware.InnoSetup."
}

$isccPath = Find-Iscc

# Clean release staging directory so stale/debug/dev files cannot leak into the installer
if (Test-Path -LiteralPath $releaseDir) {
    Remove-Item -LiteralPath $releaseDir -Recurse -Force
}
New-Item -ItemType Directory -Path $releaseDir -Force | Out-Null
New-Item -ItemType Directory -Path $installerOutDir -Force | Out-Null

$releaseExe = Join-Path $releaseDir "CommaAnswer.exe"
$iconPath = Join-Path $srcDir "CommaAnswer.ico"
if (-not (Test-Path -LiteralPath $iconPath)) {
    throw "Missing application icon: $iconPath"
}

$tempGenDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ca_rel_gen_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tempGenDir -Force | Out-Null

try {
    Push-Location $srcDir
    try {
        $csFiles = Get-ChildItem -Path $srcDir -Filter "*.cs" | Sort-Object Name | ForEach-Object { $_.Name }
        $cscArgs = @(
            "/nologo",
            "/target:winexe",
            "/platform:anycpu",
            "/optimize+",
            "/debug-",
            "/win32manifest:app.manifest",
            "/win32icon:CommaAnswer.ico",
            "/out:..\dist\release\CommaAnswer.exe",
            "/reference:System.dll",
            "/reference:System.Core.dll",
            "/reference:System.Drawing.dll",
            "/reference:System.Net.Http.dll",
            "/reference:System.Security.dll",
            "/reference:System.Web.Extensions.dll",
            "/reference:System.Windows.Forms.dll"
        )

        if (-not [string]::IsNullOrWhiteSpace($LicenseBaseUrl) -or -not [string]::IsNullOrWhiteSpace($PublicKeyPemPath) -or $LockReleaseConfig) {
            $effUrl = if ([string]::IsNullOrWhiteSpace($LicenseBaseUrl)) { "https://licensing.commaanswer.example" } else { $LicenseBaseUrl.Trim().TrimEnd('/') }
            $effKid = if ([string]::IsNullOrWhiteSpace($SigningKeyId)) { "ca-lease-v1" } else { $SigningKeyId.Trim() }
            if (-not [string]::IsNullOrWhiteSpace($PublicKeyPemPath)) {
                $pemRaw = (Get-Content -LiteralPath $PublicKeyPemPath -Raw).Trim()
                if ($pemRaw -match "PRIVATE KEY") {
                    throw "Refusing to embed a PRIVATE KEY into desktop Release binary."
                }
                if ($pemRaw -notmatch "-----BEGIN PUBLIC KEY-----" -or $pemRaw -notmatch "-----END PUBLIC KEY-----") {
                    throw "PublicKeyPemPath must contain a PEM SubjectPublicKeyInfo public key."
                }
                if ($pemRaw -match "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") {
                    throw "Refusing placeholder zero ES256 public key in release configuration."
                }
                $b64 = ($pemRaw -replace "-----BEGIN PUBLIC KEY-----", "" -replace "-----END PUBLIC KEY-----", "" -replace "\s+", "")
                $der = [Convert]::FromBase64String($b64)
                if ($der.Length -ne 91 -or $der[26] -ne 0x04) {
                    throw "PublicKeyPemPath does not decode to an uncompressed 91-byte ECDSA P-256 SPKI key."
                }
                $eccBlob = New-Object byte[] 72
                [Buffer]::BlockCopy([byte[]](0x45, 0x43, 0x53, 0x31, 0x20, 0x00, 0x00, 0x00), 0, $eccBlob, 0, 8)
                [Buffer]::BlockCopy($der, 27, $eccBlob, 8, 64)
                $testCng = [System.Security.Cryptography.CngKey]::Import($eccBlob, [System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
                $testCng.Dispose()
            }
            else {
                $pemRaw = "-----BEGIN PUBLIC KEY-----`nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=`n-----END PUBLIC KEY-----"
            }
            $pemEscaped = $pemRaw.Replace("`r`n", "`n").Replace("\", "\\").Replace('"', '\"').Replace("`n", "\n")
            $urlEscaped = $effUrl.Replace("\", "\\").Replace('"', '\"')
            $kidEscaped = $effKid.Replace("\", "\\").Replace('"', '\"')
            $allowEnv = if ($LockReleaseConfig) { "false" } else { "true" }

            $genCs = Join-Path $tempGenDir "ReleaseConfigOverride.cs"
            $genContent = @"
namespace CommaAnswer
{
    internal static class ReleaseConfigOverride
    {
        public const bool AllowEnvOverride = $allowEnv;
        public const string BaseUrl = "$urlEscaped";
        public const string KeyId = "$kidEscaped";
        public const string PublicKeyPem = "$pemEscaped";
    }
}
"@
            Set-Content -LiteralPath $genCs -Value $genContent -Encoding UTF8
            $cscArgs += "/define:RELEASE_CONFIG_OVERRIDE"
            $cscArgs += $genCs
        }

        $cscArgs += $csFiles
        & $cscPath @cscArgs
        if ($LASTEXITCODE -ne 0) {
            throw "Release compilation failed with exit code $LASTEXITCODE"
        }
    }
    finally {
        Pop-Location
    }
}
finally {
    if (Test-Path -LiteralPath $tempGenDir) {
        Remove-Item -LiteralPath $tempGenDir -Recurse -Force
    }
}

# Security audit of staged release folder
$stagedFiles = Get-ChildItem -Path $releaseDir -Recurse -Force
if ($stagedFiles.Count -ne 1 -or $stagedFiles[0].Name -ne "CommaAnswer.exe") {
    throw "Release folder hygiene check failed: expected only CommaAnswer.exe"
}
$forbiddenPatterns = @("*.pdb", "*.env*", "*.key", "*.pfx", "*.bak", "*.log", "*.dpapi", "*.cs")
foreach ($pat in $forbiddenPatterns) {
    $hits = Get-ChildItem -Path $releaseDir -Recurse -Force -Filter $pat
    if ($hits) {
        throw "Forbidden file matched in release directory: $($hits[0].FullName)"
    }
}

if ($hasCert) {
    Write-Output "Signing CommaAnswer.exe with supplied certificate..."
    & $signScript -File $releaseExe -PfxPath $PfxPath -PfxPassword $PfxPassword -CertThumbprint $CertThumbprint -TimestampUrl $TimestampUrl
    if ($LASTEXITCODE -ne 0) { throw "Failed to sign CommaAnswer.exe" }
}
else {
    Write-Output "No code-signing certificate supplied; leaving CommaAnswer.exe unsigned."
}

$baseName = if ([string]::IsNullOrWhiteSpace($OutputBaseName)) { "CommaAnswerSetup-$Version" } else { $OutputBaseName }
$installerExe = Join-Path $installerOutDir "$baseName.exe"

$isccArgs = @(
    "/Q",
    "/DAppVersion=$Version",
    "/DReleaseDir=$releaseDir",
    "/DOutputDir=$installerOutDir",
    "/DOutputBaseName=$baseName"
)

$restorePfxEnv = $false
$prevPfxEnv = $env:CA_CODESIGN_PFX_PASSWORD
if ($hasCert) {
    if (-not [string]::IsNullOrWhiteSpace($PfxPassword) -and [string]::IsNullOrWhiteSpace($env:CA_CODESIGN_PFX_PASSWORD)) {
        $env:CA_CODESIGN_PFX_PASSWORD = $PfxPassword
        $restorePfxEnv = $true
    }
    if (-not [string]::IsNullOrWhiteSpace($PfxPath)) {
        $signCmd = "powershell -NoProfile -ExecutionPolicy Bypass -File `"$signScript`" -File `$q`$f`$q -PfxPath `"$PfxPath`" -TimestampUrl `"$TimestampUrl`""
    }
    else {
        $signCmd = "powershell -NoProfile -ExecutionPolicy Bypass -File `"$signScript`" -File `$q`$f`$q -CertThumbprint `"$CertThumbprint`" -TimestampUrl `"$TimestampUrl`""
    }
    $isccArgs += "/DEnableSignTool=1"
    $isccArgs += "/Sca_sign=$signCmd"
}

$isccArgs += $issPath
try {
    & $isccPath @isccArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Inno Setup compilation failed with exit code $LASTEXITCODE"
    }
}
finally {
    if ($restorePfxEnv) {
        $env:CA_CODESIGN_PFX_PASSWORD = $prevPfxEnv
    }
}

$exeHash = (Get-FileHash -LiteralPath $releaseExe -Algorithm SHA256).Hash
$instHash = (Get-FileHash -LiteralPath $installerExe -Algorithm SHA256).Hash
$exeSig = Get-AuthenticodeSignature -LiteralPath $releaseExe
$instSig = Get-AuthenticodeSignature -LiteralPath $installerExe

$buildMode = if ($ProductionRelease) { "PRODUCTION_LOCKED" } else { "STAGING_OR_PREP_ONLY (not for production distribution without -ProductionRelease and code signing)" }
Write-Output "=== Release Build Complete ==="
Write-Output ("Classification: {0}" -f $buildMode)
Write-Output ("App EXE      : {0} ({1} bytes, SHA256={2}, Signature={3})" -f $releaseExe, (Get-Item $releaseExe).Length, $exeHash, $exeSig.Status)
Write-Output ("Installer EXE: {0} ({1} bytes, SHA256={2}, Signature={3})" -f $installerExe, (Get-Item $installerExe).Length, $instHash, $instSig.Status)
