<#
 Windows wrapper for the independent verifier (requires Python 3 and the Android SDK build-tools for apksigner).
   .\tools\verify_apk.ps1 -Apk app-release.apk -Manifest release-manifest.json [-ExpectedCert <sha256>] [-ApkSigner <path>]
 The manifest must come from an authenticated PatronHubDevs channel, independent of the APK download.
#>
param([Parameter(Mandatory)][string]$Apk, [Parameter(Mandatory)][string]$Manifest, [string]$ExpectedCert, [string]$ManifestSha256, [string]$ApkSigner, [switch]$AllowRenamed)
$py = Get-Command python -ErrorAction SilentlyContinue; if (-not $py) { $py = Get-Command py -ErrorAction SilentlyContinue }
if (-not $py) { Write-Host 'Python 3 is required (python.org).'; exit 2 }
$args2 = @("$PSScriptRoot\verify_apk.py", '--apk', $Apk, '--manifest', $Manifest)
if ($ExpectedCert) { $args2 += @('--expected-cert', $ExpectedCert) }
if ($ManifestSha256) { $args2 += @('--manifest-sha256', $ManifestSha256) }
if ($ApkSigner) { $args2 += @('--apksigner', $ApkSigner) }
if ($AllowRenamed) { $args2 += '--allow-renamed' }
& $py.Source @args2
exit $LASTEXITCODE
