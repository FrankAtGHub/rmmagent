<#
  sign-cyberops365.ps1 — the ONLY sanctioned signing path on VM122 (T-104277, architect #448079).
  GATE AT THE ACTION: refuses to sign (exit non-zero, NOTHING signed) unless the file is
  CyberOps365-branded AND its sha256 is an approved build output in the manifest. Never hand-type signtool.

  Normal use: double-click SIGN.cmd in this folder (no args). It defaults -File / -Manifest to the
  files sitting next to this script, so there is nothing to type or locate.
  Dry-run / override: .\sign-cyberops365.ps1 -File <path> -Manifest <manifest.sha256>
#>
param(
  [string]$File     = (Join-Path $PSScriptRoot "tacticalagent-v2.12.0-windows-amd64.exe"),
  [string]$Manifest = (Join-Path $PSScriptRoot "manifest.sha256"),
  # VM122 Azure Trusted Signing (RTGPublicTrust) — ServerTech confirms these paths on the box
  [string]$Dlib     = "C:\TrustedSigning\Azure.CodeSigning.Dlib.dll",
  [string]$Metadata = "C:\TrustedSigning\metadata.json",
  [string]$Timestamp = "http://timestamp.acs.microsoft.com"
)
$ErrorActionPreference = "Stop"
$COMPANY = "Re-Mark Technologies Group"
$BRAND   = "CyberOps365"

if (-not (Test-Path $File))     { Write-Host "SIGN GATE: REFUSED - file not found: $File"; exit 2 }
if (-not (Test-Path $Manifest)) { Write-Host "SIGN GATE: REFUSED - manifest not found: $Manifest"; exit 2 }

$fails = @()

# 1) version-info brand check (PE resources, baked before signing)
$vi = (Get-Item $File).VersionInfo
if ($vi.CompanyName     -notlike "*$COMPANY*") { $fails += "CompanyName='$($vi.CompanyName)' lacks '$COMPANY'" }
if ($vi.ProductName     -notlike "*$BRAND*")   { $fails += "ProductName='$($vi.ProductName)' lacks '$BRAND'" }
if ($vi.FileDescription -notlike "*$BRAND*")   { $fails += "FileDescription='$($vi.FileDescription)' lacks '$BRAND'" }

# 2) manifest sha256 check (only files we built may be signed)
$sha = (Get-FileHash -Algorithm SHA256 $File).Hash.ToLower()
$approved = Get-Content $Manifest | Where-Object { $_ -and -not $_.TrimStart().StartsWith('#') } |
            ForEach-Object { (($_ -split '\s+') | Where-Object { $_ })[0].ToLower() }
if ($approved -notcontains $sha) { $fails += "sha256 $sha not in manifest $Manifest" }

# 3) icon identity: guaranteed here by the manifest sha-pin (only the exact gated build can be signed),
#    so no separate icon check at sign. The mandatory icon check lives in build/brand_gate.py for PLACEMENT,
#    where the signed sha differs (RFC3161 timestamp) and byte-pinning is impossible.

if ($fails.Count -gt 0) {
  Write-Host "SIGN GATE: REFUSED - nothing signed  $File"
  $fails | ForEach-Object { Write-Host "  FAIL: $_" }
  exit 1
}
Write-Host "SIGN GATE: PASS  $File"
Write-Host "  CompanyName=$($vi.CompanyName)  ProductName=$($vi.ProductName)  sha256=$sha"

# 4) sign via Azure Trusted Signing (identity-based, no PFX)
& signtool.exe sign /v /fd SHA256 /tr $Timestamp /td SHA256 /dlib $Dlib /dmdf $Metadata $File
if ($LASTEXITCODE -ne 0) { Write-Host "signtool failed ($LASTEXITCODE)"; exit 3 }

# 5) verify signature + publisher landed
& signtool.exe verify /pa /v $File
if ($LASTEXITCODE -ne 0) { Write-Host "post-sign verify failed"; exit 4 }
Write-Host "SIGNED OK: $File"
