<#
  sign-cyberops365.ps1 — the ONLY sanctioned signing path on VM122 (T-104277, architect #448079).
  GATE AT THE ACTION: refuses to sign (exit non-zero, NOTHING signed) unless the file is
  CyberOps365-branded AND its sha256 is an approved build output in the manifest. Never hand-type signtool.

  Usage (inner exe and Inno outer both):
    .\sign-cyberops365.ps1 -File <path> -Manifest <manifest.sha256> [-ExpectIconSha <hex>]
#>
param(
  [Parameter(Mandatory=$true)][string]$File,
  [Parameter(Mandatory=$true)][string]$Manifest,
  [string]$ExpectIconSha = "",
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

# 3) optional embedded-icon check (Frank's PRIMARY criterion). Icon sha is produced by build/brand_gate.py --print-icon-sha
if ($ExpectIconSha -ne "") {
  Write-Host "NOTE: run build/brand_gate.py --expect-icon-sha on the pre-sign exe for the icon check (cross-platform PE icon parse)."
}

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
