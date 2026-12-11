<#
  sign-cyberops365.ps1 — the ONLY sanctioned signing path on VM122 (T-104277, architect #448079/#448198).
  GATE AT THE ACTION: refuses to sign (exit non-zero, NOTHING signed) unless the file is
  CyberOps365-branded AND its sha256 is an approved build output in the manifest. Never hand-type signtool.
  SELF-ELEVATES: if not Administrator, it relaunches itself elevated (UAC), so you never need an admin terminal.

  Normal use: double-click SIGN.cmd in this folder (no args) — defaults to the files next to this script.
  Dry-run / override: .\sign-cyberops365.ps1 -File <path> -Manifest <manifest.sha256>
#>
param(
  [string]$File     = (Join-Path $PSScriptRoot "tacticalagent-v2.12.0-windows-amd64.exe"),
  [string]$Manifest = (Join-Path $PSScriptRoot "manifest.sha256"),
  [string]$Dlib     = "C:\TrustedSigning\Azure.CodeSigning.Dlib.dll",
  [string]$Metadata = "C:\TrustedSigning\metadata.json",
  [string]$Timestamp = "http://timestamp.acs.microsoft.com"
)
$ErrorActionPreference = "Stop"

# --- self-elevate (architect #448198): signing on VM122 needs Administrator ---
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Host "Administrator is required for signing - elevating now (accept the UAC prompt)..."
  try {
    Start-Process -FilePath "powershell.exe" -Verb RunAs -ArgumentList @(
      "-NoProfile","-ExecutionPolicy","Bypass","-File","`"$PSCommandPath`"",
      "-File","`"$File`"","-Manifest","`"$Manifest`"",
      "-Dlib","`"$Dlib`"","-Metadata","`"$Metadata`"","-Timestamp","`"$Timestamp`""
    )
  } catch {
    Write-Host "Elevation was cancelled or failed: $($_.Exception.Message)"
    Read-Host "Press Enter to close"
  }
  exit
}

$COMPANY = "Re-Mark Technologies Group"
$BRAND   = "CyberOps365"

function Invoke-SignGate {
  if (-not (Test-Path $File))     { Write-Host "SIGN GATE: REFUSED - file not found: $File"; return 2 }
  if (-not (Test-Path $Manifest)) { Write-Host "SIGN GATE: REFUSED - manifest not found: $Manifest"; return 2 }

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

  if ($fails.Count -gt 0) {
    Write-Host "SIGN GATE: REFUSED - nothing signed  $File"
    $fails | ForEach-Object { Write-Host "  FAIL: $_" }
    return 1
  }
  Write-Host "SIGN GATE: PASS  $File"
  Write-Host "  CompanyName=$($vi.CompanyName)  ProductName=$($vi.ProductName)  sha256=$sha"

  # 3) icon identity is guaranteed here by the manifest sha-pin (only the exact gated build can be signed).
  #    The mandatory icon check lives in build/brand_gate.py for PLACEMENT (signed sha differs via timestamp).

  # 4) sign via Azure Trusted Signing (identity-based, no PFX)
  & signtool.exe sign /v /fd SHA256 /tr $Timestamp /td SHA256 /dlib $Dlib /dmdf $Metadata $File
  if ($LASTEXITCODE -ne 0) { Write-Host "signtool failed ($LASTEXITCODE)"; return 3 }

  # 5) verify signature + publisher landed
  & signtool.exe verify /pa /v $File
  if ($LASTEXITCODE -ne 0) { Write-Host "post-sign verify failed"; return 4 }

  Write-Host "SIGNED OK: $File"
  Write-Host ("  signed sha256 = " + (Get-FileHash -Algorithm SHA256 $File).Hash.ToLower())
  return 0
}

$code = 9
try   { $code = Invoke-SignGate }
catch { Write-Host "ERROR: $($_.Exception.Message)"; $code = 9 }
finally {
  Write-Host ""
  if ($code -eq 0) { Write-Host "RESULT: SIGNED OK - tell the deployer the signed file is ready." }
  else             { Write-Host "RESULT: NOT SIGNED (code $code) - nothing was signed." }
  Read-Host "Press Enter to close"
}
exit $code
