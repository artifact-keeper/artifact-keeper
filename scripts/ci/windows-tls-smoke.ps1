# =============================================================================
# windows-tls-smoke.ps1: Windows build start / fetch / stop per TLS mode (#6754)
# =============================================================================
# Runs a Windows artifact-keeper.exe three times, once per TLS provider mode
# (default aws-lc-rs with X25519MLKEM768 first, AK_TLS_PQ=off,
# AK_TLS_PROVIDER=ring), against the runner's PostgreSQL. Each run must:
#   start    reach /health within 180 s, and log the mode's provider line
#   signal   export ak_tls_crypto_provider_info naming the mode
#   fetch    proxy one file from a public HTTPS upstream (repo1.maven.org)
#            through a Generic Remote repository (outbound HTTPS is Schannel
#            through native-tls on Windows, in every mode)
#   stop     exit when stopped
# Usage: windows-tls-smoke.ps1 -Exe <path to artifact-keeper.exe>
# =============================================================================
param([Parameter(Mandatory = $true)][string]$Exe)
$ErrorActionPreference = 'Stop'
$failures = @()

# PostgreSQL ships on the windows-latest image as a disabled service.
$svc = Get-Service -Name 'postgresql*' | Select-Object -First 1
Set-Service -Name $svc.Name -StartupType Manual
Start-Service -Name $svc.Name
$env:PGPASSWORD = 'root'
& "$env:PGBIN\createdb.exe" -U postgres artifact_registry 2>$null

$admin = 'SmokeRunner!2026secure'
$modes = @(
  @{ Name = 'default'; Provider = '';     Pq = '';    WantP = 'aws-lc-rs'; WantPq = 'on';  WantG = 'X25519MLKEM768,X25519,secp256r1,secp384r1' },
  @{ Name = 'pq-off';  Provider = '';     Pq = 'off'; WantP = 'aws-lc-rs'; WantPq = 'off'; WantG = 'X25519,secp256r1,secp384r1' },
  @{ Name = 'ring';    Provider = 'ring'; Pq = '';    WantP = 'ring';      WantPq = 'off'; WantG = 'X25519,secp256r1,secp384r1' }
)
$base = 'http://127.0.0.1:8080'

foreach ($m in $modes) {
  Write-Host "=== mode $($m.Name) ==="
  $data = Join-Path $env:RUNNER_TEMP "ak-$($m.Name)"
  New-Item -ItemType Directory -Force -Path $data | Out-Null
  $env:DATABASE_URL = 'postgresql://postgres:root@localhost:5432/artifact_registry'
  $env:JWT_SECRET = 'windows-smoke-nonprod-ember-falcon-3b8d1f6a92c4'
  $env:ADMIN_PASSWORD = $admin
  $env:STORAGE_PATH = Join-Path $data 'storage'
  $env:BACKUP_PATH = Join-Path $data 'backups'
  $env:PLUGINS_DIR = Join-Path $data 'plugins'
  $env:HOST = '127.0.0.1'
  $env:PORT = '8080'
  $env:RATE_LIMIT_ENABLED = 'false'
  $env:AK_TLS_PROVIDER = $m.Provider
  $env:AK_TLS_PQ = $m.Pq
  $out = Join-Path $data 'stdout.log'; $err = Join-Path $data 'stderr.log'
  $proc = Start-Process -FilePath $Exe -PassThru -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError $err

  $up = $false
  for ($i = 0; $i -lt 90; $i++) {
    Start-Sleep -Seconds 2
    if ($proc.HasExited) { break }
    try { if ((Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 "$base/health").StatusCode -eq 200) { $up = $true; break } } catch {}
  }
  if (-not $up) {
    $failures += "$($m.Name): /health never answered 200"
    Get-Content $out, $err -Tail 40 -ErrorAction SilentlyContinue
    if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
    continue
  }

  $log = (Get-Content $out, $err -Raw -ErrorAction SilentlyContinue) -join "`n"
  $line = ($log -split "`n" | Where-Object { $_ -match 'crypto provider installed' } | Select-Object -Last 1)
  Write-Host "log: $line"
  if (-not ($line -match [regex]::Escape($m.WantP) -and $line -match [regex]::Escape($m.WantG))) {
    $failures += "$($m.Name): startup log does not name $($m.WantP) / $($m.WantG)"
  }

  $tok = (Invoke-RestMethod -Method Post -Uri "$base/api/v1/auth/login" -ContentType 'application/json' `
    -Body (@{ username = 'admin'; password = $admin } | ConvertTo-Json)).access_token
  $hdr = @{ Authorization = "Bearer $tok" }
  $metrics = (Invoke-WebRequest -UseBasicParsing -Headers $hdr "$base/api/v1/admin/metrics").Content
  $metric = ($metrics -split "`n" | Where-Object { $_ -match '^ak_tls_crypto_provider_info' } | Select-Object -First 1)
  Write-Host "metric: $metric"
  foreach ($kv in @("provider=`"$($m.WantP)`"", "pq=`"$($m.WantPq)`"", "kx_groups=`"$($m.WantG)`"")) {
    if (-not ($metric -and $metric.Contains($kv))) { $failures += "$($m.Name): metric lacks $kv" }
  }

  $key = "win-tls-$($m.Name)"
  try {
    Invoke-RestMethod -Method Post -Uri "$base/api/v1/repositories" -Headers $hdr -ContentType 'application/json' `
      -Body (@{ key = $key; name = $key; format = 'generic'; repo_type = 'remote'; is_public = $false; upstream_url = 'https://repo1.maven.org/maven2' } | ConvertTo-Json) | Out-Null
  } catch { Write-Host "create ${key}: $($_.Exception.Message)" }
  try {
    $r = Invoke-WebRequest -UseBasicParsing -Headers $hdr "$base/api/v1/repositories/$key/download/junit/junit/maven-metadata.xml"
    Write-Host "fetch: HTTP $($r.StatusCode), $($r.Content.Length) bytes"
    if ($r.StatusCode -ne 200 -or -not ($r.Content -match '<artifactId>junit</artifactId>')) { $failures += "$($m.Name): upstream fetch returned unexpected content" }
  } catch { $failures += "$($m.Name): upstream fetch failed: $($_.Exception.Message)" }

  Stop-Process -Id $proc.Id
  if (-not $proc.WaitForExit(30000)) { $failures += "$($m.Name): did not exit within 30 s of stop"; Stop-Process -Id $proc.Id -Force }
  Write-Host "stopped"
}

if ($failures.Count -gt 0) {
  $failures | ForEach-Object { Write-Host "::error::$_" }
  exit 1
}
Write-Host 'Windows TLS smoke: every mode started, fetched and stopped.'
