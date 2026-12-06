# Phase 5 REAL Windows run: the agent runs NATIVELY on this Windows host (Python + cryptography, no container, no WSL) and talks mTLS to the control plane running in a Docker container
# through published ports. This is the only evidence for "Windows agent works"; it covers a user-mode process, NOT a Windows service, DPAPI/TPM key storage or an MSI.
# Usage: powershell -ExecutionPolicy Bypass -File tests\agentfleet\e2e\run_e2e_windows.ps1
$ErrorActionPreference = "Continue"
$repo = (Resolve-Path "$PSScriptRoot\..\..\..").Path
$out = Join-Path $env:TEMP "p5e2e_win_out"
Remove-Item $out -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $out | Out-Null
$cp = "p5w-cp"
function Cleanup { docker rm -f $cp 2>$null | Out-Null }
Cleanup
$fail = 0
function Step($msg) { Write-Host "== $msg" -ForegroundColor Cyan }

Step "host facts"
$ver = [System.Environment]::OSVersion.VersionString; $py = (python --version) 2>&1
Write-Host "OS: $ver | $py | cryptography: $(python -c 'import cryptography;print(cryptography.__version__)')"

Step "preflight: can this host load the agent's native crypto extension?"
$null = python -c "import cryptography.hazmat.bindings._rust" 2>&1
if ($LASTEXITCODE -ne 0) {
  Write-Host "WINDOWS E2E RESULT: BLOCKED - this host's Application Control policy (or a missing wheel) prevents loading cryptography's native extension, which the agent requires. The Windows agent was NOT run. Run this script on an unrestricted Windows host to obtain evidence." -ForegroundColor Yellow
  exit 3
}

Step "start the control plane in a container (published on 127.0.0.1:28443 optional-mTLS enrollment, :28444 required-mTLS)"
docker run -d --name $cp -p 127.0.0.1:28443:8443 -p 127.0.0.1:28444:8444 -v "${repo}:/w" -v "${out}:/out" -w /w -e E2E_OUT=/out -e E2E_AGENT_PLATFORM=windows -e E2E_ROTATE=1 -e E2E_RESTART=1 -e PYTHONPATH=/w:/w/agent --entrypoint python bughuinter-api:latest /w/tests/agentfleet/e2e/e2e_server.py | Out-Null
$ok = $false
for ($i = 0; $i -lt 90; $i++) { if (Test-Path "$out\ready") { $ok = $true; break }; Start-Sleep 2 }
if (-not $ok) { Write-Host "control plane did not become ready"; docker logs $cp | Select-Object -Last 30; Cleanup; exit 2 }

$state = "$out/winagent/state"; New-Item -ItemType Directory -Force -Path $state | Out-Null
$ca = ($out -replace '\\', '/') + "/server_ca.pem"
$cfgDir = "$out\winagent"
$enroll = '{"control_plane_url": "https://localhost:28443", "state_dir": "' + $state + '", "server_ca_file": "' + $ca + '", "heartbeat_seconds": 15, "sync_seconds": 15}'
$releaseKey = [IO.File]::ReadAllText("$out\release_key.pem") | ConvertTo-Json
$run    = '{"control_plane_url": "https://localhost:28444", "state_dir": "' + $state + '", "server_ca_file": "' + $ca + '", "heartbeat_seconds": 15, "sync_seconds": 15, "release_keys": [' + $releaseKey + ']}'
[IO.File]::WriteAllText("$cfgDir\enroll.json", $enroll); [IO.File]::WriteAllText("$cfgDir\run.json", $run)
$token = (Get-Content "$out\token.txt" -Raw).Trim()
$env:PYTHONPATH = "$repo\agent"

Step "enroll the native Windows agent"
python -m anaveshak_agent --config "$cfgDir\enroll.json" enroll --token $token
if ($LASTEXITCODE -ne 0) { Write-Host "enroll FAILED"; $fail++ }

Step "run the native Windows agent against the mTLS-required listener"
$p = Start-Process -FilePath python -ArgumentList @("-m", "anaveshak_agent", "--config", "$cfgDir\run.json", "run") -PassThru -WindowStyle Hidden -RedirectStandardOutput "$cfgDir\agent.out.txt" -RedirectStandardError "$cfgDir\agent.err.txt"
Start-Sleep 3
Write-Host "agent pid=$($p.Id) running=$(-not $p.HasExited) user=$env:USERNAME elevated=$(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"

Step "wait for the scenario (up to 12 minutes)"
$done = $false; $rotated = $false
for ($i = 0; $i -lt 360; $i++) {
  if (Test-Path "$out\result.json") { $done = $true; break }
  if (-not $rotated -and (Test-Path "$out\rotate_token.txt")) {
    $rt = (Get-Content "$out\rotate_token.txt" -Raw).Trim(); $rotated = $true
    Write-Host "== rotating the certificate of the live agent (new key generated on this host)"
    python -m anaveshak_agent --config "$cfgDir\enroll.json" rotate --token $rt
  }
  foreach ($n in 1, 2) {
    if ((Test-Path "$out\restart_request_$n") -and -not (Test-Path "$out\restarted_$n")) {
      Write-Host "== restarting the native agent (restart $n): a staged release or rollback takes effect now"
      if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force; $p.WaitForExit() }
      $p = Start-Process -FilePath python -ArgumentList @("-m", "anaveshak_agent", "--config", "$cfgDir\run.json", "run") -PassThru -WindowStyle Hidden -RedirectStandardOutput "$cfgDir\agent.out$n.txt" -RedirectStandardError "$cfgDir\agent.err$n.txt"
      New-Item -ItemType File -Path "$out\restarted_$n" -Force | Out-Null
    }
  }
  Start-Sleep 2
}
Start-Sleep 3
if (-not $done) { Write-Host "scenario did not finish"; docker logs $cp | Select-Object -Last 40; $fail++ }
$procMem = if (-not $p.HasExited) { (Get-Process -Id $p.Id -ErrorAction SilentlyContinue | Select-Object @{n="WorkingSetMB";e={[math]::Round($_.WorkingSet64/1MB,1)}}, @{n="CPUSeconds";e={[math]::Round($_.CPU,2)}}) } else { $null }
if ($procMem) { Write-Host ("agent process: WorkingSet {0} MB, CPU {1} s" -f $procMem.WorkingSetMB, $procMem.CPUSeconds); $procMem | ConvertTo-Json | Out-File "$repo\docs\phase5\e2e_windows_agent_stats.json" -Encoding utf8 }
if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }

Step "agent audit log (native Windows)"
Get-Content "$state/audit.log" -Tail 14 -ErrorAction SilentlyContinue | Out-Host
Write-Host "-- stderr"; Get-Content "$cfgDir\agent.err.txt" -Tail 8 -ErrorAction SilentlyContinue | Out-Host

if (Test-Path "$out\result.json") {
  $r = Get-Content "$out\result.json" -Raw | ConvertFrom-Json
  Step "scenario checks"
  foreach ($c in $r.checks) { $m = if ($c.ok) { "PASS" } else { "FAIL" }; Write-Host ("{0} {1} {2}" -f $m, $c.name, $(if (-not $c.ok) { "[" + $c.detail + "]" } else { "" })) }
  if (-not $r.passed) { $fail++ }
  Copy-Item "$out\result.json" "$repo\docs\phase5\e2e_windows_result.json" -ErrorAction SilentlyContinue
}
Cleanup
if ($fail -eq 0) { Write-Host "WINDOWS E2E RESULT: PASS" -ForegroundColor Green; exit 0 } else { Write-Host "WINDOWS E2E RESULT: FAIL ($fail problem(s))" -ForegroundColor Red; exit 1 }
