# Phase 5 REAL systemd run: a Debian host with systemd as PID 1 (distribution python3 + python3-cryptography, no pip), the agent installed by install.sh, enrolled, started with
# `systemctl enable --now` under the hardened unit, and put through the same real scenario as run_e2e.ps1 (control plane in another container, HTTPS/mTLS).
# This is a systemd-in-a-container host (privileged, test harness only): it proves the unit and installer on a systemd service manager, NOT on a physical/virtual machine.
$ErrorActionPreference = "Continue"
$repo = (Resolve-Path "$PSScriptRoot\..\..\..").Path
$out = Join-Path $env:TEMP "p5sd_out"
Remove-Item $out -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $out | Out-Null
$net = "p5-net"; $cp = "p5-cp"; $sd = "p5-sd"
function Cleanup { docker rm -f $cp $sd 2>$null | Out-Null; docker network rm $net 2>$null | Out-Null }
Cleanup
$fail = 0
function Step($msg) { Write-Host "== $msg" -ForegroundColor Cyan }

Step "build the systemd host image"
docker build -q -t p5-systemd-host "$PSScriptRoot\systemd" | Out-Null
docker network create $net | Out-Null

Step "start the control plane"
docker run -d --name $cp --network $net -v "${repo}:/w" -v "${out}:/out" -w /w -e E2E_OUT=/out -e E2E_ROTATE=1 -e E2E_RESTART=1 -e PYTHONPATH=/w:/w/agent --entrypoint python bughuinter-api:latest /w/tests/agentfleet/e2e/e2e_server.py | Out-Null
$ok = $false; for ($i = 0; $i -lt 90; $i++) { if (Test-Path "$out\ready") { $ok = $true; break }; Start-Sleep 2 }
if (-not $ok) { Write-Host "control plane did not become ready"; docker logs $cp | Select-Object -Last 30; Cleanup; exit 2 }

Step "start the systemd host (privileged test harness) and wait for systemd"
docker run -d --name $sd --privileged --cgroupns=host --network $net -v /sys/fs/cgroup:/sys/fs/cgroup:rw -v "${repo}\agent:/agent:ro" -v "${out}:/out:ro" -v "${PSScriptRoot}:/e2e:ro" p5-systemd-host | Out-Null
$up = $false; for ($i = 0; $i -lt 30; $i++) { $s = (docker exec $sd systemctl is-system-running 2>$null); if ($s -match "running|degraded") { $up = $true; break }; Start-Sleep 2 }
Write-Host "systemd state: $s"
if (-not $up) { Write-Host "systemd did not start in this container: BLOCKED"; Cleanup; exit 3 }

Step "install with install.sh, enroll, systemctl enable --now"
docker exec $sd sh /e2e/systemd_inside.sh install | Out-Host
if ($LASTEXITCODE -ne 0) { Write-Host "install/enroll FAILED"; $fail++ }

Step "wait for the scenario (up to 14 minutes)"
$done = $false; $rotated = $false
for ($i = 0; $i -lt 420; $i++) {
  if (Test-Path "$out\result.json") { $done = $true; break }
  if (-not $rotated -and (Test-Path "$out\rotate_token.txt")) {
    $rt = (Get-Content "$out\rotate_token.txt" -Raw).Trim(); $rotated = $true
    Write-Host "== rotating the certificate of the service-managed agent"
    docker exec $sd sh /e2e/systemd_inside.sh rotate $rt | Out-Host
  }
  foreach ($n in 1, 2) {
    if ((Test-Path "$out\restart_request_$n") -and -not (Test-Path "$out\restarted_$n")) {
      Write-Host "== systemctl restart (restart $n): a staged release or rollback takes effect now"
      docker exec $sd systemctl restart anaveshak-agent | Out-Host
      New-Item -ItemType File -Path "$out\restarted_$n" -Force | Out-Null
    }
  }
  Start-Sleep 2
}
Start-Sleep 3
if (-not $done) { Write-Host "scenario did not finish"; docker logs $cp | Select-Object -Last 40; $fail++ }

Step "inspect the running service (state, user, capabilities, exposure score, journal)"
docker exec $sd sh /e2e/systemd_inside.sh inspect | Out-Host

if (Test-Path "$out\result.json") {
  $r = Get-Content "$out\result.json" -Raw | ConvertFrom-Json
  Step "scenario checks"
  foreach ($c in $r.checks) { $m = if ($c.ok) { "PASS" } else { "FAIL" }; Write-Host ("{0} {1} {2}" -f $m, $c.name, $(if (-not $c.ok) { "[" + $c.detail + "]" } else { "" })) }
  if (-not $r.passed) { $fail++ }
  Copy-Item "$out\result.json" "$repo\docs\phase5\e2e_systemd_result.json" -ErrorAction SilentlyContinue
}

Step "stop the service cleanly and uninstall"
docker exec $sd sh /e2e/systemd_inside.sh finish | Out-Host
Cleanup
if ($fail -eq 0) { Write-Host "SYSTEMD E2E RESULT: PASS" -ForegroundColor Green; exit 0 } else { Write-Host "SYSTEMD E2E RESULT: FAIL ($fail problem(s))" -ForegroundColor Red; exit 1 }
