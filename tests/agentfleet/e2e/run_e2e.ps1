# Phase 5 real end-to-end run: control plane (HTTPS, mTLS) in one container, the agent in a hardened non-root container. Windows host + Docker Desktop.
# Usage:  powershell -ExecutionPolicy Bypass -File tests\agentfleet\e2e\run_e2e.ps1
# Requires: the platform image `bughuinter-api:latest` and `python:3.12-slim` locally (the agent image installs `cryptography` from PyPI).
$ErrorActionPreference = "Continue"
$repo = (Resolve-Path "$PSScriptRoot\..\..\..").Path
$out = Join-Path $env:TEMP "p5e2e_out"
Remove-Item $out -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $out | Out-Null
$net = "p5-net"; $cp = "p5-cp"; $agent = "p5-agent"; $vol = "p5-state"
function Cleanup { docker rm -f $cp $agent 2>$null | Out-Null; docker volume rm -f $vol 2>$null | Out-Null; docker network rm $net 2>$null | Out-Null }
Cleanup
$fail = 0
function Step($msg) { Write-Host "== $msg" -ForegroundColor Cyan }

Step "build the agent image"
docker build -q -t anaveshak-agent:e2e "$repo\agent" | Out-Host
if ($LASTEXITCODE -ne 0) { Write-Host "agent image build FAILED"; exit 2 }
docker network create $net | Out-Null

Step "start the control plane (HTTPS :8443 optional client cert, :8444 required client cert)"
docker run -d --name $cp --network $net -v "${repo}:/w" -v "${out}:/out" -w /w -e E2E_OUT=/out -e E2E_ROTATE=1 -e E2E_PARTITION=1 -e E2E_RESTART=1 -e PYTHONPATH=/w:/w/agent --entrypoint python bughuinter-api:latest /w/tests/agentfleet/e2e/e2e_server.py | Out-Null
$ok = $false
for ($i = 0; $i -lt 90; $i++) { if (Test-Path "$out\ready") { $ok = $true; break }; Start-Sleep 2 }
if (-not $ok) { Write-Host "control plane did not become ready"; docker logs $cp | Select-Object -Last 30; Cleanup; exit 2 }

New-Item -ItemType Directory -Path "$out\agent" | Out-Null
Copy-Item "$out\server_ca.pem" "$out\agent\server_ca.pem"
$enrollCfg = '{"control_plane_url": "https://p5-cp:8443", "state_dir": "/var/lib/anaveshak", "server_ca_file": "/etc/anaveshak/server_ca.pem", "heartbeat_seconds": 15, "sync_seconds": 15}'
$releaseKey = [IO.File]::ReadAllText("$out\release_key.pem") | ConvertTo-Json
$runCfg    = '{"control_plane_url": "https://p5-cp:8444", "state_dir": "/var/lib/anaveshak", "server_ca_file": "/etc/anaveshak/server_ca.pem", "heartbeat_seconds": 15, "sync_seconds": 15, "release_keys": [' + $releaseKey + ']}'
[IO.File]::WriteAllText("$out\agent\enroll.json", $enrollCfg)
[IO.File]::WriteAllText("$out\agent\run.json", $runCfg)
$token = (Get-Content "$out\token.txt" -Raw).Trim()
$harden = @("--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--tmpfs", "/tmp", "--network", $net, "-v", "${vol}:/var/lib/anaveshak", "-v", "$out\agent\server_ca.pem:/etc/anaveshak/server_ca.pem:ro")

Step "enroll the agent (enrollment listener, token from the operator)"
docker run --rm --name "p5-agent-enroll" @harden -v "$out\agent\enroll.json:/etc/anaveshak/agent.json:ro" anaveshak-agent:e2e enroll --token $token | Out-Host
if ($LASTEXITCODE -ne 0) { Write-Host "enroll FAILED"; $fail++ }

Step "run the agent against the mTLS-required listener"
docker run -d --name $agent @harden -v "$out\agent\run.json:/etc/anaveshak/agent.json:ro" anaveshak-agent:e2e run | Out-Null
Start-Sleep 5
$uid = (docker exec $agent id -u).Trim()
$ro = (docker inspect $agent --format "{{.HostConfig.ReadonlyRootfs}}").Trim()
$capdrop = (docker inspect $agent --format "{{json .HostConfig.CapDrop}}").Trim()
$nnp = (docker inspect $agent --format "{{json .HostConfig.SecurityOpt}}").Trim()
$ports = (docker inspect $agent --format "{{json .NetworkSettings.Ports}}").Trim()
Write-Host "agent uid=$uid readonlyRootfs=$ro capDrop=$capdrop securityOpt=$nnp publishedPorts=$ports"
if ($uid -eq "0" -or $ro -ne "true" -or $capdrop -notmatch "ALL") { Write-Host "agent container is NOT hardened as required" -ForegroundColor Red; $fail++ }

Step "wait for the scenario to finish on the control plane (up to 12 minutes)"
$done = $false; $rotated = $false
for ($i = 0; $i -lt 360; $i++) {
  if (Test-Path "$out\result.json") { $done = $true; break }
  if (-not $rotated -and (Test-Path "$out\rotate_token.txt")) {
    $rt = (Get-Content "$out\rotate_token.txt" -Raw).Trim(); $rotated = $true
    Write-Host "== rotating the certificate of the live agent (a NEW key is generated inside the container; enrollment listener)"
    docker run --rm --name "p5-agent-rotate" @harden -v "$out\agent\enroll.json:/etc/anaveshak/agent.json:ro" anaveshak-agent:e2e rotate --token $rt | Out-Host
  }
  foreach ($n in 1, 2) {
    if ((Test-Path "$out\restart_request_$n") -and -not (Test-Path "$out\restarted_$n")) {
      Write-Host "== restarting the agent container (restart $n): a staged release or rollback takes effect now"
      docker restart $agent | Out-Host
      New-Item -ItemType File -Path "$out\restarted_$n" -Force | Out-Null
    }
  }
  if ((Test-Path "$out\partition_request") -and -not (Test-Path "$out\partitioned")) {
    Write-Host "== cutting the agent container's network (real partition)"
    docker network disconnect $net $agent | Out-Host
    New-Item -ItemType File -Path "$out\partitioned" -Force | Out-Null
  }
  if ((Test-Path "$out\partition_heal") -and -not (Test-Path "$out\healed")) {
    Write-Host "== restoring the agent container's network"
    docker network connect $net $agent | Out-Host
    New-Item -ItemType File -Path "$out\healed" -Force | Out-Null
  }
  Start-Sleep 2
}
Start-Sleep 3
if (-not $done) { Write-Host "scenario did not finish"; docker logs $cp | Select-Object -Last 40; $fail++ }

Step "measured footprint of the agent container (docker stats, taken while it is running)"
$stats = docker stats $agent --no-stream --format "{{json .}}" 2>$null
if ($stats) { Write-Host $stats; New-Item -ItemType Directory -Force -Path "$repo\docs\phase5" | Out-Null; [IO.File]::WriteAllText("$repo\docs\phase5\e2e_agent_stats.json", $stats) }

Step "agent audit log (from inside the container) and agent logs"
docker exec $agent sh -c "tail -n 40 /var/lib/anaveshak/audit.log" 2>$null | Out-Host
Write-Host "-- container logs"; docker logs $agent 2>&1 | Select-Object -Last 10 | Out-Host

Step "what the agent process can see of the host (should be its own state only)"
docker exec $agent sh -c "ls -la /var/lib/anaveshak; id; cat /proc/self/status | grep -E '^(CapEff|CapBnd|NoNewPrivs)'" 2>$null | Out-Host

if (Test-Path "$out\result.json") {
  $r = Get-Content "$out\result.json" -Raw | ConvertFrom-Json
  Step "scenario checks"
  foreach ($c in $r.checks) { $m = if ($c.ok) { "PASS" } else { "FAIL" }; Write-Host ("{0} {1} {2}" -f $m, $c.name, $(if (-not $c.ok) { "[" + $c.detail + "]" } else { "" })) }
  if (-not $r.passed) { $fail++ }
  Copy-Item "$out\result.json" "$repo\docs\phase5\e2e_result.json" -ErrorAction SilentlyContinue
}
Cleanup
if ($fail -eq 0) { Write-Host "E2E RESULT: PASS" -ForegroundColor Green; exit 0 } else { Write-Host "E2E RESULT: FAIL ($fail problem(s))" -ForegroundColor Red; exit 1 }
