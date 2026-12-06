# Phase 5 UI against REAL data: the same real scenario as run_e2e.ps1 (agent container enrolls, applies a signed policy, runs two diagnostics, is revoked), then the Agent Fleet UI
# (next dev + Playwright, e2e/agent-fleet-live.spec.ts) is driven in a browser against the real operator routers of the SAME control plane. Needs the `ei-fe` volume (see the
# phase 5 status memory: copy frontend/ into a docker volume and `npm ci`, install chromium with PLAYWRIGHT_BROWSERS_PATH=/fe/.pw).
$ErrorActionPreference = "Continue"
$repo = (Resolve-Path "$PSScriptRoot\..\..\..").Path
$out = Join-Path $env:TEMP "p5live_out"
Remove-Item $out -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $out | Out-Null
$net = "p5-net"; $cp = "p5-cp"; $agent = "p5-agent"; $vol = "p5-state"
function Cleanup { docker rm -f $cp $agent 2>$null | Out-Null; docker volume rm -f $vol 2>$null | Out-Null; docker network rm $net 2>$null | Out-Null }
Cleanup
$fail = 0
function Step($msg) { Write-Host "== $msg" -ForegroundColor Cyan }
docker build -q -t anaveshak-agent:e2e "$repo\agent" | Out-Null
docker network create $net | Out-Null
Step "control plane with the operator API enabled and kept alive after the scenario"
docker run -d --name $cp --network $net -v "${repo}:/w" -v "${out}:/out" -w /w -e E2E_OUT=/out -e E2E_OPERATOR_API=1 -e E2E_KEEP_ALIVE=1 -e PYTHONPATH=/w:/w/agent --entrypoint python bughuinter-api:latest /w/tests/agentfleet/e2e/e2e_server.py | Out-Null
$ok = $false; for ($i = 0; $i -lt 90; $i++) { if (Test-Path "$out\ready") { $ok = $true; break }; Start-Sleep 2 }
if (-not $ok) { Write-Host "control plane did not become ready"; docker logs $cp | Select-Object -Last 30; Cleanup; exit 2 }
New-Item -ItemType Directory -Path "$out\agent" | Out-Null
Copy-Item "$out\server_ca.pem" "$out\agent\server_ca.pem"
[IO.File]::WriteAllText("$out\agent\enroll.json", '{"control_plane_url": "https://p5-cp:8443", "state_dir": "/var/lib/anaveshak", "server_ca_file": "/etc/anaveshak/server_ca.pem", "heartbeat_seconds": 15, "sync_seconds": 15}')
$releaseKey = [IO.File]::ReadAllText("$out\release_key.pem") | ConvertTo-Json
[IO.File]::WriteAllText("$out\agent\run.json", '{"control_plane_url": "https://p5-cp:8444", "state_dir": "/var/lib/anaveshak", "server_ca_file": "/etc/anaveshak/server_ca.pem", "heartbeat_seconds": 15, "sync_seconds": 15, "release_keys": [' + $releaseKey + ']}')
$token = (Get-Content "$out\token.txt" -Raw).Trim()
$harden = @("--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--tmpfs", "/tmp", "--network", $net, "-v", "${vol}:/var/lib/anaveshak", "-v", "$out\agent\server_ca.pem:/etc/anaveshak/server_ca.pem:ro")
Step "enroll and run the agent"
docker run --rm --name "p5-agent-enroll" @harden -v "$out\agent\enroll.json:/etc/anaveshak/agent.json:ro" anaveshak-agent:e2e enroll --token $token | Out-Host
docker run -d --name $agent @harden -v "$out\agent\run.json:/etc/anaveshak/agent.json:ro" anaveshak-agent:e2e run | Out-Null
Step "wait for the real scenario to finish"
$done = $false; for ($i = 0; $i -lt 360; $i++) { if (Test-Path "$out\result.json") { $done = $true; break }; Start-Sleep 2 }
if (-not $done) { Write-Host "scenario did not finish"; $fail++ } else { $r = Get-Content "$out\result.json" -Raw | ConvertFrom-Json; Write-Host "scenario passed: $($r.passed)"; if (-not $r.passed) { $fail++ } }

Step "refresh the frontend copy and run the live UI spec in a browser"
docker run --rm -v "${repo}\frontend:/src:ro" -v ei-fe:/fe node:22 sh -c "cd /src && tar cf - --exclude=node_modules --exclude=.next --exclude=test-results --exclude=playwright-report . | tar xf - -C /fe" | Out-Null
docker run --rm --ipc=host --network $net -v ei-fe:/fe -v "${repo}\tests\agentfleet\e2e:/e2e:ro" -w /fe -e PLAYWRIGHT_BROWSERS_PATH=/fe/.pw -e CI=1 -e LIVE_API=http://p5-cp:8000 node:22 sh /e2e/pw_live.sh | Out-Host
$uiExit = $LASTEXITCODE
New-Item -ItemType File -Path "$out\stop" -Force | Out-Null
Start-Sleep 3
Cleanup
if ($uiExit -ne 0) { $fail++ }
if ($fail -eq 0) { Write-Host "LIVE UI RESULT: PASS" -ForegroundColor Green; exit 0 } else { Write-Host "LIVE UI RESULT: FAIL ($fail problem(s))" -ForegroundColor Red; exit 1 }
