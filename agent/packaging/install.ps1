# Explicit, administrator-run installer for the ANAVESHAK agent (Windows). It never runs implicitly, never hides anything and prints each step.
# Usage (elevated PowerShell):
#   .\install.ps1 -ControlPlane https://cp.example:8443 -ServerCa C:\path\server_ca.pem [-Python C:\Python312\python.exe] [-Package agent.tar.gz -Sha256 HEX]
# It does NOT enroll and does NOT enable the task: those are separate, deliberate actions printed at the end. uninstall.ps1 removes everything.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ControlPlane,
    [Parameter(Mandatory = $true)][string]$ServerCa,
    [string]$Python = "",
    [string]$Package = "",
    [string]$Sha256 = "",
    # Release publisher public key file(s) (Ed25519, PEM) pinned in agent.json. Updates are run only if signed by one of these; without any, the agent refuses updates.
    [string[]]$ReleaseKey = @()
)
$ErrorActionPreference = 'Stop'
$InstallDir = Join-Path $env:ProgramFiles 'Anaveshak'
$DataDir = Join-Path $env:ProgramData 'Anaveshak'
$StateDir = Join-Path $DataDir 'state'
$TaskName = 'AnaveshakAgent'

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this in an elevated PowerShell: an administrator must install the agent explicitly.' }
if ($ControlPlane -notmatch '^https://') { throw '-ControlPlane must be an https:// URL.' }
if (-not (Test-Path -LiteralPath $ServerCa -PathType Leaf)) { throw '-ServerCa must point to the control plane CA certificate (PEM).' }
if (-not $Python) { $cmd = Get-Command python.exe -ErrorAction SilentlyContinue; if ($cmd) { $Python = $cmd.Source } }
if (-not $Python -or -not (Test-Path -LiteralPath $Python)) { throw 'Python 3.9 or newer is required (install it for all users, then pass -Python).' }
& $Python -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)"
if ($LASTEXITCODE -ne 0) { throw 'Python 3.9 or newer is required.' }
& $Python -c "from cryptography.hazmat.primitives.asymmetric import ed25519"
if ($LASTEXITCODE -ne 0) { throw "The 'cryptography' package (>= 41) must load in this Python. If Windows reports an Application Control policy, an administrator of that policy has to allow it; this installer does not work around it." }

Write-Host "[1/5] installing the agent package into $InstallDir (writable by administrators only)"
New-Item -ItemType Directory -Force $InstallDir | Out-Null
if ($Package) {
    if (-not $Sha256) { throw '-Sha256 is required with -Package: compare it with the SIGNED release manifest.' }
    if ((Get-FileHash -LiteralPath $Package -Algorithm SHA256).Hash -ne $Sha256.ToUpper()) { throw 'The package digest does not match -Sha256; refusing to install.' }
    & tar.exe -xzf $Package -C $InstallDir
    if ($LASTEXITCODE -ne 0) { throw 'Extracting the package failed.' }
} else {
    $source = Join-Path (Split-Path -Parent $PSScriptRoot) 'anaveshak_agent'
    if (-not (Test-Path $source)) { throw 'No -Package given and no source tree found next to the installer.' }
    $target = Join-Path $InstallDir 'anaveshak_agent'
    if (Test-Path $target) { Remove-Item -LiteralPath $target -Recurse -Force -Confirm:$false }
    Copy-Item -LiteralPath $source -Destination $target -Recurse
}

Write-Host "[2/5] writing $DataDir\agent.json (HTTPS only) and the control plane CA"
New-Item -ItemType Directory -Force $DataDir, $StateDir | Out-Null
Copy-Item -LiteralPath $ServerCa -Destination (Join-Path $DataDir 'server_ca.pem') -Force
$settingsMap = @{ control_plane_url = $ControlPlane; state_dir = $StateDir; server_ca_file = (Join-Path $DataDir 'server_ca.pem') }
if ($ReleaseKey.Count) {
    $settingsMap.release_keys = @(foreach ($file in $ReleaseKey) {
        $pem = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $file).ProviderPath)
        if ($pem -notmatch 'BEGIN PUBLIC KEY') { throw "-ReleaseKey must be a public key file (PEM): $file" }
        $pem
    })
}
$config = $settingsMap | ConvertTo-Json
[System.IO.File]::WriteAllText((Join-Path $DataDir 'agent.json'), $config, (New-Object System.Text.UTF8Encoding($false)))

Write-Host '[3/5] restricting access: configuration read-only for the service account, private state folder'
# Well-known SIDs (language independent): S-1-5-18 SYSTEM, S-1-5-32-544 Administrators, S-1-5-19 LOCAL SERVICE
& icacls.exe $DataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)RX' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Restricting the data folder failed.' }
& icacls.exe $StateDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)M' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Restricting the state folder failed.' }

Write-Host "[4/5] registering the scheduled task '$TaskName' (runs as LOCAL SERVICE, DISABLED until you enable it)"
$action = New-ScheduledTaskAction -Execute $Python -Argument "-B -m anaveshak_agent --config `"$DataDir\agent.json`" run" -WorkingDirectory $InstallDir
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\LOCAL SERVICE' -LogonType ServiceAccount -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'ANAVESHAK agent: authorized inventory, health and read-only diagnostics. Installed by an administrator; remove with uninstall.ps1.' -Force | Out-Null
Disable-ScheduledTask -TaskName $TaskName | Out-Null

Write-Host '[5/5] done. Next steps (explicit, manual):'
Write-Host "  cd `"$InstallDir`""
Write-Host "  & `"$Python`" -m anaveshak_agent --config `"$DataDir\agent.json`" enroll --token <token issued by an operator>"
Write-Host "  Enable-ScheduledTask -TaskName $TaskName; Start-ScheduledTask -TaskName $TaskName"
