# Removes the ANAVESHAK agent from this Windows machine. It does NOT contact the control plane: ask an administrator to revoke the agent there.
# Usage (elevated PowerShell):  .\uninstall.ps1 [-KeepState]
[CmdletBinding()]
param([switch]$KeepState)
$ErrorActionPreference = 'Stop'
$InstallDir = Join-Path $env:ProgramFiles 'Anaveshak'
$DataDir = Join-Path $env:ProgramData 'Anaveshak'
$TaskName = 'AnaveshakAgent'
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this in an elevated PowerShell.' }

if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Write-Host "[1/3] stopping and removing the scheduled task '$TaskName'"
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
} else { Write-Host '[1/3] no scheduled task found' }
Write-Host "[2/3] removing $InstallDir"
if (Test-Path $InstallDir) { Remove-Item -LiteralPath $InstallDir -Recurse -Force -Confirm:$false }
if ($KeepState) { Write-Host "[3/3] keeping $DataDir (it contains the agent's private key)" }
else { Write-Host "[3/3] removing $DataDir (configuration, keys and state)"; if (Test-Path $DataDir) { Remove-Item -LiteralPath $DataDir -Recurse -Force -Confirm:$false } }
Write-Host 'Removed. Revoke this agent in the console so its certificate is no longer accepted.'
