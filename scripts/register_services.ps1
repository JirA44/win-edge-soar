#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$RepoPath = (Split-Path -Parent $PSScriptRoot),
    [string]$PythonExe = "D:\AI-Tools\Python\pythonw.exe",
    [string]$StateDir = "D:\Temp\mammouth\autodefs",
    [switch]$AsSystem,
    [switch]$Start
)

$ErrorActionPreference = "Stop"

Write-Host "=== Enregistrement des taches de defense win-edge-soar ===" -ForegroundColor Cyan

$RustExe = Join-Path $RepoPath "rust_agent\target\release\win_swarm_actuator.exe"
$Launcher = "D:\Code\shared\run_hidden_logged.py"

function Register-Task {
    param(
        [string]$TaskName,
        [string]$Executable,
        [string]$Arguments = "",
        [string]$WorkingDirectory = $RepoPath,
        [string]$LogFile
    )
    if (-not (Test-Path -LiteralPath $Executable)) {
        Write-Host " -> [$TaskName] executable introuvable : $Executable" -ForegroundColor Yellow
        return
    }
    $action = New-ScheduledTaskAction -Execute $Executable -Argument $Arguments -WorkingDirectory $WorkingDirectory
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Days 3650)
    if ($AsSystem) {
        $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    } else {
        $principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType InteractiveToken -RunLevel Highest
    }
    if (-not $PSCmdlet.ShouldProcess($TaskName, "Enregistrer la tache planifiee")) {
        Write-Host " -> [$TaskName] simulation (WhatIf)" -ForegroundColor DarkGray
        return
    }
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    if ($Start) { Start-ScheduledTask -TaskName $TaskName }
    Write-Host " -> [$TaskName] enregistree (log: $LogFile)" -ForegroundColor Green
}

if (-not (Test-Path -LiteralPath $StateDir)) {
    New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
}

$pythonArgs = @("-m", "python_soar.cli", "run", "--interval", "60")
if (Test-Path -LiteralPath $Launcher) {
    Register-Task -TaskName "SwarmDefense_01_SOARBridge" -Executable "D:\AI-Tools\Python\python.exe" -Arguments ('"' + $Launcher + '" "' + $PythonExe + '" ' + ($pythonArgs -join " ") + " --log `"$StateDir\logs\soar.log`"") -LogFile "$StateDir\logs\soar.log"
} else {
    Register-Task -TaskName "SwarmDefense_01_SOARBridge" -Executable $PythonExe -Arguments ($pythonArgs -join " ") -LogFile "$StateDir\logs\soar.log"
}

if (Test-Path -LiteralPath $RustExe) {
    Register-Task -TaskName "SwarmDefense_02_RustActuator" -Executable $RustExe -Arguments "actuator" -LogFile "$StateDir\logs\actuator.log"
}

Register-Task -TaskName "SwarmDefense_03_Honeypot" -Executable $PythonExe -Arguments "-m python_soar.honeypot --port 8899" -LogFile "$StateDir\logs\honeypot.log"

Write-Host ""
Write-Host "Verification : Get-ScheduledTask -TaskName 'SwarmDefense_*' | Select-Object TaskName,State"
Write-Host "Arret : Stop-ScheduledTask -TaskName 'SwarmDefense_*'"
Write-Host "Note : le mode dry-run (aucune action reelle) est conserve tant que --enforce n'est pas fourni."
