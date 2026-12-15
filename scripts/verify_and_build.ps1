#Requires -RunAsAdministrator
<#
    Vérification complète de la chaîne de défense :
    compilation Rust, auto-test, tests Python, exercice d'escalade, état des
    tâches planifiées et des sockets internes.

    Le projet n'utilise aucun pilote noyau (pas de WinDivert) : le proxy TLS
    pass-through calcule le JA4 sans pilote, ce qui garde le build hors-ligne.
#>
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$RustDir = Join-Path $RepoRoot "rust_agent"
$ReleaseDir = Join-Path $RustDir "target\release"
$Python = "D:\AI-Tools\Python\python.exe"

Write-Host "=== VERIFICATION ET COMPILATION (win-edge-soar) ===" -ForegroundColor Cyan

Write-Host "`n[1/5] Compilation Rust (release, hors-ligne)..." -ForegroundColor Yellow
Push-Location $RustDir
cargo build --release --offline
$buildOk = $?
Pop-Location
if (-not $buildOk) { throw "Echec de compilation Rust" }

Write-Host "`n[2/5] Auto-test de l'agent Rust..." -ForegroundColor Yellow
& (Join-Path $ReleaseDir "win_swarm_actuator.exe") selftest

Write-Host "`n[3/5] Tests Python..." -ForegroundColor Yellow
Push-Location $RepoRoot
& $Python -m pytest tests -q
$testsOk = $?
Pop-Location
if (-not $testsOk) { throw "Echec des tests Python" }

Write-Host "`n[4/5] Exercice d'escalade (dry-run)..." -ForegroundColor Yellow
Push-Location $RepoRoot
& $Python -c "import sys; sys.path.insert(0, r'$RepoRoot'); from python_soar.test_escalation_drill import run_full_drill; run_full_drill()"
Pop-Location

Write-Host "`n[5/5] État des services et sockets internes..." -ForegroundColor Yellow
$Tasks = Get-ScheduledTask -TaskName "SwarmDefense_*" -ErrorAction SilentlyContinue
if ($Tasks) {
    $Tasks | Select-Object TaskName, State | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
} else {
    Write-Host " -> Aucune tâche SwarmDefense enregistrée (exécuter scripts\register_services.ps1)" -ForegroundColor Yellow
}
$Actuator = Test-NetConnection -ComputerName 127.0.0.1 -Port 9944 -WarningAction SilentlyContinue
$Honeypot = Test-NetConnection -ComputerName 127.0.0.1 -Port 8899 -WarningAction SilentlyContinue
Write-Host (" -> Actuateur Rust (127.0.0.1:9944) : " + $(if ($Actuator.TcpTestSucceeded) { "EN LIGNE" } else { "HORS LIGNE" }))
Write-Host (" -> Honeypot T3 (127.0.0.1:8899)   : " + $(if ($Honeypot.TcpTestSucceeded) { "EN LIGNE" } else { "HORS LIGNE" }))

Write-Host "`n=== VERIFICATION TERMINEE ===" -ForegroundColor Cyan
