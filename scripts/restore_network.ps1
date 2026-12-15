#Requires -RunAsAdministrator
<#
    Rétablissement manuel du réseau après un confinement automatique L4.
    Aucune coupure n'est réversible automatiquement : ce script est le seul
    chemin de retour, il doit être lancé après vérification de la machine.
#>
$ErrorActionPreference = "Continue"

Write-Host "=== Rétablissement du réseau (après confinement L4) ===" -ForegroundColor Cyan
Write-Host "Date : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor DarkGray

Write-Host "`n[1/3] Rétablissement des politiques de pare-feu..." -ForegroundColor Yellow
Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultInboundAction Allow -DefaultOutboundAction Allow -ErrorAction SilentlyContinue

Write-Host "[2/3] Suppression des règles de confinement automatiques..." -ForegroundColor Yellow
Get-NetFirewallRule -DisplayName "SOAR-AutoDef-*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
Get-NetFirewallRule -DisplayName "AutoGuard_BlockPort_*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue

Write-Host "[3/3] Réactivation des adaptateurs réseau (hors DMZ isolée)..." -ForegroundColor Yellow
Get-NetAdapter | Where-Object { $_.InterfaceDescription -notmatch 'Loopback' -and $_.Name -notlike '*SwarmDMZ*' } |
    Enable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue

Start-Sleep -Seconds 2
$adapters = Get-NetAdapter | Select-Object Name, Status, LinkSpeed
Write-Host "`nÉtat des adaptateurs :" -ForegroundColor Cyan
$adapters | Format-Table -AutoSize | Out-String -Width 200 | Write-Host

Write-Host "Connexion Internet rétablie (hors DMZ). Journal : D:\Temp\mammouth\autodefs\journal\actions.jsonl" -ForegroundColor Green
