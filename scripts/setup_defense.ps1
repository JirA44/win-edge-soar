#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$SkipVirtualSwitch,
    [switch]$SkipHardening
)

$ErrorActionPreference = "Stop"

Write-Host "=== Durcissement Windows 11 pour win-edge-soar ===" -ForegroundColor Cyan
Write-Host "Ce script modifie la configuration systeme. Relisez-le avant execution." -ForegroundColor Yellow

function Invoke-Change {
    param([string]$Label, [scriptblock]$Action)
    if ($PSCmdlet.ShouldProcess($Label, "Appliquer")) {
        Write-Host " -> $Label" -ForegroundColor Yellow
        & $Action
        Write-Host "    ok" -ForegroundColor Green
    } else {
        Write-Host " -> $Label (simulation, -WhatIf)" -ForegroundColor DarkGray
    }
}

if (-not $SkipHardening) {
    Invoke-Change "Pare-feu actif sur les 3 profils" {
        Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True
    }
    Invoke-Change "SMBv1 desactive" {
        if (Get-Command Get-SmbServerConfiguration -ErrorAction SilentlyContinue) {
            Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
        }
    }
    Invoke-Change "Controlled Folder Access (Defender) active" {
        if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
            Set-MpPreference -EnableControlledFolderAccess Enabled
        }
    }
    Invoke-Change "Journalisation PowerShell ScriptBlock active" {
        New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Force | Out-Null
        New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name "EnableScriptBlockLogging" -Value 1 -PropertyType DWord -Force | Out-Null
    }
}

if (-not $SkipVirtualSwitch -and (Get-Command Get-VMSwitch -ErrorAction SilentlyContinue)) {
    Invoke-Change "Commutateur virtuel interne SwarmDMZ (10.99.0.1/24)" {
        if (-not (Get-VMSwitch -Name "SwarmDMZ" -ErrorAction SilentlyContinue)) {
            New-VMSwitch -SwitchName "SwarmDMZ" -SwitchType Internal | Out-Null
        }
        $adapter = Get-NetAdapter -Name "vEthernet (SwarmDMZ)" -ErrorAction SilentlyContinue
        if ($adapter -and -not (Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue)) {
            New-NetIPAddress -IPAddress 10.99.0.1 -PrefixLength 24 -InterfaceIndex $adapter.ifIndex | Out-Null
        }
        if (-not (Get-NetFirewallRule -DisplayName "SOAR-Isolate-SwarmDMZ" -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -DisplayName "SOAR-Isolate-SwarmDMZ" -Direction Inbound -InterfaceAlias "vEthernet (SwarmDMZ)" -Action Block | Out-Null
        }
    }
} elseif (-not $SkipVirtualSwitch) {
    Write-Host " -> Hyper-V absent : commutateur virtuel ignore (honeypot local uniquement)" -ForegroundColor DarkGray
}

Write-Host ""
Write-Host "Suite :"
Write-Host "  1. cd rust_agent ; cargo build --release --offline"
Write-Host "  2. python -m python_soar.cli scan"
Write-Host "  3. python -m python_soar.cli once   (dry-run, aucune action reelle)"
