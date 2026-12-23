<#
.SYNOPSIS
    Installs AD DS and DNS roles and promotes Windows Server 2022 to a Domain Controller.
.DESCRIPTION
    Configures static IPv4 addressing, renames the host to DC01, installs Active Directory
    Domain Services, and deploys the root forest "corp.local".
#>

[CmdletBinding()]
param(
    [string]$InterfaceAlias = "Ethernet0",
    [string]$IPAddress = "192.168.10.10",
    [int]$PrefixLength = 24,
    [string]$DomainName = "corp.local",
    [string]$NetbiosName = "CORP",
    [string]$SafeModePassword = "ChangeMe!DSRM2026"
)

# 1. Configure Static IPv4 & Localhost DNS
Write-Host "[*] Configuring static IP ($IPAddress/$PrefixLength) on $InterfaceAlias..." -ForegroundColor Cyan
New-NetIPAddress -InterfaceAlias $InterfaceAlias -IPAddress $IPAddress -PrefixLength $PrefixLength -ErrorAction SilentlyContinue
Set-DnsClientServerAddress -InterfaceAlias $InterfaceAlias -ServerAddresses "127.0.0.1"

# 2. Install AD DS and DNS Roles
Write-Host "[*] Installing AD-Domain-Services and DNS features..." -ForegroundColor Cyan
Install-WindowsFeature -Name AD-Domain-Services, DNS -IncludeManagementTools

# 3. Promote Server to Forest Root Domain Controller
Write-Host "[*] Promoting server to Domain Controller for $DomainName..." -ForegroundColor Cyan
$SecureDSRM = ConvertTo-SecureString $SafeModePassword -AsPlainText -Force

Install-ADDSForest `
    -DomainName $DomainName `
    -DomainNetbiosName $NetbiosName `
    -InstallDns:$true `
    -SafeModeAdministratorPassword $SecureDSRM `
    -Force:$true
