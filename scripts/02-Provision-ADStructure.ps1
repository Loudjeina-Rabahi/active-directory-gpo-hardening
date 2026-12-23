<#
.SYNOPSIS
    Provisions a Tiered Active Directory OU hierarchy, security groups, and sample users.
.DESCRIPTION
    Creates top-level OUs (Tier-0 Admins, Users, Workstations, Servers), departmental
    sub-OUs, Global Security Groups, and test accounts. Supports EN and FR Windows Server locales.
#>

[CmdletBinding()]
param(
    [string]$DomainDN = "DC=corp,DC=local",
    [string]$DefaultUserPassword = "ChangeMe!User2026"
)

Import-Module ActiveDirectory

# 1. Create Top-Level OUs with Accidental Deletion Protection
Write-Host "[*] Creating Top-Level OUs..." -ForegroundColor Cyan
$TopOUs = @("Corp_Tier0_Admins", "Corp_Users", "Corp_Workstations", "Corp_Servers")
foreach ($OU in $TopOUs) {
    if (-not (Get-ADOrganizationalUnit -Filter "Name -eq '$OU'" -SearchBase $DomainDN -ErrorAction SilentlyContinue)) {
        New-ADOrganizationalUnit -Name $OU -Path $DomainDN -ProtectedFromAccidentalDeletion $true
    }
}

# 2. Create Departmental Sub-OUs & Global Security Groups
Write-Host "[*] Creating Departmental Sub-OUs and Security Groups..." -ForegroundColor Cyan
$Departments = @("IT", "HR", "Finance")
foreach ($Dept in $Departments) {
    $ParentPath = "OU=Corp_Users,$DomainDN"
    if (-not (Get-ADOrganizationalUnit -Filter "Name -eq '$Dept'" -SearchBase $ParentPath -ErrorAction SilentlyContinue)) {
        New-ADOrganizationalUnit -Name $Dept -Path $ParentPath -ProtectedFromAccidentalDeletion $true
    }

    $GroupName = "GG_$Dept"
    if (-not (Get-ADGroup -Filter "Name -eq '$GroupName'" -ErrorAction SilentlyContinue)) {
        New-ADGroup -Name $GroupName -GroupScope Global -GroupCategory Security -Path "OU=$Dept,$ParentPath"
    }
}

# 3. Create Sample Standard User & Tier-0 Admin
Write-Host "[*] Provisioning Sample Users..." -ForegroundColor Cyan
$Password = ConvertTo-SecureString $DefaultUserPassword -AsPlainText -Force

New-ADUser -Name "Alice Martin" `
    -SamAccountName "amartin" `
    -UserPrincipalName "amartin@corp.local" `
    -Path "OU=Finance,OU=Corp_Users,$DomainDN" `
    -AccountPassword $Password `
    -Enabled $true

Add-ADGroupMember -Identity "GG_Finance" -Members "amartin"

New-ADUser -Name "Bob Admin" `
    -SamAccountName "admin.bob" `
    -UserPrincipalName "admin.bob@corp.local" `
    -Path "OU=Corp_Tier0_Admins,$DomainDN" `
    -AccountPassword $Password `
    -Enabled $true

# Resolve Domain Admins group via well-known RID (-512) to support any OS language (EN/FR)
$DomainSID = (Get-ADDomain).DomainSID.Value
$DomainAdminsGroup = Get-ADGroup -Identity "$DomainSID-512"
Add-ADGroupMember -Identity $DomainAdminsGroup -Members "admin.bob"

# 4. Move WS01 into Corp_Workstations if already joined
$WS01 = Get-ADComputer -Filter "Name -eq 'WS01'" -ErrorAction SilentlyContinue
if ($WS01) {
    $WS01 | Move-ADObject -TargetPath "OU=Corp_Workstations,$DomainDN"
    Write-Host "[+] Moved WS01 to OU=Corp_Workstations,$DomainDN" -ForegroundColor Green
}

Write-Host "[+] Active Directory OU and Account Provisioning Complete!" -ForegroundColor Green
