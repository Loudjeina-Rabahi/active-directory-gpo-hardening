<#
.SYNOPSIS
    Deploys Active Directory password hardening, MSFT Security Baselines, and custom attack-mitigation GPOs.
.DESCRIPTION
    Hardens the Default Domain Password Policy (14-char min, 5-attempt lockout), links imported
    Microsoft Security Compliance Toolkit GPOs, and configures registry-backed GPOs to disable
    LLMNR, enforce SMB Signing, and block removable USB storage on workstations.
#>

[CmdletBinding()]
param(
    [string]$DomainName = "corp.local",
    [string]$DomainDN = "DC=corp,DC=local"
)

Import-Module GroupPolicy
Import-Module ActiveDirectory

# 1. Harden Default Domain Password & Account Lockout Policy (MITRE T1110)
Write-Host "[*] Configuring Domain Password & Lockout Policy..." -ForegroundColor Cyan
Set-ADDefaultDomainPasswordPolicy -Identity $DomainName `
    -MinPasswordLength 14 `
    -ComplexityEnabled $true `
    -LockoutThreshold 5 `
    -LockoutDuration "00:15:00" `
    -LockoutObservationWindow "00:15:00"

# 2. Link Imported Microsoft Security Baselines (if present)
$Baselines = @(
    @{ Name = "MSFT Windows Server 2022 - Domain Security"; Target = $DomainDN },
    @{ Name = "MSFT Windows Server 2022 - Member Server"; Target = "OU=Corp_Servers,$DomainDN" }
)

foreach ($Baseline in $Baselines) {
    if (Get-GPO -Name $Baseline.Name -ErrorAction SilentlyContinue) {
        New-GPLink -Name $Baseline.Name -Target $Baseline.Target -ErrorAction SilentlyContinue
        Write-Host "[+] Linked Baseline: $($Baseline.Name)" -ForegroundColor Green
    }
}

# 3. Create Custom Hardening GPOs
Write-Host "[*] Creating Custom Hardening GPOs..." -ForegroundColor Cyan
$CustomGPOs = @("GPO-Sec-DisableLLMNR", "GPO-Sec-SMBSigning", "GPO-Sec-USBBlock")
foreach ($GPOName in $CustomGPOs) {
    if (-not (Get-GPO -Name $GPOName -ErrorAction SilentlyContinue)) {
        New-GPO -Name $GPOName | Out-Null
    }
}

# 4. Configure Registry-Backed Hardening Policies
# Disable LLMNR (Mitigates Responder / NBT-NS & LLMNR Poisoning - T1557.001)
Set-GPRegistryValue -Name "GPO-Sec-DisableLLMNR" `
    -Key "HKLM\Software\Policies\Microsoft\Windows NT\DNSClient" `
    -ValueName "EnableMulticast" -Type DWord -Value 0

# Enforce SMB Signing on Client & Server (Mitigates NTLM Relay - T1557)
Set-GPRegistryValue -Name "GPO-Sec-SMBSigning" `
    -Key "HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" `
    -ValueName "RequireSecuritySignature" -Type DWord -Value 1

Set-GPRegistryValue -Name "GPO-Sec-SMBSigning" `
    -Key "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" `
    -ValueName "RequireSecuritySignature" -Type DWord -Value 1

# Deny All Removable Storage / USB Access (Mitigates Physical Exfiltration - T1052.001)
Set-GPRegistryValue -Name "GPO-Sec-USBBlock" `
    -Key "HKLM\Software\Policies\Microsoft\Windows\RemovableStorageDevices" `
    -ValueName "Deny_All" -Type DWord -Value 1

# 5. Link Custom GPOs to Target OUs
Write-Host "[*] Linking Custom GPOs to Target OUs..." -ForegroundColor Cyan
New-GPLink -Name "GPO-Sec-DisableLLMNR" -Target "OU=Corp_Workstations,$DomainDN" -ErrorAction SilentlyContinue
New-GPLink -Name "GPO-Sec-DisableLLMNR" -Target "OU=Corp_Servers,$DomainDN" -ErrorAction SilentlyContinue

New-GPLink -Name "GPO-Sec-SMBSigning" -Target "OU=Corp_Workstations,$DomainDN" -ErrorAction SilentlyContinue
New-GPLink -Name "GPO-Sec-SMBSigning" -Target "OU=Corp_Servers,$DomainDN" -ErrorAction SilentlyContinue

New-GPLink -Name "GPO-Sec-USBBlock" -Target "OU=Corp_Workstations,$DomainDN" -ErrorAction SilentlyContinue

Write-Host "[+] All Hardening GPOs Deployed and Linked Successfully!" -ForegroundColor Green
