# Lab 04: Active Directory Domain Deployment & Group Policy Hardening
![Platform](https://img.shields.io/badge/Platform-Windows%20Server%202022-0078D6?style=for-the-badge)
![Automation](https://img.shields.io/badge/Automation-PowerShell%20%26%20GPO-008080?style=for-the-badge)
![Focus](https://img.shields.io/badge/Focus-AD%20Hardening%20%26%20MITRE-6A0DAD?style=for-the-badge)



## Overview
This lab demonstrates the end-to-end deployment, automation, and security hardening of an enterprise **Active Directory (AD)** environment using **Windows Server 2022** and **Windows 10** inside an isolated virtual network. 

To align with enterprise defense-in-depth practices, the environment implements a **Tiered Administrative OU Model**, imports official **Microsoft Security Compliance Toolkit (SCT)** baselines, enforces custom **Group Policy Objects (GPOs)** mapped to **MITRE ATT&CK** mitigations, and validates controls through live brute-force simulation and Windows Security Event auditing.

---

## Lab Architecture & Topology

### Network Topology (Isolated VMware `VMnet10` Host-Only)
```text
+-------------------------------------------------------------------+

|                   VMware Workstation (VMnet10)                    |
|                  Isolated Subnet: 192.168.10.0/24                 |
|                                                                   |
|   +-----------------------------+   +-------------------------+   |
|   |   DC01 (Domain Controller)  |   |   WS01 (Workstation)    |   |
|   |   Windows Server 2022 Std   |   |   Windows 10 Pro        |   |
|   |   IP:  192.168.10.10/24     |<->|   IP:  192.168.10.20/24 |   |
|   |   DNS: 127.0.0.1            |   |   DNS: 192.168.10.10    |   |
|   |   Roles: AD DS, DNS, GPO    |   |   OU: Corp_Workstations |   |
|   +-----------------------------+   +-------------------------+   |
+-------------------------------------------------------------------+
```

### Tiered Active Directory OU Structure (`corp.local`)
```text
corp.local
├── Corp_Tier0_Admins      # Privileged Tier-0 administrative accounts (admin.bob)
├── Corp_Users             # Standard business users segmented by department
│   ├── Finance            # GG_Finance (amartin)
│   ├── HR                 # GG_HR
│   └── IT                 # GG_IT
├── Corp_Workstations      # Domain-joined client endpoints (WS01)
└── Corp_Servers           # Member servers
```

---

## Implementation Walkthrough

### 1. Network Isolation & Connectivity
Both virtual machines were placed on an isolated host-only virtual switch (`VMnet10`, `192.168.10.0/24`) with VMware's built-in DHCP disabled so `DC01` acts as the authoritative DNS server.

![Network Connectivity](images/01-network-connectivity.png)

### 2. Automated AD DS Promotion & OU Provisioning
Active Directory Domain Services (`AD-Domain-Services`) and `DNS` were installed and promoted via PowerShell, followed by automated provisioning of the tiered OU hierarchy, role-based security groups, and test accounts.

```powershell
# Install AD DS and DNS roles & promote forest
Install-WindowsFeature -Name AD-Domain-Services, DNS -IncludeManagementTools
Install-ADDSForest -DomainName "corp.local" -DomainNetbiosName "CORP" -InstallDns:true -Force:true
```

![Active Directory OU Structure](images/02-ad-ou-structure.png)

### 3. Microsoft Security Baselines Deployment
Official **Microsoft Security Compliance Toolkit (SCT)** baselines for **Windows Server 2022** were imported using `LGPO.exe` and `Baseline-ADImport.ps1`, applying industry-standard hardening across Credential Guard, TLS cipher suites, SMB configurations, and advanced audit policies.

![Microsoft Security Baselines](images/03-msft-security-baselines.png)

### 4. Custom Group Policy Hardening & MITRE ATT&CK Mapping

| GPO / Policy Name | Target Scope | Configuration Enforced | Mitigated Threat / MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| **Default Domain Policy** | `corp.local` | Min password length: `14` chars; Lockout threshold: `5` attempts (`15 min` lockout) | Brute Force & Password Spraying (`T1110`) |
| **`GPO-Sec-DisableLLMNR`** | `Corp_Workstations`, `Corp_Servers` | `EnableMulticast = 0` (Disables LLMNR) | Adversary-in-the-Middle / Responder Poisoning (`T1557.001`) |
| **`GPO-Sec-SMBSigning`** | `Corp_Workstations`, `Corp_Servers` | `RequireSecuritySignature = 1` (Client & Server) | NTLM Relay Attacks (`T1557`) |
| **`GPO-Sec-USBBlock`** | `Corp_Workstations` | `Deny_All = 1` on Removable Storage Devices | Exfiltration Over Physical Medium (`T1052.001`) |
| **Default Domain Controllers Policy** | `Domain Controllers` | Deny local & RDP logon for `GG_Finance` and `GG_HR` | Valid Accounts / Lateral Movement (`T1078`) |

---

## Security Validation & Proof of Concept

### 1. Group Policy Application (`gpresult`)
Executed `gpupdate /force` and `gpresult /r /scope computer` on `WS01` to confirm all custom hardening GPOs and Microsoft baselines applied to the workstation object.

![GPO Verification](images/04-gpresult-verification.png)

### 2. Brute-Force Protection & Account Lockout Enforcement
Simulated 5 consecutive failed authentication attempts against `CORP\amartin` on `WS01`, confirming immediate account lockout enforcement.

![Account Lockout Screen](images/05-account-lockout-test.png)

### 3. Security Audit Telemetry (`Event ID 4740`)
Verified centralized security logging in Windows Event Viewer on `DC01`, capturing **Event ID 4740** (*A user account was locked out*) with full attribution (`Target Account: CORP\amartin`, `Caller Computer: WS01`).

![Event ID 4740 Audit Log](images/06-event-id-4740-audit.png)

---

## Key Takeaways & Next Steps
* **Defense-in-Depth:** Combining Microsoft Security Baselines with targeted GPOs eliminates common Active Directory misconfigurations (LLMNR poisoning, unsigned SMB traffic, and unrestricted USB access) before an attacker can pivot.
* **Future Enhancement:** Forward Windows Security Event Logs (`4625`, `4740`, `4688`) from `DC01` and `WS01` into a SIEM (such as **Wazuh** or **Splunk**) for real-time alerting and detection engineering.
