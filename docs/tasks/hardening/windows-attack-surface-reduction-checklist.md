---
title: Windows Attack-Surface Reduction Checklist (Legacy Protocols, RDP, Services, PowerShell, LSA, VBS, NTLM)
type: workflow
platforms: [Windows, Windows Server]
languages: [PowerShell, KQL]
tasks: [Hardening, Assurance]
category: Workflow
security_domain: Endpoint
author: RJGProjectz
date_created: 2026-12-01
last_updated: 2026-12-01
tags: [windows, hardening, attack-surface, smbv1, smb-signing, llmnr, netbios, mdns, wpad, rdp, network-level-authentication, print-spooler, powershell-v2, constrained-language-mode, lsa-protection, hvci, vbs, ntlm]
aliases: [Windows attack surface reduction, disable SMBv1, require SMB signing, disable LLMNR, disable NetBIOS, disable mDNS, disable WPAD, RDP NLA, Restricted Admin, Remote Credential Guard, disable Print Spooler, PrintNightmare, remove PowerShell 2.0, Constrained Language Mode, RunAsPPL, LSA protection, memory integrity, HVCI, NTLM audit, LmCompatibilityLevel]
difficulty: intermediate
verified: true
last_verified: 2026-12-01
---

# Windows Attack-Surface Reduction Checklist (Legacy Protocols, RDP, Services, PowerShell, LSA, VBS, NTLM)
> **Created**: 2026-12-01T14:30:00Z
> **Last Modified**: 2026-12-01T14:30:00Z
> **Author**: RJGProjectz

> [!CAUTION]
> **SECURITY WARNING: VALIDATE BEFORE EXECUTION**
> Several of these settings break things when applied blind: old scanners and NAS devices that
> only speak SMBv1, applications that still use NTLM, drivers that are not compatible with memory
> integrity, and printing. The audit script is read-only. Enforcement snippets use `-WhatIf` or
> are shown as settings to deploy by Group Policy or Intune. Audit first, pilot on a small ring,
> then enforce. Settings were checked against Microsoft documentation, not run in a lab: confirm
> them for your Windows release.

**Trigger:** a new Windows build standard, an internal penetration test that used Responder,
NTLM relay or a credential dump, or an audit asking how legacy protocols are controlled.

**Goal:** each endpoint and server has no legacy protocol listening, RDP that authenticates
before it shows a logon screen, no service it does not need, PowerShell that logs and cannot be
downgraded, LSASS that resists memory dumping, and a measured plan to retire NTLM.

This page covers what the Defender **ASR rules** do not: see
[Windows CIS ASR and Credential Guard](windows-cis-attack-surface-reduction.md) for the rules
themselves, Credential Guard and the host firewall.

| # | Control | Stops |
| :--- | :--- | :--- |
| 1 | SMBv1 removed; SMB signing required | Exploits of the SMBv1 server (EternalBlue class); SMB relay |
| 2 | LLMNR, NetBIOS name service and WPAD off; inbound mDNS blocked | Name-resolution poisoning and credential capture |
| 3 | RDP: off where unused, NLA on, never internet-facing, protected credentials | Brute force, pre-authentication exploits, credential theft from RDP hosts |
| 4 | Print Spooler and other unneeded services off | Spooler exploits and coerced authentication |
| 5 | PowerShell 2.0 removed, logging on, Constrained Language Mode by policy | Logging bypass by downgrade; unlogged script execution |
| 6 | LSA protection (RunAsPPL), WDigest off | LSASS memory dumping |
| 7 | Virtualization-based security and memory integrity (HVCI) | Kernel exploits and malicious drivers |
| 8 | NTLM audited, NTLMv1 and LM refused, NTLM restricted in stages | Relay, pass-the-hash, weak hash cracking |

## 1. Audit one machine (read-only)

Run in an elevated Windows PowerShell or PowerShell 7 session. Nothing is changed.

```powershell
# Read-only audit of the eight controls. Run elevated. Output: one row per check.
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try { (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
}
function Get-PolicyOrLocal {
    # Group Policy writes to the Policies key, which overrides the local value.
    param([string]$PolicyPath, [string]$LocalPath, [string]$Name)
    $value = Get-RegValue $PolicyPath $Name
    if ($null -eq $value) { $value = Get-RegValue $LocalPath $Name }
    $value
}
function New-Row {
    param([string]$Control, $Value, [bool]$Pass)
    [pscustomobject]@{ Control = $Control; Value = "$Value"; Pass = $Pass }
}

$smbServer = Get-SmbServerConfiguration
$smbClient = Get-SmbClientConfiguration
$lsaKey    = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$tsKey     = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$tsPolicy  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
$dnsPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
$rows      = @()

# 1 SMB
$rows += New-Row 'SMBv1 server disabled' $smbServer.EnableSMB1Protocol (-not $smbServer.EnableSMB1Protocol)
$rows += New-Row 'SMB server requires signing' $smbServer.RequireSecuritySignature ([bool]$smbServer.RequireSecuritySignature)
$rows += New-Row 'SMB client requires signing' $smbClient.RequireSecuritySignature ([bool]$smbClient.RequireSecuritySignature)

# 2 Name resolution
$llmnr = Get-RegValue $dnsPolicy 'EnableMulticast'
$rows += New-Row 'LLMNR off (EnableMulticast = 0)' $llmnr ($llmnr -eq 0)
$mdnsRules = @(Get-NetFirewallRule -DisplayName 'mDNS (UDP-In)' -ErrorAction SilentlyContinue |
    Where-Object { $_.Enabled -eq 'True' -and "$($_.Profile)" -match 'Domain|Any' })
$rows += New-Row 'Inbound mDNS rule off on the Domain profile' "$($mdnsRules.Count) rule(s) enabled" ($mdnsRules.Count -eq 0)
$nbPolicy = Get-RegValue $dnsPolicy 'EnableNetbios'
$netbiosOn = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE' |
    Where-Object { $_.TcpipNetbiosOptions -ne 2 })
$rows += New-Row 'NetBIOS name resolution off (policy 0, or every adapter 2)' "policy: $nbPolicy; $($netbiosOn.Count) adapter(s) on" (($nbPolicy -eq 0) -or ($netbiosOn.Count -eq 0))

# 3 RDP
$rdpOff = (Get-PolicyOrLocal $tsPolicy $tsKey 'fDenyTSConnections') -eq 1
$nla    = Get-PolicyOrLocal $tsPolicy "$tsKey\WinStations\RDP-Tcp" 'UserAuthentication'
$rows += New-Row 'RDP disabled, or enabled with NLA' "RDP off: $rdpOff; NLA: $nla" ($rdpOff -or ($nla -eq 1))

# 4 Services
foreach ($name in 'Spooler', 'WebClient') {
    $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($svc) { $rows += New-Row "Service $name disabled" $svc.StartType ($svc.StartType -eq 'Disabled') }
}

# 5 PowerShell
$psv2 = @(Get-WindowsOptionalFeature -Online |
    Where-Object { $_.FeatureName -like 'MicrosoftWindowsPowerShellV2*' -and $_.State -eq 'Enabled' })
$rows += New-Row 'PowerShell 2.0 engine not installed' "$($psv2.Count) feature(s) enabled" ($psv2.Count -eq 0)
$sbl = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
$rows += New-Row 'Script block logging on' $sbl ($sbl -eq 1)
$rows += New-Row 'Language mode of this session' $ExecutionContext.SessionState.LanguageMode $true

# 6 LSA
$ppl = Get-PolicyOrLocal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' $lsaKey 'RunAsPPL'
$rows += New-Row 'LSA protection (RunAsPPL = 1 or 2)' $ppl ($ppl -in 1, 2)
$wdigest = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
$rows += New-Row 'WDigest plaintext caching off' $wdigest ($wdigest -ne 1)

# 7 VBS / memory integrity
$dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard
$rows += New-Row 'VBS running (status 2)' $dg.VirtualizationBasedSecurityStatus ($dg.VirtualizationBasedSecurityStatus -eq 2)
$rows += New-Row 'Memory integrity running (service 2)' ($dg.SecurityServicesRunning -join ',') ($dg.SecurityServicesRunning -contains 2)

# 8 NTLM
$lm = Get-RegValue $lsaKey 'LmCompatibilityLevel'
$rows += New-Row 'LmCompatibilityLevel = 5' $lm ($lm -eq 5)

$rows | Format-Table -AutoSize
```

A check that passes on a setting left at its default (not set by policy) can still drift: the
aim is that policy sets every value. Use `gpresult /h report.html` or the Intune device
configuration report to see which policy, if any, owns each one.

## 2. SMBv1 and SMB signing

**Check**

```powershell
Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol, EnableSMB2Protocol, RequireSecuritySignature, AuditSmb1Access
Get-SmbClientConfiguration | Select-Object RequireSecuritySignature, EnableInsecureGuestLogons
Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol     # client and server SKUs
```

Before removing SMBv1, find who still uses it: turn on `Set-SmbServerConfiguration
-AuditSmb1Access $true` on file servers and read event **3000** in
`Microsoft-Windows-SMBServer/Audit` for two weeks. Replace or isolate the devices it names.

**Enforce**

```powershell
# Remove the SMBv1 feature (restart required). DISM cmdlets have no -WhatIf: run on a pilot first.
Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart

# Require signing in both directions. Remove -WhatIf to apply.
Set-SmbServerConfiguration -RequireSecuritySignature $true -Force -WhatIf
Set-SmbClientConfiguration -RequireSecuritySignature $true -Force -WhatIf
```

| Setting | Group Policy (Computer Configuration > Windows Settings > Security Settings > Local Policies > Security Options) | Registry |
| :--- | :--- | :--- |
| Server signing | Microsoft network server: Digitally sign communications (always) = Enabled | `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\RequireSecuritySignature = 1` |
| Client signing | Microsoft network client: Digitally sign communications (always) = Enabled | `HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters\RequireSecuritySignature = 1` |

Windows 11, version 24H2 Enterprise, Pro and Education require signing for inbound and outbound
SMB by default (Home does not); Windows Server 2025 requires it for outbound connections only.
Set the policy anyway so servers and older builds match. Third-party
SMB servers that cannot sign will stop working with a client that requires it: fix the server.

**Rollback:** set the two values back to `$false` / `0`; `Enable-WindowsOptionalFeature -Online
-FeatureName SMB1Protocol` restores SMBv1 (treat that as a time-limited exception with an owner).

**Drift signal:** the audit script; a registry change to either `RequireSecuritySignature` value
(section 10 query). Background: [SMB](../../fundamentals/smb.md).

## 3. LLMNR, NetBIOS name service, mDNS and WPAD

When DNS has no answer, Windows falls back to broadcast and multicast name resolution. Any host
on the segment can answer, and the victim then authenticates to it. With working DNS these
fallbacks are not needed on managed networks.

| Protocol | Group Policy | Registry |
| :--- | :--- | :--- |
| LLMNR | Computer Configuration > Administrative Templates > Network > DNS Client > **Turn off multicast name resolution** = Enabled | `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast = 0` |
| NetBIOS name service | DNS Client > **Configure NetBIOS settings** = Disable NetBIOS name resolution (newer administrative templates: check that yours include it) | `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableNetbios = 0`; per adapter: `TcpipNetbiosOptions = 2` (script below) or the DHCP vendor option |
| mDNS | Windows Defender Firewall: disable the inbound **mDNS (UDP-In)** rules for the Domain profile (and Public where casting is not needed) | No documented registry switch: see the note below |
| WPAD | Turn off *Automatically detect settings* for users; block the `wpad` name on DNS servers | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp\DisableWpad = 1` |

```powershell
# NetBIOS over TCP/IP off on every IP-enabled adapter (2 = disable). Remove -WhatIf to apply.
Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE' |
    Invoke-CimMethod -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [uint32]2 } -WhatIf
```

- New adapters (VPN, docking stations) get the default again. Prefer the policy setting, or the
  DHCP vendor option that disables NetBIOS, over a one-time script.
- **mDNS** is used by wireless display casting and some printer discovery. Microsoft's guidance
  is to control it at the firewall (inbound UDP 5353) rather than to turn the protocol off:
  `Get-NetFirewallRule -DisplayName 'mDNS (UDP-In)' | Where-Object { "$($_.Profile)" -match 'Domain' } | Disable-NetFirewallRule -WhatIf`.
  An `EnableMDNS` registry value is widely quoted, but Microsoft does not document it and advises
  against relying on it.
- Do not disable the *WinHTTP Web Proxy Auto-Discovery Service*: other components depend on it.
  Use the `DisableWpad` value instead. On Windows DNS servers the global query block list
  already refuses `wpad` and `isatap` by default: check it with `Get-DnsServerGlobalQueryBlockList`.

**Rollback:** delete the policy values (or set `EnableMulticast = 1`, `TcpipNetbiosOptions = 0`
for the DHCP default) and re-enable the firewall rules. **Drift signal:** the audit script; the
[LLMNR / NBT-NS poisoning Sigma rule](../../detection/sigma/llmnr-nbtns-poisoning.md) shows
whether poisoning is being attempted. Background:
[man-in-the-middle](../../fundamentals/concepts/man-in-the-middle.md).

## 4. Remote Desktop

1. **Off where it is not used.** `fDenyTSConnections = 1` under
   `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server`. Policy: Computer Configuration >
   Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop
   Session Host > Connections > **Allow users to connect remotely by using Remote Desktop
   Services** = Disabled.
2. **Network Level Authentication on.** The user authenticates before a session is created, so
   an unauthenticated client never reaches the logon screen.
3. **Never reachable from the internet.** Publish through a VPN, Remote Desktop Gateway or a
   bastion with MFA, and limit the firewall rule to the management or jump-host subnet. See
   [perimeter firewall hardening](perimeter-firewall-hardening.md).
4. **Protect the administrator's credentials** on the host they connect to.

**Check**

```powershell
$ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
Get-ItemProperty -LiteralPath $ts | Select-Object fDenyTSConnections
Get-ItemProperty -LiteralPath "$ts\WinStations\RDP-Tcp" | Select-Object UserAuthentication, SecurityLayer, MinEncryptionLevel, PortNumber
Get-NetFirewallRule -DisplayGroup 'Remote Desktop' | Where-Object Enabled -eq 'True' |
    Get-NetFirewallAddressFilter | Select-Object InstanceID, RemoteAddress
Get-LocalGroupMember -Group 'Remote Desktop Users'
```

Pass: `UserAuthentication = 1` (NLA), `SecurityLayer = 2` (TLS), `MinEncryptionLevel = 3` (High),
`RemoteAddress` is a management subnet and not `Any`, and the group holds only named groups.
Values set by Group Policy are stored under
`HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` and override these: check both
keys (the section 1 script does).

**Enforce** (Computer Configuration > Administrative Templates > Windows Components > Remote
Desktop Services > Remote Desktop Session Host > Security):

| Policy | Value |
| :--- | :--- |
| Require user authentication for remote connections by using Network Level Authentication | Enabled |
| Require use of specific security layer for remote (RDP) connections | Enabled: SSL |
| Set client connection encryption level | Enabled: High Level |

```powershell
# Limit the built-in RDP firewall rules to the jump-host subnet. Remove -WhatIf to apply.
Set-NetFirewallRule -DisplayGroup 'Remote Desktop' -RemoteAddress '10.0.99.0/24' -WhatIf
```

**Credential protection for RDP sessions**

| Mode | Client command | What it does | Trade-off |
| :--- | :--- | :--- | :--- |
| Remote Credential Guard | `mstsc /remoteGuard` | Kerberos requests are redirected to the client; no reusable credential is left on the remote host | Kerberos only; needs line of sight to a domain controller |
| Restricted Admin | `mstsc /restrictedAdmin` | No credential is sent to the remote host | The session acts as the computer account for onward access and needs membership of the local Administrators group; use it from privileged access workstations |

The remote host accepts both modes when `DisableRestrictedAdmin = 0` under
`HKLM\SYSTEM\CurrentControlSet\Control\Lsa`. Force a mode on clients with Computer Configuration >
Administrative Templates > System > Credentials Delegation > **Restrict delegation of credentials
to remote servers**.

**Rollback:** set the policies to Not Configured. **Drift signal:** successful logon type 10
(event 4624) from an address outside the management subnet; a change to `fDenyTSConnections` or
`UserAuthentication` (section 10); the outside-in scan in
[perimeter firewall hardening, section 8](perimeter-firewall-hardening.md#8-scheduled-outside-in-scan-with-diff).

## 5. Print Spooler and other services

The Print Spooler runs as SYSTEM, loads drivers and exposes RPC interfaces. It has a long
vulnerability history (PrintNightmare, CVE-2021-34527) and its RPC interface can be used to make
a server authenticate to an attacker.

| Role | Spooler setting |
| :--- | :--- |
| Domain controllers, and servers that never print | Service disabled |
| Workstations and servers that print but do not share printers | Policy **Allow Print Spooler to accept client connections** = Disabled (Computer Configuration > Administrative Templates > Printers) |
| Print servers | Patched, tiered as a sensitive server, drivers installed by administrators only |

```powershell
Get-Service -Name Spooler | Select-Object Name, Status, StartType
# Servers that never print. Remove -WhatIf to apply.
Stop-Service -Name Spooler -Force -WhatIf
Set-Service  -Name Spooler -StartupType Disabled -WhatIf
```

Point and Print: keep `RestrictDriverInstallationToAdministrators = 1` under
`HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint` (the default since the
August 2021 updates), so only administrators install printer drivers.

Other services to review. Disable where the role does not need them:

| Service (name) | Why |
| :--- | :--- |
| WebClient (`WebClient`) | WebDAV client; deprecated by Microsoft and not needed on most machines |
| SSDP Discovery (`SSDPSRV`), UPnP Device Host (`upnphost`) | Device discovery not needed on managed networks |
| Fax (`Fax`), Xbox services on business builds | No business use |

**Remote Registry** (`RemoteRegistry`) is the exception: Microsoft's Windows Server guidance says
not to disable it on servers. Restrict who can reach it (firewall, `winreg` key permissions) and
disable it only on workstations. The same guidance says not to disable the WinHTTP Web Proxy
Auto-Discovery Service.

List what is running before deciding:
`Get-CimInstance Win32_Service | Where-Object { $_.State -eq 'Running' } | Select-Object Name, StartMode, StartName, PathName`.
See [Windows services](../../platforms/windows/services.md).

**Rollback:** `Set-Service -Name <name> -StartupType Manual` (or `Automatic` for the Spooler),
then start it. **Drift signal:** the scheduled audit shows a start type other than Disabled.

## 6. PowerShell: remove 2.0, log, constrain

- **PowerShell 2.0** has no script block logging and no AMSI integration: an attacker who can
  start `powershell.exe -Version 2` runs unlogged. Remove the optional feature. Microsoft
  deprecated it in 2017 and removed it from Windows 11, version 24H2 (August 2025 update) and
  Windows Server 2025 (September 2025 update); there, `-Version 2` starts 5.1 instead.
- **Logging:** script block logging (event **4104** in
  `Microsoft-Windows-PowerShell/Operational`) and module logging, set by policy under Computer
  Configuration > Administrative Templates > Windows Components > Windows PowerShell. These
  settings cover Windows PowerShell 5.1. PowerShell 7 has its own policy key
  (`HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore`) and log (`PowerShellCore/Operational`).
- **Constrained Language Mode (CLM)** limits PowerShell to core types and blocks direct .NET,
  COM and Win32 API calls. It is enforced only when an application control policy puts sessions
  into it. Microsoft treats App Control for Business (formerly WDAC) as the security feature;
  AppLocker script rules also trigger it but are defence in depth. The `__PSLockdownPolicy` environment variable is for testing and is not a
  control: a user who can change the variable can remove it.

```powershell
# Check
Get-WindowsOptionalFeature -Online | Where-Object FeatureName -like 'MicrosoftWindowsPowerShellV2*' |
    Select-Object FeatureName, State
$ExecutionContext.SessionState.LanguageMode        # FullLanguage or ConstrainedLanguage

# Enforce: remove the 2.0 engine (no -WhatIf on DISM cmdlets, pilot first)
Get-WindowsOptionalFeature -Online |
    Where-Object { $_.FeatureName -like 'MicrosoftWindowsPowerShellV2*' -and $_.State -eq 'Enabled' } |
    ForEach-Object { Disable-WindowsOptionalFeature -Online -FeatureName $_.FeatureName -NoRestart }
# Windows Server with Server Manager cmdlets: Uninstall-WindowsFeature -Name PowerShell-V2
```

| Setting | Registry (`HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell`) |
| :--- | :--- |
| Turn on PowerShell Script Block Logging | `ScriptBlockLogging\EnableScriptBlockLogging = 1` |
| Turn on Module Logging | `ModuleLogging\EnableModuleLogging = 1`, module names `*` under `ModuleLogging\ModuleNames` |
| Turn on PowerShell Transcription (optional) | `Transcription\EnableTranscripting = 1`, output to a write-only share |

Application control rollout: [AppLocker phased rollout](applocker-deployment-rollout.md) ·
[WDAC and Exploit Guard](../../platforms/windows/wdac-exploit-guard.md).

**Rollback:** `Enable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2 -All`
on builds that still carry it. **Drift signal:** the scheduled audit shows the feature enabled
again; a 4104 event volume that drops to zero for a host. A common hunt, not described in
Microsoft documentation, is engine-start event 400 in the `Windows PowerShell` log reporting
engine version 2.0.

## 7. LSA protection and WDigest

LSA protection runs `lsass.exe` as a protected process, so non-protected processes (including
ones running as administrator) cannot read its memory or inject code. It complements Credential
Guard and does not replace it.

1. **Audit first** for plug-ins and drivers that would be blocked: set `AuditLevel = 8` (DWORD)
   under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution
   Options\LSASS.exe`, restart, and read events **3065** and **3066** in
   `Microsoft-Windows-CodeIntegrity/Operational`.
2. **Enable:** `RunAsPPL` (DWORD) under `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`, then restart.

| `RunAsPPL` | Meaning |
| :--- | :--- |
| `1` | Enabled with a UEFI variable on Secure Boot devices: the setting survives a registry change |
| `2` | Enabled without a UEFI variable (Windows 11 22H2 and later) |
| `0` or absent | Not enabled by this value |

Policy (Windows 11 22H2 and later): Computer Configuration > Administrative Templates > System >
Local Security Authority > **Configures LSASS to run as a protected process**. The policy stores
`RunAsPPL` under `HKLM\SOFTWARE\Policies\Microsoft\Windows\System`.

```powershell
# Check the setting and the result of the last boot
Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name RunAsPPL -ErrorAction SilentlyContinue
Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 12 } |
    Where-Object ProviderName -like '*Wininit*' | Select-Object -First 1 TimeCreated, Message
# Expected: "LSASS.exe was started as a protected process with level: 4"

# WDigest must not cache plaintext passwords (0 or absent on supported Windows)
Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name UseLogonCredential -ErrorAction SilentlyContinue
```

**Rollback:** set `RunAsPPL = 0` and restart. With the UEFI variable (`1`), the registry change
alone is not enough: Microsoft's *LSA Protected Process Opt-out* tool removes the variable.
**Drift signal:** `RunAsPPL` changed or `UseLogonCredential` set to `1` (section 10): either is a
credential-theft precursor and should page someone. Background:
[credential dumping](../../fundamentals/concepts/credential-dumping.md).

## 8. Virtualization-based security and memory integrity

VBS uses the hypervisor to isolate a secure region of memory. **Memory integrity**
(hypervisor-protected code integrity, HVCI) runs kernel-mode code integrity inside it, so
unsigned or tampered drivers do not load and kernel memory cannot be both writable and
executable.

```powershell
$dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard
$dg | Select-Object VirtualizationBasedSecurityStatus, SecurityServicesConfigured, SecurityServicesRunning, AvailableSecurityProperties
```

| Field | Value |
| :--- | :--- |
| `VirtualizationBasedSecurityStatus` | 0 not enabled, 1 enabled but not running, 2 running |
| `SecurityServicesRunning` | 1 Credential Guard, 2 memory integrity |

**Enforce:** Computer Configuration > Administrative Templates > System > Device Guard > **Turn
On Virtualization Based Security**: Enabled, platform security level *Secure Boot* (or *Secure
Boot and DMA Protection*), *Virtualization Based Protection of Code Integrity* = Enabled with
UEFI lock (or without lock during the pilot).

| Registry value (`HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard`) | Value |
| :--- | :--- |
| `EnableVirtualizationBasedSecurity` | `1` |
| `RequirePlatformSecurityFeatures` | `1` Secure Boot, `3` Secure Boot and DMA protection |
| `Scenarios\HypervisorEnforcedCodeIntegrity\Enabled` | `1` |

Incompatible drivers are the usual blocker. Pilot per hardware model, check Windows Security >
Device security > Core isolation details (it reports an incompatible driver), and update or
replace it. Requirements: 64-bit CPU with virtualization extensions and SLAT, UEFI with
[Secure Boot](../../fundamentals/systems/uefi-secure-boot.md), TPM 2.0, and an IOMMU for the DMA
protection option. The policy stores its values under
`HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard`.

**Rollback:** set the policy to Disabled (with UEFI lock, follow Microsoft's documented removal
steps). **Drift signal:** `VirtualizationBasedSecurityStatus` other than 2 in the scheduled audit.

## 9. NTLM: audit, refuse old versions, then restrict

Do this in order. Blocking NTLM before you know who uses it causes outages.

1. **Refuse LM and NTLMv1 now.** Network security: LAN Manager authentication level = *Send
   NTLMv2 response only. Refuse LM & NTLM* (`LmCompatibilityLevel = 5` under
   `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`), and Network security: Do not store LAN Manager
   hash value on next password change = Enabled (`NoLMHash = 1`).
2. **Turn on NTLM auditing** (Security Options, no blocking):

    | Policy (Network security: Restrict NTLM: ...) | Value | Where |
    | :--- | :--- | :--- |
    | Audit Incoming NTLM Traffic | Enable auditing for all accounts | All servers |
    | Audit NTLM authentication in this domain | Enable all | Domain controllers |
    | Outgoing NTLM traffic to remote servers | Audit all | All machines |

3. **Read the log** `Microsoft-Windows-NTLM/Operational` for 30 days: event **8001** (outgoing
   from a client), **8002** (incoming to a server: local accounts and loopback), **8003**
   (incoming to a member server with a domain account), **8004** (domain controller validated an
   NTLM logon: user, client and target server).

    ```powershell
    Get-WinEvent -LogName 'Microsoft-Windows-NTLM/Operational' -MaxEvents 2000 |
        Where-Object Id -in 8001, 8002, 8003, 8004 |
        Group-Object Id, MachineName | Sort-Object Count -Descending | Select-Object Count, Name
    ```

4. **Fix the callers:** connections by IP address instead of name, missing service principal
   names, old appliances, applications with NTLM hard-coded.
5. **Restrict in stages:** add the remaining servers to the *Add remote server exceptions* /
   *Add server exceptions in this domain* lists. Blocking uses three separate policies: for a
   pilot group set *Outgoing NTLM traffic to remote servers* from *Audit all* to *Deny all*,
   *Incoming NTLM traffic* to *Deny all domain accounts* (or *Deny all accounts*), and on domain
   controllers *NTLM authentication in this domain* to one of its *Deny* options. Put privileged
   accounts in **Protected Users** (no NTLM for those accounts).

Until NTLM is gone, the relay mitigations are SMB signing (section 2), LDAP signing and channel
binding ([AD Kerberos and LDAP hardening](ad-kerberos-ldap-hardening.md)) and Extended Protection
for Authentication on IIS, AD CS and Exchange.

**Rollback:** set *Outgoing NTLM traffic to remote servers* back to *Audit all*, *Incoming NTLM
traffic* to *Allow all* and *NTLM authentication in this domain* to *Disable*. **Drift signal:** event 4624 with
`LmPackageName = NTLM V1`; new 8004 sources after the baseline.

## 10. Detect drift

Two layers: run the section 1 audit on a schedule and collect the result, and watch the registry
values that an attacker changes to undo a control.

```powershell
# Scheduled collection: save the section 1 script as a file, write JSON for the SIEM or a file share.
# $rows is the array built by the audit script.
$report = [pscustomobject]@{
    Computer  = $env:COMPUTERNAME
    Collected = (Get-Date).ToUniversalTime().ToString('o')
    Failed    = @($rows | Where-Object { -not $_.Pass } | Select-Object -ExpandProperty Control)
}
$report | ConvertTo-Json -Depth 3
```

Microsoft Defender XDR advanced hunting (registry values changed after the baseline was applied):

```kql
DeviceRegistryEvents
| where Timestamp > ago(7d)
| where ActionType in ("RegistryValueSet", "RegistryValueDeleted")
| where (RegistryKey has_any (@"Control\Lsa", @"Policies\Microsoft\Windows\System") and RegistryValueName in~ ("RunAsPPL", "LmCompatibilityLevel", "DisableRestrictedAdmin"))
    or (RegistryKey has @"SecurityProviders\WDigest" and RegistryValueName =~ "UseLogonCredential")
    or (RegistryKey has_any (@"Control\Terminal Server", @"Windows NT\Terminal Services") and RegistryValueName in~ ("fDenyTSConnections", "UserAuthentication"))
    or (RegistryKey has_any (@"LanmanServer\Parameters", @"LanmanWorkstation\Parameters") and RegistryValueName =~ "RequireSecuritySignature")
    or (RegistryKey has @"Windows NT\DNSClient" and RegistryValueName in~ ("EnableMulticast", "EnableNetbios"))
    or (RegistryKey has_any (@"Control\DeviceGuard", @"Policies\Microsoft\Windows\DeviceGuard") and RegistryValueName in~ ("EnableVirtualizationBasedSecurity", "Enabled", "HypervisorEnforcedCodeIntegrity"))
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData,
          PreviousRegistryValueData, InitiatingProcessFileName, InitiatingProcessAccountName
| order by Timestamp desc
```

Expect hits from Group Policy and Intune processing during rollout; after that, a change made by
any other process is worth a look. The full list of `ActionType` values is in the schema
reference inside the advanced hunting portal. Related queries:
[KQL credential access](../../detection/kql/credential-access.md).

## Delivery: Group Policy, Intune or registry

| Method | Use for | Notes |
| :--- | :--- | :--- |
| Group Policy | Domain-joined machines | Paths are given in each section; link the GPO to a pilot OU first |
| Intune | Entra-joined and hybrid machines | Settings catalog: search for the same policy name (administrative-template settings keep it). The Windows security baseline profile covers many of these; values with no setting can be applied with an Intune remediation script |
| Registry or PowerShell | Standalone machines, images, break-fix | Record the change; a later policy will overwrite it |

Microsoft's security baselines (Security Compliance Toolkit) set most of the values on this page;
compare your GPOs with them using Policy Analyzer.

## Verification checklist

- [ ] The section 1 audit shows every row passing on a pilot machine of each role (workstation,
      member server, domain controller).
- [ ] No event 3000 (SMBv1 access) on file servers for 14 days before SMBv1 was removed.
- [ ] Responder-style test in a lab VLAN: a lookup of a name that does not exist produces no
      LLMNR or NBT-NS query from a hardened client (capture with Wireshark: UDP 5355 and 137),
      and inbound UDP 5353 is dropped on the Domain profile.
- [ ] `nmap -Pn -p 3389` from a user VLAN and from the internet shows RDP filtered; from the
      jump host it is open and a non-NLA client is refused.
- [ ] `powershell.exe -Version 2 -NoProfile -Command "$PSVersionTable.PSVersion.Major"` does not
      return `2` (with the engine removed, current builds start 5.1 instead of failing).
- [ ] Wininit event 12 shows LSASS started as a protected process after the last restart.
- [ ] `Win32_DeviceGuard` reports VBS status 2 and service 2 running on supported hardware.
- [ ] NTLM operational log reviewed; every remaining NTLM caller has an owner and a removal date.
- [ ] The drift query has run for a week with only policy-engine changes.

ATT&CK relevance: these controls limit **T1557.001** (name resolution poisoning and SMB relay),
**T1187** (forced authentication), **T1210** (exploitation of remote services), **T1021.001** and
**T1021.002** (RDP and SMB lateral movement), **T1003.001** (LSASS memory), **T1550.002** (pass
the hash), **T1059.001** (PowerShell) and **T1068** (exploitation for privilege escalation, by
way of vulnerable drivers and the spooler).

## Related

- [Windows CIS ASR and Credential Guard](windows-cis-attack-surface-reduction.md)
- [Windows security baseline (CIS/NIST)](windows-security-baseline.md)
- [Windows LAPS and admin tiering](windows-laps-admin-tiering.md)
- [AD Kerberos and LDAP protocol hardening](ad-kerberos-ldap-hardening.md)
- [AppLocker phased rollout](applocker-deployment-rollout.md)
- [Windows registry security keys](../../references/windows-registry-security-keys.md)
- [SMB lateral movement response](../incident-response/smb-lateral-movement.md)
- [Network device management-plane hardening](network-device-management-plane-hardening.md)

## Sources

- [Microsoft Learn — Detect, enable and disable SMBv1, SMBv2 and SMBv3 in Windows](https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3)
- [Microsoft Learn — Overview of Server Message Block signing in Windows](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing-overview)
- [Microsoft Learn — Control SMB signing behavior](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing)
- [Microsoft Learn — SMB security hardening](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening)
- [Microsoft Learn — Policy CSP: ADMX_DnsClient](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-dnsclient)
- [Microsoft Tech Community (Networking Blog) — mDNS in the Enterprise](https://techcommunity.microsoft.com/blog/networkingblog/mdns-in-the-enterprise/3275777)
- [RFC 4795 — Link-Local Multicast Name Resolution (LLMNR)](https://www.rfc-editor.org/rfc/rfc4795)
- [Microsoft Learn — How to disable HTTP proxy features](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/disable-http-proxy-auth-features)
- [Microsoft Learn — Security guidelines for system services in Windows Server 2016](https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server)
- [Microsoft Learn — Enable Remote Desktop on your PC](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/remote-desktop-allow-access)
- [Microsoft Learn — General Remote Desktop connection troubleshooting](https://learn.microsoft.com/en-us/troubleshoot/windows-server/remote/rdp-error-general-troubleshooting)
- [Microsoft Learn — Policy CSP: ADMX_TerminalServer](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-terminalserver)
- [Microsoft Learn — Remote Credential Guard](https://learn.microsoft.com/en-us/windows/security/identity-protection/remote-credential-guard)
- [Microsoft Support — KB5005652: Manage new Point and Print default driver installation behavior](https://support.microsoft.com/topic/kb5005652-manage-new-point-and-print-default-driver-installation-behavior-cve-2021-34481-873642bf-2634-49c5-a23b-6d8e9a302872)
- [Microsoft Learn — Defender for Identity: identity infrastructure assessments (Print Spooler on domain controllers)](https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/identity-infrastructure#disable-print-spooler-service-on-domain-controllers)
- [Microsoft Learn — about_Language_Modes](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_language_modes)
- [Microsoft Learn — Use App Control to secure PowerShell](https://learn.microsoft.com/en-us/powershell/scripting/security/app-control/application-control)
- [Microsoft Learn — about_Logging (Windows PowerShell 5.1)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging?view=powershell-5.1)
- [Microsoft Support — PowerShell 2.0 removal from Windows](https://support.microsoft.com/topic/fe6d1edc-2ed2-4c33-b297-afe82a64200a)
- [Microsoft Learn — Features removed or no longer developed in Windows client](https://learn.microsoft.com/en-us/windows/whats-new/removed-features)
- [Microsoft Learn — Configure added LSA protection](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection)
- [Microsoft Learn — Policy CSP: LocalSecurityAuthority](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lsa)
- [Microsoft Learn — Enable memory integrity](https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity)
- [Microsoft Learn — Virtualization-based security (VBS) hardware requirements](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-vbs)
- [Microsoft Learn — Network security: LAN Manager authentication level](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level)
- [Microsoft Learn — Network security: Restrict NTLM: Audit incoming NTLM traffic](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-audit-incoming-ntlm-traffic)
- [Microsoft Learn — Network security: Restrict NTLM: Incoming NTLM traffic](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-incoming-ntlm-traffic)
- [Microsoft Learn — Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-outgoing-ntlm-traffic-to-remote-servers)
- [Microsoft Learn — Defender for Identity: configure Windows event collection (event 8004)](https://learn.microsoft.com/en-us/defender-for-identity/deploy/configure-windows-event-collection)
- [Microsoft Learn — Security baselines guide](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/windows-security-baselines)
- [Microsoft Learn — Microsoft Security Compliance Toolkit guide](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/security-compliance-toolkit-10)
- [Microsoft Learn — DeviceRegistryEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table)
