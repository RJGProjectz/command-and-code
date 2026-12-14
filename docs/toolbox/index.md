---
title: Toolbox
type: index
---

# Toolbox

The **operational layer** of Command & Code: reusable scripts that live in the repository's `scripts/` folder and are documented here.

Each tool page explains purpose, the problem it solves, inputs, outputs, dependencies, usage, security considerations and related knowledge — and embeds the source so it is readable offline.

| Tool | Language | Purpose |
| --- | --- | --- |
| [Get-ListeningPorts](powershell.md#get-listeningports) | PowerShell | Listeners with process path, command line and owner |
| [Get-ProcessTree](powershell.md#get-processtree) | PowerShell | Ancestors and descendants of a PID, PID-reuse safe |
| [Get-RecentLogons](powershell.md#get-recentlogons) | PowerShell | Flattened 4624/4625 logon history |
| [Get-PersistenceSnapshot](powershell.md#get-persistencesnapshot) | PowerShell | Run keys, tasks, services, Winlogon, IFEO, startup, WMI — flagged |
| [Invoke-EndpointTriage](powershell.md#invoke-endpointtriage) | PowerShell | Full Windows first-response collection with hash manifest |
| [SysWatch](syswatch.md) | PowerShell | Live monitors: `top`, `iotop`, `nettop`, process-start and event-log tail, `watch`, system summary |
| [get-listening-ports.sh](bash.md#get-listening-portssh) | Bash | Listeners with binary path, user, deleted/tmp flags |
| [get-process-tree.sh](bash.md#get-process-treesh) | Bash | Ancestors and descendants of a PID |
| [linux-triage.sh](bash.md#linux-triagesh) | Bash | Full Linux first-response collection with hash manifest |
| [decode-powershell.py](python.md#decode-powershellpy) | Python | Decode `-EncodedCommand` payloads and nested base64 |
| [api-query.py](python.md#api-querypy) | Python | Paginated API export (Graph, SentinelOne, …) to JSONL/CSV |

## Adding a tool

1. Put the script in `scripts/<language>/` using the [PowerShell](../languages/powershell/automation.md#script-template), [Bash](../languages/bash/automation.md#script-template) or [Python](../languages/python/logging-automation.md#script-template) template.
2. Document it on the matching toolbox page: problem, inputs, outputs, dependencies, usage, security considerations, related entries.
3. Embed the source with `--8<-- "<language>/<file>"` inside a collapsible block.
4. Run `python tools/cc.py code` — the script must parse cleanly.

## All tool pages

<!-- cc:index type="tool" -->
| Entry | Type | Platforms | Languages | Tasks |
| --- | --- | --- | --- | --- |
| [AD Environment Posture Audit - STIG / CIS / Best-Practice Crosswalk](../tasks/assurance/ad-environment-posture-audit.md) | Tool | Windows Server, Active Directory | PowerShell | Assurance, Hardening |
| [API Surface Recon Tool (scope- and rate-limit-aware)](../offensive/api-surface-recon-tool.md) | Tool | Linux | Bash | Assessment |
| [Bash Toolbox](bash.md) | Tool | Linux | Bash | Automation, Incident Response, Forensics, Investigation |
| [CIS Block Monitor (Windows and Linux)](../tasks/hardening/cis-block-monitor.md) | Tool | Windows, Linux | PowerShell, Bash | Hardening, Detection Engineering, Assurance |
| [Command & Code CLI Lookup Utility](lookup.md) | Tool | Windows, Linux | Python | Administration, Investigation |
| [Linux CIS Benchmark Audit Tool (Ubuntu 24.04, RHEL 9)](../tasks/hardening/linux-cis-audit-tool.md) | Tool | Linux | Bash | Hardening, Assurance, Administration |
| [Passive Web OSINT Tool (one or many targets)](../offensive/passive-web-osint.md) | Tool | Linux | Bash | Assessment |
| [Posture Audit - One-Command Workstation, Server & AD Config Posture](../tasks/assurance/posture-audit.md) | Tool | Windows, Windows Server, Active Directory | PowerShell | Assurance, Hardening, Administration |
| [PowerShell Toolbox](powershell.md) | Tool | Windows, Windows Server | PowerShell | Automation, Incident Response, Forensics, Investigation |
| [Python Toolbox](python.md) | Tool | Windows, Linux, Microsoft 365, SentinelOne | Python | Automation, Incident Response, Investigation |
| [Service Account Audit (Windows, Active Directory, Linux)](../tasks/assurance/service-account-audit.md) | Tool | Windows, Windows Server, Active Directory, Linux | PowerShell, Bash | Assurance, Hardening, Administration |
| [SysWatch - Live CLI Monitors for Windows (top, iotop, nettop, process and event-log tail)](syswatch.md) | Tool | Windows, Windows Server | PowerShell | Administration, Troubleshooting, Incident Response, Investigation |
| [Windows 11 CIS Benchmark Audit Tool (L1 / L2)](../tasks/hardening/windows-11-cis-audit-tool.md) | Tool | Windows | PowerShell | Hardening, Assurance, Administration |
| [Windows Server CIS Benchmark Audit (Member Server / Domain Controller)](../tasks/hardening/windows-server-cis-audit-tool.md) | Tool | Windows Server, Active Directory | PowerShell, Python | Hardening, Assurance, Administration |

<!-- /cc:index -->
