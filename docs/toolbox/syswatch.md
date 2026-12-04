---
title: SysWatch - Live CLI Monitors for Windows (top, iotop, nettop, process and event-log tail)
type: tool
platforms: [Windows, Windows Server]
languages: [PowerShell]
tasks: [Administration, Troubleshooting, Incident Response, Investigation]
category: Tools
tags: [toolbox, top, iotop, nettop, watch, tail, cpu, memory, performance, live response, triage]
aliases: [top for windows, powershell top, Watch-SystemTop, Watch-ProcessIo, Watch-NetConnection, Watch-ProcessStart, Watch-EventLog, Watch-Command, Get-SystemSummary, htop windows, watch command windows, tail event log]
difficulty: basic
verified: true
last_verified: 2026-12-03
---

# SysWatch - Live CLI Monitors for Windows

Windows has no `top`. Task Manager and Resource Monitor need a desktop; over SSH, WinRM or a serial console you are left with one-shot commands. `SysWatch.psm1` is one module file that adds the refreshing views an administrator or responder expects at a prompt.

| Command | Alias | Linux equivalent | What it shows |
| --- | --- | --- | --- |
| [`Watch-SystemTop`](#watch-systemtop) | `top` | `top` | Total CPU, memory and commit, plus the top N processes by CPU and by memory |
| [`Watch-ProcessIo`](#watch-processio) | `iotop` | `iotop` | Top N processes by I/O bytes per second |
| [`Watch-NetConnection`](#watch-netconnection) | `nettop` | `watch ss -tnp` | Established TCP connections with owning process, newest first |
| [`Watch-ProcessStart`](#watch-processstart) | `pswatch` | `execsnoop` | A line for every process that starts (and exits), with triage flags |
| [`Watch-EventLog`](#watch-eventlog) | `evtail` | `tail -f`, `journalctl -f` | New events from one or more event logs as they are written |
| [`Watch-Command`](#watch-command) | `watch` | `watch` | Any script block, re-run on an interval and redrawn in place |
| [`Get-SystemSummary`](#get-systemsummary) | `sysinfo` | `uptime; free -h; df -h` | One-shot OS, uptime, CPU, memory, disks, addresses, pending reboot |

All of them:

- are **read-only** - CIM, NetTCPIP and event-log queries only; nothing is changed and nothing is written to disk
- run on **Windows PowerShell 5.1 and PowerShell 7** on Windows, with no dependencies
- work **without elevation** for CPU, memory, I/O and connections (command lines and owners of other users' processes, and the Security log, need an elevated session)
- use no `Add-Type` and no `Invoke-Expression` - no compiler run and no temporary files, which matters on a host under investigation
- draw on a console by default and return **objects** with `-AsObject`, so the same command feeds `Export-Csv` or `ConvertTo-Json`

## Load it

```powershell
Import-Module .\scripts\powershell\SysWatch\SysWatch.psm1
top
```

To have the commands in every session, add the import to your profile:

```powershell
Add-Content -Path $PROFILE -Value 'Import-Module C:\Tools\SysWatch\SysWatch.psm1'
```

On a remote host, copy the single file and import it in the session:

```powershell
$session = New-PSSession -ComputerName SRV01
Copy-Item -Path .\scripts\powershell\SysWatch\SysWatch.psm1 -Destination C:\Windows\Temp\ -ToSession $session
Invoke-Command -Session $session -ScriptBlock {
    Import-Module C:\Windows\Temp\SysWatch.psm1
    Watch-SystemTop -Count 1 -AsObject
}
```

!!! note "Display and remoting"
    The in-place redraw needs a real console window (Windows Terminal, the classic console, an SSH session). Inside `Invoke-Command`, the ISE, or when output is redirected, each refresh is written as plain text lines instead - use `-Count` to limit it, or `-AsObject` to get data.

Stop any live view with **q**, **Esc** or **Ctrl+C**.

## Watch-SystemTop

**Problem it solves:** "what is eating this machine?" in one screen, without Task Manager.

```text
top  SRV01  2026-12-03 18:37:14  up 3d 04:12  procs 213  every 2s  q / Ctrl+C = quit
CPU     [######..................................]  14.5 %   16 logical processors
MEMORY  [################........................]  39.7 %   19.0 GB / 47.8 GB
COMMIT  [######################..................]  54.4 %   27.7 GB / 50.8 GB

TOP 5 BY CPU
    PID  NAME                              CPU %      MEMORY  THREADS  HANDLES
  12700  sqlservr                            9.9      4.1 GB       84     1673
   8064  WmiPrvSE                            1.1     29.7 MB       11      519
  ...

TOP 5 BY MEMORY
    PID  NAME                              CPU %      MEMORY  THREADS  HANDLES
  12700  sqlservr                            9.9      4.1 GB       84     1673
  ...
```

| | |
| --- | --- |
| Inputs | `-Top` (default 5), `-IntervalSeconds` (default 2), `-Count` (0 = until stopped), `-AsObject` |
| Output | Display, or with `-AsObject` one row per ranked process: TimestampUtc, ComputerName, TotalCpuPercent, TotalMemoryPercent, MemoryUsedBytes, MemoryTotalBytes, Category, Rank, ProcessId, Name, CpuPercent, MemoryBytes, WorkingSetBytes, ThreadCount, HandleCount |
| Requirements | None |

```powershell
top                                   # top 5 by CPU and by memory, every 2 s
top -Top 10 -IntervalSeconds 5
# Five minutes of evidence for a ticket: one sample every 10 s, straight to CSV
Watch-SystemTop -Count 30 -IntervalSeconds 10 -AsObject | Export-Csv .\top.csv -NoTypeInformation
```

How to read it:

- **CPU %** is the average over the refresh interval as a share of the whole machine: 100 % means every logical processor is busy. A single-threaded process pinned at one core shows `100 / logical processors` (6.3 % on 16).
- **Total CPU** is 100 minus the Idle process share, so it also counts processes that started and exited inside the interval.
- **MEMORY** per process is the *private working set* - the figure in Task Manager's Memory column. `WorkingSetBytes` (private + shared) is in the object output.
- **COMMIT** is committed virtual memory against the commit limit (RAM + page files). A machine can have free RAM and still fail allocations when commit is near 100 %.
- Colors: green below 70 %, yellow from 70 %, red from 90 %.

The header can read lower than Task Manager on modern CPUs. Task Manager shows *processor utility*, which scales with clock frequency (turbo); this tool reports *processor time*, the share of time the processors were not idle.

## Watch-ProcessIo

**Problem it solves:** the disk light is solid, or the uplink is saturated - which process is it?

| | |
| --- | --- |
| Inputs | `-Top` (default 10), `-SortBy` Total, Read, Write or Other, `-IntervalSeconds`, `-Count`, `-AsObject` |
| Output | Display, or rows: TimestampUtc, ComputerName, Rank, ProcessId, Name, ReadBytesPerSec, WriteBytesPerSec, OtherBytesPerSec, TotalBytesPerSec, CpuPercent |
| Requirements | None |

```powershell
iotop
iotop -SortBy Write -Top 5
Watch-ProcessIo -Count 60 -AsObject | Where-Object WriteBytesPerSec -gt 50MB
```

The counters cover **all** I/O a process issues - file, network and device - not only disk. That makes this view useful in an incident: a process that is encrypting files, building an archive or uploading data shows up as a sustained high rate, whichever of those it is. Confirm what it is touching with [Watch-NetConnection](#watch-netconnection) and the process command line.

## Watch-NetConnection

**Problem it solves:** `netstat -ano` is a snapshot with PIDs only. This is a live view with process names, newest connections on top, and new ones highlighted.

| | |
| --- | --- |
| Inputs | `-ProcessName` (wildcards), `-RemotePort`, `-IncludeLoopback`, `-IntervalSeconds`, `-Count`, `-AsObject` |
| Output | Display, or a change log: TimestampUtc, ComputerName, Event (`Existing`, `Opened`, `Closed`), ProcessId, ProcessName, LocalAddress, LocalPort, RemoteAddress, RemotePort, CreationTime |
| Requirements | NetTCPIP module (Windows 8 / Server 2012 and later) |

```powershell
nettop                                          # everything except loopback
nettop -ProcessName powershell* -IntervalSeconds 1
# Log lateral-movement ports for the length of a containment window
Watch-NetConnection -RemotePort 445, 3389, 5985, 5986 -AsObject | Export-Csv .\lateral.csv -NoTypeInformation
```

With `-AsObject` the first refresh emits one `Existing` row per connection, then one `Opened` or `Closed` row per change - a timeline you can sort and join with other evidence. A regular `Opened` / `Closed` rhythm to one address from one process is what beaconing looks like here.

For listeners rather than connections, use [Get-ListeningPorts](powershell.md#get-listeningports).

## Watch-ProcessStart

**Problem it solves:** see what a login script, installer, scheduled task or suspicious document actually launches, as it happens.

```text
TIME     EVENT     PID    PPID  NAME                   PARENT                 FLAGS / COMMAND LINE
18:35:31 START   32400   40212  powershell.exe         WINWORD.EXE            [ScriptHost,Encoded] <CORP\alice> "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -w hidden -enc ...
18:35:31 START   43948   40212  PING.EXE               cmd.exe                <CORP\alice> "C:\Windows\system32\PING.EXE" -n 4 10.0.0.5
18:35:34 EXIT    43948   40212  PING.EXE               cmd.exe                "C:\Windows\system32\PING.EXE" -n 4 10.0.0.5
```

| | |
| --- | --- |
| Inputs | `-IntervalSeconds` (default 1), `-DurationSeconds` (0 = until stopped), `-IncludeExit`, `-IncludeUser`, `-AsObject` |
| Output | Text lines, or objects: TimestampUtc, ComputerName, Event, ProcessId, ParentProcessId, Name, ParentName, User, Flags, ExecutablePath, CommandLine |
| Flags | `UserWritablePath` (runs from AppData, Temp, Downloads, Public or ProgramData), `ScriptHost` (PowerShell, cmd, wscript, mshta, rundll32, regsvr32 and similar), `Encoded` (`-EncodedCommand` or `FromBase64String`), `Network` (URL on the command line) |
| Requirements | Elevated to see command lines and owners of other users' processes |

```powershell
pswatch
pswatch -IncludeUser -IncludeExit
Watch-ProcessStart -DurationSeconds 600 -IncludeUser -AsObject | Where-Object Flags
```

!!! warning "Polling, not tracing"
    The process list is compared once per interval. A process that starts **and exits** between two polls is not reported. For a complete record enable process-creation auditing (Security event 4688 with command line) or Sysmon event 1, and follow that log with `Watch-EventLog`. A flag is a reason to look, not a verdict - updaters and management agents trip them too.

The parent name is shown only when the parent is older than the child, so a recycled PID is not reported as a false parent - the same rule as [Get-ProcessTree](powershell.md#get-processtree).

## Watch-EventLog

**Problem it solves:** `tail -f` for event logs. Event Viewer needs a refresh click; `Get-WinEvent` is one-shot.

| | |
| --- | --- |
| Inputs | `-LogName` (default System, Application), `-Id`, `-Tail` (existing events to show first, default 5), `-IntervalSeconds`, `-DurationSeconds`, `-AsObject` |
| Output | Text lines (time, log, ID, level, provider, start of the message), or objects with the full message: TimestampUtc, ComputerName, LogName, Id, Level, ProviderName, RecordId, Message |
| Requirements | Elevated for the Security log and some operational logs |

```powershell
evtail                                                          # System + Application
evtail -LogName Security -Id 4624, 4625, 4688 -Tail 0           # logons and process creation, new events only
evtail -LogName System -Id 7045, 7040                           # service installed / start type changed
Watch-EventLog -LogName 'Microsoft-Windows-Sysmon/Operational' -Id 1, 3 -AsObject | ConvertTo-Json -Depth 3
```

New events are found by `EventRecordID` greater than the last one seen, so nothing is repeated or skipped when several events share a timestamp. Events from several logs are merged in time order.

## Watch-Command

**Problem it solves:** turns any one-shot command into a live view, like `watch` on Linux.

| | |
| --- | --- |
| Inputs | `-ScriptBlock` (positional), `-IntervalSeconds` (default 2), `-Count` |
| Output | The script block's output, redrawn in place. A failing command shows `ERROR: ...` and the watch continues. |
| Requirements | Whatever the script block needs |

```powershell
watch { Get-Service Spooler, WinRM | Format-Table Name, Status }
watch -IntervalSeconds 5 { Get-ChildItem C:\inetpub\logs -Recurse -File | Sort-Object LastWriteTime -Descending | Select-Object -First 10 }
watch { Get-SmbSession | Format-Table ClientComputerName, ClientUserName, NumOpens }
watch { Get-ScheduledTask -TaskPath \ | Format-Table TaskName, State }
```

The script block runs in your session with your rights. `Watch-Command` itself changes nothing - but it will happily re-run a command that does, so keep the block read-only.

## Get-SystemSummary

**Problem it solves:** the first command on a host you have just connected to.

| | |
| --- | --- |
| Inputs | `-SampleSeconds` (CPU sample length, default 1), `-AsText` |
| Output | One object: TimestampUtc, ComputerName, OperatingSystem, OsVersion, LastBootUpTime, Uptime, LogicalProcessors, CpuPercent, MemoryTotalBytes, MemoryUsedBytes, MemoryPercent, CommitUsedBytes, CommitLimitBytes, CommitPercent, ProcessCount, IPv4Addresses, PendingReboot, PendingRebootReasons, Disks |
| Requirements | None |

```powershell
sysinfo -AsText
Get-SystemSummary | ConvertTo-Json -Depth 3
(Get-SystemSummary).Disks | Where-Object FreePercent -lt 15
```

```text
SRV01  Microsoft Windows Server 2022 Standard 10.0.20348  up 3d 04:12  (boot 2026-11-30 14:25)
CPU     [###...........................]   8.9 %   16 logical processors, 213 processes
MEMORY  [############..................]  39.5 %   18.9 GB / 47.8 GB
COMMIT  [################..............]  54.2 %   27.6 GB / 50.8 GB
DISK C: [##########################....]  87.3 %   118.6 GB free of 930.4 GB
IPV4    10.20.30.40
REBOOT  pending: WindowsUpdate
```

`PendingRebootReasons` lists which marker is set: `ComponentBasedServicing`, `WindowsUpdate` or `PendingFileRename`. The last one is also left by ordinary installers and updaters, so on its own it is a weak signal.

## Security considerations

- **Read-only by design.** The module calls no state-changing cmdlet. The Pester suite asserts it contains no `Add-Type`, `Invoke-Expression` or `Write-Host`.
- **Output is case data.** Command lines, usernames, remote addresses and event messages can contain secrets and personal data. Store `-AsObject` exports with the case, not in a shared folder.
- **Live tools change the host a little.** Each refresh is a WMI query served by `WmiPrvSE.exe`, which will appear in its own top list. On a host where memory or disk evidence matters, collect that first - see [Endpoint Triage](../tasks/incident-response/endpoint-triage.md) for the order of volatility.
- **A live view is not a log.** Polling misses anything shorter than the interval. Use these commands to look; use auditing, Sysmon and EDR telemetry to prove.

## How it works

One query per refresh against `Win32_PerfRawData_PerfProc_Process` returns cumulative CPU time, working set and I/O byte counters for every process. Two samples are subtracted and divided by the elapsed time from the sample's own 100 ns timestamp. Raw counters are used instead of `Get-Counter` or the formatted WMI classes because they are not localised (counter paths are translated on non-English Windows), they are readable by a standard user for every process, and the result is an exact average over the interval. A PID that changes name between two samples is treated as a new process.

Tests: `tests/powershell/SysWatch.Tests.ps1` - the rate maths on synthetic samples, the formatting and diff helpers, and a read-only smoke run of every command.

Related: [High CPU Troubleshooting](../tasks/troubleshooting/high-cpu-troubleshooting.md) · [Performance & Resource Auditing](../tasks/administration/performance-resource-auditing.md) · [Windows processes](../platforms/windows/processes.md) · [Windows event logs](../platforms/windows/event-logs.md) · [Suspicious Process](../tasks/incident-response/suspicious-process.md) · [Network Investigation](../tasks/investigation/network-investigation.md) · [PowerShell Toolbox](powershell.md)

[Download SysWatch.psm1](../../scripts/powershell/SysWatch/SysWatch.psm1)

??? abstract "Source"

    ```powershell
    --8<-- "powershell/SysWatch/SysWatch.psm1"
    ```
