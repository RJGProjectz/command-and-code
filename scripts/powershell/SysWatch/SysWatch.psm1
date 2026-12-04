<#
.SYNOPSIS
    Live, refreshing command-line monitors for Windows: top, iotop, nettop, process and event-log tails.

.DESCRIPTION
    Script Name   : SysWatch.psm1
    Purpose       : Windows has no built-in top. This module adds the live views a system
                    administrator or incident responder reaches for at a prompt:
                      Watch-SystemTop      (top)      total CPU / memory + top N processes by each
                      Watch-ProcessIo      (iotop)    top N processes by I/O bytes per second
                      Watch-NetConnection  (nettop)   established TCP connections, newest first
                      Watch-ProcessStart   (pswatch)  stream of process starts (and exits)
                      Watch-EventLog       (evtail)   tail -f for Windows event logs
                      Watch-Command        (watch)    re-run any script block on an interval
                      Get-SystemSummary    (sysinfo)  one-shot uptime / CPU / memory / disk summary
    Inputs        : See each function. Every Watch-* function takes -AsObject to emit objects
                    instead of drawing, so the same command can feed Export-Csv or ConvertTo-Json.
    Outputs       : Console display by default; [PSCustomObject] rows with -AsObject.
    Security      : Security Domain: Operations. Read-only: only CIM, NetTCPIP and event-log
                    queries; nothing on the host is changed and nothing is written to disk.
                    No Add-Type (no compiler run, no temp files) and no Invoke-Expression, so it
                    is quiet on a host under investigation. Process counters come from
                    Win32_PerfRawData_PerfProc_Process, which a standard user can read for every
                    process; command lines, owners and the Security log need an elevated session.
    Author        : RJGProjectz
    Version       : 1.0.0
    Created       : 2026-12-04T00:30:00Z
    Last Modified : 2026-12-04T00:30:00Z
    KB Article    : docs/toolbox/syswatch.md
    Source Repo   : https://learn.microsoft.com/windows/win32/cimwin32prov/win32-process
                    https://learn.microsoft.com/windows/win32/wmisdk/wmi-performance-counter-types
                    https://learn.microsoft.com/powershell/module/nettcpip/get-nettcpconnection
                    https://learn.microsoft.com/powershell/module/microsoft.powershell.diagnostics/get-winevent

.EXAMPLE
    Import-Module .\SysWatch.psm1
    top

.EXAMPLE
    Watch-SystemTop -Top 10 -IntervalSeconds 5 -Count 12 -AsObject | Export-Csv top.csv -NoTypeInformation

.EXAMPLE
    Watch-ProcessStart -IncludeUser -AsObject | Where-Object Flags
#>

#Requires -Version 5.1

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$script:InvariantCulture = [System.Globalization.CultureInfo]::InvariantCulture
$script:LastFrameLineCount = 0
$script:LastConsoleSize = ''

# ---------------------------------------------------------------------------------------------
# Console helpers
# ---------------------------------------------------------------------------------------------

function Test-InteractiveConsole {
    <# True when there is a real console window to draw on (false in ISE, remoting and redirects). #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        if ([Console]::IsOutputRedirected) { return $false }
        return ([Console]::WindowWidth -gt 0 -and [Console]::WindowHeight -gt 0)
    }
    catch {
        return $false
    }
}

function New-FrameLine {
    <# One display line: text plus an optional console color name. #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds an in-memory object')]
    [CmdletBinding()]
    param(
        [AllowEmptyString()][string]$Text = '',
        [string]$Color = ''
    )

    [PSCustomObject]@{ Text = $Text; Color = $Color }
}

function Show-ConsoleFrame {
    <#
        Paints a full frame. On a real console the cursor goes back to the top-left and every
        row is overwritten in place, which avoids the flicker of Clear-Host. Without a console
        (redirect, remoting, ISE) the lines go to the pipeline as plain text instead.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Line,
        [bool]$Interactive
    )

    if (-not $Interactive) {
        foreach ($frameLine in $Line) { Write-Output ([string]$frameLine.Text) }
        Write-Output ''
        return
    }

    $width = [Math]::Max(20, [Console]::WindowWidth - 1)
    $height = [Math]::Max(5, [Console]::WindowHeight - 1)

    # A resized window leaves stale characters behind; start from a blank screen again.
    $consoleSize = "$width x $height"
    if ($consoleSize -ne $script:LastConsoleSize) {
        [Console]::Clear()
        $script:LastConsoleSize = $consoleSize
    }

    [Console]::SetCursorPosition(0, 0)
    for ($row = 0; $row -lt $height; $row++) {
        $text = ''
        $color = ''
        if ($row -lt $Line.Count) {
            $text = [string]$Line[$row].Text
            $color = [string]$Line[$row].Color
        }
        if ($text.Length -gt $width) { $text = $text.Substring(0, $width) }

        if ($color) { [Console]::ForegroundColor = [ConsoleColor]$color }
        [Console]::Write($text.PadRight($width))
        if ($color) { [Console]::ResetColor() }
        if ($row -lt ($height - 1)) { [Console]::WriteLine() }
    }
    $script:LastFrameLineCount = [Math]::Min($Line.Count, $height)
}

function Enter-ConsoleFrame {
    <# Prepares the console for in-place redraws. #>
    [CmdletBinding()]
    param([bool]$Interactive)

    if (-not $Interactive) { return }
    $script:LastConsoleSize = ''
    $script:LastFrameLineCount = 0
    [Console]::CursorVisible = $false
    [Console]::Clear()
}

function Exit-ConsoleFrame {
    <# Puts the cursor below the last frame and makes it visible again. Safe to call from finally. #>
    [CmdletBinding()]
    param([bool]$Interactive)

    if (-not $Interactive) { return }
    try {
        [Console]::ResetColor()
        $row = [Math]::Min($script:LastFrameLineCount, [Console]::BufferHeight - 1)
        [Console]::SetCursorPosition(0, $row)
        [Console]::CursorVisible = $true
    }
    catch {
        Write-Verbose "Console restore skipped: $($_.Exception.Message)"
    }
}

function Wait-RefreshInterval {
    <#
        Sleeps for the refresh interval in short slices so a key press is noticed quickly.
        Returns $false when the user pressed q or Esc (stop), otherwise $true (continue).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][double]$Seconds,
        [bool]$Interactive
    )

    $deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($Interactive) {
            try {
                while (-not [Console]::IsInputRedirected -and [Console]::KeyAvailable) {
                    $keyInfo = [Console]::ReadKey($true)
                    if ($keyInfo.Key -eq [ConsoleKey]::Q -or $keyInfo.Key -eq [ConsoleKey]::Escape) { return $false }
                }
            }
            catch {
                Write-Verbose "Key polling unavailable: $($_.Exception.Message)"
            }
        }
        Start-Sleep -Milliseconds 100
    }
    return $true
}

# ---------------------------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------------------------

function Format-ByteSize {
    <# 1536 -> '1.5 KB'. Invariant culture so logs and tests look the same on every locale. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory = $true)][double]$Bytes)

    $units = @('B', 'KB', 'MB', 'GB', 'TB', 'PB')
    $value = [Math]::Max(0.0, $Bytes)
    $unitIndex = 0
    while ($value -ge 1024 -and $unitIndex -lt ($units.Count - 1)) {
        $value = $value / 1024
        $unitIndex++
    }
    $format = if ($unitIndex -eq 0) { '{0:N0} {1}' } else { '{0:N1} {1}' }
    return [string]::Format($script:InvariantCulture, $format, $value, $units[$unitIndex])
}

function Format-PercentBar {
    <# 50 percent at width 10 -> '[#####.....]'. #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][double]$Percent,
        [ValidateRange(4, 200)][int]$Width = 40
    )

    $bounded = [Math]::Min(100.0, [Math]::Max(0.0, $Percent))
    $filled = [int][Math]::Round($bounded / 100 * $Width)
    return '[' + ('#' * $filled) + ('.' * ($Width - $filled)) + ']'
}

function Format-Number {
    <# Fixed-decimal number with invariant culture. #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][double]$Value,
        [ValidateRange(0, 6)][int]$Decimals = 1
    )

    return $Value.ToString("F$Decimals", $script:InvariantCulture)
}

function Format-TimeSpanText {
    <# 3 days 4 h 12 min -> '3d 04:12'. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory = $true)][TimeSpan]$TimeSpan)

    if ($TimeSpan.TotalSeconds -lt 0) { $TimeSpan = [TimeSpan]::Zero }
    if ($TimeSpan.TotalHours -ge 24) {
        return ('{0}d {1:00}:{2:00}' -f [int][Math]::Floor($TimeSpan.TotalDays), $TimeSpan.Hours, $TimeSpan.Minutes)
    }
    if ($TimeSpan.TotalMinutes -ge 60) {
        return ('{0:00}:{1:00}:{2:00}' -f $TimeSpan.Hours, $TimeSpan.Minutes, $TimeSpan.Seconds)
    }
    return ('{0:00}:{1:00}' -f $TimeSpan.Minutes, $TimeSpan.Seconds)
}

function Get-LoadColor {
    <# Traffic-light color for a utilisation percentage. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory = $true)][double]$Percent)

    if ($Percent -ge 90) { return 'Red' }
    if ($Percent -ge 70) { return 'Yellow' }
    return 'Green'
}

function Limit-Text {
    <# Truncates to a column width and marks the cut with '~'. #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()][AllowEmptyString()][string]$Text,
        [Parameter(Mandatory = $true)][ValidateRange(2, 4000)][int]$Width
    )

    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $singleLine = ($Text -replace '\s+', ' ').Trim()
    if ($singleLine.Length -le $Width) { return $singleLine }
    return $singleLine.Substring(0, $Width - 1) + '~'
}

function Get-UtcTimestamp {
    <# ISO 8601 UTC timestamp, the format used across the repository. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([DateTime]$Time = [DateTime]::UtcNow)

    return $Time.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', $script:InvariantCulture)
}

# ---------------------------------------------------------------------------------------------
# Sampling: one CIM query per refresh gives CPU, memory and I/O for every process
# ---------------------------------------------------------------------------------------------

function Get-ProcessPerfSample {
    <#
        Raw (cumulative) per-process counters keyed by PID. Raw counters are used instead of the
        formatted class or Get-Counter because (a) they are not localised, (b) they are readable
        without elevation for every process, and (c) two raw samples give an exact average over
        the interval rather than an instantaneous reading.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    $properties = @(
        'Name', 'IDProcess', 'PercentProcessorTime', 'Timestamp_Sys100NS', 'WorkingSet', 'WorkingSetPrivate',
        'IOReadBytesPersec', 'IOWriteBytesPersec', 'IOOtherBytesPersec', 'ThreadCount', 'HandleCount'
    )
    $rows = Get-CimInstance -ClassName Win32_PerfRawData_PerfProc_Process -Property $properties

    $sample = @{}
    foreach ($row in $rows) {
        # _Total shares PID 0 with Idle; Idle is kept because total CPU is derived from it.
        if ($row.Name -eq '_Total') { continue }

        $sample[[int]$row.IDProcess] = [PSCustomObject]@{
            ProcessId              = [int]$row.IDProcess
            # Instances are named 'chrome#3' (or 'chrome_1234' with ProcessNameFormat=2).
            Name                   = ([string]$row.Name -replace '#\d+$', '') -replace ('_' + [string]$row.IDProcess + '$'), ''
            CpuTime100ns           = [double]$row.PercentProcessorTime
            Timestamp100ns         = [double]$row.Timestamp_Sys100NS
            WorkingSetBytes        = [double]$row.WorkingSet
            PrivateWorkingSetBytes = [double]$row.WorkingSetPrivate
            ReadBytes              = [double]$row.IOReadBytesPersec
            WriteBytes             = [double]$row.IOWriteBytesPersec
            OtherBytes             = [double]$row.IOOtherBytesPersec
            ThreadCount            = [int]$row.ThreadCount
            HandleCount            = [int]$row.HandleCount
        }
    }
    return $sample
}

function ConvertTo-ProcessRate {
    <#
        Turns two raw samples into per-process rates. CPU is normalised to the whole machine
        (100 % = every logical processor busy), the way Task Manager shows it. Total CPU is
        100 minus the Idle process share, so it also counts processes that started and exited
        between the two samples.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Previous,
        [Parameter(Mandatory = $true)][hashtable]$Current,
        [Parameter(Mandatory = $true)][ValidateRange(1, 4096)][int]$LogicalProcessorCount
    )

    $processes = [System.Collections.Generic.List[object]]::new()
    $idlePercent = $null
    $summedPercent = 0.0

    foreach ($entry in $Current.Values) {
        $cpuPercent = 0.0
        $readRate = 0.0
        $writeRate = 0.0
        $otherRate = 0.0

        $earlier = $null
        if ($Previous.ContainsKey($entry.ProcessId)) { $earlier = $Previous[$entry.ProcessId] }

        # A different name on the same PID means the PID was reused: treat it as a new process.
        if ($null -ne $earlier -and $earlier.Name -eq $entry.Name) {
            $elapsed100ns = $entry.Timestamp100ns - $earlier.Timestamp100ns
            if ($elapsed100ns -gt 0) {
                $cpuDelta = $entry.CpuTime100ns - $earlier.CpuTime100ns
                if ($cpuDelta -gt 0) { $cpuPercent = $cpuDelta / $elapsed100ns * 100 / $LogicalProcessorCount }

                $elapsedSeconds = $elapsed100ns / 1e7
                $readRate = [Math]::Max(0.0, ($entry.ReadBytes - $earlier.ReadBytes) / $elapsedSeconds)
                $writeRate = [Math]::Max(0.0, ($entry.WriteBytes - $earlier.WriteBytes) / $elapsedSeconds)
                $otherRate = [Math]::Max(0.0, ($entry.OtherBytes - $earlier.OtherBytes) / $elapsedSeconds)
            }
        }

        if ($entry.ProcessId -eq 0) {
            $idlePercent = $cpuPercent
            continue
        }

        $summedPercent += $cpuPercent
        $processes.Add([PSCustomObject]@{
            ProcessId              = $entry.ProcessId
            Name                   = $entry.Name
            CpuPercent             = [Math]::Round([Math]::Min(100.0, $cpuPercent), 1)
            PrivateWorkingSetBytes = [long]$entry.PrivateWorkingSetBytes
            WorkingSetBytes        = [long]$entry.WorkingSetBytes
            ReadBytesPerSec        = [long]$readRate
            WriteBytesPerSec       = [long]$writeRate
            OtherBytesPerSec       = [long]$otherRate
            ThreadCount            = $entry.ThreadCount
            HandleCount            = $entry.HandleCount
        })
    }

    $totalPercent = if ($null -ne $idlePercent) { 100.0 - $idlePercent } else { $summedPercent }
    $totalPercent = [Math]::Round([Math]::Min(100.0, [Math]::Max(0.0, $totalPercent)), 1)

    return [PSCustomObject]@{
        TotalCpuPercent = $totalPercent
        Processes       = $processes.ToArray()
    }
}

function Get-MemorySummary {
    <# Physical memory, commit charge, boot time and process count from one Win32_OperatingSystem read. #>
    [CmdletBinding()]
    param()

    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    # The class reports kilobytes.
    $totalBytes = [double]$os.TotalVisibleMemorySize * 1024
    $freeBytes = [double]$os.FreePhysicalMemory * 1024
    $commitLimitBytes = [double]$os.TotalVirtualMemorySize * 1024
    $commitFreeBytes = [double]$os.FreeVirtualMemory * 1024

    $memoryPercent = if ($totalBytes -gt 0) { ($totalBytes - $freeBytes) / $totalBytes * 100 } else { 0.0 }
    $commitPercent = if ($commitLimitBytes -gt 0) { ($commitLimitBytes - $commitFreeBytes) / $commitLimitBytes * 100 } else { 0.0 }

    [PSCustomObject]@{
        MemoryTotalBytes = [long]$totalBytes
        MemoryUsedBytes  = [long]($totalBytes - $freeBytes)
        MemoryPercent    = [Math]::Round($memoryPercent, 1)
        CommitLimitBytes = [long]$commitLimitBytes
        CommitUsedBytes  = [long]($commitLimitBytes - $commitFreeBytes)
        CommitPercent    = [Math]::Round($commitPercent, 1)
        LastBootUpTime   = $os.LastBootUpTime
        ProcessCount     = [int]$os.NumberOfProcesses
        OsCaption        = [string]$os.Caption
        OsVersion        = [string]$os.Version
    }
}

function Get-SystemSnapshot {
    <# Totals plus the per-process rates for one refresh. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Previous,
        [Parameter(Mandatory = $true)][hashtable]$Current,
        [Parameter(Mandatory = $true)][int]$LogicalProcessorCount
    )

    $rates = ConvertTo-ProcessRate -Previous $Previous -Current $Current -LogicalProcessorCount $LogicalProcessorCount
    $memory = Get-MemorySummary

    [PSCustomObject]@{
        TimestampUtc      = Get-UtcTimestamp
        LocalTime         = Get-Date
        ComputerName      = $env:COMPUTERNAME
        LogicalProcessors = $LogicalProcessorCount
        CpuPercent        = $rates.TotalCpuPercent
        Memory            = $memory
        Uptime            = (Get-Date) - $memory.LastBootUpTime
        Processes         = $rates.Processes
    }
}

function Get-FrameHeader {
    <# Shared first lines: host, clock, uptime, then CPU / memory / commit bars. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][object]$Snapshot,
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $true)][int]$IntervalSeconds,
        [bool]$Interactive
    )

    $memory = $Snapshot.Memory
    $hint = if ($Interactive) { '  q / Ctrl+C = quit' } else { '' }
    $lines = [System.Collections.Generic.List[object]]::new()
    $lines.Add((New-FrameLine -Color 'Cyan' -Text ('{0}  {1}  {2:yyyy-MM-dd HH:mm:ss}  up {3}  procs {4}  every {5}s{6}' -f
                $Title, $Snapshot.ComputerName, $Snapshot.LocalTime, (Format-TimeSpanText -TimeSpan $Snapshot.Uptime),
                $memory.ProcessCount, $IntervalSeconds, $hint)))
    $lines.Add((New-FrameLine -Color (Get-LoadColor -Percent $Snapshot.CpuPercent) -Text ('CPU     {0} {1,5} %   {2} logical processors' -f
                (Format-PercentBar -Percent $Snapshot.CpuPercent), (Format-Number -Value $Snapshot.CpuPercent), $Snapshot.LogicalProcessors)))
    $lines.Add((New-FrameLine -Color (Get-LoadColor -Percent $memory.MemoryPercent) -Text ('MEMORY  {0} {1,5} %   {2} / {3}' -f
                (Format-PercentBar -Percent $memory.MemoryPercent), (Format-Number -Value $memory.MemoryPercent),
                (Format-ByteSize -Bytes $memory.MemoryUsedBytes), (Format-ByteSize -Bytes $memory.MemoryTotalBytes))))
    $lines.Add((New-FrameLine -Color (Get-LoadColor -Percent $memory.CommitPercent) -Text ('COMMIT  {0} {1,5} %   {2} / {3}' -f
                (Format-PercentBar -Percent $memory.CommitPercent), (Format-Number -Value $memory.CommitPercent),
                (Format-ByteSize -Bytes $memory.CommitUsedBytes), (Format-ByteSize -Bytes $memory.CommitLimitBytes))))
    # The comma keeps the list intact; a bare return would unroll it into a fixed-size array.
    return , $lines
}

# ---------------------------------------------------------------------------------------------
# Watch-SystemTop
# ---------------------------------------------------------------------------------------------

function Watch-SystemTop {
    <#
    .SYNOPSIS
        Refreshing view of total CPU and memory with the top N processes by CPU and by memory.

    .DESCRIPTION
        The Windows answer to top: a header with total CPU, physical memory and commit charge,
        then two tables - the top N processes by CPU and the top N by memory - redrawn in place
        every few seconds. Stop with q, Esc or Ctrl+C.

        CPU is the average over the refresh interval, as a share of the whole machine (100 % =
        all logical processors busy). MEMORY is the private working set, the figure Task Manager
        shows in its Memory column. Read-only; works without elevation.

    .PARAMETER Top
        Number of processes per table. Default 5.

    .PARAMETER IntervalSeconds
        Seconds between refreshes. Default 2.

    .PARAMETER Count
        Number of refreshes before stopping. 0 (default) runs until stopped.

    .PARAMETER AsObject
        Emit one object per ranked process and refresh instead of drawing. Use it to log to CSV
        or JSON, or to run the command through remoting.

    .EXAMPLE
        Watch-SystemTop

    .EXAMPLE
        top -Top 10 -IntervalSeconds 5

    .EXAMPLE
        Watch-SystemTop -Count 30 -IntervalSeconds 10 -AsObject | Export-Csv .\top.csv -NoTypeInformation

    .OUTPUTS
        None by default. With -AsObject: TimestampUtc, ComputerName, TotalCpuPercent,
        TotalMemoryPercent, MemoryUsedBytes, MemoryTotalBytes, Category (Cpu / Memory), Rank,
        ProcessId, Name, CpuPercent, MemoryBytes, WorkingSetBytes, ThreadCount, HandleCount.
    #>
    [CmdletBinding()]
    param(
        [ValidateRange(1, 50)][int]$Top = 5,
        [ValidateRange(1, 3600)][int]$IntervalSeconds = 2,
        [ValidateRange(0, 1000000)][int]$Count = 0,
        [switch]$AsObject
    )

    $interactive = (-not $AsObject) -and (Test-InteractiveConsole)
    $logicalProcessorCount = [Environment]::ProcessorCount
    $iteration = 0

    try {
        Enter-ConsoleFrame -Interactive $interactive
        $previous = Get-ProcessPerfSample
        # The first frame needs a second sample; keep that first wait short.
        $keepRunning = Wait-RefreshInterval -Seconds ([Math]::Min(1, $IntervalSeconds)) -Interactive $interactive

        while ($keepRunning) {
            $current = Get-ProcessPerfSample
            $snapshot = Get-SystemSnapshot -Previous $previous -Current $current -LogicalProcessorCount $logicalProcessorCount
            $previous = $current
            $iteration++

            $topCpu = @($snapshot.Processes | Sort-Object -Property CpuPercent, PrivateWorkingSetBytes -Descending | Select-Object -First $Top)
            $topMemory = @($snapshot.Processes | Sort-Object -Property PrivateWorkingSetBytes -Descending | Select-Object -First $Top)

            if ($AsObject) {
                foreach ($category in @('Cpu', 'Memory')) {
                    $ranked = if ($category -eq 'Cpu') { $topCpu } else { $topMemory }
                    $rank = 0
                    foreach ($process in $ranked) {
                        $rank++
                        [PSCustomObject]@{
                            TimestampUtc       = $snapshot.TimestampUtc
                            ComputerName       = $snapshot.ComputerName
                            TotalCpuPercent    = $snapshot.CpuPercent
                            TotalMemoryPercent = $snapshot.Memory.MemoryPercent
                            MemoryUsedBytes    = $snapshot.Memory.MemoryUsedBytes
                            MemoryTotalBytes   = $snapshot.Memory.MemoryTotalBytes
                            Category           = $category
                            Rank               = $rank
                            ProcessId          = $process.ProcessId
                            Name               = $process.Name
                            CpuPercent         = $process.CpuPercent
                            MemoryBytes        = $process.PrivateWorkingSetBytes
                            WorkingSetBytes    = $process.WorkingSetBytes
                            ThreadCount        = $process.ThreadCount
                            HandleCount        = $process.HandleCount
                        }
                    }
                }
            }
            else {
                $lines = Get-FrameHeader -Snapshot $snapshot -Title 'top' -IntervalSeconds $IntervalSeconds -Interactive $interactive
                foreach ($category in @('CPU', 'MEMORY')) {
                    $ranked = if ($category -eq 'CPU') { $topCpu } else { $topMemory }
                    $lines.Add((New-FrameLine))
                    $lines.Add((New-FrameLine -Color 'White' -Text ("TOP $Top BY $category")))
                    $lines.Add((New-FrameLine -Color 'DarkGray' -Text ('{0,7}  {1,-32} {2,6}  {3,10}  {4,7}  {5,7}' -f 'PID', 'NAME', 'CPU %', 'MEMORY', 'THREADS', 'HANDLES')))
                    foreach ($process in $ranked) {
                        $lines.Add((New-FrameLine -Text ('{0,7}  {1,-32} {2,6}  {3,10}  {4,7}  {5,7}' -f
                                    $process.ProcessId, (Limit-Text -Text $process.Name -Width 32), (Format-Number -Value $process.CpuPercent),
                                    (Format-ByteSize -Bytes $process.PrivateWorkingSetBytes), $process.ThreadCount, $process.HandleCount)))
                    }
                }
                Show-ConsoleFrame -Line $lines.ToArray() -Interactive $interactive
            }

            if ($Count -gt 0 -and $iteration -ge $Count) { break }
            $keepRunning = Wait-RefreshInterval -Seconds $IntervalSeconds -Interactive $interactive
        }
    }
    finally {
        Exit-ConsoleFrame -Interactive $interactive
    }
}

# ---------------------------------------------------------------------------------------------
# Watch-ProcessIo
# ---------------------------------------------------------------------------------------------

function Watch-ProcessIo {
    <#
    .SYNOPSIS
        Refreshing view of the top N processes by I/O bytes per second.

    .DESCRIPTION
        The Windows answer to iotop. Ranks processes by bytes read and written per second,
        averaged over the refresh interval. The counters cover every I/O the process issues -
        file, network and device - so a process that is encrypting a volume, staging an archive
        or uploading data all stand out here. Read-only; works without elevation.

    .PARAMETER Top
        Number of processes to show. Default 10.

    .PARAMETER SortBy
        Total (read + write, default), Read, Write or Other (control operations that move no data).

    .PARAMETER IntervalSeconds
        Seconds between refreshes. Default 2.

    .PARAMETER Count
        Number of refreshes before stopping. 0 (default) runs until stopped.

    .PARAMETER AsObject
        Emit one object per ranked process and refresh instead of drawing.

    .EXAMPLE
        Watch-ProcessIo

    .EXAMPLE
        iotop -SortBy Write -Top 5

    .EXAMPLE
        Watch-ProcessIo -Count 60 -AsObject | Where-Object WriteBytesPerSec -gt 50MB

    .OUTPUTS
        None by default. With -AsObject: TimestampUtc, ComputerName, Rank, ProcessId, Name,
        ReadBytesPerSec, WriteBytesPerSec, OtherBytesPerSec, TotalBytesPerSec, CpuPercent.
    #>
    [CmdletBinding()]
    param(
        [ValidateRange(1, 50)][int]$Top = 10,
        [ValidateSet('Total', 'Read', 'Write', 'Other')][string]$SortBy = 'Total',
        [ValidateRange(1, 3600)][int]$IntervalSeconds = 2,
        [ValidateRange(0, 1000000)][int]$Count = 0,
        [switch]$AsObject
    )

    $interactive = (-not $AsObject) -and (Test-InteractiveConsole)
    $logicalProcessorCount = [Environment]::ProcessorCount
    $sortProperty = switch ($SortBy) {
        'Read' { 'ReadBytesPerSec' }
        'Write' { 'WriteBytesPerSec' }
        'Other' { 'OtherBytesPerSec' }
        default { 'TotalBytesPerSec' }
    }
    $iteration = 0

    try {
        Enter-ConsoleFrame -Interactive $interactive
        $previous = Get-ProcessPerfSample
        $keepRunning = Wait-RefreshInterval -Seconds ([Math]::Min(1, $IntervalSeconds)) -Interactive $interactive

        while ($keepRunning) {
            $current = Get-ProcessPerfSample
            $snapshot = Get-SystemSnapshot -Previous $previous -Current $current -LogicalProcessorCount $logicalProcessorCount
            $previous = $current
            $iteration++

            $withTotal = foreach ($process in $snapshot.Processes) {
                [PSCustomObject]@{
                    ProcessId        = $process.ProcessId
                    Name             = $process.Name
                    ReadBytesPerSec  = $process.ReadBytesPerSec
                    WriteBytesPerSec = $process.WriteBytesPerSec
                    OtherBytesPerSec = $process.OtherBytesPerSec
                    TotalBytesPerSec = $process.ReadBytesPerSec + $process.WriteBytesPerSec
                    CpuPercent       = $process.CpuPercent
                }
            }
            $allProcesses = @($withTotal)
            $ranked = @($allProcesses | Sort-Object -Property $sortProperty -Descending | Select-Object -First $Top)

            if ($AsObject) {
                $rank = 0
                foreach ($process in $ranked) {
                    $rank++
                    [PSCustomObject]@{
                        TimestampUtc     = $snapshot.TimestampUtc
                        ComputerName     = $snapshot.ComputerName
                        Rank             = $rank
                        ProcessId        = $process.ProcessId
                        Name             = $process.Name
                        ReadBytesPerSec  = $process.ReadBytesPerSec
                        WriteBytesPerSec = $process.WriteBytesPerSec
                        OtherBytesPerSec = $process.OtherBytesPerSec
                        TotalBytesPerSec = $process.TotalBytesPerSec
                        CpuPercent       = $process.CpuPercent
                    }
                }
            }
            else {
                $readSum = ($allProcesses | Measure-Object -Property ReadBytesPerSec -Sum).Sum
                $writeSum = ($allProcesses | Measure-Object -Property WriteBytesPerSec -Sum).Sum
                $lines = Get-FrameHeader -Snapshot $snapshot -Title 'iotop' -IntervalSeconds $IntervalSeconds -Interactive $interactive
                $lines.Add((New-FrameLine -Text ('I/O     read {0}/s   write {1}/s   (all processes; file + network + device)' -f
                            (Format-ByteSize -Bytes ([double]$readSum)), (Format-ByteSize -Bytes ([double]$writeSum)))))
                $lines.Add((New-FrameLine))
                $lines.Add((New-FrameLine -Color 'White' -Text ("TOP $Top BY I/O ($SortBy)")))
                $lines.Add((New-FrameLine -Color 'DarkGray' -Text ('{0,7}  {1,-32} {2,12}  {3,12}  {4,12}  {5,6}' -f 'PID', 'NAME', 'READ/s', 'WRITE/s', 'OTHER/s', 'CPU %')))
                foreach ($process in $ranked) {
                    $lines.Add((New-FrameLine -Text ('{0,7}  {1,-32} {2,12}  {3,12}  {4,12}  {5,6}' -f
                                $process.ProcessId, (Limit-Text -Text $process.Name -Width 32), (Format-ByteSize -Bytes $process.ReadBytesPerSec),
                                (Format-ByteSize -Bytes $process.WriteBytesPerSec), (Format-ByteSize -Bytes $process.OtherBytesPerSec),
                                (Format-Number -Value $process.CpuPercent))))
                }
                Show-ConsoleFrame -Line $lines.ToArray() -Interactive $interactive
            }

            if ($Count -gt 0 -and $iteration -ge $Count) { break }
            $keepRunning = Wait-RefreshInterval -Seconds $IntervalSeconds -Interactive $interactive
        }
    }
    finally {
        Exit-ConsoleFrame -Interactive $interactive
    }
}

# ---------------------------------------------------------------------------------------------
# Watch-NetConnection
# ---------------------------------------------------------------------------------------------

function Test-LoopbackAddress {
    <# True for 127.0.0.0/8, ::1 and the unspecified addresses. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][AllowEmptyString()][string]$Address)

    if ([string]::IsNullOrEmpty($Address)) { return $true }
    return ($Address.StartsWith('127.') -or $Address -eq '::1' -or $Address -eq '0.0.0.0' -or $Address -eq '::')
}

function Format-Endpoint {
    <# address:port, with brackets around IPv6 so the port stays readable. #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Address,
        [Parameter(Mandatory = $true)][int]$Port
    )

    if ($Address.Contains(':')) { return "[$Address]:$Port" }
    return "${Address}:$Port"
}

function Get-NetConnectionSnapshot {
    <# Established TCP connections with the owning process name, keyed by the 4-tuple + PID. #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [string]$ProcessName = '*',
        [int[]]$RemotePort = @(),
        [switch]$IncludeLoopback
    )

    $processNames = @{}
    foreach ($process in (Get-Process)) { $processNames[[int]$process.Id] = $process.ProcessName }

    # No established connection at all is a valid answer, not an error.
    $connections = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)

    $snapshot = @{}
    foreach ($connection in $connections) {
        $remoteAddress = [string]$connection.RemoteAddress
        if (-not $IncludeLoopback -and (Test-LoopbackAddress -Address $remoteAddress)) { continue }
        if ($RemotePort.Count -gt 0 -and $RemotePort -notcontains [int]$connection.RemotePort) { continue }

        $owningProcessId = [int]$connection.OwningProcess
        $ownerName = if ($processNames.ContainsKey($owningProcessId)) { $processNames[$owningProcessId] } else { 'unknown' }
        if ($ownerName -notlike $ProcessName) { continue }

        # CreationTime is not populated on every Windows build.
        $creationTime = $null
        $creationProperty = $connection.PSObject.Properties['CreationTime']
        if ($null -ne $creationProperty -and $creationProperty.Value -is [DateTime] -and $creationProperty.Value.Year -gt 1601) {
            $creationTime = [DateTime]$creationProperty.Value
        }

        $key = '{0}|{1}|{2}|{3}|{4}' -f $connection.LocalAddress, $connection.LocalPort, $remoteAddress, $connection.RemotePort, $owningProcessId
        $snapshot[$key] = [PSCustomObject]@{
            Key           = $key
            ProcessId     = $owningProcessId
            ProcessName   = $ownerName
            LocalAddress  = [string]$connection.LocalAddress
            LocalPort     = [int]$connection.LocalPort
            RemoteAddress = $remoteAddress
            RemotePort    = [int]$connection.RemotePort
            CreationTime  = $creationTime
        }
    }
    return $snapshot
}

function Compare-NetConnectionSnapshot {
    <# Diff of two snapshots: which connections opened and which closed in between. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Previous,
        [Parameter(Mandatory = $true)][hashtable]$Current
    )

    $opened = @($Current.Keys | Where-Object { -not $Previous.ContainsKey($_) } | ForEach-Object { $Current[$_] })
    $closed = @($Previous.Keys | Where-Object { -not $Current.ContainsKey($_) } | ForEach-Object { $Previous[$_] })
    [PSCustomObject]@{ Opened = $opened; Closed = $closed }
}

function Watch-NetConnection {
    <#
    .SYNOPSIS
        Refreshing view of established TCP connections with their owning process, newest first.

    .DESCRIPTION
        A live netstat: every established TCP connection with process name and PID, sorted so
        the newest connections are at the top and highlighted when they appear. Loopback is
        hidden unless asked for. Use it to watch a suspect process talk, to spot beaconing, or
        to see what a server is actually serving right now.

        With -AsObject it becomes a connection log: one 'Existing' row per connection at start,
        then an 'Opened' or 'Closed' row for every change. Connections that open and close
        between two refreshes are not seen - use Sysmon event 3 or firewall logging for a
        complete record. Read-only; works without elevation.

    .PARAMETER ProcessName
        Only connections owned by processes matching this name (wildcards allowed). Default *.

    .PARAMETER RemotePort
        Only connections to these remote ports.

    .PARAMETER IncludeLoopback
        Include connections to 127.0.0.0/8 and ::1.

    .PARAMETER IntervalSeconds
        Seconds between refreshes. Default 2.

    .PARAMETER Count
        Number of refreshes before stopping. 0 (default) runs until stopped.

    .PARAMETER AsObject
        Emit Existing / Opened / Closed rows instead of drawing.

    .EXAMPLE
        Watch-NetConnection

    .EXAMPLE
        nettop -ProcessName powershell* -IntervalSeconds 1

    .EXAMPLE
        Watch-NetConnection -RemotePort 445, 3389, 5985 -AsObject | Export-Csv .\lateral.csv -NoTypeInformation

    .OUTPUTS
        None by default. With -AsObject: TimestampUtc, ComputerName, Event, ProcessId,
        ProcessName, LocalAddress, LocalPort, RemoteAddress, RemotePort, CreationTime.
    #>
    [CmdletBinding()]
    param(
        [ValidateNotNullOrEmpty()][string]$ProcessName = '*',
        [ValidateRange(1, 65535)][int[]]$RemotePort = @(),
        [switch]$IncludeLoopback,
        [ValidateRange(1, 3600)][int]$IntervalSeconds = 2,
        [ValidateRange(0, 1000000)][int]$Count = 0,
        [switch]$AsObject
    )

    $interactive = (-not $AsObject) -and (Test-InteractiveConsole)
    $snapshotArguments = @{ ProcessName = $ProcessName; RemotePort = $RemotePort; IncludeLoopback = $IncludeLoopback }
    $firstSeen = @{}
    $previous = $null
    $openedSinceStart = 0
    $iteration = 0

    try {
        Enter-ConsoleFrame -Interactive $interactive
        while ($true) {
            $now = Get-Date
            $current = Get-NetConnectionSnapshot @snapshotArguments
            $iteration++

            $isBaseline = ($null -eq $previous)
            $difference = if ($isBaseline) {
                [PSCustomObject]@{ Opened = @($current.Values); Closed = @() }
            }
            else {
                Compare-NetConnectionSnapshot -Previous $previous -Current $current
            }

            foreach ($connection in $difference.Opened) {
                # Connections that were already there at start are not 'new'; give them no first-seen time.
                $firstSeen[$connection.Key] = if ($isBaseline) { $null } else { $now }
            }
            foreach ($connection in $difference.Closed) { $firstSeen.Remove($connection.Key) }
            if (-not $isBaseline) { $openedSinceStart += $difference.Opened.Count }

            if ($AsObject) {
                $changes = [System.Collections.Generic.List[object]]::new()
                $openedEvent = if ($isBaseline) { 'Existing' } else { 'Opened' }
                foreach ($connection in $difference.Opened) { $changes.Add(@{ Event = $openedEvent; Connection = $connection }) }
                foreach ($connection in $difference.Closed) { $changes.Add(@{ Event = 'Closed'; Connection = $connection }) }
                foreach ($change in $changes) {
                    [PSCustomObject]@{
                        TimestampUtc  = Get-UtcTimestamp -Time $now
                        ComputerName  = $env:COMPUTERNAME
                        Event         = $change.Event
                        ProcessId     = $change.Connection.ProcessId
                        ProcessName   = $change.Connection.ProcessName
                        LocalAddress  = $change.Connection.LocalAddress
                        LocalPort     = $change.Connection.LocalPort
                        RemoteAddress = $change.Connection.RemoteAddress
                        RemotePort    = $change.Connection.RemotePort
                        CreationTime  = $change.Connection.CreationTime
                    }
                }
            }
            else {
                $rows = foreach ($connection in $current.Values) {
                    $seenAt = $firstSeen[$connection.Key]
                    $startTime = if ($null -ne $connection.CreationTime) { $connection.CreationTime } elseif ($null -ne $seenAt) { $seenAt } else { $null }
                    [PSCustomObject]@{
                        Connection = $connection
                        AgeSeconds = if ($null -ne $startTime) { [Math]::Max(0.0, ($now - $startTime).TotalSeconds) } else { [double]::MaxValue }
                        # Highlight for a few refreshes so a short glance away does not miss it.
                        IsNew      = ($null -ne $seenAt -and ($now - $seenAt).TotalSeconds -le ($IntervalSeconds * 3))
                    }
                }
                $sortedRows = @($rows | Sort-Object -Property AgeSeconds, { $_.Connection.ProcessName })

                $remoteHostCount = @($current.Values | Select-Object -ExpandProperty RemoteAddress -Unique).Count
                $processCount = @($current.Values | Select-Object -ExpandProperty ProcessId -Unique).Count
                $hint = if ($interactive) { '  q / Ctrl+C = quit' } else { '' }

                $lines = [System.Collections.Generic.List[object]]::new()
                $lines.Add((New-FrameLine -Color 'Cyan' -Text ('nettop  {0}  {1:yyyy-MM-dd HH:mm:ss}  every {2}s{3}' -f $env:COMPUTERNAME, $now, $IntervalSeconds, $hint)))
                $lines.Add((New-FrameLine -Text ('established {0}   remote hosts {1}   processes {2}   opened since start {3}' -f
                            $current.Count, $remoteHostCount, $processCount, $openedSinceStart)))
                $lines.Add((New-FrameLine))
                # IPv6 endpoints are up to 47 characters; size the column to what is actually on screen.
                $remoteWidth = 21
                foreach ($connection in $current.Values) {
                    $remoteLength = (Format-Endpoint -Address $connection.RemoteAddress -Port $connection.RemotePort).Length
                    if ($remoteLength -gt $remoteWidth) { $remoteWidth = $remoteLength }
                }
                $rowFormat = '{0,-3} {1,9}  {2,7}  {3,-24} {4,-' + $remoteWidth + '}  {5}'
                $lines.Add((New-FrameLine -Color 'DarkGray' -Text ($rowFormat -f '', 'AGE', 'PID', 'PROCESS', 'REMOTE', 'LOCAL')))
                foreach ($row in $sortedRows) {
                    $connection = $row.Connection
                    $ageText = if ($row.AgeSeconds -eq [double]::MaxValue) { '-' } else { Format-TimeSpanText -TimeSpan ([TimeSpan]::FromSeconds($row.AgeSeconds)) }
                    $marker = if ($row.IsNew) { 'NEW' } else { '' }
                    $color = if ($row.IsNew) { 'Yellow' } else { '' }
                    $lines.Add((New-FrameLine -Color $color -Text ($rowFormat -f
                                $marker, $ageText, $connection.ProcessId, (Limit-Text -Text $connection.ProcessName -Width 24),
                                (Format-Endpoint -Address $connection.RemoteAddress -Port $connection.RemotePort),
                                (Format-Endpoint -Address $connection.LocalAddress -Port $connection.LocalPort))))
                }
                Show-ConsoleFrame -Line $lines.ToArray() -Interactive $interactive
            }

            $previous = $current
            if ($Count -gt 0 -and $iteration -ge $Count) { break }
            if (-not (Wait-RefreshInterval -Seconds $IntervalSeconds -Interactive $interactive)) { break }
        }
    }
    finally {
        Exit-ConsoleFrame -Interactive $interactive
    }
}

# ---------------------------------------------------------------------------------------------
# Watch-ProcessStart
# ---------------------------------------------------------------------------------------------

function Get-ProcessStartFlag {
    <#
        Cheap triage hints for a new process, using the same flag names as Get-PersistenceSnapshot.
        A flag is a reason to look, not a verdict: updaters and management agents trip them too.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowNull()][AllowEmptyString()][string]$Name,
        [AllowNull()][AllowEmptyString()][string]$ExecutablePath,
        [AllowNull()][AllowEmptyString()][string]$CommandLine
    )

    $flags = [System.Collections.Generic.List[string]]::new()
    if ($ExecutablePath -match '\\Users\\[^\\]+\\AppData\\|\\Users\\Public\\|\\Temp\\|\\Downloads\\|^[A-Za-z]:\\ProgramData\\') {
        $flags.Add('UserWritablePath')
    }
    if ($Name -match '^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|msbuild|installutil|certutil|bitsadmin)(\.exe)?$') {
        $flags.Add('ScriptHost')
    }
    if ($CommandLine -match '(?i)\s-(e|ec|enc|enco|encod|encode|encoded|encodedc\w*)\s+[A-Za-z0-9+/=]{16,}|FromBase64String') {
        $flags.Add('Encoded')
    }
    if ($CommandLine -match '(?i)https?://|\bftp://') {
        $flags.Add('Network')
    }
    return , $flags.ToArray()
}

function Get-ProcessStartSnapshot {
    <# Running processes keyed by PID and creation time, so a reused PID counts as a new process. #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    $properties = @('ProcessId', 'ParentProcessId', 'Name', 'CreationDate', 'ExecutablePath', 'CommandLine')
    $snapshot = @{}
    foreach ($process in (Get-CimInstance -ClassName Win32_Process -Property $properties)) {
        $creationTicks = if ($null -ne $process.CreationDate) { $process.CreationDate.Ticks } else { 0 }
        $snapshot["$($process.ProcessId)|$creationTicks"] = $process
    }
    return $snapshot
}

function Get-ProcessOwnerName {
    <# DOMAIN\user of a process, or an empty string when it has exited or access is denied. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory = $true)][int]$ProcessId)

    try {
        $instance = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $ProcessId"
        if ($null -eq $instance) { return '' }
        $owner = Invoke-CimMethod -InputObject $instance -MethodName GetOwner
        if ($null -ne $owner -and $owner.ReturnValue -eq 0) { return ('{0}\{1}' -f $owner.Domain, $owner.User) }
    }
    catch {
        Write-Verbose "Owner lookup failed for PID ${ProcessId}: $($_.Exception.Message)"
    }
    return ''
}

function ConvertTo-ProcessEvent {
    <# One Start / Exit row from a Win32_Process instance. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][object]$Process,
        [Parameter(Mandatory = $true)][ValidateSet('Start', 'Exit')][string]$EventName,
        [Parameter(Mandatory = $true)][hashtable]$ProcessById,
        [string]$User = ''
    )

    # Trust the parent link only when the parent is older than the child (PID reuse protection).
    $parentName = ''
    $parentId = [int]$Process.ParentProcessId
    if ($ProcessById.ContainsKey($parentId)) {
        $parent = $ProcessById[$parentId]
        if ($null -eq $parent.CreationDate -or $null -eq $Process.CreationDate -or $parent.CreationDate -le $Process.CreationDate) {
            $parentName = [string]$parent.Name
        }
    }

    $eventTime = if ($EventName -eq 'Start' -and $null -ne $Process.CreationDate) { $Process.CreationDate } else { Get-Date }
    $flags = Get-ProcessStartFlag -Name $Process.Name -ExecutablePath $Process.ExecutablePath -CommandLine $Process.CommandLine

    [PSCustomObject]@{
        TimestampUtc    = Get-UtcTimestamp -Time $eventTime
        ComputerName    = $env:COMPUTERNAME
        Event           = $EventName
        ProcessId       = [int]$Process.ProcessId
        ParentProcessId = $parentId
        Name            = [string]$Process.Name
        ParentName      = $parentName
        User            = $User
        Flags           = ($flags -join ',')
        ExecutablePath  = [string]$Process.ExecutablePath
        CommandLine     = [string]$Process.CommandLine
    }
}

function Watch-ProcessStart {
    <#
    .SYNOPSIS
        Streams a line for every process that starts (and optionally exits).

    .DESCRIPTION
        Polls Win32_Process and reports each new process with its parent, command line and
        triage flags (UserWritablePath, ScriptHost, Encoded, Network). Run it while you
        reproduce a problem, open a suspicious document in a lab, or wait for a scheduled task
        to fire.

        This is polling, not tracing: a process that starts and exits between two polls is
        missed. For a complete record use Security event 4688 or Sysmon event 1 (see
        Watch-EventLog). Read-only. Elevate to see command lines and owners of other users'
        processes.

    .PARAMETER IntervalSeconds
        Seconds between polls. Default 1.

    .PARAMETER DurationSeconds
        Stop after this many seconds. 0 (default) runs until stopped.

    .PARAMETER IncludeExit
        Also report processes that exit.

    .PARAMETER IncludeUser
        Resolve the owner of each new process (one extra CIM call per start).

    .PARAMETER AsObject
        Emit objects instead of text lines.

    .EXAMPLE
        Watch-ProcessStart

    .EXAMPLE
        pswatch -IncludeUser -IncludeExit

    .EXAMPLE
        Watch-ProcessStart -DurationSeconds 600 -IncludeUser -AsObject | Export-Csv .\process-starts.csv -NoTypeInformation

    .OUTPUTS
        Text lines by default. With -AsObject: TimestampUtc, ComputerName, Event, ProcessId,
        ParentProcessId, Name, ParentName, User, Flags, ExecutablePath, CommandLine.
    #>
    [CmdletBinding()]
    param(
        [ValidateRange(1, 60)][int]$IntervalSeconds = 1,
        [ValidateRange(0, 604800)][int]$DurationSeconds = 0,
        [switch]$IncludeExit,
        [switch]$IncludeUser,
        [switch]$AsObject
    )

    $interactive = (-not $AsObject) -and (Test-InteractiveConsole)
    $stopAt = if ($DurationSeconds -gt 0) { [DateTime]::UtcNow.AddSeconds($DurationSeconds) } else { [DateTime]::MaxValue }
    $previous = Get-ProcessStartSnapshot

    if (-not $AsObject) {
        Write-Output ('{0,-8} {1,-5} {2,7} {3,7}  {4,-22} {5,-22} {6}' -f 'TIME', 'EVENT', 'PID', 'PPID', 'NAME', 'PARENT', 'FLAGS / COMMAND LINE')
    }

    while ([DateTime]::UtcNow -lt $stopAt) {
        if (-not (Wait-RefreshInterval -Seconds $IntervalSeconds -Interactive $interactive)) { break }

        $current = Get-ProcessStartSnapshot
        $processById = @{}
        foreach ($process in $current.Values) { $processById[[int]$process.ProcessId] = $process }

        $processEvents = [System.Collections.Generic.List[object]]::new()
        foreach ($key in $current.Keys) {
            if ($previous.ContainsKey($key)) { continue }
            $process = $current[$key]
            $user = if ($IncludeUser) { Get-ProcessOwnerName -ProcessId ([int]$process.ProcessId) } else { '' }
            $processEvents.Add((ConvertTo-ProcessEvent -Process $process -EventName 'Start' -ProcessById $processById -User $user))
        }
        if ($IncludeExit) {
            foreach ($key in $previous.Keys) {
                if ($current.ContainsKey($key)) { continue }
                $processEvents.Add((ConvertTo-ProcessEvent -Process $previous[$key] -EventName 'Exit' -ProcessById $processById))
            }
        }
        $previous = $current

        foreach ($processEvent in ($processEvents | Sort-Object -Property TimestampUtc, ProcessId)) {
            if ($AsObject) {
                $processEvent
                continue
            }
            $detail = if ($processEvent.CommandLine) { $processEvent.CommandLine } else { $processEvent.ExecutablePath }
            if ($processEvent.User) { $detail = "<$($processEvent.User)> $detail" }
            if ($processEvent.Flags) { $detail = "[$($processEvent.Flags)] $detail" }
            Write-Output ('{0,-8} {1,-5} {2,7} {3,7}  {4,-22} {5,-22} {6}' -f
                ([DateTime]::Parse($processEvent.TimestampUtc, $script:InvariantCulture).ToLocalTime().ToString('HH:mm:ss')),
                $processEvent.Event.ToUpperInvariant(), $processEvent.ProcessId, $processEvent.ParentProcessId,
                (Limit-Text -Text $processEvent.Name -Width 22), (Limit-Text -Text $processEvent.ParentName -Width 22),
                (Limit-Text -Text $detail -Width 400))
        }
    }
}

# ---------------------------------------------------------------------------------------------
# Watch-EventLog
# ---------------------------------------------------------------------------------------------

function Get-EventLogXPath {
    <# XPath for 'newer than this record', optionally limited to event IDs. #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [long]$AfterRecordId = -1,
        [int[]]$Id = @()
    )

    $conditions = [System.Collections.Generic.List[string]]::new()
    if ($AfterRecordId -ge 0) { $conditions.Add("(EventRecordID > $AfterRecordId)") }
    if ($Id.Count -gt 0) {
        $conditions.Add('(' + (($Id | ForEach-Object { "EventID=$_" }) -join ' or ') + ')')
    }
    if ($conditions.Count -eq 0) { return '*' }
    return '*[System[' + ($conditions -join ' and ') + ']]'
}

function Get-EventLogRecord {
    <# Get-WinEvent that returns an empty array, not an error, when nothing matches. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$LogName,
        [Parameter(Mandatory = $true)][string]$XPath,
        [int]$MaxEvents = 0,
        [switch]$Oldest
    )

    $arguments = @{ LogName = $LogName; FilterXPath = $XPath; ErrorAction = 'Stop' }
    if ($MaxEvents -gt 0) { $arguments['MaxEvents'] = $MaxEvents }
    if ($Oldest) { $arguments['Oldest'] = $true }

    try {
        return @(Get-WinEvent @arguments)
    }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return @() }
        throw "Cannot read event log '$LogName': $($_.Exception.Message)"
    }
}

function ConvertTo-EventLogRow {
    <# Flat row from an EventLogRecord. Message and level lookups can fail when a provider is missing. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][object]$EventRecord)

    $level = ''
    $message = ''
    try { $level = [string]$EventRecord.LevelDisplayName } catch { Write-Verbose "No level text for record $($EventRecord.RecordId)" }
    try { $message = [string]$EventRecord.Message } catch { Write-Verbose "No message text for record $($EventRecord.RecordId)" }

    [PSCustomObject]@{
        TimestampUtc = Get-UtcTimestamp -Time $EventRecord.TimeCreated
        ComputerName = [string]$EventRecord.MachineName
        LogName      = [string]$EventRecord.LogName
        Id           = [int]$EventRecord.Id
        Level        = $level
        ProviderName = [string]$EventRecord.ProviderName
        RecordId     = [long]$EventRecord.RecordId
        Message      = $message
    }
}

function Format-EventLogRow {
    <# One display line per event; only the first part of the message. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory = $true)][object]$Row)

    $localTime = [DateTime]::Parse($Row.TimestampUtc, $script:InvariantCulture).ToLocalTime()
    return ('{0:yyyy-MM-dd HH:mm:ss}  {1,-12} {2,6}  {3,-11} {4,-28} {5}' -f
        $localTime, (Limit-Text -Text $Row.LogName -Width 12), $Row.Id, (Limit-Text -Text $Row.Level -Width 11),
        (Limit-Text -Text $Row.ProviderName -Width 28), (Limit-Text -Text $Row.Message -Width 200))
}

function Watch-EventLog {
    <#
    .SYNOPSIS
        Follows one or more Windows event logs and prints new events as they are written.

    .DESCRIPTION
        tail -f for event logs. Shows the last few events of each log, then polls for records
        newer than the last one seen (by EventRecordID) and prints them in order. Filter by
        event ID to watch logons (4624 / 4625), process creation (4688), service installs
        (7045), or Sysmon. Read-only. The Security log needs an elevated session.

    .PARAMETER LogName
        Logs to follow. Default: System and Application.

    .PARAMETER Id
        Only these event IDs.

    .PARAMETER Tail
        Existing events to show per log before following. Default 5; 0 shows none.

    .PARAMETER IntervalSeconds
        Seconds between polls. Default 2.

    .PARAMETER DurationSeconds
        Stop after this many seconds. 0 (default) runs until stopped.

    .PARAMETER AsObject
        Emit objects (with the full message) instead of text lines.

    .EXAMPLE
        Watch-EventLog

    .EXAMPLE
        evtail -LogName Security -Id 4624, 4625, 4688 -Tail 0

    .EXAMPLE
        Watch-EventLog -LogName 'Microsoft-Windows-Sysmon/Operational' -Id 1, 3 -AsObject | ConvertTo-Json -Depth 3

    .OUTPUTS
        Text lines by default. With -AsObject: TimestampUtc, ComputerName, LogName, Id, Level,
        ProviderName, RecordId, Message.
    #>
    [CmdletBinding()]
    param(
        [ValidateNotNullOrEmpty()][string[]]$LogName = @('System', 'Application'),
        [ValidateRange(0, 65535)][int[]]$Id = @(),
        [ValidateRange(0, 1000)][int]$Tail = 5,
        [ValidateRange(1, 3600)][int]$IntervalSeconds = 2,
        [ValidateRange(0, 604800)][int]$DurationSeconds = 0,
        [switch]$AsObject
    )

    $interactive = (-not $AsObject) -and (Test-InteractiveConsole)
    $stopAt = if ($DurationSeconds -gt 0) { [DateTime]::UtcNow.AddSeconds($DurationSeconds) } else { [DateTime]::MaxValue }

    # Bookmark each log at its newest record before printing the tail, so nothing written in between is lost.
    $bookmarks = @{}
    $tailRows = [System.Collections.Generic.List[object]]::new()
    foreach ($log in $LogName) {
        $newest = @(Get-EventLogRecord -LogName $log -XPath '*' -MaxEvents 1)
        $bookmarks[$log] = if ($newest.Count -gt 0) { [long]$newest[0].RecordId } else { [long]0 }
        if ($Tail -gt 0) {
            foreach ($eventRecord in (Get-EventLogRecord -LogName $log -XPath (Get-EventLogXPath -Id $Id) -MaxEvents $Tail)) {
                if ([long]$eventRecord.RecordId -le $bookmarks[$log]) { $tailRows.Add((ConvertTo-EventLogRow -EventRecord $eventRecord)) }
            }
        }
    }
    foreach ($row in ($tailRows | Sort-Object -Property TimestampUtc, RecordId)) {
        if ($AsObject) { $row } else { Write-Output (Format-EventLogRow -Row $row) }
    }

    while ([DateTime]::UtcNow -lt $stopAt) {
        if (-not (Wait-RefreshInterval -Seconds $IntervalSeconds -Interactive $interactive)) { break }

        $newRows = [System.Collections.Generic.List[object]]::new()
        foreach ($log in $LogName) {
            $xPath = Get-EventLogXPath -AfterRecordId $bookmarks[$log] -Id $Id
            foreach ($eventRecord in (Get-EventLogRecord -LogName $log -XPath $xPath -Oldest)) {
                if ([long]$eventRecord.RecordId -gt $bookmarks[$log]) { $bookmarks[$log] = [long]$eventRecord.RecordId }
                $newRows.Add((ConvertTo-EventLogRow -EventRecord $eventRecord))
            }
        }
        foreach ($row in ($newRows | Sort-Object -Property TimestampUtc, RecordId)) {
            if ($AsObject) { $row } else { Write-Output (Format-EventLogRow -Row $row) }
        }
    }
}

# ---------------------------------------------------------------------------------------------
# Watch-Command
# ---------------------------------------------------------------------------------------------

function Watch-Command {
    <#
    .SYNOPSIS
        Re-runs a script block on an interval and redraws its output in place.

    .DESCRIPTION
        The Windows answer to watch(1). Anything you can type can become a live view: a queue
        length, a folder listing, a service state, a firewall rule count. The script block runs
        in your session with your rights - this function adds nothing and changes nothing itself.

    .PARAMETER ScriptBlock
        The command to repeat.

    .PARAMETER IntervalSeconds
        Seconds between runs. Default 2.

    .PARAMETER Count
        Number of runs before stopping. 0 (default) runs until stopped.

    .EXAMPLE
        Watch-Command { Get-Service Spooler, WinRM | Format-Table Name, Status }

    .EXAMPLE
        watch -IntervalSeconds 5 { Get-ChildItem C:\inetpub\logs -Recurse -File | Sort-Object LastWriteTime -Descending | Select-Object -First 10 }

    .OUTPUTS
        None on a console (the output is drawn). Text lines when output is redirected.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)][scriptblock]$ScriptBlock,
        [ValidateRange(1, 3600)][int]$IntervalSeconds = 2,
        [ValidateRange(0, 1000000)][int]$Count = 0
    )

    $interactive = Test-InteractiveConsole
    $iteration = 0

    try {
        Enter-ConsoleFrame -Interactive $interactive
        while ($true) {
            $iteration++
            $width = if ($interactive) { [Math]::Max(20, [Console]::WindowWidth - 1) } else { 160 }
            $hint = if ($interactive) { '  q / Ctrl+C = quit' } else { '' }

            $lines = [System.Collections.Generic.List[object]]::new()
            $lines.Add((New-FrameLine -Color 'Cyan' -Text ('Every {0}s: {1}   {2:yyyy-MM-dd HH:mm:ss}{3}' -f
                        $IntervalSeconds, (Limit-Text -Text $ScriptBlock.ToString() -Width 80), (Get-Date), $hint)))
            $lines.Add((New-FrameLine))

            try {
                $text = (& $ScriptBlock | Out-String -Width $width)
                foreach ($textLine in ($text.TrimEnd() -split "`r?`n")) { $lines.Add((New-FrameLine -Text $textLine)) }
            }
            catch {
                # A failing command should not end the watch: the failure is often what is being watched for.
                $lines.Add((New-FrameLine -Color 'Red' -Text "ERROR: $($_.Exception.Message)"))
            }
            Show-ConsoleFrame -Line $lines.ToArray() -Interactive $interactive

            if ($Count -gt 0 -and $iteration -ge $Count) { break }
            if (-not (Wait-RefreshInterval -Seconds $IntervalSeconds -Interactive $interactive)) { break }
        }
    }
    finally {
        Exit-ConsoleFrame -Interactive $interactive
    }
}

# ---------------------------------------------------------------------------------------------
# Get-SystemSummary
# ---------------------------------------------------------------------------------------------

function Get-PendingRebootReason {
    <# The three registry markers Windows servicing leaves when a restart is outstanding. #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    $reasons = [System.Collections.Generic.List[string]]::new()
    try {
        if (Test-Path -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
            $reasons.Add('ComponentBasedServicing')
        }
        if (Test-Path -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
            $reasons.Add('WindowsUpdate')
        }
        $sessionManager = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction SilentlyContinue
        if ($null -ne $sessionManager -and $null -ne $sessionManager.PSObject.Properties['PendingFileRenameOperations']) {
            $reasons.Add('PendingFileRename')
        }
    }
    catch {
        Write-Verbose "Pending-reboot check incomplete: $($_.Exception.Message)"
    }
    return , $reasons.ToArray()
}

function Get-SystemSummary {
    <#
    .SYNOPSIS
        One-shot summary: OS, uptime, CPU, memory, commit, disks, addresses, pending reboot.

    .DESCRIPTION
        uptime, free and df in one object - the first thing to run on a host you have just
        connected to. CPU is measured over a short sample (default 1 second). Read-only; works
        without elevation.

    .PARAMETER SampleSeconds
        Length of the CPU sample. Default 1.

    .PARAMETER AsText
        Print a short readable summary (bars and human-readable sizes) instead of the object.

    .EXAMPLE
        Get-SystemSummary

    .EXAMPLE
        sysinfo -AsText

    .EXAMPLE
        sysinfo | Select-Object -ExpandProperty Disks | Format-Table

    .EXAMPLE
        Get-SystemSummary | ConvertTo-Json -Depth 3

    .OUTPUTS
        Text lines with -AsText. Otherwise one object: TimestampUtc, ComputerName, OperatingSystem, OsVersion, LastBootUpTime,
        Uptime, LogicalProcessors, CpuPercent, MemoryTotalBytes, MemoryUsedBytes, MemoryPercent,
        CommitUsedBytes, CommitLimitBytes, CommitPercent, ProcessCount, IPv4Addresses,
        PendingReboot, PendingRebootReasons, Disks (Drive, Label, SizeBytes, FreeBytes, FreePercent).
    #>
    [CmdletBinding()]
    param(
        [ValidateRange(1, 60)][int]$SampleSeconds = 1,
        [switch]$AsText
    )

    $logicalProcessorCount = [Environment]::ProcessorCount
    $previous = Get-ProcessPerfSample
    Start-Sleep -Seconds $SampleSeconds
    $snapshot = Get-SystemSnapshot -Previous $previous -Current (Get-ProcessPerfSample) -LogicalProcessorCount $logicalProcessorCount
    $memory = $snapshot.Memory

    # DriveType 3 = local fixed disk.
    $disks = foreach ($disk in (Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType = 3')) {
        $sizeBytes = [double]$disk.Size
        $freeBytes = [double]$disk.FreeSpace
        [PSCustomObject]@{
            Drive       = [string]$disk.DeviceID
            Label       = [string]$disk.VolumeName
            SizeBytes   = [long]$sizeBytes
            FreeBytes   = [long]$freeBytes
            FreePercent = if ($sizeBytes -gt 0) { [Math]::Round($freeBytes / $sizeBytes * 100, 1) } else { 0.0 }
        }
    }

    $addresses = @()
    try {
        $addresses = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
                Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
                Select-Object -ExpandProperty IPAddress)
    }
    catch {
        Write-Verbose "IP address lookup failed: $($_.Exception.Message)"
    }

    $rebootReasons = Get-PendingRebootReason

    if ($AsText) {
        Write-Output ('{0}  {1} {2}  up {3}  (boot {4:yyyy-MM-dd HH:mm})' -f $snapshot.ComputerName, $memory.OsCaption, $memory.OsVersion,
            (Format-TimeSpanText -TimeSpan $snapshot.Uptime), $memory.LastBootUpTime)
        Write-Output ('CPU     {0} {1,5} %   {2} logical processors, {3} processes' -f (Format-PercentBar -Percent $snapshot.CpuPercent -Width 30),
            (Format-Number -Value $snapshot.CpuPercent), $logicalProcessorCount, $memory.ProcessCount)
        Write-Output ('MEMORY  {0} {1,5} %   {2} / {3}' -f (Format-PercentBar -Percent $memory.MemoryPercent -Width 30),
            (Format-Number -Value $memory.MemoryPercent), (Format-ByteSize -Bytes $memory.MemoryUsedBytes), (Format-ByteSize -Bytes $memory.MemoryTotalBytes))
        Write-Output ('COMMIT  {0} {1,5} %   {2} / {3}' -f (Format-PercentBar -Percent $memory.CommitPercent -Width 30),
            (Format-Number -Value $memory.CommitPercent), (Format-ByteSize -Bytes $memory.CommitUsedBytes), (Format-ByteSize -Bytes $memory.CommitLimitBytes))
        foreach ($disk in @($disks)) {
            $usedPercent = 100 - $disk.FreePercent
            Write-Output ('DISK {0,-2} {1} {2,5} %   {3} free of {4}  {5}' -f $disk.Drive, (Format-PercentBar -Percent $usedPercent -Width 30),
                (Format-Number -Value $usedPercent), (Format-ByteSize -Bytes $disk.FreeBytes), (Format-ByteSize -Bytes $disk.SizeBytes), $disk.Label)
        }
        Write-Output ('IPV4    {0}' -f ($addresses -join ', '))
        Write-Output ('REBOOT  {0}' -f $(if ($rebootReasons.Count -gt 0) { 'pending: ' + ($rebootReasons -join ', ') } else { 'not pending' }))
        return
    }

    [PSCustomObject]@{
        TimestampUtc         = $snapshot.TimestampUtc
        ComputerName         = $snapshot.ComputerName
        OperatingSystem      = $memory.OsCaption
        OsVersion            = $memory.OsVersion
        LastBootUpTime       = $memory.LastBootUpTime
        Uptime               = Format-TimeSpanText -TimeSpan $snapshot.Uptime
        LogicalProcessors    = $logicalProcessorCount
        CpuPercent           = $snapshot.CpuPercent
        MemoryTotalBytes     = $memory.MemoryTotalBytes
        MemoryUsedBytes      = $memory.MemoryUsedBytes
        MemoryPercent        = $memory.MemoryPercent
        CommitUsedBytes      = $memory.CommitUsedBytes
        CommitLimitBytes     = $memory.CommitLimitBytes
        CommitPercent        = $memory.CommitPercent
        ProcessCount         = $memory.ProcessCount
        IPv4Addresses        = $addresses
        PendingReboot        = ($rebootReasons.Count -gt 0)
        PendingRebootReasons = $rebootReasons
        Disks                = @($disks)
    }
}

# ---------------------------------------------------------------------------------------------
# Short names for the prompt. Aliases are conveniences for interactive use only.
# ---------------------------------------------------------------------------------------------

Set-Alias -Name top -Value Watch-SystemTop
Set-Alias -Name iotop -Value Watch-ProcessIo
Set-Alias -Name nettop -Value Watch-NetConnection
Set-Alias -Name pswatch -Value Watch-ProcessStart
Set-Alias -Name evtail -Value Watch-EventLog
Set-Alias -Name watch -Value Watch-Command
Set-Alias -Name sysinfo -Value Get-SystemSummary

Export-ModuleMember -Function @(
    'Watch-SystemTop', 'Watch-ProcessIo', 'Watch-NetConnection', 'Watch-ProcessStart',
    'Watch-EventLog', 'Watch-Command', 'Get-SystemSummary'
) -Alias @('top', 'iotop', 'nettop', 'pswatch', 'evtail', 'watch', 'sysinfo')
