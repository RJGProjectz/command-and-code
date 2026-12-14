# SysWatch Test Suite (Pester v5)
# Covers the live-monitor module scripts/powershell/SysWatch/SysWatch.psm1:
#   - rate maths (CPU %, total CPU from Idle, I/O bytes per second, PID reuse) on synthetic samples
#   - formatting helpers, connection diffing, process triage flags, event-log XPath
#   - a smoke run of every exported command in object mode on Windows
# Nothing here changes the host: the live tests only read CIM, NetTCPIP and the System event log.

BeforeAll {
    $script:ModulePath = Join-Path $PSScriptRoot '../../scripts/powershell/SysWatch/SysWatch.psm1'
    Import-Module $script:ModulePath -Force
}

AfterAll {
    Remove-Module SysWatch -ErrorAction SilentlyContinue
}

Describe 'Module surface' {
    It 'exports the seven commands and nothing else' {
        $expected = @('Get-SystemSummary', 'Watch-Command', 'Watch-EventLog', 'Watch-NetConnection',
            'Watch-ProcessIo', 'Watch-ProcessStart', 'Watch-SystemTop')
        @((Get-Command -Module SysWatch -CommandType Function).Name | Sort-Object) | Should -Be $expected
    }

    It 'exports the short alias <Alias> for <Command>' -ForEach @(
        @{ Alias = 'top'; Command = 'Watch-SystemTop' }
        @{ Alias = 'iotop'; Command = 'Watch-ProcessIo' }
        @{ Alias = 'nettop'; Command = 'Watch-NetConnection' }
        @{ Alias = 'pswatch'; Command = 'Watch-ProcessStart' }
        @{ Alias = 'evtail'; Command = 'Watch-EventLog' }
        @{ Alias = 'watch'; Command = 'Watch-Command' }
        @{ Alias = 'sysinfo'; Command = 'Get-SystemSummary' }
    ) {
        (Get-Alias -Name $Alias).Definition | Should -Be $Command
    }

    It 'is ASCII-only (Windows PowerShell 5.1 reads it without a BOM)' {
        $bytes = [System.IO.File]::ReadAllBytes((Resolve-Path $script:ModulePath))
        @($bytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0
    }

    It 'has help with an example for <_>' -ForEach @('Get-SystemSummary', 'Watch-Command', 'Watch-EventLog',
        'Watch-NetConnection', 'Watch-ProcessIo', 'Watch-ProcessStart', 'Watch-SystemTop') {
        $help = Get-Help -Name $_ -Full
        $help.Synopsis | Should -Not -BeNullOrEmpty
        @($help.examples.example).Count | Should -BeGreaterThan 0
    }

    It 'does not compile code, evaluate strings or write to the host' {
        $tokens = $null
        $parseErrors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $script:ModulePath), [ref]$tokens, [ref]$parseErrors)
        $parseErrors | Should -BeNullOrEmpty
        $commands = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true) |
                ForEach-Object { $_.GetCommandName() })
        $commands | Should -Not -Contain 'Add-Type'
        $commands | Should -Not -Contain 'Invoke-Expression'
        $commands | Should -Not -Contain 'Write-Host'
    }
}

Describe 'ConvertTo-ProcessRate' {
    BeforeAll {
        # One second apart (1e7 x 100 ns) on a 4-processor machine.
        function Get-TestSampleEntry {
            param([int]$ProcessId, [string]$Name, [double]$Cpu, [double]$Timestamp, [double]$Read = 0, [double]$Write = 0, [double]$Other = 0)
            [PSCustomObject]@{
                ProcessId = $ProcessId; Name = $Name; CpuTime100ns = $Cpu; Timestamp100ns = $Timestamp
                WorkingSetBytes = 200MB; PrivateWorkingSetBytes = 100MB
                ReadBytes = $Read; WriteBytes = $Write; OtherBytes = $Other; ThreadCount = 4; HandleCount = 50
            }
        }
        $script:Previous = @{
            0   = Get-TestSampleEntry -ProcessId 0 -Name 'Idle' -Cpu 0 -Timestamp 0
            100 = Get-TestSampleEntry -ProcessId 100 -Name 'busy' -Cpu 0 -Timestamp 0 -Read 1000 -Write 5000
            200 = Get-TestSampleEntry -ProcessId 200 -Name 'old' -Cpu 9e9 -Timestamp 0 -Read 9e9
        }
        $script:Current = @{
            # Idle used 3 of the 4 processor-seconds -> 75 % idle -> 25 % total.
            0   = Get-TestSampleEntry -ProcessId 0 -Name 'Idle' -Cpu 3e7 -Timestamp 1e7
            # One full processor-second on 4 processors -> 25 %.
            100 = Get-TestSampleEntry -ProcessId 100 -Name 'busy' -Cpu 1e7 -Timestamp 1e7 -Read 3048 -Write 5000 -Other 512
            # Same PID, different name, smaller counters: PID reuse.
            200 = Get-TestSampleEntry -ProcessId 200 -Name 'reused' -Cpu 5 -Timestamp 1e7 -Read 10
            # Not in the previous sample at all.
            300 = Get-TestSampleEntry -ProcessId 300 -Name 'fresh' -Cpu 1e6 -Timestamp 1e7
        }
        $script:Rates = InModuleScope SysWatch -Parameters @{ Previous = $script:Previous; Current = $script:Current } {
            param($Previous, $Current)
            ConvertTo-ProcessRate -Previous $Previous -Current $Current -LogicalProcessorCount 4
        }
    }

    It 'normalises process CPU to the whole machine' {
        ($script:Rates.Processes | Where-Object ProcessId -eq 100).CpuPercent | Should -Be 25
    }

    It 'derives total CPU from the Idle process' {
        $script:Rates.TotalCpuPercent | Should -Be 25
    }

    It 'does not list the Idle process' {
        $script:Rates.Processes.ProcessId | Should -Not -Contain 0
        @($script:Rates.Processes).Count | Should -Be 3
    }

    It 'computes I/O bytes per second from the counter deltas' {
        $busy = $script:Rates.Processes | Where-Object ProcessId -eq 100
        $busy.ReadBytesPerSec | Should -Be 2048
        $busy.WriteBytesPerSec | Should -Be 0
        $busy.OtherBytesPerSec | Should -Be 512
    }

    It 'treats a reused PID as a new process instead of reporting a negative or huge rate' {
        $reused = $script:Rates.Processes | Where-Object ProcessId -eq 200
        $reused.CpuPercent | Should -Be 0
        $reused.ReadBytesPerSec | Should -Be 0
    }

    It 'reports zero rates for a process seen for the first time' {
        ($script:Rates.Processes | Where-Object ProcessId -eq 300).CpuPercent | Should -Be 0
    }

    It 'falls back to the sum of processes when there is no Idle entry' {
        $rates = InModuleScope SysWatch -Parameters @{ Previous = $script:Previous; Current = $script:Current } {
            param($Previous, $Current)
            $withoutIdle = @{}
            foreach ($key in $Current.Keys) { if ($key -ne 0) { $withoutIdle[$key] = $Current[$key] } }
            ConvertTo-ProcessRate -Previous $Previous -Current $withoutIdle -LogicalProcessorCount 4
        }
        $rates.TotalCpuPercent | Should -Be 25
    }

    It 'never reports more than 100 percent' {
        $rates = InModuleScope SysWatch {
            $entry = { param($Cpu, $Timestamp) [PSCustomObject]@{
                    ProcessId = 7; Name = 'hot'; CpuTime100ns = $Cpu; Timestamp100ns = $Timestamp; WorkingSetBytes = 1; PrivateWorkingSetBytes = 1
                    ReadBytes = 0; WriteBytes = 0; OtherBytes = 0; ThreadCount = 1; HandleCount = 1 } }
            ConvertTo-ProcessRate -Previous @{ 7 = (& $entry 0 0) } -Current @{ 7 = (& $entry 9e7 1e7) } -LogicalProcessorCount 2
        }
        $rates.Processes[0].CpuPercent | Should -Be 100
        $rates.TotalCpuPercent | Should -Be 100
    }
}

Describe 'Formatting helpers' {
    It 'formats <Bytes> bytes as <Expected>' -ForEach @(
        @{ Bytes = 0; Expected = '0 B' }
        @{ Bytes = 1023; Expected = '1,023 B' }
        @{ Bytes = 1536; Expected = '1.5 KB' }
        @{ Bytes = 1GB; Expected = '1.0 GB' }
        @{ Bytes = 5.5TB; Expected = '5.5 TB' }
        @{ Bytes = -5; Expected = '0 B' }
    ) {
        InModuleScope SysWatch -Parameters @{ Bytes = $Bytes } { param($Bytes) Format-ByteSize -Bytes $Bytes } | Should -Be $Expected
    }

    It 'draws a bar for <Percent> percent as <Expected>' -ForEach @(
        @{ Percent = 0; Expected = '[..........]' }
        @{ Percent = 50; Expected = '[#####.....]' }
        @{ Percent = 100; Expected = '[##########]' }
        @{ Percent = 250; Expected = '[##########]' }
        @{ Percent = -3; Expected = '[..........]' }
    ) {
        InModuleScope SysWatch -Parameters @{ Percent = $Percent } { param($Percent) Format-PercentBar -Percent $Percent -Width 10 } | Should -Be $Expected
    }

    It 'formats a time span of <Seconds> s as <Expected>' -ForEach @(
        @{ Seconds = 59; Expected = '00:59' }
        @{ Seconds = 3725; Expected = '01:02:05' }
        @{ Seconds = 273600; Expected = '3d 04:00' }
    ) {
        InModuleScope SysWatch -Parameters @{ Seconds = $Seconds } { param($Seconds) Format-TimeSpanText -TimeSpan ([TimeSpan]::FromSeconds($Seconds)) } | Should -Be $Expected
    }

    It 'truncates long text to the column width and collapses whitespace' {
        InModuleScope SysWatch { Limit-Text -Text "abc`r`n   defghij" -Width 8 } | Should -Be 'abc def~'
        InModuleScope SysWatch { Limit-Text -Text $null -Width 8 } | Should -Be ''
    }

    It 'brackets IPv6 endpoints' {
        InModuleScope SysWatch { Format-Endpoint -Address '10.0.0.5' -Port 443 } | Should -Be '10.0.0.5:443'
        InModuleScope SysWatch { Format-Endpoint -Address 'fe80::1' -Port 443 } | Should -Be '[fe80::1]:443'
    }

    It 'picks a color by load' {
        InModuleScope SysWatch { Get-LoadColor -Percent 10 } | Should -Be 'Green'
        InModuleScope SysWatch { Get-LoadColor -Percent 75 } | Should -Be 'Yellow'
        InModuleScope SysWatch { Get-LoadColor -Percent 95 } | Should -Be 'Red'
    }

    It 'writes frames to the pipeline as plain text when there is no console' {
        $output = InModuleScope SysWatch {
            Show-ConsoleFrame -Interactive $false -Line @((New-FrameLine -Text 'one' -Color 'Red'), (New-FrameLine -Text 'two'))
        }
        $output | Should -Be @('one', 'two', '')
    }
}

Describe 'Network connection helpers' {
    It 'recognises loopback address <Address>' -ForEach @(
        @{ Address = '127.0.0.1'; Expected = $true }
        @{ Address = '127.10.20.30'; Expected = $true }
        @{ Address = '::1'; Expected = $true }
        @{ Address = '0.0.0.0'; Expected = $true }
        @{ Address = '10.1.2.3'; Expected = $false }
        @{ Address = '2001:db8::1'; Expected = $false }
    ) {
        InModuleScope SysWatch -Parameters @{ Address = $Address } { param($Address) Test-LoopbackAddress -Address $Address } | Should -Be $Expected
    }

    It 'reports opened and closed connections between two snapshots' {
        $difference = InModuleScope SysWatch {
            $previous = @{ 'a' = [PSCustomObject]@{ Key = 'a' }; 'b' = [PSCustomObject]@{ Key = 'b' } }
            $current = @{ 'b' = [PSCustomObject]@{ Key = 'b' }; 'c' = [PSCustomObject]@{ Key = 'c' } }
            Compare-NetConnectionSnapshot -Previous $previous -Current $current
        }
        @($difference.Opened).Key | Should -Be @('c')
        @($difference.Closed).Key | Should -Be @('a')
    }

    It 'reports nothing when the snapshots are identical' {
        $difference = InModuleScope SysWatch {
            $same = @{ 'a' = [PSCustomObject]@{ Key = 'a' } }
            Compare-NetConnectionSnapshot -Previous $same -Current $same
        }
        @($difference.Opened).Count | Should -Be 0
        @($difference.Closed).Count | Should -Be 0
    }
}

Describe 'Get-ProcessStartFlag' {
    It 'flags <Name> as <Expected>' -ForEach @(
        @{ Name = 'notepad.exe'; Path = 'C:\Windows\System32\notepad.exe'; CommandLine = 'notepad.exe C:\notes.txt'; Expected = '' }
        @{ Name = 'update.exe'; Path = 'C:\Users\alice\AppData\Local\Temp\update.exe'; CommandLine = 'update.exe'; Expected = 'UserWritablePath' }
        @{ Name = 'tool.exe'; Path = 'C:\ProgramData\tool.exe'; CommandLine = 'tool.exe'; Expected = 'UserWritablePath' }
        @{ Name = 'powershell.exe'; Path = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; CommandLine = 'powershell.exe -NoProfile -File C:\Scripts\job.ps1'; Expected = 'ScriptHost' }
        @{ Name = 'powershell.exe'; Path = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; CommandLine = 'powershell -w hidden -enc UwB0AGEAcgB0AC0AUwBsAGUAZQBwAA=='; Expected = 'ScriptHost,Encoded' }
        @{ Name = 'mshta.exe'; Path = 'C:\Windows\System32\mshta.exe'; CommandLine = 'mshta https://example.com/a.hta'; Expected = 'ScriptHost,Network' }
        @{ Name = 'svchost.exe'; Path = $null; CommandLine = $null; Expected = '' }
    ) {
        $flags = InModuleScope SysWatch -Parameters @{ Name = $Name; Path = $Path; CommandLine = $CommandLine } {
            param($Name, $Path, $CommandLine)
            Get-ProcessStartFlag -Name $Name -ExecutablePath $Path -CommandLine $CommandLine
        }
        (@($flags) -join ',') | Should -Be $Expected
    }

    It 'does not call an ordinary -e style switch followed by a short word encoded' {
        $flags = InModuleScope SysWatch { Get-ProcessStartFlag -Name 'tool.exe' -ExecutablePath 'C:\Tools\tool.exe' -CommandLine 'tool.exe -e production' }
        @($flags) | Should -Not -Contain 'Encoded'
    }
}

Describe 'Get-EventLogXPath' {
    It 'matches every event when there is no filter' {
        InModuleScope SysWatch { Get-EventLogXPath } | Should -Be '*'
    }

    It 'filters on record ID' {
        InModuleScope SysWatch { Get-EventLogXPath -AfterRecordId 42 } | Should -Be '*[System[(EventRecordID > 42)]]'
    }

    It 'filters on event IDs' {
        InModuleScope SysWatch { Get-EventLogXPath -Id 4624, 4625 } | Should -Be '*[System[(EventID=4624 or EventID=4625)]]'
    }

    It 'combines record ID and event IDs' {
        InModuleScope SysWatch { Get-EventLogXPath -AfterRecordId 0 -Id 7045 } | Should -Be '*[System[(EventRecordID > 0) and (EventID=7045)]]'
    }
}

Describe 'Live smoke run (Windows, read-only)' -Skip:($env:OS -ne 'Windows_NT') {
    It 'Watch-SystemTop -AsObject returns Top rows per category with sane totals' {
        $rows = @(Watch-SystemTop -Count 1 -Top 3 -IntervalSeconds 1 -AsObject)
        @($rows | Where-Object Category -eq 'Cpu').Count | Should -Be 3
        @($rows | Where-Object Category -eq 'Memory').Count | Should -Be 3
        $rows[0].TotalCpuPercent | Should -BeGreaterOrEqual 0
        $rows[0].TotalCpuPercent | Should -BeLessOrEqual 100
        $rows[0].TotalMemoryPercent | Should -BeGreaterThan 0
        $rows[0].TimestampUtc | Should -Match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$'
        $memoryRows = @($rows | Where-Object Category -eq 'Memory')
        $memoryRows[0].MemoryBytes | Should -BeGreaterOrEqual $memoryRows[1].MemoryBytes
    }

    It 'Watch-SystemTop draws a text frame when output is captured' {
        $frame = @(Watch-SystemTop -Count 1 -IntervalSeconds 1)
        ($frame -join "`n") | Should -Match 'CPU\s+\['
        ($frame -join "`n") | Should -Match 'TOP 5 BY CPU'
        ($frame -join "`n") | Should -Match 'TOP 5 BY MEMORY'
    }

    It 'Watch-ProcessIo -AsObject returns ranked rows sorted by total I/O' {
        $rows = @(Watch-ProcessIo -Count 1 -Top 4 -IntervalSeconds 1 -AsObject)
        $rows.Count | Should -Be 4
        $rows[0].TotalBytesPerSec | Should -BeGreaterOrEqual $rows[3].TotalBytesPerSec
        $rows[0].TotalBytesPerSec | Should -Be ($rows[0].ReadBytesPerSec + $rows[0].WriteBytesPerSec)
    }

    It 'Watch-NetConnection -AsObject reports the baseline as Existing rows only' {
        $rows = @(Watch-NetConnection -Count 1 -AsObject -IncludeLoopback)
        @($rows | Where-Object Event -ne 'Existing').Count | Should -Be 0
    }

    It 'Watch-ProcessStart stops after the requested duration without error' {
        { Watch-ProcessStart -DurationSeconds 2 -AsObject | Out-Null } | Should -Not -Throw
    }

    It 'Watch-EventLog returns the tail of the System log as objects' {
        $rows = @(Watch-EventLog -LogName System -Tail 2 -DurationSeconds 1 -IntervalSeconds 1 -AsObject)
        $rows.Count | Should -BeGreaterOrEqual 1
        $rows[0].LogName | Should -Be 'System'
        $rows[0].RecordId | Should -BeGreaterThan 0
    }

    It 'Watch-EventLog fails with a clear message for a log that does not exist' {
        { Watch-EventLog -LogName 'SysWatch-No-Such-Log' -DurationSeconds 1 } | Should -Throw "*SysWatch-No-Such-Log*"
    }

    It 'Watch-Command runs the script block and keeps going when it fails' {
        (@(Watch-Command -Count 1 { 'marker-' + (2 + 2) }) -join "`n") | Should -Match 'marker-4'
        (@(Watch-Command -Count 1 { throw 'boom' }) -join "`n") | Should -Match 'ERROR: boom'
    }

    It 'Get-SystemSummary returns one object with disks and consistent memory figures' {
        $summary = Get-SystemSummary
        $summary.ComputerName | Should -Be $env:COMPUTERNAME
        $summary.MemoryUsedBytes | Should -BeLessOrEqual $summary.MemoryTotalBytes
        $summary.CpuPercent | Should -BeLessOrEqual 100
        @($summary.Disks).Count | Should -BeGreaterThan 0
        $summary.PendingReboot | Should -BeOfType [bool]
    }

    It 'Get-SystemSummary -AsText prints the CPU, memory and disk lines' {
        $text = @(Get-SystemSummary -AsText) -join "`n"
        $text | Should -Match 'CPU\s+\['
        $text | Should -Match 'MEMORY\s+\['
        $text | Should -Match 'DISK [A-Z]:'
    }
}
