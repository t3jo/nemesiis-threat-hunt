#requires -Version 4.0

<#
.SYNOPSIS
  Looks for traces of NemesIIS (CVE-2026-142748) on an IIS server: attempts, compiled attack code, started programs, and what an
  attacker may have left behind. Writes a report (HTML, CSV and JSON) and changes nothing else.
.DESCRIPTION
  Run it in a 64-bit PowerShell with "Run as administrator":
    powershell -ExecutionPolicy Bypass -File .\Invoke-NemesiisHunt.ps1 -OutputFolder D:\Hunt
  It only reads. It connects to no other computer and never shows a machine key.
  On a server that may be broken into, write the report to another drive, so that no deleted file is overwritten.

  Every finding has a level:
    Persistent  something that looks like a way back in
    Executed    a program was started, or its output lies on the disk
    Compiled    ASP.NET compiled a page whose address holds attack code
    Attempt     a request in a log. Its status doesn't tell whether it worked
    Review      new or unusual, often harmless. Somebody who knows the server has to look
  The verdict is the highest of the first four. "Nothing found" is no proof: see "What was read" in the report.

  Every finding has an ID, and "Evidence" says where its source is: a log file with the number of the line, or an event log with
  the number of the record. The report never shows the text of an attack or of a script. To see it, open the source:
    Get-Content <file> | Select-Object -Index (<line> - 1)
    Get-WinEvent -LogName <log> -FilterXPath '*[System[EventRecordID=<record>]]' | Format-List *
.PARAMETER Since
  Looks at what is newer than this, in UTC. The first attacks were reported on 2026-12-08.
.PARAMETER OutputFolder
  A new folder for the report is made in here. Not in the folder of a web site, where others could download it.
.PARAMETER LogPath
  Folders with IIS logs, for example copies. Without it, the folders come from the configuration of IIS.
.PARAMETER HttpErrPath
  Folder with the logs of HTTP.sys (httperr*.log).
.PARAMETER LogsOnly
  Reads nothing but the logs in LogPath and HttpErrPath. For copied logs on another computer; needs no administrator.
.PARAMETER HideAddresses
  For a report that you pass on: addresses become "address 1", and names of the computer and command lines are left out.
  Look through the report all the same.
.PARAMETER MaxEvents
  The most events to read from one event log. The report says when there were more.
.PARAMETER SaveEvery
  After so many seconds the report so far is saved in the folder "not-finished", and again each time they have passed. So a run that
  is stopped isn't lost. The folder goes away when the script is done.
.PARAMETER IisConfig
  Another applicationHost.config. For tests.
.PARAMETER NetFolder
  Another folder instead of Microsoft.NET. For tests.
.LINK
  https://logbouncer.com/nemesiis-threat-hunting/
.NOTES
  MIT License. Copyright (c) 2026 Tejo
#>
[CmdletBinding()]
param(
    [datetime]$Since = '2026-12-01',
    [string]$OutputFolder = '.',
    [string[]]$LogPath,
    [string]$HttpErrPath,
    [switch]$LogsOnly,
    [switch]$HideAddresses,
    [int]$MaxEvents = 500000,
    [int]$SaveEvery = 300,
    [string]$IisConfig = "$env:windir\System32\inetsrv\config\applicationHost.config",
    [string]$NetFolder = "$env:windir\Microsoft.NET"
)
$ErrorActionPreference = 'Stop'
$version = '1.1.3'
$started = [datetime]::UtcNow
$Since = if ($Since.Kind -eq 'Local') { $Since.ToUniversalTime() } else { [datetime]::SpecifyKind($Since, 'Utc') }
$sinceText = $Since.ToString('yyyy-MM-dd HH:mm:ss')
$oldText = $Since.AddHours(-1).ToString('yyyy-MM-dd HH:mm:ss')

#region Results
$levels = 'Persistent', 'Executed', 'Compiled', 'Attempt', 'Review'
$findings = New-Object Collections.ArrayList
$coverage = New-Object Collections.ArrayList
$requests = New-Object Collections.ArrayList
$versions = New-Object Collections.ArrayList
$keys = New-Object Collections.ArrayList
$attackMinutes = @{}
$attempts = @{}
$doneMinutes = @{}
$siteAnswers = @{}
$addressNames = @{}

function Format-Text([string]$Text, [int]$Max = 300) {
    # Logs, file names and command lines hold what attackers wrote. Nothing in it may hide or turn text around in a report.
    $clean = [regex]::Replace($Text, '[\p{C}\u2028\u2029]+', ' ').Trim()
    if ($clean.Length -gt $Max) { $clean.Substring(0, $Max) + '...' } else { $clean }
}
function Format-Time($Time) { if ($Time) { ([datetime]$Time).ToString('yyyy-MM-dd HH:mm:ss') } else { '' } }
function Hide-Address([string]$Address) {
    if (-not $HideAddresses -or -not $Address) { return $Address }
    if (-not $addressNames.ContainsKey($Address)) { $addressNames[$Address] = "address $($addressNames.Count + 1)" }
    $addressNames[$Address]
}
function Add-Finding([string]$Level, [string]$Area, [string]$What, [string]$Where = '', [string]$Detail = '', $Time = $null, [string]$Next = '', [string]$Evidence = '', [string]$TimeFrom = '') {
    # A time comes from an event if the evidence is one, and otherwise from the date of the file in Where.
    if (-not $Time) { $TimeFrom = '' } elseif (-not $TimeFrom) { $TimeFrom = if ($Evidence) { 'event' } else { 'file date' } }
    [void]$findings.Add([pscustomobject]@{
        Id = ''; Level = $Level; Area = $Area; TimeUtc = Format-Time $Time; TimeFrom = $TimeFrom; What = Format-Text $What; Where = Format-Text $Where 400
        Detail = Format-Text $Detail 600; Evidence = Format-Text $Evidence 600; Next = $Next
    })
}
function Get-Evidence($Events) {
    # Where to find these events of one log: the number of the record, or of the first and the last one.
    $all = @($Events)
    if ($all.Count -eq 1) { "$($all[0].LogName) log, record $($all[0].RecordId)" }
    else { "$($all[0].LogName) log, $($all.Count) records, the first is $($all[0].RecordId) and the last $($all[-1].RecordId)" }
}
function Join-Folder([string]$Folder, [string]$Name) {
    # Join-Path fails when the drive isn't there, and one such folder would stop a whole check.
    "$($Folder.TrimEnd('\'))\$Name"
}
function Add-Coverage([string]$State, [string]$Source, [string]$Text) {
    [void]$coverage.Add([pscustomobject]@{ State = $State; Source = $Source; Text = Format-Text $Text 500 })
}
function Save-Unfinished([string]$During, [switch]$Now) {
    # A run can take hours. Whoever stops it or closes the window keeps what was found until then.
    # Now: sooner than usual, because a long check is done or comes next. Never in a short run.
    if ($script:sinceSaved.Elapsed.TotalSeconds -lt $SaveEvery -and -not ($Now -and ([datetime]::UtcNow - $started).TotalSeconds -ge $SaveEvery)) { return }
    try {
        if (-not (Test-Path -LiteralPath $unfinished)) {
            [void](New-Item -ItemType Directory -Path $unfinished)
            Write-Host "    From now on, the report so far is saved in $unfinished"
        }
        if ($During -eq 'Logs') { Add-LogFindings }
        Write-Report $unfinished $During
    }
    catch { if (-not $script:saveFailed) { $script:saveFailed = $true; Write-Host "    The report so far could not be saved: $($_.Exception.Message)" } }
    $script:sinceSaved.Restart()
}
function Invoke-Check([string]$Name, [scriptblock]$Check) {
    Write-Host "  $Name"
    Save-Unfinished $Name -Now:('Versions', 'Web files', 'Programs' -contains $Name)
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try { . $Check } catch { Add-Coverage 'Not read' $Name "Stopped with an error: $($_.Exception.Message)"; Write-Host '    STOPPED WITH AN ERROR' }
    [GC]::Collect()
    if ($watch.Elapsed.TotalSeconds -ge 5) { Write-Host "    $([math]::Round($watch.Elapsed.TotalSeconds)) seconds, up to $([math]::Round((Get-Process -Id $PID).PeakWorkingSet64 / 1MB)) MB" }
}
#endregion

#region Signs of an attack
$ignoreCase = [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'
$dotFolders = New-Object regex '(?:/(?:\.{3,}|\u2026)){3,}', $ignoreCase
$dotFolder = New-Object regex '/(?:\.{3,}|\u2026)(?:/|$)', $ignoreCase
$targets = New-Object regex 'WinSxS|aspnet_webadmin|NEMESIIS', $ignoreCase
$pageCode = New-Object regex 'Shared[+ ]+Sub[+ ]+New|#(?:If|Const)[+ ]', $ignoreCase
$quotes = New-Object regex '[\u201C\u201D\uFF02]', $ignoreCase
$lineBreaks = New-Object regex '[\u0085\u2028\u2029]', $ignoreCase
$marker = New-Object regex '/\((?:[A-Z]\([^)/]*\))+\)?', $ignoreCase
$parent = New-Object regex '[/\\]\.\.(?:[/\\]|$)', $ignoreCase
$shortName = New-Object regex '/[^/]{1,8}~\d+\.(?:con|asa|jso)(?:/|$)', $ignoreCase
$shortCopy = New-Object regex '/[^/]{1,8}~\d{1,2}\.(?:bak|asp)$', $ignoreCase
$cveNumber = New-Object regex 'CVE[-_]?2026[-_]?142748', $ignoreCase
$beforeAttack = New-Object regex '/__nm_[0-9a-f]{8}_[0-9a-f]{8}\.aspz$', $ignoreCase
# A web shell is called by a name from published reports, or with the command that attackers try first. Its name can be random then.
$shellPage = New-Object regex '/(?:(?:w[0-9a-f]{8}|_vti_[0-9a-f]{6}|win_upd|vnrr0x|inject_memshell)\.aspx|default_jsbg\.ashx|[^/]+\.q7x)$', $ignoreCase
$shellCommand = New-Object regex '(?:^|&)(?:c|cmd|command|exec|run)=whoami(?:[ +/&]|$)', $ignoreCase
$shellCall = 'web shell call'
$memoryRead = 'IIS2Bleed, memory read (CVE-2026-145705)'
# A scanner that says what it is, and asks for a normal page. Its 200 is the answer to that page.
$onlyNamed = 'NemesIIS in the name of the browser only'
# So long that code may have been running, or that the server was busy
$slow = 60000
$startsProgram = New-Object regex 'WScript|Process\.?Start|Shell\(|cmd(?:\.exe)?\b|powershell', $ignoreCase
$loadsCode = New-Object regex 'Assembly|Deserialize|Formatter|FromBase64|InputStream|BinaryRead', $ignoreCase
$onlyTests = New-Object regex 'AddHeader|Headers|Response|MachineName|GetHostName', $ignoreCase
# Files that no Windows site should have. How a site answers them shows what its status codes are worth.
$nonsense = New-Object regex '/\.(?:git|env)(?:/|$|\.)|/wp-(?:login|admin|content|includes)|/phpmyadmin', $ignoreCase
# A line without any of these can't be an attack. Searching for plain text is several times faster than a regular expression.
$hints = @('/...', '2f...', '%e2%80%', '%ef%bc%82', '%2e%2e', 'winsxs', 'aspnet_webadmin', 'nemesiis', 'shared+sub', 'shared%20sub', '#if', '#const', '%23if', '%23const', '=whoami', '142748', '/__nm_', '/_vti_', '/win_upd.', '/vnrr0x.', '/inject_memshell.', '/default_jsbg.', '.q7x', ' 206 0 998 ', ' 206 998 ', '/(', '/.git', '/.env', '/wp-', '/phpmyadmin', '#fields: ') +
    @(0x2026, 0x0085, 0x201C, 0x201D, 0x2028, 0x2029, 0xFF02 | ForEach-Object { [string][char]$_ }) + @(0..9 | ForEach-Object { "~$_" })
# Most lines with a hint are harmless all the same, for example those of a site with sessions in the address. A short line without % and
# without any of these can't be an attack either, so it needs no closer look.
$worthALook = New-Object regex '\.\.|[\u2026\u0085\u201C\u201D\u2028\u2029\uFF02]|WinSxS|aspnet_webadmin|NEMESIIS|Shared[+ ]+Sub|#(?:If|Const)|~\d+\.(?:con|asa|jso|bak|asp)|/\.(?:git|env)|/wp-|/phpmyadmin|=whoami|142748|/__nm_|/_vti_[0-9a-f]{6}\.|/win_upd\.|/vnrr0x\.|/inject_memshell\.|/default_jsbg\.|\.q7x|/w[0-9a-f]{8}\.aspx| 206 (?:0 )?998 ', ([Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant, Compiled')

# This name can't be found by plain text. The text is in small letters already.
$randomPage = New-Object regex '/w[0-9a-f]{8}\.aspx', ([Text.RegularExpressions.RegexOptions]'CultureInvariant, Compiled')

function ConvertFrom-Percent([string]$Text) {
    for ($i = 0; $i -lt 2 -and $Text.Contains('%'); $i++) { $Text = [Uri]::UnescapeDataString($Text) }
    $Text
}
function Get-Signs([string]$Path, [string]$Query, [string]$Agent, [string]$Status) {
    # Returns which attack a request looks like, and what its code does. '' for a normal request.
    # A server under attack has hundreds of thousands of these, so the clear signs come first.
    $p = if ($Path.Contains('%')) { ConvertFrom-Percent $Path } else { $Path }
    $q = if ($Query.Contains('%')) { ConvertFrom-Percent $Query } else { $Query }
    $all = "$p $q"
    $attack = ''
    if ($dotFolders.IsMatch($p) -or $targets.IsMatch($all) -or $pageCode.IsMatch($all)) { $attack = 'NemesIIS' }
    else {
        $hasQuotes = $quotes.IsMatch($p); $hasBreaks = $lineBreaks.IsMatch($p); $hasMarker = $marker.IsMatch($p)
        if ($hasQuotes -and $hasBreaks) { $attack = 'NemesIIS' }
        elseif ($hasMarker -and ($parent.IsMatch($p) -or $q -match '^[/\\]*\.\.[/\\]')) { $attack = 'access bypass (CVE-2026-105519)' }
        elseif ([int]($hasQuotes -or $hasBreaks) + [int]$hasMarker + [int]$dotFolder.IsMatch($p) + [int]($p.Length -ge 260) -ge 2) { $attack = 'possible NemesIIS' }
        elseif ($shellCommand.IsMatch($q) -or $shellPage.IsMatch($p)) { $attack = $shellCall }
        # Old links to files with a short name can still work, so only what IIS refuses counts here.
        elseif ($shortName.IsMatch($p) -or ($Status -eq '404' -and $shortCopy.IsMatch($p))) { $attack = 'IIS2Bleed (CVE-2026-145705)' }
        elseif ($beforeAttack.IsMatch($p)) { $attack = 'check before an attack' }
        if ((-not $attack -or $attack -eq 'possible NemesIIS') -and ($targets.IsMatch($Agent) -or $cveNumber.IsMatch($Agent))) { $attack = if ($attack) { 'NemesIIS' } else { $onlyNamed } }
    }
    $code = ''
    if ($attack -like '*NemesIIS') {
        $code = if ($startsProgram.IsMatch($all)) { 'starts a program' } elseif ($loadsCode.IsMatch($all)) { 'loads code' } elseif ($onlyTests.IsMatch($all)) { 'test' } else { 'unknown' }
    }
    [pscustomobject]@{ Attack = $attack; Code = $code }
}
#endregion

#region Logs
function Get-LineCount([string]$Text) {
    # Taking the line breaks out and comparing the length is many times faster than a loop.
    $Text.Length - $Text.Replace("`n", '').Length
}
function Test-Old([string]$Line) {
    # Lines are in the order of their time, more or less: one hour is left for those that are not.
    $Line -match '^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d ' -and [string]::CompareOrdinal($Line.Substring(0, 19), $oldText) -lt 0
}
function Test-OldFile([IO.FileStream]$Stream) {
    # True if the last line of a log is too old. Then nothing in it is of interest, and a log can have a gigabyte.
    $length = [int][math]::Min([long]65536, $Stream.Length)
    $bytes = New-Object byte[] $length
    [void]$Stream.Seek(-$length, 'End')
    $count = $Stream.Read($bytes, 0, $length)
    [void]$Stream.Seek(0, 'Begin')
    $lines = @([Text.Encoding]::UTF8.GetString($bytes, 0, $count).TrimEnd([char[]]"`r`n").Split([char]10))
    $lines.Count -gt 1 -and (Test-Old $lines[-1])
}
function Show-Progress([long]$Position) {
    # Logs can have many gigabytes. Without the decimal points and [double], PowerShell takes the numbers for small ones and fails.
    [double]$done = $script:bytesDone + $Position
    $progress = @{ Activity = 'Reading logs'; Status = "$($script:progressText), $([math]::Round($done / 1MB)) of $([math]::Round($script:bytesTotal / 1MB)) MB"; PercentComplete = [math]::Min(100.0, 100.0 * $done / [math]::Max(1.0, $script:bytesTotal)) }
    $seconds = $script:clock.Elapsed.TotalSeconds
    if ($seconds -gt 10 -and $done -gt 0) { $progress.SecondsRemaining = [int][math]::Min(8640000.0, [math]::Max(0.0, $seconds / $done * ($script:bytesTotal - $done))) }
    Write-Progress @progress
}
function Select-LogBlock([string]$File) {
    # Returns the log in blocks, each with the places of the lines that hold one of the hints. One block at a time stays in memory.
    $stream = New-Object IO.FileStream $File, 'Open', 'Read', 'ReadWrite, Delete', 1048576, 'SequentialScan'
    try {
        if (Test-OldFile $stream) { return }
        $reader = New-Object IO.StreamReader $stream, ([Text.Encoding]::UTF8), $true, 1048576
        # Not New-Object, neither for the buffer nor for the text: PowerShell 4 then needs several seconds for each block.
        $buffer = [Array]::CreateInstance([char], 4194304)
        $builder = New-Object Text.StringBuilder 4194304
        $rest = ''
        $newLine = [char]10
        $number = 1; $blocks = 0
        do {
            $count = $reader.Read($buffer, 0, $buffer.Length)
            $text = if ($count) { [void]$builder.Clear(); $rest + $builder.Append($buffer, 0, $count).ToString() } elseif ($rest) { "$rest`n" } else { break }
            Show-Progress $stream.Position
            $last = $text.LastIndexOf($newLine)
            $rest = $text.Substring($last + 1)
            # After a crash of Windows, a log can hold a long row of zeros. The lines before it still count.
            if ($rest.Length -gt 32MB) { $script:isCutOff = $true; break }
            if ($last -lt 0) { continue }
            $lower = $text.ToLowerInvariant()
            $starts = New-Object 'Collections.Generic.SortedSet[int]'
            $lastLine = if ($last -gt 0) { $text.LastIndexOf($newLine, $last - 1) + 1 } else { 0 }
            # The names of the columns are needed even if everything else in this block is too old.
            $search = if (Test-Old $text.Substring($lastLine, [math]::Min(20, $last - $lastLine))) { , '#fields: ' } else { $hints }
            foreach ($hint in $search) {
                $at = $lower.IndexOf($hint, 0, $last + 1, [StringComparison]::Ordinal)
                while ($at -ge 0) {
                    [void]$starts.Add($lower.LastIndexOf($newLine, $at) + 1)
                    $at = $lower.IndexOf($newLine, $at)
                    $at = $lower.IndexOf($hint, $at, $last + 1 - $at, [StringComparison]::Ordinal)
                }
            }
            if ($search.Count -gt 1) { foreach ($m in $randomPage.Matches($lower)) { if ($m.Index -lt $last) { [void]$starts.Add($lower.LastIndexOf($newLine, $m.Index) + 1) } } }
            if ($starts.Count) { [pscustomobject]@{ Text = $text; Starts = $starts; Number = $number } }
            $number += Get-LineCount $text
            # With much memory, .NET cleans up late, and this can grow to several gigabytes on a server that needs them for its sites.
            if (++$blocks % 16 -eq 0) { $text = $lower = $null; [GC]::Collect() }
        } while ($count)
    }
    finally { $stream.Dispose() }
}

function Read-AttackLog([string]$File, [string]$Site, [hashtable]$Answers) {
    $width = 0; $date = -1; $clock = -1
    $script:isCutOff = $false
    # The pipeline hands over one block after the other. A loop would first collect all of them.
    Select-LogBlock $File | ForEach-Object {
        $text = $_.Text; $lineNumber = $_.Number; $counted = 0
        foreach ($start in $_.Starts) {
            $line = $text.Substring($start, $text.IndexOf([char]10, $start) - $start).TrimEnd("`r")
            if ($line.StartsWith('#Fields: ', [StringComparison]::Ordinal)) {
                $names = $line.Substring(9).Trim().Split(' ')
                $width = $names.Length
                $date, $clock, $uri, $stem, $queryAt, $agentAt, $statusAt, $tookAt, $ipAt, $methodAt, $subAt, $reasonAt, $win32At = 'date', 'time', 'cs-uri', 'cs-uri-stem', 'cs-uri-query', 'cs(User-Agent)', 'sc-status', 'time-taken', 'c-ip', 'cs-method', 'sc-substatus', 's-reason', 'sc-win32-status' | ForEach-Object { [Array]::IndexOf($names, $_) }
                continue
            }
            if ($line.StartsWith('#', [StringComparison]::Ordinal) -or $date -lt 0 -or $clock -lt 0) { continue }
            if ($line.Length -lt 260 -and -not $line.Contains('%') -and -not $worthALook.IsMatch($line)) { continue }
            $f = $line.Split(' ')
            if ($f.Length -ne $width) { $script:badLines++; continue }
            $time = "$($f[$date]) $($f[$clock])"
            if ([string]::CompareOrdinal($time, $sinceText) -lt 0) { continue }
            # The log of HTTP.sys has one column for the whole address, that of IIS has two.
            if ($uri -ge 0) { $path, $query = $f[$uri].Split([char[]]'?', 2) }
            else {
                $path = if ($stem -ge 0) { $f[$stem] } else { '' }
                $query = if ($queryAt -ge 0) { $f[$queryAt] } else { '' }
            }
            $agent = if ($agentAt -ge 0) { $f[$agentAt] } else { '' }
            $status = if ($statusAt -ge 0) { $f[$statusAt] } else { '' }
            $signs = Get-Signs $path $query $agent $status
            # 998 is an access to memory that isn't allowed. Players and PDF readers get 206 all day, but without it.
            if (-not $signs.Attack -and $status -eq '206' -and $win32At -ge 0 -and $f[$win32At] -eq '998') { $signs.Attack = $memoryRead }
            if (-not $signs.Attack) {
                if ($Answers -and $nonsense.IsMatch($path)) {
                    if (-not $Answers.ContainsKey($Site)) { $Answers[$Site] = @(0, 0) }
                    $Answers[$Site][0]++
                    if ($status.StartsWith('2')) { $Answers[$Site][1]++ }
                }
                continue
            }
            $milliseconds = 0
            if ($tookAt -ge 0) { [void][int]::TryParse($f[$tookAt], [ref]$milliseconds) }
            $address = if ($ipAt -ge 0) { $f[$ipAt] } else { '' }
            if ($HideAddresses) { $address = Hide-Address $address }
            $method = if ($methodAt -ge 0) { $f[$methodAt] } else { '' }
            $sub = if ($subAt -ge 0) { $f[$subAt] } else { '' }
            $reason = if ($reasonAt -ge 0) { $f[$reasonAt] } else { '' }
            $lineNumber += Get-LineCount $text.Substring($counted, $start - $counted)
            $counted = $start
            # Only for calls of a web shell, whose page has to be looked for on the disk. Anything else in an address can be the attack.
            $page = ''
            if ($signs.Attack -eq $shellCall) { $page = (ConvertFrom-Percent $path).Split('/')[-1]; if ($page -notmatch '^[\w.-]{1,80}$') { $page = '(see the log)' } }
            [void]$requests.Add([pscustomobject]@{
                TimeUtc = $time; Site = $Site; Address = $address; Attack = $signs.Attack; Code = $signs.Code; Method = $method; Status = $status
                Substatus = $sub; Reason = $reason; Milliseconds = $milliseconds; File = $File; Line = $lineNumber; Page = $page
            })
            # IIS writes the time at which a request ended. A program that it started began before that.
            if ($signs.Code -or $signs.Attack -eq $shellCall) {
                $minutes = [math]::Min(60, [math]::Ceiling($milliseconds / 60000))
                $key = "$($time.Substring(0, [math]::Min(16, $time.Length)))|$minutes"
                if ($doneMinutes.ContainsKey($key)) { continue }
                $doneMinutes[$key] = $true
                $end = [datetime]::MinValue
                if ([datetime]::TryParse($time, [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$end)) {
                    for ($m = -1; $m -le $minutes; $m++) { $attackMinutes[$end.AddMinutes(-$m).ToString('yyyyMMddHHmm')] = $true }
                }
            }
        }
    }
    if ($script:isCutOff) { throw 'no line break in 32 million characters' }
}

function Get-RequestGroup {
    # The requests summed up by everything that a summary asks for. Summaries then add up these groups instead of all requests again.
    if ($script:groupedRequests -eq $requests.Count) { return $script:requestGroups }
    $all = @{}
    foreach ($r in $requests) {
        $k = "$($r.TimeUtc.Substring(0, 13))|$($r.Address)|$($r.Status)|$($r.Attack)|$($r.Site)"
        $g = $all[$k]
        if (-not $g) {
            $g = [pscustomobject]@{ TimeUtc = $r.TimeUtc; Last = $r.TimeUtc; Site = $r.Site; Attack = $r.Attack; Address = $r.Address; Status = $r.Status; Requests = 0; Code = 0; Slowest = 0; Slow = $null; SlowNot2xx = 0; FirstRequest = $r }
            $all[$k] = $g
        }
        $g.Requests++
        if ([string]::CompareOrdinal($r.TimeUtc, $g.TimeUtc) -lt 0) { $g.TimeUtc = $r.TimeUtc; $g.FirstRequest = $r }
        if ([string]::CompareOrdinal($r.TimeUtc, $g.Last) -gt 0) { $g.Last = $r.TimeUtc }
        if ($r.Code -eq 'starts a program' -or $r.Code -eq 'loads code') { $g.Code++ }
        if ($r.Milliseconds -gt $g.Slowest) { $g.Slowest = $r.Milliseconds }
        if ($r.Milliseconds -ge $slow -and $r.Attack -eq 'NemesIIS') {
            if (-not $g.Slow) { $g.Slow = @{} }
            $g.Slow[$r.Code] += 1
            if (-not $r.Status.StartsWith('2')) { $g.SlowNot2xx++ }
        }
    }
    $script:requestGroups = @($all.Values); $script:groupedRequests = $requests.Count
    $script:requestGroups
}
function Get-Summary([scriptblock]$Key) {
    # Counts the attack requests by site, address, day or hour. The key gets a group of requests, not a single one.
    $all = @{}
    foreach ($r in Get-RequestGroup) {
        $k = & $Key $r
        $s = $all[$k]
        if (-not $s) {
            $s = [pscustomobject]@{ Key = $k; Site = $r.Site; Attack = $r.Attack; Requests = 0; First = $r.TimeUtc; FirstRequest = $r.FirstRequest; Last = $r.Last; Addresses = @{}; Sites = @{}; Attacks = @{}; Status = @{}; Code = 0; Slowest = 0; Slow = @{}; SlowNot2xx = 0; '2xx' = 0; '4xx' = 0; '5xx' = 0 }
            $all[$k] = $s
        }
        $s.Requests += $r.Requests
        if ([string]::CompareOrdinal($r.TimeUtc, $s.First) -lt 0) { $s.First = $r.TimeUtc; $s.FirstRequest = $r.FirstRequest }
        if ([string]::CompareOrdinal($r.Last, $s.Last) -gt 0) { $s.Last = $r.Last }
        $s.Addresses[$r.Address] = 1; $s.Sites[$r.Site] = 1; $s.Attacks[$r.Attack] = 1
        $s.Status["$($r.Status)"] += $r.Requests
        if ($r.Status -match '^[245]') { $s."$($r.Status[0])xx" += $r.Requests }
        $s.Code += $r.Code
        if ($r.Slowest -gt $s.Slowest) { $s.Slowest = $r.Slowest }
        if ($r.Slow) { foreach ($code in $r.Slow.Keys) { $s.Slow[$code] += $r.Slow[$code] }; $s.SlowNot2xx += $r.SlowNot2xx }
    }
    $all.Values
}
function Get-LogFile([string]$Folder, [string]$Filter, [switch]$Recurse) {
    $all = @(Get-ChildItem -LiteralPath $Folder -Filter $Filter -File -Recurse:$Recurse -ErrorAction Stop | Sort-Object Name)
    [pscustomobject]@{
        Oldest = ($all | Sort-Object CreationTimeUtc | Select-Object -First 1)
        Files = @($all | Where-Object { $_.LastWriteTimeUtc -ge $Since -or $_.CreationTimeUtc -ge $Since })
        Total = $all.Count
    }
}
function Read-LogFolder([string]$Folder, [string]$Site, [string]$Filter, [hashtable]$Answers, [switch]$Recurse) {
    $source = "Log of $Site"
    try {
        if (-not (Test-Path -LiteralPath $Folder)) {
            # Only for the folder of one site. One that was named by hand, or that of HTTP.sys, is simply missing.
            $why = if ($Filter -eq '*.log' -and -not $Recurse) { '. IIS makes it with the first request, so the site may have had none. A deleted folder looks the same' }
            Add-Coverage 'Not read' $source "The folder $Folder isn't there$why"; return
        }
        $logs = Get-LogFile $Folder $Filter -Recurse:$Recurse
    }
    catch { Add-Coverage 'Not read' $source "The folder $Folder can't be read: $($_.Exception.Message)"; return }
    if ($logs.Files.Count -eq 0) { Add-Coverage 'Not read' $source "No log file in $Folder is newer than $sinceText UTC"; return }
    $failed = 0; $cutOff = 0
    $script:bytesTotal = [double]($logs.Files | Measure-Object Length -Sum).Sum; $script:bytesDone = 0.0; $script:clock = [Diagnostics.Stopwatch]::StartNew()
    # No name of the site here, because the console output may be passed on.
    Write-Host "    $($logs.Files.Count) files, $([math]::Round($script:bytesTotal / 1MB)) MB"
    foreach ($file in $logs.Files) {
        $script:progressText = "$Site, $($file.Name)"
        Show-Progress 0
        $name = $Site
        if ($Recurse) { $name = $file.Directory.Name }
        try { Read-AttackLog $file.FullName $name $Answers } catch { if ($script:isCutOff) { $cutOff++ } else { $failed++ } }
        $script:bytesDone += $file.Length
        Save-Unfinished 'Logs'
    }
    Write-Progress -Activity 'Reading logs' -Completed
    # The date in the name counts, because copies have a new creation time.
    $oldest = @($logs.Files | Where-Object { $_.Name -match '(\d{6})(?:\d{2})?(?:_x)?\.log$' } | ForEach-Object { [regex]::Match($_.Name, '(\d{6})').Value } | Sort-Object | Select-Object -First 1)
    $text = "$($logs.Files.Count) files read" + $(if ($oldest) { ", the oldest is of 20$($oldest[0].Insert(4, '-').Insert(2, '-'))" })
    if ($failed -eq $logs.Files.Count) { Add-Coverage 'Not read' $source "None of the $failed files could be read" }
    elseif ($failed + $cutOff) { Add-Coverage 'Partly' $source "$text, $($failed + $cutOff) of them could not be read to the end" }
    elseif ($oldest -and $oldest[0] -gt $Since.ToString('yyMMdd') -and $oldest[0] -gt '261208') { Add-Coverage 'Partly' $source "$text. Attacks before that day are not visible" }
    else { Add-Coverage 'Read' $source $text }
}
#endregion

#region Configuration of IIS
function Read-Config([string]$Path) {
    $xml = New-Object Xml.XmlDocument
    $xml.XmlResolver = $null
    # Only the kind of a failure: the message for a broken file could quote a piece of it.
    try { $xml.Load($Path) } catch { throw "can't read $Path ($($_.Exception.GetBaseException().GetType().Name))" }
    $xml
}
function Get-AppFolder($Application) {
    $root = $Application.SelectNodes('virtualDirectory') | Where-Object { $_.GetAttribute('path') -eq '/' } | Select-Object -First 1
    if ($root) { [Environment]::ExpandEnvironmentVariables($root.GetAttribute('physicalPath')) }
}
function Test-Under([string]$Path, [string]$Parent) { $Path -eq $Parent -or $Path.StartsWith("$Parent/", [StringComparison]::OrdinalIgnoreCase) }
function Get-ConfiguredFolder { $iis.SelectNodes('//site//virtualDirectory/@physicalPath') | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Value).TrimEnd('\') } | Sort-Object -Unique }
function Get-SiteFolder {
    # The folders of all sites, without those that lie inside another one.
    $all = @(Get-ConfiguredFolder)
    foreach ($folder in $all) {
        if (@($all | Where-Object { $_ -ne $folder -and $folder.StartsWith("$_\", [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0) { continue }
        if ($folder.StartsWith('\\')) { Add-Coverage 'Not read' 'Web files' "$folder is on another computer. Run the script there"; continue }
        if (-not (Test-Path -LiteralPath $folder)) { Add-Coverage 'Not read' 'Web files' "$folder isn't there"; continue }
        $folder
    }
}
#endregion

#region Checks
function Test-Patch {
    $build = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $number = [int]$build.CurrentBuildNumber; $ubr = [int]$build.UBR
    # Fixed builds from Microsoft's advisories: CVE-2026-145705 (8 December 2026), CVE-2026-105519 (10 December 2026)
    $fixed = @{ 14393 = 9784; 17763 = 9625; 20348 = 6019; 26100 = 34034 }
    $state = 'Look up'
    $note = "This script doesn't know the fixed build of this Windows version. Compare with Microsoft's pages for CVE-2026-105519 and CVE-2026-145705"
    if ($number -lt 14393) { $state = 'Open'; $note = 'Microsoft lists no fix for this version of Windows' }
    elseif ($fixed.ContainsKey($number)) {
        $isHotpatch = $number -eq 26100 -and $ubr -ge 33922 -and $ubr -lt 34000
        $state = if ($ubr -ge $fixed[$number] -or $isHotpatch) { 'Fixed' } else { 'Open' }
        $note = "Fixed from $number.$($fixed[$number]) on (CVE-2026-105519$(if ($number -ne 14393) { ' and CVE-2026-145705' }))"
    }
    [void]$versions.Add([pscustomobject]@{ State = $state; Component = "Windows, $($build.ProductName)"; Version = "$number.$ubr"; Note = $note })

    $old = @{ 14393 = 8990; 17763 = 9077; 20348 = 9192; 26100 = 9192 }
    foreach ($file in Get-ChildItem "$NetFolder\Framework*\v*\System.Web.dll" -ErrorAction SilentlyContinue) {
        $v = $file.VersionInfo
        $text = "$($v.FileMajorPart).$($v.FileMinorPart).$($v.FileBuildPart).$($v.FilePrivatePart)"
        $state = 'Look up'; $note = "Compare with Microsoft's page for CVE-2026-142748"
        if ($v.FileMajorPart -eq 4) {
            $need = if ($v.FileMinorPart -eq 7) { 4152 } elseif ($v.FileMinorPart -eq 8 -and $v.FileBuildPart -ge 9000) { 9366 } elseif ($v.FileMinorPart -eq 8) { 4813 } else { 0 }
            if ($need) { $state = if ($v.FileBuildPart -ge $need) { 'Fixed' } else { 'Open' }; $note = "Fixed from 4.$($v.FileMinorPart).$need.0 on (CVE-2026-142748)" }
        }
        elseif ($v.FileMajorPart -eq 2 -and $old.ContainsKey($number)) {
            $state = if ($v.FilePrivatePart -ge $old[$number]) { 'Fixed' } else { 'Open' }
            $note = ".NET Framework 3.5. Fixed from 2.0.50727.$($old[$number]) on (CVE-2026-142748)"
        }
        if ($number -lt 14393 -and $state -ne 'Fixed') { $state = 'Open'; $note = 'Microsoft lists no fix for this version of Windows (CVE-2026-142748)' }
        [void]$versions.Add([pscustomobject]@{ State = $state; Component = $file.FullName; Version = $text; Note = $note })
    }
    # 0patch corrects programs in memory only, so neither the files nor their versions show what it fixed.
    $patcher = Get-CimInstance Win32_Service | Where-Object { $_.Name -like '0patch*' } | Select-Object -First 1
    if ($patcher) {
        $isRunning = $patcher.State -eq 'Running'
        [void]$versions.Add([pscustomobject]@{
            State = $(if ($isRunning) { 'Look up' } else { 'Open' }); Component = '0patch'; Version = "service $("$($patcher.State)".ToLowerInvariant())"
            Note = $(if ($isRunning) { 'It corrects programs in memory, so the versions here stay as they are. Look under "Applied Patches" in its console for CVE-2026-142748 and CVE-2026-105519. Such a fix protects only while this service runs' } else { 'It corrects programs only while its service runs, so it protects nothing now' })
        })
    }
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
    $isPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    [void]$versions.Add([pscustomobject]@{
        State = $(if ($isPending) { 'Open' } else { 'OK' }); Component = 'Restart'; Version = "last one $(Format-Time $boot) UTC"
        Note = $(if ($isPending) { 'Windows waits for a restart. Until then an update may not protect' } else { 'Windows waits for no restart' })
    })
    # Settings that take back a part of the update
    $weak = 'UseLegacySuspiciousPhysicalPathCheck|DoNotSanitizeCodeDomPragmaFileName|CookielessStrictMatchRemoval|RestoreAggressiveCookielessPathRemoval'
    $configs = @(Get-ChildItem "$NetFolder\Framework*\v*\Config\*.config" -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(machine|web)\.config$' })
    foreach ($file in $configs) {
        if (Select-String -LiteralPath $file.FullName -Pattern $weak -Quiet) { Add-Finding 'Review' 'Patch' 'A setting that can take back a part of the update' $file.FullName '' $file.LastWriteTimeUtc 'Ask who set it, and remove it if nobody needs it' }
    }
    $context = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\.NETFramework\AppContext' -ErrorAction SilentlyContinue
    if ($context) { foreach ($p in $context.PSObject.Properties | Where-Object { $_.Name -match $weak }) { Add-Finding 'Review' 'Patch' 'A setting that can take back a part of the update' 'HKLM\SOFTWARE\Microsoft\.NETFramework\AppContext' $p.Name $null 'Ask who set it, and remove it if nobody needs it' } }
    Add-Coverage 'Read' 'Versions' 'Windows, System.Web.dll, pending restart'
}

function Add-LogFindings {
    # Sums up the requests found so far. While the logs are read, this can happen several times.
    foreach ($old in @($findings | Where-Object { $_.Area -eq 'Logs' })) { $findings.Remove($old) }
    $attempts.Clear()
    $script:mayHaveWorked = $false
    foreach ($s in Get-Summary { param($r) "$($r.Site)|$($r.Attack)" }) {
        $attack = $s.Attack; $site = $s.Site
        $status = ($s.Status.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 12 | ForEach-Object { "$($_.Key): $($_.Value)" }) -join ', '
        $detail = "$($s.Requests) requests from $($s.Addresses.Count) addresses, last $($s.Last) UTC. Status $status."
        if ($s.Code) { $detail += " $($s.Code) of them hold code that starts programs or loads code." }
        if ($s.Slowest -ge 10000) { $detail += " The slowest took $([math]::Round($s.Slowest / 1000)) seconds." }
        if ($s.Slow.Count) {
            $kinds = @('loads code', 'starts a program', 'test', 'unknown' | Where-Object { $s.Slow[$_] } | ForEach-Object { "${_}: $($s.Slow[$_])" })
            $detail += " $(($s.Slow.Values | Measure-Object -Sum).Sum) of them took a minute or more, by what their code does: $($kinds -join ', ')."
            if ($s.Slow['loads code'] -or $s.Slow['starts a program']) { $script:mayHaveWorked = $true }
        }
        $next = 'An attempt. Look at "Compiled" and "Executed" for this time'
        if ($s.'2xx' -and $attack -like '*NemesIIS') {
            $next = 'Status 200 is a reason to look closer, but no proof'
            # Some sites answer everything with 200. How they answer requests for nonsense shows it, if there were enough of them.
            $asked, $answered = if ($siteAnswers.ContainsKey($site)) { $siteAnswers[$site] } else { 0, 0 }
            $answersAll = $asked -ge 5 -and $answered * 2 -ge $asked
            if ($asked) { $next += ". This site gave a 2xx answer to $answered of $asked requests for files that no Windows site has" }
            if ($answersAll) { $next += ', so its status says little' }
            elseif ($asked -ge 20 -and $answered * 10 -le $asked) { $next += ', so a 2xx is unusual here' }
            if (-not $answersAll -and $attack -eq 'NemesIIS') { $script:mayHaveWorked = $true }
        }
        if ($s.SlowNot2xx) { $next += ". Another status doesn't prove that an attack failed: $($s.SlowNot2xx) without a 2xx took a minute or more. Running code can do that, and a busy server too. Look at these minutes in the other logs" }
        if ($attack -eq $onlyNamed) { $next = 'The address holds no attack, so the status says nothing about one. Look for what else the same address sent' }
        if ($attack -eq 'IIS2Bleed (CVE-2026-145705)') { $next = 'Scanners send this too. The part of the attack that reads memory only shows as an answer 206 with the Win32 status 998' }
        if ($attack -eq $memoryRead) {
            $script:mayHaveWorked = $true
            $next = 'The server may have given away parts of its memory. Was the Windows update of December 2026 installed at that time? If not, change the machine keys and the passwords in web.config'
        }
        if ($attack -eq 'check before an attack') { $next = 'Harmless by itself. Look for what the same address sent afterwards' }
        if ($attack -eq $shellCall) {
            $pages = @($requests | Where-Object { $_.Attack -eq $shellCall -and $_.Site -eq $site } | Group-Object { "$($_.Page) ($($_.Status))" } | Sort-Object { $_.Name -notlike '*(2*' }, Name | ForEach-Object { $_.Name })
            $detail += " Pages: $(@($pages | Select-Object -First 10) -join ', ')$(if ($pages.Count -gt 10) { " and $($pages.Count - 10) more, see requests.csv" })."
            $next = 'Look for these pages in the folders of the site and among the compiled pages. Some web shells answer 404 and work all the same'
            if ($s.'2xx') {
                $script:mayHaveWorked = $true
                $next += '. A page that you know ignores such a call and answers as always. One that nobody knows is a web shell'
            }
        }
        if ($attack -eq 'access bypass (CVE-2026-105519)') { $next = 'Somebody tried to get past a sign-in. Which page was asked for is in the log at this time' }
        $evidence = "$($s.FirstRequest.File), line $($s.FirstRequest.Line)"
        if ($s.Requests -gt 1) { $evidence = "First: $evidence. All: requests.csv" }
        Add-Finding 'Attempt' 'Logs' "Requests that look like ${attack}: $($s.Requests)" $site $detail $s.First $next $evidence 'log'
        $attempts["$site|$attack"] = $findings[$findings.Count - 1]
    }
}
function Get-LogGap([string]$Name) {
    # Which requests to this site IIS leaves out of its log. By default, IIS takes this setting only from applicationHost.config.
    $dontLog = 'false'; $selective = 'LogAll'; $places = 0
    $settings = @($iis.SelectNodes('/configuration/system.webServer/httpLogging') | ForEach-Object { [pscustomobject]@{ Place = ''; Node = $_ } })
    $settings += @(foreach ($location in $iis.SelectNodes('/configuration/location')) {
        foreach ($node in $location.SelectNodes('system.webServer/httpLogging')) { [pscustomobject]@{ Place = $location.GetAttribute('path').Trim('/') -replace '^\.$', ''; Node = $node } }
    }) | Sort-Object { $_.Place.Length }
    foreach ($setting in $settings) {
        $node = $setting.Node
        if (-not $setting.Place -or $setting.Place -eq $Name) {
            if ($node.HasAttribute('dontLog')) { $dontLog = $node.GetAttribute('dontLog') }
            if ($node.HasAttribute('selectiveLogging')) { $selective = $node.GetAttribute('selectiveLogging') }
        }
        elseif ((Test-Under $setting.Place $Name) -and ($node.GetAttribute('dontLog') -eq 'true' -or 'LogSuccessful', 'LogError' -contains $node.GetAttribute('selectiveLogging'))) { $places++ }
    }
    if ($dontLog -eq 'true') { return [pscustomobject]@{ IsSilent = $true; Text = 'IIS is told to leave the requests to this site out of the log (httpLogging, dontLog). Nobody can say from the logs whether it was attacked' } }
    $text = @()
    if ($selective -eq 'LogSuccessful') { $text += 'IIS logs only requests that succeeded (httpLogging, selectiveLogging), so most attempts are missing' }
    if ($selective -eq 'LogError') { $text += 'IIS logs only requests that failed (httpLogging, selectiveLogging), so an attack that worked can be missing' }
    if ($places) { $text += "For $places places inside of this site, IIS is told to leave out requests (httpLogging). Common for pages that only a monitoring asks for. Look which ones in applicationHost.config" }
    if ($text) { [pscustomobject]@{ IsSilent = $false; Text = $text -join '. ' } }
}
function Test-Logs {
    if ($LogPath) { foreach ($folder in $LogPath) { Read-LogFolder $folder $folder '*.log' $siteAnswers -Recurse } }
    elseif ($iis) {
        $host1 = $iis.SelectSingleNode('/configuration/system.applicationHost')
        $defaults = $host1.SelectSingleNode('sites/siteDefaults/logFile')
        $mode = $host1.SelectSingleNode('log/@centralLogFileMode')
        # Sites without HTTP, such as those for FTP, never have a web log. One without any binding can't be told, so it counts as a web site.
        $webSites = @(); $otherSites = @(); $silent = @{}
        foreach ($site in $host1.SelectNodes('sites/site')) {
            $name = $site.GetAttribute('name')
            $protocols = @($site.SelectNodes('bindings/binding') | ForEach-Object { $_.GetAttribute('protocol') })
            if ($protocols.Count -and -not @($protocols | Where-Object { 'http', 'https' -contains $_ }).Count) { $otherSites += $name; continue }
            $webSites += $site
            $gap = Get-LogGap $name
            if ($gap) { $silent[$name] = $gap.IsSilent; Add-Coverage $(if ($gap.IsSilent) { 'Not read' } else { 'Partly' }) "Log of $name" $gap.Text }
        }
        if ($otherSites) { Add-Coverage 'Read' 'Sites without HTTP' "$($otherSites.Count) sites have no binding for HTTP, so IIS writes no web log for them: $($otherSites -join ', ')" }
        if ($mode -and $mode.Value -eq 'CentralBinary') { Add-Coverage 'Not read' 'Logs of IIS' 'IIS writes one binary log for all sites, which this script cannot read' }
        elseif ($mode -and $mode.Value -eq 'CentralW3C') {
            $folder = $host1.SelectSingleNode('log/centralW3CLogFile/@directory')
            $folder = if ($folder) { $folder.Value } else { '%SystemDrive%\inetpub\logs\LogFiles' }
            Read-LogFolder (Join-Folder ([Environment]::ExpandEnvironmentVariables($folder)) 'W3SVC') 'all sites' '*.log' $siteAnswers
        }
        else {
            foreach ($site in $webSites) {
                $name = $site.GetAttribute('name'); $own = $site.SelectSingleNode('logFile')
                $get = { param($attribute, $default) foreach ($n in $own, $defaults) { if ($n -and $n.HasAttribute($attribute)) { return $n.GetAttribute($attribute) } }; $default }
                if ((& $get 'enabled' 'true') -eq 'false') { $silent[$name] = $true; Add-Coverage 'Not read' "Log of $name" 'Logging is switched off for this site' }
                if ((& $get 'logFormat' 'W3C') -ne 'W3C') { Add-Coverage 'Not read' "Log of $name" 'The log has a format that this script cannot read. It needs W3C'; continue }
                if ((& $get 'logTargetW3C' 'File') -notmatch '\bFile\b') { $silent[$name] = $true; Add-Coverage 'Not read' "Log of $name" 'IIS sends this log only to event tracing (ETW) and writes no file' }
                $folder = Join-Folder ([Environment]::ExpandEnvironmentVariables((& $get 'directory' '%SystemDrive%\inetpub\logs\LogFiles'))) "W3SVC$($site.GetAttribute('id'))"
                # Older logs can still be there. If not, the reason is known already.
                if ($silent[$name] -and -not (Test-Path -LiteralPath $folder)) { continue }
                Read-LogFolder $folder $name '*.log' $siteAnswers
            }
        }
    }
    $folder = $HttpErrPath
    if (-not $folder -and -not $LogsOnly) {
        $setting = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
        $folder = if ($setting -and $setting.PSObject.Properties['ErrorLoggingDir']) { Join-Folder ($setting.ErrorLoggingDir -replace '^\\SystemRoot', $env:windir -replace '^\\\?\?\\', '') 'HTTPERR' } else { "$env:windir\System32\LogFiles\HTTPERR" }
    }
    if ($folder) { Read-LogFolder $folder 'HTTP.sys (HTTPERR)' 'httperr*.log' $null }

    Add-LogFindings
    if ($script:badLines) { Add-Coverage 'Partly' 'Logs' "$($script:badLines) suspicious lines had another number of fields than their header says, and were skipped" }
}

function Get-TempFolder {
    # Where ASP.NET keeps compiled pages: its own folders, and what a tempDirectory says.
    $all = @(Get-ChildItem "$NetFolder\Framework*\v*" -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'Temporary ASP.NET Files' })
    $configs = @(Get-ChildItem "$NetFolder\Framework*\v*\Config\web.config" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    if ($iis) { $configs += @($iis.SelectNodes('//site/application') | ForEach-Object { $f = Get-AppFolder $_; if ($f) { Join-Folder $f 'web.config' } }) }
    foreach ($file in $configs | Select-Object -Unique) {
        if ($file.StartsWith('\\') -or -not (Test-Path -LiteralPath $file)) { continue }
        try { $node = (Read-Config $file).SelectSingleNode("//*[local-name()='compilation']/@tempDirectory") } catch { continue }
        if ($node -and $node.Value) { $all += [Environment]::ExpandEnvironmentVariables($node.Value) }
    }
    $all | Select-Object -Unique | Where-Object { Test-Path -LiteralPath $_ }
}
function Test-Compiled {
    $folders = @(Get-TempFolder)
    if ($folders.Count -eq 0) { Add-Coverage 'Not read' 'Compiled pages' 'No folder "Temporary ASP.NET Files" was found. That is normal without ASP.NET on .NET Framework'; return }
    foreach ($folder in $folders) {
        $errors = @()
        $files = @(Get-ChildItem -LiteralPath $folder -Recurse -Force -File -ErrorAction SilentlyContinue -ErrorVariable errors)
        $compiled = @($files | Where-Object { $_.Extension -eq '.compiled' })
        foreach ($file in $compiled) {
            if ($file.Length -gt 1MB) { Add-Finding 'Review' 'Compiled pages' 'A .compiled file of unusual size' $file.FullName '' $file.CreationTimeUtc; continue }
            $text = [IO.File]::ReadAllText($file.FullName)
            $value = [regex]::Match($text, 'virtualPath="([^"]*)"').Groups[1].Value
            $address = ConvertFrom-Percent ([Net.WebUtility]::HtmlDecode($value))
            $signs = Get-Signs $address '' ''
            if ($signs.Attack -eq 'NemesIIS') {
                Add-Finding 'Compiled' 'Compiled pages' 'ASP.NET compiled a page whose address holds attack code' $file.FullName "What the code does: $($signs.Code)" $file.CreationTimeUtc 'Copy the whole folder before anybody clears it. Compiled code normally runs at once, so treat the server as broken into'
            }
            elseif ($signs.Attack -or $quotes.IsMatch($address) -or $lineBreaks.IsMatch($address)) {
                Add-Finding 'Review' 'Compiled pages' 'A compiled page with an unusual address' $file.FullName '' $file.CreationTimeUtc 'Open the file in an editor and read its virtualPath'
            }
        }
        foreach ($file in $files | Where-Object { $_.Extension -eq '.dll' -and $_.Name -like 'App_Web_*' -and $_.Length -lt 20MB }) {
            $text = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($file.FullName))
            if ($text -match 'shared_sub_new|winsxs') { Add-Finding 'Compiled' 'Compiled pages' 'A compiled page whose name comes from attack code' $file.FullName '' $file.CreationTimeUtc 'Copy the whole folder before anybody clears it' }
        }
        foreach ($file in $files | Where-Object { $_.Extension -match '^\.(vb|cs|cmdline)$' -and $_.Length -lt 5MB }) {
            $text = [IO.File]::ReadAllText($file.FullName)
            if ($targets.IsMatch($text) -and ($pageCode.IsMatch($text) -or $dotFolder.IsMatch($text.Replace('\', '/')))) { Add-Finding 'Compiled' 'Compiled pages' 'Source text of a page with attack code' $file.FullName '' $file.CreationTimeUtc 'Copy the whole folder before anybody clears it' }
        }
        foreach ($file in $files | Where-Object { $_.Name -eq 'preStartInitList.web' -and $_.LastWriteTimeUtc -ge $Since }) {
            Add-Finding 'Review' 'Compiled pages' 'List of code that ASP.NET runs when an application starts' $file.FullName ([IO.File]::ReadAllText($file.FullName)) $file.LastWriteTimeUtc 'Normal for many applications. Every assembly in it should belong to yours'
        }
        $oldest = $compiled | Sort-Object CreationTimeUtc | Select-Object -First 1
        $text = "$($compiled.Count) .compiled files in $folder" + $(if ($oldest) { ", the oldest of $(Format-Time $oldest.CreationTimeUtc) UTC" })
        if ($errors.Count) { Add-Coverage 'Partly' 'Compiled pages' "$text. $($errors.Count) folders could not be read" }
        elseif (-not $oldest) { Add-Coverage 'Partly' 'Compiled pages' "$text. Nothing was compiled here, or somebody cleared it" }
        elseif ($oldest.CreationTimeUtc -gt [datetime]'2026-12-09') { Add-Coverage 'Partly' 'Compiled pages' "$text. What was there before is gone, for example after a clean-up or a new version" }
        else { Add-Coverage 'Read' 'Compiled pages' $text }
    }
}

function Get-Events([string]$Source, [hashtable]$Filter) {
    $script:isLogRead = $false
    # Reads oldest first, and says in the report how far back the log goes.
    $log = $Filter.LogName
    try { $oldest = (Get-WinEvent -LogName $log -Oldest -MaxEvents 1 -ErrorAction Stop).TimeCreated.ToUniversalTime() }
    catch { Add-Coverage 'Not read' $Source "The log $log can't be read, is empty or doesn't exist"; return }
    $script:isLogRead = $true
    $Filter.StartTime = $Since.ToLocalTime()
    try { $events = @(Get-WinEvent -FilterHashtable $Filter -MaxEvents $MaxEvents -Oldest -ErrorAction Stop) }
    catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $events = @() } else { throw } }
    $text = "$($events.Count) events. The log goes back to $(Format-Time $oldest) UTC"
    if ($events.Count -ge $MaxEvents) { Add-Coverage 'Partly' $Source "$text. There are more, only the oldest were read. Raise -MaxEvents" }
    elseif ($oldest -gt $Since -and $oldest -gt [datetime]'2026-12-09') { Add-Coverage 'Partly' $Source "$text, so earlier events are lost" }
    else { Add-Coverage 'Read' $Source $text }
    $events
}
function Get-EventData($Record) {
    # The fields of an event by their names. Their numbers differ between versions of Windows.
    $data = @{}
    foreach ($node in ([xml]$Record.ToXml()).Event.EventData.Data) { if ($node.Name) { $data[$node.Name] = "$($node.'#text')" } }
    $data
}
$compilers = 'csc.exe', 'vbc.exe', 'cvtres.exe', 'conhost.exe', 'werfault.exe', 'w3wp.exe', 'al.exe'
# Windows records these at its own start, even when it is not told to record started programs.
$startOfWindows = 'registry', 'smss.exe', 'autochk.exe', 'setupcl.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe', 'services.exe', 'lsass.exe', 'lsaiso.exe', 'fontdrvhost.exe', '-', ''
$explorers = 'whoami.exe', 'hostname.exe', 'ipconfig.exe', 'systeminfo.exe', 'tasklist.exe', 'netstat.exe', 'route.exe', 'nltest.exe', 'net.exe', 'net1.exe', 'certutil.exe', 'bitsadmin.exe',
    'mshta.exe', 'regsvr32.exe', 'schtasks.exe', 'wmic.exe', 'findstr.exe', 'reg.exe', 'aspnet_regiis.exe', 'quser.exe', 'arp.exe'
$shells = 'cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'rundll32.exe', 'msbuild.exe', 'curl.exe', 'bash.exe', 'appcmd.exe'
function Add-Program([string]$Path, [string]$Command, $TimeUtc, [string]$Source, [string]$Chain, [string]$Evidence, [string]$TimeFrom) {
    $name = ($Path -split '\\')[-1].ToLowerInvariant()
    if ($compilers -contains $name) { return }
    $isAttack = $attackMinutes.ContainsKey($TimeUtc.ToString('yyyyMMddHHmm'))
    $level = if ($explorers -contains $name -or ($isAttack -and $shells -contains $name)) { 'Executed' } else { 'Review' }
    $detail = if ($HideAddresses) { '' } elseif ($Command) { $Command } else { 'Windows did not record the command' }
    if ($isAttack) { $detail = "In a minute with attack requests. $detail" }
    $next = if ($level -eq 'Executed') { 'Web applications hardly ever start this program. Ask the developers whether theirs does, and otherwise treat the server as broken into' } else { 'Some applications start programs, for example to make PDF files. Ask the developers' }
    Add-Finding $level $Source "The web server started $name" "$Chain" $detail $TimeUtc $next $Evidence $TimeFrom
}
function Test-Programs {
    $names = @{}
    $unknown = 0; $others = 0
    $events = @(Get-Events 'Started programs (event 4688)' @{ LogName = 'Security'; Id = 4688 })
    foreach ($e in $events) {
        $p = $e.Properties
        $path = "$($p[5].Value)"; $name = ($path -split '\\')[-1].ToLowerInvariant()
        # Windows Server 2016 and later record the name of the parent. Before that, only its number.
        $above = $names["$($p[7].Value)"]
        if (-not $above -and $p.Count -gt 13 -and "$($p[13].Value)") { $above = ("$($p[13].Value)" -split '\\')[-1].ToLowerInvariant() }
        if (-not $above) { $unknown++ }
        if ($startOfWindows -notcontains $name) { $others++ }
        $chain = if ($above -like 'w3wp.exe*') { "$above > $name" } else { $name }
        $names["$($p[4].Value)"] = $chain
        if ($above -like 'w3wp.exe*') { Add-Program $path $(if ($p.Count -gt 8) { "$($p[8].Value)" }) $e.TimeCreated.ToUniversalTime() 'Started programs' $chain (Get-Evidence $e) }
    }
    if ($script:isLogRead -and $others -eq 0) {
        foreach ($row in @($coverage | Where-Object { $_.Source -eq 'Started programs (event 4688)' })) { $coverage.Remove($row) }
        Add-Coverage 'Not read' 'Started programs (event 4688)' 'Windows does not record started programs here. That is the default, so nobody can say from this log what the web server started'
    }
    elseif ($unknown -gt $events.Count / 20) { Add-Coverage 'Partly' 'Started programs (event 4688)' "For $unknown programs it isn't known what started them. Windows Server 2012 R2 records only a number, and the log doesn't reach back far enough" }

    if (Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue) {
        foreach ($e in Get-Events 'Sysmon' @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1 }) {
            if ($e.ToXml() -notmatch 'w3wp\.exe') { continue }
            $data = Get-EventData $e
            if ("$($data.ParentImage)" -like '*\w3wp.exe') { Add-Program $data.Image $data.CommandLine $e.TimeCreated.ToUniversalTime() 'Sysmon' "w3wp.exe > $(("$($data.Image)" -split '\\')[-1])" (Get-Evidence $e) }
        }
    }
    else { Add-Coverage 'Not read' 'Sysmon' 'Not installed' }

    $all = @(Get-CimInstance Win32_Process)
    $workers = @($all | Where-Object { $_.Name -eq 'w3wp.exe' } | ForEach-Object { $_.ProcessId })
    foreach ($process in $all | Where-Object { $workers -contains $_.ParentProcessId }) { Add-Program "$($process.ExecutablePath)\$($process.Name)" $process.CommandLine $process.CreationDate.ToUniversalTime() 'Running programs' "w3wp.exe > $($process.Name)" '' 'start of the program' }
    Add-Coverage 'Read' 'Running programs' "$($workers.Count) worker processes of IIS are running. Attacks inside of them start no program and are not visible here"
    foreach ($file in Get-ChildItem "$env:windir\Temp\*" -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(o_[a-z0-9]{6}|nms[0-9a-f]{4,16}|nemesis_part_\d+|kh_(of|ef).*)\.?(txt)?$' -and $_.CreationTimeUtc -ge $Since }) {
        Add-Finding 'Executed' 'Known files' 'A file with a name that these attacks use for the output of commands' $file.FullName "$($file.Length) bytes" $file.CreationTimeUtc 'Read it: it can show what was run'
    }
}
function Test-AttackAddress([string]$Text) {
    # An error of ASP.NET has the address of the request as one of its values.
    $address = [regex]::Replace($Text, '^https?://[^/]*', '', $ignoreCase)
    if (-not $address.StartsWith('/')) { return $false }
    $path, $query = $address.Split([char[]]'?', 2)
    (Get-Signs $path "$query" '' '').Attack -eq 'NemesIIS'
}
function Get-ErrorStage($Record) {
    # How far ASP.NET got with a request that ended in an error, by the stack trace in the event. The word before each step depends on
    # the language. A page is a class in ASP with the name of its address, where everything but letters and digits is an underscore.
    $steps = @($Record.Properties | ForEach-Object { [regex]::Matches("$($_.Value)", '(?m)^[ \t]*\w{1,6}[ \t]+([\w.+`<>\[\],$|]+)\(') } | ForEach-Object { $_.Groups[1].Value })
    $notMicrosoft = @($steps | Where-Object { $_ -notmatch '^(System|Microsoft)\.' })
    if (@($notMicrosoft | Where-Object { $_ -match '^(ASP|__ASP)\..*(shared_sub_new|winsxs|aspnet_webadmin|_{4})' }).Count) { 'attack' }
    elseif ($notMicrosoft.Count) { 'site' }
    elseif ($steps -contains 'System.Web.Compilation.BuildManager.CompileWebFile') { 'compiler' }
    elseif ($steps.Count) { 'before' }
    else { 'none' }
}
function Test-AspNetEvents {
    $events = @(Get-Events 'Errors of ASP.NET' @{ LogName = 'Application'; Id = 1309, 1310, 1316 } | Where-Object { $_.ProviderName -like 'ASP.NET*' })
    $hits = @(); $forged = @()
    foreach ($e in $events) {
        $text = ($e.Properties | ForEach-Object { "$($_.Value)" }) -join "`n"
        if ($e.Id -eq 1316) { if ($text -match 'viewstate') { $forged += $e }; continue }
        $plain = ConvertFrom-Percent $text
        if ($targets.IsMatch($plain) -or $dotFolders.IsMatch($plain) -or $pageCode.IsMatch($plain)) { $hits += $e }
        # Messages in other languages have such quotation marks too, so here the address itself has to be an attack.
        elseif ($quotes.IsMatch($plain) -and $lineBreaks.IsMatch($plain) -and @($e.Properties | Where-Object { Test-AttackAddress "$($_.Value)" }).Count) { $hits += $e }
    }
    if ($hits.Count) {
        $stages = @{}
        foreach ($e in $hits) { $stage = Get-ErrorStage $e; if (-not $stages.ContainsKey($stage)) { $stages[$stage] = New-Object Collections.ArrayList }; [void]$stages[$stage].Add($e) }
        $names = [ordered]@{ before = 'before a page was compiled or ran'; compiler = 'while a page was compiled'; site = 'in code of a site'; attack = 'in a page with the name of an attack'; none = 'not known, no stack trace' }
        $detail = "Last $(Format-Time $hits[-1].TimeCreated.ToUniversalTime()) UTC. Where they failed: $(@($names.Keys | Where-Object { $stages[$_] } | ForEach-Object { "$($names[$_]): $($stages[$_].Count)" }) -join ', ')"
        $where = 'Application log, events 1309 and 1310'
        Add-Finding 'Attempt' 'Errors of ASP.NET' "Attack requests that reached ASP.NET: $($hits.Count)" $where $detail $hits[0].TimeCreated.ToUniversalTime() 'They got past IIS. The code can have run before the error came, so an error is no all-clear' (Get-Evidence $hits)
        foreach ($row in @(
            @('attack', 'Compiled', 'Attack code was running when an error came', 'The page has the name of an attack, so ASP.NET had compiled it, and it ran. Treat the server as broken into. The stack trace is in the event'),
            @('compiler', 'Review', 'An attack request failed while ASP.NET compiled a page', 'It got as far as the compiler. If that was the page of the attack, the server was open at that time, and another request may have worked'),
            @('site', 'Review', 'An attack request failed in code of a site', 'This can be a normal page that was called with more text in its address, or the page of an attacker. Open the event: a step that begins with "ASP." names the page'))) {
            $some = $stages[$row[0]]
            if ($some) { Add-Finding $row[1] 'Errors of ASP.NET' "$($row[2]): $($some.Count)" $where "Last $(Format-Time $some[$some.Count - 1].TimeCreated.ToUniversalTime()) UTC" $some[0].TimeCreated.ToUniversalTime() $row[3] (Get-Evidence $some) }
        }
    }
    if ($forged.Count) { Add-Finding 'Review' 'Errors of ASP.NET' "Rejected ViewState: $($forged.Count)" 'Application log, event 1316' '' $forged[0].TimeCreated.ToUniversalTime() 'Normal after a change of the machine keys and with several servers. Many from one moment on can be attempts with a stolen or guessed key' (Get-Evidence $forged) }
}

function Get-PoolAccount {
    # The accounts of the application pools by SID. Nothing is looked up: that could ask another computer.
    $accounts = @{}
    $script:unclearPools = 0
    if (-not $iis) { return $accounts }
    $local = @{}
    foreach ($account in Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True') { $local["$($account.Name)"] = "$($account.SID)" }
    $sha = New-Object Security.Cryptography.SHA1CryptoServiceProvider
    $defaults = $iis.SelectSingleNode('/configuration/system.applicationHost/applicationPools/applicationPoolDefaults/processModel')
    foreach ($pool in $iis.SelectNodes('/configuration/system.applicationHost/applicationPools/add')) {
        $name = $pool.GetAttribute('name')
        # Windows makes the SID of a pool from its name.
        $hash = $sha.ComputeHash([Text.Encoding]::Unicode.GetBytes($name.ToLowerInvariant()))
        $accounts['S-1-5-82-' + ((0, 4, 8, 12, 16 | ForEach-Object { [BitConverter]::ToUInt32($hash, $_) }) -join '-')] = $name
        $get = { param($attribute) foreach ($n in $pool.SelectSingleNode('processModel'), $defaults) { if ($n -and $n.HasAttribute($attribute)) { return $n.GetAttribute($attribute) } } }
        $type = & $get 'identityType'
        if (-not $type -or $type -eq 'ApplicationPoolIdentity') { continue }
        $user = "$(& $get 'userName')" -replace "^(\.|$([regex]::Escape($env:COMPUTERNAME)))\\", ''
        if ($type -eq 'SpecificUser' -and $local[$user]) { $accounts[$local[$user]] = $name } else { $script:unclearPools++ }
    }
    $accounts
}
function Test-PowerShell {
    $source = 'PowerShell scripts (event 4104)'
    $accounts = Get-PoolAccount
    $seen = @{}; $others = @{}
    foreach ($e in Get-Events $source @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104 }) {
        $sid = "$($e.UserId)"
        if (-not $accounts.ContainsKey($sid) -and $sid -notlike 'S-1-5-82-*') { continue }
        # This script holds the words that it searches for, and Windows records it too.
        if ($e.ProcessId -eq $PID) { continue }
        # A long script comes in several events with one ID.
        $id = "$($e.Properties[3].Value)"
        if ($seen.ContainsKey($id)) { continue }
        $seen[$id] = $true
        $pool = if ($accounts.ContainsKey($sid)) { "application pool $($accounts[$sid])" } else { "an application pool that isn't there any more ($sid)" }
        $time = $e.TimeCreated.ToUniversalTime()
        if ($attackMinutes.ContainsKey($time.ToString('yyyyMMddHHmm'))) {
            Add-Finding 'Executed' 'PowerShell' 'The account of an application pool ran a PowerShell script' $pool "In a minute with attack requests.$(if ($e.Level -eq 3) { ' Windows itself marked it as suspicious.' })" $time 'Read the script in the event. Unless it belongs to your application, treat the server as broken into' (Get-Evidence $e)
        }
        else {
            if (-not $others.ContainsKey($pool)) { $others[$pool] = New-Object Collections.ArrayList }
            [void]$others[$pool].Add($e)
        }
    }
    foreach ($pool in $others.Keys | Sort-Object) {
        $all = $others[$pool]
        $marked = @($all | Where-Object { $_.Level -eq 3 }).Count
        Add-Finding 'Review' 'PowerShell' "The account of an application pool ran PowerShell scripts: $($all.Count)" $pool "Last $(Format-Time $all[$all.Count - 1].TimeCreated.ToUniversalTime()) UTC.$(if ($marked) { " Windows itself marked $marked of them as suspicious." })" $all[0].TimeCreated.ToUniversalTime() 'Some applications do that. Ask the developers whether theirs does' (Get-Evidence $all)
    }
    if ($script:isLogRead) {
        $setting = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -ErrorAction SilentlyContinue
        if (-not $setting -or $setting.EnableScriptBlockLogging -ne 1) { Add-Coverage 'Partly' $source 'Script block logging is off. That is the default. Windows then records only scripts that it finds suspicious, and before version 5 of PowerShell none' }
        if ($script:unclearPools) { Add-Coverage 'Partly' $source "$($script:unclearPools) application pools run with an account of a domain or of Windows itself. Their scripts can't be told from those of others, and are not listed" }
        if (-not $iis) { Add-Coverage 'Partly' $source "Without the configuration of IIS, only pools with an account of their own are recognised" }
    }

    # This event doesn't name the account, so it is only a hint. PowerShell writes it without the quotation marks.
    $own = [Environment]::CommandLine.Replace('"', '')
    $starts = @(foreach ($e in Get-Events 'Starts of PowerShell (event 400)' @{ LogName = 'Windows PowerShell'; Id = 400 }) {
        if (-not $attackMinutes.ContainsKey($e.TimeCreated.ToUniversalTime().ToString('yyyyMMddHHmm'))) { continue }
        $command = [regex]::Match("$($e.Properties[2].Value)", '(?m)^\s*HostApplication=(.*)$').Groups[1].Value.Trim()
        if ($command -and $command.Replace('"', '') -eq $own) { continue }
        [pscustomobject]@{ Command = $command; Event = $e }
    })
    foreach ($group in $starts | Group-Object Command) {
        $all = @($group.Group | ForEach-Object { $_.Event })
        $shown = if ($HideAddresses) { '' } elseif ($group.Name) { $group.Name } else { 'Windows did not record the command' }
        Add-Finding 'Review' 'PowerShell' "PowerShell was started in a minute with attack requests: $($all.Count) times" '' $shown $all[0].TimeCreated.ToUniversalTime() 'The event does not say who started it. Administrators and monitoring programs do that too' (Get-Evidence $all)
    }
}
function Test-DefenderEvents {
    $sites = @(if ($iis) { Get-ConfiguredFolder | Where-Object { $_.Length -gt 3 } })
    $compiled = @(Get-TempFolder)
    $isIn = { param($path, $folders) foreach ($folder in $folders) { if ($path.IndexOf("$($folder.TrimEnd('\'))\", [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } }; $false }
    $detections = New-Object Collections.Specialized.OrderedDictionary
    $switchedOff = @()
    foreach ($e in Get-Events 'Defender log' @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117, 5001, 5007 }) {
        if ($e.Id -eq 5001) { $switchedOff += $e; continue }
        $data = Get-EventData $e
        if ($e.Id -eq 5007) {
            $value = "$($data['New Value'])"
            if ($value -like '*\Exclusions\*') { Add-Finding 'Review' 'Defender log' 'An exception for Microsoft Defender was added' ($value -replace '^.*?\\Exclusions\\', '') '' $e.TimeCreated.ToUniversalTime() 'Attackers add such exceptions for their own files. Who set it?' (Get-Evidence $e) }
            continue
        }
        # What Defender found, and what it did about it, are two events with one ID.
        $id = if ($data['Detection ID']) { $data['Detection ID'] } else { "record $($e.RecordId)" }
        if (-not $detections.Contains($id)) { $detections[$id] = @{ Events = (New-Object Collections.ArrayList); Data = $data; Action = '' } }
        [void]$detections[$id].Events.Add($e)
        if ($e.Id -eq 1117) { $detections[$id].Action = $data['Action Name'] }
    }
    foreach ($d in $detections.Values) {
        $path = "$($d.Data['Path'])"; $process = "$($d.Data['Process Name'])"
        $level = 'Review'; $what = 'Microsoft Defender found malware'; $next = 'What is it, and how did it get there?'
        if (& $isIn $path $sites) { $level = 'Persistent'; $what = 'Microsoft Defender found malware in the folder of a web site'; $next = 'Even if Defender removed it, somebody put it there. It can also be an upload of a visitor: look which file it is, and search the logs for its name' }
        elseif (& $isIn $path $compiled) { $level = 'Compiled'; $what = 'Microsoft Defender found malware among the compiled pages'; $next = 'Copy the whole folder before anybody clears it' }
        elseif ("$process $path" -match '\\w3wp\.exe') { $level = 'Executed'; $what = 'Microsoft Defender found malware in the web server process'; $next = 'Defender may have stopped it, but attack code got that far. Treat the server as broken into until an investigation shows something else' }
        $where = if ($HideAddresses -and $path -match 'CmdLine:') { '' } else { $path }
        $detail = "$($d.Data['Threat Name'])$(if ($d.Action) { ". What Defender did: $($d.Action)" } else { '. The log does not say what Defender did' })"
        Add-Finding $level 'Defender log' $what $where $detail $d.Events[0].TimeCreated.ToUniversalTime() $next (Get-Evidence $d.Events)
    }
    if ($switchedOff.Count) { Add-Finding 'Review' 'Defender log' "The protection of Microsoft Defender was switched off: $($switchedOff.Count) times" '' "Last $(Format-Time $switchedOff[-1].TimeCreated.ToUniversalTime()) UTC" $switchedOff[0].TimeCreated.ToUniversalTime() 'Attackers do that, but so do installations of other antivirus programs. Who was it?' (Get-Evidence $switchedOff) }
}

function Test-WebFiles {
    $folders = @(Get-SiteFolder)
    $pages = '.aspx', '.ashx', '.asmx', '.ascx', '.asp', '.cshtml', '.vbhtml', '.php', '.soap', '.svc'
    $runs = 'Process\.Start|ProcessStartInfo|WScript\.Shell|Assembly\.Load\s*\(|BinaryFormatter|LosFormatter|\beval\s*\('
    $reads = '\bRequest\s*[.\[(]|InputStream'
    $programs = '.exe', '.dll', '.ps1', '.bat', '.cmd', '.vbs', '.scr'
    Write-Host "    $($folders.Count) folders"
    $shown = [Diagnostics.Stopwatch]::StartNew(); $seen = 0; $number = 0
    foreach ($folder in $folders) {
        $number++; $count = 0; $failed = 0; $links = New-Object Collections.ArrayList
        # One entry after the other, because some sites have millions of files. A link to another folder isn't followed: it can lead in
        # circles, and Get-ChildItem of PowerShell 4 goes round with it.
        $open = New-Object 'Collections.Generic.Stack[string]'
        $open.Push($folder)
        while ($open.Count) {
            $current = $open.Pop()
            try { $entries = (New-Object IO.DirectoryInfo $current).EnumerateFileSystemInfos().GetEnumerator() } catch { $failed++; continue }
            while ($true) {
                try { if (-not $entries.MoveNext()) { break } } catch { $failed++; break }
                $file = $entries.Current
                if ($shown.ElapsedMilliseconds -ge 1000) {
                    Write-Progress -Activity 'Web files' -Status "Folder $number of $($folders.Count), $seen files so far" -CurrentOperation $current
                    Save-Unfinished 'Web files'
                    $shown.Restart()
                }
                if ($file -is [IO.DirectoryInfo]) {
                    if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { [void]$links.Add($file.FullName) } else { $open.Push($file.FullName) }
                    continue
                }
                if (++$seen % 5000 -eq 0) { [GC]::Collect() }
                $type = $file.Extension
                $isPage = $pages -contains $type; $isConfig = $file.Name -eq 'web.config'
                if (-not $isPage -and -not $isConfig -and $type -ne '.q7x' -and $programs -notcontains $type) { continue }
                $isNew = $file.CreationTimeUtc -ge $Since -or $file.LastWriteTimeUtc -ge $Since
                $time = if ($file.CreationTimeUtc -gt $file.LastWriteTimeUtc) { $file.CreationTimeUtc } else { $file.LastWriteTimeUtc }
                if ($type -eq '.q7x' -or $file.Name -match '^(w[0-9a-f]{8}|_vti_[0-9a-f]{6}|vnrr0x|win_upd|inject_memshell)\.aspx$|^default_jsbg\.ashx$') {
                    Add-Finding 'Persistent' 'Web files' 'A page with a name that is known from these attacks' $file.FullName "$($file.Length) bytes" $time 'Keep a copy, then find out when it was called: search the logs for its name'
                }
                elseif ($isPage) {
                    $count++
                    $isShell = $false
                    if ($file.Length -lt 2MB) {
                        # A page that can't be opened is counted, and still listed if it is new.
                        try { $text = [IO.File]::ReadAllText($file.FullName) } catch { $text = ''; $failed++ }
                        $isShell = $text -match $runs -and $text -match $reads
                    }
                    if ($isShell -and $isNew) { Add-Finding 'Persistent' 'Web files' 'A new page that takes text from a request and can run programs or load code' $file.FullName "$($file.Length) bytes" $time 'Looks like a web shell. Ask the developers whether it is theirs, and search the logs for its name' }
                    elseif ($isShell) { Add-Finding 'Review' 'Web files' 'An old page that takes text from a request and can run programs or load code' $file.FullName "$($file.Length) bytes" $time 'Dates can be forged. Ask the developers whether it is theirs' }
                    elseif ($isNew) { Add-Finding 'Review' 'Web files' 'A page that is new or changed' $file.FullName "$($file.Length) bytes" $time 'Compare with the last release of the application' }
                }
                elseif ($isConfig) {
                    $count++
                    try { $xml = Read-Config $file.FullName } catch { Add-Finding 'Review' 'Web files' 'A web.config that cannot be read' $file.FullName '' $time; continue }
                    if ($xml.SelectSingleNode("//*[local-name()='httpLogging'][@dontLog='true' or @selectiveLogging='LogSuccessful' or @selectiveLogging='LogError']")) { Add-Finding 'Review' 'Web files' 'A web.config that keeps requests out of the log of IIS' $file.FullName '' $time 'It works only if somebody allowed this setting for the site. Common for pages that only a monitoring asks for. Who set it?' }
                    $odd = @($xml.SelectNodes("//*[local-name()='buildProviders']/*[local-name()='add']/@extension | //*[local-name()='handlers' or local-name()='httpHandlers']/*[local-name()='add'][contains(@type, 'PageHandlerFactory')]/@path") | ForEach-Object { $_.Value } | Where-Object { $_ -notmatch '\.(aspx|ashx|asmx|rdlc|rpt|svc|xoml|cshtml|vbhtml|edmx|xss|cs)$' })
                    if ($odd) { Add-Finding 'Review' 'Web files' 'A web.config that makes unusual file types run as pages' $file.FullName ($odd -join ', ') $time 'Attackers hide pages behind own file types. Ask the developers' }
                    elseif ($isNew) { Add-Finding 'Review' 'Web files' 'A web.config that is new or changed' $file.FullName '' $time 'Compare with the last release. Look at handlers, modules and machineKey' }
                }
                elseif ($isNew) {
                    Add-Finding 'Review' 'Web files' 'A program or library that is new or changed' $file.FullName "$($file.Length) bytes" $time 'Compare with the last release of the application'
                }
            }
            $entries.Dispose()
        }
        $text = "$count pages and web.config files in $folder"
        if ($failed) { $text += ", $failed folders or files could not be read" }
        if ($links.Count) { $text += ". $($links.Count) links to other folders were not followed, look there yourself: $(@($links | Select-Object -First 5) -join ', ')$(if ($links.Count -gt 5) { ' and more' })" }
        Add-Coverage $(if ($failed -or $links.Count) { 'Partly' } else { 'Read' }) 'Web files' $text
    }
    Write-Progress -Activity 'Web files' -Completed
}

$oddPlaces = '\\(Windows\\Temp|ProgramData|Users\\Public|PerfLogs|inetpub|Windows\\System32\\inetsrv\\Temp)\\|\\AppData\\Local\\Temp\\|EncodedCommand|-enc\b|FromBase64'
$knownTasks = '^(WinDefUpd(Boot)?|WinDefendUpdate|UpdateIntegrity|MyTaska|WHDL_ps_wget|WinHost(Update|Boot)|WindowsTask|WinComponent\w{0,6}|WinUpdate\w{0,6}|WinWatchdog\w{0,6}|SysSh2|npp_\d+|MicrosoftEdgeUpdateTask[0-9a-f]{4})$'
function Test-Persistence {
    # Files known from published reports
    $known = "$env:ProgramData\WinHost", "$env:ProgramData\winsvc.exe", "$env:ProgramData\netsvc\netsvc.exe", "$env:ProgramData\DeviceHealth_*", "$env:SystemDrive\Users\Public\AGHelper_x64.exe", "$env:windir\Temp\heal.bat", "$env:windir\Temp\conhoz.exe"
    foreach ($file in Get-Item $known -Force -ErrorAction SilentlyContinue) { Add-Finding 'Persistent' 'Known files' 'A file or folder known from these attacks' $file.FullName '' $file.CreationTimeUtc 'Keep a copy. Find the task or service that starts it first, and remove that before the file' }
    $places = "$env:windir\Temp", $env:ProgramData, "$env:SystemDrive\Users\Public", "$env:SystemDrive\PerfLogs"
    $errors = @()
    $programs = @(Get-ChildItem $places -Recurse -Force -File -ErrorAction SilentlyContinue -ErrorVariable errors | Where-Object { $_.CreationTimeUtc -ge $Since -and $_.Extension -match '^\.(exe|dll|bat|cmd|ps1|vbs|hta)$' -and $_.FullName -notmatch '\\(Microsoft\\Windows Defender|Package Cache)\\' })
    foreach ($file in $programs) { Add-Finding 'Review' 'Programs' 'A new program in a folder where programs are rare' $file.FullName "$($file.Length) bytes" $file.CreationTimeUtc 'Who installed something at that time? Check its signature' }
    Add-Coverage $(if ($errors.Count) { 'Partly' } else { 'Read' }) 'Programs' "New programs in $($places -join ', ')$(if ($errors.Count) { ". $($errors.Count) folders could not be read" })"
}
function Test-Tasks {
    $root = "$env:windir\System32\Tasks"
    $errors = @(); $windows = 0
    $files = @(Get-ChildItem -LiteralPath $root -Recurse -Force -File -ErrorAction SilentlyContinue -ErrorVariable errors)
    foreach ($file in $files) {
        $name = $file.FullName.Substring($root.Length)
        $action = ''
        try { $action = (@((Read-Config $file.FullName).SelectNodes("//*[local-name()='Exec']")) | ForEach-Object { $_.InnerText }) -join '; ' } catch { $action = 'not readable' }
        if ($HideAddresses) { $shown = '' } else { $shown = $action }
        if ($file.Name -match $knownTasks -or $name -match '\\DeviceHealth\\D[0-9a-f]{10}$') { Add-Finding 'Persistent' 'Scheduled tasks' 'A task with a name that is known from these attacks' $name $shown $file.CreationTimeUtc 'Export the task, then disable it before you delete the file that it starts' }
        elseif ($action -match $oddPlaces) { Add-Finding 'Review' 'Scheduled tasks' 'A task that starts something from an unusual folder or hides its command' $name $shown $file.CreationTimeUtc 'Who made it, and what does it start?' }
        elseif ($file.CreationTimeUtc -ge $Since) { if ($name -like '\Microsoft\*') { $windows++ } else { Add-Finding 'Review' 'Scheduled tasks' 'A new task' $name $shown $file.CreationTimeUtc 'Who made it?' } }
    }
    $text = "$($files.Count) tasks$(if ($windows) { ", $windows new ones of Windows itself are not listed" })"
    Add-Coverage $(if ($errors.Count -or $files.Count -eq 0) { 'Partly' } else { 'Read' }) 'Scheduled tasks' $text
}
function Test-ServicesAndAccounts {
    foreach ($service in Get-CimInstance Win32_Service) {
        $shown = if ($HideAddresses) { '' } else { $service.PathName }
        if ($service.Name -match '^zc\d+$') { Add-Finding 'Persistent' 'Services' 'A service with a name that is known from these attacks' $service.Name $shown $null 'Stop and disable it after you kept a copy of its file' }
        elseif ("$($service.PathName)" -match $oddPlaces -and $service.PathName -notmatch '\\Microsoft\\Windows Defender\\') { Add-Finding 'Review' 'Services' 'A service whose program lies in an unusual folder' $service.Name $shown $null 'Who installed it?' }
    }
    Add-Coverage 'Read' 'Services' 'Installed services'
    foreach ($e in Get-Events 'New services (event 7045)' @{ LogName = 'System'; Id = 7045 } | Where-Object { $_.ProviderName -eq 'Service Control Manager' }) {
        Add-Finding 'Review' 'Services' 'A new service was installed' "$($e.Properties[0].Value)" $(if (-not $HideAddresses) { "$($e.Properties[1].Value)" }) $e.TimeCreated.ToUniversalTime() 'Who installed it?' (Get-Evidence $e)
    }
    foreach ($e in Get-Events 'Accounts (events 4720, 4732)' @{ LogName = 'Security'; Id = 4720, 4732 }) {
        $what = if ($e.Id -eq 4720) { 'An account was created' } else { 'Somebody was added to a local group' }
        $where = if ($e.Id -eq 4720) { "$($e.Properties[0].Value)" } else { "group $($e.Properties[2].Value)" }
        Add-Finding 'Review' 'Accounts' $what $where '' $e.TimeCreated.ToUniversalTime() 'Who did that?' (Get-Evidence $e)
    }
    foreach ($account in Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True') {
        if ($account.Name -match '^(svc32|nmsadm|svc_iis[0-9a-f]{6})$') { Add-Finding 'Persistent' 'Accounts' 'An account with a name that is known from these attacks' $account.Name '' $null 'Disable it, and look for its sign-ins in the Security log' }
    }
    foreach ($log in @{ LogName = 'Security'; Id = 1102 }, @{ LogName = 'System'; Id = 104 }) {
        # No ProviderName in the filter: Windows would then ask for all logs of this provider, and fail without rights for one of them.
        $events = @(Get-Events "Cleared logs ($($log.LogName))" $log | Where-Object { $_.ProviderName -eq 'Microsoft-Windows-Eventlog' })
        foreach ($group in $events | Group-Object { if ($_.Id -eq 1102) { 'Security' } else { "$($_.Properties[2].Value)" } }) {
            Add-Finding 'Review' 'Event logs' "An event log was cleared: $($group.Count) times" $group.Name "First $(Format-Time $group.Group[0].TimeCreated.ToUniversalTime()) UTC" $group.Group[-1].TimeCreated.ToUniversalTime() 'Attackers do that to hide, but some tools do it as well. Who was it?' (Get-Evidence $group.Group)
        }
    }
}
function Test-Autostart {
    $known = '^(WinHost|WinComponent|WinUpdate\w{0,6})$'
    $hives = @('HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node') + @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -notlike '*_Classes' } | ForEach-Object { "Registry::$($_.Name)\Software" })
    foreach ($hive in $hives) {
        foreach ($name in 'Run', 'RunOnce') {
            $key = Get-Item "$hive\Microsoft\Windows\CurrentVersion\$name" -ErrorAction SilentlyContinue
            if (-not $key) { continue }
            foreach ($value in $key.GetValueNames()) {
                $command = "$($key.GetValue($value))"
                $shown = if ($HideAddresses) { '' } else { $command }
                if ($value -match $known) { Add-Finding 'Persistent' 'Autostart' 'An entry with a name that is known from these attacks' "$($key.Name)\$value" $shown $null 'Keep a copy of the file that it starts' }
                elseif ($command -match $oddPlaces) { Add-Finding 'Review' 'Autostart' 'An entry that starts something from an unusual folder' "$($key.Name)\$value" $shown $null 'What is it?' }
            }
        }
    }
    foreach ($folder in @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp") + @(Get-ChildItem "$env:SystemDrive\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })) {
        foreach ($file in Get-ChildItem -LiteralPath $folder -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' }) {
            $level = if ($file.Name -match '^(WinComponent\.lnk|MicrosoftEdgeUpdate\.cmd|[0-9a-f]{8}_svc\.cmd)$') { 'Persistent' } else { 'Review' }
            Add-Finding $level 'Autostart' 'A file that starts at sign-in' $file.FullName '' $file.CreationTimeUtc 'What is it?'
        }
    }
    Add-Coverage 'Read' 'Autostart' 'Run keys of the computer and of signed-in users, and startup folders'

    foreach ($class in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
        foreach ($item in Get-CimInstance -Namespace root\subscription -ClassName $class) {
            Add-Finding 'Review' 'WMI' 'WMI starts a program or a script when something happens' $item.Name $(if (-not $HideAddresses) { "$($item.CommandLineTemplate)$($item.ScriptText)" }) $null 'Rare on servers. Which product made it?'
        }
    }
    Add-Coverage 'Read' 'WMI' 'Event consumers that start programs or scripts'
}
function Test-IisModules {
    $normal = '^(%windir%|%SystemRoot%|' + [regex]::Escape($env:windir) + ')\\(System32|SysWOW64)\\inetsrv\\|\\Microsoft\.NET\\Framework|\\Program Files( \(x86\))?\\IIS\\'
    foreach ($node in $iis.SelectNodes("//*[local-name()='globalModules']/*[local-name()='add']")) {
        $image = $node.GetAttribute('image'); $file = [Environment]::ExpandEnvironmentVariables($image)
        $item = if (Test-Path -LiteralPath $file) { Get-Item -LiteralPath $file -Force }
        # The configuration writes %ProgramFiles% and the like, so the folder is compared with these filled in.
        if ($file -notmatch $normal) { Add-Finding 'Review' 'IIS modules' 'A module of IIS from an unusual folder' $node.GetAttribute('name') $file $(if ($item) { $item.CreationTimeUtc }) 'It sees every request. Which product does it belong to?' }
        elseif ($item -and $item.CreationTimeUtc -ge $Since -and -not $item.VersionInfo.CompanyName) { Add-Finding 'Review' 'IIS modules' 'A new module of IIS without the name of a company' $node.GetAttribute('name') $file $item.CreationTimeUtc 'It sees every request. Which product does it belong to?' }
    }
    $config = Get-Item -LiteralPath $IisConfig
    if ($config.LastWriteTimeUtc -ge $Since) { Add-Finding 'Review' 'IIS modules' 'The configuration of IIS was changed' $IisConfig '' $config.LastWriteTimeUtc "IIS keeps older versions in $env:SystemDrive\inetpub\history. Compare them" }
    Add-Coverage 'Read' 'IIS modules' 'Modules for the whole server. Those of a single site are in its web.config'
}
function Test-Defender {
    $root = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions'
    if (-not (Test-Path $root)) { Add-Coverage 'Not read' 'Defender' 'No Microsoft Defender, or its exclusions are not readable'; return }
    foreach ($kind in 'Paths', 'Processes', 'Extensions') {
        $key = Get-Item "$root\$kind" -ErrorAction Stop
        foreach ($value in $key.GetValueNames()) { Add-Finding 'Review' 'Defender' "Microsoft Defender doesn't look at this ($($kind.ToLowerInvariant()))" $value '' $null 'Attackers add such exceptions for their own files. Who set it?' }
    }
    Add-Coverage 'Read' 'Defender' 'Exclusions. Exclusions by group policy are not included'
}

function Add-Keys([hashtable]$Found, [string]$File, [string]$Place) {
    # What this file says about the keys of a place, an address relative to the file. Later calls win, as in ASP.NET.
    if (-not (Test-Path -LiteralPath $File)) { return }
    $xml = Read-Config $File
    $own = "*[local-name()='system.web']/*[local-name()='machineKey']"
    $elements = @()
    foreach ($node in $xml.SelectNodes("/*[local-name()='configuration']/$own")) { $elements += [pscustomobject]@{ Depth = -1; Node = $node } }
    foreach ($location in $xml.SelectNodes("/*[local-name()='configuration']/*[local-name()='location']")) {
        $path = $location.GetAttribute('path').Trim('/')
        if ($path -eq '.') { $path = '' }
        if ($path -and -not (Test-Under $Place $path)) { continue }
        if ($location.GetAttribute('inheritInChildApplications') -eq 'false' -and $Place -ne $path) { continue }
        foreach ($node in $location.SelectNodes($own)) { $elements += [pscustomobject]@{ Depth = $path.Length; Node = $node } }
    }
    foreach ($element in $elements | Sort-Object Depth) {
        $node = $element.Node; $source = $File
        if ($node.GetAttribute('configSource')) { $source = Join-Path (Split-Path $File) $node.GetAttribute('configSource'); $node = (Read-Config $source).DocumentElement }
        $isEncrypted = [bool]$node.GetAttribute('configProtectionProvider')
        foreach ($name in 'validationKey', 'decryptionKey') {
            if ($isEncrypted) { $Found[$name] = [pscustomobject]@{ State = 'encrypted'; File = $source } }
            elseif ($node.HasAttribute($name)) {
                $value = $node.GetAttribute($name)
                $Found[$name] = [pscustomobject]@{ State = $(if ($value -eq '' -or $value -like 'AutoGenerate*') { 'automatic' } else { 'fixed' }); File = $source }
            }
        }
    }
}
function Test-MachineKeys {
    $hostNode = $iis.SelectSingleNode('/configuration/system.applicationHost')
    $poolDefaults = $hostNode.SelectSingleNode('applicationPools/applicationPoolDefaults')
    $defaultPool = $hostNode.SelectSingleNode('sites/applicationDefaults/@applicationPool')
    $getPool = { param($pool, $name, $default)
        $node = $hostNode.SelectNodes('applicationPools/add') | Where-Object { $_.GetAttribute('name') -eq $pool } | Select-Object -First 1
        foreach ($n in $node, $poolDefaults) { if ($n -and $n.HasAttribute($name)) { return $n.GetAttribute($name) } }
        $default }
    foreach ($site in $hostNode.SelectNodes('sites/site')) {
        $siteName = $site.GetAttribute('name')
        $applications = @($site.SelectNodes('application'))
        foreach ($application in $applications) {
            $path = $application.GetAttribute('path').Trim('/')
            $row = [pscustomobject]@{ Application = Format-Text "$siteName/$path"; Keys = ''; From = ''; FileChangedUtc = '' }
            [void]$keys.Add($row)
            try {
                $pool = $application.GetAttribute('applicationPool')
                if (-not $pool) { $p = $site.SelectSingleNode('applicationDefaults/@applicationPool'); if (-not $p) { $p = $defaultPool }; if ($p) { $pool = $p.Value } }
                $runtime = & $getPool $pool 'managedRuntimeVersion' 'v4.0'
                $folder = Get-AppFolder $application
                if (-not $folder -or $folder.StartsWith('\\') -or -not (Test-Path -LiteralPath $folder)) { throw 'its folder is not there, or on another computer' }
                $ownFile = Join-Path $folder 'web.config'
                $isCore = (Test-Path -LiteralPath $ownFile) -and (Read-Config $ownFile).SelectSingleNode("//*[local-name()='system.webServer']/*[local-name()='aspNetCore']")
                if (-not $runtime -or $isCore) { $row.Keys = 'none needed: ASP.NET Core, or no .NET Framework'; continue }
                $bits = if ((& $getPool $pool 'enable32BitAppOnWin64' 'false') -eq 'true') { 'Framework' } else { 'Framework64' }
                $net = Join-Path $NetFolder "$bits\$(if ($runtime -like 'v2*') { 'v2.0.50727' } else { 'v4.0.30319' })\Config"
                $found = @{}
                Add-Keys $found (Join-Path $net 'machine.config') "$siteName/$path".TrimEnd('/')
                Add-Keys $found (Join-Path $net 'web.config') "$siteName/$path".TrimEnd('/')
                # The applications above it, from the site downwards, and then itself
                foreach ($above in $applications | Sort-Object { $_.GetAttribute('path').Length }) {
                    $abovePath = $above.GetAttribute('path').Trim('/')
                    if ($abovePath -and -not (Test-Under $path $abovePath)) { continue }
                    $aboveFolder = Get-AppFolder $above
                    if ($aboveFolder) { Add-Keys $found (Join-Folder $aboveFolder 'web.config') $path.Substring($abovePath.Length).Trim('/') }
                }
                $set = @('validationKey', 'decryptionKey' | ForEach-Object { $found[$_] } | Where-Object { $_ -and $_.State -ne 'automatic' })
                if ($set.Count -eq 0) { $row.Keys = 'automatic: Windows made them and keeps them in the registry' }
                else {
                    $row.Keys = if ($set.Count -eq 2) { "$($set[0].State), in a file" } else { 'one fixed, one automatic' }
                    $files = @($set | ForEach-Object { $_.File } | Select-Object -Unique)
                    $row.From = $files -join ', '
                    $row.FileChangedUtc = Format-Time (($files | ForEach-Object { (Get-Item -LiteralPath $_ -Force).LastWriteTimeUtc } | Sort-Object)[0])
                }
            }
            catch { $row.Keys = "not known: $(Format-Text $_.Exception.Message)" }
        }
    }
    Add-Coverage 'Read' 'Machine keys' "$($keys.Count) applications. Only where the keys come from, never the keys. A file date doesn't prove that a key was changed"
}
#endregion

#region Report
function Write-Csv([string]$Path, $Rows) {
    # Excel runs text that begins like a formula, and attackers choose some of this text. An apostrophe in front makes it plain text.
    $odd = New-Object regex '[\p{C}\u2028\u2029]'
    $formula = [char[]]'=+-@'
    $names = @($Rows)[0].PSObject.Properties | ForEach-Object { $_.Name }
    $writer = New-Object IO.StreamWriter $Path, $false, (New-Object Text.UTF8Encoding $true)
    try {
        $writer.WriteLine('"' + ($names -join '","') + '"')
        foreach ($row in $Rows) {
            $cells = foreach ($name in $names) {
                $value = "$($row.$name)"
                if ($value) {
                    if ($odd.IsMatch($value)) { $value = $odd.Replace($value, ' ') }
                    if ($value.IndexOfAny($formula, 0, 1) -eq 0) { $value = "'$value" }
                    if ($value.Contains('"')) { $value = $value.Replace('"', '""') }
                }
                $value
            }
            $writer.WriteLine('"' + ($cells -join '","') + '"')
        }
    }
    finally { $writer.Dispose() }
}
function ConvertTo-JsonRow($Rows) {
    # Names begin with a small letter, and times look like 2026-12-10T04:00:00Z.
    foreach ($row in $Rows) {
        $new = [ordered]@{}
        foreach ($p in $row.PSObject.Properties) { $new[$p.Name.Substring(0, 1).ToLowerInvariant() + $p.Name.Substring(1)] = if ($p.Name -like '*Utc' -and $p.Value) { "$($p.Value.Replace(' ', 'T'))Z" } else { $p.Value } }
        [pscustomobject]$new
    }
}
function ConvertTo-Cell($Value) { [Net.WebUtility]::HtmlEncode("$Value") }
function ConvertTo-Table($Rows, [string[]]$Columns, [hashtable]$Titles = @{}) {
    $rowsList = @($Rows)
    if ($rowsList.Count -eq 0) { return '<p class="quiet">None.</p>' }
    $html = New-Object Text.StringBuilder
    [void]$html.Append('<div class="wide"><table><tr>')
    foreach ($c in $Columns) { [void]$html.Append("<th>$(ConvertTo-Cell $(if ($Titles[$c]) { $Titles[$c] } else { $c }))</th>") }
    [void]$html.Append('</tr>')
    foreach ($row in $rowsList) {
        [void]$html.Append('<tr>')
        foreach ($c in $Columns) { [void]$html.Append("<td>$(ConvertTo-Cell $row.$c)</td>") }
        [void]$html.Append('</tr>')
    }
    [void]$html.Append('</table></div>')
    $html.ToString()
}
$verdicts = @{
    Persistent = 'Something looks like a way back in', 'Isolate the server from the network, but don''t switch it off. Keep copies of logs and files, and call for help with the investigation. Patching doesn''t remove an attacker who is already inside.'
    Executed   = 'Attack code probably ran', 'Isolate the server from the network, but don''t switch it off. Treat everything that the web applications could read as stolen: machine keys, passwords and connection strings.'
    Compiled   = 'ASP.NET compiled attack code', 'Compiled code normally runs at once. Treat the server as broken into until an investigation shows something else.'
    Attempt    = 'There were attempts. No trace shows that one worked', 'Check that the updates are installed. If the server was open to the internet without them, an attack can have worked without leaving a trace: change the machine keys and passwords.'
    MayHave    = 'There were attempts, and one may have worked', 'Look at "Attempt" below first: an attack or a call of a web shell got a 2xx answer, attack code took a minute or more, or the server may have given away parts of its memory. "What to do" says how to find out. Until then, treat the server as possibly broken into.'
    Unknown    = 'No trace found, but important parts could not be checked', 'This is no result yet. Look at "What was read" below: a check stopped with an error, or no log of a web site could be read. Solve that and run the script again.'
    None       = 'No trace found', 'That is no proof. Look at "What was read" below: what was never recorded, or is deleted already, can''t be found.'
}
function Write-Text([string]$Path, [string]$Text) {
    # First under another name, so that a stop in between leaves no half file.
    [IO.File]::WriteAllText("$Path.new", $Text, (New-Object Text.UTF8Encoding $false))
    Move-Item -LiteralPath "$Path.new" -Destination $Path -Force
}
function Write-Report([string]$Folder, [string]$During) {
    # During: the check that runs now. Then this is what is known so far, and the report says so.
    if ($During) {
        $coverage = New-Object Collections.ArrayList (, $coverage)
        Add-Coverage 'Not read' 'The rest of the checks' "This was saved during the check ""$During"". That check and all later ones are missing or not complete"
    }
    $order = @{}; for ($i = 0; $i -lt $levels.Count; $i++) { $order[$levels[$i]] = $i }
    $sorted = @($findings | Sort-Object { $order[$_.Level] }, Area, TimeUtc)
    for ($i = 0; $i -lt $sorted.Count; $i++) { $sorted[$i].Id = 'F-{0:d3}' -f ($i + 1) }
    $top = @($levels[0..3] | Where-Object { $l = $_; @($findings | Where-Object { $_.Level -eq $l }).Count })[0]
    $script:hasStopped = @($coverage | Where-Object { $_.Text -like 'Stopped with an error*' }).Count -gt 0
    $hasLog = @($coverage | Where-Object { $_.Source -like 'Log of *' -and $_.State -ne 'Not read' }).Count -gt 0
    $script:verdict = if ($top) { $top } elseif ($During -or $script:hasStopped -or -not $hasLog) { 'Unknown' } else { 'None' }
    # The word stays Attempt, also in the JSON file: whether it worked is for a person to find out.
    $title, $advice = $verdicts[$(if ($script:verdict -eq 'Attempt' -and $script:mayHaveWorked) { 'MayHave' } else { $script:verdict })]
    $script:verdictText = $title
    $computer = if ($HideAddresses) { 'a server' } elseif ($LogsOnly) { 'copied logs' } else { $env:COMPUTERNAME }
    $addresses = @(Get-Summary { param($r) "$($r.Address)" } | Sort-Object Requests -Descending | ForEach-Object {
        [pscustomobject]@{ Address = $_.Key; Requests = $_.Requests; Sites = $_.Sites.Count; FirstUtc = $_.First; LastUtc = $_.Last; Answered2xx = $_.'2xx'; Attacks = (@($_.Attacks.Keys | Sort-Object) -join ', ') }
    })
    $days = @(Get-Summary { param($r) $r.TimeUtc.Substring(0, 10) } | Sort-Object Key | ForEach-Object { [pscustomobject]@{ Day = $_.Key; Requests = $_.Requests; Addresses = $_.Addresses.Count; '2xx' = $_.'2xx'; '4xx' = $_.'4xx'; '5xx' = $_.'5xx' } })
    $bySite = @(Get-Summary { param($r) "$($r.Site)|$($r.Attack)" } | Sort-Object Site, Attack | ForEach-Object {
        [pscustomobject]@{ Site = $_.Site; Attack = $_.Attack; Finding = $attempts["$($_.Site)|$($_.Attack)"].Id; Requests = $_.Requests; Addresses = $_.Addresses.Count; FirstUtc = $_.First; LastUtc = $_.Last; '2xx' = $_.'2xx'; '4xx' = $_.'4xx'; '5xx' = $_.'5xx' }
    })
    # The findings from the logs sum up weeks, so the timeline has the requests of each hour instead.
    $timeline = @(@($sorted | Where-Object { $_.TimeUtc -and $_.Area -ne 'Logs' }) + @(Get-Summary { param($r) "$($r.TimeUtc.Substring(0, 13))|$($r.Site)|$($r.Attack)" } | ForEach-Object {
        [pscustomobject]@{ TimeUtc = $_.First; TimeFrom = 'log'; Level = 'Attempt'; What = "Requests in this hour that look like $($_.Attack): $($_.Requests), from $($_.Addresses.Count) addresses"; Where = $_.Site; Id = $attempts["$($_.Site)|$($_.Attack)"].Id }
    }) | Select-Object TimeUtc, TimeFrom, Level, What, Where, @{ n = 'Finding'; e = { $_.Id } } | Sort-Object TimeUtc, Finding)

    foreach ($table in @{ Name = 'findings'; Rows = $sorted }, @{ Name = 'timeline'; Rows = $timeline }, @{ Name = 'requests'; Rows = $requests }, @{ Name = 'addresses'; Rows = $addresses }, @{ Name = 'what-was-read'; Rows = $coverage }, @{ Name = 'versions'; Rows = $versions }, @{ Name = 'machine-keys'; Rows = $keys }) {
        # The requests don't change any more after the logs, and there can be many of them.
        if ($During -and $table.Name -eq 'requests' -and $script:savedRequests -eq $requests.Count) { continue }
        if (@($table.Rows).Count) {
            $file = Join-Path $Folder "$($table.Name).csv"
            Write-Csv "$file.new" $table.Rows
            Move-Item -LiteralPath "$file.new" -Destination $file -Force
        }
        if ($table.Name -eq 'requests') { $script:savedRequests = $requests.Count }
    }

    $json = [pscustomobject][ordered]@{
        format = 1; tool = 'Invoke-NemesiisHunt'; version = $version; runId = [Guid]::NewGuid().ToString(); computer = $computer
        startedUtc = $started.ToString('yyyy-MM-ddTHH:mm:ssZ'); endedUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'); sinceUtc = $Since.ToString('yyyy-MM-ddTHH:mm:ssZ')
        finished = -not $During; logsOnly = [bool]$LogsOnly; addressesHidden = [bool]$HideAddresses; verdict = $script:verdict; verdictText = $title
        everythingRead = (@($coverage | Where-Object { $_.State -ne 'Read' }).Count -eq 0)
        findings = @(ConvertTo-JsonRow $sorted); whatWasRead = @(ConvertTo-JsonRow $coverage); versions = @(ConvertTo-JsonRow $versions); machineKeys = @(ConvertTo-JsonRow $keys)
        requests = [pscustomobject][ordered]@{ total = $requests.Count; bySite = @(ConvertTo-JsonRow $bySite); byDay = @(ConvertTo-JsonRow $days); byAddress = @(ConvertTo-JsonRow $addresses) }
    }
    Write-Text (Join-Path $Folder 'report.json') (ConvertTo-Json $json -Depth 5)

    $html = New-Object Text.StringBuilder
    [void]$html.Append(@"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>NemesIIS hunt$(if ($During) { ', not finished' }): $(ConvertTo-Cell $computer)</title>
<style>
body{font:16px/1.5 "Segoe UI",sans-serif;color:#1b1b1b;background:#fafafa;margin:2rem auto;max-width:75rem;padding:0 1.5rem}
h1{font-size:1.8rem;margin-bottom:.2rem}h2{font-size:1.3rem;margin-top:2.5rem}.quiet{color:#616161}
.verdict{border:1px solid #d5d5d5;border-left:8px solid #616161;background:#fff;padding:1rem 1.25rem;margin:1.5rem 0}.verdict strong{font-size:1.25rem}
.Persistent,.Executed,.Compiled{border-left-color:#c42b1c}.Attempt{border-left-color:#b86e00}
.wide{overflow-x:auto}table{border-collapse:collapse;background:#fff;width:100%;font-size:.875rem}th,td{border:1px solid #e1e1e1;padding:.4rem .6rem;text-align:left;vertical-align:top;overflow-wrap:anywhere;min-width:5rem}th{background:#f0f0f0}
@media print{body{margin:0;max-width:none}}
</style></head><body>
<h1>NemesIIS hunt$(if ($During) { ', not finished' }): $(ConvertTo-Cell $computer)</h1>
<p class="quiet">Script version $version, run $(Format-Time $started) UTC. Looked at everything since $sinceText UTC. All times are UTC.</p>
$(if ($During) { "<p><b>Not finished.</b> Saved on $(Format-Time ([datetime]::UtcNow)) UTC during the check ""$(ConvertTo-Cell $During)"". If the script still runs, wait for its report. If it was stopped, run it again: what came after this is missing.</p>" })
<div class="verdict $($script:verdict)"><strong>$(ConvertTo-Cell $title)</strong><p>$(ConvertTo-Cell $advice)</p></div>
"@)
    if ($coverage | Where-Object { $_.State -ne 'Read' }) { [void]$html.Append('<p><b>Not everything could be read.</b> The table "What was read" says what is missing.</p>') }
    [void]$html.Append('<p class="quiet">Each finding has an ID that is valid in this report only. "Evidence" says where to look it up: a line of a log file, or a record of an event log. If it is empty, the evidence is the file or entry under "Where".</p>')
    if ($versions.Count) { [void]$html.Append('<h2>Updates</h2>' + (ConvertTo-Table $versions 'State', 'Component', 'Version', 'Note')) }
    $titles = @{ Id = 'ID'; TimeFrom = 'Time comes from'; TimeUtc = 'Time (UTC)'; Next = 'What to do'; FirstUtc = 'First (UTC)'; LastUtc = 'Last (UTC)'; Answered2xx = 'Answered 2xx'; FileChangedUtc = 'File changed (UTC)' }
    foreach ($level in $levels) {
        $rows = @($sorted | Where-Object { $_.Level -eq $level })
        $text = @{ Persistent = 'Looks like a way back in'; Executed = 'Programs that were started, or their output'; Compiled = 'Pages with attack code that ASP.NET compiled'; Attempt = 'Requests in the logs. Their status doesn''t tell whether they worked'; Review = 'New or unusual, often harmless. Somebody who knows this server has to look' }[$level]
        [void]$html.Append("<h2>${level}: $($rows.Count)</h2><p class=""quiet"">$(ConvertTo-Cell $text)</p>")
        if ($rows.Count -gt 300) { [void]$html.Append("<p>The first 300 are shown, all are in findings.csv.</p>"); $rows = $rows[0..299] }
        if ($rows.Count) { [void]$html.Append((ConvertTo-Table $rows 'Id', 'TimeUtc', 'Area', 'What', 'Where', 'Detail', 'Evidence', 'Next' $titles)) }
    }
    [void]$html.Append('<h2>Timeline</h2><p class="quiet">What happened shortly after something else wasn''t necessarily caused by it. Dates of files can be forged.</p>')
    $shown = $timeline
    if ($timeline.Count -gt 300) {
        [void]$html.Append('<p>The 300 most important entries are shown, all are in timeline.csv.</p>')
        $shown = @($timeline | Sort-Object { $order[$_.Level] }, TimeUtc | Select-Object -First 300 | Sort-Object TimeUtc, Finding)
    }
    [void]$html.Append((ConvertTo-Table $shown 'TimeUtc', 'TimeFrom', 'Level', 'What', 'Where', 'Finding' $titles))
    [void]$html.Append('<h2>Attack requests by day</h2>' + (ConvertTo-Table $days 'Day', 'Requests', 'Addresses', '2xx', '4xx', '5xx'))
    [void]$html.Append('<h2>Addresses</h2><p class="quiet">The 50 with the most requests, all are in addresses.csv. Behind a proxy or load balancer, this is the address of the proxy.</p>' + (ConvertTo-Table @($addresses | Select-Object -First 50) 'Address', 'Requests', 'Sites', 'FirstUtc', 'LastUtc', 'Answered2xx', 'Attacks' $titles))
    if ($keys.Count) { [void]$html.Append('<h2>Machine keys</h2><p class="quiet">If attack code ran, all of them count as stolen, and a patch doesn''t change them.</p>' + (ConvertTo-Table $keys 'Application', 'Keys', 'From', 'FileChangedUtc' $titles)) }
    [void]$html.Append('<h2>What was read</h2><p class="quiet">Only what is listed as "Read" can say that nothing was there.</p>' + (ConvertTo-Table @($coverage | Sort-Object @{ e = { @{ 'Not read' = 0; 'Partly' = 1; 'Read' = 2 }[$_.State] } }, Source) 'State', 'Source', 'Text'))
    [void]$html.Append('<p class="quiet">This report holds addresses, file names and commands of a server. Treat it as confidential. Guide: https://logbouncer.com/nemesiis-threat-hunting/</p></body></html>')
    Write-Text (Join-Path $Folder 'report.html') $html.ToString()
}
#endregion

if ($LogsOnly -and -not $LogPath -and -not $HttpErrPath) { throw 'LogsOnly needs LogPath or HttpErrPath.' }
if (-not $LogsOnly -and [Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { throw 'Start the 64-bit PowerShell. The 32-bit one sees other files.' }
$script:badLines = 0
$script:mayHaveWorked = $false
$script:isLogRead = $false
$script:unclearPools = 0
$script:groupedRequests = -1
$script:savedRequests = -1
$script:saveFailed = $false
$script:sinceSaved = [Diagnostics.Stopwatch]::StartNew()
$script:requestGroups = @()
$iis = $null

Write-Host "NemesIIS hunt $version. Reads only, since $sinceText UTC."
if (-not $LogsOnly) {
    $me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Warning 'Not started with "Run as administrator". Much of this server can''t be read.'
        Add-Coverage 'Partly' 'Everything' 'The script ran without administrator rights, so much could not be read. Run it again as administrator'
    }
    if (Test-Path -LiteralPath $IisConfig) {
        try {
            $iis = Read-Config $IisConfig
            $redirection = Join-Path (Split-Path $IisConfig) 'redirection.config'
            if ((Test-Path -LiteralPath $redirection) -and (Read-Config $redirection).SelectSingleNode('//configurationRedirection[@enabled="true"]')) {
                $iis = $null; Add-Coverage 'Not read' 'Configuration of IIS' 'IIS uses a shared configuration, which this script does not follow. Name the log folders with -LogPath'
            }
        }
        catch { Add-Coverage 'Not read' 'Configuration of IIS' $_.Exception.Message }
    }
    else { Add-Coverage 'Not read' 'Configuration of IIS' 'IIS is not installed, or its configuration is not readable' }
}

# The folder comes first, so that a mistake shows before the long part.
$target = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputFolder)
if ($iis) {
    foreach ($folder in Get-ConfiguredFolder) {
        if ("$target\".StartsWith("$folder\", [StringComparison]::OrdinalIgnoreCase)) { throw "OutputFolder is inside of the web site folder $folder. Others could download the report there. Choose another one." }
    }
}
$result = Join-Path $target "NemesiisHunt-$(if ($LogsOnly -or $HideAddresses) { 'report' } else { $env:COMPUTERNAME })-$($started.ToString('yyyyMMdd-HHmmss'))"
[void](New-Item -ItemType Directory -Path $result)
$unfinished = Join-Path $result 'not-finished'

Invoke-Check 'Logs' { Test-Logs }
if (-not $LogsOnly) {
    Invoke-Check 'Versions' { Test-Patch }
    Invoke-Check 'Compiled pages' { Test-Compiled }
    Invoke-Check 'Started programs' { Test-Programs }
    Invoke-Check 'PowerShell' { Test-PowerShell }
    Invoke-Check 'Errors of ASP.NET' { Test-AspNetEvents }
    if ($iis) {
        Invoke-Check 'Web files' { Test-WebFiles }
        Invoke-Check 'IIS modules' { Test-IisModules }
        Invoke-Check 'Machine keys' { Test-MachineKeys }
    }
    Invoke-Check 'Programs' { Test-Persistence }
    Invoke-Check 'Scheduled tasks' { Test-Tasks }
    Invoke-Check 'Services and accounts' { Test-ServicesAndAccounts }
    Invoke-Check 'Autostart and WMI' { Test-Autostart }
    Invoke-Check 'Defender' { Test-Defender }
    Invoke-Check 'Defender log' { Test-DefenderEvents }
}
Write-Report $result
if (Test-Path -LiteralPath $unfinished) { Remove-Item -LiteralPath $unfinished -Recurse -Force -ErrorAction SilentlyContinue }

Write-Host ''
Write-Host "Verdict: $(if ('None', 'Unknown' -contains $verdict) { '' } else { "$verdict. " })$verdictText."
if ($script:hasStopped) { Write-Host 'A check stopped with an error, so this result is not complete. "What was read" in the report says which one and why.' }
Write-Host "Numbers only, safe to pass on:"
foreach ($level in $levels) {
    $rows = @($findings | Where-Object { $_.Level -eq $level })
    Write-Host "  $($level.PadRight(11)) $($rows.Count)$(if ($rows.Count) { ' (' + (($rows | Group-Object Area | Sort-Object Count -Descending | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', ') + ')' })"
}
foreach ($s in Get-Summary { param($r) $r.Attack }) { Write-Host "  Requests    $($s.Key): $($s.Requests), of these 2xx: $($s.'2xx'), 5xx: $($s.'5xx')$(if ($s.Slow.Count) { ", a minute or more: $(($s.Slow.Values | Measure-Object -Sum).Sum)" })" }
Write-Host "  Read        $(@($coverage | Where-Object { $_.State -eq 'Read' }).Count), partly $(@($coverage | Where-Object { $_.State -eq 'Partly' }).Count), not read $(@($coverage | Where-Object { $_.State -eq 'Not read' }).Count)"
# Names of sites and folders stay out of here
foreach ($state in 'Partly', 'Not read') {
    $names = @($coverage | Where-Object { $_.State -eq $state } | ForEach-Object { $(if ($_.Source -like 'Log of *' -and $_.Source -notlike '*HTTP.sys*') { 'log of a site' } else { $_.Source }) + $(if ($_.Text -like 'Stopped with an error*') { ' STOPPED WITH AN ERROR' }) })
    if ($names) { Write-Host "  $($state.PadRight(11)) $(($names | Group-Object | ForEach-Object { "$($_.Name)$(if ($_.Count -gt 1) { " x$($_.Count)" })" }) -join ', ')" }
}
if ($versions.Count) { Write-Host "  Updates     $(($versions | ForEach-Object { "$(if ($_.Component -like '*.dll') { 'System.Web' } else { ($_.Component -split ',')[0] }) $(if ($_.Component -ne 'Restart') { "$($_.Version) " })$($_.State)" } | Select-Object -Unique) -join ', ')" }
Write-Host "  Took        $([math]::Round(([datetime]::UtcNow - $started).TotalSeconds)) seconds, $([math]::Round((Get-Process -Id $PID).PeakWorkingSet64 / 1MB)) MB"
Write-Host "Report: $(Join-Path $result 'report.html')"
