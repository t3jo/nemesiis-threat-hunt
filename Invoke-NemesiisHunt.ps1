#requires -Version 4.0

<#
.SYNOPSIS
  Looks for traces of NemesIIS (CVE-2026-142748) on an IIS server: attempts, compiled attack code, started programs, and what an
  attacker may have left behind. Writes a report (HTML and CSV) and changes nothing else.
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
    [string]$IisConfig = "$env:windir\System32\inetsrv\config\applicationHost.config",
    [string]$NetFolder = "$env:windir\Microsoft.NET"
)
$ErrorActionPreference = 'Stop'
$version = '1.0.0'
$started = [datetime]::UtcNow
$Since = if ($Since.Kind -eq 'Local') { $Since.ToUniversalTime() } else { [datetime]::SpecifyKind($Since, 'Utc') }
$sinceText = $Since.ToString('yyyy-MM-dd HH:mm:ss')

#region Results
$levels = 'Persistent', 'Executed', 'Compiled', 'Attempt', 'Review'
$findings = New-Object Collections.ArrayList
$coverage = New-Object Collections.ArrayList
$requests = New-Object Collections.ArrayList
$versions = New-Object Collections.ArrayList
$keys = New-Object Collections.ArrayList
$attackMinutes = @{}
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
function Add-Finding([string]$Level, [string]$Area, [string]$What, [string]$Where = '', [string]$Detail = '', $Time = $null, [string]$Next = '') {
    [void]$findings.Add([pscustomobject]@{
        Level = $Level; Area = $Area; TimeUtc = Format-Time $Time; What = Format-Text $What; Where = Format-Text $Where 400; Detail = Format-Text $Detail 600; Next = $Next
    })
}
function Add-Coverage([string]$State, [string]$Source, [string]$Text) {
    [void]$coverage.Add([pscustomobject]@{ State = $State; Source = $Source; Text = Format-Text $Text 500 })
}
function Invoke-Check([string]$Name, [scriptblock]$Check) {
    Write-Host "  $Name"
    try { . $Check } catch { Add-Coverage 'Not read' $Name "Stopped with an error: $($_.Exception.Message)" }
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
$startsProgram = New-Object regex 'WScript|Process\.?Start|Shell\(|cmd(?:\.exe)?\b|powershell', $ignoreCase
$loadsCode = New-Object regex 'Assembly|Deserialize|Formatter|FromBase64|InputStream|BinaryRead', $ignoreCase
$onlyTests = New-Object regex 'AddHeader|Headers|Response|MachineName|GetHostName', $ignoreCase
# Files that no Windows site should have. How a site answers them shows what its status codes are worth.
$nonsense = New-Object regex '/\.(?:git|env)(?:/|$|\.)|/wp-(?:login|admin|content|includes)|/phpmyadmin', $ignoreCase
# A line without any of these can't be an attack. Searching for plain text is several times faster than a regular expression.
$hints = @('...', '%e2%80%', '%ef%bc%82', '%2e%2e', 'winsxs', 'aspnet_webadmin', 'nemesiis', 'shared+sub', 'shared%20sub', '#if', '#const', '%23if', '%23const', '/(', '~', '/.git', '/.env', '/wp-', '/phpmyadmin', '#fields: ') +
    @(0x2026, 0x0085, 0x201C, 0x201D, 0x2028, 0x2029, 0xFF02 | ForEach-Object { [string][char]$_ })

function ConvertFrom-Percent([string]$Text) {
    for ($i = 0; $i -lt 2 -and $Text.Contains('%'); $i++) { $Text = [Uri]::UnescapeDataString($Text) }
    $Text
}
function Get-Signs([string]$Path, [string]$Query, [string]$Agent) {
    # Returns which attack a request looks like, and what its code does. '' for a normal request.
    $p = ConvertFrom-Percent $Path; $q = ConvertFrom-Percent $Query; $all = "$p $q"
    $attack = ''
    $weak = 0
    $hasMarker = $marker.IsMatch($p)
    if ($quotes.IsMatch($p) -or $lineBreaks.IsMatch($p)) { $weak++ }
    if ($hasMarker) { $weak++ }
    if ($dotFolder.IsMatch($p)) { $weak++ }
    if ($p.Length -ge 260) { $weak++ }
    if ($dotFolders.IsMatch($p) -or $targets.IsMatch($all) -or $targets.IsMatch($Agent) -or $pageCode.IsMatch($all) -or ($quotes.IsMatch($p) -and $lineBreaks.IsMatch($p))) { $attack = 'NemesIIS' }
    elseif ($hasMarker -and ($parent.IsMatch($p) -or $q -match '^[/\\]*\.\.[/\\]')) { $attack = 'access bypass (CVE-2026-105519)' }
    elseif ($weak -ge 2) { $attack = 'possible NemesIIS' }
    elseif ($shortName.IsMatch($p)) { $attack = 'IIS2Bleed (CVE-2026-145705)' }
    $code = ''
    if ($attack -like '*NemesIIS') {
        $code = if ($startsProgram.IsMatch($all)) { 'starts a program' } elseif ($loadsCode.IsMatch($all)) { 'loads code' } elseif ($onlyTests.IsMatch($all)) { 'test' } else { 'unknown' }
    }
    [pscustomobject]@{ Attack = $attack; Code = $code }
}
#endregion

#region Logs
function Select-LogLine([string]$File) {
    # Returns the lines that hold one of the hints, in their order.
    $stream = New-Object IO.FileStream $File, 'Open', 'Read', 'ReadWrite, Delete'
    $reader = New-Object IO.StreamReader $stream, ([Text.Encoding]::UTF8)
    try {
        $buffer = New-Object char[] 4194304
        $rest = ''
        $newLine = [char]10
        do {
            $count = $reader.Read($buffer, 0, $buffer.Length)
            $text = if ($count) { $rest + (New-Object string -ArgumentList @($buffer, 0, $count)) } elseif ($rest) { "$rest`n" } else { break }
            $last = $text.LastIndexOf($newLine)
            $rest = $text.Substring($last + 1)
            if ($last -lt 0) { continue }
            $lower = $text.ToLowerInvariant()
            $starts = New-Object 'Collections.Generic.SortedSet[int]'
            foreach ($hint in $hints) {
                $at = $lower.IndexOf($hint, 0, $last + 1, [StringComparison]::Ordinal)
                while ($at -ge 0) {
                    [void]$starts.Add($lower.LastIndexOf($newLine, $at) + 1)
                    $at = $lower.IndexOf($newLine, $at)
                    $at = $lower.IndexOf($hint, $at, $last + 1 - $at, [StringComparison]::Ordinal)
                }
            }
            foreach ($start in $starts) { $text.Substring($start, $text.IndexOf($newLine, $start) - $start).TrimEnd("`r") }
        } while ($count)
    }
    finally { $reader.Dispose() }
}

function Read-AttackLog([string]$File, [string]$Site, [hashtable]$Answers) {
    $columns = @{}
    $first = $null
    foreach ($line in Select-LogLine $File) {
        if ($line.StartsWith('#Fields: ', [StringComparison]::Ordinal)) {
            $columns = @{}; $i = 0
            foreach ($name in $line.Substring(9).Trim().Split(' ')) { $columns[$name] = $i++ }
            continue
        }
        if ($line.StartsWith('#') -or -not $columns.ContainsKey('date') -or -not $columns.ContainsKey('time')) { continue }
        $f = $line.Split(' ')
        if ($f.Length -ne $columns.Count) { $script:badLines++; continue }
        $time = "$($f[$columns['date']]) $($f[$columns['time']])"
        if ([string]::CompareOrdinal($time, $sinceText) -lt 0) { continue }
        # The log of HTTP.sys has one column for the whole address, that of IIS has two.
        if ($columns.ContainsKey('cs-uri')) { $path, $query = $f[$columns['cs-uri']] -split '\?', 2 }
        else {
            $path = if ($columns.ContainsKey('cs-uri-stem')) { $f[$columns['cs-uri-stem']] } else { '' }
            $query = if ($columns.ContainsKey('cs-uri-query')) { $f[$columns['cs-uri-query']] } else { '' }
        }
        $agent = if ($columns.ContainsKey('cs(User-Agent)')) { $f[$columns['cs(User-Agent)']] } else { '' }
        $status = if ($columns.ContainsKey('sc-status')) { $f[$columns['sc-status']] } else { '' }
        $signs = Get-Signs $path "$query" $agent
        if (-not $signs.Attack) {
            if ($Answers -and $nonsense.IsMatch($path)) {
                if (-not $Answers.ContainsKey($Site)) { $Answers[$Site] = @(0, 0) }
                $Answers[$Site][0]++
                if ($status -like '2*') { $Answers[$Site][1]++ }
            }
            continue
        }
        $milliseconds = 0
        if ($columns.ContainsKey('time-taken')) { [void][int]::TryParse($f[$columns['time-taken']], [ref]$milliseconds) }
        [void]$requests.Add([pscustomobject]@{
            TimeUtc = $time; Site = $Site; Address = Hide-Address $(if ($columns.ContainsKey('c-ip')) { $f[$columns['c-ip']] })
            Attack = $signs.Attack; Code = $signs.Code; Method = $(if ($columns.ContainsKey('cs-method')) { $f[$columns['cs-method']] }); Status = $status
            Substatus = $(if ($columns.ContainsKey('sc-substatus')) { $f[$columns['sc-substatus']] }); Reason = $(if ($columns.ContainsKey('s-reason')) { $f[$columns['s-reason']] })
            Milliseconds = $milliseconds; File = $File
        })
        # IIS writes the time at which a request ended. A program that it started began before that.
        $end = [datetime]::MinValue
        if ($signs.Attack -like '*NemesIIS' -and [datetime]::TryParse($time, [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$end)) {
            $minutes = [math]::Min(60, [math]::Ceiling($milliseconds / 60000))
            for ($m = -1; $m -le $minutes; $m++) { $attackMinutes[$end.AddMinutes(-$m).ToString('yyyyMMddHHmm')] = $true }
        }
    }
}

function Get-Summary([scriptblock]$Key) {
    # Counts the attack requests by site, address or day, in one pass.
    $all = @{}
    foreach ($r in $requests) {
        $k = & $Key $r
        $s = $all[$k]
        if (-not $s) {
            $s = [pscustomobject]@{ Key = $k; Site = $r.Site; Attack = $r.Attack; Requests = 0; First = $r.TimeUtc; Last = $r.TimeUtc; Addresses = @{}; Sites = @{}; Attacks = @{}; Status = @{}; Code = 0; Slowest = 0; '2xx' = 0; '4xx' = 0; '5xx' = 0 }
            $all[$k] = $s
        }
        $s.Requests++
        if ([string]::CompareOrdinal($r.TimeUtc, $s.First) -lt 0) { $s.First = $r.TimeUtc }
        if ([string]::CompareOrdinal($r.TimeUtc, $s.Last) -gt 0) { $s.Last = $r.TimeUtc }
        $s.Addresses[$r.Address] = 1; $s.Sites[$r.Site] = 1; $s.Attacks[$r.Attack] = 1
        $s.Status["$($r.Status)"]++
        if ($r.Status -match '^[245]') { $s."$($r.Status[0])xx"++ }
        if ($r.Code -eq 'starts a program' -or $r.Code -eq 'loads code') { $s.Code++ }
        if ($r.Milliseconds -gt $s.Slowest) { $s.Slowest = $r.Milliseconds }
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
        if (-not (Test-Path -LiteralPath $Folder)) { Add-Coverage 'Not read' $source "The folder $Folder isn't there. A site without visitors has none"; return }
        $logs = Get-LogFile $Folder $Filter -Recurse:$Recurse
    }
    catch { Add-Coverage 'Not read' $source "The folder $Folder can't be read: $($_.Exception.Message)"; return }
    if ($logs.Files.Count -eq 0) { Add-Coverage 'Not read' $source "No log file in $Folder is newer than $sinceText UTC"; return }
    $failed = 0; $n = 0
    foreach ($file in $logs.Files) {
        $n++
        Write-Progress -Activity 'Reading logs' -Status "$Site, $($file.Name)" -PercentComplete (100 * $n / $logs.Files.Count)
        $name = $Site
        if ($Recurse) { $name = $file.Directory.Name }
        try { Read-AttackLog $file.FullName $name $Answers } catch { $failed++ }
    }
    Write-Progress -Activity 'Reading logs' -Completed
    # The date in the name counts, because copies have a new creation time.
    $oldest = @($logs.Files | Where-Object { $_.Name -match '(\d{6})(?:\d{2})?(?:_x)?\.log$' } | ForEach-Object { [regex]::Match($_.Name, '(\d{6})').Value } | Sort-Object | Select-Object -First 1)
    $text = "$($logs.Files.Count) files read" + $(if ($oldest) { ", the oldest is of 20$($oldest[0].Insert(4, '-').Insert(2, '-'))" })
    if ($failed) { Add-Coverage 'Partly' $source "$text, $failed of them could not be read to the end" }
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
function Get-SiteFolder {
    # The folders of all sites, without those that lie inside another one.
    $all = @($iis.SelectNodes('//site//virtualDirectory/@physicalPath') | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Value).TrimEnd('\') } | Sort-Object -Unique)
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

function Test-Logs {
    $answers = @{}
    if ($LogPath) { foreach ($folder in $LogPath) { Read-LogFolder $folder $folder '*.log' $answers -Recurse } }
    elseif ($iis) {
        $host1 = $iis.SelectSingleNode('/configuration/system.applicationHost')
        $defaults = $host1.SelectSingleNode('sites/siteDefaults/logFile')
        $mode = $host1.SelectSingleNode('log/@centralLogFileMode')
        if ($mode -and $mode.Value -eq 'CentralBinary') { Add-Coverage 'Not read' 'Logs of IIS' 'IIS writes one binary log for all sites, which this script cannot read' }
        elseif ($mode -and $mode.Value -eq 'CentralW3C') {
            $folder = $host1.SelectSingleNode('log/centralW3CLogFile/@directory')
            $folder = if ($folder) { $folder.Value } else { '%SystemDrive%\inetpub\logs\LogFiles' }
            Read-LogFolder (Join-Path ([Environment]::ExpandEnvironmentVariables($folder)) 'W3SVC') 'all sites' '*.log' $answers
        }
        else {
            foreach ($site in $host1.SelectNodes('sites/site')) {
                $name = $site.GetAttribute('name'); $own = $site.SelectSingleNode('logFile')
                $get = { param($attribute, $default) foreach ($n in $own, $defaults) { if ($n -and $n.HasAttribute($attribute)) { return $n.GetAttribute($attribute) } }; $default }
                if ((& $get 'enabled' 'true') -eq 'false') { Add-Coverage 'Not read' "Log of $name" 'Logging is switched off for this site' }
                if ((& $get 'logFormat' 'W3C') -ne 'W3C') { Add-Coverage 'Not read' "Log of $name" 'The log has a format that this script cannot read. It needs W3C'; continue }
                $folder = [Environment]::ExpandEnvironmentVariables((& $get 'directory' '%SystemDrive%\inetpub\logs\LogFiles'))
                Read-LogFolder (Join-Path $folder "W3SVC$($site.GetAttribute('id'))") $name '*.log' $answers
            }
        }
    }
    $folder = $HttpErrPath
    if (-not $folder -and -not $LogsOnly) {
        $setting = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
        $folder = if ($setting -and $setting.PSObject.Properties['ErrorLoggingDir']) { Join-Path ($setting.ErrorLoggingDir -replace '^\\SystemRoot', $env:windir -replace '^\\\?\?\\', '') 'HTTPERR' } else { "$env:windir\System32\LogFiles\HTTPERR" }
    }
    if ($folder) { Read-LogFolder $folder 'HTTP.sys (HTTPERR)' 'httperr*.log' $null }

    foreach ($s in Get-Summary { param($r) "$($r.Site)|$($r.Attack)" }) {
        $attack = $s.Attack; $site = $s.Site
        $status = ($s.Status.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 12 | ForEach-Object { "$($_.Key): $($_.Value)" }) -join ', '
        $detail = "$($s.Requests) requests from $($s.Addresses.Count) addresses, last $($s.Last) UTC. Status $status."
        if ($s.Code) { $detail += " $($s.Code) of them hold code that starts programs or loads code." }
        if ($s.Slowest -ge 10000) { $detail += " The slowest took $([math]::Round($s.Slowest / 1000)) seconds." }
        $next = 'An attempt. Look at "Compiled" and "Executed" for this time'
        if ($s.'2xx' -and $attack -like '*NemesIIS') {
            $next = 'Status 200 is a reason to look closer, but no proof'
            if ($answers.ContainsKey($site) -and $answers[$site][1]) { $next += ". This site also answered $($answers[$site][1]) of $($answers[$site][0]) requests for files that no Windows site has with 2xx, so its status says little" }
        }
        if ($attack -eq 'IIS2Bleed (CVE-2026-145705)') { $next = 'Scanners send this too. The part of the attack that reads memory is not in the log' }
        if ($attack -eq 'access bypass (CVE-2026-105519)') { $next = 'Somebody tried to get past a sign-in. Which page was asked for is in the log at this time' }
        Add-Finding 'Attempt' 'Logs' "Requests that look like ${attack}: $($s.Requests)" $site $detail $s.First $next
    }
    if ($script:badLines) { Add-Coverage 'Partly' 'Logs' "$($script:badLines) suspicious lines had another number of fields than their header says, and were skipped" }
}

function Get-TempFolder {
    # Where ASP.NET keeps compiled pages: its own folders, and what a tempDirectory says.
    $all = @(Get-ChildItem "$NetFolder\Framework*\v*" -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'Temporary ASP.NET Files' })
    $configs = @(Get-ChildItem "$NetFolder\Framework*\v*\Config\web.config" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    if ($iis) { $configs += @($iis.SelectNodes('//site/application') | ForEach-Object { $f = Get-AppFolder $_; if ($f) { Join-Path $f 'web.config' } }) }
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
$compilers = 'csc.exe', 'vbc.exe', 'cvtres.exe', 'conhost.exe', 'werfault.exe', 'w3wp.exe', 'al.exe'
# Windows records these at its own start, even when it is not told to record started programs.
$startOfWindows = 'registry', 'smss.exe', 'autochk.exe', 'setupcl.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe', 'services.exe', 'lsass.exe', 'lsaiso.exe', 'fontdrvhost.exe', '-', ''
$explorers = 'whoami.exe', 'hostname.exe', 'ipconfig.exe', 'systeminfo.exe', 'tasklist.exe', 'netstat.exe', 'route.exe', 'nltest.exe', 'net.exe', 'net1.exe', 'certutil.exe', 'bitsadmin.exe',
    'mshta.exe', 'regsvr32.exe', 'schtasks.exe', 'wmic.exe', 'findstr.exe', 'reg.exe', 'aspnet_regiis.exe', 'quser.exe', 'arp.exe'
$shells = 'cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'rundll32.exe', 'msbuild.exe', 'curl.exe', 'bash.exe', 'appcmd.exe'
function Add-Program([string]$Path, [string]$Command, $TimeUtc, [string]$Source, [string]$Chain) {
    $name = ($Path -split '\\')[-1].ToLowerInvariant()
    if ($compilers -contains $name) { return }
    $isAttack = $attackMinutes.ContainsKey($TimeUtc.ToString('yyyyMMddHHmm'))
    $level = if ($explorers -contains $name -or ($isAttack -and $shells -contains $name)) { 'Executed' } else { 'Review' }
    $detail = if ($HideAddresses) { '' } elseif ($Command) { $Command } else { 'Windows did not record the command' }
    if ($isAttack) { $detail = "In a minute with attack requests. $detail" }
    $next = if ($level -eq 'Executed') { 'Web applications hardly ever start this program. Ask the developers whether theirs does, and otherwise treat the server as broken into' } else { 'Some applications start programs, for example to make PDF files. Ask the developers' }
    Add-Finding $level $Source "The web server started $name" "$Chain" $detail $TimeUtc $next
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
        if ($above -like 'w3wp.exe*') { Add-Program $path $(if ($p.Count -gt 8) { "$($p[8].Value)" }) $e.TimeCreated.ToUniversalTime() 'Started programs' $chain }
    }
    if ($script:isLogRead -and $others -eq 0) {
        foreach ($row in @($coverage | Where-Object { $_.Source -eq 'Started programs (event 4688)' })) { $coverage.Remove($row) }
        Add-Coverage 'Not read' 'Started programs (event 4688)' 'Windows does not record started programs here. That is the default, so nobody can say from this log what the web server started'
    }
    elseif ($unknown -gt $events.Count / 20) { Add-Coverage 'Partly' 'Started programs (event 4688)' "For $unknown programs it isn't known what started them. Windows Server 2012 R2 records only a number, and the log doesn't reach back far enough" }

    if (Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue) {
        foreach ($e in Get-Events 'Sysmon' @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1 }) {
            $text = $e.ToXml()
            if ($text -notmatch 'w3wp\.exe') { continue }
            $data = @{}
            foreach ($node in ([xml]$text).Event.EventData.Data) { $data[$node.Name] = $node.'#text' }
            if ("$($data.ParentImage)" -like '*\w3wp.exe') { Add-Program $data.Image $data.CommandLine $e.TimeCreated.ToUniversalTime() 'Sysmon' "w3wp.exe > $(("$($data.Image)" -split '\\')[-1])" }
        }
    }
    else { Add-Coverage 'Not read' 'Sysmon' 'Not installed' }

    $all = @(Get-CimInstance Win32_Process)
    $workers = @($all | Where-Object { $_.Name -eq 'w3wp.exe' } | ForEach-Object { $_.ProcessId })
    foreach ($process in $all | Where-Object { $workers -contains $_.ParentProcessId }) { Add-Program "$($process.ExecutablePath)\$($process.Name)" $process.CommandLine $process.CreationDate.ToUniversalTime() 'Running programs' "w3wp.exe > $($process.Name)" }
    Add-Coverage 'Read' 'Running programs' "$($workers.Count) worker processes of IIS are running. Attacks inside of them start no program and are not visible here"
    foreach ($file in Get-ChildItem "$env:windir\Temp\*" -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(o_[a-z0-9]{6}|nms\d{6}|kh_(of|ef).*)\.?(txt)?$' -and $_.CreationTimeUtc -ge $Since }) {
        Add-Finding 'Executed' 'Known files' 'A file with a name that these attacks use for the output of commands' $file.FullName "$($file.Length) bytes" $file.CreationTimeUtc 'Read it: it can show what was run'
    }
}
function Test-AspNetEvents {
    $events = @(Get-Events 'Errors of ASP.NET' @{ LogName = 'Application'; Id = 1309, 1310, 1316 } | Where-Object { $_.ProviderName -like 'ASP.NET*' })
    $hits = @(); $forged = 0
    foreach ($e in $events) {
        $text = ($e.Properties | ForEach-Object { "$($_.Value)" }) -join "`n"
        if ($e.Id -eq 1316) { if ($text -match 'viewstate') { $forged++ }; continue }
        $plain = ConvertFrom-Percent $text
        if ($targets.IsMatch($plain) -or $dotFolders.IsMatch($plain) -or $pageCode.IsMatch($plain)) { $hits += $e }
    }
    if ($hits.Count) {
        Add-Finding 'Attempt' 'Errors of ASP.NET' "Attack requests that reached ASP.NET: $($hits.Count)" 'Application log, events 1309 and 1310' "Last $(Format-Time $hits[-1].TimeCreated.ToUniversalTime()) UTC" $hits[0].TimeCreated.ToUniversalTime() 'They got past IIS. The code can have run before the error came, so an error is no all-clear'
    }
    if ($forged) { Add-Finding 'Review' 'Errors of ASP.NET' "Rejected ViewState: $forged" 'Application log, event 1316' '' $null 'Normal after a change of the machine keys and with several servers. Many from one moment on can be attempts with a stolen or guessed key' }
}

function Test-WebFiles {
    $folders = @(Get-SiteFolder)
    $pages = '.aspx', '.ashx', '.asmx', '.ascx', '.asp', '.cshtml', '.vbhtml', '.php', '.soap', '.svc'
    $runs = 'Process\.Start|ProcessStartInfo|WScript\.Shell|Assembly\.Load\s*\(|BinaryFormatter|LosFormatter|\beval\s*\('
    $reads = '\bRequest\s*[.\[(]|InputStream'
    foreach ($folder in $folders) {
        $errors = @(); $count = 0
        foreach ($file in Get-ChildItem -LiteralPath $folder -Recurse -Force -File -ErrorAction SilentlyContinue -ErrorVariable errors) {
            $isNew = $file.CreationTimeUtc -ge $Since -or $file.LastWriteTimeUtc -ge $Since
            $time = if ($file.CreationTimeUtc -gt $file.LastWriteTimeUtc) { $file.CreationTimeUtc } else { $file.LastWriteTimeUtc }
            if ($file.Extension -eq '.q7x' -or $file.Name -match '^(w[0-9a-f]{8}|_vti_[0-9a-f]{6}|vnrr0x)\.aspx$|^default_jsbg\.ashx$') {
                Add-Finding 'Persistent' 'Web files' 'A page with a name that is known from these attacks' $file.FullName "$($file.Length) bytes" $time 'Keep a copy, then find out when it was called: search the logs for its name'
            }
            elseif ($pages -contains $file.Extension) {
                $count++
                $isShell = $false
                if ($file.Length -lt 2MB) {
                    $text = [IO.File]::ReadAllText($file.FullName)
                    $isShell = $text -match $runs -and $text -match $reads
                }
                if ($isShell -and $isNew) { Add-Finding 'Persistent' 'Web files' 'A new page that takes text from a request and can run programs or load code' $file.FullName "$($file.Length) bytes" $time 'Looks like a web shell. Ask the developers whether it is theirs, and search the logs for its name' }
                elseif ($isShell) { Add-Finding 'Review' 'Web files' 'An old page that takes text from a request and can run programs or load code' $file.FullName "$($file.Length) bytes" $time 'Dates can be forged. Ask the developers whether it is theirs' }
                elseif ($isNew) { Add-Finding 'Review' 'Web files' 'A page that is new or changed' $file.FullName "$($file.Length) bytes" $time 'Compare with the last release of the application' }
            }
            elseif ($file.Name -eq 'web.config') {
                $count++
                try { $xml = Read-Config $file.FullName } catch { Add-Finding 'Review' 'Web files' 'A web.config that cannot be read' $file.FullName '' $time; continue }
                $odd = @($xml.SelectNodes("//*[local-name()='buildProviders']/*[local-name()='add']/@extension | //*[local-name()='handlers' or local-name()='httpHandlers']/*[local-name()='add'][contains(@type, 'PageHandlerFactory')]/@path") | ForEach-Object { $_.Value } | Where-Object { $_ -notmatch '\.(aspx|ashx|asmx|rdlc|rpt|svc|xoml|cshtml|vbhtml|edmx|xss|cs)$' })
                if ($odd) { Add-Finding 'Review' 'Web files' 'A web.config that makes unusual file types run as pages' $file.FullName ($odd -join ', ') $time 'Attackers hide pages behind own file types. Ask the developers' }
                elseif ($isNew) { Add-Finding 'Review' 'Web files' 'A web.config that is new or changed' $file.FullName '' $time 'Compare with the last release. Look at handlers, modules and machineKey' }
            }
            elseif ($isNew -and $file.Extension -match '^\.(exe|dll|ps1|bat|cmd|vbs|scr)$') {
                Add-Finding 'Review' 'Web files' 'A program or library that is new or changed' $file.FullName "$($file.Length) bytes" $time 'Compare with the last release of the application'
            }
        }
        if ($errors.Count) { Add-Coverage 'Partly' 'Web files' "$count pages and web.config files in $folder, $($errors.Count) folders or files could not be read" }
        else { Add-Coverage 'Read' 'Web files' "$count pages and web.config files in $folder" }
    }
}

$oddPlaces = '\\(Windows\\Temp|ProgramData|Users\\Public|PerfLogs|inetpub|Windows\\System32\\inetsrv\\Temp)\\|\\AppData\\Local\\Temp\\|EncodedCommand|-enc\b|FromBase64'
$knownTasks = '^(WinDefUpd(Boot)?|WinHost(Update|Boot)|WindowsTask|WinComponent\w{0,6}|WinUpdate\w{0,6}|WinWatchdog\w{0,6}|SysSh2|npp_\d+|MicrosoftEdgeUpdateTask[0-9a-f]{4})$'
function Test-Persistence {
    # Files known from published reports
    $known = "$env:ProgramData\WinHost", "$env:ProgramData\winsvc.exe", "$env:ProgramData\netsvc\netsvc.exe", "$env:ProgramData\DeviceHealth_*", "$env:SystemDrive\Users\Public\AGHelper_x64.exe"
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
        Add-Finding 'Review' 'Services' 'A new service was installed' "$($e.Properties[0].Value)" $(if (-not $HideAddresses) { "$($e.Properties[1].Value)" }) $e.TimeCreated.ToUniversalTime() 'Who installed it?'
    }
    foreach ($e in Get-Events 'Accounts (events 4720, 4732)' @{ LogName = 'Security'; Id = 4720, 4732 }) {
        $what = if ($e.Id -eq 4720) { 'An account was created' } else { 'Somebody was added to a local group' }
        $where = if ($e.Id -eq 4720) { "$($e.Properties[0].Value)" } else { "group $($e.Properties[2].Value)" }
        Add-Finding 'Review' 'Accounts' $what $where '' $e.TimeCreated.ToUniversalTime() 'Who did that?'
    }
    foreach ($account in Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True') {
        if ($account.Name -match '^(svc32|svc_iis[0-9a-f]{6})$') { Add-Finding 'Persistent' 'Accounts' 'An account with a name that is known from these attacks' $account.Name '' $null 'Disable it, and look for its sign-ins in the Security log' }
    }
    foreach ($log in @{ LogName = 'Security'; Id = 1102 }, @{ LogName = 'System'; Id = 104 }) {
        # No ProviderName in the filter: Windows would then ask for all logs of this provider, and fail without rights for one of them.
        $events = @(Get-Events "Cleared logs ($($log.LogName))" $log | Where-Object { $_.ProviderName -eq 'Microsoft-Windows-Eventlog' })
        foreach ($group in $events | Group-Object { if ($_.Id -eq 1102) { 'Security' } else { "$($_.Properties[2].Value)" } }) {
            Add-Finding 'Review' 'Event logs' "An event log was cleared: $($group.Count) times" $group.Name "First $(Format-Time $group.Group[0].TimeCreated.ToUniversalTime()) UTC" $group.Group[-1].TimeCreated.ToUniversalTime() 'Attackers do that to hide, but some tools do it as well. Who was it?'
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
        if ($image -notmatch $normal) { Add-Finding 'Review' 'IIS modules' 'A module of IIS from an unusual folder' $node.GetAttribute('name') $file $(if ($item) { $item.CreationTimeUtc }) 'It sees every request. Which product does it belong to?' }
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
                    if ($aboveFolder) { Add-Keys $found (Join-Path $aboveFolder 'web.config') $path.Substring($abovePath.Length).Trim('/') }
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
    None       = 'No trace found', 'That is no proof. Look at "What was read" below: what was never recorded, or is deleted already, can''t be found.'
}
function Write-Report([string]$Folder) {
    $order = @{}; for ($i = 0; $i -lt $levels.Count; $i++) { $order[$levels[$i]] = $i }
    $sorted = @($findings | Sort-Object { $order[$_.Level] }, Area, TimeUtc)
    $top = @($levels[0..3] | Where-Object { $l = $_; @($findings | Where-Object { $_.Level -eq $l }).Count })[0]
    $script:verdict = if ($top) { $top } else { 'None' }
    $title, $advice = $verdicts[$script:verdict]
    $computer = if ($HideAddresses) { 'a server' } elseif ($LogsOnly) { 'copied logs' } else { $env:COMPUTERNAME }
    $addresses = @(Get-Summary { param($r) "$($r.Address)" } | Sort-Object Requests -Descending | ForEach-Object {
        [pscustomobject]@{ Address = $_.Key; Requests = $_.Requests; Sites = $_.Sites.Count; FirstUtc = $_.First; LastUtc = $_.Last; Answered2xx = $_.'2xx'; Attacks = (@($_.Attacks.Keys | Sort-Object) -join ', ') }
    })
    $days = @(Get-Summary { param($r) $r.TimeUtc.Substring(0, 10) } | Sort-Object Key | ForEach-Object { [pscustomobject]@{ Day = $_.Key; Requests = $_.Requests; Addresses = $_.Addresses.Count; '2xx' = $_.'2xx'; '4xx' = $_.'4xx'; '5xx' = $_.'5xx' } })

    foreach ($table in @{ Name = 'findings'; Rows = $sorted }, @{ Name = 'requests'; Rows = $requests }, @{ Name = 'addresses'; Rows = $addresses }, @{ Name = 'what-was-read'; Rows = $coverage }, @{ Name = 'versions'; Rows = $versions }, @{ Name = 'machine-keys'; Rows = $keys }) {
        if (@($table.Rows).Count) { Write-Csv (Join-Path $Folder "$($table.Name).csv") $table.Rows }
    }

    $html = New-Object Text.StringBuilder
    [void]$html.Append(@"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>NemesIIS hunt: $(ConvertTo-Cell $computer)</title>
<style>
body{font:16px/1.5 "Segoe UI",sans-serif;color:#1b1b1b;background:#fafafa;margin:2rem auto;max-width:75rem;padding:0 1.5rem}
h1{font-size:1.8rem;margin-bottom:.2rem}h2{font-size:1.3rem;margin-top:2.5rem}.quiet{color:#616161}
.verdict{border:1px solid #d5d5d5;border-left:8px solid #616161;background:#fff;padding:1rem 1.25rem;margin:1.5rem 0}.verdict strong{font-size:1.25rem}
.Persistent,.Executed,.Compiled{border-left-color:#c42b1c}.Attempt{border-left-color:#b86e00}
.wide{overflow-x:auto}table{border-collapse:collapse;background:#fff;width:100%;font-size:.875rem}th,td{border:1px solid #e1e1e1;padding:.4rem .6rem;text-align:left;vertical-align:top;overflow-wrap:anywhere;min-width:5rem}th{background:#f0f0f0}
@media print{body{margin:0;max-width:none}}
</style></head><body>
<h1>NemesIIS hunt: $(ConvertTo-Cell $computer)</h1>
<p class="quiet">Script version $version, run $(Format-Time $started) UTC. Looked at everything since $sinceText UTC. All times are UTC.</p>
<div class="verdict $($script:verdict)"><strong>$(ConvertTo-Cell $title)</strong><p>$(ConvertTo-Cell $advice)</p></div>
"@)
    if ($coverage | Where-Object { $_.State -ne 'Read' }) { [void]$html.Append('<p><b>Not everything could be read.</b> The table "What was read" says what is missing.</p>') }
    if ($versions.Count) { [void]$html.Append('<h2>Updates</h2>' + (ConvertTo-Table $versions 'State', 'Component', 'Version', 'Note')) }
    $titles = @{ TimeUtc = 'Time (UTC)'; Next = 'What to do'; FirstUtc = 'First (UTC)'; LastUtc = 'Last (UTC)'; Answered2xx = 'Answered 2xx'; FileChangedUtc = 'File changed (UTC)' }
    foreach ($level in $levels) {
        $rows = @($sorted | Where-Object { $_.Level -eq $level })
        $text = @{ Persistent = 'Looks like a way back in'; Executed = 'Programs that were started, or their output'; Compiled = 'Pages with attack code that ASP.NET compiled'; Attempt = 'Requests in the logs. Their status doesn''t tell whether they worked'; Review = 'New or unusual, often harmless. Somebody who knows this server has to look' }[$level]
        [void]$html.Append("<h2>${level}: $($rows.Count)</h2><p class=""quiet"">$(ConvertTo-Cell $text)</p>")
        if ($rows.Count -gt 300) { [void]$html.Append("<p>The first 300 are shown, all are in findings.csv.</p>"); $rows = $rows[0..299] }
        if ($rows.Count) { [void]$html.Append((ConvertTo-Table $rows 'TimeUtc', 'Area', 'What', 'Where', 'Detail', 'Next' $titles)) }
    }
    [void]$html.Append('<h2>Attack requests by day</h2>' + (ConvertTo-Table $days 'Day', 'Requests', 'Addresses', '2xx', '4xx', '5xx'))
    [void]$html.Append('<h2>Addresses</h2><p class="quiet">The 50 with the most requests, all are in addresses.csv. Behind a proxy or load balancer, this is the address of the proxy.</p>' + (ConvertTo-Table @($addresses | Select-Object -First 50) 'Address', 'Requests', 'Sites', 'FirstUtc', 'LastUtc', 'Answered2xx', 'Attacks' $titles))
    if ($keys.Count) { [void]$html.Append('<h2>Machine keys</h2><p class="quiet">If attack code ran, all of them count as stolen, and a patch doesn''t change them.</p>' + (ConvertTo-Table $keys 'Application', 'Keys', 'From', 'FileChangedUtc' $titles)) }
    [void]$html.Append('<h2>What was read</h2><p class="quiet">Only what is listed as "Read" can say that nothing was there.</p>' + (ConvertTo-Table @($coverage | Sort-Object @{ e = { @{ 'Not read' = 0; 'Partly' = 1; 'Read' = 2 }[$_.State] } }, Source) 'State', 'Source', 'Text'))
    [void]$html.Append('<p class="quiet">This report holds addresses, file names and commands of a server. Treat it as confidential. Guide: https://logbouncer.com/nemesiis-threat-hunting/</p></body></html>')
    [IO.File]::WriteAllText((Join-Path $Folder 'report.html'), $html.ToString(), (New-Object Text.UTF8Encoding $false))
}
#endregion

if ($LogsOnly -and -not $LogPath -and -not $HttpErrPath) { throw 'LogsOnly needs LogPath or HttpErrPath.' }
if (-not $LogsOnly -and [Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { throw 'Start the 64-bit PowerShell. The 32-bit one sees other files.' }
$script:badLines = 0
$script:isLogRead = $false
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
    foreach ($folder in $iis.SelectNodes('//site//virtualDirectory/@physicalPath') | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Value).TrimEnd('\') }) {
        if ("$target\".StartsWith("$folder\", [StringComparison]::OrdinalIgnoreCase)) { throw "OutputFolder is inside of the web site folder $folder. Others could download the report there. Choose another one." }
    }
}
$result = Join-Path $target "NemesiisHunt-$(if ($LogsOnly -or $HideAddresses) { 'report' } else { $env:COMPUTERNAME })-$($started.ToString('yyyyMMdd-HHmmss'))"
[void](New-Item -ItemType Directory -Path $result)

Invoke-Check 'Logs' { Test-Logs }
if (-not $LogsOnly) {
    Invoke-Check 'Versions' { Test-Patch }
    Invoke-Check 'Compiled pages' { Test-Compiled }
    Invoke-Check 'Started programs' { Test-Programs }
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
}
Write-Report $result

Write-Host ''
Write-Host "Verdict: $(if ($verdict -eq 'None') { '' } else { "$verdict. " })$($verdicts[$verdict][0])."
Write-Host "Numbers only, safe to pass on:"
foreach ($level in $levels) {
    $rows = @($findings | Where-Object { $_.Level -eq $level })
    Write-Host "  $($level.PadRight(11)) $($rows.Count)$(if ($rows.Count) { ' (' + (($rows | Group-Object Area | Sort-Object Count -Descending | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', ') + ')' })"
}
foreach ($s in Get-Summary { param($r) $r.Attack }) { Write-Host "  Requests    $($s.Key): $($s.Requests), of these 2xx: $($s.'2xx'), 5xx: $($s.'5xx')" }
Write-Host "  Read        $(@($coverage | Where-Object { $_.State -eq 'Read' }).Count), partly $(@($coverage | Where-Object { $_.State -eq 'Partly' }).Count), not read $(@($coverage | Where-Object { $_.State -eq 'Not read' }).Count)"
# Names of sites and folders stay out of here
foreach ($state in 'Partly', 'Not read') {
    $names = @($coverage | Where-Object { $_.State -eq $state } | ForEach-Object { $(if ($_.Source -like 'Log of *' -and $_.Source -notlike '*HTTP.sys*') { 'log of a site' } else { $_.Source }) + $(if ($_.Text -like 'Stopped with an error*') { ' STOPPED WITH AN ERROR' }) })
    if ($names) { Write-Host "  $($state.PadRight(11)) $(($names | Group-Object | ForEach-Object { "$($_.Name)$(if ($_.Count -gt 1) { " x$($_.Count)" })" }) -join ', ')" }
}
if ($versions.Count) { Write-Host "  Updates     $(($versions | ForEach-Object { "$(if ($_.Component -like '*.dll') { 'System.Web' } else { ($_.Component -split ',')[0] }) $(if ($_.Component -ne 'Restart') { "$($_.Version) " })$($_.State)" } | Select-Object -Unique) -join ', ')" }
Write-Host "  Took        $([math]::Round(([datetime]::UtcNow - $started).TotalSeconds)) seconds, $([math]::Round((Get-Process -Id $PID).PeakWorkingSet64 / 1MB)) MB"
Write-Host "Report: $(Join-Path $result 'report.html')"
