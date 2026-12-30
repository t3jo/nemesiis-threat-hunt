<#
.SYNOPSIS
  Tests Invoke-NemesiisHunt.ps1 against a made-up server in a temporary folder. Needs no IIS and no administrator.
.DESCRIPTION
  The requests in here are broken on purpose and attack nothing. All addresses are documentation addresses.
  Event logs, processes and services are replaced by made-up ones, so nothing of this computer's logs is read.
#>
param([switch]$Keep, [int]$BigLogLines = 200000)
$ErrorActionPreference = 'Stop'
$script = Join-Path (Split-Path $PSScriptRoot) 'Invoke-NemesiisHunt.ps1'
$root = Join-Path ([IO.Path]::GetTempPath()) "hunt-test-$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
$failed = 0; $passed = 0
function Test-That([string]$Name, [bool]$Ok, $Seen = '') { if ($Ok) { $script:passed++ } else { $script:failed++; Write-Host "FAILED  $Name  $Seen" -ForegroundColor Red } }
function New-File([string]$Path, [string]$Text, $Time) {
    $full = Join-Path $root $Path
    [void](New-Item -ItemType Directory -Force (Split-Path $full))
    [IO.File]::WriteAllText($full, $Text, (New-Object Text.UTF8Encoding $false))
    if ($Time) { [IO.File]::SetCreationTimeUtc($full, $Time); [IO.File]::SetLastWriteTimeUtc($full, $Time) }
}
$old = [datetime]'2025-03-01'; $new = [datetime]'2026-12-10 04:00'
$q = [string][char]0x201C; $ls = [string][char]0x2028; $dots = '/.../.../.../'
$key = 'ABCDEF0123456789' * 8

try {
    # Logs. The last column of a line says what the script has to make of it.
    $head = "#Software: Microsoft Internet Information Services 10.0`r`n#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken`r`n"
    function New-Line([string]$Time, [string]$Path, [int]$Status = 404, [string]$Query = '-', [string]$Ip = '203.0.113.9', [string]$Agent = 'Mozilla/5.0', [string]$Method = 'GET', [int]$Took = 15) { "$Time 10.0.0.1 $Method $Path $Query 443 $Ip $Agent $Status 0 0 $Took`r`n" }
    $log = $head
    $log += New-Line '2026-11-20 01:00:00' "/a${dots}WinSxS/x"                              # too old
    $log += New-Line '2026-12-10 04:00:00' "/a${dots}WinSxS/x"
    $log += New-Line '2026-12-10 04:01:00' "/a${dots}y/WScript.broken" 200 -Took 95000
    $log += New-Line '2026-12-10 04:02:00' "/b${q}x${ls}y.aspx" 500 -Ip '203.0.113.10'
    $log += New-Line '2026-12-10 04:03:00' '/c%E2%80%9Cx%E2%80%A8y.aspx' 500 -Ip '203.0.113.10'
    $log += New-Line '2026-12-10 04:04:00' '/x' 404 '-' '203.0.113.11' 'nemesiis-check/1.0' '=1+1'
    $log += New-Line '2026-12-10 04:05:00' "/(X(a))/b${q}.aspx" 404 '-' '2001:db8::5'         # possible
    $log += New-Line '2026-12-10 04:06:00' '/(S(abc))/admin/..' 302 '-' '198.51.100.4'         # access bypass
    $log += New-Line '2026-12-10 04:07:00' '/WEB~1.CON' 404 '-' '198.51.100.5'                 # IIS2Bleed
    $log += New-Line '2026-12-10 04:08:00' '/.git/config' 200
    $log += New-Line '2026-12-10 04:08:01' '/wp-login.php' 200
    # Normal requests that must be left alone
    foreach ($path in '/', '/default.aspx', '/service.asmx/GetPrices', '/(S(lit3py55t21z5v55vlm25s55))/page.aspx', '/files/wait...what.pdf', "/caf$([char]0xE9)/${q}menu$([char]0x201D).html", '/progra~1.txt', '/a/../b.css', ('/long/' + 'a' * 300), '/shared/sub/new', '/x%2Dy') { $log += New-Line '2026-12-10 05:00:00' $path 200 -Ip '198.51.100.77' }
    $log += "2026-12-10 05:01:00 broken WinSxS line`r`n"
    $log += "#Fields: date time c-ip cs-method cs-uri-stem sc-status`r`n2026-12-10 06:00:00 203.0.113.12 GET /z${dots}w 404`r`n"
    New-File 'logs\W3SVC1\u_ex261210.log' $log
    New-File 'logs\W3SVC2\u_ex261210.log' ($head + (New-Line '2026-12-10 05:00:00' '/default.aspx' 200))
    New-File 'Windows\System32\LogFiles\HTTPERR\httperr1.log' "#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename`r`n2026-12-10 07:00:00 203.0.113.13 5000 10.0.0.1 443 HTTP/1.1 GET /q${dots}WinSxS/r?x=1 400 - URL -`r`n2026-12-10 07:00:01 203.0.113.14 5000 10.0.0.1 443 HTTP/1.1 GET /ok 503 1 AppOffline Pool`r`n"

    # Configuration, sites, compiled pages
    New-File 'applicationHost.config' "<configuration><system.applicationHost><applicationPools><add name=""P"" managedRuntimeVersion=""v4.0"" /></applicationPools><sites><siteDefaults><logFile directory=""$root\logs"" /></siteDefaults>
      <site name=""Shop"" id=""1""><application path=""/"" applicationPool=""P""><virtualDirectory path=""/"" physicalPath=""$root\www\shop"" /></application><application path=""/api"" applicationPool=""P""><virtualDirectory path=""/"" physicalPath=""$root\www\shop\api"" /></application></site>
      <site name=""Info"" id=""2""><application path=""/"" applicationPool=""P""><virtualDirectory path=""/"" physicalPath=""$root\www\info"" /></application></site>
      <site name=""Quiet"" id=""3""><application path=""/"" applicationPool=""P""><virtualDirectory path=""/"" physicalPath=""\\files\share"" /></application></site></sites></system.applicationHost>
      <system.webServer><globalModules><add name=""Good"" image=""%windir%\System32\inetsrv\static.dll"" /><add name=""Odd"" image=""C:\ProgramData\odd.dll"" /></globalModules></system.webServer></configuration>" $old
    New-File 'www\shop\web.config' "<configuration><system.web><machineKey validationKey=""$key"" decryptionKey=""$key"" /></system.web></configuration>" $old
    New-File 'www\shop\default.aspx' '<%@ Page %>Hello' $old
    New-File 'www\shop\old-tool.aspx' 'text: Request.Form and Process.Start, no code' $old
    New-File 'www\shop\new.aspx' '<%@ Page %>New' $new
    New-File 'www\shop\up\help.ashx' 'text: Request.Form and Process.Start, no code' $new
    New-File 'www\shop\w0123abcd.aspx' 'text' $new
    New-File 'www\shop\api\web.config' '<configuration><system.webServer><aspNetCore processPath="dotnet" /></system.webServer></configuration>' $old
    New-File 'www\info\web.config' '<configuration><system.web><compilation><buildProviders><add extension=".q8x" type="x" /></buildProviders></compilation></system.web></configuration>' $old
    $temp = 'net\Framework64\v4.0.30319\Temporary ASP.NET Files\root\1\2'
    New-File "$temp\default.aspx.1.compiled" '<preserve virtualPath="/default.aspx" assembly="App_Web_a"><filedeps /></preserve>' $old
    New-File "$temp\menu.aspx.2.compiled" "<preserve virtualPath=""/caf$([char]0xE9)/menu.aspx"" assembly=""App_Web_b"" />" $old
    New-File "$temp\default.aspx.3.compiled" "<preserve virtualPath=""/x&#x201C;y&#x2028;Shared Sub New broken/.../.../.../WinSxS/default.aspx"" assembly=""App_Web_c"" />" $new
    New-File "$temp\App_Web_c.dll" "MZ xx_shared_sub_new_xx" $new
    New-File "$temp\App_Web_a.dll" "MZ default_aspx" $old

    # Things that stay behind
    New-File 'Windows\System32\Tasks\Backup' '<Task><Actions><Exec><Command>C:\Tools\backup.exe</Command></Exec></Actions></Task>' $old
    New-File 'Windows\System32\Tasks\WinDefUpd' '<Task><Actions><Exec><Command>C:\x.exe</Command></Exec></Actions></Task>' $new
    New-File 'Windows\System32\Tasks\MicrosoftEdgeUpdateTaskMachineCore' '<Task><Actions><Exec><Command>C:\Program Files\Edge\u.exe</Command></Exec></Actions></Task>' $old
    New-File 'Windows\System32\Tasks\Odd' '<Task><Actions><Exec><Command>C:\ProgramData\a.exe</Command></Exec></Actions></Task>' $old
    New-File 'Windows\Temp\o_ab12cd.txt' 'made up' $new
    New-File 'ProgramData\WinHost\note.txt' 'made up' $new
    New-File 'ProgramData\tool.exe' 'made up' $new

    # A log that is larger than the block in which the script reads, with hits at places that can fall on the border
    if ($BigLogLines) {
        $file = Join-Path $root 'big\u_ex261211.log'; [void](New-Item -ItemType Directory (Split-Path $file))
        $w = New-Object IO.StreamWriter $file; $w.Write($head); $bigHits = 0
        $plain = (New-Line '2026-12-11 01:00:00' '/shop/products/list.aspx' 200 -Query 'page=1&sort=name' -Agent 'Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36')
        for ($i = 0; $i -lt $BigLogLines; $i++) { if ($i % 997 -eq 0) { $w.Write((New-Line '2026-12-11 01:00:00' "/a${dots}WinSxS/$i")); $bigHits++ } else { $w.Write($plain) } }
        $w.Dispose()
    }

    # The rest of the server is made up by functions, which PowerShell prefers to the real commands.
    $child = @'
param($root, $script, $extra)
$isQuiet = $extra.ContainsKey('Quiet'); $extra.Remove('Quiet')
$env:windir = "$root\Windows"; $env:ProgramData = "$root\ProgramData"; $env:SystemDrive = $root
function New-Event($log, $id, $time, $values, $provider = 'x') { $e = [pscustomobject]@{ Log = $log; Id = $id; TimeCreated = ([datetime]::SpecifyKind([datetime]$time, 'Utc')).ToLocalTime(); ProviderName = $provider; Properties = @($values | ForEach-Object { [pscustomobject]@{ Value = $_ } }) }; $e }
$w3wp = 'C:\Windows\System32\inetsrv\w3wp.exe'
$global:fakeEvents = @(
    New-Event 'Security' 1 '2026-11-01' @('first')
    New-Event 'Application' 1 '2026-12-15' @('first')
    New-Event 'System' 1 '2026-11-01' @('first')
    New-Event 'Security' 4688 '2026-12-10 03:59:50' @('', 'POOL', '', '', '0x10', 'C:\Windows\System32\cmd.exe', '', '0x5', '<b>made up</b>', '', '', '', '', $w3wp)
    New-Event 'Security' 4688 '2026-12-10 03:59:51' @('', 'POOL', '', '', '0x11', 'C:\Windows\System32\whoami.exe', '', '0x10', 'whoami', '', '', '', '', 'C:\Windows\System32\cmd.exe')
    New-Event 'Security' 4688 '2026-12-12 10:00:00' @('', 'POOL', '', '', '0x12', 'C:\Windows\System32\cmd.exe', '', '0x5', '=made up', '', '', '', '', $w3wp)
    New-Event 'Security' 4688 '2026-12-12 10:00:00' @('', 'POOL', '', '', '0x13', 'C:\Net\vbc.exe', '', '0x5', 'x', '', '', '', '', $w3wp)
    New-Event 'Security' 4688 '2026-12-12 10:00:00' @('', 'ADMIN', '', '', '0x14', 'C:\Windows\System32\whoami.exe', '', '0x99', 'whoami', '', '', '', '', 'C:\Windows\explorer.exe')
    New-Event 'Security' 4720 '2026-12-12 11:00:00' @('newuser')
    New-Event 'Application' 1309 '2026-12-16' @('3005', '/x/.../.../.../WinSxS/broken') 'ASP.NET 4.0.30319.0'
    New-Event 'Application' 1309 '2026-12-16' @('3005', '/normal.aspx') 'ASP.NET 4.0.30319.0'
    New-Event 'Application' 1316 '2026-12-17' @('4009', 'Viewstate was invalid') 'ASP.NET 4.0.30319.0'
    New-Event 'System' 7045 '2026-12-12' @('zc12', 'C:\x.exe') 'Service Control Manager'
    New-Event 'System' 104 '2026-12-12' @('u', 'd', 'Application') 'Microsoft-Windows-Eventlog'
    New-Event 'System' 104 '2026-12-14' @('u', 'd', 'Application') 'Microsoft-Windows-Eventlog'
    New-Event 'System' 104 '2026-12-13' @('x') 'Another program'
)
if ($isQuiet) {
    # Auditing is off: only what Windows records at its own start
    $global:fakeEvents = @($global:fakeEvents | Where-Object { $_.Id -ne 4688 }) + @(New-Event 'Security' 4688 '2026-12-20' @('', '-', '', '', '0x1', 'C:\Windows\System32\smss.exe', '', '0x4', '', '', '', '', '', ''))
}
function global:Get-WinEvent { [CmdletBinding()] param($LogName, $FilterHashtable, [switch]$Oldest, $MaxEvents, $ListLog)
    if ($ListLog) { return }
    if ($LogName) { return $global:fakeEvents | Where-Object { $_.Log -eq $LogName } | Select-Object -First 1 }
    $r = @($global:fakeEvents | Where-Object { $_.Log -eq $FilterHashtable.LogName -and $FilterHashtable.Id -contains $_.Id -and (-not $FilterHashtable.ProviderName -or $_.ProviderName -eq $FilterHashtable.ProviderName) -and $_.TimeCreated -ge $FilterHashtable.StartTime })
    if ($r.Count) { $r } else { Write-Error 'none' -ErrorId 'NoMatchingEventsFound' }
}
function global:Get-CimInstance { [CmdletBinding()] param($ClassName, $Namespace, $Filter)
    switch ($ClassName) {
        'Win32_OperatingSystem' { [pscustomobject]@{ LastBootUpTime = [datetime]'2026-12-20' } }
        'Win32_Process' { [pscustomobject]@{ Name = 'w3wp.exe'; ProcessId = 5; ParentProcessId = 1; ExecutablePath = $w3wp; CommandLine = ''; CreationDate = [datetime]'2026-12-20' } }
        'Win32_Service' { [pscustomobject]@{ Name = 'zc123'; PathName = 'C:\x.exe' }; [pscustomobject]@{ Name = 'Spooler'; PathName = 'C:\Windows\System32\spoolsv.exe' } }
        'Win32_UserAccount' { [pscustomobject]@{ Name = 'svc_iis0a1b2c' }; [pscustomobject]@{ Name = 'Administrator' } }
    }
}
& $script @extra
'@
    New-File 'child.ps1' $child
    function Start-Hunt([string]$Name, [hashtable]$Extra) {
        $out = Join-Path $root "out-$Name"; [void](New-Item -ItemType Directory $out)
        $Extra.OutputFolder = $out
        $code = "`$extra = @{}; " + (($Extra.GetEnumerator() | ForEach-Object { "`$extra['$($_.Key)'] = $(if ($_.Value -is [bool]) { "`$$($_.Value)" } else { "'$($_.Value)'" })" }) -join '; ') + "; & '$root\child.ps1' '$root' '$script' `$extra"
        $console = & "$PSHOME\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command $code 2>&1 | Out-String
        $folder = Get-ChildItem $out -Directory | Select-Object -First 1
        $r = @{ Console = $console; Folder = $folder; Html = ''; All = '' }
        if ($folder) {
            foreach ($csv in Get-ChildItem $folder.FullName -Filter *.csv) { $r[$csv.BaseName] = @(Import-Csv $csv.FullName -Encoding UTF8) }
            $r.All = (Get-ChildItem $folder.FullName -File | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }) -join "`n"
            if (Test-Path "$($folder.FullName)\report.html") { $r.Html = [IO.File]::ReadAllText("$($folder.FullName)\report.html") }
        }
        $r
    }

    Write-Host 'The whole server'
    $r = Start-Hunt 'full' @{ IisConfig = "$root\applicationHost.config"; NetFolder = "$root\net" }
    if (-not $r.Html) { throw "No report. $($r.Console)" }
    function Get-Hit($Level, $Text) { , @($r.findings | Where-Object { $_.Level -eq $Level -and "$($_.What) $($_.Where)" -match $Text }) }
    $n = @($r.requests | Where-Object { $_.Site -eq 'Shop' } | Group-Object Attack -AsHashTable -AsString)
    Test-That 'NemesIIS requests' ($n[0]['NemesIIS'].Count -eq 6) $n[0]['NemesIIS'].Count
    Test-That 'possible NemesIIS' ($n[0]['possible NemesIIS'].Count -eq 1)
    Test-That 'access bypass' ($n[0]['access bypass (CVE-2026-105519)'].Count -eq 1)
    Test-That 'IIS2Bleed' ($n[0]['IIS2Bleed (CVE-2026-145705)'].Count -eq 1)
    Test-That 'normal requests are left alone' (@($r.requests | Where-Object { $_.Address -eq '198.51.100.77' -or $_.Site -eq 'Info' }).Count -eq 0) (@($r.requests | Where-Object { $_.Address -eq '198.51.100.77' }).Count)
    Test-That 'HTTPERR' (@($r.requests | Where-Object { $_.Site -like 'HTTP.sys*' }).Count -eq 1)
    Test-That 'changed columns in the middle of a file' (@($r.requests | Where-Object { $_.Address -eq '203.0.113.12' }).Count -eq 1)
    Test-That 'broken line is named' (@($r.'what-was-read' | Where-Object { $_.Text -like '*1 suspicious lines*' }).Count -eq 1)
    Test-That 'a site that answers everything with 200' (@($r.findings | Where-Object { $_.Next -like '*answered 2 of 2 requests*' }).Count -eq 1)
    Test-That 'no attack text in the report' ($r.All -notmatch 'WScript\.broken|\.\.\./WinSxS')
    Test-That 'formula in a CSV is harmless' (@($r.requests | Where-Object { $_.Method -eq "'=1+1" }).Count -eq 1)
    Test-That 'HTML in a command is harmless' ($r.Html -notmatch '<b>made up' -and $r.Html -match '&lt;b&gt;made up')
    Test-That 'compiled attack page' ((Get-Hit 'Compiled' 'default\.aspx\.3').Count -eq 1)
    Test-That 'compiled attack library' ((Get-Hit 'Compiled' 'App_Web_c').Count -eq 1)
    Test-That 'normal compiled pages' (@($r.findings | Where-Object { $_.Where -match '\.aspx\.[12]\.compiled|App_Web_a' }).Count -eq 0)
    Test-That 'program in a minute with an attack' ((Get-Hit 'Executed' 'started cmd').Count -eq 1)
    Test-That 'program started by that program' ((Get-Hit 'Executed' 'started whoami').Count -eq 1)
    Test-That 'program at another time' ((Get-Hit 'Review' 'started cmd').Count -eq 1)
    Test-That 'compiler and programs of others' (@($r.findings | Where-Object { $_.What -match 'vbc|explorer' }).Count -eq 0)
    Test-That 'output of commands' ((Get-Hit 'Executed' 'o_ab12cd').Count -eq 1)
    Test-That 'error of ASP.NET' ((Get-Hit 'Attempt' 'reached ASP.NET: 1').Count -eq 1)
    Test-That 'rejected ViewState' ((Get-Hit 'Review' 'ViewState: 1').Count -eq 1)
    Test-That 'web shell, new' ((Get-Hit 'Persistent' 'help\.ashx').Count -eq 1)
    Test-That 'web shell, old date' ((Get-Hit 'Review' 'old-tool').Count -eq 1)
    Test-That 'known page name' ((Get-Hit 'Persistent' 'w0123abcd').Count -eq 1)
    Test-That 'new page, normal page' ((Get-Hit 'Review' 'new\.aspx').Count -eq 1 -and @($r.findings | Where-Object { $_.Where -match 'shop\\default\.aspx' }).Count -eq 0)
    Test-That 'unusual file type' ((Get-Hit 'Review' 'unusual file types').Count -eq 1)
    Test-That 'known task' ((Get-Hit 'Persistent' '\\WinDefUpd').Count -eq 1)
    Test-That 'odd task' ((Get-Hit 'Review' '\\Odd').Count -eq 1)
    Test-That 'normal tasks' (@($r.findings | Where-Object { $_.Where -match 'Backup|EdgeUpdateTaskMachine' }).Count -eq 0)
    Test-That 'known service and account' ((Get-Hit 'Persistent' 'zc123').Count -eq 1 -and (Get-Hit 'Persistent' 'svc_iis0a1b2c').Count -eq 1)
    Test-That 'known folder' ((Get-Hit 'Persistent' 'WinHost').Count -ge 1)
    Test-That 'module of IIS' ((Get-Hit 'Review' 'Odd').Count -ge 1 -and @($r.findings | Where-Object { $_.Where -eq 'Good' }).Count -eq 0)
    Test-That 'machine keys: where from' (($r.'machine-keys' | Where-Object { $_.Application -eq 'Shop/' }).Keys -eq 'fixed, in a file' -and ($r.'machine-keys' | Where-Object { $_.Application -eq 'Info/' }).Keys -like 'automatic*' -and ($r.'machine-keys' | Where-Object { $_.Application -eq 'Shop/api' }).Keys -like 'none needed*')
    Test-That 'a machine key is never shown' (-not ($r.All + $r.Console).Contains($key.Substring(0, 32)))
    Test-That 'folder on another computer is named' (@($r.'what-was-read' | Where-Object { $_.Text -like '*another computer*' }).Count -ge 1)
    Test-That 'missing log is named' (@($r.'what-was-read' | Where-Object { $_.State -eq 'Not read' -and $_.Source -eq 'Log of Quiet' }).Count -eq 1)
    Test-That 'short event log is named' (@($r.'what-was-read' | Where-Object { $_.State -eq 'Partly' -and $_.Source -eq 'Errors of ASP.NET' }).Count -eq 1)
    Test-That 'cleared log' ((Get-Hit 'Review' 'log was cleared: 2 times').Count -eq 1)
    Test-That 'verdict' ($r.Console -match 'Verdict: Persistent')
    Test-That 'console names what was not read, without names of sites' ($r.Console -match 'Not read .*log of a site.*Sysmon' -and $r.Console -notmatch 'Quiet|Shop' -and $r.Console -match 'Updates .*Restart OK')
    Test-That 'console shows no address and no path of a finding' ($r.Console -notmatch '203\.0\.113|198\.51\.100|help\.ashx')
    $stopped = @($r.'what-was-read' | Where-Object { $_.Text -like 'Stopped with an error*' })
    Test-That 'no check stopped' ($stopped.Count -eq 0) (($stopped | ForEach-Object { "$($_.Source): $($_.Text)" }) -join ' | ')

    Write-Host 'For passing on'
    $h = Start-Hunt 'hidden' @{ IisConfig = "$root\applicationHost.config"; NetFolder = "$root\net"; HideAddresses = $true }
    Test-That 'no addresses, computer name or commands' ($h.All -notmatch '203\.0\.113\.\d|198\.51\.100\.\d|2001:db8' -and $h.All -notmatch 'made up' -and -not $h.Html.Contains("hunt: $env:COMPUTERNAME"))
    Test-That 'numbered addresses' (@($h.requests | Where-Object { $_.Address -match '^address \d+$' }).Count -eq @($h.requests).Count)

    Write-Host 'Without auditing of started programs'
    $u = Start-Hunt 'quiet' @{ IisConfig = "$root\applicationHost.config"; NetFolder = "$root\net"; Quiet = $true }
    $rows = @($u.'what-was-read' | Where-Object { $_.Source -eq 'Started programs (event 4688)' })
    Test-That 'missing auditing is named, once' ($rows.Count -eq 1 -and $rows[0].State -eq 'Not read' -and $rows[0].Text -like '*does not record*') $rows.Count
    Test-That 'with auditing it is not' (@($r.'what-was-read' | Where-Object { $_.Text -like '*does not record*' }).Count -eq 0)

    Write-Host 'Copied logs only'
    $c = Start-Hunt 'copied' @{ LogPath = "$root\logs"; LogsOnly = $true }
    Test-That 'the same requests' (@($c.requests).Count -eq @($r.requests | Where-Object { $_.Site -notlike 'HTTP.sys*' }).Count)
    Test-That 'nothing else was read' (@($c.findings | Where-Object { $_.Area -ne 'Logs' }).Count -eq 0 -and $c.Console -match 'Verdict: Attempt')
    $e = Start-Hunt 'nothing' @{ LogPath = "$root\logs\W3SVC2"; LogsOnly = $true }
    Test-That 'nothing found is not called clean' ($e.Console -match 'No trace found' -and $e.Html -match 'That is no proof' -and $e.All -notmatch '\bclean\b')

    Write-Host 'A log folder without permission'
    $closed = Join-Path $root 'logs\W3SVC2'; $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    & icacls.exe $closed /inheritance:r /deny "${me}:(OI)(CI)(RX)" | Out-Null
    try { $d = Start-Hunt 'closed' @{ IisConfig = "$root\applicationHost.config"; NetFolder = "$root\net" } } finally { & icacls.exe $closed /reset /T | Out-Null; & icacls.exe $closed /reset | Out-Null }
    Test-That 'the other logs are still read' (@($d.requests).Count -eq @($r.requests).Count) "$(@($d.requests).Count) of $(@($r.requests).Count)"
    Test-That 'the closed one is named' (@($d.'what-was-read' | Where-Object { $_.Source -eq 'Log of Info' -and $_.State -eq 'Not read' }).Count -eq 1)

    Write-Host 'Mistakes'
    $code = "& '$script' -OutputFolder '$root\www\shop' -IisConfig '$root\applicationHost.config'"
    $ErrorActionPreference = 'Continue'
    $text = & "$PSHOME\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command $code 2>&1 | Out-String
    $ErrorActionPreference = 'Stop'
    Test-That 'no report inside of a web site' ($text -match 'inside of the web site' -and @(Get-ChildItem "$root\www\shop" -Directory -Filter 'NemesiisHunt*').Count -eq 0)

    if ($BigLogLines) {
        Write-Host 'A big log'
        $b = Start-Hunt 'big' @{ LogPath = "$root\big"; LogsOnly = $true }
        Test-That 'every request at a block border' (@($b.requests).Count -eq $bigHits -and @($b.requests | Where-Object { $_.Status -ne '404' }).Count -eq 0) "$(@($b.requests).Count) of $bigHits"
        "  $([math]::Round((Get-Item $file).Length / 1MB)) MB: $([regex]::Match($b.Console, 'Took.*').Value)"
    }
    if ($Keep) { Copy-Item $r.Folder.FullName (Join-Path ([IO.Path]::GetTempPath()) 'hunt-sample') -Recurse -Force; "Sample: $([IO.Path]::GetTempPath())hunt-sample" }
}
finally { Remove-Item $root -Recurse -Force -ErrorAction SilentlyContinue }
"Passed: $passed. Failed: $failed"
if ($failed) { exit 1 }
