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
$noDrive = @([char[]]'QXYZWVUT' | Where-Object { -not (Test-Path "${_}:\") })[0]

try {
    # Logs. The last column of a line says what the script has to make of it.
    $head = "#Software: Microsoft Internet Information Services 10.0`r`n#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken`r`n"
    function New-Line([string]$Time, [string]$Path, [int]$Status = 404, [string]$Query = '-', [string]$Ip = '203.0.113.9', [string]$Agent = 'Mozilla/5.0', [string]$Method = 'GET', [int]$Took = 15, [int]$Win32 = 0) { "$Time 10.0.0.1 $Method $Path $Query 443 $Ip $Agent $Status 0 $Win32 $Took`r`n" }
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
    New-File 'applicationHost.config' "<configuration><system.applicationHost><applicationPools><add name=""P"" managedRuntimeVersion=""v4.0"" /><add name=""DefaultAppPool"" /><add name=""Own"" ><processModel identityType=""SpecificUser"" userName="".\webuser"" password=""made-up-password"" /></add><add name=""Far"" ><processModel identityType=""SpecificUser"" userName=""DOMAIN\someone"" /></add></applicationPools><sites><siteDefaults><logFile directory=""$root\logs"" /></siteDefaults>
      <site name=""Gone"" id=""9""><logFile directory=""${noDrive}:\logs"" /><application path=""/"" applicationPool=""P""><virtualDirectory path=""/"" physicalPath=""${noDrive}:\www"" /></application></site>
      <site name=""Shop"" id=""1""><application path=""/"" applicationPool=""P""><virtualDirectory path=""/"" physicalPath=""$root\www\shop"" /></application><application path=""/api"" applicationPool=""P""><virtualDirectory path=""/"" physicalPath=""$root\www\shop\api"" /></application></site>
      <site name=""Info"" id=""2""><application path=""/"" applicationPool=""P""><virtualDirectory path=""/"" physicalPath=""$root\www\info"" /></application></site>
      <site name=""Quiet"" id=""3""><application path=""/"" applicationPool=""P""><virtualDirectory path=""/"" physicalPath=""\\files\share"" /></application></site></sites></system.applicationHost>
      <system.webServer><globalModules><add name=""Good"" image=""%windir%\System32\inetsrv\static.dll"" /><add name=""AspNetCoreModuleV2"" image=""%ProgramFiles%\IIS\Asp.Net Core Module\V2\aspnetcorev2.dll"" /><add name=""Odd"" image=""C:\ProgramData\odd.dll"" /></globalModules></system.webServer></configuration>" $old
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

    # A link that leads in circles, one to a folder outside, and a page that another program has open
    New-File 'elsewhere\w0badcafe.aspx' 'text' $new
    New-File 'www\shop\in-use.aspx' 'text' $new
    $links = @{ "$root\www\shop\circle" = "$root\www\shop"; "$root\www\shop\outside" = "$root\elsewhere" }
    foreach ($link in $links.Keys) { & $env:ComSpec /c mklink /J $link $links[$link] | Out-Null }
    $inUse = [IO.File]::Open("$root\www\shop\in-use.aspx", 'Open', 'Read', 'None')

    # Things that stay behind
    New-File 'Windows\System32\Tasks\Backup' '<Task><Actions><Exec><Command>C:\Tools\backup.exe</Command></Exec></Actions></Task>' $old
    New-File 'Windows\System32\Tasks\WinDefUpd' '<Task><Actions><Exec><Command>C:\x.exe</Command></Exec></Actions></Task>' $new
    New-File 'Windows\System32\Tasks\MicrosoftEdgeUpdateTaskMachineCore' '<Task><Actions><Exec><Command>C:\Program Files\Edge\u.exe</Command></Exec></Actions></Task>' $old
    foreach ($name in 'WinDefendUpdate', 'UpdateIntegrity', 'MyTaska', 'WHDL_ps_wget') { New-File "Windows\System32\Tasks\$name" '<Task><Actions><Exec><Command>C:\x.exe</Command></Exec></Actions></Task>' $old }
    New-File 'Windows\System32\Tasks\Odd' '<Task><Actions><Exec><Command>C:\ProgramData\a.exe</Command></Exec></Actions></Task>' $old
    New-File 'Windows\Temp\o_ab12cd.txt' 'made up' $new
    New-File 'Windows\Temp\nemesis_part_01.txt' 'made up' $new
    New-File 'Windows\Temp\nms0a1b2c.txt' 'made up' $new
    New-File 'Windows\Temp\heal.bat' 'made up' $new
    New-File 'ProgramData\WinHost\note.txt' 'made up' $new
    New-File 'www\shop\win_upd.aspx' 'text' $old
    New-File 'ProgramData\tool.exe' 'made up' $new

    # A log that is larger than the block in which the script reads, with hits at places that can fall on the border
    if ($BigLogLines) {
        $file = Join-Path $root 'big\u_ex261211.log'; [void](New-Item -ItemType Directory (Split-Path $file))
        $w = New-Object IO.StreamWriter $file; $w.Write($head); $bigHits = 0
        $plain = (New-Line '2026-12-11 01:00:00' '/shop/products/list.aspx' 200 -Query 'page=1&sort=name' -Agent 'Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36')
        for ($i = 0; $i -lt $BigLogLines; $i++) { if ($i % 997 -eq 0) { $w.Write((New-Line '2026-12-11 01:00:00' "/a${dots}WinSxS/$i")); $bigHits++ } else { $w.Write($plain) } }
        $w.Dispose()
    }
    # Signs since 1.1.1, with normal requests that look a little like them. The address says what a line is: 203.0.113 has to be found.
    $signs = @(
        @('web shell call', '/up/abcdefgh.aspx', 200, 'c=whoami'), @('web shell call', '/up/abcdefgh.aspx', 404, 'x=1&cmd=WhoAmI+/all'), @('web shell call', '/w0a1B2c3d.aspx', 404),
        @('web shell call', '/a/_vti_0a1b2c.aspx', 404), @('web shell call', '/win_upd.aspx', 404), @('web shell call', '/vnrr0x.aspx', 404), @('web shell call', '/a/inject_memshell.aspx', 404), @('web shell call', '/default_jsbg.ashx', 404), @('web shell call', '/img/a.q7x', 404),
        @('web shell call', "/up/$([char]0x202E)odd%20name.aspx", 404, 'c=whoami'), @('IIS2Bleed, memory read (CVE-2026-145705)', '/site.css', 206, '-', 998), @('IIS2Bleed (CVE-2026-145705)', '/WEBCON~1.BAK', 404),
        @('check before an attack', '/__nm_0a1b2c3d_4e5f6a7b.aspz', 404), @('NemesIIS in the name of the browser only', '/', 200, '-', 0, 'x-cve-2026-142748'))
    $normal = @(@('', '/search', 200, 'q=whoami'), @('', '/news/list.aspx', 200, 'abc=whoami'), @('', '/video.mp4', 206), @('', '/video.mp4', 206, '-', 64), @('', '/a.css', 200, '-', 998), @('', '/old/REPORT~1.ASP', 200),
        @('', '/_vti_bin/lists.asmx', 404), @('', '/welcome1.aspx', 200), @('', '/webresource.axd', 200, 'd=142748'), @('', '/news/CVE-2026-142748.html', 200), @('', '/test.aspz', 404), @('', '/news/inject_memshell.html', 200))
    $text = $head; $n = 0
    foreach ($s in $signs + $normal) {
        $n++; $ip = if ($s[0]) { "203.0.113.$n" } else { "198.51.100.$n" }
        $text += New-Line "2026-12-13 01:00:$('{0:d2}' -f $n)" $s[1] $s[2] $(if ($s.Count -gt 3) { $s[3] } else { '-' }) $ip $(if ($s.Count -gt 5) { $s[5] } else { 'Mozilla/5.0' }) -Win32 $(if ($s.Count -gt 4) { $s[4] } else { 0 })
    }
    New-File 'signs\u_ex261213.log' $text
    # How a site answers nonsense decides what its 200 is worth. Each folder has one attack, and how many of its nonsense requests got a 200.
    function New-Answers([string]$Name, [int]$Asked, [int]$Answered, [string]$Attack) {
        $lines = $head + $Attack
        for ($i = 0; $i -lt $Asked; $i++) { $lines += New-Line '2026-12-14 02:00:00' '/.env' $(if ($i -lt $Answered) { 200 } else { 404 }) -Ip '198.51.100.9' }
        New-File "$Name\u_ex261214.log" $lines
    }
    $testCode = "/b${q}x${ls}Response.broken.aspx"; $startCode = "/b${q}x${ls}WScript.broken.aspx"; $at = '2026-12-14 01:00:00'
    New-Answers 'refuses' 40 1 (New-Line $at $testCode 200)
    New-Answers 'mixed' 40 15 (New-Line $at $testCode 200)
    New-Answers 'answers-all' 40 39 (New-Line $at $testCode 200)
    New-Answers 'not-asked' 0 0 (New-Line $at $testCode 200)
    New-Answers 'failed' 40 1 ((New-Line $at $testCode 500) + (New-Line $at $startCode 404 -Took 59999))
    New-Answers 'slow-test' 40 1 ((New-Line $at $testCode 500 -Took 60000) + (New-Line $at $testCode 404 -Took 70000))
    New-Answers 'slow-start' 40 39 ((New-Line $at $startCode 500 -Took 60000) + (New-Line $at $startCode 200 -Took 60001) + (New-Line $at $testCode 500 -Took 90000))
    New-Answers 'named' 40 1 ((New-Line $at '/' 200 -Agent 'nemesiis-scanner/1.0' -Took 90000) + (New-Line $at "/(X(a))/b${q}.aspx" 404 -Agent 'nemesiis-scanner/1.0') + (New-Line $at '/(S(abc))/admin/..' 302 -Agent 'nemesiis-scanner/1.0'))
    New-Answers 'possible' 40 1 (New-Line $at "/(X(a))/b${q}.aspx" 200)
    New-File 'refused\u_ex261213.log' ($head + (New-Line '2026-12-13 01:00:00' '/up/abcdefgh.aspx' 404 'c=whoami'))
    New-File 'one\u_ex261212.log' ($head + (New-Line '2026-12-12 01:00:00' '/default.aspx') + (New-Line '2026-12-12 01:00:01' "/a${dots}WinSxS/x")).Replace("`r", '')

    # The rest of the server is made up by functions, which PowerShell prefers to the real commands.
    $child = @'
param($root, $script, $extra)
$isQuiet = $extra.ContainsKey('Quiet'); $extra.Remove('Quiet')
$global:patcher = "$($extra['Patcher'])"; $extra.Remove('Patcher')
# Ends like a closed window: at the second look at the services, or when a log of this name is read
$global:endAtServices = $extra.ContainsKey('EndAtServices'); $extra.Remove('EndAtServices'); $global:serviceCalls = 0
$global:endAtLog = "$($extra['EndAtLog'])"; $extra.Remove('EndAtLog')
if ($global:endAtLog) { function global:Write-Progress { param($Activity, $Status, $PercentComplete, $SecondsRemaining, $CurrentOperation, [switch]$Completed) if ($Status -like "*$global:endAtLog*") { Stop-Process -Id $PID -Force } } }
$env:windir = "$root\Windows"; $env:ProgramData = "$root\ProgramData"; $env:SystemDrive = $root
$global:record = 1000
function New-Event($log, $id, $time, $values, $provider = 'x', $sid = '', $level = 4, $data = @{}, $process = 1) {
    $global:record++
    $xml = '<Event><EventData>' + (($data.GetEnumerator() | ForEach-Object { "<Data Name='$($_.Key)'>$($_.Value)</Data>" }) -join '') + '</EventData></Event>'
    $e = [pscustomobject]@{ Log = $log; LogName = $log; RecordId = $global:record; UserId = $sid; Level = $level; ProcessId = $process; Xml = $xml; Id = $id; TimeCreated = ([datetime]::SpecifyKind([datetime]$time, 'Utc')).ToLocalTime(); ProviderName = $provider; Properties = @($values | ForEach-Object { [pscustomobject]@{ Value = $_ } }) }
    $e | Add-Member ScriptMethod ToXml { $this.Xml } -PassThru
}
$ps = 'Microsoft-Windows-PowerShell/Operational'; $def = 'Microsoft-Windows-Windows Defender/Operational'
$pool = 'S-1-5-82-3006700770-424185619-1745488364-794895919-4004696415' # DefaultAppPool, the same on every computer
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
    New-Event 'Application' 1309 '2026-12-16' @('3005', '/normal.aspx', "   at ASP.normal_aspx.Page_Load(Object s, EventArgs e)`r`n   at System.Web.UI.Control.OnLoad(EventArgs e)") 'ASP.NET 4.0.30319.0'
    New-Event 'Application' 1309 '2026-12-16' @('3005', "https://shop.example/b$([char]0x201D)x$([char]0x2028)y.aspx?a=1") 'ASP.NET 4.0.30319.0'
    New-Event 'Application' 1309 '2026-12-16' @('3005', "The file $([char]0x201C)a.aspx$([char]0x201D) is missing.$([char]0x2028)", 'https://shop.example/a.aspx', '/a.aspx') 'ASP.NET 4.0.30319.0'
    # How far an attack got. The steps are those of real errors, the last two in other languages. An address can't pretend to be a step.
    New-Event 'Application' 1309 '2026-12-16 01:00' @('3005', '/x/.../.../.../WinSxS/broken?a= at ASP.____.x(', "The file at ASP.____.x( is missing", "   at System.Web.HttpRequest.MapPath(VirtualPath virtualPath)`r`n   at System.Web.HttpApplication.ExecuteStep(IExecutionStep step)") 'ASP.NET 4.0.30319.0'
    New-Event 'Application' 1309 '2026-12-16 02:00' @('3005', '/x/.../.../.../WinSxS/broken', "   at ASP.x______________winsxs_broken_aspx..cctor()", "   at ASP.x______________winsxs_broken_aspx..ctor()`r`n   at __ASP.FastObjectFactory_app_web_a.Create_ASP_x()`r`n   at System.Web.UI.PageHandlerFactory.GetHandlerHelper(HttpContext context)") 'ASP.NET 4.0.30319.0'
    New-Event 'Application' 1309 '2026-12-16 03:00' @('3005', '/default.aspx/.../.../.../WinSxS/broken', "   $([char]0xE0) ASP.default_aspx.Page_Load(Object s, EventArgs e)`r`n   $([char]0xE0) System.Web.UI.Page.ProcessRequest()") 'ASP.NET 4.0.30319.0'
    New-Event 'Application' 1309 '2026-12-16 04:00' @('3005', '/x/.../.../.../WinSxS/broken', "   bei System.Web.Compilation.BuildManager.CompileWebFile(VirtualPath virtualPath)`r`n   bei System.Web.Compilation.BuildManager.GetVPathBuildResultInternal(VirtualPath virtualPath)") 'ASP.NET 4.0.30319.0'
    New-Event 'Application' 1316 '2026-12-17' @('4009', 'Viewstate was invalid') 'ASP.NET 4.0.30319.0'
    New-Event 'System' 7045 '2026-12-12' @('zc12', 'C:\x.exe') 'Service Control Manager'
    New-Event 'System' 104 '2026-12-12' @('u', 'd', 'Application') 'Microsoft-Windows-Eventlog'
    New-Event 'System' 104 '2026-12-14' @('u', 'd', 'Application') 'Microsoft-Windows-Eventlog'
    New-Event 'System' 104 '2026-12-13' @('x') 'Another program'
    New-Event $ps 4104 '2026-12-10 04:00:10' @(1, 2, 'secret script text', 'id-1', '') -sid $pool -level 3
    New-Event $ps 4104 '2026-12-10 04:00:10' @(2, 2, 'secret script text', 'id-1', '') -sid $pool -level 3
    New-Event $ps 4104 '2026-12-10 04:00:20' @(1, 1, 'secret script text', 'id-2', '') -sid 'S-1-5-21-1-2-3-500' -level 3
    New-Event $ps 4104 '2026-12-10 04:00:30' @(1, 1, 'secret script text', 'id-3', '') -sid $pool -process $PID
    New-Event $ps 4104 '2026-12-13 10:00:00' @(1, 1, 'secret script text', 'id-4', '') -sid 'S-1-5-21-1-2-3-1001'
    New-Event $ps 4104 '2026-12-13 11:00:00' @(1, 1, 'secret script text', 'id-5', '') -sid 'S-1-5-21-1-2-3-1001'
    New-Event $ps 4104 '2026-12-13 12:00:00' @(1, 1, 'secret script text', 'id-6', '') -sid 'S-1-5-82-1-2-3-4-5'
    New-Event 'Windows PowerShell' 400 '2026-12-10 04:00:10' @('Available', 'None', "`tHostName=x`r`n`tHostApplication=powershell -made up`r`n`tEngineVersion=5.1")
    New-Event 'Windows PowerShell' 400 '2026-12-10 04:00:11' @('Available', 'None', "`tHostApplication=$([Environment]::CommandLine.Replace('"', ''))`r`n")
    New-Event 'Windows PowerShell' 400 '2026-12-14 04:00:10' @('Available', 'None', "`tHostApplication=powershell -quiet-time`r`n")
    New-Event $def 1116 '2026-12-15 01:00:00' @() -data @{ 'Detection ID' = '{1}'; 'Threat Name' = 'Backdoor:Test/Shell'; Path = "file:_$root\www\shop\up\help.ashx"; 'Process Name' = 'C:\x.exe' }
    New-Event $def 1117 '2026-12-15 01:00:05' @() -data @{ 'Detection ID' = '{1}'; 'Threat Name' = 'Backdoor:Test/Shell'; Path = "file:_$root\www\shop\up\help.ashx"; 'Action Name' = 'Quarantine' }
    New-Event $def 1116 '2026-12-15 02:00:00' @() -data @{ 'Detection ID' = '{2}'; 'Threat Name' = 'Trojan:Test/Page'; Path = "file:_$root\net\Framework64\v4.0.30319\Temporary ASP.NET Files\root\1\2\App_Web_c.dll"; 'Process Name' = $w3wp }
    New-Event $def 1116 '2026-12-15 03:00:00' @() -data @{ 'Detection ID' = '{3}'; 'Threat Name' = 'Trojan:Test/Memory'; Path = 'amsi:_x'; 'Process Name' = $w3wp }
    New-Event $def 1116 '2026-12-15 04:00:00' @() -data @{ 'Detection ID' = '{4}'; 'Threat Name' = 'Adware:Test/Download'; Path = 'CmdLine:_C:\Users\made up.exe'; 'Process Name' = 'C:\Windows\explorer.exe' }
    New-Event $def 5001 '2026-12-15 05:00:00' @()
    New-Event $def 5007 '2026-12-15 06:00:00' @() -data @{ 'Old Value' = ''; 'New Value' = 'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\hidden = 0x0' }
    New-Event $def 5007 '2026-12-15 06:00:01' @() -data @{ 'Old Value' = '1'; 'New Value' = 'HKLM\SOFTWARE\Microsoft\Windows Defender\Signature = 0x1' }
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
        'Win32_Service' { if (++$global:serviceCalls -eq 2 -and $global:endAtServices) { Stop-Process -Id $PID -Force }; if ($global:patcher) { [pscustomobject]@{ Name = '0patchService'; PathName = 'C:\Program Files (x86)\0patch\Agent\0patchService.exe'; State = $global:patcher } }; [pscustomobject]@{ Name = 'zc123'; PathName = 'C:\x.exe' }; [pscustomobject]@{ Name = 'Spooler'; PathName = 'C:\Windows\System32\spoolsv.exe' } }
        'Win32_UserAccount' { [pscustomobject]@{ Name = 'svc_iis0a1b2c' }; [pscustomobject]@{ Name = 'nmsadm' }; [pscustomobject]@{ Name = 'Administrator'; SID = 'S-1-5-21-1-2-3-500' }; [pscustomobject]@{ Name = 'webuser'; SID = 'S-1-5-21-1-2-3-1001' } }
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
        $r = @{ Console = $console; Folder = $folder; Html = ''; All = ''; IsUnfinished = $false }
        if ($folder -and (Test-Path "$($folder.FullName)\not-finished")) { $r.IsUnfinished = $true; $folder = Get-Item "$($folder.FullName)\not-finished" }
        if ($folder) {
            foreach ($csv in Get-ChildItem $folder.FullName -Filter *.csv) { $r[$csv.BaseName] = @(Import-Csv $csv.FullName -Encoding UTF8) }
            $r.All = (Get-ChildItem $folder.FullName -File | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }) -join "`n"
            if (Test-Path "$($folder.FullName)\report.html") { $r.Html = [IO.File]::ReadAllText("$($folder.FullName)\report.html") }
            if (Test-Path "$($folder.FullName)\report.json") { $r.Json = [IO.File]::ReadAllText("$($folder.FullName)\report.json") | ConvertFrom-Json }
        }
        $r
    }

    Write-Host 'The whole server'
    $r = Start-Hunt 'full' @{ IisConfig = "$root\applicationHost.config"; NetFolder = "$root\net" }
    if (-not $r.Html) { throw "No report. $($r.Console)" }
    function Get-Hit($Level, $Text, [switch]$Defender) { , @($r.findings | Where-Object { $_.Level -eq $Level -and ($_.Area -eq 'Defender log') -eq $Defender -and "$($_.What) $($_.Where)" -match $Text }) }
    $n = @($r.requests | Where-Object { $_.Site -eq 'Shop' } | Group-Object Attack -AsHashTable -AsString)
    Test-That 'NemesIIS requests' ($n[0]['NemesIIS'].Count -eq 5) $n[0]['NemesIIS'].Count
    Test-That 'a browser name is not an attack' ($n[0]['NemesIIS in the name of the browser only'].Count -eq 1)
    Test-That 'possible NemesIIS' ($n[0]['possible NemesIIS'].Count -eq 1)
    Test-That 'access bypass' ($n[0]['access bypass (CVE-2026-105519)'].Count -eq 1)
    Test-That 'IIS2Bleed' ($n[0]['IIS2Bleed (CVE-2026-145705)'].Count -eq 1)
    Test-That 'normal requests are left alone' (@($r.requests | Where-Object { $_.Address -eq '198.51.100.77' -or $_.Site -eq 'Info' }).Count -eq 0) (@($r.requests | Where-Object { $_.Address -eq '198.51.100.77' }).Count)
    Test-That 'HTTPERR' (@($r.requests | Where-Object { $_.Site -like 'HTTP.sys*' }).Count -eq 1)
    Test-That 'changed columns in the middle of a file' (@($r.requests | Where-Object { $_.Address -eq '203.0.113.12' }).Count -eq 1)
    Test-That 'broken line is named' (@($r.'what-was-read' | Where-Object { $_.Text -like '*1 suspicious lines*' }).Count -eq 1)
    Test-That 'a site that answers everything with 200' (@($r.findings | Where-Object { $_.Next -like '*a 2xx answer to 2 of 2 requests*' }).Count -eq 1)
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
    Test-That 'errors of ASP.NET, one with other signs than the others' ((Get-Hit 'Attempt' 'reached ASP.NET: 6').Count -eq 1) (Get-Hit 'Attempt' 'reached ASP.NET').What
    Test-That 'how far they got' ((Get-Hit 'Attempt' 'reached ASP.NET')[0].Detail -like '*Where they failed: before a page was compiled or ran: 1, while a page was compiled: 1, in code of a site: 1, in a page with the name of an attack: 1, not known, no stack trace: 2') (Get-Hit 'Attempt' 'reached ASP.NET')[0].Detail
    foreach ($pair in @('Compiled', 'Attack code was running when an error came: 1', '02:00'), @('Review', 'while ASP.NET compiled a page: 1', '04:00'), @('Review', 'failed in code of a site: 1', '03:00')) {
        Test-That "error: $($pair[1])" ((Get-Hit $pair[0] $pair[1]).Count -eq 1 -and (Get-Hit $pair[0] $pair[1])[0].TimeUtc -eq "2026-12-16 $($pair[2]):00" -and (Get-Hit $pair[0] $pair[1])[0].Evidence -match '^Application log, record \d+$') (Get-Hit $pair[0] $pair[1]).TimeUtc
    }
    Test-That 'the stack trace is not shown' ($r.All -notmatch 'winsxs_broken|FastObjectFactory|default_aspx')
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
    Test-That 'names since 1.1.1' ((Get-Hit 'Persistent' '\\(WinDefendUpdate|UpdateIntegrity|MyTaska|WHDL_ps_wget)$').Count -eq 4 -and (Get-Hit 'Persistent' 'nmsadm').Count -eq 1 -and (Get-Hit 'Persistent' 'win_upd').Count -eq 1 -and (Get-Hit 'Persistent' 'heal\.bat').Count -eq 1 -and (Get-Hit 'Executed' 'nemesis_part_01|nms0a1b2c').Count -eq 2)
    Test-That 'known folder' ((Get-Hit 'Persistent' 'WinHost').Count -ge 1)
    Test-That 'module of IIS' ((Get-Hit 'Review' 'Odd').Count -ge 1 -and @($r.findings | Where-Object { 'Good', 'AspNetCoreModuleV2' -contains $_.Where }).Count -eq 0)
    Test-That 'machine keys: where from' (($r.'machine-keys' | Where-Object { $_.Application -eq 'Shop/' }).Keys -eq 'fixed, in a file' -and ($r.'machine-keys' | Where-Object { $_.Application -eq 'Info/' }).Keys -like 'automatic*' -and ($r.'machine-keys' | Where-Object { $_.Application -eq 'Shop/api' }).Keys -like 'none needed*')
    Test-That 'a machine key is never shown' (-not ($r.All + $r.Console).Contains($key.Substring(0, 32)))
    Test-That 'folder on another computer is named' (@($r.'what-was-read' | Where-Object { $_.Text -like '*another computer*' }).Count -ge 1)
    Test-That 'missing log is named' (@($r.'what-was-read' | Where-Object { $_.State -eq 'Not read' -and $_.Source -eq 'Log of Quiet' }).Count -eq 1)
    Test-That 'a log folder on a missing drive is named, and the others are read' (@($r.'what-was-read' | Where-Object { $_.State -eq 'Not read' -and $_.Source -eq 'Log of Gone' }).Count -eq 1 -and @($r.'what-was-read' | Where-Object { $_.Source -eq 'Log of Shop' -and $_.State -ne 'Not read' }).Count -eq 1)
    Test-That 'without 0patch nothing is said about it' (@($r.versions | Where-Object { $_.Component -eq '0patch' }).Count -eq 0)
    Test-That 'short event log is named' (@($r.'what-was-read' | Where-Object { $_.State -eq 'Partly' -and $_.Source -eq 'Errors of ASP.NET' }).Count -eq 1)
    Test-That 'cleared log' ((Get-Hit 'Review' 'log was cleared: 2 times').Count -eq 1)
    Test-That 'verdict' ($r.Console -match 'Verdict: Persistent')
    Test-That 'console names what was not read, without names of sites' ($r.Console -match 'Not read .*log of a site.*Sysmon' -and $r.Console -notmatch 'Quiet|Shop|Gone' -and $r.Console -match 'Updates .*Restart OK')
    Test-That 'console shows no address and no path of a finding' ($r.Console -notmatch '203\.0\.113|198\.51\.100|help\.ashx')
    $stopped = @($r.'what-was-read' | Where-Object { $_.Text -like 'Stopped with an error*' })
    # Every request can be found again by its file and line
    $wrong = @($r.requests | Where-Object { $line = [IO.File]::ReadAllLines($_.File)[[int]$_.Line - 1]; -not ($line.StartsWith($_.TimeUtc) -and $line.Contains(" $($_.Address) ") -and $line.Contains(" $($_.Status)")) })
    Test-That 'file and line of each request' ($wrong.Count -eq 0 -and @($r.requests | Where-Object { [int]$_.Line -gt 20 }).Count -ge 1) $wrong.Count
    Test-That 'IDs' (@($r.findings.Id | Select-Object -Unique).Count -eq $r.findings.Count -and $r.findings[0].Id -eq 'F-001' -and $r.Html -match '<td>F-001</td>')
    $events = @($r.findings | Where-Object { $_.TimeFrom -eq 'event' })
    Test-That 'each finding from an event names its record' ($events.Count -ge 15 -and @($events | Where-Object { $_.Evidence -notmatch ' log, (record \d+|\d+ records, the first is \d+ and the last \d+)$' }).Count -eq 0) (($events | Where-Object { $_.Evidence -notmatch 'record' } | ForEach-Object { $_.What }) -join ' | ')
    Test-That 'each time says where it comes from' (@($r.findings | Where-Object { [bool]$_.TimeUtc -ne [bool]$_.TimeFrom }).Count -eq 0)
    Test-That 'attempts name the first request' (@($r.findings | Where-Object { $_.Area -eq 'Logs' -and $_.Evidence -notmatch 'line \d+' }).Count -eq 0)
    Test-That 'timeline is in order' ((@($r.timeline.TimeUtc) -join '|') -eq (@($r.timeline.TimeUtc | Sort-Object) -join '|') -and @($r.timeline | Where-Object { -not $_.TimeUtc -or -not $_.TimeFrom -or $r.findings.Id -notcontains $_.Finding }).Count -eq 0)
    Test-That 'timeline has all requests' ((@($r.timeline | Where-Object { $_.What -match '^Requests in this hour' } | ForEach-Object { [int][regex]::Match($_.What, ': (\d+), from').Groups[1].Value }) | Measure-Object -Sum).Sum -eq $r.requests.Count)
    Test-That 'JSON has the same as the CSV files' ($r.Json.findings.Count -eq $r.findings.Count -and $r.Json.whatWasRead.Count -eq $r.'what-was-read'.Count -and $r.Json.machineKeys.Count -eq $r.'machine-keys'.Count -and $r.Json.requests.total -eq $r.requests.Count -and $r.Json.requests.byAddress.Count -eq $r.addresses.Count -and $r.Json.verdict -eq 'Persistent' -and $r.Json.findings[0].id -eq 'F-001')
    Test-That 'PowerShell of a pool, in two parts' ((Get-Hit 'Executed' 'ran a PowerShell script application pool DefaultAppPool$').Count -eq 1) (Get-Hit 'Executed' 'PowerShell script').Count
    Test-That 'PowerShell at other times' ((Get-Hit 'Review' 'PowerShell scripts: 2 application pool Own').Count -eq 1 -and (Get-Hit 'Review' "PowerShell scripts: 1 an application pool that isn't there").Count -eq 1)
    Test-That 'PowerShell of an administrator, and of this script' (@($r.findings | Where-Object { $_.Area -eq 'PowerShell' }).Count -eq 4) @($r.findings | Where-Object { $_.Area -eq 'PowerShell' }).Count
    Test-That 'start of PowerShell' ((Get-Hit 'Review' 'started in a minute with attack requests: 1 times').Count -eq 1)
    Test-That 'pools that cannot be told apart' (@($r.'what-was-read' | Where-Object { $_.Text -like '1 application pools run with an account of a domain*' }).Count -eq 1)
    Test-That 'text of a script and passwords are never shown' (($r.All + $r.Console) -notmatch 'secret script|made-up-password')
    foreach ($pair in @('Persistent', 'web site.*help'), @('Compiled', 'compiled pages.*App_Web_c'), @('Executed', 'web server process'), @('Review', 'found malware CmdLine'), @('Review', 'was switched off: 1'), @('Review', 'exception.*hidden')) {
        Test-That "Defender: $($pair -join ', ')" ((Get-Hit $pair[0] $pair[1] -Defender).Count -eq 1)
    }
    Test-That 'Defender: one finding for both events, and nothing else' (@($r.findings | Where-Object { $_.Area -eq 'Defender log' }).Count -eq 6 -and @($r.findings | Where-Object { $_.Detail -like '*What Defender did: Quarantine' -and $_.Evidence -like '*2 records*' }).Count -eq 1)
    $web = @($r.'what-was-read' | Where-Object { $_.Source -eq 'Web files' -and $_.Text -like '*www\shop*' })
    Test-That 'links are not followed, but named' ($web.Count -eq 1 -and $web[0].State -eq 'Partly' -and $web[0].Text -like '*2 links to other folders were not followed*' -and $web[0].Text -like '*shop\circle*' -and $web[0].Text -like '*shop\outside*' -and @($r.findings | Where-Object { $_.Where -match 'w0badcafe|circle|outside' }).Count -eq 0) $web.Text
    Test-That 'a page that is in use does not stop the check' ($web[0].Text -like '*, 1 folders or files could not be read*' -and (Get-Hit 'Review' 'in-use\.aspx').Count -eq 1) $web.Text
    Test-That 'a short run is not saved in between' (-not $r.IsUnfinished -and $r.Console -notmatch 'From now on' -and $r.Json.finished -eq $true -and $r.Html -notmatch 'not finished')
    Test-That 'no check stopped' ($stopped.Count -eq 0) (($stopped | ForEach-Object { "$($_.Source): $($_.Text)" }) -join ' | ')

    Write-Host 'Sites whose requests are not in the log'
    $web = '<binding protocol="http" bindingInformation="*:80:" />'
    function New-Site([string]$Name, [int]$Id, [string]$More = '', [string]$Bindings = $web) { "<site name=""$Name"" id=""$Id"">$More<application path=""/""><virtualDirectory path=""/"" physicalPath=""$root\www\gaps"" /></application><bindings>$Bindings</bindings></site>" }
    function New-Place([string]$Path, [string]$Setting) { "<location path=""$Path""><system.webServer><httpLogging $Setting /></system.webServer></location>" }
    New-File 'www\gaps\health\web.config' '<configuration><system.webServer><httpLogging dontLog="true" /></system.webServer></configuration>' $old
    New-File 'gaps.config' ("<configuration><system.applicationHost><sites><siteDefaults><logFile directory=""$root\gaplogs"" /></siteDefaults>" + (New-Site 'Normal' 1) + (New-Site 'Silent' 2) + (New-Site 'SilentSince' 3) + (New-Site 'OnlyGood' 4) + (New-Site 'OnlyBad' 5) +
        (New-Site 'Part' 6) + (New-Site 'Partner' 7) + (New-Site 'Tracing' 8 '<logFile logTargetW3C="ETW" />') + (New-Site 'Both' 9 '<logFile logTargetW3C="File,ETW" />') + (New-Site 'Transfer' 10 '' '<binding protocol="ftp" bindingInformation="*:21:" />') + (New-Site 'Off' 11 '<logFile enabled="false" />') + (New-Site 'Unvisited' 12) +
        '</sites></system.applicationHost><system.webServer><httpLogging dontLog="false" /></system.webServer>' + (New-Place '' 'selectiveLogging="LogAll"') + (New-Place 'silent' 'dontLog="true"') + (New-Place 'SilentSince' 'dontLog="true"') + (New-Place 'OnlyGood' 'selectiveLogging="LogSuccessful"') + (New-Place 'OnlyBad' 'selectiveLogging="LogError"') +
        (New-Place 'Part/health' 'dontLog="true"') + (New-Place 'Part/ok' 'dontLog="false"') + '</configuration>') $old
    foreach ($id in 1, 3, 4, 5, 6, 7, 9) { New-File "gaplogs\W3SVC$id\u_ex261201.log" ($head + (New-Line '2026-12-01 01:00:00' '/default.aspx' 200)) }
    New-File 'gaplogs\W3SVC3\u_ex261202.log' ($head + (New-Line '2026-12-02 01:00:00' "/a${dots}WinSxS/x"))
    $l = Start-Hunt 'gaps' @{ IisConfig = "$root\gaps.config"; NetFolder = "$root\net" }
    function Get-Read([string]$Name) { @($l.'what-was-read' | Where-Object { $_.Source -eq "Log of $Name" } | ForEach-Object { "$($_.State): $($_.Text)" }) -join ' | ' }
    foreach ($pair in @('Normal', 'Read: 1 files read*'), @('Silent', 'Not read: IIS is told to leave the requests to this site out*'), @('SilentSince', 'Not read: IIS is told to leave * | Read: 2 files read*'), @('OnlyGood', 'Partly: *only requests that succeeded* | Read: *'),
        @('OnlyBad', 'Partly: *only requests that failed* | Read: *'), @('Part', 'Partly: For 1 places inside * | Read: *'), @('Partner', 'Read: 1 files read*'), @('Tracing', 'Not read: *event tracing*'), @('Both', 'Read: 1 files read*'), @('Transfer', ''), @('Off', 'Not read: Logging is switched off for this site'),
        @('Unvisited', "Not read: *isn't there. IIS makes it with the first request*A deleted folder looks the same")) {
        $seen = Get-Read $pair[0]
        Test-That "log of a site: $($pair[0])" ($seen -like $pair[1] -and ($pair[1] -like '* | *') -eq ($seen -like '* | *')) $seen
    }
    Test-That 'a site without HTTP is named once, and not as missing' (@($l.'what-was-read' | Where-Object { $_.Text -like '*Transfer*' }).Count -eq 1 -and @($l.'what-was-read' | Where-Object { $_.Source -eq 'Sites without HTTP' -and $_.State -eq 'Read' -and $_.Text -like '1 sites have no binding for HTTP*' }).Count -eq 1)
    Test-That 'older logs of a silent site are still read' (@($l.requests | Where-Object { $_.Site -eq 'SilentSince' }).Count -eq 1)
    Test-That 'a web.config that keeps requests out of the log' (@($l.findings | Where-Object { $_.Level -eq 'Review' -and $_.What -like 'A web.config that keeps requests out*' -and $_.Where -like '*\health\web.config' }).Count -eq 1 -and @($r.findings | Where-Object { $_.What -like '*keeps requests out*' }).Count -eq 0)
    Test-That 'the console still names no site' ($l.Console -notmatch 'Silent|OnlyGood|Partner|Transfer|Unvisited')

    Write-Host 'For passing on'
    $h = Start-Hunt 'hidden' @{ IisConfig = "$root\applicationHost.config"; NetFolder = "$root\net"; HideAddresses = $true; Patcher = 'Running' }
    $row = @($h.versions | Where-Object { $_.Component -eq '0patch' })
    Test-That '0patch runs: nobody knows from here what it fixed' ($row.Count -eq 1 -and $row[0].State -eq 'Look up' -and $row[0].Note -like '*Applied Patches*' -and $h.Console -match 'Updates .*0patch service running Look up') $row.State
    Test-That 'no addresses, computer name or commands' ($h.All -notmatch '203\.0\.113\.\d|198\.51\.100\.\d|2001:db8' -and $h.All -notmatch 'made up' -and -not $h.Html.Contains("hunt: $env:COMPUTERNAME"))
    Test-That 'numbered addresses' (@($h.requests | Where-Object { $_.Address -match '^address \d+$' }).Count -eq @($h.requests).Count)

    Write-Host 'Without auditing of started programs'
    $u = Start-Hunt 'quiet' @{ IisConfig = "$root\applicationHost.config"; NetFolder = "$root\net"; Quiet = $true; Patcher = 'Stopped' }
    $row = @($u.versions | Where-Object { $_.Component -eq '0patch' })
    Test-That '0patch is stopped' ($row.Count -eq 1 -and $row[0].State -eq 'Open' -and $row[0].Note -like '*protects nothing now*') $row.State
    $rows = @($u.'what-was-read' | Where-Object { $_.Source -eq 'Started programs (event 4688)' })
    Test-That 'missing auditing is named, once' ($rows.Count -eq 1 -and $rows[0].State -eq 'Not read' -and $rows[0].Text -like '*does not record*') $rows.Count
    Test-That 'with auditing it is not' (@($r.'what-was-read' | Where-Object { $_.Text -like '*does not record*' }).Count -eq 0)

    Write-Host 'Saved in between'
    $all = @{ IisConfig = "$root\applicationHost.config"; NetFolder = "$root\net"; SaveEvery = 0 }
    $s = Start-Hunt 'saved' $all.Clone()
    Test-That 'a run to the end leaves only the finished report' (-not $s.IsUnfinished -and $s.Json.finished -eq $true -and $s.Console -match 'From now on, the report so far is saved in' -and $s.Console -notmatch 'could not be saved')
    $compare = { param($x) @($x.findings | ForEach-Object { "$($_.Id)|$($_.Level)|$($_.Area)|$($_.What)|$($_.Where)|$($_.Detail)|$($_.Next)" }) -join "`n" }
    Test-That 'saving changes nothing in the result' ((& $compare $s) -eq (& $compare $r) -and $s.requests.Count -eq $r.requests.Count -and $s.'what-was-read'.Count -eq $r.'what-was-read'.Count -and $s.Json.verdictText -eq $r.Json.verdictText) "$(@($s.findings).Count) and $(@($r.findings).Count) findings"
    $k = Start-Hunt 'ended' ($all + @{ EndAtServices = $true })
    Test-That 'stopped late: what was found is there' ($k.IsUnfinished -and @($k.requests).Count -eq @($r.requests).Count -and @($k.findings | Where-Object { $_.Where -match 'help\.ashx' }).Count -ge 1 -and @($k.findings | Where-Object { $_.Where -match 'zc123' }).Count -eq 0) "$(@($k.findings).Count) findings"
    Test-That 'stopped late: the report says so' ($k.Json.finished -eq $false -and $k.Html -match 'hunt, not finished' -and $k.Html -match 'during the check &quot;Services and accounts&quot;|during the check "Services and accounts"' -and @($k.'what-was-read' | Where-Object { $_.Source -eq 'The rest of the checks' -and $_.State -eq 'Not read' }).Count -eq 1)
    Test-That 'stopped late: no half files' (@(Get-ChildItem $k.Folder.FullName -Recurse -Filter *.new).Count -eq 0)
    New-File 'stop\u_ex261212.log' ($head + (New-Line '2026-12-12 01:00:01' "/a${dots}WinSxS/x"))
    New-File 'stop\u_ex261213.log' ($head + (New-Line '2026-12-13 01:00:01' "/a${dots}WinSxS/x"))
    $k = Start-Hunt 'ended-logs' @{ LogPath = "$root\stop"; LogsOnly = $true; SaveEvery = 0; EndAtLog = 'u_ex261213.log' }
    Test-That 'stopped while reading logs: the first one is there' ($k.IsUnfinished -and @($k.requests).Count -eq 1 -and @($k.findings).Count -eq 1 -and $k.Json.verdict -eq 'Attempt' -and $k.Html -match 'Not finished') "$(@($k.requests).Count) requests"
    New-File 'stop-empty\u_ex261212.log' ($head + (New-Line '2026-12-12 01:00:01' '/default.aspx'))
    New-File 'stop-empty\u_ex261213.log' ($head + (New-Line '2026-12-13 01:00:01' '/default.aspx'))
    $k = Start-Hunt 'ended-empty' @{ LogPath = "$root\stop-empty"; LogsOnly = $true; SaveEvery = 0; EndAtLog = 'u_ex261213.log' }
    Test-That 'stopped without a find: never "no trace" alone' ($k.IsUnfinished -and $k.Json.verdict -eq 'Unknown' -and $k.Html -match 'could not be checked')

    Write-Host 'Copied logs only'
    $c = Start-Hunt 'copied' @{ LogPath = "$root\logs"; LogsOnly = $true }
    Test-That 'the same requests' (@($c.requests).Count -eq @($r.requests | Where-Object { $_.Site -notlike 'HTTP.sys*' }).Count)
    Test-That 'nothing else was read' (@($c.findings | Where-Object { $_.Area -ne 'Logs' }).Count -eq 0 -and $c.Console -match 'Verdict: Attempt')
    $o = Start-Hunt 'one' @{ LogPath = "$root\one"; LogsOnly = $true }
    Test-That 'one request, in a file with other line ends' (@($o.requests).Count -eq 1 -and $o.requests[0].Line -eq '4') $o.requests[0].Line
    Test-That 'JSON with one finding is still a list' ($o.Json.findings -is [array] -and $o.Json.findings.Count -eq 1 -and $o.Json.requests.byDay -is [array] -and $o.Json.findings[0].timeUtc)
    $w = Start-Hunt 'signs' @{ LogPath = "$root\signs"; LogsOnly = $true }
    for ($i = 0; $i -lt $signs.Count; $i++) { $row = @($w.requests | Where-Object { $_.Address -eq "203.0.113.$($i + 1)" }); Test-That "sign: $($signs[$i][1]) $($signs[$i][3])" ($row.Count -eq 1 -and $row[0].Attack -eq $signs[$i][0] -and $row[0].Line -eq "$($i + 3)") $row.Attack }
    Test-That 'normal requests that look like them' (@($w.requests | Where-Object { $_.Address -like '198.51.100.*' }).Count -eq 0) (@($w.requests | Where-Object { $_.Address -like '198.51.100.*' } | ForEach-Object { "$($_.Address) $($_.Attack)" }) -join ', ')
    Test-That 'the page is named only for calls of a web shell' ($w.requests[0].Page -eq 'abcdefgh.aspx' -and @($w.requests | Where-Object { [bool]$_.Page -ne ($_.Attack -eq 'web shell call') }).Count -eq 0)
    Test-That 'an odd name of a page is not shown' (@($w.requests | Where-Object { $_.Page -eq '(see the log)' }).Count -eq 1 -and $w.All -notmatch 'odd.{0,3}name')
    Test-That 'answered calls come first' (@($w.findings | Where-Object { $_.Detail -like '*Pages: abcdefgh.aspx (200), *' }).Count -eq 1) ($w.findings.Detail -join ' | ')
    Test-That 'an answered call changes the verdict' ($w.Console -match 'Verdict: Attempt\. There were attempts, and one may have worked\.' -and $w.Json.verdict -eq 'Attempt' -and $w.Json.verdictText -like '*may have worked')
    $w = Start-Hunt 'refused' @{ LogPath = "$root\refused"; LogsOnly = $true }
    Test-That 'a refused call does not, but says where to look' ($w.Console -match 'No trace shows that one worked' -and $w.findings[0].Next -like '*answer 404 and work all the same*')

    # Which answers and times change the verdict
    foreach ($case in @(
        @('refuses', $true, '*a 2xx answer to 1 of 40 requests*so a 2xx is unusual here', ''), @('mixed', $true, '*a 2xx answer to 15 of 40 requests for files that no Windows site has', ''),
        @('answers-all', $false, '*a 2xx answer to 39 of 40 requests*so its status says little', ''), @('not-asked', $true, 'Status 200 is a reason to look closer, but no proof', ''),
        @('failed', $false, 'An attempt.*for this time', ''), @('slow-test', $false, "*doesn't prove that an attack failed: 2 without a 2xx*", 'test: 2.'),
        @('slow-start', $true, "*says little*doesn't prove that an attack failed: 2 without a 2xx*", 'starts a program: 2, test: 1.'), @('possible', $false, '*so a 2xx is unusual here', ''))) {
        $w = Start-Hunt $case[0] @{ LogPath = "$root\$($case[0])"; LogsOnly = $true }
        $mayHave = $w.Json.verdictText -like '*may have worked'
        $f = @($w.findings | Where-Object { $_.Area -eq 'Logs' })
        Test-That "verdict: $($case[0])" ($w.Json.verdict -eq 'Attempt' -and $mayHave -eq $case[1] -and ($mayHave -or $w.Json.verdictText -like '*No trace shows*')) $w.Json.verdictText
        Test-That "what to do: $($case[0])" ($f.Count -eq 1 -and $f[0].Next -like $case[2]) $f.Next
        Test-That "slow requests: $($case[0])" ($(if ($case[3]) { $f[0].Detail.EndsWith("by what their code does: $($case[3])") -and $w.Console -match 'NemesIIS: .*a minute or more: [23]' } else { $f[0].Detail -notlike '*a minute or more*' })) $f.Detail
    }
    $w = Start-Hunt 'named' @{ LogPath = "$root\named"; LogsOnly = $true }
    Test-That 'a browser name: alone, with a weak sign, and with another attack' ((@($w.requests | Sort-Object Attack | ForEach-Object { $_.Attack }) -join '|') -eq 'access bypass (CVE-2026-105519)|NemesIIS|NemesIIS in the name of the browser only') (@($w.requests.Attack) -join '|')
    Test-That 'a browser name does not change the verdict' ($w.Json.verdictText -like '*No trace shows*' -and @($w.findings | Where-Object { $_.Next -like 'The address holds no attack*' }).Count -eq 1)
    $e = Start-Hunt 'nothing' @{ LogPath = "$root\logs\W3SVC2"; LogsOnly = $true }
    Test-That 'nothing found is not called clean' ($e.Console -match 'No trace found' -and $e.Html -match 'That is no proof' -and $e.All -notmatch '\bclean\b')

    Test-That 'JSON with nothing' ($e.Json.findings -is [array] -and $e.Json.findings.Count -eq 0 -and $e.Json.verdict -eq 'None' -and $e.Json.requests.total -eq 0)

    # What is too old is skipped in blocks, but the names of its columns still count
    $plain = New-Line '2026-11-29 01:00:00' '/shop/products/list.aspx' 200
    New-File 'aged\u_ex261129.log' ($head + $plain * 100000 + (New-Line '2026-12-12 01:00:01' "/a${dots}WinSxS/x"))
    New-File 'aged\u_ex261128.log' ($head + (New-Line '2026-11-28 01:00:00' "/a${dots}WinSxS/x"))
    $g = Start-Hunt 'aged' @{ LogPath = "$root\aged"; LogsOnly = $true }
    Test-That 'new request after many old ones' (@($g.requests).Count -eq 1 -and $g.requests[0].Line -eq '100003') "$(@($g.requests).Count), line $($g.requests[0].Line)"
    # Logs of more than 2 GB. The file is sparse, so it needs no room on the disk
    New-File 'huge\u_ex261201.log' $head
    New-File 'huge\u_ex261212.log' ($head + (New-Line '2026-12-12 01:00:01' "/a${dots}WinSxS/x"))
    & fsutil.exe sparse setflag "$root\huge\u_ex261201.log" | Out-Null
    $stream = [IO.File]::OpenWrite("$root\huge\u_ex261201.log"); $stream.SetLength(5GB); [void]$stream.Seek(0, 'End')
    $bytes = [Text.Encoding]::ASCII.GetBytes("`n$plain"); $stream.Write($bytes, 0, $bytes.Length); $stream.Dispose()
    $u = Start-Hunt 'huge' @{ LogPath = "$root\huge"; LogsOnly = $true }
    Test-That 'logs of more than 2 GB' (@($u.requests).Count -eq 1 -and $u.Console -match '2 files, 51\d\d MB' -and $u.Console -notmatch 'STOPPED') $u.Console
    $m = Start-Hunt 'missing' @{ LogPath = "$root\no-such-folder"; LogsOnly = $true }
    Test-That 'without any log there is no verdict' ($m.Console -match 'could not be checked' -and $m.Json.verdict -eq 'Unknown')
    # After a crash of Windows, a log can end in a long row of zeros
    New-File 'zeros\u_ex261212.log' ($head + (New-Line '2026-12-12 01:00:01' "/a${dots}WinSxS/x"))
    $stream = [IO.File]::OpenWrite("$root\zeros\u_ex261212.log"); $stream.SetLength(80MB); $stream.Dispose()
    $z = Start-Hunt 'zeros' @{ LogPath = "$root\zeros"; LogsOnly = $true }
    Test-That 'what comes before the zeros counts' (@($z.requests).Count -eq 1)
    Test-That 'a log without line breaks is named' (@($z.'what-was-read' | Where-Object { $_.State -eq 'Partly' -and $_.Text -like '*could not be read to the end*' }).Count -eq 1)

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
        Test-That 'lines at a block border' (@($b.requests | Where-Object { ([int]$_.Line - 3) % 997 }).Count -eq 0 -and [int]$b.requests[-1].Line -eq ($bigHits - 1) * 997 + 3) $b.requests[-1].Line
        "  $([math]::Round((Get-Item $file).Length / 1MB)) MB: $([regex]::Match($b.Console, 'Took.*').Value)"
    }
    if ($Keep) { Copy-Item $r.Folder.FullName (Join-Path ([IO.Path]::GetTempPath()) 'hunt-sample') -Recurse -Force; "Sample: $([IO.Path]::GetTempPath())hunt-sample" }
}
finally {
    if ($inUse) { $inUse.Dispose() }
    # Only the links, or the next line could follow them
    if ($links) { foreach ($link in $links.Keys) { if (Test-Path $link) { [IO.Directory]::Delete($link) } } }
    Remove-Item $root -Recurse -Force -ErrorAction SilentlyContinue
}
"Passed: $passed. Failed: $failed"
if ($failed) { exit 1 }
