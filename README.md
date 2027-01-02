# NemesIIS threat hunt

Was your IIS server hit by NemesIIS (CVE-2026-142748)? `Invoke-NemesiisHunt.ps1` looks for traces and writes a report. It needs only PowerShell: no EDR, no SIEM, no installation. It reads and changes nothing, apart from writing its report.

**The guide:** [NemesIIS threat hunting with PowerShell](https://logbouncer.com/nemesiis-threat-hunting/) explains each check and what to do with the result.

## Get it
From the [releases](https://github.com/t3jo/nemesiis-threat-hunt/releases). Compare the SHA-256 with the one on the release page: `(Get-FileHash .\Invoke-NemesiisHunt.ps1).Hash`. The script isn't signed.

Tried on Windows Server 2012 R2, 2019 and 2022, and version 1.0.0 also on 2025. It needs PowerShell 4 or later.

## Run it
In a 64-bit PowerShell with "Run as administrator". On a server that may be broken into, write to another drive, so that no deleted file is overwritten:
```powershell
powershell -ExecutionPolicy Bypass -File .\Invoke-NemesiisHunt.ps1 -OutputFolder D:\Hunt
```
Only copied logs, on another computer:
```powershell
powershell -ExecutionPolicy Bypass -File .\Invoke-NemesiisHunt.ps1 -LogsOnly -LogPath E:\copied-logs -OutputFolder D:\Hunt
```
`Get-Help .\Invoke-NemesiisHunt.ps1 -Full` lists all parameters.

**It can take an hour or more** with many gigabytes of logs or millions of files. After five minutes, the report so far is saved in the folder `not-finished` beside the later report, and then every five minutes. So a run that you stop isn't lost: that report says during which check it was saved. The folder goes away when the script is done.

## What it finds
| Level | Meaning |
|---|---|
| **Persistent** | Looks like a way back in: a web shell, or a task, service or account with a known name |
| **Executed** | The web server started a suspicious program, or its output lies on the disk |
| **Compiled** | ASP.NET compiled a page whose address holds attack code. Such code normally runs at once |
| **Attempt** | A request in the logs. Its status doesn't tell whether it worked, neither 200 nor 500 |
| **Review** | New or unusual, often harmless. Somebody who knows the server has to look |

**The verdict says that an attack may have worked** when attack code got a 2xx answer, unless the site answers most requests for nonsense with 2xx as well. It says the same when code that starts programs or loads code took a minute or more, whatever the status was. Both are reasons to look closer, no proof. Scanners that only name NemesIIS as their browser are counted apart.

It also checks whether the December 2026 updates are installed and whether 0patch runs, which corrects programs in memory and doesn't change their versions. It shows where the ASP.NET machine keys come from (never the keys), and marks requests that look like CVE-2026-105519 and CVE-2026-145705.

**Calls of a web shell** are listed with the name of the page: names from published reports, and any page that was sent the command `whoami`. When such a call got a 2xx answer, the verdict says the same. Look for the page on the disk even if the answer was 404: some web shells answer 404 and work all the same.

**Errors of ASP.NET** that belong to an attack tell how far it got. If the stack trace shows a page with the name of an attack, the code was running, and the verdict says "Compiled". If ASP.NET failed before it compiled anything, that is no all-clear for other requests.

It reads the IIS and HTTP.sys logs, the event logs (started programs, Sysmon, PowerShell, Microsoft Defender, errors of ASP.NET, services, accounts), the pages that ASP.NET compiled, the folders of the web sites, tasks, services, autostart, WMI and the modules of IIS.

## The report
| File | What is in it |
|---|---|
| `report.html` | Everything important, to read |
| `findings.csv` | All findings. Each has an ID that is valid in this report only |
| `timeline.csv` | Findings and attack requests in the order of their time. Dates of files can be forged |
| `requests.csv`, `addresses.csv` | Each attack request with its file and line, and the addresses they came from |
| `what-was-read.csv` | What could be read, and what is missing |
| `versions.csv`, `machine-keys.csv` | Installed versions, and where the machine keys come from |
| `report.json` | The same for other programs, with the requests only as sums |

**Look up the evidence.** Each finding says where its source is. The report never shows the text of an attack or of a script, so open the source:
```powershell
Get-Content D:\logs\u_ex261210.log | Select-Object -Index (1234 - 1)      # line 1234
Get-WinEvent -LogName Security -FilterXPath '*[System[EventRecordID=5678]]' | Format-List *
```

## What it can't do
- **"No trace found" is no proof.** The report lists what couldn't be read or was never recorded, such as sites whose requests IIS is told to leave out of the log. Attacks inside the web server's process can leave nothing on the disk
- It knows names and patterns from published reports. Attackers change them
- IIS doesn't log request headers or POST bodies, so commands that were hidden there stay unknown. The same goes for a web shell with a name that nobody has published, unless it was sent `whoami` in the address
- By default, Windows records no started programs, and only those PowerShell scripts that it finds suspicious
- Links from the folder of a site to other folders are named, not followed. Look there yourself

## Good to know
- **Antivirus programs may complain,** because the script holds the words it searches for. Read it before you run it
- **The report is confidential:** it holds addresses, file names and commands. `-HideAddresses` takes out the most important ones; look through it all the same
- The numbers at the end of the console output hold no names and no addresses

## Tests
`tests\Test-Hunt.ps1` builds a made-up server in a temporary folder. It needs no IIS and no administrator, and holds no working attack.

MIT license. By the author of [LogBouncer](https://logbouncer.com/), which watches IIS logs and the Windows Event Log and bans attackers in Windows Firewall.
