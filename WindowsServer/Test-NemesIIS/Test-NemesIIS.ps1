<#
.SYNOPSIS
    Read-only check for NemesIIS (CVE-2026-142748) and iis2bleed (CVE-2026-145705) on an IIS server:
    patch status plus traces of exploitation in the IIS and HTTPERR logs.

.DESCRIPTION
    Changes nothing on the server. Detail results are written to -OutputPath so you can collect them
    (for example with 'getfile' in Defender Live Response).

    Checks:
      - OS build, .NET Framework version, System.Web.dll version, pending reboot
      - December 2026 patch status for both CVEs (CU build + .NET KB per OS/.NET version)
      - Log folders read from applicationHost.config (no WebAdministration module needed)
      - NemesIIS request patterns in the IIS logs since -Since, grouped per source IP and status
      - Hits in the HTTPERR logs (rejected by HTTP.sys before reaching ASP.NET)
      - New or changed .aspx/.ashx/.asmx/.asp files in the web roots and new files in Temporary ASP.NET Files

    Runs in Windows PowerShell 5.1, as administrator or SYSTEM.

.PARAMETER Since
    Start date for the log and file checks. Default: 2026-12-08 (patch release).

.PARAMETER ExcludeCidr
    IPv4 ranges to leave out, for example your own vulnerability scanner.

.PARAMETER OutputPath
    Folder for the CSV detail files.

.EXAMPLE
    .\Test-NemesIIS.ps1
.EXAMPLE
    .\Test-NemesIIS.ps1 -Since 2026-11-01 -ExcludeCidr 203.0.113.0/24
.EXAMPLE
    Invoke-Command -ComputerName web01 -FilePath .\Test-NemesIIS.ps1 -ArgumentList '2026-12-08'
.EXAMPLE
    Defender Live Response (upload to the library first):
      run Test-NemesIIS.ps1 -parameters "-Since 2026-12-08"
      getfile C:\ProgramData\NemesIIS-Check\hits.csv
#>
param(
    [string]$Since = '2026-12-08',
    [string[]]$ExcludeCidr = @(),
    [string]$OutputPath = 'C:\ProgramData\NemesIIS-Check'
)

$ErrorActionPreference = 'SilentlyContinue'
$sinceDt = [datetime]$Since
$null    = New-Item -ItemType Directory -Path $OutputPath -Force
$pattern = 'winsxs|aspnet_webadmin|\(X\(|%E2%80%9[89CD]|%E2%80%A8|%EF%BC%8[27]'

function Test-InCidr([string]$Ip, [string[]]$Cidrs) {
    $addr = $null
    if (-not [System.Net.IPAddress]::TryParse($Ip, [ref]$addr) -or $addr.AddressFamily -ne 'InterNetwork') { return $false }
    $ipBytes = $addr.GetAddressBytes(); [array]::Reverse($ipBytes); $ipInt = [BitConverter]::ToUInt32($ipBytes, 0)
    foreach ($c in $Cidrs) {
        $net, $len = $c.Split('/'); $len = [int]$len
        $nb = ([System.Net.IPAddress]::Parse($net)).GetAddressBytes(); [array]::Reverse($nb); $netInt = [BitConverter]::ToUInt32($nb, 0)
        $mask = [uint32]([math]::Pow(2, 32) - [math]::Pow(2, 32 - $len))
        if (($ipInt -band $mask) -eq ($netInt -band $mask)) { return $true }
    }
    return $false
}

"=== NemesIIS check - $env:COMPUTERNAME - $(Get-Date -Format 'yyyy-MM-dd HH:mm') ==="

# --- Patch status ---------------------------------------------------------------
$cv    = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$build = [int]$cv.CurrentBuild; $ubr = [int]$cv.UBR
$sw    = ((Get-Item "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll").VersionInfo.FileVersion -split ' ')[0]
$rel   = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release
$net   = if ($rel -ge 533320) { '4.8.1' } elseif ($rel -ge 528040) { '4.8' } elseif ($rel -ge 461808) { '4.7.2' } elseif ($rel) { 'older' } else { 'none' }
$net35 = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5').Install -eq 1
$pend  = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
         (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')

# December 2026: minimum build (CU, covers HTTP.sys) and the .NET KB per OS build + .NET version
$minUbr = @{ 14393 = 9782; 17763 = 9623; 20348 = 6016; 26100 = 34029 }
$netKb  = @{ '14393|4.8'='KB5137295'; '17763|4.8'='KB5137289'; '17763|4.7.2'='KB5137290'
             '20348|4.8'='KB5137287'; '20348|4.8.1'='KB5137284'; '26100|4.8.1'='KB5137282' }

$hf   = @(Get-HotFix | ForEach-Object HotFixID)
$hist = @()
try {   # fails over WinRM; Get-HotFix is the fallback
    $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $hist = @($s.QueryHistory(0, $s.GetTotalHistoryCount()) | Where-Object ResultCode -eq 2 | ForEach-Object Title)
} catch {}
function Test-KB($kb) { ($kb -in $hf) -or [bool]($hist | Where-Object { $_ -match $kb }) }

# CVE-2026-145705 (HTTP.sys) is fixed by the CU
$known = $minUbr.ContainsKey($build)
$osOk  = $known -and $ubr -ge $minUbr[$build]
$http  = if (-not $known) { 'UNKNOWN OS - check manually' } elseif ($osOk) { 'PATCHED' } else { "NOT PATCHED (build $build.$ubr, need $build.$($minUbr[$build]))" }

# CVE-2026-142748 (.NET). Server 2016: 3.5 and 4.6.2-4.7.2 are fixed by the CU, 4.8 has its own KB
$kb = $netKb["$build|$net"]
if ($kb) {
    $kbOk = Test-KB $kb
    if ($build -eq 14393 -and -not $osOk) { $dotnet = "NOT PATCHED (CU missing$(if (-not $kbOk) { ", $kb missing" })$(if ($net35) { ', .NET 3.5 present' }))" }
    elseif ($kbOk) { $dotnet = "PATCHED ($kb)" } else { $dotnet = "NOT PATCHED ($kb missing)" }
} elseif ($build -eq 14393 -and $net -ne 'none') {
    $dotnet = if ($osOk) { 'PATCHED (fix is in the CU)' } else { 'NOT PATCHED (fix is in the CU)' }
} else { $dotnet = "UNKNOWN (OS $build / .NET $net) - check manually" }
if ($pend) { $http += ' - REBOOT PENDING'; $dotnet += ' - REBOOT PENDING' }

"OS build       : $build.$ubr"
".NET           : $net ($rel)   System.Web.dll: $sw   .NET 3.5: $(if ($net35) { 'yes' } else { 'no' })"
"Last boot      : $((Get-CimInstance Win32_OperatingSystem).LastBootUpTime)"
"iis2bleed      : $http"
"NemesIIS       : $dotnet"

# --- Log folders from applicationHost.config -------------------------------------
$cfgPath = "$env:windir\System32\inetsrv\config\applicationHost.config"
if (-not (Test-Path $cfgPath)) { "IIS            : not installed - done"; return }
[xml]$cfg = Get-Content $cfgPath -Raw
$sites = $cfg.configuration.'system.applicationHost'.sites
$dirs  = @()
$def   = $sites.siteDefaults.logFile.directory
$dirs += if ($def) { $def } else { '%SystemDrive%\inetpub\logs\LogFiles' }
$sites.site | ForEach-Object { if ($_.logFile.directory) { $dirs += $_.logFile.directory } }
$dirs = $dirs | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Where-Object { Test-Path $_ } | Sort-Object -Unique
"Log folders    : $($dirs -join '; ')"

# --- IIS logs ----------------------------------------------------------------------
# LastWriteTime of an open log file is not updated reliably, so it is only used as a coarse filter
$files = $dirs | ForEach-Object { Get-ChildItem $_ -Recurse -File -Filter '*.log' } | Where-Object LastWriteTime -ge $sinceDt.AddDays(-1)
"Log files      : $(@($files).Count) (since $Since)"

$hits = foreach ($f in $files) {
    $m = Select-String -Path $f.FullName -Pattern $pattern
    if (-not $m) { continue }
    $hdr = Select-String -Path $f.FullName -Pattern '^#Fields:' | Select-Object -Last 1
    if (-not $hdr) { continue }
    $cols = $hdr.Line.Substring(9).Split(' ')
    $ix = @{}; foreach ($c in 'date','time','c-ip','cs-method','cs-uri-stem','sc-status','sc-substatus','time-taken') { $ix[$c] = [array]::IndexOf($cols, $c) }
    foreach ($l in $m) {
        $p  = $l.Line.Split(' ')
        $ip = if ($ix['c-ip'] -ge 0) { $p[$ix['c-ip']] } else { '?' }
        if ($ExcludeCidr -and (Test-InCidr $ip $ExcludeCidr)) { continue }
        $t = "$($p[$ix['date']]) $($p[$ix['time']])"
        if ([datetime]$t -lt $sinceDt) { continue }
        [pscustomobject]@{
            TimeUtc   = $t
            IP        = $ip
            Method    = if ($ix['cs-method'] -ge 0) { $p[$ix['cs-method']] } else { '' }
            Status    = if ($ix['sc-status'] -ge 0) { $p[$ix['sc-status']] } else { '?' }
            SubStatus = if ($ix['sc-substatus'] -ge 0) { $p[$ix['sc-substatus']] } else { '' }
            TimeTaken = if ($ix['time-taken'] -ge 0) { $p[$ix['time-taken']] } else { '' }
            File      = $f.FullName
            Uri       = if ($ix['cs-uri-stem'] -ge 0) { $p[$ix['cs-uri-stem']] } else { '' }
        }
    }
}

"--- NemesIIS requests in IIS logs ---"
if ($hits) {
    $hits | Export-Csv "$OutputPath\hits.csv" -NoTypeInformation -Encoding UTF8
    $sorted = $hits | Sort-Object TimeUtc
    "Requests       : $(@($hits).Count)   first: $($sorted[0].TimeUtc)   last: $($sorted[-1].TimeUtc) (UTC)"
    $hits | Group-Object IP, Status | Sort-Object Count -Descending | ForEach-Object { "  {0,-28} {1,4}x" -f $_.Name, $_.Count }
    $ok  = @($hits | Where-Object Status -eq '200')
    $err = @($hits | Where-Object Status -eq '500')
    if ($ok.Count)      { "VERDICT        : CODE EXECUTION LIKELY - $($ok.Count) request(s) with status 200. Check process data (w3wp -> vbc.exe / cmd.exe) around these times" }
    elseif ($err.Count) { "VERDICT        : REACHED ASP.NET - $($err.Count) request(s) with status 500. Check process data to see if code ran" }
    else                { "VERDICT        : Attempts only (404 = wrong guess, 400 = rejected)" }
    "Details        : $OutputPath\hits.csv"
} elseif (@($files).Count) {
    "VERDICT        : No attempts found"
} else {
    "VERDICT        : No log files since $Since - no traffic or logging disabled"
}

# --- HTTPERR -------------------------------------------------------------------------
$he = Get-ChildItem "$env:windir\System32\LogFiles\HTTPERR" -File -Filter '*.log' | Where-Object LastWriteTime -ge $sinceDt |
      Select-String -Pattern $pattern | Where-Object {
          $ip = ($_.Line -split ' ')[2]
          -not ($ExcludeCidr -and (Test-InCidr $ip $ExcludeCidr)) }
"HTTPERR        : $(@($he).Count) hits (rejected by HTTP.sys, never reached ASP.NET)"

# --- Traces on disk ----------------------------------------------------------------------
$tmp = Get-ChildItem "$env:windir\Microsoft.NET\Framework*\v4.0.30319\Temporary ASP.NET Files" -Recurse -File | Where-Object LastWriteTime -ge $sinceDt
$roots = @("$env:SystemDrive\inetpub")
$sites.site | ForEach-Object {
    $_.application | ForEach-Object { $_.virtualDirectory | ForEach-Object { $roots += [Environment]::ExpandEnvironmentVariables($_.physicalPath) } }
}
$skip = 'WsusContent|SCCMContentLib|SMSPKG|SMS_DP|SMSSIG|ContentLib'   # large content folders, slow and not useful
$web = $roots | Where-Object { $_ -and (Test-Path $_) -and $_ -notmatch $skip } | Sort-Object -Unique |
       ForEach-Object { Get-ChildItem $_ -Recurse -File -Include *.aspx,*.ashx,*.asmx,*.asp } |
       Where-Object { $_.LastWriteTime -ge $sinceDt -or $_.CreationTime -ge $sinceDt }
"Temp ASP.NET   : $(@($tmp).Count) new files since $Since"
"Web scripts    : $(@($web).Count) new/changed since $Since"
if ($tmp) { $tmp | Select-Object LastWriteTime, FullName | Export-Csv "$OutputPath\temp-aspnet.csv" -NoTypeInformation -Encoding UTF8 }
if ($web) {
    $web | Select-Object LastWriteTime, CreationTime, FullName | Export-Csv "$OutputPath\webscripts.csv" -NoTypeInformation -Encoding UTF8
    $web | Select-Object -First 10 | ForEach-Object { "  $($_.LastWriteTime)  $($_.FullName)" }
}
"=== Done ==="
