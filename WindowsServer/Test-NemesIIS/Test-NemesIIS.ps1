<#
.SYNOPSIS
    Read-only check for NemesIIS (CVE-2026-142748), iis2bleed (CVE-2026-145705) and the IIS
    out-of-band fix CVE-2026-105519 on an IIS server: patch status plus traces of exploitation
    in the IIS and HTTPERR logs.

.DESCRIPTION
    Changes nothing on the server. Detail results are written to -OutputPath so you can collect them
    (for example with 'getfile' in Defender Live Response).

    Checks:
      - OS build, .NET Framework version, System.Web.dll version, pending reboot
      - December 2026 patch status: .NET update (8 Dec), cumulative update (8 Dec), IIS out-of-band update (10 Dec)
      - Whether the NemesIIS fix was switched off again (opt-out switches in config files or registry)
      - Log folders read from applicationHost.config (no WebAdministration module needed)
      - NemesIIS request patterns in the IIS logs since -Since, grouped per source IP and status
      - Hits in the HTTPERR logs (rejected by HTTP.sys before reaching ASP.NET)
      - New or changed .aspx/.ashx/.asmx/.asp files in the web roots, new files in Temporary ASP.NET Files
        and compiled exploit leftovers (default.aspx.*.compiled)

    Runs in Windows PowerShell 5.1, as administrator or SYSTEM.

.PARAMETER Since
    Start date for the log and file checks. Default: 2026-12-02, the day NemesIIS was reported
    to Microsoft, which leaves some margin before the patch and the first exploitation.

.PARAMETER ExcludeCidr
    IPv4 ranges to leave out, for example your own vulnerability scanner.

.PARAMETER OutputPath
    Folder for the CSV detail files.

.EXAMPLE
    .\Test-NemesIIS.ps1
.EXAMPLE
    .\Test-NemesIIS.ps1 -Since 2026-11-01 -ExcludeCidr 203.0.113.0/24
.EXAMPLE
    Invoke-Command -ComputerName web01 -FilePath .\Test-NemesIIS.ps1 -ArgumentList '2026-12-02'
.EXAMPLE
    Defender Live Response (upload to the library first):
      run Test-NemesIIS.ps1 -parameters "-Since 2026-12-02"
      getfile C:\ProgramData\NemesIIS-Check\hits.csv
#>
param(
    [string]$Since = '2026-12-02',
    [string[]]$ExcludeCidr = @(),
    [string]$OutputPath = 'C:\ProgramData\NemesIIS-Check'
)
$ExcludeCidr = @($ExcludeCidr -split ',' | Where-Object { $_ })   # also accepts '192.0.2.0/24,198.51.100.0/24'

# In 32-bit PowerShell System32\inetsrv is redirected away (WOW64): restart in 64-bit
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $ps64 = "$env:windir\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
    if (Test-Path $ps64) {
        $a = @('-NoProfile','-ExecutionPolicy','Bypass','-File',$PSCommandPath,'-Since',$Since,'-OutputPath',$OutputPath)
        if ($ExcludeCidr) { $a += '-ExcludeCidr'; $a += ($ExcludeCidr -join ',') }
        & $ps64 @a; return
    }
}
# Without admin rights inetsrv\config is unreadable and IIS looks absent
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Run PowerShell as administrator - without admin rights the result is not reliable." -ForegroundColor Red
    return
}

$ErrorActionPreference = 'SilentlyContinue'
$sinceDt = [datetime]$Since
$null    = New-Item -ItemType Directory -Path $OutputPath -Force
# IIS can log the quotes URL-encoded or already decoded, so both forms are matched
$pattern = 'winsxs|aspnet_webadmin|\(X\(|/\.\.\./|%E2%80%9[89CD]|%E2%80%A[89]|%EF%BC%8[27]|[\u2018\u2019\u201C\u201D\u2028\u2029\uFF02\uFF07]'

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

# CVE-2026-105519 - IIS out-of-band update 10 December 2026 (cumulative, includes the 8 December CU)
$minOob = @{ 14393 = 9784; 17763 = 9625; 20348 = 6019; 26100 = 34034 }
$hotOob = ($build -eq 26100 -and $ubr -ge 33922 -and $ubr -lt 34000)   # Server 2025 Hotpatch (KB5143588)
$oob = if (-not $minOob.ContainsKey($build)) { 'UNKNOWN OS - check manually' }
       elseif ($ubr -ge $minOob[$build] -or $hotOob) { 'PATCHED' }
       else { "NOT PATCHED (build $build.$ubr, need $build.$($minOob[$build]))" }
if ($pend) { $oob += ' - REBOOT PENDING' }
"CVE-2026-105519: $oob"

# Was the NemesIIS fix switched off again? Checked on the actual value, comments are ignored.
# Unsafe: DoNotSanitizeCodeDomPragmaFileName=true, UseLegacySuspiciousPhysicalPathCheck=true,
#         aspnet:RestoreAggressiveCookielessPathRemoval=true, aspnet:CookielessStrictMatchRemoval=false
$unsafeTrue = 'Switch.System.CodeDom.Compiler.DoNotSanitizeCodeDomPragmaFileName', 'Switch.System.Web.UseLegacySuspiciousPhysicalPathCheck'
function Get-OptOutHits([string]$Path) {
    $out = @()
    try { [xml]$x = Get-Content $Path -Raw -ErrorAction Stop } catch { return $out }
    foreach ($n in $x.SelectNodes("//*[local-name()='AppContextSwitchOverrides']")) {
        foreach ($pair in ($n.GetAttribute('value') -split ';')) {
            $k, $v = $pair -split '=', 2
            if ($k -and $v -and $k.Trim() -in $unsafeTrue -and $v.Trim() -eq 'true') { $out += "$Path : $($k.Trim())=true" }
        }
    }
    foreach ($n in $x.SelectNodes("//*[local-name()='appSettings']/*[local-name()='add']")) {
        $k = $n.GetAttribute('key'); $v = $n.GetAttribute('value')
        if ($k -eq 'aspnet:RestoreAggressiveCookielessPathRemoval' -and $v -eq 'true')  { $out += "$Path : $k=true" }
        if ($k -eq 'aspnet:CookielessStrictMatchRemoval'          -and $v -eq 'false') { $out += "$Path : $k=false" }
        # AppContext switch set through appSettings: <add key="AppContext.SetSwitch:Switch.System..." value="true" />
        if ($k -like 'AppContext.SetSwitch:*' -and $k.Substring(21) -in $unsafeTrue -and $v -eq 'true') { $out += "$Path : $k=true" }
    }
    $out
}
$cfgFiles = foreach ($fw in 'Framework','Framework64') {
    "$env:windir\Microsoft.NET\$fw\v4.0.30319\Config\machine.config"
    "$env:windir\Microsoft.NET\$fw\v4.0.30319\Config\web.config"
    "$env:windir\Microsoft.NET\$fw\v4.0.30319\aspnet.config"
}
$optHits = @($cfgFiles | Where-Object { Test-Path $_ } | ForEach-Object { Get-OptOutHits $_ })
foreach ($rk in 'HKLM:\SOFTWARE\Microsoft\.NETFramework\AppContext', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\AppContext') {
    $rp = Get-ItemProperty $rk
    if ($rp) { $optHits += @($rp.PSObject.Properties | Where-Object { $_.Name -in $unsafeTrue -and "$($_.Value)" -eq 'true' } | ForEach-Object { "$rk : $($_.Name) = $($_.Value)" }) }
}

# --- Log folders from applicationHost.config -------------------------------------
$cfgPath = "$env:windir\System32\inetsrv\config\applicationHost.config"
if (-not (Test-Path $cfgPath)) { "IIS            : NOT INSTALLED - NemesIIS, iis2bleed and CVE-2026-105519 do not apply"; "=== Done ==="; return }
[xml]$cfg = Get-Content $cfgPath -Raw
$sites = $cfg.configuration.'system.applicationHost'.sites
$optHits += @($sites.site | ForEach-Object { $_.application } | ForEach-Object { $_.virtualDirectory } |
    ForEach-Object { Join-Path ([Environment]::ExpandEnvironmentVariables($_.physicalPath)) 'web.config' } |
    Where-Object { Test-Path $_ } | Sort-Object -Unique | ForEach-Object { Get-OptOutHits $_ })
"Fix disabled   : $(if ($optHits) { "YES - $($optHits.Count) hit(s), treat this server as UNPATCHED" } else { 'no' })"
$optHits | Select-Object -First 5 | ForEach-Object { "  $_" }
$dirs  = @()
$def   = $sites.siteDefaults.logFile.directory
$dirs += if ($def) { $def } else { '%SystemDrive%\inetpub\logs\LogFiles' }
$sites.site | ForEach-Object { if ($_.logFile.directory) { $dirs += $_.logFile.directory } }
$dirs = $dirs | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Where-Object { Test-Path $_ } | Sort-Object -Unique
"Log folders    : $($dirs -join '; ')"

# --- IIS logs ----------------------------------------------------------------------
# LastWriteTime of an open log file is not updated reliably, so files are selected by the date in the name
# (u_exYYMMDD / u_exYYMMDDHH). Files without a date in the name (size-based rollover) are always read;
# every line is filtered on its own timestamp further down.
$files = $dirs | ForEach-Object { Get-ChildItem $_ -Recurse -File -Filter '*.log' } | Where-Object {
    if ($_.Name -match '^u_ex(\d{6})') {
        $d = [datetime]::MinValue
        if ([datetime]::TryParseExact($Matches[1], 'yyMMdd', $null, 'None', [ref]$d)) { $d -ge $sinceDt.Date.AddDays(-1) } else { $true }
    } else { $true }
}
"Log files      : $(@($files).Count) (since $Since)"

$hits = foreach ($f in $files) {
    $m = Select-String -Path $f.FullName -Pattern $pattern -Encoding UTF8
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
# HTTPERR rolls on size (httperr1.log, httperr2.log ...), so every file is read and each line filtered on its own date
$he = Get-ChildItem "$env:windir\System32\LogFiles\HTTPERR" -File -Filter '*.log' |
      Select-String -Pattern $pattern -Encoding UTF8 | Where-Object {
          $f  = $_.Line -split ' '
          $dt = [datetime]::MinValue
          $inRange = [datetime]::TryParse("$($f[0]) $($f[1])", [ref]$dt) -and $dt -ge $sinceDt
          $inRange -and -not ($ExcludeCidr -and (Test-InCidr $f[2] $ExcludeCidr)) }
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
$compiled = Get-ChildItem "$env:windir\Microsoft.NET\Framework*\v4.0.30319\Temporary ASP.NET Files\root" -Recurse -File -Filter 'default.aspx.*.compiled'
$dwsRoot = $sites.site | Where-Object name -eq 'Default Web Site' | ForEach-Object { $_.application } | Where-Object path -eq '/' |
           ForEach-Object { $_.virtualDirectory } | Where-Object path -eq '/' | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.physicalPath) }
$legitRoot = $dwsRoot -and (Test-Path (Join-Path $dwsRoot 'default.aspx'))
$note = if (-not $compiled) { '' } elseif ($legitRoot) { ' - Default Web Site has its own default.aspx, these can be legitimate: compare the timestamps with the IIS log' } else { ' - no default.aspx in the root of Default Web Site: likely leftover of a successful exploit' }
"Leftovers      : $(@($compiled).Count) default.aspx.*.compiled under Temporary ASP.NET Files\root$note"
$compiled | Select-Object -First 5 | ForEach-Object { "  $($_.LastWriteTime)  $($_.FullName)" }
"Web scripts    : $(@($web).Count) new/changed since $Since"
if ($tmp) { $tmp | Select-Object LastWriteTime, FullName | Export-Csv "$OutputPath\temp-aspnet.csv" -NoTypeInformation -Encoding UTF8 }
if ($web) {
    $web | Select-Object LastWriteTime, CreationTime, FullName | Export-Csv "$OutputPath\webscripts.csv" -NoTypeInformation -Encoding UTF8
    $web | Select-Object -First 10 | ForEach-Object { "  $($_.LastWriteTime)  $($_.FullName)" }
}
"=== Done ==="
