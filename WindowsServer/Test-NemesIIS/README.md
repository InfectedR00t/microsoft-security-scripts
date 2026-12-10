# Test-NemesIIS

Read-only PowerShell check for **NemesIIS (CVE-2026-142748)**, **iis2bleed (CVE-2026-145705)** and the IIS out-of-band fix **CVE-2026-105519** on Windows servers running IIS.

It answers two questions per server:

1. Is it patched for all three CVEs?
2. Was it hit before it was patched?

The script changes nothing on the server. It only reads the registry, IIS configuration and log files, and writes CSV files with details to an output folder.

Background on the vulnerability, what exploitation looks like and how to detect it with Defender: [blog.basten.cloud](https://blog.basten.cloud).

## What it checks

| Area | What |
| --- | --- |
| Patch status | OS build, .NET Framework version, `System.Web.dll` version, .NET 3.5, pending reboot |
| CVE-2026-145705 | Minimum build from the December 2026 cumulative update |
| CVE-2026-142748 | The .NET update for that OS and .NET version (on Server 2016 3.5 and 4.6.2–4.7.2 are fixed by the CU) |
| CVE-2026-105519 | Minimum build from the out-of-band update of 10 December 2026 (Server 2025 Hotpatch included) |
| Fix disabled | Opt-out switches that turn the NemesIIS fix off again, in `machine.config`, `web.config`, `aspnet.config` and the AppContext registry key |
| IIS logs | Log folders read from `applicationHost.config`, NemesIIS request patterns grouped by source IP and status code |
| HTTPERR | Requests rejected by HTTP.sys before they reached ASP.NET |
| Disk | New files in `Temporary ASP.NET Files`, compiled exploit leftovers (`default.aspx.*.compiled`), new or changed `.aspx` / `.ashx` / `.asmx` / `.asp` files in the web roots |

Patterns searched in the logs: `winsxs`, `aspnet_webadmin`, `(X(`, `/.../`, and curly, full-width and line/paragraph separator characters, both URL-encoded (`%E2%80%98`, `%E2%80%99`, `%E2%80%9C`, `%E2%80%9D`, `%E2%80%A8`, `%E2%80%A9`, `%EF%BC%82`, `%EF%BC%87`) and decoded, because IIS often logs them decoded.

## Requirements

- Windows PowerShell 5.1 (not PowerShell 7)
- Run as administrator, or as SYSTEM through Defender Live Response
- Supported builds: Server 2016, 2019, 2022 and 2025. Other builds are reported as `UNKNOWN`.

## Usage

```powershell
# Locally
.\Test-NemesIIS.ps1

# Leave out your own vulnerability scanner
.\Test-NemesIIS.ps1 -ExcludeCidr 203.0.113.0/24

# Remote over WinRM
'web01','web02' | ForEach-Object {
    Invoke-Command -ComputerName $_ -FilePath .\Test-NemesIIS.ps1 -ArgumentList '2026-12-02'
}
```

Defender Live Response (upload the script to the library first, and allow unsigned scripts in the Defender settings):

```
run Test-NemesIIS.ps1 -parameters "-Since 2026-12-02"
getfile C:\ProgramData\NemesIIS-Check\hits.csv
```

### Parameters

| Parameter | Default | Description |
| --- | --- | --- |
| `-Since` | `2026-12-02` | Start date for the log and file checks. 2 December is the day NemesIIS was reported to Microsoft, a few days before the patch and the first exploitation |
| `-ExcludeCidr` | none | IPv4 ranges to leave out, for example your own scanner |
| `-OutputPath` | `C:\ProgramData\NemesIIS-Check` | Folder for the CSV detail files |

## Output

```
=== NemesIIS check - WEB01 - 2026-12-10 22:30 ===
OS build       : 17763.9625
.NET           : 4.7.2 (461814)   System.Web.dll: 4.7.4152.0   .NET 3.5: no
Last boot      : 12/10/2026 21:48:36
iis2bleed      : PATCHED
NemesIIS       : PATCHED (KB5137290)
CVE-2026-105519: PATCHED
Log folders    : C:\inetpub\logs\LogFiles
Fix disabled   : no
Log files      : 10 (since 2026-12-02)
--- NemesIIS requests in IIS logs ---
Requests       : 7   first: 2026-12-09 14:05:31   last: 2026-12-09 14:06:02 (UTC)
  198.51.100.23, 404             5x
  198.51.100.23, 400             2x
VERDICT        : Attempts only (404 = wrong guess, 400 = rejected)
HTTPERR        : 0 hits (rejected by HTTP.sys, never reached ASP.NET)
Temp ASP.NET   : 0 new files since 2026-12-02
Leftovers      : 0 default.aspx.*.compiled under Temporary ASP.NET Files\root
Web scripts    : 0 new/changed since 2026-12-02
=== Done ===
```

Detail files in the output folder, only created when there is something to report:

| File | Content |
| --- | --- |
| `hits.csv` | Every matching IIS log line: time, source IP, method, status, substatus, time-taken, URI |
| `temp-aspnet.csv` | New files in `Temporary ASP.NET Files` |
| `webscripts.csv` | New or changed web scripts in the web roots |

### Reading the verdict

| Status in IIS log | Meaning |
| --- | --- |
| 404 | Wrong WinSxS version guessed, nothing ran |
| 400 | Rejected, typically a patched server |
| 500 | Reached ASP.NET on an unpatched server. Check process data to see if code ran |
| 200 | The page compiled and executed. Treat as code execution |

A 200 means you need process data: look for `w3wp.exe` starting `vbc.exe` and a shell around that time. The command the attacker ran is usually not in the IIS log, because it is sent in a request parameter or header.

`REBOOT PENDING` means the update is installed but not active. The server is still vulnerable until it restarts.

`Fix disabled : YES` means one of the opt-out switches is set to its unsafe value (the actual value is checked, commented-out lines are ignored). The KB looks installed, but the NemesIIS fix is switched off. Treat that server as unpatched.

A `default.aspx.*.compiled` file under `Temporary ASP.NET Files\root` is worth a look. The script tells you whether the Default Web Site has its own `default.aspx`: if it does, the file can be legitimate and you compare timestamps with the IIS log; if it doesn't, it is most likely what is left of a successful exploit.

## Notes

- The `LastWriteTime` of an open IIS log file is not updated reliably. The script selects IIS logs by the date in their file name, reads files without a date (size-based rollover, HTTPERR) completely, and filters every line on its own timestamp.
- WSUS and SCCM content folders under IIS are skipped in the web root scan. Without that the scan can run for a very long time.
- "No log files" does not mean "no attempts". Check whether IIS logging is enabled and where it writes to.
- Requests that come in through a reverse proxy or load balancer show the proxy as the source IP unless `X-Forwarded-For` is logged.
- Run it as administrator. Without admin rights `inetsrv\config` is unreadable and IIS looks absent; the script stops with a message in that case. Started in 32-bit PowerShell, it restarts itself in 64-bit.
- The KB numbers and minimum builds are for the December 2026 updates. A later cumulative update passes the build check, but the .NET check only knows the December KBs: if a newer .NET update replaced it, the script reports it as missing. Check `System.Web.dll` against the patched versions (4.7.4152.0 for 4.7.2, 4.8.4813.0 for 4.8, 4.8.9366.0 for 4.8.1) in that case.

## Disclaimer

Provided as is, without warranty. Test it before you rely on it, and verify findings against your own logs and EDR data.
