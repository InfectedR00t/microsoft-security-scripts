#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Finds the source of account lockouts for an Active Directory user.

.DESCRIPTION
    Retrieves event 4740 (account locked out) from the PDC Emulator and
    correlates events 4771 / 4776 / 4625 across all writable domain
    controllers to identify the source IP / workstation that keeps
    presenting a stale password.

    Status codes (Kerberos):
      0x18  = bad password (pre-authentication failed) -> the CAUSE
      0x12  = account already locked/revoked           -> a SYMPTOM, not the cause
    NTLM: 0xc000006a = bad password, 0xc0000234 = account already locked.

    Run from a management server with the ActiveDirectory module and
    remote Event Log access (WinRM / RPC) to the domain controllers.

.PARAMETER SamAccountName
    The sAMAccountName of the user that is being locked out.

.PARAMETER Days
    How many days back to search. Default: 3.

.PARAMETER DomainController
    Optional list of domain controllers to query. Default: all DCs in the domain.

.PARAMETER ResolveNames
    Perform reverse DNS lookups on source IP addresses in the ranking.

.PARAMETER ExportCsv
    Optional path to export all collected events to CSV.

.EXAMPLE
    .\Find-LockoutSource.ps1 -SamAccountName jdoe -Days 3 -ResolveNames

.EXAMPLE
    .\Find-LockoutSource.ps1 -SamAccountName svc-sql -DomainController dc01.contoso.local -ExportCsv .\lockouts.csv
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SamAccountName,
    [int]$Days = 3,
    [string[]]$DomainController,   # optional; defaults to all DCs
    [switch]$ResolveNames,         # reverse DNS on source IPs in the ranking
    [string]$ExportCsv
)

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$start = (Get-Date).AddDays(-$Days)

$pdc = (Get-ADDomain).PDCEmulator
if (-not $DomainController) {
    $DomainController = (Get-ADDomainController -Filter *).HostName
}

# DC identities (names + IPs) -> excluded from the source ranking.
# Reason: on a bad password the authenticating DC chains the request to the PDCe,
# so the PDCe logs a 4771 with the OTHER DC as 'source'. That is noise, not a client.
$dcIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($d in @($DomainController + $pdc)) {
    [void]$dcIds.Add($d); [void]$dcIds.Add(($d -split '\.')[0])
    try { [System.Net.Dns]::GetHostAddresses($d) | ForEach-Object { [void]$dcIds.Add($_.IPAddressToString) } } catch {}
}

Write-Host "PDC Emulator : $pdc"                                   -ForegroundColor Cyan
Write-Host "DCs          : $($DomainController -join ', ')"        -ForegroundColor Cyan
Write-Host "Window       : last $Days day(s) | user '$SamAccountName'`n" -ForegroundColor Cyan

# Quick sanity check on the account state
try {
    Get-ADUser $SamAccountName -Properties LockedOut, badPwdCount, LastBadPasswordAttempt, lockoutTime, PasswordLastSet |
        Select-Object SamAccountName, LockedOut, badPwdCount, LastBadPasswordAttempt, PasswordLastSet |
        Format-List
} catch { Write-Warning "Get-ADUser: $($_.Exception.Message)" }

# Read a named field from the event XML. NULL-SAFE: an empty field (<Data Name=".." />)
# returns $null instead of a terminating error (which would stop the whole DC pipeline).
function Get-EventField {
    param($WinEvent, [string]$Name)
    $node = ([xml]$WinEvent.ToXml()).Event.EventData.Data | Where-Object { $_.Name -eq $Name }
    if ($node) { [string]$node.'#text' } else { $null }
}
function Format-SourceIp { param([string]$Value) if ($Value) { $Value -replace '^::ffff:', '' } }

$rows = [System.Collections.Generic.List[object]]::new()

# --- 4740 on the PDCe: confirm lockouts + caller computer ----------------
Write-Host "[*] 4740 on $pdc ..." -ForegroundColor Yellow
try {
    Get-WinEvent -ComputerName $pdc -FilterHashtable @{
        LogName = 'Security'; Id = 4740; StartTime = $start } |
    Where-Object { (Get-EventField $_ 'TargetUserName') -eq $SamAccountName } |
    ForEach-Object {
        $rows.Add([pscustomobject]@{
                Time   = $_.TimeCreated; DC = $pdc; Id = 4740; Type = 'LOCKOUT'
                User   = (Get-EventField $_ 'TargetUserName')
                Source = (Get-EventField $_ 'TargetDomainName')   # caller computer
                Status = '' })
    }
} catch { if ($_.Exception.Message -notmatch 'No events were found') { Write-Warning "$pdc/4740: $($_.Exception.Message)" } }

# --- 4771 / 4776 / 4625 across all DCs: the actual source ----------------
foreach ($dc in $DomainController) {
    Write-Host "[*] 4771/4776/4625 on $dc ..." -ForegroundColor Yellow
    try {
        Get-WinEvent -ComputerName $dc -FilterHashtable @{
            LogName = 'Security'; Id = 4771, 4776, 4625; StartTime = $start } |
        Where-Object { (Get-EventField $_ 'TargetUserName') -eq $SamAccountName } |
        ForEach-Object {
            $evt = $_                      # keep a reference: inside switch, $_ becomes the switch value
            switch ([int]$evt.Id) {
                4771 { $src = Format-SourceIp (Get-EventField $evt 'IpAddress'); $st = Get-EventField $evt 'Status' }
                4776 { $src = Get-EventField $evt 'Workstation'; $st = Get-EventField $evt 'Status' }
                4625 { $src = (Format-SourceIp (Get-EventField $evt 'IpAddress')), (Get-EventField $evt 'WorkstationName') -join ' / '
                    $st = Get-EventField $evt 'SubStatus' }
            }
            $rows.Add([pscustomobject]@{
                    Time   = $evt.TimeCreated; DC = $dc; Id = $evt.Id
                    Type   = @{4771 = 'KRB-PREAUTH'; 4776 = 'NTLM'; 4625 = 'LOGON-FAIL' }[[int]$evt.Id]
                    User   = (Get-EventField $evt 'TargetUserName'); Source = $src; Status = $st })
        }
    } catch { if ($_.Exception.Message -notmatch 'No events were found') { Write-Warning "${dc}: $($_.Exception.Message)" } }
}

# --- Output --------------------------------------------------------------
$sorted = $rows | Sort-Object Time
$sorted | Format-Table -AutoSize

function Resolve-Source {
    param([string]$Name)
    if ($ResolveNames -and $Name -match '^\d{1,3}(\.\d{1,3}){3}$') {
        try { $f = (Resolve-DnsName $Name -ErrorAction Stop | Where-Object NameHost | Select-Object -First 1).NameHost
              if ($f) { return "$Name  ($f)" } } catch {}
    }
    return $Name
}

# 1) Lockout callers: 4740 Caller Computer -> the machine that triggered the lock
Write-Host "`n=== Lockout callers (4740 Caller Computer) ===" -ForegroundColor Green
$sorted | Where-Object { $_.Id -eq 4740 -and $_.Source } |
    Group-Object Source | Sort-Object Count -Descending |
    Select-Object @{n='Lockouts';e={$_.Count}}, @{n='Caller';e={$_.Name}} | Format-Table -AutoSize

# 2) Source of BAD passwords (0x18 / 0xc000006a), DC chaining noise excluded
Write-Host "=== Source of bad passwords (status 0x18/0xc000006a, DCs excluded) ===" -ForegroundColor Green
Write-Host "    0x18 = bad password (cause) | 0x12 = account already locked (symptom)" -ForegroundColor DarkGray
$sorted |
    Where-Object { $_.Status -in '0x18', '0xc000006a' -and $_.Source } |
    Where-Object { -not $dcIds.Contains(($_.Source -split '\s')[0]) } |
    Group-Object Source | Sort-Object Count -Descending |
    Select-Object @{n='Count';e={$_.Count}}, @{n='Source';e={ Resolve-Source $_.Name }} | Format-Table -AutoSize

if ($ExportCsv) {
    $sorted | Export-Csv -Path $ExportCsv -NoTypeInformation -Encoding UTF8
    Write-Host "Exported to $ExportCsv" -ForegroundColor Cyan
}
