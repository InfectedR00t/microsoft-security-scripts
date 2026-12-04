# Find-LockoutSource

PowerShell script that finds the machine responsible for repeated Active Directory account lockouts.

It reads event 4740 from the PDC Emulator to confirm the lockouts, then correlates Kerberos (4771), NTLM (4776) and logon failure (4625) events across all domain controllers to find the client that keeps sending a stale password. Typical culprits are mapped drives, scheduled tasks, services, cached credentials on another workstation, or a phone with an old mailbox password.

## Why not just look at 4740?

The 4740 "Caller Computer" is not always the real source. With Kerberos, a bad password on one DC is chained to the PDC Emulator, which then logs the *other DC* as the source. This script excludes all DC names and IPs from the ranking, and separates the cause from the symptom:

| Code | Protocol | Meaning |
|---|---|---|
| `0x18` | Kerberos | Bad password, the **cause** |
| `0x12` | Kerberos | Account already locked, a **symptom** |
| `0xc000006a` | NTLM | Bad password, the **cause** |
| `0xc0000234` | NTLM | Account already locked, a **symptom** |

## Requirements

- Windows PowerShell 5.1 or later
- ActiveDirectory module (RSAT)
- Rights to read the Security log on the domain controllers remotely (for example, membership of *Event Log Readers* on the DCs)
- Audit policy for *Kerberos Authentication Service*, *Credential Validation* and *Logon* failures enabled on the DCs

## Usage

```powershell
# Last 3 days, resolve source IPs to hostnames
.\Find-LockoutSource.ps1 -SamAccountName jdoe -Days 3 -ResolveNames

# Specific DC, export all events to CSV
.\Find-LockoutSource.ps1 -SamAccountName svc-sql -DomainController dc01.contoso.local -ExportCsv .\lockouts.csv
```

| Parameter | Description |
|---|---|
| `-SamAccountName` | The account being locked out (required) |
| `-Days` | Search window in days (default 3) |
| `-DomainController` | DCs to query (default: all DCs in the domain) |
| `-ResolveNames` | Reverse DNS lookup on source IPs |
| `-ExportCsv` | Write all collected events to a CSV file |

## Output

1. Current account state (`LockedOut`, `badPwdCount`, `LastBadPasswordAttempt`, `PasswordLastSet`)
2. A timeline of all matching events
3. **Lockout callers**: grouped 4740 caller computers
4. **Source of bad passwords**: grouped sources with status `0x18` / `0xc000006a`, DCs excluded. This list is usually where you find the answer.

## Notes

- The script is read-only. It changes nothing in AD or on the DCs.
- Querying large Security logs over many days can take a while. Keep `-Days` small, or narrow it down with `-DomainController`.
- If the source is a server, check for stale credentials in services, scheduled tasks, IIS application pools, mapped drives and `cmdkey /list`, as well as for LSA secrets.
