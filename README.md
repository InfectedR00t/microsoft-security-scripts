# Microsoft Security Scripts

A collection of PowerShell scripts and KQL queries for day-to-day security work in Microsoft environments: Active Directory, Microsoft Purview and Microsoft Sentinel / Defender XDR.

Every tool lives in its own folder with a README that explains what it does, what it needs and how to run it.

## Tools

| Tool | Folder | Description |
|---|---|---|
| Find-LockoutSource | [ActiveDirectory/Find-LockoutSource](ActiveDirectory/Find-LockoutSource) | Finds the machine responsible for repeated AD account lockouts by correlating 4740/4771/4776/4625 events across all DCs. |

## Repository layout

```
ActiveDirectory/   PowerShell tools for on-premises Active Directory
Purview/           PowerShell tools for Microsoft Purview (compliance, DLP, audit)
KQL/               Hunting and detection queries for Sentinel / Defender XDR
```

## Requirements

- Windows PowerShell 5.1 or PowerShell 7+
- The modules listed in each tool's README (for example RSAT ActiveDirectory or ExchangeOnlineManagement)
- Appropriate read permissions in the target environment. The scripts are read-only unless their README says otherwise.

Always test in a non-production environment first.

## License

Released under the [MIT License](LICENSE).
