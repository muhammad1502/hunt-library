# Extortion crews tied to The Com move from one stolen identity into Microsoft 365

2026-12-25

**Severity: high.** Active multi-brand extortion that needs one stolen session, not malware, to reach a whole tenant's files.

## What happened

Unit 42 [described two intrusions][1] by extortion crews linked to The Com, a loose criminal community. In the first, attackers used passkey-themed phishing to steal session tokens, [added their own Microsoft Authenticator devices][1] and gave a contractor account admin rights over an executive's OneDrive and SharePoint. A script then [read the files in bulk][1] with python-requests. In the second, attackers [loaded a malicious browser extension][1] on a workstation and tried to use the stolen sessions against Microsoft 365. Google tracks overlapping activity as UNC6671 and [ties it to the BlackFile, Redact, Pink, Helix and Falcon brands][2]. Google reports [initial demands of 1 to 3 million US dollars or more][2].

## Who is at risk

- Organizations that use Microsoft 365 with sign-in methods that can be phished. Google also reports [data theft from Okta environments][2].
- Financial services, healthcare, high technology, manufacturing, and professional and legal services are [the sectors Unit 42 names][1].
- Staff who can be reached on personal phones, because callers [pose as the IT helpdesk][2].

No product flaw is involved. Unit 42 says the crew [misused normal admin features with stolen credentials][1].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1566.004 | Phishing: Spearphishing Voice | Calls that pose as the IT helpdesk |
| T1557 | Adversary-in-the-Middle | Proxy pages capture passwords and MFA tokens |
| T1539 | Steal Web Session Cookie | Browser extension collects cookies and tokens |
| T1078.004 | Valid Accounts: Cloud Accounts | Real accounts used against Microsoft 365 |
| T1550.001 | Use Alternate Authentication Material: Application Access Token | Stolen OAuth tokens used from remote servers |
| T1550.004 | Use Alternate Authentication Material: Web Session Cookie | Stolen sessions replayed through VPN addresses |
| T1556.006 | Modify Authentication Process: Multi-Factor Authentication | Attacker adds an Authenticator device |
| T1098.003 | Account Manipulation: Additional Cloud Roles | Site collection admin right over another user's files |
| T1558.002 | Steal or Forge Kerberos Tickets: Silver Ticket | Forged ticket for a contractor workstation |
| T1550.002 | Use Alternate Authentication Material: Pass the Hash | Ticket requested with a stolen NTLM hash |
| T1534 | Internal Spearphishing | Phishing sent from a stolen mailbox |
| T1176.001 | Software Extensions: Browser Extensions | Extension unpacked and loaded by hand in Edge |
| T1213.002 | Data from Information Repositories: Sharepoint | Bulk reads of SharePoint and OneDrive |
| T1070.008 | Indicator Removal: Clear Mailbox Data | Security notices deleted from the mailbox |
| T1657 | Financial Theft | Payment demanded to keep data private |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. They come from Unit 42's [December report][1] and [August list][3], and from [Google's August report][2]. Google warns that most addresses are [commercial VPN exits and that domains are used within minutes][2] of registration, so use them to look back, not to block.

## Hunts

### H1: MFA method added within an hour of the first sign-in from an address

**Hypothesis.** The attacker signs in with a stolen session from a new address and quickly adds a device to keep access.

**Data source.** Entra ID sign-in and audit logs from the Azure integration. Fields: `azure.signinlogs.properties.user_principal_name`, `azure.auditlogs.operation_name`, `source.ip`.

```esql
FROM logs-azure.signinlogs-*, logs-azure.auditlogs-*
| WHERE @timestamp > NOW() - 30 days AND source.ip IS NOT NULL
| EVAL account = TO_LOWER(COALESCE(azure.signinlogs.properties.user_principal_name, azure.auditlogs.properties.initiated_by.user.userPrincipalName)),
       signin_time = CASE(azure.signinlogs.properties.user_principal_name IS NOT NULL AND TO_LOWER(event.outcome) == "success", @timestamp, null),
       added_time = CASE(azure.auditlogs.operation_name == "User registered security info" AND TO_LOWER(event.outcome) == "success", @timestamp, null)
| WHERE account IS NOT NULL
| STATS first_signin = MIN(signin_time), method_added = MIN(added_time),
        countries = VALUES(source.geo.country_name), networks = VALUES(source.as.organization.name),
        agents = VALUES(user_agent.original) BY account, source.ip
| EVAL minutes = DATE_DIFF("minutes", first_signin, method_added)
| WHERE minutes >= 0 AND minutes <= 60
| SORT method_added DESC
```

KQL, to list every added method:

```kql
azure.auditlogs.operation_name : "User registered security info"
```

**False positives and tuning.** New staff and people with a new phone at home look the same. Close the ones that match a joiner record or a helpdesk ticket. Look first at countries and networks the user has never used. "First" means first in the 30 days searched, so keep the window long.

**Rating.** Confidence medium, noise medium, cost low.

### H2: One address adds MFA methods for several accounts

**Hypothesis.** One operator sets up MFA for unrelated employees. Unit 42 saw [exactly this pattern][1].

**Data source.** Entra ID audit logs. Fields: `azure.auditlogs.operation_name`, `azure.auditlogs.properties.initiated_by.user.userPrincipalName`, `source.ip`.

```esql
FROM logs-azure.auditlogs-*
| WHERE @timestamp > NOW() - 30 days
  AND azure.auditlogs.operation_name == "User registered security info"
| EVAL account = TO_LOWER(azure.auditlogs.properties.initiated_by.user.userPrincipalName),
       address = COALESCE(TO_STRING(source.ip), azure.auditlogs.properties.initiated_by.user.ipAddress)
| STATS accounts = COUNT_DISTINCT(account), names = VALUES(account),
        methods = VALUES(azure.auditlogs.properties.result_reason),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY address
| WHERE accounts >= 2
| SORT accounts DESC
```

**False positives and tuning.** Office and VPN exit addresses will show up. Exclude your own with `CIDR_MATCH` on `source.ip`. This hunt needs counting, so there is no KQL version.

**Rating.** Confidence medium, noise medium, cost low.

### H3: Script reads many SharePoint or OneDrive files

**Hypothesis.** A stolen identity is used by a script to copy files.

**Data source.** Microsoft 365 audit log. Fields: `event.action`, `event.provider`, `user_agent.original`, `o365.audit.ObjectId`. Microsoft notes that [FileAccessed is not logged again for five minutes][4] for the same user and file, so the query counts distinct files.

```esql
FROM logs-o365.audit-*
| WHERE @timestamp > NOW() - 30 days
  AND event.provider IN ("SharePoint", "OneDrive")
  AND event.action IN ("FileAccessed", "FileDownloaded")
| EVAL agent = TO_LOWER(user_agent.original)
| WHERE agent RLIKE """.*(python-requests|python/|aiohttp|go-http-client|windowspowershell|curl/).*"""
| STATS files = COUNT_DISTINCT(o365.audit.ObjectId), events = COUNT(*), sites = COUNT_DISTINCT(o365.audit.SiteUrl),
        agents = VALUES(user_agent.original), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
    BY user.id, source.ip, hour = BUCKET(@timestamp, 1 hour)
| WHERE files >= 50
| SORT files DESC
```

```kql
event.provider : ("SharePoint" or "OneDrive") and event.action : ("FileAccessed" or "FileDownloaded") and user_agent.original : (*python-requests* or *aiohttp* or *Go-http-client* or *WindowsPowerShell*)
```

Sigma: [h3_m365_script_file_access.yml](sigma/h3_m365_script_file_access.yml)

**False positives and tuning.** Backup, migration and reporting tools can match. Exclude them by `user.id` together with `source.ip`, never by user agent alone. Lower the limit of 50 files for executives and legal staff. An attacker can fake a browser user agent, so also review the users with the most files without the agent filter.

**Rating.** Confidence medium, noise medium, cost low.

### H4: Site admin rights or content search from an address new to the user

**Hypothesis.** The attacker gives an account rights over someone else's files, or uses content search to find data.

**Data source.** Microsoft 365 audit log. Fields: `event.action`, `user.id`, `source.ip`. The action names are in Microsoft's lists of [audit activities][4] and [eDiscovery activities][5].

```esql
FROM logs-o365.audit-*
| WHERE @timestamp > NOW() - 30 days AND source.ip IS NOT NULL
| EVAL sensitive = CASE(event.action IN ("SiteCollectionAdminAdded", "SearchCreated", "SearchStarted", "SearchExported", "SearchExportDownloaded"), 1, 0)
| STATS first_seen = MIN(@timestamp), sensitive_events = SUM(sensitive),
        first_sensitive = MIN(CASE(sensitive == 1, @timestamp, null)),
        actions = VALUES(CASE(sensitive == 1, event.action, null)),
        targets = VALUES(CASE(sensitive == 1, o365.audit.ObjectId, null)),
        agents = VALUES(user_agent.original) BY user.id, source.ip
| WHERE sensitive_events > 0
| EVAL hours_since_first_use = DATE_DIFF("hours", first_seen, first_sensitive)
| WHERE hours_since_first_use <= 24
| SORT first_sensitive DESC
```

```kql
event.action : ("SiteCollectionAdminAdded" or "SearchCreated" or "SearchStarted" or "SearchExported" or "SearchExportDownloaded")
```

Sigma: [h4_m365_site_admin_added.yml](sigma/h4_m365_site_admin_added.yml)

**False positives and tuning.** Admins who travel or change VPN exits will match. Confirm each hit against a ticket, since these actions are rare in most tenants. A right given over an executive's site is urgent.

**Rating.** Confidence medium, noise low, cost low.

### H5: RC4 ticket requests that suggest a stolen NTLM hash

**Hypothesis.** A user who normally gets AES tickets gets one with RC4, because the request was made with an NTLM hash.

**Data source.** Domain controller Security log, event 4768. Fields: `winlog.event_data.TicketEncryptionType`, `winlog.event_data.TargetUserName`, `source.ip`. Microsoft lists [0x17 as RC4-HMAC][6].

```esql
FROM logs-system.security-*, logs-windows.forwarded-*
| WHERE @timestamp > NOW() - 30 days AND event.code == "4768"
  AND winlog.event_data.Status == "0x0"
  AND NOT winlog.event_data.TargetUserName LIKE "*$"
| EVAL rc4 = CASE(winlog.event_data.TicketEncryptionType == "0x17", 1, 0)
| STATS rc4_requests = SUM(rc4), all_requests = COUNT(*),
        rc4_sources = VALUES(CASE(rc4 == 1, TO_STRING(source.ip), null)),
        first_rc4 = MIN(CASE(rc4 == 1, @timestamp, null)) BY winlog.event_data.TargetUserName
| WHERE rc4_requests > 0 AND rc4_requests < all_requests
| SORT first_rc4 DESC
```

```kql
event.code : "4768" and winlog.event_data.Status : "0x0" and winlog.event_data.TicketEncryptionType : "0x17" and not winlog.event_data.TargetUserName : *$
```

Sigma: [h5_rc4_tgt_request.yml](sigma/h5_rc4_tgt_request.yml)

**False positives and tuning.** The ES|QL version leaves out accounts that only ever use RC4. In domains with many old systems, start with admins and executives. An attacker who holds AES keys will not show up here. This hunt does not find Silver Tickets, because a forged service ticket never reaches the domain controller.

**Rating.** Confidence medium, noise medium, cost low.

### H6: Browser extension unpacked by hand after a ZIP download

**Hypothesis.** The attacker saves a ZIP file with the browser, unpacks it in Explorer and loads it as an extension.

**Data source.** Elastic Defend file events on Windows. Fields: `file.path`, `process.name`, `host.name`.

```esql
FROM logs-endpoint.events.file-*
| WHERE @timestamp > NOW() - 30 days AND host.os.type == "windows"
| EVAL path = TO_LOWER(file.path), writer = TO_LOWER(process.name)
| EVAL zip_time = CASE(writer IN ("msedge.exe", "chrome.exe", "brave.exe") AND path RLIKE """.*\\downloads\\.*\.zip""", @timestamp, null),
       manifest_time = CASE(writer IN ("explorer.exe", "7zg.exe", "winrar.exe") AND path RLIKE """.*\\users\\.*\\manifest\.json""", @timestamp, null)
| WHERE zip_time IS NOT NULL OR manifest_time IS NOT NULL
| STATS zip_saved = MIN(zip_time), manifest_written = MAX(manifest_time), paths = VALUES(file.path) BY host.name, user.name
| EVAL minutes = DATE_DIFF("minutes", zip_saved, manifest_written)
| WHERE minutes >= 0 AND minutes <= 60
| SORT manifest_written DESC
```

**False positives and tuning.** Web developers and unpacked installers also contain `manifest.json`. Exclude developer computers by `host.name`. Extensions from a store are written by the browser itself and do not match. This hunt needs two events in order, so there is no KQL version.

**Rating.** Confidence low, noise medium, cost medium.

### H7: Lookups of passkey or SSO themed subdomains

**Hypothesis.** An employee opened a phishing page on a domain that is not in any list yet. The crews put [the victim's name in front of a generic root][2].

**Data source.** DNS events. Fields: `dns.question.name`, `host.name`.

```esql
FROM logs-endpoint.events.network-*, logs-network_traffic.dns-*
| WHERE @timestamp > NOW() - 60 days
| EVAL query = TO_LOWER(dns.question.name)
| WHERE query RLIKE """[a-z0-9-]+\.([a-z0-9-]*passkeys?[a-z0-9-]*|(setup|add|enroll|create|register)-?(sso|mfa|2fa)[a-z0-9-]*)\.com"""
| STATS lookups = COUNT(*), hosts = COUNT_DISTINCT(host.name), host_names = VALUES(host.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY query
| WHERE hosts <= 5
| SORT first_seen DESC
```

**False positives and tuning.** Real identity vendors use similar names. Exclude the ones your company uses. Your company name in the subdomain is a strong sign. KQL cannot run this pattern on a keyword field, so there is no KQL version.

**Rating.** Confidence medium, noise medium, cost high.

### H8: Published indicators

**Hypothesis.** A known address touched the tenant, or a host looked up a known domain.

**Data source.** Microsoft 365, Entra ID and DNS events. Fields: `source.ip`, `dns.question.name`.

```esql
FROM logs-o365.audit-*, logs-azure.signinlogs-*, logs-azure.auditlogs-*, logs-endpoint.events.network-*, logs-network_traffic.dns-*
| WHERE @timestamp > NOW() - 180 days
| EVAL address = REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1"),
       domain = REPLACE(TO_LOWER(dns.question.name), """^(.*\.)?([a-z0-9-]+)\.([a-z]+)$""", "$2[.]$3")
| WHERE address IN ("179.43.185[.]226", "72.128.36[.]36", "213.210.58[.]97")
  OR domain IN (
    "itkeyhelp[.]com", "passkeyhelpdesk[.]com", "addssopasskey[.]com", "createssopasskey[.]com", "portalpasskey[.]com",
    "passkeyms[.]com", "mysecurepasskey[.]com", "passkeydeploy[.]com", "oskeysync[.]com", "keysyncos[.]com",
    "setupsso[.]com", "idokta[.]com", "passkeyuser[.]com", "passkeyportal[.]com", "passkeyconnect[.]com")
| STATS events = COUNT(*), users = VALUES(user.id), hosts = VALUES(host.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY address, domain
| SORT first_seen
```

**False positives and tuning.** The addresses may now belong to someone else, so check the date and the account together. The query defangs the log value before it compares, so you can paste it as it is.

**Rating.** Confidence low, noise medium, cost high.

## Triage

1. Call the user on a known number. Ask about recent helpdesk calls, passkey requests and new devices. Do not use email or chat, because the attacker may read them.
2. List all sign-ins for the account in the last 30 days by address, country and client.
3. Check what the same address did with other accounts (H2 and H8).
4. Review site admin changes and content searches (H4), and undo the ones nobody can explain.
5. Measure the data loss: list the files from H3 and rank them by sensitivity.
6. Search the mailbox for sent phishing and for deleted security notices. Google saw crews [delete password reset and MFA alerts][2].

## Containment

1. Remove every authentication method added in that period, revoke all sessions and refresh tokens, then reset the password.
2. If H5 or H6 also match, treat the workstation and its computer account as compromised, and rebuild it.
3. Block the domains and addresses in [iocs.csv](iocs.csv) at DNS, the proxy and the firewall.

## Hardening

- Require [phishing-resistant sign-in][2], such as FIDO2 keys, passkeys or Windows Hello for Business.
- Require a managed device or a trusted network before a user can add an authentication method.
- Allow access to Microsoft 365 only from managed devices, and turn on token protection where your license includes it.
- Allow only approved browser extensions, and turn off developer mode in managed browsers.
- Alert on every new site collection administrator and every new content search.
- Give the helpdesk a call-back rule: staff hang up and call the published number.
- Limit RC4 in Kerberos to the few systems that still need it.

## References

1. [The Com's Identity-Centric Extortion Operations Are Using Cloud-Enabled Lateral Movement][1], Unit 42, 2026-12-18
2. [UNC6671 Rebrands: Multi-Brand Vishing Extortion Targets Financial Services and Enterprise Cloud Environments][2], Google Threat Intelligence Group, 2026-08-06
3. [New Passkey-Themed Subdomains Target Numerous Industries][3], Unit 42, 2026-08-27
4. [Audit log activities][4], Microsoft, undated
5. [Search for eDiscovery activities in the audit log][5], Microsoft, undated
6. [4768(S, F): A Kerberos authentication ticket (TGT) was requested][6], Microsoft, undated

[1]: https://unit42.paloaltonetworks.com/identity-extortion-cloud-lateral-movement/
[2]: https://cloud.google.com/blog/topics/threat-intelligence/unc6671-targets-financial-services-and-enterprise-cloud-environments
[3]: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-08-27-New-Passkey-Themed-Subdomains-Target-Numerous-Industries.txt
[4]: https://learn.microsoft.com/en-us/purview/audit-log-activities
[5]: https://learn.microsoft.com/en-us/purview/ediscovery-search-for-activities-in-the-audit-log
[6]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768
