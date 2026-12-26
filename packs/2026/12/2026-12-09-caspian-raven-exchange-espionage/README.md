# Caspian Raven: Word template macros, SSH tunnels and Exchange mailbox theft

2026-12-09

**Severity: high.** Likely state-aligned espionage against energy, defense and government networks, with bulk mailbox theft and tunnels that survive reboots.

## What happened

Check Point Research [describes Caspian Raven][1], an espionage actor that targets government, energy, defense and aviation organizations around the Caspian region, mainly in Kazakhstan and Uzbekistan. It gets in by [password spraying edge devices and OWA servers and by spear-phishing][1], then uses Plink reverse SSH tunnels and later a cloudflared service to keep access. One phishing document [saves a copy of itself as a template in the Word startup folder][1], so on the next Word start it sends host details to a list of 96 news-like hosts and waits for VBA code in the reply. Check Point assesses that the main goal is [mail from Microsoft Exchange][1], which a Python script downloads over EWS with stolen NT hashes. Evidence on the actor's servers suggests a Russian-speaking operator, and the document [shares persistence and response-check techniques with TAG-110 templates][1], a group that overlaps with UAC-0063, which CERT-UA links to APT28 with medium confidence.

## Who is at risk

- Government, energy, defense and aviation organizations in Kazakhstan and Uzbekistan, with gas and mining companies prominent, and targets in [Armenia, Georgia, Azerbaijan and Türkiye][1].
- Organizations with internet-facing FortiGate firewalls, SSL VPN gateways or OWA, which the actor [targets with password spraying][1]. Probes also reached VPNs and Microsoft 365 accounts in [Pakistan, Bangladesh and Bhutan][1].
- Workstations on Office builds that still let a user enable macros in documents from the internet. The affected hosts [ran a July 2021 Office 16.0 build][1].
- On-premises Exchange that accepts NTLM for EWS, because the mailbox downloader [signs in with an NT hash instead of a password][1].
- Partners and colleagues of victims, because compromised mailboxes are [likely used to send follow-on phishing][1].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1566.001 | Phishing: Spearphishing Attachment | Word document with a VBA macro |
| T1204.002 | User Execution: Malicious File | Recipient selects Enable Content |
| T1059.005 | Command and Scripting Interpreter: Visual Basic | Macro runs VBA code sent by the server |
| T1137.001 | Office Application Startup: Office Template Macros | Document saved as a template in the Word startup folder |
| T1071.001 | Application Layer Protocol: Web Protocols | HTTP requests with host details in the headers |
| T1059.003 | Command and Scripting Interpreter: Windows Command Shell | Word starts a hidden cmd.exe that runs Plink |
| T1105 | Ingress Tool Transfer | Word writes Plink to C:\ProgramData |
| T1572 | Protocol Tunneling | Plink reverse SSH tunnel on port 443 and Cloudflare Tunnel |
| T1543.003 | Create or Modify System Process: Windows Service | cloudflared installed as a service |
| T1046 | Network Service Discovery | SMB probing of the local network segment |
| T1110.003 | Brute Force: Password Spraying | Omnispray against OWA and Microsoft 365 |
| T1133 | External Remote Services | Access through FortiGate SSL VPN gateways |
| T1550.002 | Use Alternate Authentication Material: Pass the Hash | EWS sign-in with an empty LM hash and a stolen NT hash |
| T1114.002 | Email Collection: Remote Email Collection | download.py saves Inbox, Sent, Trash, Junk and Drafts as .eml files |
| T1534 | Internal Spearphishing | Compromised mailboxes likely used for follow-on lures |
| T1090.003 | Proxy: Multi-hop Proxy | Up to three VPS hops before the target |
| T1595.002 | Active Scanning: Vulnerability Scanning | IP camera in Kyiv probed for an authentication bypass |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. They come from [Check Point Research][1]. The Plink and cloudflared hashes and the Starlink address are marked benign in the report, so they are listed for context and left out of H7. The report gives no role for four of the addresses.

## Hunts

H1 to H4 need Elastic Defend or Sysmon on workstations. H5 and H6 need IIS logs and the Security log from Exchange servers.

### H1: File written to the Word startup folder

**Hypothesis.** A macro saved the phishing document as a template in `%APPDATA%\Microsoft\Word\STARTUP` so that it runs each time Word starts.

**Data source.** Elastic Defend file events or Sysmon event 11. Fields: `file.path`, `process.name`, `host.name`, `user.name`.

```esql
FROM logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(file.path), writer = TO_LOWER(process.name)
| WHERE path RLIKE """.*\\microsoft\\word\\startup\\[^\\]+"""
| EVAL by_word = CASE(writer == "winword.exe", 1, 0)
| STATS files = COUNT_DISTINCT(path), paths = VALUES(file.path), writers = VALUES(process.name),
        written_by_word = MAX(by_word), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT written_by_word DESC, first_seen
```

```kql
file.path : (*Microsoft*Word*STARTUP* or *Microsoft*Word*Startup*)
```

Sigma: [h1_word_startup_template.yml](sigma/h1_word_startup_template.yml)

**False positives and tuning.** Some add-ins, such as reference managers, install templates in this folder. Their installer writes them, not Word, so rows with `written_by_word` set to 1 come first. Check every new file in the folder against software you deploy.

**Rating.** Confidence medium, noise medium, cost medium.

### H2: Word starts a shell, or a tunnel client is set up

**Hypothesis.** The macro wrote Plink and started it through a hidden shell to open a reverse SSH tunnel, and the operator later installed cloudflared as a service.

**Data source.** Elastic Defend process events or Sysmon event 1. Fields: `process.parent.name`, `process.name`, `process.command_line`.

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL parent = TO_LOWER(process.parent.name), name = TO_LOWER(process.name), cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    parent == "winword.exe" AND name IN ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"), "Word started a shell",
    cmd RLIKE """.*(plink|ssh)(\.exe)?.* -r +[0-9.:]*[0-9]+:[^ ]+:[0-9]+.*""", "reverse SSH port forward",
    cmd RLIKE """.*\\programdata\\plink\.exe.*""", "Plink in ProgramData",
    cmd RLIKE """.*plink(\.exe)?.* -pw .*""", "Plink with a password on the command line",
    cmd RLIKE """.*cloudflared(\.exe)?\"? +(service +install|tunnel +run +--token) .*""", "cloudflared tunnel set up with a token",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line),
        parents = VALUES(process.parent.name), first_seen = MIN(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
(process.parent.name : ("WINWORD.EXE" or "winword.exe") and process.name : ("cmd.exe" or "powershell.exe" or "wscript.exe" or "mshta.exe")) or process.command_line : (*plink*-R* or *cloudflared*service*install*)
```

Sigma: [h2_word_shell_and_tunnels.yml](sigma/h2_word_shell_and_tunnels.yml)

**False positives and tuning.** Word rarely starts a shell. Check any such row with its command line. IT teams may run cloudflared as an approved connector, so exclude those hosts by `host.name`. Plink with `-R` or `-pw` on a workstation is unusual; the report saw remote ports 10000 and 10001 forwarded to `127.0.0.1:8080`.

**Rating.** Confidence medium, noise medium, cost medium.

### H3: Word looks up many unknown hosts in a few minutes

**Hypothesis.** The template macro tries a list of news-like hosts in turn for about a minute after Word starts, until one answers with the `@--@` marker.

**Data source.** Elastic Defend DNS events or Sysmon event 22. Fields: `process.name`, `dns.question.name`.

```esql
FROM logs-endpoint.events.network-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days AND TO_LOWER(process.name) == "winword.exe" AND dns.question.name IS NOT NULL
| EVAL query = TO_LOWER(dns.question.name)
| WHERE NOT query RLIKE """(.*\.)?(microsoft|office|office365|officeapps|live|msn|windows|bing|sharepoint|skype|azure|microsoftonline|msftauth|msauth|digicert|akamaized|azureedge|outlook|onenote)\.(com|net)"""
| STATS lookups = COUNT(*), domains = COUNT_DISTINCT(query), names = VALUES(query),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name, window = BUCKET(@timestamp, 5 minutes)
| WHERE domains >= 5
| SORT domains DESC
```

**False positives and tuning.** Documents with many linked images or online templates can trigger lookups. Add the domains your templates use to the exclusion list. The marker and the headers are only visible with a TLS-inspecting proxy, so this hunt relies on volume. There is no KQL version because it needs counting.

**Rating.** Confidence low, noise high, cost high.

### H4: Workstation probes SMB across its network

**Hypothesis.** After the tunnel was up, the operator scanned the same network segment for SMB services.

**Data source.** Elastic Defend network events or Sysmon event 3. Fields: `destination.ip`, `destination.port`, `host.name`.

```esql
FROM logs-endpoint.events.network-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days AND destination.port IN (139, 445)
  AND CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
| STATS connections = COUNT(*), targets = COUNT_DISTINCT(destination.ip), processes = VALUES(process.name),
        first_seen = MIN(@timestamp) BY host.name, source.ip, window = BUCKET(@timestamp, 10 minutes)
| WHERE targets >= 20
| SORT targets DESC
```

**False positives and tuning.** Vulnerability scanners, inventory tools and backup servers reach many SMB hosts. Exclude them by `host.name`. A user workstation with 20 or more targets in 10 minutes needs a look. This hunt needs counting, so there is no KQL version.

**Rating.** Confidence low, noise medium, cost high.

### H5: Scripted or bulk EWS access on Exchange

**Hypothesis.** A Python script built on exchangelib downloaded mailboxes in bulk over Exchange Web Services.

**Data source.** IIS logs from Exchange servers. Fields: `url.path`, `user_agent.original`, `user.name`, `source.ip`.

```esql
FROM logs-iis.access-*
| WHERE @timestamp > NOW() - 60 days AND TO_LOWER(url.path) LIKE "/ews/*"
| EVAL agent = TO_LOWER(user_agent.original)
| EVAL script = CASE(agent RLIKE """.*(exchangelib|python|go-http-client|curl/|libwww|java/).*""", 1, 0)
| STATS requests = COUNT(*), script_requests = SUM(script), accounts = COUNT_DISTINCT(user.name),
        names = VALUES(user.name), agents = VALUES(user_agent.original),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip, hour = BUCKET(@timestamp, 1 hour)
| WHERE script_requests > 0 OR accounts >= 5
| SORT script_requests DESC, accounts DESC
```

```kql
url.path : (/EWS/* or /ews/*) and user_agent.original : (*exchangelib* or *python*)
```

Sigma: [h5_scripted_ews_access.yml](sigma/h5_scripted_ews_access.yml)

**False positives and tuning.** The library and Python clients send their own user agent unless the author changes it, so also watch the `accounts` count: one address that reads five or more mailboxes in an hour is rare outside migration and archive tools. Exclude those by `source.ip` after you confirm them. Mobile and Mac mail clients behind one NAT address can also pass five accounts.

**Rating.** Confidence medium, noise medium, cost high.

### H6: One address uses NTLM for many accounts or sprays passwords

**Hypothesis.** The mailbox downloader signs in with stolen NT hashes over NTLM for many users from one machine. The actor also sprays OWA logins with passwords.

**Data source.** Security log on Exchange servers, events 4624 and 4625. Fields: `source.ip`, `winlog.event_data.TargetUserName`, `winlog.event_data.AuthenticationPackageName`, `winlog.event_data.LogonType`.

```esql
FROM logs-system.security-*, logs-windows.forwarded-*
| WHERE @timestamp > NOW() - 60 days AND event.code IN ("4624", "4625") AND source.ip IS NOT NULL
| EVAL account = TO_LOWER(winlog.event_data.TargetUserName)
| WHERE NOT account LIKE "*$" AND NOT account IN ("anonymous logon", "-")
| EVAL ntlm_account = CASE(event.code == "4624" AND winlog.event_data.AuthenticationPackageName == "NTLM" AND winlog.event_data.LogonType == "3", account, null),
       failed_account = CASE(event.code == "4625", account, null)
| STATS ntlm_accounts = COUNT_DISTINCT(ntlm_account), failed_accounts = COUNT_DISTINCT(failed_account),
        ntlm_names = VALUES(ntlm_account), servers = VALUES(host.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip, hour = BUCKET(@timestamp, 1 hour)
| WHERE ntlm_accounts >= 5 OR failed_accounts >= 15
| SORT ntlm_accounts DESC, failed_accounts DESC
```

**False positives and tuning.** Load balancers, reverse proxies and Exchange servers talking to each other sign in for many users. Exclude them by address after you confirm their role, and check whether your load balancer keeps the client address. Raise the limits in large sites. This hunt needs counting, so there is no KQL version.

**Rating.** Confidence low, noise medium, cost low.

### H7: Published indicators

**Hypothesis.** A host contacted known infrastructure or holds a file from the campaign.

**Data source.** Endpoint, IIS and firewall logs. Fields: `source.ip`, `destination.ip`, `dns.question.name`, `process.hash.md5`, `file.hash.md5`.

```esql
FROM logs-endpoint.events.*, logs-windows.sysmon_operational-*, logs-iis.access-*, logs-fortinet_fortigate.log-*, logs-panw.panos-*, logs-cisco_asa.log-*
| WHERE @timestamp > NOW() - 60 days
| EVAL src = REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1"),
       dst = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1"),
       domain = REPLACE(TO_LOWER(COALESCE(dns.question.name, destination.domain, url.domain)), """^(.*\.)?([a-z0-9-]+)\.([a-z]+)$""", "$2[.]$3"),
       md5 = COALESCE(process.hash.md5, file.hash.md5)
| WHERE src IN ("5.180.20[.]229", "45.11.181[.]125", "185.32.124[.]201", "185.120.78[.]88", "143.20.97[.]146", "46.30.188[.]124")
  OR dst IN ("5.180.20[.]229", "45.11.181[.]125", "185.32.124[.]201", "185.120.78[.]88", "143.20.97[.]146", "46.30.188[.]124")
  OR domain == "regiontoday[.]com"
  OR md5 IN ("5dfa47b84bb4738e7ec7b38c9bf853bb", "4cd50ab93b32ec271abf5d7248a31d8f")
| STATS events = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, src, dst, domain, md5
| SORT first_seen
```

**False positives and tuning.** The query defangs the log value before it compares, so you can paste it as it is. VPS addresses change hands: check the date of any match. The report gives only one of the 96 macro hosts, so a miss here does not clear a host.

**Rating.** Confidence medium, noise low, cost high.

## Triage

1. On a host that matches H1 or H2, copy every file in `%APPDATA%\Microsoft\Word\STARTUP` and the phishing email before anything is cleaned.
2. Look for `C:\ProgramData\plink.exe`, files under `C:\ProgramData\temp`, and a cloudflared service. Keep the tunnel token from the service command line: it holds the account tag and the tunnel ID.
3. Check the host's network events for SSH on port 443 and for SMB probing of nearby addresses.
4. On Exchange, review H5 and H6 for the same days. List which mailboxes the source address read.
5. Review sent mail from affected mailboxes for lures sent to partners.
6. Review VPN and OWA logins for password spraying and for logins from VPS ranges.

## Containment

1. Treat every account whose NT hash could have been dumped as stolen.
2. Block the domains and addresses in [iocs.csv](iocs.csv) at DNS, the proxy and the firewall.
3. Add the file hashes in [iocs.csv](iocs.csv) to the block list of your endpoint protection.

## Hardening

- Block macros in files from the internet with Office policy, and update old Office builds. The affected hosts [ran a 2021 build][1] that predates the default block.
- Require MFA on SSL VPN, OWA and Microsoft 365, and patch internet-facing FortiGate devices.
- Block Plink and cloudflared with application control on hosts that do not need them.
- Restrict EWS to the applications you need with an EWS application access policy, and reduce NTLM on Exchange.
- Alert on H1 and H2 all the time, not only during this campaign.

## References

1. [Caspian Raven Targets Energy and Defense Across the Caucasus][1], Check Point Research, 2026-12-09

[1]: https://research.checkpoint.com/2026/caspian-raven-targets-energy-and-defense-across-the-caucasus/
