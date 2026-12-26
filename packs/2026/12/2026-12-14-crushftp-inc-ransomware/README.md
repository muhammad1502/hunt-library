# CrushFTP exploit leads to data theft with Restic and INC ransomware

2026-12-14

**Severity: high.** A known exploited CrushFTP flaw gave admin access without a login and ended in domain-wide INC ransomware after data theft.

## What happened

The DFIR Report describes an intrusion that began in September 2025, when the actor [exploited CVE-2025-54309][1] on an internet-facing CrushFTP server and created an admin account named `crushicrush`. CrushFTP saw the flaw [exploited as a zero-day on 18 July 2025][2], and CISA [added it to its Known Exploited Vulnerabilities catalog][3] four days later. The actor later logged in with that account, uploaded a renamed SimpleHelp installer and [ran it through CrushFTP][1]. They took credentials with Mimikatz, DonPAPI, Zerologon and a copy of NTDS.dit, then [moved over RDP with Pass-the-Hash][1] after turning on Restricted Admin mode. About 5 GB went to Wasabi storage through a [Restic binary renamed winupdate.exe][1]. INC ransomware followed [about 94 hours after the first activity][1], and the actor came back during recovery to encrypt more hosts.

## Who is at risk

- CrushFTP 10 below 10.8.5 and CrushFTP 11 below 11.3.4_23. CrushFTP says [every 11.3.5 or later build is safe][2].
- Servers that expose the CrushFTP web interface. The attack came [over HTTP(S)][2], and here it hit [port 9090][1]. Enterprise setups with a DMZ CrushFTP instance in front [are not affected][2].
- Windows domains where an NT hash can open an RDP session. The actor turned on Restricted Admin [on the first host and seven others][1].
- File servers that can reach cloud storage directly. Data left [over TLS to Wasabi S3][1].
- Backup servers and hypervisors. The actor reached both and [encrypted them][1].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1190 | Exploit Public-Facing Application | Race condition in CrushFTP creates an admin account |
| T1219 | Remote Access Tools | SimpleHelp and AnyDesk for hands-on control |
| T1046 | Network Service Discovery | SoftPerfect Network Scanner checks ports, shares and write access |
| T1003.001 | OS Credential Dumping: LSASS Memory | Mimikatz `sekurlsa::logonPasswords` from `!start.cmd` |
| T1003.003 | OS Credential Dumping: NTDS | NTDS.dit and SYSTEM copied from a shadow copy on a domain controller |
| T1555.003 | Credentials from Password Stores: Credentials from Web Browsers | Chrome `Login Data` copied with esentutl over WMI |
| T1550.002 | Use Alternate Authentication Material: Pass the Hash | Mimikatz logon type 9, then `mstsc.exe /restrictedadmin` |
| T1021.001 | Remote Services: Remote Desktop Protocol | RDP to file servers, domain controllers, backup server and hypervisor |
| T1112 | Modify Registry | `DisableRestrictedAdmin` set to 0, SimpleHelp uninstall entry changed |
| T1036.005 | Masquerading: Match Legitimate Resource Name or Location | Restic as `winupdate.exe` in System32, SimpleHelp as `magick.exe` |
| T1053.005 | Scheduled Task/Job: Scheduled Task | `Recovery Diagnostics` task runs `new.ps1` as SYSTEM |
| T1567.002 | Exfiltration Over Web Service: Exfiltration to Cloud Storage | Restic backup to a Wasabi S3 repository |
| T1070.004 | Indicator Removal: File Deletion | AnyDesk, NetScan and DonPAPI output deleted |
| T1136.001 | Create Account: Local Account | Local account `backup` added to Administrators |
| T1210 | Exploitation of Remote Services | Zerologon (CVE-2020-1472) against a domain controller |
| T1486 | Data Encrypted for Impact | INC ransomware and `INC-README.txt` notes |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. They come from [The DFIR Report][1]. The six `38.27.106.x` addresses and the `wasabisys[.]com` names belong to Wasabi's shared storage, so a match there only means a host to check. They are left out of H8 for that reason.

## Hunts

CrushFTP keeps its own logs, which most sites do not send to Elastic. H1 needs network or proxy HTTP logs. H2 to H7 need Elastic Defend or Sysmon on Windows hosts.

### H1: Burst of scripted POST requests to the CrushFTP web interface

**Hypothesis.** An outside address races pairs of POST requests to `/WebInterface/function/` to create an admin account.

**Data source.** Suricata HTTP events, network packet capture, or a reverse proxy in front of CrushFTP. Fields: `http.request.method`, `url.path`, `user_agent.original`, `source.ip`. The sensor in this case logged bursts from one address and [fired more than 400 times over two days][1], and a rule for a Python client hitting a web server also fired.

```esql
FROM logs-suricata.eve-*, logs-network_traffic.http-*, logs-nginx.access-*, logs-apache.access-*
| WHERE @timestamp > NOW() - 60 days AND http.request.method == "POST"
| EVAL path = TO_LOWER(url.path), agent = TO_LOWER(user_agent.original)
| WHERE path LIKE "/webinterface/function*"
| EVAL scripted = CASE(agent RLIKE """.*(python|curl|go-http-client|okhttp|libwww).*""", 1, 0)
| STATS posts = COUNT(*), scripted = SUM(scripted), agents = VALUES(user_agent.original), ports = VALUES(destination.port),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip, minute = BUCKET(@timestamp, 1 minute)
| WHERE NOT CIDR_MATCH(source.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
| WHERE posts >= 30 OR scripted >= 2
| SORT posts DESC
```

KQL, for a Python client alone:

```kql
http.request.method : "POST" and url.path : /WebInterface/function* and user_agent.original : *python*
```

Sigma: [h1_crushftp_scripted_webinterface_post.yml](sigma/h1_crushftp_scripted_webinterface_post.yml)

**False positives and tuning.** The web interface sends many POST requests to this path during normal use. A busy browser session can pass 30 in a minute, so compare the address with known partners. Internal addresses are dropped. Exclude approved API scripts by address, not by agent.

**Rating.** Confidence low, noise medium, cost high.

### H2: Program started by the CrushFTP service

**Hypothesis.** The attacker used a CrushFTP job to run an uploaded file, so a new program appears under the CrushFTP Java process.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.parent.executable`, `process.parent.command_line`, `process.executable`, `process.hash.sha256`. Here the child was `magick.exe` in `C:\Program Files\ImageMagick-6.5.0-Q16`, a [renamed SimpleHelp installer][1].

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL parent = TO_LOWER(CONCAT(COALESCE(process.parent.executable, ""), " ", COALESCE(process.parent.command_line, ""))),
       name = TO_LOWER(process.name)
| WHERE parent LIKE "*crushftp*" AND NOT name IN ("java.exe", "javaw.exe", "java", "conhost.exe")
| STATS starts = COUNT(*), commands = VALUES(process.command_line), hashes = VALUES(process.hash.sha256),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name, process.executable
| SORT first_seen
```

```kql
(process.parent.executable : *CrushFTP* or process.parent.command_line : *CrushFTP*) and not process.name : (java.exe or javaw.exe or java or conhost.exe)
```

Sigma: [h2_crushftp_child_process.yml](sigma/h2_crushftp_child_process.yml)

**False positives and tuning.** CrushFTP can call ImageMagick for previews, which makes `magick.exe` a good disguise. Check the hash and signer of every match against the real ImageMagick release before you exclude it. If your install folder does not contain the word CrushFTP, replace it in the filter.

**Rating.** Confidence high, noise low, cost medium.

### H3: Remote access and scanning tools from the intrusion

**Hypothesis.** The actor started SimpleHelp, AnyDesk or SoftPerfect Network Scanner, or ran tools from `C:\PerfLogs`.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.executable`, `process.name`, `process.parent.name`, `process.pe.original_file_name`. While the renamed installer ran, `C:\PerfLogs\desk.exe` also ran. SimpleHelp dropped files through `windowslauncher.exe`, and NetScan [ran five times][1].

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL name = TO_LOWER(process.name), exe = TO_LOWER(process.executable), parent = TO_LOWER(process.parent.name),
       original = TO_LOWER(process.pe.original_file_name)
| EVAL signal = CASE(
    exe RLIKE """c:\\perflogs\\.*""", "program run from C:\\PerfLogs",
    parent == "magick.exe", "child of magick.exe",
    name == "windowslauncher.exe", "SimpleHelp client",
    name == "netscan.exe" OR original == "netscan.exe", "SoftPerfect Network Scanner",
    name == "anydesk.exe" OR original == "anydesk.exe", "AnyDesk",
    null)
| WHERE signal IS NOT NULL
| STATS starts = COUNT(*), signals = VALUES(signal), paths = VALUES(process.executable), parents = VALUES(process.parent.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
process.executable : *PerfLogs* or process.parent.name : "magick.exe" or process.name : ("windowslauncher.exe" or "netscan.exe" or "AnyDesk.exe")
```

**False positives and tuning.** AnyDesk and NetScan have real users. Exclude approved hosts and users after you check them, and keep every other match. `C:\PerfLogs` holds logs, not programs, so any program there needs a look. There is no Sigma rule for this hunt, because public rules for AnyDesk, SimpleHelp and NetScan already exist.

**Rating.** Confidence medium, noise medium, cost medium.

### H4: Credential theft and Pass-the-Hash command lines

**Hypothesis.** The actor dumped credentials with Mimikatz, copied browser and domain secrets, and opened RDP with a hash.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.command_line`, `process.name`, `process.parent.name`. The batch file ran [`sekurlsa::logonPasswords`, `token::elevate` and `lsadump::sam`][1]. `WmiPrvSE.exe` started esentutl to copy Chrome `Login Data`, and PsExec ran PowerShell to set `DisableRestrictedAdmin`.

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL cmd = TO_LOWER(process.command_line), name = TO_LOWER(process.name), parent = TO_LOWER(process.parent.name)
| EVAL signal = CASE(
    cmd RLIKE """.*(sekurlsa::|lsadump::|token::elevate|privilege::debug).*""", "Mimikatz module",
    cmd LIKE "*esentutl*" AND cmd LIKE "*login data*", "browser login database copied",
    cmd LIKE "*ntds.dit*" AND cmd RLIKE """.*(copy|esentutl|robocopy|xcopy).*""", "NTDS.dit copied",
    cmd LIKE "*disablerestrictedadmin*", "Restricted Admin setting changed from a command",
    name == "mstsc.exe" AND cmd LIKE "*/restrictedadmin*", "RDP in Restricted Admin mode",
    cmd LIKE "*donpapi*", "DonPAPI",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line), parents = VALUES(process.parent.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
process.command_line : (*sekurlsa* or *lsadump* or *token*elevate* or *esentutl*Login*Data* or *DisableRestrictedAdmin* or *restrictedadmin* or *DonPAPI*)
```

Sigma: [h4_credential_theft_commands.yml](sigma/h4_credential_theft_commands.yml)

**False positives and tuning.** Some administrators use `mstsc.exe /restrictedadmin` on purpose. Keep those rows if the same host also shows a Mimikatz module. Domain controller backups can copy NTDS.dit, so compare those matches with your backup jobs.

**Rating.** Confidence medium, noise medium, cost medium.

### H5: Registry changes that allow Pass-the-Hash over RDP or hide SimpleHelp

**Hypothesis.** The actor set `DisableRestrictedAdmin` to 0 before each RDP session, and hid SimpleHelp from the list of installed programs.

**Data source.** Elastic Defend or Sysmon registry events. Fields: `registry.path`, `registry.data.strings`, `process.name`. A script set `SystemComponent` to 1 and replaced `URLUpdateInfo` under the [SimpleHelp "Remote Access" uninstall key][1].

```esql
FROM logs-endpoint.events.registry-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(registry.path), data = TO_LOWER(MV_CONCAT(registry.data.strings, " ")), writer = TO_LOWER(process.name)
| EVAL signal = CASE(
    path RLIKE """.*\\control\\lsa\\disablerestrictedadmin""" AND data IN ("0", "0x00000000", "dword (0x00000000)"), "Restricted Admin turned on",
    path RLIKE """.*\\uninstall\\.*\\systemcomponent""" AND writer IN ("powershell.exe", "pwsh.exe", "reg.exe", "regedit.exe"), "uninstall entry hidden by a script",
    path RLIKE """.*\\uninstall\\.*\\urlupdateinfo""" AND writer IN ("powershell.exe", "pwsh.exe", "reg.exe", "regedit.exe"), "update URL rewritten by a script",
    null)
| WHERE signal IS NOT NULL
| STATS changes = COUNT(*), signals = VALUES(signal), keys = VALUES(registry.path), values = VALUES(data),
        writers = VALUES(process.executable), first_seen = MIN(@timestamp) BY host.name
| SORT first_seen
```

```kql
(registry.path : *DisableRestrictedAdmin and registry.data.strings : (0 or *0x00000000*)) or (registry.path : (*Uninstall*SystemComponent or *Uninstall*URLUpdateInfo) and process.name : (powershell.exe or pwsh.exe or reg.exe))
```

Sigma: [h5_restricted_admin_enabled.yml](sigma/h5_restricted_admin_enabled.yml)

**False positives and tuning.** A hardening project can turn on Restricted Admin for many servers at once. That shows as one writer on many hosts in a short time, which you can confirm with the project owner. Deployment tools sometimes edit uninstall entries with PowerShell. Exclude them by script path.

**Rating.** Confidence medium, noise low, cost medium.

### H6: Renamed Restic sending data to cloud storage

**Hypothesis.** A backup tool with an unfamiliar name copies a list of files to Wasabi, started by hand or by a new scheduled task.

**Data source.** Elastic Defend or Sysmon process, file and DNS events. Fields: `process.command_line`, `process.name`, `file.path`, `dns.question.name`. The actor first pinged Wasabi, ran `winupdate.exe backup --files-from`, then created the [`Recovery Diagnostics` task][1] for a second run. Restic writes files named `restic-temp-pack` while it works.

```esql
FROM logs-endpoint.events.process-*, logs-endpoint.events.file-*, logs-endpoint.events.network-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL cmd = TO_LOWER(process.command_line), name = TO_LOWER(COALESCE(process.name, "")), path = TO_LOWER(file.path),
       query = REPLACE(TO_LOWER(dns.question.name), """\.com$""", "[.]com")
| EVAL signal = CASE(
    cmd RLIKE """.* backup .*--files-from.*""" AND name != "restic.exe", "backup with a file list by a renamed binary",
    path LIKE "*restic-temp-pack*" AND name != "restic.exe", "Restic temporary pack by a renamed binary",
    cmd LIKE "*schtasks*/create*recovery diagnostics*", "Recovery Diagnostics task created",
    cmd LIKE "*ping*wasabisys*", "connectivity check to Wasabi",
    query LIKE "*wasabisys[.]com" AND NOT name IN ("chrome.exe", "msedge.exe", "firefox.exe"), "Wasabi lookup by a program",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), programs = VALUES(process.executable), commands = VALUES(process.command_line),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
process.command_line : (*backup*--files-from* or *schtasks*Recovery*Diagnostics*) and not process.name : "restic.exe"
```

Sigma: [h6_renamed_restic_backup.yml](sigma/h6_renamed_restic_backup.yml)

**False positives and tuning.** Some teams use Restic or Wasabi for real backups. Name the approved backup hosts and binaries, then exclude them by host and path. The query defangs the DNS name before it compares, so the domain is never written live. A Wasabi lookup alone is weak, but on a file server it is worth a look.

**Rating.** Confidence medium, noise medium, cost high.

### H7: INC ransom notes and encrypted files

**Hypothesis.** INC ransomware wrote `INC-README.txt` notes and renamed many files to `.INC` on a host.

**Data source.** Elastic Defend or Sysmon file events. Fields: `file.path`, `file.name`, `process.executable`. The binary was [`win.exe`][1], copied to several servers.

```esql
FROM logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(file.path)
| EVAL note = CASE(path RLIKE """.*\\inc-readme\.txt""", 1, 0), encrypted = CASE(path LIKE "*.inc", 1, 0)
| WHERE note + encrypted > 0
| STATS notes = SUM(note), encrypted = SUM(encrypted), writers = VALUES(process.executable),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, window = BUCKET(@timestamp, 10 minutes)
| WHERE notes >= 1 OR encrypted >= 100
| SORT first_seen
```

```kql
file.name : "INC-README.txt"
```

Sigma: [h7_inc_ransom_note.yml](sigma/h7_inc_ransom_note.yml)

**False positives and tuning.** A ransom note has no normal use. Build tools write `.inc` include files, so the ES|QL version needs 100 in ten minutes before a host without a note is shown. Raise that number if build servers still match.

**Rating.** Confidence high, noise low, cost medium.

### H8: Published indicators

**Hypothesis.** A host talked to the actor's servers or holds one of the renamed SimpleHelp installers.

**Data source.** Endpoint, Suricata and firewall logs. Fields: `source.ip`, `destination.ip`, `process.hash.*`, `file.hash.*`.

```esql
FROM logs-endpoint.events.*, logs-windows.sysmon_operational-*, logs-suricata.eve-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*, logs-cisco_asa.log-*
| WHERE @timestamp > NOW() - 60 days
| EVAL src = REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1"),
       dst = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1"),
       sha256 = TO_LOWER(COALESCE(process.hash.sha256, file.hash.sha256)),
       sha1 = TO_LOWER(COALESCE(process.hash.sha1, file.hash.sha1)),
       md5 = TO_LOWER(COALESCE(process.hash.md5, file.hash.md5))
| WHERE src IN ("185.196.8[.]195", "91.199.163[.]108", "86.54.42[.]126", "146.70.41[.]131", "45.227.254[.]134", "63.247.183[.]113")
  OR dst IN ("185.196.8[.]195", "91.199.163[.]108", "86.54.42[.]126", "146.70.41[.]131", "45.227.254[.]134", "63.247.183[.]113")
  OR sha256 == "71ffcdf3d2720589acae0334a01429bfc4e71c30c453564f31be1d7c59146589"
  OR sha1 == "026e560754cbd71c9c11c20ea9c5998af40c0b80"
  OR md5 IN ("bbba4243dd0bb8a3f8dc2bad5deae804", "a90e6fa01a309d6dc5dfc37b3ef5edfe")
| STATS events = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, src, dst, sha256, md5
| SORT first_seen
```

**False positives and tuning.** The query defangs the log value before it compares, so you can paste it as it is. Addresses change hands, and these are from an intrusion in 2025. Check who owns an address on the date of a match before you act.

**Rating.** Confidence medium, noise low, cost high.

## Triage

1. Check the CrushFTP version. Then look for admin users you do not know, long random user names and a default user with admin rights, which CrushFTP [lists as signs of compromise][2]. The account here was `crushicrush`.
2. In the native CrushFTP logs, match the new account to its first login, then look for uploads and [login-triggered jobs that run an uploaded file][1].
3. On the server, look for a SimpleHelp service, a `serviceconfig.xml` file and a "Remote Access" uninstall entry with `SystemComponent` set to 1.
4. Join Security events 4720 and 4732 on each host to find new local accounts added to Administrators. Here a new AnyDesk service (System event 7045) followed [less than four minutes later][1] on one host.
5. On domain controllers, look for System event 5805 from a computer named `mimikatz` and Security event 4742 where `ANONYMOUS LOGON` changed the controller's own account. These show [the Zerologon attempt][1].
6. Look for logon type 9 through `seclogo` followed by `mstsc.exe /restrictedadmin` on the same host.
7. Sum outbound bytes from file servers to Wasabi. Here it was about 5 GB.

## Containment

1. If any step confirms access, isolate the hosts, keep images and reset every domain credential. Restore the CrushFTP default user from a backup taken before the exploit, as [CrushFTP advises][2], and review its upload and download reports.
2. Block the domains and addresses in [iocs.csv](iocs.csv) at DNS, the proxy and the firewall.
3. Add the file hashes in [iocs.csv](iocs.csv) to the block list of your endpoint protection.

## Hardening

- Upgrade CrushFTP to 10.8.5 or 11.3.5 or later, and turn on automatic updates. CrushFTP also advises [limiting which addresses can reach the admin pages][2] and putting a DMZ instance in front.
- Keep CrushFTP off the open internet where you can. Allow only partner addresses.
- Allow only approved remote access tools, and block SimpleHelp and AnyDesk where you do not use them.
- Block direct traffic from servers to cloud storage that you do not use, and alert on H6.
- Alert on H5 all the time. A change to `DisableRestrictedAdmin` is rare.
- Keep backups offline or immutable. The actor reached the backup server and the hypervisor and [encrypted both][1].

## References

1. [CrushFTP Exploit Leads to Data Exfiltration and INC Ransomware][1], The DFIR Report, 2026-12-14
2. [CompromiseJuly2025][2], CrushFTP, undated
3. [CISA Adds Four Known Exploited Vulnerabilities to Catalog][3], CISA, 2025-07-22

[1]: https://thedfirreport.com/2026/12/14/crushftp-exploit-leads-to-data-exfiltration-and-inc-ransomware/
[2]: https://www.crushftp.com/crush11wiki/Wiki.jsp?page=CompromiseJuly2025
[3]: https://www.cisa.gov/news-events/alerts/2025/07/22/cisa-adds-four-known-exploited-vulnerabilities-catalog
