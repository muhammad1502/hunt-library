# PaperCut NG/MF servers attacked again through flaws fixed on 29 December

2026-12-25

**Severity: critical.** Flaws under attack before the fix came out, and the August attacks on the same product reached domain admin.

## What happened

PaperCut warned on 24 December 2026 that attackers were [exploiting NG/MF servers that can be reached from the internet][1]. On 29 December it published the fix, versions 26.0.8 and 25.0.15, and said the attacks [chained up to four flaws to run code on the server][5]. The bulletin lists seven, from CVE-2026-160616 to CVE-2026-160621 and CVE-2026-150054, and PaperCut [has not established that all of them were used][5], while CISA listed [four flaws as exploited on 30 December][6]: CVE-2026-94182, CVE-2026-160616, CVE-2026-160618 and CVE-2026-160619. It is the second wave this year: in August attackers used [CVE-2026-81578 and CVE-2026-82078][2] to run code without a login. GreyNoise counted [at least 440 compromised servers at 395 organisations][4] in that wave, 12 of them with domain admin lost. PaperCut [did not know on 24 December who was behind the new attacks][1], so the hunts for the earlier tools are a best guess at what may follow.

## Who is at risk

- Every PaperCut NG and MF server [up to 26.0.7 and 25.0.14][5] on Windows, Linux and macOS, above all those the internet can reach.
- Servers behind a reverse proxy, because PaperCut says a proxy [does not protect them on its own][1].
- Version 24 and earlier, which [have no fix][5] and must move to 26.0.8.
- Internal servers have a lower risk, but [anyone inside the network could still reach them][1].
- PaperCut Hive, Pocket, Mobility Print and Print Deploy are [not affected][1].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1190 | Exploit Public-Facing Application | Flaw chain against the PaperCut web interface |
| T1059.003 | Command and Scripting Interpreter: Windows Command Shell | cmd.exe started by pc-app.exe |
| T1059.001 | Command and Scripting Interpreter: PowerShell | PowerShell downloads of remote access tools |
| T1505 | Server Software Component | Unknown plugin files in server/lib-ext |
| T1070.004 | Indicator Removal: File Deletion | server.log and dropped files deleted |
| T1082 | System Information Discovery | ver run after exploitation |
| T1033 | System Owner/User Discovery | whoami and quser |
| T1057 | Process Discovery | tasklist |
| T1105 | Ingress Tool Transfer | Tools fetched with Invoke-WebRequest and certutil |
| T1219 | Remote Access Tools | SimpleHelp and AnyDesk installed |
| T1572 | Protocol Tunneling | Ligolo tunnel agent |
| T1003.004 | OS Credential Dumping: LSA Secrets | LSA secrets read from saved hives |
| T1003.001 | OS Credential Dumping: LSASS Memory | LSASS memory harvested on domain members |
| T1003.006 | OS Credential Dumping: DCSync | DCSync used to copy the domain database |
| T1136 | Create Account | Administrator17 account created |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. Most come from the August and September attacks, reported by [PaperCut][2], [Huntress][3] and [GreyNoise][4]. One address, `89.124.117[.]240`, comes from [the December bulletin][5]. The others are not confirmed for the December attacks. PaperCut has [not verified the GreyNoise list][2] itself.

## Hunts

### H1: PaperCut server process starts a shell or discovery tool

**Hypothesis.** An attacker runs commands through the PaperCut Application Server, so its own process becomes the parent of a shell.

**Data source.** Process events from Elastic Defend or Sysmon. Fields: `process.parent.name`, `process.name`, `process.command_line`. PaperCut names [`pc-app.exe` or `pc-app` starting `cmd.exe`][2] as observed behaviour.

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL parent = TO_LOWER(process.parent.name), name = TO_LOWER(process.name), cmd = TO_LOWER(process.command_line)
| WHERE parent IN ("pc-app.exe", "pc-app")
  AND name IN ("cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "tasklist.exe", "nltest.exe", "quser.exe", "net.exe", "reg.exe", "certutil.exe",
               "curl.exe", "rundll32.exe", "sh", "bash", "dash", "curl", "wget")
| EVAL known_command = CASE(cmd RLIKE """.*(whoami|tasklist|nltest|quser|reg save|certutil|invoke-webrequest|lsass).*""", 1, 0)
| STATS events = COUNT(*), commands = VALUES(process.command_line), children = VALUES(name), known_command = MAX(known_command),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT known_command DESC, first_seen
```

```kql
process.parent.name : ("pc-app.exe" or "pc-app") and process.name : ("cmd.exe" or "powershell.exe" or "pwsh.exe" or "whoami.exe" or "tasklist.exe" or "nltest.exe" or "quser.exe" or "net.exe" or "reg.exe" or "certutil.exe" or "curl.exe" or "rundll32.exe" or "sh" or "bash" or "dash" or "curl" or "wget")
```

Sigma: [h1_papercut_server_child_shell.yml](sigma/h1_papercut_server_child_shell.yml)

**False positives and tuning.** Some sites connect their own scripts to PaperCut, for example for user lookup. Those run the same command line every time, so exclude the exact command, not the parent. Rows with `known_command` set to 1 match tools reported in the August and September attacks and come first.

**Rating.** Confidence high, noise low, cost medium.

### H2: Attacker files in the PaperCut server folder, or server.log deleted

**Hypothesis.** The attacker drops a Java class, a plugin or an output file inside the PaperCut installation and removes the log that shows it.

**Data source.** File events from Elastic Defend. Fields: `file.path`, `event.action`, `process.name`. PaperCut lists [unknown plugin files in `server/lib-ext/` and a missing or cut `server.log`][1] for the current attacks. The `.class`, `.cmd` and `.out` files come from [the August advisory][2], and the `pcp_` text files from [GreyNoise][4].

```esql
FROM logs-endpoint.events.file-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = REPLACE(TO_LOWER(file.path), """\\""", "/"), action = TO_LOWER(event.action)
| WHERE path RLIKE """.*/papercut[^/]*/.*"""
| EVAL signal = CASE(
    action == "deletion" AND path RLIKE """.*/server/logs/server\.log""", "server.log deleted",
    path RLIKE """.*/server/lib/[^/]+\.class""", "Java class in server/lib",
    path RLIKE """.*/server/data/content/[^/]+\.(cmd|out)""", "command or output file in data/content",
    path RLIKE """.*/server/custom/web/pcp_[^/]+\.txt""", "exploit proof file in custom/web",
    action != "deletion" AND path RLIKE """.*/server/lib-ext/.+""", "plugin file written to lib-ext",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), files = VALUES(file.path), writers = VALUES(process.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.path : (*PaperCut*server*lib*.class or *PaperCut*server*data*content*.cmd or *PaperCut*server*data*content*.out or *PaperCut*server*custom*web*pcp_*.txt or *PaperCut*server*lib-ext*) or (event.action : "deletion" and file.path : *PaperCut*server*logs*server.log)
```

Sigma: [h2_papercut_server_folder_files.yml](sigma/h2_papercut_server_folder_files.yml)

**False positives and tuning.** Upgrades and approved plugins write to `lib-ext`, so compare the time with your change records. Log rotation can rename `server.log`, which is not a deletion. The attacker may clean up the dropped files, so an empty result [does not rule out compromise][2].

**Rating.** Confidence high, noise low, cost medium.

### H3: Remote access tool or tunnel set up on a server

**Hypothesis.** After the first commands the attacker installs SimpleHelp, AnyDesk or a Ligolo tunnel agent to keep access.

**Data source.** Process events. Fields: `process.executable`, `process.command_line`. Paths come from the [PaperCut command timeline][2] and [GreyNoise][4].

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL exe = TO_LOWER(process.executable), cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    exe RLIKE """.*\\programdata\\jwrapper-remote access\\.*""", "SimpleHelp agent",
    exe RLIKE """.*\\programdata\\anydesk\.exe""", "AnyDesk in the root of ProgramData",
    exe RLIKE """.*\\programdata\\(ligolo-agent|legitsvc\\legit-svc(-backup)?)\.exe""", "Ligolo tunnel agent",
    exe RLIKE """.*\\programdata\\ace\.exe""", "program run just before SimpleHelp appeared",
    cmd RLIKE """.*invoke-webrequest.*-outfile +c:\\programdata\\[^\\ ]+\.exe.*""", "program downloaded to the root of ProgramData",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line), parents = VALUES(process.parent.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
process.executable : (*ProgramData*JWrapper-Remote* or *ProgramData*AnyDesk.exe or *ProgramData*ligolo-agent.exe or *ProgramData*LegitSvc* or *ProgramData*ace.exe) or process.command_line : *Invoke-WebRequest*-OutFile*ProgramData*.exe*
```

Sigma: [h3_papercut_remote_access_tools.yml](sigma/h3_papercut_remote_access_tools.yml)

**False positives and tuning.** SimpleHelp and AnyDesk are real support tools. If your organisation uses them, exclude the hosts where they were approved. A print server that suddenly runs one needs an explanation.

**Rating.** Confidence medium, noise medium, cost medium.

### H4: Registry hives saved and encoded for theft

**Hypothesis.** The attacker saves the SYSTEM and SECURITY hives, turns them into text with certutil and reads them back to recover credentials.

**Data source.** Process events. Fields: `process.command_line`, `host.name`. GreyNoise published [the exact `reg save` and `certutil -encode` commands][4].

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL cmd = TO_LOWER(process.command_line)
| EVAL hive_saved = CASE(cmd RLIKE """.*reg(\.exe)?\"? +save +\"?(hklm|hkey_local_machine)\\(system|security|sam)\"? .*""", 1, 0),
       encoded = CASE(cmd RLIKE """.*certutil(\.exe)?\"? .*-encode .*\.hiv.*""", 1, 0),
       known_name = CASE(cmd RLIKE """.*\\pc-(sys|sec|system|security|sys-reg)\.(hiv|b64).*""", 1, 0)
| WHERE hive_saved + encoded + known_name > 0
| STATS events = COUNT(*), hive_saved = MAX(hive_saved), encoded = MAX(encoded), known_name = MAX(known_name),
        commands = VALUES(process.command_line), parents = VALUES(process.parent.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT known_name DESC, encoded DESC, first_seen
```

```kql
process.command_line : (*reg*save*HKLM*SYSTEM* or *reg*save*HKLM*SECURITY* or *reg*save*HKLM*SAM* or *certutil*-encode*.hiv*)
```

Sigma: [h4_registry_hive_save_encode.yml](sigma/h4_registry_hive_save_encode.yml)

**False positives and tuning.** A few backup and forensic tools save hives. They run from a known account and folder, and they do not encode the result with certutil. Exclude them by parent process and account.

**Rating.** Confidence medium, noise low, cost medium.

### H5: PaperCut server talks to a new internet address

**Hypothesis.** The Application Server process connects to an address it has not used before, because an attacker runs code inside it.

**Data source.** Endpoint network events. Fields: `process.name`, `destination.ip`, `destination.port`. PaperCut lists [outbound connections to unfamiliar addresses][1] as a sign of compromise.

```esql
FROM logs-endpoint.events.network-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days AND destination.ip IS NOT NULL
| EVAL name = TO_LOWER(process.name)
| WHERE name IN ("pc-app.exe", "pc-app")
  AND NOT CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fe80::/10", "fc00::/7")
| STATS connections = COUNT(*), ports = VALUES(destination.port), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
        BY host.name, destination.ip
| WHERE first_seen > NOW() - 14 days
| SORT first_seen DESC
```

KQL, for every outside address:

```kql
process.name : ("pc-app.exe" or "pc-app") and destination.ip : * and not destination.ip : ("10.0.0.0/8" or "172.16.0.0/12" or "192.168.0.0/16" or "127.0.0.0/8" or "169.254.0.0/16" or "fe80::/10" or "fc00::/7" or "::1")
```

**False positives and tuning.** Update checks, payment gateways, mail and cloud sign-in also go out from this process. Look up the owner of each new address in your own records, then exclude the ones you can explain. On a server with less than 14 days of logs every address looks new.

**Rating.** Confidence medium, noise medium, cost high.

### H6: Published indicators from the September and December attacks

**Hypothesis.** A host contacted the December address, or the infrastructure of the campaign that GreyNoise tracked, or holds one of its tools.

**Data source.** Endpoint, web and firewall logs. Fields: `source.ip`, `destination.ip`, `process.hash.md5`, `file.hash.md5`. PaperCut has published [one address from the December attacks][5]. Everything else is from the earlier wave.

```esql
FROM logs-endpoint.events.*, logs-apache.access-*, logs-nginx.access-*, logs-iis.access-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*, logs-cisco_asa.log-*
| WHERE @timestamp > NOW() - 120 days
| EVAL src = REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1"),
       dst = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1"),
       md5 = COALESCE(process.hash.md5, file.hash.md5)
| WHERE src IN ("45.142.193[.]132", "45.158.196[.]75", "89.124.117[.]240")
  OR dst IN ("45.142.193[.]132", "45.158.196[.]75", "89.124.117[.]240")
  OR md5 IN (
    "528cd4e69ecfa5191adbcf6ef28667bf",
    "ce870a91e8d27e8f663f0687abc60b04",
    "a6437ac3d6798090a218520985d36a3f",
    "fc92dfafa7aa741c5f2b9cbcf75d1d19",
    "974decb9ff4c8f9ccb0937c96d513347")
| STATS events = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, src, dst, md5
| SORT first_seen
```

**False positives and tuning.** The query looks back 120 days to reach the campaign of 31 August to 2 September. One address was [used against other products since July][4], so a hit in firewall logs alone can be a blocked scan. Check that the target is a PaperCut server and that the connection succeeded.

**Rating.** Confidence medium, noise low, cost high.

## Triage

1. Find every PaperCut server, its version and whether the internet can reach it. Check firewall rules, port forwards and reverse proxies.
2. Search `server.log` for the three messages PaperCut [published on 29 December][5]: `created a new scan action: "Scan to Archive"`, `server "pcsite" (pcsite.local)` and `New internal user account created via card self-registration`.
3. Go through [PaperCut's list][1]: unknown administrators or users, accounts created and deleted, changed scan actions, Site Servers or settings, and unexplained restarts.
4. Copy the whole `server/logs` folder before you upgrade or restart. Check `server.log` for gaps and for `jdbc:derby:memory:pwn`, `jdbc:no:x` and `VALUES CAST`, which [PaperCut saw in August][2].
5. Read `server/data/internal/derby.log`. Huntress found that the August attacker [did not delete it][3], and it recorded a database named `pwn`.
6. Look for new services, above all one called "Remote Access Service", and for new local or domain accounts such as `Administrator17`.
7. If H1 or H4 hits, check domain controllers for new Domain Admins members and for replication requests from hosts that are not domain controllers.

## Containment

1. Block all inbound internet traffic to the server now, including through a reverse proxy.
2. If you find signs of compromise, isolate the server and keep a disk image. PaperCut advises to [wipe and rebuild it, then restore a backup][1] from before the first suspicious event.
3. Treat every credential on the server as stolen: the service account, directory sync account, database and mail passwords, and any domain account that signed in there.
4. Block the addresses and file hashes in [iocs.csv](iocs.csv).

## Hardening

- Install [26.0.8 or 25.0.15][5] now, on the Application Server, Site Servers and secondary servers together. PaperCut expected working exploits [within 24 to 48 hours of a fix][1].
- Check for signs of compromise even after the upgrade. The update [does not remove an attacker][5].
- Keep the server off the internet afterwards too. Use a VPN for remote users.
- Run the PaperCut service with an account that is not a domain administrator, and do not install it on a domain controller. GreyNoise saw [both cases lead straight to domain admin][4].
- Allow outbound traffic from the server only to addresses it needs.
- Send `server.log` to your log platform so that deleting it on the server hides nothing.

## References

1. [Advance notice: PaperCut NG/MF security update scheduled for Tuesday, 29 December 2026][1], PaperCut, 2026-12-24
2. [Security bulletin, 27 August 2026: urgent security advisory][2], PaperCut, 2026-08-27, updated 2026-09-10
3. [PaperCut Actively Exploited: A Pre-Auth RCE Chain][3], Huntress, 2026-08-27, updated 2026-09-10
4. [Agents Gone Wild: An AI-Orchestrated Global Campaign Against PaperCut NG/MF][4], GreyNoise, 2026-09-09
5. [PaperCut NG/MF Security Bulletin (29 Dec 2026)][5], PaperCut, 2026-12-29
6. [PaperCut security advisory (AV26-1305) - Update 1][6], Canadian Centre for Cyber Security, 2026-12-29

[1]: https://www.papercut.com/kb/Main/advance-notice-papercut-ng-mf-security-update-scheduled-for-tuesday-29-december-2026/
[2]: https://www.papercut.com/kb/Main/security-bulletin-27-aug-2026-urgent-security-advisory/
[3]: https://www.huntress.com/blog/papercut-actively-exploited
[4]: https://www.greynoise.io/blog/ai-orchestrated-campaign-against-papercut-ng-mf
[5]: https://www.papercut.com/kb/Main/papercut-ng-mf-security-bulletin-29-dec-2026/
[6]: https://cyber.gc.ca/en/alerts-advisories/papercut-security-advisory-av26-1305
