# NemesIIS mass exploitation: one web request to code execution on IIS servers running ASP.NET

2026-12-09

**Severity: critical.** Code execution without a login from one request, thousands of servers hit within days, and follow-on web shells, key theft and ransomware.

## What happened

On 8 December 2026 Microsoft fixed NemesIIS (CVE-2026-142748), a [code injection flaw in the ASP.NET compilation pipeline][1] of .NET Framework, and iis2bleed (CVE-2026-145705), a memory disclosure flaw in HTTP.sys. One unauthenticated GET request can make the IIS worker `w3wp.exe` [compile and run attacker code][6], even when IIS answers with an error. Mass exploitation began on 9 December, the day CISA [added NemesIIS to its KEV catalog][8]. Huntress counted [at least 3,722 affected servers][3] by 15 December, and ESET blocked [more than 26 million attempts][8] in one week. Most attackers only ran checks, but others [searched for ASP.NET machine keys, wrote web shells and fetched payloads][2], and some [deployed Sorry ransomware][6].

## Who is at risk

- IIS servers running classic ASP.NET on .NET Framework 3.5, 4.6.2 to 4.7.2, 4.8 or 4.8.1, on [Windows Server 2016 to 2025 and supported Windows 10 and 11][6]. Microsoft says [.NET Core and .NET 5 or later are not affected][4].
- Every site on a vulnerable server, because the flaw is in the platform. Reports name [Exchange, SharePoint, RD Web Access, WSUS and Citrix portals][5].
- Windows Server 2012 and 2012 R2, which [get no fix][7]. Huntress saw [ransomware on Server 2012 R2 hosts][3] that went back online unpatched.
- Applications with no `targetFramework` or one below 4.6.2, where the [legacy path handling the exploit needs is on by default][1].
- Servers where the update is installed but the reboot is pending. Huntress saw [servers exploited in that window][3].
- Servers that were patched after exposure. A stolen machine key [keeps working until it is rotated][2].
- For iis2bleed, HTTP.sys serving HTTP/2 or HTTP/3 on [Windows Server 2019, 2022 and 2025][1] and other listed builds.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1190 | Exploit Public-Facing Application | One crafted GET request to an ASP.NET page under WinSxS |
| T1505.003 | Server Software Component: Web Shell | ASPX shells written to the webroot and to `aspnet_client` |
| T1059.003 | Command and Scripting Interpreter: Windows Command Shell | `cmd /c` wrappers with output saved for read-back |
| T1059.001 | Command and Scripting Interpreter: PowerShell | Download cradles and machine key reflection |
| T1033 | System Owner/User Discovery | `whoami` as the first check |
| T1082 | System Information Discovery | `systeminfo`, `ipconfig`, `hostname` |
| T1552.001 | Unsecured Credentials: Credentials In Files | `findstr` for machine keys and connection strings in `web.config` |
| T1552.005 | Unsecured Credentials: Cloud Instance Metadata API | curl to AWS, Azure and Google Cloud token endpoints |
| T1003.002 | OS Credential Dumping: Security Account Manager | SAM and SECURITY hive exports |
| T1105 | Ingress Tool Transfer | certutil, curl and PowerShell downloads from bare IP addresses |
| T1068 | Exploitation for Privilege Escalation | GodPotato, SweetPotato and PrintSpoofer from the app pool account |
| T1127.001 | Trusted Developer Utilities Proxy Execution: MSBuild | MSBuild project that loads the Sorry encryptor in memory |
| T1620 | Reflective Code Loading | .NET assemblies loaded with `Assembly.Load` inside `w3wp.exe` |
| T1053.005 | Scheduled Task/Job: Scheduled Task | WinHostUpdate, WinComponent, MinerMonitorAgent and DeviceHealth tasks |
| T1685 | Disable or Modify Tools | Defender exclusions and an AV killer archive |
| T1496.001 | Resource Hijacking: Compute Hijacking | XMRig miners, some renamed to look like IIS files |
| T1486 | Data Encrypted for Impact | Files renamed to `.sorry` on Exchange and IIS servers |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. They come from [Elastic][2], [Unit 42][6], [Talos][5], [Check Point][7], [Huntress][3], [ESET][8] and [Sophos][9]. Many operators share one exploit, and the addresses change fast. Huntress [left its IP list out][3] for that reason, so treat a miss as no proof of safety.

Strings that exploit wrappers put in child command lines make better hunting terms than addresses. Seen so far: `NEMESIIS-END`, `NemesIISEND-`, `ENDNMSS`, `NEMESIIS-DL:`, `NEMESIIS-RUN:OK` ([Elastic][2], [Talos][5]), `NEMESIIS-RCE:` and `__NEM_` ([Huntress][3]), and `ARTEX-P5-` ([Check Point][7]).

## Hunts

Start with H1 and H3. The exploit can run code inside `w3wp.exe` without a child process, so a request hit with no process hit is [still a possible compromise][1]. Where IIS logging was off, child processes may be the only trace.

### H1: NemesIIS exploit request in IIS logs

**Hypothesis.** A client sent a request that walks multi-dot segments to the ASP.NET Web Administration page under WinSxS and carries Visual Basic code after a typographic quote.

**Data source.** IIS access logs through the Elastic IIS integration. Fields: `url.original`, `url.path`, `url.query`, `user_agent.original`, `http.response.status_code`, `source.ip`. Huntress lists the [logged path features][3]: a start of `/:”,1)`, `Shared+Sub+New`, `Sub+R(__ctrl)` and seven or eight `/.../` segments before `Windows/WinSxS/…aspnet_webadmin…/default.aspx`. Unit 42 adds the [cookieless session token][6] `/(X(...))/`. Sophos saw the user agents [nemesiis-cve-2026-142748-poc and nemesiis-go][9].

```esql
FROM logs-iis.access-*
| WHERE @timestamp > NOW() - 60 days
| EVAL u = TO_LOWER(CONCAT(COALESCE(url.original, url.path, ""), "?", COALESCE(url.query, ""))),
       agent = TO_LOWER(COALESCE(user_agent.original, ""))
| EVAL traversal = CASE(u RLIKE """.*(/\.\.\.){3,}.*""", 1, 0),
       carrier = CASE(u RLIKE """.*winsxs.*aspnet_webadmin.*default\.aspx.*""", 1, 0),
       cookieless = CASE(u RLIKE """.*/\(x\([^)]*\)\).*""", 1, 0),
       breakout = CASE(u RLIKE """.*([“”＂]|%e2%80%9[cd]|%ef%bc%82)(,|%2c)[0-9]+\).*""", 1, 0),
       vb_code = CASE(u RLIKE """.*(shared[+ ]sub[+ ]new|\#const[+ ]p=1|sub[+ ]r\(__ctrl\)|httpcontext\.current).*""", 1, 0),
       read_back = CASE(u RLIKE """.*/o_[a-z0-9]{6}\.txt.*""", 1, 0),
       poc_agent = CASE(agent LIKE "nemesiis*", 1, 0)
| EVAL score = traversal + carrier + cookieless + breakout + vb_code + read_back
| WHERE score >= 2 OR poc_agent == 1
| STATS requests = COUNT(*), top_score = MAX(score), poc_agents = SUM(poc_agent),
        statuses = VALUES(http.response.status_code), agents = VALUES(user_agent.original),
        sample_paths = VALUES(url.path), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip, host.name
| SORT top_score DESC, requests DESC
```

KQL, for the WinSxS path or a proof of concept user agent:

```kql
url.path : */.../*aspnet_webadmin*default.aspx* or url.original : */.../*aspnet_webadmin*default.aspx* or user_agent.original : nemesiis*
```

Sigma: [h1_nemesiis_exploit_request.yml](sigma/h1_nemesiis_exploit_request.yml)

**False positives and tuning.** Do not filter on status. Code can run before IIS returns 404 or 500, and Huntress saw [a 404 and a 200 for the same payload][3] within one second. A score of 2 or more has no normal use. A scanner that only sends the user agent will show up too; check whether the same address sent full payloads. Once a server is patched, Sophos saw [every later attempt get HTTP 400][9]. A 404 on its own is not proof of a patch, because some attackers [lock the exploit path for rivals][6].

**Rating.** Confidence high, noise low, cost high.

### H2: iis2bleed short-name 404 next to a partial response

**Hypothesis.** A client asked for `web.config` by its 8.3 short name to load it into the cache, then sent a multi-range request that read past a public file.

**Data source.** IIS access logs. Fields: `url.path`, `http.response.status_code`, `http.version`, `source.ip`. Elastic and Talos describe the pair: [a short-name 404, then a 206][1] from the same client, and Talos names [WEB~1.CON][5].

```esql
FROM logs-iis.access-*
| WHERE @timestamp > NOW() - 60 days AND http.response.status_code IN (404, 206)
| EVAL path = TO_LOWER(url.path)
| EVAL short_name = CASE(http.response.status_code == 404 AND path RLIKE """.*/[a-z0-9_\-]{1,6}\~[0-9]+(\.[a-z0-9]{1,3})?""", 1, 0),
       partial = CASE(http.response.status_code == 206, 1, 0)
| WHERE short_name + partial > 0
| STATS short_name_404s = SUM(short_name), partial_206s = SUM(partial), paths = VALUES(path),
        versions = VALUES(http.version), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
    BY source.ip, host.name, window = BUCKET(@timestamp, 5 minutes)
| WHERE short_name_404s > 0 AND partial_206s > 0
| SORT first_seen
```

KQL, for the short-name request alone:

```kql
http.response.status_code : 404 and url.path : (*WEB~1.CON* or *web~1.con* or *Web~1.con*)
```

**False positives and tuning.** Range requests for video and large downloads give 206 often, but a short-name 404 from the same address in the same five minutes does not. Elastic's rule also checks for Win32 status 998 on the 206, and its hunt looks for a Range header with two open-ended ranges. That header [is not logged unless you add it][1] with IIS Enhanced Logging. Add both checks if your pipeline keeps the Win32 status and the Range header. Rows show the attempt, not that secrets left the server.

**Rating.** Confidence medium, noise low, cost high.

### H3: What the IIS worker started

**Hypothesis.** Injected code made `w3wp.exe` start a shell, a download tool, a discovery command or MSBuild.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.parent.name`, `process.name`, `process.command_line`, `user.name`, `host.name`. The wrappers save output to `%TEMP%\o` or `C:\Windows\TEMP\o_` plus six characters and `.txt` ([Check Point][7], [Huntress][3]). Checks use `whoami`, `set /a` arithmetic and `echo RCE:` ([Check Point][7]). Unit 42 calls `w3wp.exe` starting `MSBuild.exe` [a high-fidelity sign of compromise][6].

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days AND TO_LOWER(process.parent.name) == "w3wp.exe"
| EVAL name = TO_LOWER(process.name), cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    cmd RLIKE """.*(nemesiis|endnmss|__nem_|artex-p5-).*""", "NemesIIS or ARTEX marker",
    cmd RLIKE """.*\\windows\\temp\\o_[a-z0-9]{6}\.txt.*""" OR cmd RLIKE """.*> ?%temp%\\o +2> ?%temp%\\e.*""", "output saved for read-back",
    cmd RLIKE """.*(set /a +[0-9]+ ?[-+] ?[0-9]+|echo rce:).*""", "arithmetic or echo check",
    name == "msbuild.exe", "MSBuild started by IIS",
    name IN ("certutil.exe", "mshta.exe", "bitsadmin.exe", "sqlps.exe") OR cmd RLIKE """.*(downloadfile|downloadstring|invoke-webrequest|iwr |irm |curl(\.exe)? ).*""", "download tool",
    name IN ("whoami.exe", "hostname.exe", "systeminfo.exe", "ipconfig.exe", "nltest.exe", "tasklist.exe") OR cmd RLIKE """.*(whoami|systeminfo|ipconfig|nltest|net1? (user|localgroup)).*""", "discovery",
    name IN ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "rundll32.exe"), "shell or script host",
    null),
       compile = CASE(name IN ("vbc.exe", "csc.exe"), 1, 0)
| WHERE signal IS NOT NULL OR compile == 1
| STATS events = COUNT(*), compiles = SUM(compile), signals = VALUES(signal), children = VALUES(name),
        commands = VALUES(process.command_line), users = VALUES(user.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| WHERE signals IS NOT NULL
| SORT first_seen
```

```kql
process.parent.name : "w3wp.exe" and (process.name : ("MSBuild.exe" or "certutil.exe" or "mshta.exe" or "sqlps.exe" or "whoami.exe") or process.command_line : (*NEMESIIS* or *NemesIIS* or *ENDNMSS* or *RCE\:*))
```

Sigma: [h3_iis_worker_suspicious_child.yml](sigma/h3_iis_worker_suspicious_child.yml)

**False positives and tuning.** `vbc.exe` and `csc.exe` are counted in `compiles` but never raise a row alone, because ASP.NET compiles normal pages with them. Elastic [treats vbc.exe as supporting evidence][2], and Sophos saw [a burst of vbc.exe compiles][9] as the first sign. Some line-of-business apps start `cmd.exe`; exclude them by host and command, not by parent name.

**Rating.** Confidence medium, noise medium, cost medium.

### H4: Machine key, secret and cloud credential theft

**Hypothesis.** The attacker read ASP.NET machine keys, searched for secrets or asked the cloud metadata service for credentials.

**Data source.** Process events. Field: `process.command_line`. Attackers ran `findstr` for `machineKey` and [read ValidationKeyInternal and DecryptionKeyInternal by reflection][2] ([Talos][5] shows the same PowerShell). Huntress adds [reg.exe queries of the ASP.NET AutoGenKeys store][3] and a `findstr` for AWS keys and connection strings. Check Point saw [SAM and SECURITY hive dumps][7].

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    cmd RLIKE """.*(validationkeyinternal|decryptionkeyinternal|machinekeysection|system\.web/machinekey).*""", "machine key read through the config API",
    cmd RLIKE """.*(findstr|find|select-string).*(machinekey|validationkey|decryptionkey).*""", "search for machine keys",
    cmd RLIKE """.*reg(\.exe)? +query.*\\microsoft\\asp\.net.*""", "ASP.NET key store read from the registry",
    cmd RLIKE """.*(findstr|select-string).*(aws_secret_access_key|aws_access_key_id|connectionstring|database_url).*""", "search for secrets in files",
    cmd RLIKE """.*169\.254\.169\.254.*""", "cloud metadata request",
    cmd RLIKE """.*reg(\.exe)? +save +hklm\\(sam|security).*""", "SAM or SECURITY hive saved",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line),
        parents = VALUES(process.parent.name), users = VALUES(user.name), first_seen = MIN(@timestamp) BY host.name
| SORT first_seen
```

KQL, for direct key and metadata access:

```kql
process.command_line : (*ValidationKeyInternal* or *DecryptionKeyInternal* or *machineKey* or *validationKey* or *decryptionKey* or *AutoGenKey* or *169.254.169.254*)
```

Sigma: [h4_aspnet_machine_key_theft.yml](sigma/h4_aspnet_machine_key_theft.yml)

**False positives and tuning.** The query covers every process, because the search often runs from a `cmd.exe` grandchild of `w3wp.exe`. Planned key rotation and cloud agents that read instance metadata will match; exclude them by image path and account. Treat any key search from an IIS app pool account as key exposure and rotate the keys.

**Rating.** Confidence medium, noise medium, cost medium.

### H5: Web shells and staging files on IIS servers

**Hypothesis.** The attacker left a file that survives the patch: a web shell, a payload folder or a ransomware project file.

**Data source.** Elastic Defend or Sysmon file events. Fields: `file.path`, `file.name`, `file.extension`, `process.name`. Names seen: [_vti_ plus six hex characters in aspnet_client][3], [settings_prod_ pages and pages decoded by certutil][2], `C:\ProgramData\DeviceHealth_` plus ten hex characters with `project.xml` for [Sorry ransomware][3], `C:\ProgramData\WinHost\` from Elastic, and [C:\ProgramData\winsvc.exe and C:\ProgramData\MinerMonitor\][7] from Check Point.

```esql
FROM logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days AND file.path IS NOT NULL
| EVAL path = TO_LOWER(file.path), writer = TO_LOWER(process.name)
| EVAL signal = CASE(
    path RLIKE """.*\\(_vti_[0-9a-f]{6}|settings_prod_[^\\]*)\.aspx""", "web shell name seen in this campaign",
    path RLIKE """.*\.(aspx|ashx|asmx|asp|php)""" AND writer IN ("w3wp.exe", "cmd.exe", "powershell.exe", "certutil.exe"), "server page written by IIS or a shell",
    path RLIKE """.*\\programdata\\devicehealth_[0-9a-f]{10}\\(project|task)\.xml""", "Sorry ransomware staging",
    path RLIKE """.*\\programdata\\(winhost\\.*|winsvc\.exe|minermonitor\\.*)""", "payload folder seen in this campaign",
    path RLIKE """.*\\windows\\temp\\(s\.b64|o_[a-z0-9]{6}\.txt)""", "staging or command output file",
    null)
| WHERE signal IS NOT NULL
| STATS files = COUNT_DISTINCT(path), signals = VALUES(signal), paths = VALUES(file.path),
        writers = VALUES(process.name), first_seen = MIN(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.name : (_vti_*.aspx or settings_prod_*.aspx or "s.b64" or "winsvc.exe" or "winhost.exe") or file.path : *DeviceHealth_*project.xml or (file.extension : ("aspx" or "ashx") and process.name : ("w3wp.exe" or "certutil.exe" or "cmd.exe" or "powershell.exe"))
```

Sigma: [h5_iis_web_shell_write.yml](sigma/h5_iis_web_shell_write.yml)

**False positives and tuning.** Deployment tools write pages too, so the generic page rule only fires when the writer is `w3wp.exe`, a shell or certutil. Apps that write pages at run time need an exclusion by path. This hunt cannot see in-memory shells. Unit 42 found one miner that persisted through a DLL in `preStartInitList.web` under [Temporary ASP.NET Files][6], so check that file by hand on suspect servers.

**Rating.** Confidence medium, noise medium, cost medium.

### H6: Follow-on tooling and persistence

**Hypothesis.** After the first check, an operator escalated to SYSTEM, created a task, added a Defender exclusion, made an account or started a miner.

**Data source.** Process events. Fields: `process.name`, `process.command_line`, `user.name`. Sources: potato tools ([Check Point][7], [Huntress][3]), task names [WinHostUpdate and WinHostBoot][2], [WinComponent, WinWatchdog and MinerMonitorAgent][7], [MicrosoftEdgeUpdateTask plus four hex characters][3], WMI downloads and a [Defender exclusion for comsvcs.dll][2], and a miner run as [iisexpress_worker.exe][6].

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL name = TO_LOWER(process.name), cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    name == "msbuild.exe" AND cmd RLIKE """.*\\programdata\\devicehealth_[0-9a-f]{10}\\project\.xml.*""", "Sorry ransomware MSBuild project",
    cmd RLIKE """.*(godpotato|sweetpotato|efspotato|printspoofer|potato-oneclick).*""", "potato privilege escalation",
    cmd RLIKE """.*schtasks.*/create.*(winhostupdate|winhostboot|wincomponent|winwatchdog|minermonitoragent|microsoftedgeupdatetask[0-9a-f]{4}([^a-z].*)?|devicehealth\\d[0-9a-f]{10}).*""", "scheduled task name seen in this campaign",
    cmd RLIKE """.*wmic.*process +call +create.*""", "process started through WMI",
    cmd RLIKE """.*add-mppreference.*-exclusion(path|process).*""", "Defender exclusion added",
    cmd RLIKE """.*net1? +user +[^ ]+ +[^ ]+ +/add.*""", "local account created",
    cmd RLIKE """.*(xmrig|stratum\+|--donate-level|moneroocean|nanopool).*""" OR name == "iisexpress_worker.exe", "cryptominer",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line),
        parents = VALUES(process.parent.name), first_seen = MIN(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
process.command_line : (*GodPotato* or *SweetPotato* or *EfsPotato* or *PrintSpoofer* or *WinHostUpdate* or *WinComponent* or *MinerMonitorAgent* or *DeviceHealth_*project.xml*) or process.name : "iisexpress_worker.exe"
```

**False positives and tuning.** Administrators add Defender exclusions and local accounts. Review those rows by user and change ticket. The Edge pattern needs four hex characters after `MicrosoftEdgeUpdateTask`, so the real `MicrosoftEdgeUpdateTaskMachineCore` and `MachineUA` tasks do not match.

**Rating.** Confidence medium, noise medium, cost medium.

### H7: Published indicators

**Hypothesis.** A server talked to known payload or exploit infrastructure, or holds a known payload.

**Data source.** Endpoint, IIS and firewall logs. Fields: `source.ip`, `destination.ip`, `dns.question.name`, `destination.domain`, `url.domain`, `process.hash.sha256`, `file.hash.sha256`.

```esql
FROM logs-endpoint.events.*, logs-iis.access-*, logs-windows.sysmon_operational-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*
| WHERE @timestamp > NOW() - 60 days
| EVAL src = REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1"),
       dst = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1"),
       domain = REPLACE(TO_LOWER(COALESCE(dns.question.name, destination.domain, url.domain)), """\.([a-z]+)$""", "[.]$1"),
       sha256 = TO_LOWER(COALESCE(process.hash.sha256, file.hash.sha256))
| EVAL ip = MV_APPEND(COALESCE(src, ""), COALESCE(dst, ""))
| MV_EXPAND ip
| WHERE ip IN (
    "51.158.203[.]95", "143.246.211[.]95", "165.227.148[.]134", "185.177.72[.]45", "162.55.129[.]241", "168.144.137[.]247",
    "198.211.104[.]54", "180.71.194[.]241", "182.255.88[.]100", "177.231.251[.]14", "132.243.175[.]158", "130.12.182[.]25",
    "45.39.198[.]18", "186.240.199[.]73", "69.48.229[.]90", "144.208.127[.]163", "162.35.108[.]23", "2.57.122[.]129",
    "149.104.111[.]71", "149.104.111[.]81", "149.104.83[.]63", "39.109.109[.]18", "115.231.176[.]128", "45.86.68[.]64",
    "91.92.43[.]233", "179.43.175[.]22", "9.247.136[.]111", "151.243.18[.]14", "129.226.91[.]205", "38.102.85[.]181")
  OR domain IN (
    "localaiphotoshop[.]com", "near-copper-alligator.myfilebase[.]com", "ai4education[.]me", "microsoftupdateonline[.]com",
    "nemesis-relay.infraestrutura-dab.workers[.]dev", "c05.45-39-198-18.sslip[.]io", "kaquanhao.oss-cn-hongkong.aliyuncs[.]com",
    "td-pool-01.f1push-eino.workers[.]dev", "i.jiancai008[.]com", "ftp.jiancai008[.]com", "i.zhzy999[.]net", "x.trustx[.]cc")
  OR sha256 IN (
    "b97191ad4bdd5a681304d037e1d09870dca0a82a7c35f98cdc69b3b53c770410",
    "42f6ad2519861fa5a4b95ec8bebc6f37c600c6f68acccb1410e0becf990603c7",
    "874821f875cd379afcc8a041aeae03233b1ca38e70ce813f1695253ba9ba3235",
    "d5046cdc58e9defb778d7c2eda85fcabf03d50dfd8f9cefb3b1f5b03fe1718ec",
    "d68da6f6700869d5bae41a9df9eb88ae2c6d58fa3ca57f527e7d3ee9e8f83bc8",
    "2f87b0754e7e7dae88e753e29a890d65f0c3edcb6fe688fc97fd8237afb71495",
    "69c51deecd92d7b1be6436d8fd81c49a6e6a6e4298210cf1dd13331647eb63b1",
    "359da271d6edf327c626a7048780f8eaa30f4df0564da5d905686b8b4afe4d64",
    "9f43186ff13c5ff299c1b52b7ba1bfb82f7a48c7cd9620c9d66a58b99a565363",
    "c172cb49d6d903249d222772f912abe5b8f0334d402eb0a7f8011ad4c949a7fe",
    "252e15d1ecbe64f51a634a0ce8903021c7c46ac0cae695f6dd86f298da064541",
    "2d21e9a8eb5c3ce00c1e24486c2553aedc05797c79b63dd7be259a5f1aa063ef",
    "74e4899e69fefb32e1655dc637601fbd5b9902cc8e302d437e872017d8ddff09",
    "8f88e784da8eb0a402c5f4ff9acd384803ed9b6de124f859ffb34863d486c1e4",
    "b67e9477a0abebe0d9eafdb295c6f085dd8f003f368c138e5529f9e3e728ec6a",
    "dffb8d9dabf39a4c7acde03b7874cd697293aaa0526be7363fe3c68e1e72b764",
    "958313a5d79f9746dfc993f86b27f14a5b1afde8828c4ce6b1a250317eb2a93e",
    "7ae476e5512cfc5a1b8e43047ffd4e9d04b0e5d4ba80db5e1c0f3c99f655ebfe",
    "99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820",
    "1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96",
    "1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0",
    "3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb")
| STATS events = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, ip, domain, sha256
| SORT first_seen
```

**False positives and tuning.** The query defangs the log value before it compares, so you can paste it as it is. Elastic warns that [some infrastructure may be shared or legitimate][2]. Check the date of any match against the source in `iocs.csv`.

**Rating.** Confidence medium, noise low, cost high.

## Triage

1. Confirm the .NET Framework build and the last reboot time. A pending reboot means the server is still vulnerable.
2. Preserve IIS logs and any `C:\Windows\TEMP\o_*.txt` files before you clean up. Huntress notes they show [which commands ran][3].
3. Run H1 over the whole exposure window. Then run H3 and H4 for every host with a hit, and for every exposed host without IIS logs.
4. Elastic shows that [.compiled records in Temporary ASP.NET Files][2] can keep the injected code even without logs. Copy that folder before you clear it.
5. List `.aspx` and `.ashx` files in each webroot and compare them with the release. Check `aspnet_client` and the other folders Huntress names.
6. Look for new local accounts, WinRM or RDP turned on, unknown scheduled tasks and Defender exclusions. Unit 42 saw a [hidden admin named nmsadm][6].
7. Review cloud audit logs for the server's instance role if H4 shows metadata requests.

## Containment

1. If anything beyond a check ran, isolate the host and rebuild it from a trusted image.
2. Block the domains and addresses in [iocs.csv](iocs.csv) at DNS, the proxy and the firewall.
3. Add the file hashes in [iocs.csv](iocs.csv) to the block list of your endpoint protection.

## Hardening

- Install the [December .NET Framework update][4] and reboot. Restarting IIS is not enough.
- Install the Windows update for iis2bleed too. Unit 42 also recommends the [out-of-band IIS update for CVE-2026-105519][6].
- Rotate ASP.NET machine keys and every secret in `web.config` on any server that was exposed. Patching [does not void a stolen key][2].
- Do not put an isolated server back online before it is patched. Huntress saw such servers [compromised again within 5 to 15 minutes][3].
- Move off Windows Server 2012 and 2012 R2, or take those sites off the internet.
- Run app pools as low-privilege accounts. Exchange pools [run as LocalSystem][6], so exploitation there gives SYSTEM at once.
- Limit outbound traffic from IIS servers. Check Point says most payloads came [over plain HTTP from bare IP addresses][7].
- Keep H1 and the H3 Sigma rule as standing alerts.

## References

1. [When the web shell never lands: Detecting NemesIIS and iis2bleed][1], Elastic Security Labs, 2026-12-09
2. [Beyond the exploit: Hunting NemesIIS post-exploitation in the wild][2], Elastic Security Labs, 2026-12-10
3. [Exploitation of NemesIIS (CVE-2026-142748) Targets IIS Servers Running ASP.NET][3], Huntress, 2026-12-09, updated to 2026-12-15
4. [.NET Framework Remote Code Execution Vulnerability CVE-2026-142748][4], Microsoft, 2026-12-08, revised 2026-12-23
5. [CVE-2026-142748 (NemesIIS) and CVE-2026-145705 (IIS2Bleed)][5], Cisco Talos, 2026-12-10
6. [NemesIIS: Critical Unauthenticated Vulnerabilities in Microsoft IIS, ASP.NET Actively Exploited][6], Unit 42, 2026-12-11, updated to 2026-12-14
7. [One Exploit, Many Actors: Inside the First 34 Hours of CVE-2026-142748 Attacks on IIS][7], Check Point Research, 2026-12-16
8. [IIS servers under siege: Inside a week of mass NemesIIS exploitation][8], ESET, 2026-12-16
9. [The NemesIIS case that wasn't: how a hands-on intruder hid among the exploiters][9], Sophos, 2026-12-18

[1]: https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection
[2]: https://www.elastic.co/security-labs/threat-command/nemesiis-post-exploitation-hunting-iis
[3]: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
[4]: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748
[5]: https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/
[6]: https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/
[7]: https://research.checkpoint.com/2026/one-exploit-many-actors-inside-the-first-34-hours-of-cve-2026-142748-attacks-on-iis/
[8]: https://www.eset.com/blog/en/research/iis-servers-siege-week-nemesiis-exploitation/
[9]: https://www.sophos.com/en-us/blog/the-nemesiis-case-that-wasnt
