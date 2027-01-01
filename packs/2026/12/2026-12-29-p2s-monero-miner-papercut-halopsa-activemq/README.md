# p2s crew puts Monero miners on PaperCut, HaloPSA and ActiveMQ servers within days of each flaw

2026-12-29

**Severity: high.** Fresh server flaws used within a day, with root access on at least 29 servers and a miner that hides when the server is busy.

## What happened

Lupovis obtained the files and the web server log of a mining crew that [calls itself p2s][1]. PaperCut servers fetched its miner settings from [25 December 2026, a day after PaperCut's first warning][1], and HaloPSA servers from 28 December, a day after the Halo2Shell exploit came out. On 29 December [19 ActiveMQ brokers ran its payload in 22 minutes][1], though a mistake in that script probably stopped the miner from starting. The log holds [2,873 different settings files in five days][1], one for each machine where a script ran, but the mining pool showed only 15 active workers. On at least 29 servers the crew [has root and runs its own command scripts][1]. Lupovis does not know which ActiveMQ flaw was used on each broker, and [has not linked the crew to a known group][1].

## Who is at risk

- PaperCut NG and MF servers [before 26.0.8 and 25.0.15][1] that the internet can reach on port 9191 or 9192.
- Self-hosted HaloPSA [before 2.250.115 (stable) or 2.264.9 (beta)][3].
- ActiveMQ Classic [before 5.19.13 and 6.4.1][1], through the [Jolokia interface or a WebSocket connector][4]. The first route works with the [default `admin:admin` login][1].
- Servers that run phone systems. [More than a third of the servers with root access][1] look like telephony systems. The crew's files do not name the flaw used there.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1190 | Exploit Public-Facing Application | Requests to PaperCut, HaloPSA and ActiveMQ servers |
| T1059.007 | Command and Scripting Interpreter: JavaScript | Script in a PaperCut printer registration |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | pc.sh, mt.sh and the kdevw.sh wrapper |
| T1059.003 | Command and Scripting Interpreter: Windows Command Shell | wstage.bat on Windows |
| T1059.001 | Command and Scripting Interpreter: PowerShell | pcw-pc scripts on Windows PaperCut servers |
| T1105 | Ingress Tool Transfer | Miner and settings fetched from the crew's server |
| T1053.003 | Scheduled Task/Job: Cron | Cron job every five minutes |
| T1053.005 | Scheduled Task/Job: Scheduled Task | EdgeUpdSvc and WinCacheSync tasks |
| T1098.004 | Account Manipulation: SSH Authorized Keys | Root key with the comment p2s-fs |
| T1222.002 | File and Directory Permissions Modification: Linux and Mac Permissions | chattr -i on authorized_keys |
| T1685 | Disable or Modify Tools | Crew addresses added to the fail2ban ignore list |
| T1036.005 | Masquerading: Match Legitimate Resource Name or Location | Names that look like systemd and Edge files |
| T1572 | Protocol Tunneling | SSH tunnel to the mining pool |
| T1496.001 | Resource Hijacking: Compute Hijacking | XMRig mines Monero |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, and come from [the files Lupovis obtained][1]. The mining pool and the file sharing site are public services that others use too. The crew can rename its files at any time.

## Hunts

### H1: p2s miner files and wrapper on Linux

**Hypothesis.** The crew's script put a miner in a hidden folder and keeps it alive with a wrapper and a cron job.

**Data source.** Elastic Defend file and process events, or file integrity monitoring. Fields: `file.path`, `process.command_line`. The script uses [`/tmp/.vsync-<tag>` on PaperCut servers and `/var/lib/.sysd-<hex>` on brokers][1].

```esql
FROM logs-endpoint.events.file-*, logs-endpoint.events.process-*, logs-fim.event-*
| WHERE @timestamp > NOW() - 60 days
| EVAL text = CONCAT(COALESCE(file.path, ""), " ", COALESCE(process.command_line, ""))
| EVAL signal = CASE(
    text RLIKE """.*(p2s_kdev|kdevw\.sh|kdevcfg-).*""", "miner, settings or wrapper by name",
    text RLIKE """.*/tmp/\.vsync-.*""", "folder of the PaperCut route",
    text RLIKE """.*/var/lib/\.sysd-[0-9a-f]{8}.*""", "folder of the ActiveMQ route",
    text RLIKE """.*/(var/tmp/\.cache/\.kdev|tmp/\.kdev|tmp/\.cbl\.sh|tmp/\.cmdv2|var/tmp/\.cmdv3|etc/\.cfgv).*""", "file from a server with root access",
    text RLIKE """.*/\.wsingle.*""", "lock folder of the wrapper",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), files = VALUES(file.path), commands = VALUES(process.command_line), users = VALUES(user.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.path : (*/.vsync-* or */.sysd-* or *p2s_kdev* or *kdevw.sh or */.wsingle* or */.kdev* or */tmp/.cbl.sh or */etc/.cfgv) or process.command_line : (*/.vsync-* or */.sysd-* or *p2s_kdev* or *kdevw.sh* or *.wsingle*)
```

Sigma: [h1_p2s_linux_miner.yml](sigma/h1_p2s_linux_miner.yml)

**False positives and tuning.** No known product uses these names. If someone in your team runs the search commands from the report, the process events show that too.

**Rating.** Confidence high, noise low, cost medium.

### H2: p2s miner, task and log on Windows

**Hypothesis.** The crew's script set up XMRig with a task that looks like a Windows or Edge job.

**Data source.** Elastic Defend or Sysmon file and process events. Fields: `file.path`, `process.command_line`. Lupovis lists the tasks [`EdgeUpdSvc<tag>` and `WinCacheSync`, and a miner in the `Windows\Caches` folder][1].

```esql
FROM logs-endpoint.events.file-*, logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL text = REPLACE(TO_LOWER(CONCAT(COALESCE(file.path, ""), " ", COALESCE(process.executable, ""), " ", COALESCE(process.command_line, ""))), """\\""", "/")
| EVAL signal = CASE(
    text RLIKE """.*(edgeupdsvc|wincachesync).*""", "scheduled task of the crew",
    text RLIKE """.*/windows/temp/msedge_upd\.log.*""", "miner log",
    text RLIKE """.*/programdata/microsoft/windows/caches/.*xmrig.*""", "miner in the Caches folder",
    text RLIKE """.*/temp/xsvc[^/]*/.*""", "folder of the batch script",
    text RLIKE """.*ssh.* -i [^ ]*/windows/temp/k .*""", "SSH tunnel with the crew's key",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), files = VALUES(file.path), commands = VALUES(process.command_line), users = VALUES(user.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
process.command_line : (*EdgeUpdSvc* or *WinCacheSync* or *msedge_upd.log* or *ssh*Windows*Temp*k*supportxmr*) or file.path : (*Tasks*EdgeUpdSvc* or *Tasks*WinCacheSync* or *Windows*Temp*msedge_upd.log or *Windows*Caches*xmrig* or *Temp*xsvc*xmrig*)
```

Sigma: [h2_p2s_windows_task.yml](sigma/h2_p2s_windows_task.yml)

**False positives and tuning.** Real Edge update tasks start with `MicrosoftEdgeUpdate`, so they do not match. Programs by other makers could use a task name with `WinCacheSync`, but none is known.

**Rating.** Confidence high, noise low, cost medium.

### H3: PaperCut or ActiveMQ process starts a download script

**Hypothesis.** The flaw makes the Java process of the server start a shell that fetches the crew's script.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.parent.name`, `process.command_line`. On PaperCut the script runs [`setsid nohup /bin/sh` on Linux and `start /b` with a batch file on Windows][1]. On ActiveMQ it starts with [a request to `/amq-hit-<host>-<user id>`][1].

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL parent = TO_LOWER(process.parent.name), cmd = REPLACE(TO_LOWER(process.command_line), """\\""", "/")
| WHERE parent IN ("java", "java.exe", "pc-app", "pc-app.exe")
| EVAL signal = CASE(
    cmd LIKE "*/amq-hit-*", "ActiveMQ payload of the crew",
    cmd RLIKE """.*setsid nohup /bin/sh [^ ]*/s[a-z0-9]+-[0-9a-f]+\.sh.*""", "PaperCut script on Linux",
    cmd RLIKE """.*start /b .*/w[a-z0-9]+-[0-9a-f]+\.bat.*""", "PaperCut script on Windows",
    cmd RLIKE """.*(curl|wget) .*https?://[0-9]{1,3}(\.[0-9]{1,3}){3}[:/].*""" AND NOT cmd RLIKE """.*https?://(127|10|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\..*""", "download from a bare public address",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line), users = VALUES(user.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, parent
| SORT first_seen
```

```kql
process.parent.name : ("java" or "java.exe" or "pc-app" or "pc-app.exe") and process.command_line : (*amq-hit-* or *setsid*nohup*/bin/sh* or *start*/b*.bat*)
```

Sigma: [h3_java_server_starts_stager.yml](sigma/h3_java_server_starts_stager.yml)

**False positives and tuning.** Java build servers start scripts all day. Limit the query to PaperCut and ActiveMQ hosts if it is noisy. The last signal is a general one and catches other attackers too, but only the ES|QL version has it.

**Rating.** Confidence high, noise low, cost medium.

### H4: Exploit requests and miner downloads in web logs

**Hypothesis.** The crew's request reached a server, or a server fetched the crew's files.

**Data source.** Proxy, web server and network sensor logs. Fields: `url.path`, `url.query`, `http.request.body.content`, `user_agent.original`. The PaperCut request goes to [`/rpc/providers/xmlrpc` and registers a printer with a script in it][1]. ActiveMQ gets [a `brokerConfig=xbean:` address][1].

```esql
FROM logs-network_traffic.http-*, logs-zscaler_zia.web-*, logs-squid.log-*, logs-nginx.access-*, logs-apache.access-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(url.path), agent = TO_LOWER(user_agent.original),
       request = TO_LOWER(CONCAT(COALESCE(url.query, ""), " ", COALESCE(http.request.body.content, "")))
| EVAL signal = CASE(
    path RLIKE """/rpc/providers/xmlrpc/?""" AND request LIKE "*registerprinter*" AND request RLIKE """.*(function\s+convert|java\.lang|processbuilder).*""", "script in a printer registration",
    path RLIKE """/rpc/providers/xmlrpc/?""" AND agent LIKE "python-xmlrpc/*", "Python client on the print provider port",
    request RLIKE """.*brokerconfig(=|%3d)xbean(:|%3a).*""", "broker told to load a remote file",
    path RLIKE """.*/(kdev\.bin|kdevw\.sh|kdevcfg-[^/]+\.json|amq_miner\.tgz|amq\.xml|wstage\.bat|deployed_[^/]+|amq-hit-[^/]+)""", "server fetched or called the crew's files",
    null)
| WHERE signal IS NOT NULL
| STATS requests = COUNT(*), signals = VALUES(signal), paths = VALUES(url.path), agents = VALUES(user_agent.original),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip, destination.ip
| SORT first_seen
```

```kql
(url.path : "/rpc/providers/xmlrpc" and user_agent.original : Python-xmlrpc*) or http.request.body.content : (*registerPrinter*ProcessBuilder* or *brokerConfig=xbean*) or url.query : *brokerConfig=xbean* or url.path : (*/kdev.bin or */kdevw.sh or */kdevcfg-* or */amq_miner.tgz or */wstage.bat or */deployed_* or */amq-hit-*)
```

Sigma: [h4_p2s_web_requests.yml](sigma/h4_p2s_web_requests.yml)

**False positives and tuning.** PaperCut's own print providers use the same path but not a Python client. In-house scripts that talk to PaperCut may use one, so check the source address. Most logs do not hold the request body. A path that starts with `deployed_` could belong to an in-house release tool.

**Rating.** Confidence high, noise low, cost high.

### H5: Commands the crew runs as root

**Hypothesis.** On a server with root access the crew adds its SSH key, opens SSH again and keeps rivals out.

**Data source.** Elastic Defend process events. Field: `process.command_line`. The scripts [add a firewall chain named `APIBLOCK`, clear the immutable flag with `chattr -i`, delete files in `sshd_config.d` and change fail2ban][1].

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 60 days
| EVAL cmd = TO_LOWER(process.command_line)
| EVAL firewall = CASE(cmd RLIKE """.*iptables.* apiblock.*""", 1, 0),
       ssh_key = CASE(cmd LIKE "*p2s-fs*", 1, 0),
       key_unlock = CASE(cmd RLIKE """.*chattr .*-[a-z]*i.*authorized_keys.*""", 1, 0),
       ssh_config = CASE(cmd RLIKE """.*rm .*/etc/ssh/sshd_config\.d/.*""", 1, 0),
       ban_lifted = CASE(cmd RLIKE """.*fail2ban-client .*(addignoreip|unbanip).*""", 1, 0),
       tunnel = CASE(cmd RLIKE """.*ssh.* -l ?[0-9]+:[^ ]*supportxmr.*""", 1, 0)
| STATS firewall = MAX(firewall), ssh_key = MAX(ssh_key), key_unlock = MAX(key_unlock), ssh_config = MAX(ssh_config),
        ban_lifted = MAX(ban_lifted), tunnel = MAX(tunnel), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| EVAL steps = firewall + ssh_key + key_unlock + ssh_config + ban_lifted + tunnel
| WHERE firewall == 1 OR ssh_key == 1 OR tunnel == 1 OR steps >= 2
| SORT steps DESC, first_seen
```

```kql
process.command_line : (*iptables*APIBLOCK* or *p2s-fs* or *chattr*-i*authorized_keys* or *rm*/etc/ssh/sshd_config.d/*)
```

Sigma: [h5_p2s_root_commands.yml](sigma/h5_p2s_root_commands.yml)

**False positives and tuning.** Administrators lift fail2ban bans and edit SSH settings, so one of those steps alone does not show up. Two on one host do. KQL and Sigma show single commands. Shell built-ins such as `echo` leave no process event, so check the key file itself too.

**Rating.** Confidence high, noise low, cost medium.

### H6: Published addresses, pool and hashes

**Hypothesis.** A server contacted the crew's servers or the mining pool, or holds a known file.

**Data source.** Endpoint, DNS and firewall events. Fields: `destination.ip`, `source.ip`, `dns.question.name`, `file.hash.sha256`, `process.hash.sha256`. All values come from [the Lupovis report][1].

```esql
FROM logs-endpoint.events.*, logs-network_traffic.dns-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*
| WHERE @timestamp > NOW() - 60 days
| EVAL dst = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1"),
       src = REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1"),
       name = REPLACE(TO_LOWER(dns.question.name), """\.([a-z]+)$""", "[.]$1"),
       sha256 = COALESCE(process.hash.sha256, file.hash.sha256)
| WHERE dst IN ("164.52.193[.]95", "38.17.125[.]28", "138.197.67[.]242", "159.223.110[.]159", "112.139.214[.]28", "158.220.99[.]156")
  OR src IN ("164.52.193[.]95", "38.17.125[.]28", "138.197.67[.]242", "159.223.110[.]159", "112.139.214[.]28", "158.220.99[.]156")
  OR name LIKE "*supportxmr[.]com"
  OR sha256 IN (
    "b20f39fc00d242e706b6c30367ad811c676e0575050a4ec2f30104b696944b49",
    "46e28698a663359f8e28ae0d3bb239864df397c66f1fd40a0b7c8a52b413aa87",
    "9511d0a00da3e7474e81bd7fb12ad58a8c95853cbd51fdc198fd2a05b6b74f34",
    "d4eeeea12d4c0f2e9e5c1e5421c7993f2627af00521465c9ad942457e519888c",
    "3aad655bb9457cde8028d10d54081782ef3e3aa143831880ac29c79e6e29d13d",
    "b4cb89df0aaa03aea57a4d91359c6a2ce6034b9ecc0c8d36f381e79d9b2b435c",
    "a7f7468f846dcf01c8b86adf0cb586a0758850d2c4d420fb1a8783f3ef78d6f3",
    "c2b026d41bccd2505bc83c201b5a9b79295bbf820534277e13abd72fcefa3cfc",
    "19cd33924548d329b660cbe72c3d8302db60790cac05771d9bab9437f069f226",
    "2b7fd18d6dc5fa0af4a0ce4e926b955ba17d9c559e61b551a047adc15cffb3b4",
    "421f9bca9fe9b843cd8354b9a93fc6810cbf281e09a571e300d37863e850ae32",
    "b8d7b451236ff0990f04849bb8cd58dcb7de31044c306e1f54a71446f32ed259",
    "5a51b98dcc334b37f22723e8468d1bc9fa84daf949a64f50343988e189c7ae5f",
    "ee33cd60f7becb724894f5a6ca80bc22468e250a6401bf0ab4a30759791f9d51",
    "a933a7e845f7a6efa83325db4a825f31f7bf280ced5fc17a65b0453dfa263d9a")
| STATS events = COUNT(*), processes = VALUES(process.name), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, src, dst, name, sha256
| SORT first_seen
```

```kql
dns.question.name : *supportxmr* or file.hash.sha256 : ("b20f39fc00d242e706b6c30367ad811c676e0575050a4ec2f30104b696944b49" or "46e28698a663359f8e28ae0d3bb239864df397c66f1fd40a0b7c8a52b413aa87" or "9511d0a00da3e7474e81bd7fb12ad58a8c95853cbd51fdc198fd2a05b6b74f34") or process.hash.sha256 : "b20f39fc00d242e706b6c30367ad811c676e0575050a4ec2f30104b696944b49"
```

**False positives and tuning.** The pool is public, so a lookup shows mining but not who set it up. Two of the addresses are only on the crew's fail2ban ignore list, so a connection from them is a weaker sign. KQL covers the pool and the main files. Use ES|QL for the full list.

**Rating.** Confidence high, noise low, cost high.

## Triage

1. Find every PaperCut, HaloPSA and ActiveMQ server, its version and whether the internet can reach it.
2. On Linux, list processes in state `T`. The wrapper [freezes the miner when the load goes over 78% of the cores][1], so a stopped process can be the miner.
3. Read the crontab of every user for lines with `vsync`, `sysd-` or `w[.]sh`. The cron job [starts the wrapper again every five minutes][1].
4. Check `/root/.ssh/authorized_keys` for the comment `p2s-fs`, and check whether [`/etc/ssh/sshd_config.d/` was emptied][1].
5. On PaperCut, review the card number scripts and [any printer registered since 24 December][1] that you do not know.
6. On Windows, check scheduled tasks for `EdgeUpdSvc` and `WinCacheSync`, and [`C:\Windows\Temp\msedge_upd.log`][1].
7. Treat a hit as a full server compromise. The same script [could have run anything][1].

## Containment

1. Isolate the server and take a disk image. Patching [does not remove a miner that is already there][1].
2. Remove the cron job or task first, then the wrapper, then the miner. Otherwise it starts again.
3. Where the crew had root, rebuild the server and change every password and key it held.
4. Block the addresses in [iocs.csv](iocs.csv), and the pool if nobody in your company mines.

## Hardening

- Install PaperCut [26.0.8 or 25.0.15][2], HaloPSA [2.250.115 or 2.264.9][3] and ActiveMQ [5.19.13 or 6.4.1][1], or later.
- Keep PaperCut ports 9191 and 9192 and the ActiveMQ path `/api/jolokia/` [off the internet][1].
- Change the ActiveMQ login `admin:admin` and remove [WebSocket connectors you do not use][1].
- Allow these servers to reach only the outside addresses they need.
- Run them with an account that has few rights.

## References

1. [A Monero crew turned the PaperCut and Halo2Shell flaws into mining routes within a day][1], Lupovis, 2026-12-29
2. [PaperCut NG/MF Security Bulletin (29 Dec 2026)][2], PaperCut, 2026-12-29
3. [Checking an on-premise Halo server for the Halo2Shell exploit][3], Halo Service Solutions, 2026-12-28
4. [ActiveMQ Classic Security Advisories][4], Apache Software Foundation, undated

[1]: https://www.lupovis.io/blog/papercut-halo2shell-monero-crew-p2s
[2]: https://www.papercut.com/kb/Main/papercut-ng-mf-security-bulletin-29-dec-2026/
[3]: https://www.usehalo.com/checking-for-a-halo2shell-exploit
[4]: https://activemq.apache.org/components/classic/security
