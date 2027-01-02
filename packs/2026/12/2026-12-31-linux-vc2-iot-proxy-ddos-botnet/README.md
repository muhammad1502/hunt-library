# Linux/VC2 botnet turns routers, cameras and Linux servers into proxies and DDoS nodes

2026-12-31

**Severity: high.** Gives the operator full control of the device, survives reboots, and its control server was live on 30 December.

## What happened

On 31 December 2026 MalwareMustDie described [Linux/VC2, a new bot found on an infected ARM device][1]. Many antivirus names call it Mirai or Hajime, but the author found [neither family fits][1]. The bot can [flood targets, relay traffic for strangers and run any command][1] on routers, cameras, DVRs and small Linux servers. It spreads through [default telnet passwords and old flaws][1], and also tests for a PHP flaw that was fixed on 17 December. It finds its server through [signed settings, a name on the Ethereum blockchain or two built-in host names][1]. In a public sandbox run on 30 December the bot [logged in to its live relay][1], but the number of victims and the operator are [not known][1].

## Who is at risk

- Any device with [telnet open and a default or weak password][1].
- [Dasan GPON routers (CVE-2018-10561, CVE-2018-10562), Hikvision cameras (CVE-2021-36260), Huawei HG532 (CVE-2017-17215) and NETGEAR DGN1000 (CVE-2024-12847)][1].
- [ThinkPHP sites (CVE-2018-20062)][1] and devices with the Realtek SDK. The author links the Realtek request to [CVE-2014-8361 with medium confidence][1].
- PHP sites that use [GBK, GB18030, Big5 or Shift_JIS][1]. This build [only tests for the PHP flaw][1].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1078.001 | Valid Accounts: Default Accounts | 71 default telnet logins |
| T1110.001 | Brute Force: Password Guessing | First 45 logins tried on each connection |
| T1190 | Exploit Public-Facing Application | Old router, camera and ThinkPHP flaws |
| T1595.002 | Active Scanning: Vulnerability Scanning | Scans the local network and the internet |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | Operator shell commands |
| T1053.003 | Scheduled Task/Job: Cron | Cron entries that call .kc.sh every minute |
| T1543.002 | Create or Modify System Process: Systemd Service | Unit .b.service |
| T1037.004 | Boot or Logon Initialization Scripts: RC Scripts | Scripts in init.d and rc.local |
| T1564.001 | Hide Artifacts: Hidden Files and Directories | Hidden folders and dot files |
| T1564.013 | Hide Artifacts: Bind Mounts | Folder mounted over its own /proc entry |
| T1036.005 | Masquerading: Match Legitimate Resource Name or Location | Copy named sshd |
| T1027.002 | Obfuscated Files or Information: Software Packing | Packed with UPX |
| T1685 | Disable or Modify Tools | Stops packet capture and debugging tools |
| T1686 | Disable or Modify System Firewall | Firewall rules that lock others out |
| T1102.001 | Web Service: Dead Drop Resolver | Server name stored on the Ethereum blockchain |
| T1571 | Non-Standard Port | TLS on port 9001 |
| T1496.002 | Resource Hijacking: Bandwidth Hijacking | Victim line used as a proxy |
| T1498.001 | Network Denial of Service: Direct Network Flood | TCP, UDP, GRE, DNS and web floods |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, and come from [MalwareMustDie][1]. The eight addresses are [trusted by the bot][1], and not every one was seen as a control server. The name `r2` under the second domain [no longer resolved on 31 December][1].

## Hunts

### H1: Hidden folders and start-up files of the bot

**Hypothesis.** The bot copied itself to a hidden folder and registered itself to start again.

**Data source.** Elastic Defend file events or file integrity monitoring on Linux. Field: `file.path`. The report lists [five hidden folders, the helper script `.kc.sh`, the start-up files][1] and [the lock files][1].

```esql
FROM logs-endpoint.events.file-*, logs-fim.event-*
| WHERE @timestamp > NOW() - 30 days
| EVAL path = TO_LOWER(file.path)
| EVAL signal = CASE(
    path RLIKE """(/var/lib/\.httpd_cache|/root/\.vc|/usr/local/bin/\.vc|/var/tmp/\.vc|/home/\.vc)(/.*)?""", "hidden folder",
    path RLIKE """/etc/(cron\.d/\.vc2|init\.d/s99vc2|systemd/system/(\.b|vc2b-[^/]*)\.service)""", "start-up file",
    path RLIKE """.*/\.kc\.sh""", "helper script",
    path == "/tmp/.wl", "loader",
    path RLIKE """(/tmp|/dev/shm|/var/lib/misc|/etc)/\.l([2-9]|1[0-2])?\.h""", "lock file",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), paths = VALUES(file.path), programs = VALUES(process.executable),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.path : (/var/lib/.httpd_cache* or /root/.vc/* or /usr/local/bin/.vc/* or /var/tmp/.vc/* or /home/.vc/* or "/etc/cron.d/.vc2" or "/etc/init.d/S99vc2" or "/etc/systemd/system/.b.service" or */.kc.sh or "/tmp/.wl")
```

**False positives and tuning.** No normal software is known to use these names. Most routers and cameras cannot run an agent, so check them from the network with H4 to H6.

**Rating.** Confidence high, noise low, cost medium.

### H2: Bot process, its settings or its hidden /proc entry

**Hypothesis.** The bot runs under the name sshd, or a loader started it with its own settings.

**Data source.** Elastic Defend process events on Linux. Fields: `process.executable`, `process.command_line`. The bot [calls its copy `sshd`][1], passes [settings that start with `VC2_`][1] and [mounts an empty folder over its entry in /proc][1].

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 30 days
| EVAL exe = TO_LOWER(process.executable), cmd = process.command_line
| EVAL signal = CASE(
    cmd RLIKE """.*VC2_[A-Z]{1,10}=.*""", "bot setting on the command line",
    exe RLIKE """(/var/lib/\.httpd_cache|/root/\.vc|/usr/local/bin/\.vc|/var/tmp/\.vc|/home/\.vc)/.*""", "program in a hidden folder",
    cmd RLIKE """.*/\.kc\.sh.*""", "helper script",
    cmd RLIKE """.*mount .*bind.* /proc/[0-9]+/?""", "folder mounted over a process",
    exe RLIKE """/(tmp|var|home|root|dev|run)/(.*/)?sshd""", "sshd in an unusual folder",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), programs = VALUES(process.executable), commands = VALUES(process.command_line),
        parents = VALUES(process.parent.executable), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
process.command_line : (*VC2_*=* or */.kc.sh* or *mount*bind*/proc/*) or process.executable : (/var/lib/.httpd_cache/* or /root/.vc/* or /usr/local/bin/.vc/* or /var/tmp/.vc/* or /home/.vc/* or /tmp/*sshd)
```

Sigma: [h2_linux_vc2_process.yml](sigma/h2_linux_vc2_process.yml)

**False positives and tuning.** Container tools can mount over single files in /proc, but not over a numbered folder. Build and test systems may start their own `sshd` from `/tmp` or a home folder.

**Rating.** Confidence high, noise low, cost medium.

### H3: Firewall rules that close telnet and other service ports

**Hypothesis.** The bot locks other attackers and the owner out of the device.

**Data source.** Elastic Defend process events on Linux. Field: `process.command_line`. Look for [new rules for ports 22, 23, 2323, 5555, 2375, 6379 or 5038][1]. A sandbox run showed [hundreds of iptables calls][1].

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 30 days AND process.name RLIKE """(xtables-.*|iptables.*)"""
| EVAL cmd = process.command_line
| WHERE cmd LIKE "*DROP*" AND cmd RLIKE """.*INPUT.*"""
| EVAL port = CASE(
    cmd RLIKE """.*port[s]? (.*,)?2323(,.*| .*)?""", "2323",
    cmd RLIKE """.*port[s]? (.*,)?23(,.*| .*)?""", "23",
    cmd RLIKE """.*port[s]? (.*,)?5555(,.*| .*)?""", "5555",
    cmd RLIKE """.*port[s]? (.*,)?2375(,.*| .*)?""", "2375",
    cmd RLIKE """.*port[s]? (.*,)?6379(,.*| .*)?""", "6379",
    cmd RLIKE """.*port[s]? (.*,)?5038(,.*| .*)?""", "5038",
    null)
| WHERE port IS NOT NULL
| STATS rules = COUNT(*), ports = COUNT_DISTINCT(port), port_list = VALUES(port), commands = VALUES(process.command_line),
        parents = VALUES(process.parent.executable), first_seen = MIN(@timestamp) BY host.name, window = BUCKET(@timestamp, 1 hour)
| WHERE ports >= 3
| SORT first_seen
```

**False positives and tuning.** A hardening script can close the same ports. It normally runs from a known management tool and closes many more. Look at `parents`.

**Rating.** Confidence medium, noise low, cost medium.

### H4: Published names, addresses, certificate and hashes

**Hypothesis.** A device talks to the relay servers or holds a known build.

**Data source.** DNS, TLS, proxy and firewall logs, and file hashes from endpoints. Fields: `dns.question.name`, `tls.server.issuer`, `destination.ip`, `process.hash.sha256`. The report lists [three host names, eight trusted addresses and the certificate name `VC2 Internal CA`][1].

```esql
FROM logs-endpoint.events.*, logs-network_traffic.dns-*, logs-network_traffic.tls-*, logs-squid.log-*, logs-zscaler_zia.web-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*, logs-cisco_asa.log-*
| WHERE @timestamp > NOW() - 30 days
| EVAL domain = REPLACE(TO_LOWER(COALESCE(dns.question.name, url.domain, tls.client.server_name)), """\.([a-z]+)$""", "[.]$1"),
       address = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1"),
       inbound = REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1"),
       sha256 = COALESCE(process.hash.sha256, file.hash.sha256)
| EVAL signal = CASE(
    domain RLIKE """(.*\.)?(buberkuber\[\.\]com|mooopook\[\.\]biz)""", "host name",
    tls.server.issuer LIKE "*VC2 Internal CA*", "certificate",
    address IN ("77.90.185[.]224", "103.47.145[.]224", "103.47.145[.]182", "103.47.145[.]226",
      "45.115.26[.]46", "85.155.15[.]83", "85.155.15[.]25", "2.57.122[.]65"), "address, outbound",
    inbound IN ("77.90.185[.]224", "103.47.145[.]224", "103.47.145[.]182", "103.47.145[.]226",
      "45.115.26[.]46", "85.155.15[.]83", "85.155.15[.]25", "2.57.122[.]65"), "address, inbound",
    sha256 IN (
      "3b9cd8d47e4ab9d19053eb870707cdb8d671aafd3c7ab40848420c738c4b1f73",
      "27cc39dd989b29e8c516e9906bfcc377a677390dff4c84accb0be7d7619fa4d1",
      "2db205a8dad08dedb9d7123466e94cdbe0afb1dcd2497d310efdcb83d25db2c8",
      "123190befab29eb8cbd19e897e37b20aa67bbca15677883811cac368acfa5154"), "file hash",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), names = VALUES(domain), addresses = VALUES(address), ports = VALUES(destination.port),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, source.ip
| SORT first_seen
```

```kql
tls.server.issuer : *VC2*Internal*CA* or process.hash.sha256 : ("3b9cd8d47e4ab9d19053eb870707cdb8d671aafd3c7ab40848420c738c4b1f73" or "27cc39dd989b29e8c516e9906bfcc377a677390dff4c84accb0be7d7619fa4d1" or "2db205a8dad08dedb9d7123466e94cdbe0afb1dcd2497d310efdcb83d25db2c8" or "123190befab29eb8cbd19e897e37b20aa67bbca15677883811cac368acfa5154") or file.hash.sha256 : ("3b9cd8d47e4ab9d19053eb870707cdb8d671aafd3c7ab40848420c738c4b1f73" or "27cc39dd989b29e8c516e9906bfcc377a677390dff4c84accb0be7d7619fa4d1" or "2db205a8dad08dedb9d7123466e94cdbe0afb1dcd2497d310efdcb83d25db2c8" or "123190befab29eb8cbd19e897e37b20aa67bbca15677883811cac368acfa5154")
```

**False positives and tuning.** An inbound hit alone can be a scan that failed. A lookup, a certificate or an outbound hit from a device means [it is very likely infected][1]. New TLS versions hide the certificate from network sensors. KQL covers the certificate and the hashes only.

**Rating.** Confidence high, noise low, cost high.

### H5: Progress requests and signed settings over plain HTTP

**Hypothesis.** A device reports each step of the infection, or downloads its settings.

**Data source.** Proxy logs and HTTP traffic. Field: `url.path`. The loader and the bot request [`/m/h-`, `/m/boot-` and `/m/cve-ok`][1], and the bot fetches [`/cfg` and `/cfg.sig` on port 80][1].

```esql
FROM logs-network_traffic.http-*, logs-squid.log-*, logs-zscaler_zia.web-*, logs-panw.panos-*
| WHERE @timestamp > NOW() - 30 days
| EVAL path = TO_LOWER(url.path)
| EVAL signal = CASE(
    path RLIKE """/m/h-.+-lp""", "waits for commands",
    path RLIKE """/m/h-.+-fail""", "no relay reached",
    path RLIKE """/m/(h|boot)-.+""", "progress request",
    path RLIKE """/m/cve-ok.*""", "exploit worked",
    path == "/cfg.sig", "signed settings",
    null)
| WHERE signal IS NOT NULL
| STATS requests = COUNT(*), signals = VALUES(signal), paths = VALUES(url.path), servers = VALUES(destination.ip),
        agents = VALUES(user_agent.original), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip
| SORT first_seen
```

```kql
url.path : (/m/h-* or /m/boot-* or /m/cve-ok* or "/cfg.sig")
```

Sigma: [h5_linux_vc2_http.yml](sigma/h5_linux_vc2_http.yml)

**False positives and tuning.** Another product could use a file called `cfg.sig`. A request to `/m/h-` or `/m/boot-` is a strong sign. The bot [does not send progress requests when systemd starts it][1], so an empty result proves nothing.

**Rating.** Confidence high, noise low, cost high.

### H6: Quiet device scans for telnet or uses an Ethereum gateway and port 9001

**Hypothesis.** An infected device looks for new victims, or finds its server through the blockchain.

**Data source.** Firewall, flow and DNS logs. Fields: `source.ip`, `destination.port`, `dns.question.name`. The bot scans [telnet ports][1], talks to its relay [on port 9001 or 443][1] and can ask [two public Ethereum gateways][1].

```esql
FROM logs-panw.panos-*, logs-fortinet_fortigate.log-*, logs-cisco_asa.log-*, logs-endpoint.events.network-*, logs-network_traffic.dns-*
| WHERE @timestamp > NOW() - 14 days AND CIDR_MATCH(source.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
| EVAL name = REPLACE(TO_LOWER(dns.question.name), """\.([a-z]+)$""", "[.]$1")
| EVAL telnet_target = CASE(destination.port IN (23, 2323), TO_STRING(destination.ip), null),
       relay_port = CASE(destination.port == 9001 AND NOT CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"), 1, 0),
       gateway = CASE(name IN ("nodes.mewapi[.]io", "eth.blockscout[.]com"), 1, 0)
| WHERE telnet_target IS NOT NULL OR relay_port == 1 OR gateway == 1
| STATS telnet_targets = COUNT_DISTINCT(telnet_target), relay_events = SUM(relay_port), gateway_lookups = SUM(gateway),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip, day = BUCKET(@timestamp, 1 day)
| WHERE telnet_targets >= 50 OR (relay_events > 0 AND gateway_lookups > 0)
| SORT telnet_targets DESC
```

**False positives and tuning.** Network scanners and monitoring systems reach many telnet ports. Tor relays [also use port 9001][1], and crypto wallets use the same gateways. Limit the query to camera, router and server networks if you can. Do not block the gateways for everyone, because they are [legitimate services][1].

**Rating.** Confidence medium, noise medium, cost high.

### H7: Exploit requests that carry the bot's loader settings

**Hypothesis.** An infected device attacks your web servers or devices.

**Data source.** Web server logs and HTTP traffic. Fields: `url.original`, `url.path`, `url.query`. The attacker puts [`VC2_T=` and `VC2_H=`][1] into the request. The pages are those of [GPON routers, Hikvision, NETGEAR and ThinkPHP][1].

```esql
FROM logs-nginx.access-*, logs-apache.access-*, logs-iis.access-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 30 days
| EVAL request = COALESCE(url.original, CONCAT(url.path, "?", COALESCE(url.query, "")))
| EVAL lower = TO_LOWER(request)
| EVAL signal = CASE(
    request RLIKE """.*VC2_[TH](=|%3[Dd]).*""", "Linux/VC2 loader",
    lower RLIKE """.*invokefunction.*""", "ThinkPHP",
    lower RLIKE """.*/gponform/diag_form.*""", "GPON router",
    lower RLIKE """.*/sdk/weblanguage.*""", "Hikvision",
    lower RLIKE """.*/setup\.cgi\?.*cmd=.*""", "NETGEAR",
    null)
| WHERE signal IS NOT NULL
| STATS requests = COUNT(*), signals = VALUES(signal), kinds = COUNT_DISTINCT(signal), samples = VALUES(request), codes = VALUES(http.response.status_code),
        vc2 = MAX(CASE(signal == "Linux/VC2 loader", 1, 0)), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip
| WHERE vc2 == 1 OR kinds >= 2
| SORT vc2 DESC, requests DESC
```

```kql
url.original : (*VC2_T=* or *VC2_H=* or *VC2_T%3D* or *VC2_H%3D*) or url.query : (*VC2_T=* or *VC2_H=* or *VC2_T%3D* or *VC2_H%3D*)
```

Sigma: [h7_linux_vc2_exploit_request.yml](sigma/h7_linux_vc2_exploit_request.yml)

**False positives and tuning.** Many botnets use the same old exploits, so only the `VC2_` settings point to this one. A request [does not prove that the attack worked][1]. If the source is inside your network, treat that device as infected. Web logs rarely keep the body of a POST request.

**Rating.** Confidence medium, noise medium, cost high.

## Triage

1. Start [from the network side][1]. The bot hides its process, so `ps` and `top` on the device can mislead you.
2. List hidden files: `ls -la` on the five folders in H1, `/etc/cron.d` and `/etc/init.d`.
3. Read [the lock file `.l.h`][1]. The first line is the process ID, and the second is the build number.
4. Check [`mount` for a folder on top of `/proc/` and a number][1].
5. A device whose telnet port closed without a change request [needs a check][1]. The bot does that.
6. If H5 shows `-lp`, the operator [had control from that second][1].

## Containment

1. Cut the internet access of the device but [keep the power on][1], and save memory and files first.
2. Remove [the start-up entries before you stop the process][1]. The helper script brings the bot back within a minute.
3. Rebuild servers from clean media. Reset routers and cameras to factory settings and [do not load the old backup][1].
4. Change [every password and key that was on the device][1], from a clean computer.
5. Block the two domains on all ports, because the relay [also uses port 443][1].

## Hardening

- Let IoT devices reach [only the servers they need][1]. This stops control, proxy use and scanning together.
- Allow DNS only to your own resolver. The bot [asks public resolvers when a name is blocked][1], so a sinkhole works better than a "not found" answer.
- Turn off telnet, change default passwords and keep admin pages off the internet.
- Replace devices that no longer get firmware.
- Update PHP to [8.2.37, 8.3.38, 8.4.29, 8.5.14 or 8.6.1][1].

## References

1. [MMD-074-2026 - Linux/VC2 - yet another ELF IoT botnet evolution][1], MalwareMustDie, 2026-12-31

[1]: https://blog.malwaremustdie.org/2026/12/mmd-074-2026-linuxvc2-yet-another-elf.html
