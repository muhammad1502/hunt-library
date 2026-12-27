# MOTT.ADB botnet takes over Android phones and TV boxes through open debug ports

2026-12-22

**Severity: medium.** 2,720 victim addresses in 83 countries, but only devices with the Android debug port open to the internet are hit.

## What happened

CloudSEK found an open server that belongs to the operator of [a botnet it calls MOTT.ADB][1]. The operator [scans the internet for TCP port 5555][1], the port of the Android Debug Bridge (ADB), and logs in where the device asks for no approval. The loader then [installs a bot as `/data/local/tmp/.b`][1] and a watchdog checks every 30 seconds that it still runs. A victim list on the server held [2,720 addresses in 83 countries][1], most of them in the United States, Japan and Germany. The bot can [launch DDoS attacks and remove rival bots][1], although the logs show no attack.

## Who is at risk

- Android phones and TV boxes with [ADB open on TCP port 5555][1] and authentication turned off, or with a key the attacker already holds.
- Rooted devices most of all, because there the bot [also survives a restart][1].
- Networks with Android boxes behind meeting room screens, signs or kiosks. CloudSEK advises to [keep Android and IoT devices apart from critical systems][1].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1595.001 | Active Scanning: Scanning IP Blocks | masscan over the whole internet for port 5555 |
| T1078 | Valid Accounts | ADB login without approval or with an accepted key |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | Commands run through the ADB shell |
| T1082 | System Information Discovery | Reads the processor type to choose the bot file |
| T1105 | Ingress Tool Transfer | Bot pushed over ADB or downloaded by the device |
| T1071.001 | Application Layer Protocol: Web Protocols | Bot download over HTTP |
| T1037 | Boot or Logon Initialization Scripts | Boot scripts on rooted devices |
| T1046 | Network Service Discovery | Larger bot contains scanning functions |
| T1489 | Service Stop | Stops rival bots |
| T1571 | Non-Standard Port | C2 on TCP ports 55650 and 25305 |
| T1498 | Network Denial of Service | UDP and TCP flood functions |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. They come from [CloudSEK][1]. One server hosts both the C2 and the download. The first two hashes belong to loaders that run on the operator's machine, not on a victim device.

## Hunts

### H1: Android debug port reachable from the internet

**Hypothesis.** A device in your network accepts connections from the internet on TCP port 5555.

**Data source.** Firewall and endpoint network events. Fields: `destination.port`, `source.ip`, `event.action`, `network.bytes`. The loader [connects to port 5555][1] on each address it finds.

```esql
FROM logs-endpoint.events.network-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*, logs-cisco_asa.log-*
| WHERE @timestamp > NOW() - 30 days AND destination.port == 5555
  AND source.ip IS NOT NULL AND destination.ip IS NOT NULL
| WHERE NOT CIDR_MATCH(source.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fe80::/10", "fc00::/7")
| EVAL action = COALESCE(TO_LOWER(MV_CONCAT(event.action, ",")), "")
| WHERE NOT action RLIKE """.*(deny|denied|drop|block|reject).*"""
| STATS connections = COUNT(*), sources = COUNT_DISTINCT(source.ip), actions = VALUES(event.action), bytes = SUM(network.bytes),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY destination.ip
| SORT bytes DESC, sources DESC
```

```kql
destination.port : 5555 and source.ip : * and not source.ip : ("10.0.0.0/8" or "172.16.0.0/12" or "192.168.0.0/16" or "127.0.0.0/8" or "169.254.0.0/16" or "::1" or "fe80::/10" or "fc00::/7") and not event.action : (*deny* or *denied* or *drop* or *block* or *reject*)
```

**False positives and tuning.** Other software uses port 5555 too, so identify the device first. Some firewalls log an allowed session even when nothing answered. Rows with many bytes come first, because a bot upload moves far more data than a scan.

**Rating.** Confidence medium, noise medium, cost high.

### H2: One internal device contacts the debug port on many addresses

**Hypothesis.** An infected device searches for new victims.

**Data source.** Firewall and endpoint network events. Fields: `source.ip`, `destination.ip`, `destination.port`. The larger bot [contains network scanning functions][1].

```esql
FROM logs-endpoint.events.network-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*, logs-cisco_asa.log-*
| WHERE @timestamp > NOW() - 14 days AND destination.port == 5555
  AND CIDR_MATCH(source.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
| EVAL hour = DATE_TRUNC(1 hour, @timestamp)
| STATS connections = COUNT(*), targets = COUNT_DISTINCT(destination.ip), processes = VALUES(process.executable),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip, hour
| WHERE targets >= 20
| SORT targets DESC
```

**False positives and tuning.** Your own vulnerability scanner does the same, so exclude its address. A developer with test devices contacts a few addresses, not 20 in an hour. Lower the limit for small networks.

**Rating.** Confidence medium, noise low, cost high.

### H3: Bot files or loader commands on a managed host

**Hypothesis.** Someone uses one of your servers to scan and infect Android devices.

**Data source.** Process and file events from Elastic Defend or Sysmon. Fields: `process.command_line`, `file.path`. CloudSEK describes [the loader, the bot names, the drop path and the masscan step][1].

```esql
FROM logs-endpoint.events.process-*, logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL cmd = COALESCE(TO_LOWER(process.command_line), ""), path = COALESCE(TO_LOWER(file.path), ""), exe = COALESCE(TO_LOWER(process.executable), "")
| EVAL signal = CASE(
    cmd RLIKE """.*/data/local/tmp/\.[bw]([ ;&|"].*)?""" OR path RLIKE """.*/data/local/tmp/\.[bw]""" OR exe RLIKE """.*/data/local/tmp/\.[bw]""", "bot file in the Android temporary folder",
    cmd RLIKE """.*(adbloader|minibot_).*""" OR path RLIKE """.*[/\\](adbloader(\.arm64)?|minibot_[a-z0-9_]+)""", "loader or bot file name",
    cmd RLIKE """.*masscan.*5555.*""", "mass scan for the debug port",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line), files = VALUES(file.path),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
process.command_line : (*/data/local/tmp/.b or */data/local/tmp/.w or *adbloader* or *minibot_* or *masscan*5555*) or file.path : (*/data/local/tmp/.b or */data/local/tmp/.w or *adbloader or *adbloader.arm64 or *minibot_*) or process.executable : (*/data/local/tmp/.b or */data/local/tmp/.w)
```

Sigma: [h3_mott_adb_loader_commands.yml](sigma/h3_mott_adb_loader_commands.yml)

**False positives and tuning.** Security teams run masscan for this port as well. Android devices rarely send endpoint logs, so this hunt covers computers and not the infected devices themselves.

**Rating.** Confidence high, noise low, cost medium.

### H4: Bot download over plain HTTP

**Hypothesis.** A device fetches the bot from a web server that is addressed by number.

**Data source.** Proxy logs or HTTP traffic. Fields: `url.path`, `url.domain`, `user_agent.original`. The loader tells the device to [download `/android` over HTTP with wget, curl or nc][1].

```esql
FROM logs-network_traffic.http-*, logs-squid.log-*, logs-zscaler_zia.web-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(url.path), domain = COALESCE(url.domain, TO_STRING(destination.ip)), agent = COALESCE(TO_LOWER(user_agent.original), "")
| WHERE path == "/android" AND domain RLIKE """[0-9]{1,3}(\.[0-9]{1,3}){3}"""
| STATS requests = COUNT(*), agents = VALUES(agent), status = VALUES(http.response.status_code),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip, domain
| SORT first_seen
```

```kql
url.path : "/android" and (user_agent.original : (*curl* or *Wget* or *wget* or *toybox*) or not user_agent.original : *)
```

Sigma: [h4_android_bot_http_download.yml](sigma/h4_android_bot_http_download.yml)

**False positives and tuning.** Few normal requests ask an IP address for the exact path `/android`. The KQL and Sigma versions cannot test for an IP address as host, so they look at the download tool instead and can match an ordinary site.

**Rating.** Confidence medium, noise low, cost high.

### H5: Published server and file hashes

**Hypothesis.** A device talks to the C2 server, or a host holds one of the files.

**Data source.** Firewall, HTTP, endpoint and file integrity logs. Fields: `destination.ip`, `destination.port`, `file.hash.sha256`. All values come from [CloudSEK][1].

```esql
FROM logs-endpoint.events.*, logs-fim.event-*, logs-network_traffic.http-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*, logs-cisco_asa.log-*
| WHERE @timestamp > NOW() - 60 days
| EVAL dst = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1"),
       src = REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1"),
       sha256 = COALESCE(process.hash.sha256, file.hash.sha256)
| WHERE dst == "136.0.57[.]36" OR src == "136.0.57[.]36"
  OR sha256 IN (
    "c56ac151711fdf280da37b53f2b5973c205cab1ed07136083ad41e2a730d75f6",
    "723f4211c870355a1feca4b013fdd3fe201ee40582ded9092901913d1296fc5d",
    "c1b8cee0f3c370a574652ca95dfe90d85ec469b1ab6fc12a2849f1f086625b4e",
    "8779762d61eb74758c4017ec997f489a03e3a64c3c06d0ced1da355c2bed9f08",
    "4205345791f5f1172c948d87c56eaed8f4007bcbe7f40e62af39662438eba3dc",
    "e1c7e83cdfba21dab08b586a9c887bd46632c25d8b2936a71e73beca439fdac7",
    "3fc5cc60f736671b4f146a493c0b79582a330bacfc01c94c057d44d507db2ea7",
    "b26b6e23108ce4c3e8d58cd3f5d2dfbe0c1df9926dde56da88abb52b2203fb48",
    "9123f26b27bf2a5e70929c79a5f4804b88f1feb18a1d4f3a89b2af47171bc656",
    "6b5c0f2aa080c41a53fe2b2efba58abf2261f84296bd296342fc083c75df4a9d",
    "bf5f35e0b50f3db841071876b674ee6dd9e3fef5d3359afde45d35829e700e53",
    "c38f50a85e9c2a8089175bdf343ec774b910b27afb95ff83362eaf325bb62b28")
| EVAL bot_channel = CASE(destination.port IN (55650, 25305), 1, 0)
| STATS events = COUNT(*), bot_channel = MAX(bot_channel), ports = VALUES(destination.port), actions = VALUES(event.action), hosts = VALUES(host.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY src, dst, sha256
| SORT bot_channel DESC, first_seen
```

**False positives and tuning.** Rows with `bot_channel` set to 1 used one of the two C2 ports and come first. Inbound traffic from the address may be only a scan. Outbound traffic to it needs an explanation.

**Rating.** Confidence high, noise low, cost high.

## Triage

1. Find the device behind each hit in H1 or H5: type, owner, network and whether it is rooted.
2. Connect to it from a safe network and look for `/data/local/tmp/.b`, `/data/local/tmp/.w` and [processes named `.b` or `.w`][1].
3. On a rooted device check [`/system/etc/install-recovery.sh` and `/system/etc/init.d/99kd`][1].
4. Look for floods of outbound UDP or TCP traffic from the device.

## Containment

1. Take the device off the network and block TCP port 5555 from the internet.
2. Block the server in [iocs.csv](iocs.csv) in both directions.
3. Reset the device with a clean image. CloudSEK advises this [to remove changes made with root rights][1].
4. Remove all ADB keys the device has accepted.

## Hardening

- Turn off ADB over the network on every device that does not need it.
- Put TV boxes, signs and other Android devices in their own network, with no inbound traffic from the internet.
- Limit their outbound traffic to the services they need.
- Scan your own address ranges for TCP port 5555 on a schedule.

## References

1. [MOTT.ADB Botnet: Inside a Multi-Architecture Android Botnet][1], CloudSEK, 2026-12-22

[1]: https://www.cloudsek.com/blog/mott-adb-botnet-android-devices-ddos-attacks
