# Digger RAT arrives through a ScreenConnect client dressed as Visual C++

2026-12-28

**Severity: high.** Hundreds of victims since January 2026, with stolen logins and lasting remote control of the computer.

## What happened

Unit 42 described [two intrusion sets that abuse genuine remote management tools][1]. The first, CL-CRI-1313, has run [more than 100 look-alike download sites][1] for tools such as PuTTY and CPU-Z since January 2026 and has infected hundreds of victims. The download holds the wanted program, but also installs a [genuine ScreenConnect client in a folder named after Microsoft Visual C++][1] that connects to the attackers. Through it they weaken Windows defenses and start [Digger, a new RAT that mines cryptocurrency and steals logins][1]. In the second case, CL-UNK-1332, attackers used web shells on a Southeast Asian government server to [install AnyDesk with a password of their own][1], and kept access for nearly four months. Unit 42 found [no flaw in the remote tools][1].

## Who is at risk

- People who search for free utilities. The lures copy [about 40 popular tools][1], and none of the real products were compromised.
- Developers, because Digger takes [sessions of the Cursor editor and other AI coding tools, browser cookies and Discord tokens][1].
- Computers with strong graphics cards, which [the attackers appear to want for mining][1].
- Web servers with an upload form that [does not check file types][1], as in the government case.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1204.002 | User Execution: Malicious File | Victim runs the fake installer from a ZIP archive |
| T1574.001 | Hijack Execution Flow: DLL | Renamed Microsoft program loads a fake SqlSetupBootstrapper.dll |
| T1219.002 | Remote Access Tools: Remote Desktop Software | Rogue ScreenConnect and AnyDesk clients |
| T1036.005 | Masquerading: Match Legitimate Resource Name or Location | Visual C++ folder and version-like service name |
| T1543.003 | Create or Modify System Process: Windows Service | ScreenConnect and AnyDesk run as services |
| T1059.001 | Command and Scripting Interpreter: PowerShell | run.ps1 sent through ScreenConnect |
| T1685 | Disable or Modify Tools | Defender, logging and Windows Update turned off |
| T1053.005 | Scheduled Task/Job: Scheduled Task | WU_ and MS_DefOff tasks |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | WindowsCacheManager Run value and a Startup shortcut |
| T1564.001 | Hide Artifacts: Hidden Files and Directories | Hidden and System attributes on Digger |
| T1539 | Steal Web Session Cookie | Cookies from Chromium and Firefox browsers |
| T1552.001 | Unsecured Credentials: Credentials In Files | Token files of developer tools |
| T1496.001 | Resource Hijacking: Compute Hijacking | Miners on the graphics card |
| T1071.001 | Application Layer Protocol: Web Protocols | WebSocket and HTTPS to the Digger server |
| T1105 | Ingress Tool Transfer | Digger and its helper tools downloaded |
| T1505.003 | Server Software Component: Web Shell | Godzilla web shells on the government server |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. Two listed programs are [legitimate files that the attackers misuse][1], so the file marks them and the hunts leave them out. The public file host in the list is shared, so do not block its whole domain.

## Hunts

### H1: ScreenConnect client outside its normal folder

**Hypothesis.** A rogue ScreenConnect client runs from a folder that imitates Microsoft Visual C++ or from another odd place.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.executable`, `process.command_line`. The report names [`Microsoft Visual C++` folders for 2015, 2017, 2019 and 2022][1].

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 90 days
| EVAL exe = TO_LOWER(process.executable)
| WHERE exe RLIKE """.*\\screenconnect\.[^\\]+\.exe""" AND NOT exe LIKE "*\\\\screenconnect client (*"
| EVAL signal = CASE(exe RLIKE """.*\\microsoft visual c\+\+ [^\\]*\\.*""", "in a Visual C++ folder", "in another folder"),
       relay = CASE(process.command_line RLIKE """.*[?&]h=.*""", REPLACE(process.command_line, """^.*[?&]h=([^&"]+).*$""", "$1"), null)
| STATS starts = COUNT(*), signals = VALUES(signal), relays = VALUES(relay), hashes = VALUES(process.hash.sha256),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, exe
| SORT first_seen
```

```kql
process.executable : *ScreenConnect.*.exe and not process.executable : *ScreenConnect*Client*ScreenConnect.*
```

Sigma: [h1_screenconnect_odd_folder.yml](sigma/h1_screenconnect_odd_folder.yml)

**False positives and tuning.** A one-time support session runs from the user's `Apps\2.0` folder, and a server install has its own folder. Exclude both if you use ScreenConnect. A client in the normal folder can still be rogue, so also compare the relay of every client with your own.

**Rating.** Confidence high, noise low, cost medium.

### H2: Service or Run value of the campaign in the registry

**Hypothesis.** The rogue client registered a service named like a Visual C++ version, or the script added its Run value.

**Data source.** Elastic Defend or Sysmon registry events. Fields: `registry.path`, `process.name`. Published names are [`14.16.27012.6`, `14.38.33135.0` and `WindowsCacheManager`][1].

```esql
FROM logs-endpoint.events.registry-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 90 days
| EVAL path = TO_LOWER(registry.path)
| EVAL signal = CASE(
    path RLIKE """.*\\services\\14\.[0-9]+\.[0-9]+\.[0-9]+(\\.*)?""", "service named like a Visual C++ version",
    path RLIKE """.*\\currentversion\\run\\windowscachemanager""", "Digger Run value",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), paths = VALUES(registry.path), data = VALUES(registry.data.strings),
        writers = VALUES(process.name), first_seen = MIN(@timestamp) BY host.name
| SORT first_seen
```

```kql
registry.path : (*Services*14.*.*.* or *CurrentVersion*Run*WindowsCacheManager)
```

Sigma: [h2_digger_registry.yml](sigma/h2_digger_registry.yml)

**False positives and tuning.** The real Visual C++ runtime installs no service, so a service with only a version number as its name needs a check. Look at the program the service starts.

**Rating.** Confidence high, noise low, cost medium.

### H3: Digger files and scheduled tasks on disk

**Hypothesis.** The script started Digger through a one-time task, and Digger copied itself to its cache folder.

**Data source.** Elastic Defend or Sysmon file events. Fields: `file.path`, `process.name`. Windows writes a file for each task under `System32\Tasks`, so a [task that is deleted after its run][1] still leaves an event.

```esql
FROM logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 90 days
| EVAL path = TO_LOWER(file.path)
| EVAL signal = CASE(
    path RLIKE """.*\\system32\\tasks\\wu_[0-9a-f]{8}""", "one-time Digger task",
    path RLIKE """.*\\system32\\tasks\\ms_defoff""", "task that turns off Defender",
    path RLIKE """.*\\microsoft\\windows\\caches\\c6133a08\\.*""", "Digger folder",
    path RLIKE """.*\\a26d12ef\\(ccv|mzcv)\.exe""", "cookie theft tool",
    path RLIKE """.*\\programdata\\microsoft\\windows\\[a-z0-9]{5}\.exe""", "program with a five character name",
    null)
| WHERE signal IS NOT NULL
| STATS files = COUNT_DISTINCT(path), signals = VALUES(signal), paths = VALUES(file.path), writers = VALUES(process.name),
        first_seen = MIN(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.path : (*Tasks*WU_???????? or *Tasks*MS_DefOff or *Caches*C6133A08* or *A26D12EF*ccv.exe or *A26D12EF*mzcv.exe)
```

Sigma: [h3_digger_files.yml](sigma/h3_digger_files.yml)

**False positives and tuning.** The folder and task names are specific to Digger. The five character name is broader, so check the hash and the writer. The KQL and Sigma versions leave that signal out.

**Rating.** Confidence high, noise low, cost medium.

### H4: AnyDesk installed from the command line or by a web server

**Hypothesis.** An attacker with a web shell installs AnyDesk without a window and sets a password for later access.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.parent.name`, `process.command_line`. The report names the [`--install`, `--silent` and `--set-password` switches and the parent `w3wp.exe`][1].

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 180 days
| EVAL cmd = TO_LOWER(process.command_line), parent = TO_LOWER(process.parent.name)
| WHERE cmd LIKE "*anydesk*"
| EVAL signal = CASE(
    parent == "w3wp.exe", "started by the IIS web server",
    cmd LIKE "*--set-password*", "password set from the command line",
    cmd LIKE "*--install*" AND cmd LIKE "*--silent*", "silent install",
    null)
| WHERE signal IS NOT NULL
| STATS starts = COUNT(*), signals = VALUES(signal), parents = VALUES(parent), commands = VALUES(process.command_line),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
(process.parent.name : "w3wp.exe" and process.command_line : (*AnyDesk* or *anydesk*)) or process.command_line : (*nyDesk*--set-password* or *nyDesk*--install*--silent*)
```

Sigma: [h4_anydesk_web_server_or_silent.yml](sigma/h4_anydesk_web_server_or_silent.yml)

**False positives and tuning.** Software deployment tools use the same switches. Exclude them by parent. A web server as the parent has no normal reason. The password itself can appear in the command line of a shell, so limit who sees the results.

**Rating.** Confidence medium, noise medium, cost medium.

### H5: Digger traffic in proxy logs

**Hypothesis.** Digger talks to a server we do not know yet, with its fixed user agent or paths.

**Data source.** Proxy logs with TLS inspection. Fields: `user_agent.original`, `url.path`, `url.domain`. The report lists the [user agent `MinerClient/1.0` and the paths][1].

```esql
FROM logs-zscaler_zia.web-*, logs-squid.log-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 90 days
| EVAL path = TO_LOWER(url.path)
| WHERE user_agent.original == "MinerClient/1.0" OR path RLIKE """/api/(boot/event|discord/upload|cookies/tool-info/?.*)"""
| STATS requests = COUNT(*), agents = VALUES(user_agent.original), paths = VALUES(url.path), sites = VALUES(url.domain),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip
| SORT first_seen
```

```kql
user_agent.original : "MinerClient/1.0" or url.path : ("/api/boot/event" or "/api/discord/upload" or /api/cookies/tool-info*)
```

Sigma: [h5_digger_proxy.yml](sigma/h5_digger_proxy.yml)

**False positives and tuning.** Another program could use `/api/boot/event`. The user agent is the stronger signal.

**Rating.** Confidence high, noise low, cost high.

### H6: Published domains, addresses and hashes

**Hypothesis.** A host visited a lure site, connected to a relay or ran a known file.

**Data source.** Endpoint, DNS, proxy and firewall events. Fields: `dns.question.name`, `url.domain`, `destination.ip`, `source.ip`, `process.hash.sha256`, `dll.hash.sha256`, `file.hash.sha256`.

```esql
FROM logs-endpoint.events.*, logs-network_traffic.dns-*, logs-zscaler_zia.web-*, logs-squid.log-*, logs-panw.panos-*
| WHERE @timestamp > NOW() - 180 days
| EVAL domain = REPLACE(REPLACE(TO_LOWER(COALESCE(dns.question.name, url.domain)), """^www\.""", ""), """\.([a-z]+)$""", "[.]$1"),
       target = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1"),
       origin = REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1"),
       sha256 = COALESCE(process.hash.sha256, dll.hash.sha256, file.hash.sha256)
| WHERE domain IN (
    "442.open-fast-ports[.]com", "442.fast-ports[.]com", "442.bot-ports[.]com",
    "support.open-port-online[.]xyz", "open.open-port-online[.]xyz", "support.open-port-vpn[.]top",
    "open2.trusts-vpns[.]top", "safe.trusts-vpns[.]top", "update.tap-vpns[.]top",
    "enter.fast-ports[.]com", "enter.open-fast-ports[.]com", "dl.services-manager[.]org",
    "dl.ddu[.]software", "3-shared-ai.theworkpc[.]com", "updateblocker[.]org",
    "updateblocker[.]io", "downloadputty[.]net", "downloadputty[.]io",
    "download-putty[.]org", "forticlient[.]io", "crystal-diskinfo[.]net",
    "occt[.]dev", "hibit-uninstaller[.]com", "winmerge[.]io",
    "ventoy[.]io", "cpuz[.]online", "pub-6a90252f6d70443d960d6ac029dbd446.r2[.]dev",
    "pub-a8a710bcd7404550a1c98e9e9ee6c0c1.r2[.]dev")
  OR target IN ("145.79.140[.]47", "51.146.240[.]110", "62.171.140[.]208", "192.142.52[.]64", "58.187.49[.]229")
  OR origin == "58.187.49[.]229"
  OR sha256 IN (
    "c59e673c2960bdaa3f48d9ed4c9111503bfd53906e0883cf026596fce75832c7",
    "a6719d57611e189cc0f74a08337923534b0bda0f5be8694ab8bfbc58430b2958",
    "c934cc868a7e985753ccaaef66d3e0714819be1d5549d600e113e09c93142cb9",
    "1a287a7f08f184429e4b34834da50e8b8c6e21b680f417af520c9ffe19f71eac",
    "c5a23de2786d9984976938a9c73876c6642838b3f95ab62d866d4c6fe540d91c",
    "4491af3af73e33d98da93c26c438ed8f28cc4635a8b41d5ede5e415a8be43c7f",
    "8eecfde0514d6750e74c4866d9defd648d5c68d878f2b9ebe004ce78792eeaa3",
    "174c1065b52e870ae00bfcde4b30ccdd475da0800d54b1662e3b1dfa06b18230",
    "6d962885ba35313dc82a428cfe8f4a4bd704795b7c0864334a37c098f22f66f0",
    "26955ef5b97d2c3d5387dc692bf07a5e10117e85b96159b5ef102ab16f6e14d2",
    "415955f5243168e87dd6c8b370b68b1ad874e506867a7f613fb080b4325b00c4",
    "530a49321712c3d94ebec914c077f52815c81a5f2aaa127d2d0b5b213db3f927")
| STATS events = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, domain, target, origin, sha256
| SORT first_seen
```

**False positives and tuning.** Unit 42 counted [more than 100 look-alike domains][1] and published only some of them, so this list is not complete. A visit to a lure site alone is not an infection, so check H1 on that host. Digger adds random bytes to each copy, so its hashes rarely match. The query defangs the log values before it compares.

**Rating.** Confidence high, noise low, cost high.

## Triage

1. List every remote management tool on the host and compare it with the tools your company approved.
2. For ScreenConnect, read the relay address after `h=` in the command line. An address you do not run is a rogue client.
3. Find the ZIP archive in the user's download folder and the site it came from.
4. Check whether Defender, logging and Windows Update still work.
5. On a web server with AnyDesk, look in the upload folder for scripts and in `C:\Windows\SystemTemp\` for [`zq*.out` files][1].

## Containment

1. Isolate the host, then remove the ScreenConnect service. Removing Digger alone leaves the attackers their access.
2. Do not trust an AnyDesk uninstall. In the government case [the service kept running after it][1].
3. Delete the tasks, the Run value and the Digger folders listed in H2 and H3, then turn Defender back on. Rebuild the host if you can.
4. End browser sessions and replace developer tool and Discord tokens from a clean computer.
5. Block the domains and addresses in [iocs.csv](iocs.csv).

## Hardening

- Allow only your approved remote tools with application control, and block the rest.
- Give users a trusted place to get common utilities, so they do not search for them.
- Block script execution in web upload folders and check file types on the server.
- Turn on Defender tamper protection.
- Alert on any remote tool that a web server process starts.

## References

1. [Abuse With RMMs: The Needle in a Haystack][1], Unit 42, 2026-12-28

[1]: https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/
