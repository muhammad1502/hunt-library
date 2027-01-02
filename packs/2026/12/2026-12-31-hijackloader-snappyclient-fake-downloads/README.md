# Fake codec and audio tool downloads install HijackLoader and SnappyClient

2026-12-31

**Severity: high.** The final implant gives remote access and steals browser data, and at least one fake site was live on 31 December.

## What happened

Unit 42 reported on 31 December 2026 that [fake download pages for codec, audio and streaming tools deliver Windows malware][1]. The ZIP archive holds [a signed installer that drops a trojanized Electron app][1]. The app keeps itself running with a Run value and [fetches more files from furni-works[.]cc][1]. One branch loads [a false Qt5Network.dll and connects to a server on ports 3333 and 3334 that earlier reports tie to SnappyClient][1], while the other starts a small web client. SANS found [the same ZIP archive on a fake NVIDIA Broadcast site on 31 December][2], and at least one of the sites was still active. SnappyClient can [take screenshots, log keys, open a remote terminal and steal browser data][3].

## Who is at risk

- Windows users who search for free media tools. File names seen include [K-Lite Codec, Equalizer APO, Aitum and Voicemeeter][1], and [NVIDIA Broadcast][2].
- Companies where users can run installers themselves. The app goes to [the local AppData folder][1].
- Users with saved logins, browser extensions or wallets, which [SnappyClient targets][3].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1204.002 | User Execution: Malicious File | User runs the installer from a fake download page |
| T1036 | Masquerading | Fake codec, audio and streaming tools |
| T1553.002 | Subvert Trust Controls: Code Signing | Installer with a digital signature |
| T1218.015 | System Binary Proxy Execution: Electron Applications | Trojanized Electron app fetches and starts the next files |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Run value and shortcut in the Startup folder |
| T1197 | BITS Jobs | BITS creates the Startup shortcut |
| T1574.001 | Hijack Execution Flow: DLL | Sys-Switch.exe loads the false Qt5Network.dll |
| T1036.003 | Masquerading: Rename Legitimate Utilities | Renamed signed programs |
| T1055 | Process Injection | Code injected into BScanner.exe |
| T1105 | Ingress Tool Transfer | More files from furni-works[.]cc |
| T1571 | Non-Standard Port | Control traffic on ports 3333 and 3334 |
| T1095 | Non-Application Layer Protocol | Own TCP protocol instead of TLS |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, and come from [Unit 42][1] and [SANS][2]. `Sys-Switch.exe` and `BScanner.exe` are [legitimate signed programs under a new name][1], so no hash is listed for them.

## Hunts

### H1: Folder, files and Run value of the Electron app

**Hypothesis.** A user ran the installer, and the trojanized app is on the machine.

**Data source.** Elastic Defend or Sysmon file, process and registry events. Fields: `file.path`, `process.executable`, `registry.path`. Unit 42 lists [the folder `HyperUtilliteProPluser`, the folders of the second stage and the Run value][1].

```esql
FROM logs-endpoint.events.file-*, logs-endpoint.events.process-*, logs-endpoint.events.registry-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 30 days
| EVAL path = REPLACE(TO_LOWER(COALESCE(registry.path, file.path, process.executable)), """\\""", "/")
| EVAL signal = CASE(
    path RLIKE """.*/appdata/local/hyperutilliteproplus[a-z]*/.*""", "Electron app",
    path RLIKE """.*/programdata/system_dbg/.*""", "sideloading folder",
    path RLIKE """.*/appdata/local/configapp/(webview2-runtime-state\.json|event-queue.*)""", "second client",
    path RLIKE """.*/(configapp\.clientqc|versio_standart_[0-9.]+)\.exe""", "file name of the campaign",
    path RLIKE """.*/currentversion/run/electron\.app\..*""", "Run value",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), paths = VALUES(path), programs = VALUES(process.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
file.path : (*HyperUtilliteProPlus* or *ProgramData*system_dbg* or *configapp*webview2-runtime-state.json) or process.executable : (*HyperUtilliteProPlus* or *ProgramData*system_dbg* or *ConfigApp.ClientQC.exe or *versio_standart_*.exe)
```

Sigma: [h1_hyperutillite_files.yml](sigma/h1_hyperutillite_files.yml)

**False positives and tuning.** Other Electron apps can create a Run value that starts with the same words, so a hit with `Run value` alone needs a look at the program behind it. The other names belong to this campaign.

**Rating.** Confidence high, noise low, cost medium.

### H2: Program started from a temp folder named after a timestamp

**Hypothesis.** The Electron app starts the downloaded files through cmd.exe.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.executable`, `process.command_line`, `process.parent.name`. Unit 42 advises to look for [Electron apps that use `cmd.exe` to run programs from a temp folder with a 13-digit number][1].

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 30 days
| EVAL exe = REPLACE(TO_LOWER(process.executable), """\\""", "/"), cmd = REPLACE(TO_LOWER(process.command_line), """\\""", "/"),
       parent = TO_LOWER(process.parent.name)
| EVAL signal = CASE(
    exe RLIKE """.*/temp/[0-9]{13}/[^/]+\.exe""", "program in the folder",
    exe RLIKE """.*/cmd\.exe""" AND cmd RLIKE """.*/temp/[0-9]{13}/[^/]+\.exe.*""", "started through cmd.exe",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), programs = VALUES(process.executable), commands = VALUES(process.command_line),
        parents = VALUES(process.parent.executable), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
process.executable : (*Temp*Sys-Switch.exe or *Temp*ConfigApp.ClientQC.exe or *system_dbg*Sys-Switch.exe) or (process.name : "cmd.exe" and process.command_line : (*Temp*Sys-Switch.exe* or *Temp*ConfigApp.ClientQC.exe*))
```

Sigma: [h2_epoch_temp_folder_process.yml](sigma/h2_epoch_temp_folder_process.yml)

**False positives and tuning.** Some updaters unpack to a folder named after the time in milliseconds. Check the signer and the parent program. KQL cannot count digits, so it looks for the two known file names.

**Rating.** Confidence medium, noise medium, cost medium.

### H3: Qt5Network.dll loaded from a temp or ProgramData folder

**Hypothesis.** A renamed signed program loads the false library, which contains the loader.

**Data source.** Library events from Elastic Defend or Sysmon image load events. Fields: `dll.path`, `dll.code_signature.trusted`. The library is [unsigned and sits in the numbered temp folder or in `C:\ProgramData\system_dbg`][1].

```esql
FROM logs-endpoint.events.library-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 30 days
| EVAL path = REPLACE(TO_LOWER(COALESCE(dll.path, file.path)), """\\""", "/")
| WHERE path RLIKE """.*/(temp/[0-9]{13}|programdata/[^/]+)/qt5network\.dll"""
| EVAL known_folder = CASE(path RLIKE """.*/(temp/[0-9]{13}|programdata/system_dbg)/.*""", 1, 0),
       signed = CASE(dll.code_signature.trusted == true, 1, 0)
| WHERE signed == 0
| STATS loads = COUNT(*), known_folder = MAX(known_folder), paths = VALUES(dll.path), programs = VALUES(process.executable),
        hashes = VALUES(dll.hash.sha256), first_seen = MIN(@timestamp) BY host.name, user.name
| SORT known_folder DESC, first_seen
```

```kql
dll.path : (*Temp*Qt5Network.dll or *ProgramData*Qt5Network.dll) and not dll.code_signature.trusted : true
```

**False positives and tuning.** Qt5Network.dll is a normal part of many programs, and some ship it without a signature. Those load it from their own folder under Program Files or AppData. KQL also shows installers that unpack to other temp folders.

**Rating.** Confidence high, noise low, cost medium.

### H4: BITS writes a shortcut to the Startup folder

**Hypothesis.** The loader uses the Windows transfer service to create its autostart entry.

**Data source.** Elastic Defend or Sysmon file events. Fields: `file.path`, `process.name`. BITS creates [a `BIT*.tmp` file in the Startup folder and renames it to `NetworkNode.lnk`][1].

```esql
FROM logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 30 days
| EVAL path = REPLACE(TO_LOWER(file.path), """\\""", "/")
| WHERE path LIKE "*/start menu/programs/startup/*"
| EVAL signal = CASE(
    path LIKE "*/networknode.lnk", "shortcut of the campaign",
    path RLIKE """.*/bit[0-9a-z]+\.tmp""", "BITS temp file",
    TO_LOWER(process.name) == "svchost.exe" AND path LIKE "*.lnk", "shortcut written by a service",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), paths = VALUES(file.path), programs = VALUES(process.executable),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
file.path : (*Startup*NetworkNode.lnk or *Startup*BIT*.tmp)
```

Sigma: [h4_bits_startup_shortcut.yml](sigma/h4_bits_startup_shortcut.yml)

**False positives and tuning.** Very few programs download straight into the Startup folder. Software deployment that uses BITS is the likely exception.

**Rating.** Confidence high, noise low, cost medium.

### H5: Program in a user folder connects to ports 3333 and 3334

**Hypothesis.** BScanner.exe, or another injected program, talks to the control server.

**Data source.** Network events from Elastic Defend or Sysmon. Fields: `process.executable`, `destination.port`. The traffic runs over [TCP ports 3333 and 3334][1] and is [encoded or encrypted, but not TLS][2].

```esql
FROM logs-endpoint.events.network-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 30 days AND destination.port IN (3333, 3334)
  AND NOT CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
| EVAL exe = REPLACE(TO_LOWER(process.executable), """\\""", "/")
| EVAL place = CASE(
    exe RLIKE """.*/bscanner\.exe""", "BScanner.exe",
    exe RLIKE """.:/(users|programdata)/.*""", "user or data folder",
    null)
| WHERE place IS NOT NULL
| STATS connections = COUNT(*), ports = COUNT_DISTINCT(destination.port), port_list = VALUES(destination.port), places = VALUES(place),
        addresses = VALUES(destination.ip), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name, process.executable
| WHERE ports == 2 OR places == "BScanner.exe"
| SORT first_seen
```

```kql
destination.port : (3333 or 3334) and process.executable : (*BScanner.exe or *Users* or *ProgramData*) and not destination.ip : ("10.0.0.0/8" or "172.16.0.0/12" or "192.168.0.0/16" or "127.0.0.0/8")
```

**False positives and tuning.** Mining software often uses port 3333, which is also worth a look on a work machine. Developer tools use these ports on the local machine, and the query leaves local addresses out. KQL shows either port, so expect more hits.

**Rating.** Confidence medium, noise low, cost medium.

### H6: Published domains, address and hashes

**Hypothesis.** A machine reached the campaign's servers or holds a known file.

**Data source.** DNS, proxy and firewall logs, and hashes from endpoint events. Fields: `dns.question.name`, `url.domain`, `destination.ip`, `process.hash.sha256`. The values come from [Unit 42][1] and [the SANS Internet Storm Center][2].

```esql
FROM logs-endpoint.events.*, logs-windows.sysmon_operational-*, logs-network_traffic.dns-*, logs-zscaler_zia.web-*, logs-squid.log-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*
| WHERE @timestamp > NOW() - 30 days
| EVAL domain = REPLACE(TO_LOWER(COALESCE(dns.question.name, url.domain)), """\.([a-z]+)$""", "[.]$1"),
       address = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1"),
       sha256 = COALESCE(process.hash.sha256, dll.hash.sha256, file.hash.sha256)
| EVAL signal = CASE(
    domain RLIKE """(.*\.)?(k-litepackage\[\.\]com|klite-codec\[\.\]com|nvidbroadcast\[\.\]com)""", "fake download site",
    domain RLIKE """(.*\.)?(furni-works\[\.\]cc|hostanalytics\[\.\]cc)""", "control server name",
    address == "31.7.63[.]250", "control server address",
    sha256 IN (
      "134c5c2a557ca9a59377b9a64fe2e74a41d9a60ae6168c75a92c64a2e5b5d6e9",
      "77c2a8944b45d1af5bfdec5862934819293eba24918ae1c5f895b9d875b8fa34",
      "e10dab4cf90f22525a0f5152a31df65b037609ea00f76b826dd9a44e0b9a6f7a",
      "aa48bbdf71e194322d220bc6631964c2278a9c345785d9687a2ae59bdbe31642",
      "5f45d0e2378a7490187ae49d193a384347753e1361a620bae1050dd6e4d42e8c"), "file hash",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), names = VALUES(domain), files = VALUES(file.path), programs = VALUES(process.executable),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, source.ip
| SORT first_seen
```

```kql
process.hash.sha256 : ("134c5c2a557ca9a59377b9a64fe2e74a41d9a60ae6168c75a92c64a2e5b5d6e9" or "77c2a8944b45d1af5bfdec5862934819293eba24918ae1c5f895b9d875b8fa34" or "e10dab4cf90f22525a0f5152a31df65b037609ea00f76b826dd9a44e0b9a6f7a" or "aa48bbdf71e194322d220bc6631964c2278a9c345785d9687a2ae59bdbe31642" or "5f45d0e2378a7490187ae49d193a384347753e1361a620bae1050dd6e4d42e8c") or dll.hash.sha256 : ("134c5c2a557ca9a59377b9a64fe2e74a41d9a60ae6168c75a92c64a2e5b5d6e9" or "77c2a8944b45d1af5bfdec5862934819293eba24918ae1c5f895b9d875b8fa34" or "e10dab4cf90f22525a0f5152a31df65b037609ea00f76b826dd9a44e0b9a6f7a" or "aa48bbdf71e194322d220bc6631964c2278a9c345785d9687a2ae59bdbe31642" or "5f45d0e2378a7490187ae49d193a384347753e1361a620bae1050dd6e4d42e8c") or file.hash.sha256 : ("134c5c2a557ca9a59377b9a64fe2e74a41d9a60ae6168c75a92c64a2e5b5d6e9" or "77c2a8944b45d1af5bfdec5862934819293eba24918ae1c5f895b9d875b8fa34" or "e10dab4cf90f22525a0f5152a31df65b037609ea00f76b826dd9a44e0b9a6f7a" or "aa48bbdf71e194322d220bc6631964c2278a9c345785d9687a2ae59bdbe31642" or "5f45d0e2378a7490187ae49d193a384347753e1361a620bae1050dd6e4d42e8c")
```

**False positives and tuning.** A visit to a fake site does not mean that the file was opened. A lookup of a control server name does mean that something ran. The same ZIP archive appears under several names, so more fake sites probably exist. KQL covers the hashes only.

**Rating.** Confidence high, noise low, cost high.

## Triage

1. Ask the user what they downloaded, and find the ZIP archive and its source in the browser history.
2. Check both branches. [`C:\ProgramData\system_dbg` belongs to the first, and `%LOCALAPPDATA%\configapp` to the second][1].
3. Look at [`BScanner.exe` in the user folder and the browsers it started][1].
4. Look for [scheduled tasks and Run values][3] that SnappyClient may have added with its own names.
5. Count the time between the first connection to ports 3333 or 3334 and isolation. Treat logins used in that time as stolen.

## Containment

1. Isolate the machine, and save memory before you restart it.
2. Block the domains and the address in [iocs.csv](iocs.csv).
3. Remove [the Run value, `NetworkNode.lnk`, and the folders `HyperUtilliteProPluser`, `system_dbg` and `configapp`][1], or better, reinstall the machine.
4. End browser sessions and change passwords that were saved in a browser, from a clean machine.

## Hardening

- Offer common media tools in your own software portal, so users do not search for them.
- Allow only approved programs to run from AppData, Temp and ProgramData.
- Block outbound traffic to unusual ports such as [3333 and 3334][1] for workstations.
- Do not trust a file only because it is signed. This [installer had a digital signature][1].

## References

1. [Trojanized Fake Software Portals & Signed Electron Dropper Deliver Dual-Track HijackLoader / SnappyClient][1], Unit 42, 2026-12-31
2. [Another site impersonating a legitimate software company to distribute malware][2], SANS Internet Storm Center, 2027-01-01
3. [Technical Analysis of SnappyClient][3], Zscaler ThreatLabz, 2026-03-18

[1]: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-31-HijackLoader-SnappyClient-activity.txt
[2]: https://isc.sans.edu/diary/rss/33666
[3]: https://www.zscaler.com/blogs/security-research/technical-analysis-snappyclient
