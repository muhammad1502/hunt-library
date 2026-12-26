# Lazarus brings a rewritten BLINDINGCAN backdoor that lives in a Windows service

2026-12-25

**Severity: high.** A quiet Lazarus backdoor used to steal keystrokes and browser passwords, with related loaders on three machines.

## What happened

Gen Threat Labs found [a new generation of the BLINDINGCAN backdoor][1] on a machine in Japan in November 2026 and links it to Lazarus. A small stager inside a Windows service [downloads the backdoor and runs it in memory][1]. From there the operators wrote [three loaders next to signed Microsoft programs][1], a keylogger and tools that recover browser passwords. The same loader family turned up on [a second machine in Japan in December and one in the Philippines in September][1]. How the attackers first got in is [not known][1].

## Who is at risk

- Windows workstations. The report covers [three machines, two in Japan and one in the Philippines][1], and does not name the victims or their sector.
- Users who store passwords in Chrome or Edge, because the tools [recover the key that protects them][1].
- Networks that rely on process logs alone. The backdoor has [23 administration commands built in][1], so its discovery work starts no new processes.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1543.003 | Create or Modify System Process: Windows Service | Service under an unused netsvcs name |
| T1547.005 | Boot or Logon Autostart Execution: Security Support Provider | Second persistence option: a DLL in the LSA Security Packages list |
| T1036.004 | Masquerading: Masquerade Task or Service | Display name Microsoft Diagnostics Toolset |
| T1036.005 | Masquerading: Match Legitimate Resource Name or Location | Fake code-page files and folders named after known software |
| T1574.001 | Hijack Execution Flow: DLL | Fake wininet.dll and sspicli.dll next to signed programs |
| T1055.001 | Process Injection: Dynamic-link Library Injection | DLL loaded into the WMI service and into browsers |
| T1134.004 | Access Token Manipulation: Parent PID Spoofing | Backdoor command that starts a process under a chosen parent |
| T1056.001 | Input Capture: Keylogging | Keylogger plugin |
| T1115 | Clipboard Data | Clipboard text saved on Ctrl+C |
| T1555.003 | Credentials from Password Stores: Credentials from Web Browsers | Browser key recovered through the elevation service |
| T1539 | Steal Web Session Cookie | Session cookies collected by ChromElevator |
| T1070.006 | Indicator Removal: Timestomp | Command that copies file times |
| T1071.001 | Application Layer Protocol: Web Protocols | HTTPS POST requests with a JSON body |
| T1573.002 | Encrypted Channel: Asymmetric Cryptography | X25519 key exchange for each session |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. They come from [Gen Threat Labs][1]. For the two domains, `first_seen` is the day they were registered. Hashes marked as taken from memory will not match a file on disk.

## Hunts

### H1: New service in the netsvcs group with a matching ex.dll

**Hypothesis.** The backdoor registered itself as a service under an unused Windows name, with a DLL called after the service.

**Data source.** Registry events from Elastic Defend or Sysmon. Fields: `registry.path`, `registry.data.strings`. The backdoor sets the display name [Microsoft Diagnostics Toolset][1] and points `ServiceDll` to [the service name followed by `ex.dll`][1]. On the main victim the service was [`WmdmPmSp`][1].

```esql
FROM logs-endpoint.events.registry-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days AND registry.path IS NOT NULL
| EVAL key = TO_LOWER(registry.path), data = TO_LOWER(MV_CONCAT(registry.data.strings, " "))
| WHERE key RLIKE """.*\\services\\[^\\]+\\(parameters\\servicedll|displayname)"""
| EVAL service = REPLACE(key, """.*\\services\\([^\\]+)\\.*""", "$1")
| EVAL signal = CASE(
    data == "microsoft diagnostics toolset", "display name used by BLINDINGCAN",
    key LIKE "*servicedll" AND ENDS_WITH(data, CONCAT("\\", service, "ex.dll")), "DLL named after the service plus ex",
    key LIKE "*servicedll" AND service == "wmdmpmsp", "unused service name seen in the attack",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), dlls = VALUES(data), writers = VALUES(process.executable),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, service
| SORT first_seen
```

KQL, which cannot compare the DLL with the service name and so covers the two fixed names:

```kql
registry.data.strings : "Microsoft Diagnostics Toolset" or registry.path : *Services*WmdmPmSp*ServiceDll
```

Sigma: [h1_blindingcan_netsvcs_service.yml](sigma/h1_blindingcan_netsvcs_service.yml)

**False positives and tuning.** A real service DLL can end in `ex.dll` by chance and carry the name of its service. Check that the file is signed by Microsoft and that the service exists on a clean machine with the same Windows version. The service may be older than your logs, so also list `ServiceDll` values on live hosts.

**Rating.** Confidence high, noise low, cost medium.

### H2: Fake code-page files that hold the configuration

**Hypothesis.** The backdoor keeps its settings in System32 under names that look like Windows language files.

**Data source.** File events. Fields: `file.name`, `file.path`, `process.executable`. The five names are [`C_27098.NLS` to `C_27102.NLS`][1].

```esql
FROM logs-endpoint.events.file-*, logs-windows.sysmon_operational-*, logs-fim.event-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(file.path)
| WHERE path RLIKE """.*\\c_(27098|27099|27100|27101|27102)\.nls"""
| STATS events = COUNT(*), files = VALUES(file.path), actions = VALUES(event.action), writers = VALUES(process.executable),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.name : ("C_27098.NLS" or "C_27099.NLS" or "C_27100.NLS" or "C_27101.NLS" or "C_27102.NLS")
```

Sigma: [h2_blindingcan_fake_nls_files.yml](sigma/h2_blindingcan_fake_nls_files.yml)

**False positives and tuning.** None are known. If one of the names appears on many hosts at once, compare with a clean machine first. File events show only changes, so also search disks for the names.

**Rating.** Confidence high, noise low, cost medium.

### H3: Signed Microsoft program side-loads a DLL from AppData

**Hypothesis.** A copy of a Microsoft program runs from a folder in the user profile and loads a fake system DLL that sits next to it.

**Data source.** Process and library events from Elastic Defend or Sysmon. Fields: `process.executable`, `dll.path`. The attacker used [wkspbroker.exe and AppVShNotify.exe][1] in folders named OpenAI, DnsCache and LINE, with fake [wininet.dll, sspicli.dll and WTSAPI32.dll][1] files.

```esql
FROM logs-endpoint.events.process-*, logs-endpoint.events.library-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL exe = TO_LOWER(process.executable), dll = TO_LOWER(COALESCE(dll.path, file.path))
| EVAL signal = CASE(
    dll RLIKE """.*\\appdata\\.*\\(wininet|sspicli|wtsapi32)\.dll""", "system DLL loaded from AppData",
    exe RLIKE """.*\\appdata\\.*\\(wkspbroker|appvshnotify|bdeuisrv)\.exe""", "Microsoft program run from AppData",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), dlls = VALUES(dll), parents = VALUES(process.parent.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name, process.executable
| SORT first_seen
```

```kql
dll.path : (*AppData*wininet.dll or *AppData*sspicli.dll or *AppData*WTSAPI32.dll) or process.executable : (*AppData*wkspbroker.exe or *AppData*AppVShNotify.exe or *AppData*BdeUISrv.exe)
```

Sigma: [h3_system_dll_sideload_appdata.yml](sigma/h3_system_dll_sideload_appdata.yml)

**False positives and tuning.** Few programs ship these DLLs. If one does, the file is signed and sits in a folder that belongs to that product. The program itself is really signed by Microsoft, so a valid signature on it clears nothing: check its folder and the DLL.

**Rating.** Confidence high, noise low, cost medium.

### H4: Keylogger logs and browser key files

**Hypothesis.** The attacker records keystrokes and clipboard text, and saves the key that protects browser passwords.

**Data source.** File events. Fields: `file.path`, `process.executable`. The keylogger writes [`ThumbCaches.db` and `ClipCaches.db`][1], and the browser tool writes [`abk_chrome.txt` or `abk_edge.txt`][1] in the Temp folder.

```esql
FROM logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(file.path)
| EVAL signal = CASE(
    path RLIKE """.*\\(thumbcaches|clipcaches)\.db""", "keylogger or clipboard log",
    path RLIKE """.*\\programdata\\iconcaches\.ini""", "keylogger setting",
    path RLIKE """.*\\abk_(chrome|edge)\.txt""", "browser encryption key",
    path RLIKE """.*\\appdata\\local\\intel\\(npu\.dll|npu\\mscoree\.dll)""", "keylogger plugin",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), files = VALUES(file.path), writers = VALUES(process.executable),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
file.name : ("ThumbCaches.db" or "ClipCaches.db" or "abk_chrome.txt" or "abk_edge.txt" or "IconCaches.ini") or file.path : (*AppData*Local*Intel*npu.dll or *AppData*Local*Intel*NPU*mscoree.dll)
```

Sigma: [h4_blindingcan_collection_files.yml](sigma/h4_blindingcan_collection_files.yml)

**False positives and tuning.** Real thumbnail caches are called `thumbcache_` plus a size, in the Explorer folder. The names here have an extra "s" and no size. Real Intel software does not normally keep `mscoree.dll` in the user profile.

**Rating.** Confidence high, noise low, cost medium.

### H5: New LSA security package

**Hypothesis.** The backdoor added a DLL to the LSA list, so that Windows loads it at the next start.

**Data source.** Registry events. Fields: `registry.path`, `registry.data.strings`. BLINDINGCAN can add [a random five-letter name][1] to `Security Packages`, then [moves from lsass.exe into the WMI service][1] before it goes online.

```esql
FROM logs-endpoint.events.registry-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days AND registry.path IS NOT NULL
| EVAL key = TO_LOWER(registry.path), data = CONCAT(" ", TO_LOWER(MV_CONCAT(registry.data.strings, " ")), " ")
| WHERE key RLIKE """.*\\control\\lsa\\(osconfig\\)?security packages"""
| EVAL unknown = TRIM(REPLACE(REPLACE(data, """\b(kerberos|msv1_0|schannel|wdigest|tspkg|pku2u|cloudap|livessp|negoexts)\b""", " "), "[^a-z0-9_.]+", " "))
| WHERE unknown != ""
| EVAL five_letters = CASE(unknown RLIKE """(.* )?[a-z]{5}(\.dll)?( .*)?""", 1, 0)
| STATS events = COUNT(*), unknown_packages = VALUES(unknown), five_letters = MAX(five_letters), writers = VALUES(process.executable),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT five_letters DESC, first_seen
```

KQL, for every change of the list:

```kql
registry.path : *Control*Lsa*Security* and registry.path : *Packages and registry.data.strings : *
```

**False positives and tuning.** Smart card, single sign-on and password filter products add their own package. The name then matches a product you know and appears on many hosts. An unknown five-letter name on one host is the pattern to chase.

**Rating.** Confidence medium, noise low, cost medium.

### H6: Published indicators

**Hypothesis.** A host contacted a command server or holds one of the published files.

**Data source.** Endpoint, DNS and proxy logs. Fields: `dns.question.name`, `url.domain`, `destination.domain`, `dll.hash.sha256`, `process.hash.sha256`, `file.hash.sha256`.

```esql
FROM logs-endpoint.events.*, logs-network_traffic.dns-*, logs-zscaler_zia.web-*, logs-squid.log-*, logs-panw.panos-*
| WHERE @timestamp > NOW() - 120 days
| EVAL domain = REPLACE(TO_LOWER(COALESCE(dns.question.name, url.domain, destination.domain)), """\.""", "[.]"),
       sha256 = COALESCE(dll.hash.sha256, file.hash.sha256, process.hash.sha256)
| WHERE domain RLIKE """(.*\[\.\])?(coolinfo\[\.\]online|directormanage\[\.\]site)"""
  OR sha256 IN (
    "b0589ba662ed62472e8f27a72ee2b7ef0ec093a484b389687f14bf314a6227b4",
    "34817cd16f40fa603353445b1fcf0ad38349d6eba67305e6b657da60becb2393",
    "6153ee1f6687b88f40d6b41e6885588662f1444360abd3b9f49bf769b2b63d4f",
    "ad3e15a6ecd1a8170351c160782ebba27be91b5ea7b321ab36eb50210e8ba6dc",
    "3af5231517cab5da9930b0cf5b78c834e7fe854310b1d7fd2609a776abc0d474",
    "b05b306636b59a8e6b615b2c33e420b024f6ed470b02840aa73903e3f409c564",
    "5b2657c7274f5dd9713dc00bda902bfa81b55496c28f800034ee000d102df5f3",
    "22b5650755037e9b1432e7fdf02eb68b0898796f6b092db9b9e33cb0427cea61",
    "8e666f2a65191c4fe1edd378657022d80992398d4ccdb058bb41499299163d24",
    "bc183e2088c4a3874c4048463dc5f6bda91399a6ad958eea3de5ccff49a9541a",
    "65d9bad2a743038bf27ed8afde624a5de13cdf8e25fb4539e80e9b98e6aab1d3")
| STATS events = COUNT(*), processes = VALUES(process.name), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, source.ip, domain, sha256
| SORT first_seen
```

**False positives and tuning.** The query defangs the log value before it compares, so you can paste it as it is. It leaves out the four hashes taken from memory captures, because no file on disk will match them. The backdoor can [add random data to files it receives][1], so a changed hash is likely on other victims.

**Rating.** Confidence high, noise low, cost high.

## Triage

1. List the services in the netsvcs group on the host and compare the `ServiceDll` value of each with a clean machine.
2. Look in System32 for the five file names from H2. Copy them: they hold the encrypted settings.
3. Search the user profile for folders named OpenAI, DnsCache, LINE, `Programs\Cache`, `VirtualStore\Cache` and `ngroks` that contain a Microsoft program with a DLL beside it.
4. Take a memory image before a restart. The backdoor and most of its modules [exist only in memory][1].
5. Check the proxy for POST requests to `/main.php` from the host. The backdoor sends [a Chrome 91 user agent][1], which is far out of date.
6. Find out what the user signed in to since the first sign of the service, because keystrokes and browser cookies were collected.

## Containment

1. Isolate the host from the network, but leave it running until the memory image is done.
2. Block the two domains and the file hashes in [iocs.csv](iocs.csv).
3. From a clean machine, reset the passwords of everyone who used the host and end their web sessions. Cookies stay valid after a password change on many services.
4. Rebuild the host. The attacker can run any command and may have added a second way in.

## Hardening

- Turn on LSA protection and check that unsigned packages cannot load.
- Use application control to stop programs and DLLs in AppData from running unless they are approved.
- Collect registry changes under `Services` and `Control\Lsa`, and DLL load events, from workstations.
- Keep passwords in a managed password store instead of the browser.
- Alert on H1 to H4 all the time. Their names are fixed in the malware and cost little to watch.

## References

1. [An almost complete Lazarus attack chain: new Sideloading, rewritten BLINDINGCAN, & Plugins][1], Gen Threat Labs, 2026-12-23

[1]: https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain
