# PHANTOMPULSE: Obsidian plugin delivery, blockchain C2 and PowerShell without powershell.exe

2026-12-10

**Severity: high.** Active backdoor aimed at finance and crypto staff, with C2 that survives takedowns and PowerShell that hides in its own process.

## What happened

Elastic Security Labs tracks a campaign, REF6598, that [poses as a venture capital firm][2] on LinkedIn and Telegram and asks targets to open a shared Obsidian vault. Once the victim turns on community plugin sync, the Shell Commands plugin in that vault [runs PowerShell on Windows or AppleScript on macOS][2], and the Windows chain ends with the PHANTOMPULSE backdoor. PHANTOMPULSE reads its C2 address from wallet transactions on Ethereum, Base and Optimism through Blockscout, and the first build [took any sender's transaction][3], so anyone could redirect it. On 10 December 2026 Elastic reported a new build that [checks the sender and uses a new key][1], which breaks both the sinkhole and the old transaction hunt. The same build adds three commands that keep a PowerShell runspace open inside the implant through a helper called PSBridge, so [powershell.exe never starts][1]. Elastic says the threat [is still active][1].

## Who is at risk

- People in [finance and cryptocurrency][2] who are approached by a fake investor on LinkedIn and moved to a Telegram group.
- Obsidian users who log in to a vault they were given and [turn on community plugin sync][2]. Sync of plugins is off by default.
- Windows and macOS hosts. The Windows chain ends in PHANTOMPULSE, the macOS chain in an [AppleScript dropper with a LaunchAgent][2].
- Hosts that hold wallets, messengers or SSH clients. The earlier build [checks for 19 such apps][3] and reports them.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1566.003 | Phishing: Spearphishing via Service | Fake investors on LinkedIn and Telegram |
| T1204.002 | User Execution: Malicious File | Victim opens the shared vault and turns on plugin sync |
| T1059.001 | Command and Scripting Interpreter: PowerShell | Shell Commands plugin runs PowerShell; PSBridge runs scripts in process |
| T1059.002 | Command and Scripting Interpreter: AppleScript | macOS command runs a Base64 payload through osascript |
| T1105 | Ingress Tool Transfer | iwr fetches script1.ps1 and BITS fetches syncobs.exe |
| T1102.001 | Web Service: Dead Drop Resolver | C2 address read from wallet transactions through Blockscout |
| T1071.001 | Application Layer Protocol: Web Protocols | HTTPS C2 on build-specific paths |
| T1620 | Reflective Code Loading | Loaders map the implant into their own memory |
| T1497.001 | Virtualization/Sandbox Evasion: System Checks | Loader scores driver, BIOS, MAC and tool checks |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Three DotNetSvc tasks in the earlier build |
| T1218.011 | System Binary Proxy Execution: Rundll32 | Tasks run the stub DLL through rundll32 |
| T1543.001 | Create or Modify System Process: Launch Agent | macOS dropper installs a LaunchAgent |
| T1548.002 | Abuse Elevation Control Mechanism: Bypass User Account Control | elevate command uses an elevated Task Scheduler object |
| T1056.001 | Input Capture: Keylogging | keylog command |
| T1113 | Screen Capture | screenshot command |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. The new build's hashes, domains and C2 paths come from the [December report][1]. The delivery server, loader and older C2 come from the [first report][2], and the persistence paths from the [earlier build analysis][3]. Elastic says the C2 paths are likely different in each build.

Two wallets are worth a watch in proxy logs: `0xB18ECA22C43a34021d885c63340e81f4d5a6a68e` for the [new build][1] and `0xc117688c530b660e15085bF3A2B664117d8672aA` for the [first build][2]. H3 flags them.

## Hunts

The loader maps PHANTOMPULSE into memory, so the implant's own hash will rarely show up in file events. H1, H4 and H5 look for behaviour on the host, and H2 and H3 for the blockchain lookups that every build needs.

### H1: Obsidian starts a shell or writes Shell Commands plugin settings

**Hypothesis.** A synced vault brought in the Shell Commands plugin, and Obsidian then started a shell. Elastic first saw this campaign as [PowerShell with Obsidian as its parent][2].

**Data source.** Elastic Defend or Sysmon process and file events. Fields: `process.parent.name`, `process.name`, `process.command_line`, `file.path`.

```esql
FROM logs-endpoint.events.process-*, logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL parent = TO_LOWER(process.parent.name), name = TO_LOWER(process.name),
       cmd = TO_LOWER(process.command_line), path = TO_LOWER(file.path)
| EVAL signal = CASE(
    parent IN ("obsidian.exe", "obsidian")
      AND name IN ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "curl.exe", "osascript", "sh", "bash", "zsh", "curl"),
      "Obsidian started a shell",
    name IN ("obsidian.exe", "obsidian") AND path RLIKE """.*[/\\]\.obsidian[/\\]plugins[/\\]obsidian-shellcommands[/\\].*""",
      "Shell Commands plugin file written",
    null)
| WHERE signal IS NOT NULL
| EVAL download_or_encoded = CASE(cmd RLIKE """.*(iwr|invoke-webrequest|invoke-expression|iex|start-bitstransfer|-enc|frombase64string|base64|curl).*""", 1, 0)
| STATS events = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line), files = VALUES(file.path),
        download_or_encoded = MAX(download_or_encoded), first_seen = MIN(@timestamp) BY host.name, user.name
| SORT download_or_encoded DESC, first_seen
```

```kql
(process.parent.name : ("Obsidian.exe" or "Obsidian") and process.name : ("powershell.exe" or "pwsh.exe" or "cmd.exe" or "mshta.exe" or "osascript" or "sh" or "bash" or "zsh")) or (process.name : ("Obsidian.exe" or "Obsidian") and file.path : *obsidian-shellcommands*)
```

Sigma: [h1_obsidian_shell.yml](sigma/h1_obsidian_shell.yml)

**False positives and tuning.** Some people use the Shell Commands plugin on purpose. Ask the user, then exclude by `user.name` and the exact command, not by plugin. Rows with `download_or_encoded` set to 1 match the delivery pattern: the Windows command [decoded Base64, downloaded a script with iwr and ran it hidden][2]. The Sigma rule covers Windows only.

**Rating.** Confidence high, noise low, cost medium.

### H2: Blockscout lookups from a process that is not a browser

**Hypothesis.** The implant asks the Ethereum, Base and Optimism Blockscout explorers for its wallet's transactions. Both the [first build][2] and the [new build][1] use these three hosts, and the new one moves to the next host when a response fails its sender check.

**Data source.** DNS events from Elastic Defend or Sysmon. Fields: `dns.question.name`, `process.name`, `process.executable`.

```esql
FROM logs-endpoint.events.network-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days AND dns.question.name IS NOT NULL
| EVAL query = TO_LOWER(dns.question.name), name = TO_LOWER(process.name)
| WHERE query RLIKE """(eth|base|optimism)\.blockscout\.com"""
  AND NOT name IN ("chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "iexplore.exe", "vivaldi.exe",
                   "google chrome", "google chrome helper", "firefox", "safari", "com.apple.webkit.networking", "microsoft edge", "brave browser")
| STATS lookups = COUNT(*), chains = COUNT_DISTINCT(query), domains = VALUES(query),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, process.executable
| SORT chains DESC, lookups DESC
```

```kql
dns.question.name : (eth.blockscout* or base.blockscout* or optimism.blockscout*) and not process.name : ("chrome.exe" or "msedge.exe" or "firefox.exe" or "brave.exe" or "opera.exe" or "Google Chrome Helper" or "firefox" or "Safari" or "com.apple.WebKit.Networking")
```

Sigma: [h2_blockscout_dns_non_browser.yml](sigma/h2_blockscout_dns_non_browser.yml)

**False positives and tuning.** Wallet apps, trading bots and developer tools also call Blockscout. They run from Program Files or a known install path, so list them by `process.executable`. A process in Temp, AppData or ProgramData, or one that looks up two or more chains, needs a look. Few companies need Blockscout at all, so blocking these hosts at the proxy is often possible.

**Rating.** Confidence medium, noise medium, cost high.

### H3: One wallet looked up on several Blockscout chains

**Hypothesis.** One client reads the same wallet's transactions on more than one chain, or reads a known PHANTOMPULSE wallet. The new build calls `/api/v2/addresses/<wallet>/transactions` and the first build called the older [`txlist` API][2].

**Data source.** Web proxy logs with TLS inspection. Fields: `url.domain`, `url.path`, `url.query`, `source.ip`, `user_agent.original`.

```esql
FROM logs-zscaler_zia.web-*, logs-squid.log-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 60 days
| EVAL site = TO_LOWER(url.domain), target = TO_LOWER(CONCAT(COALESCE(url.path, ""), "?", COALESCE(url.query, "")))
| WHERE site RLIKE """(eth|base|optimism)\.blockscout\.com"""
  AND target RLIKE """.*(/api/v2/addresses/0x[0-9a-f]{40}/transactions|address=0x[0-9a-f]{40}).*"""
| EVAL wallet = REPLACE(target, """.*(?:/addresses/|address=)(0x[0-9a-f]{40}).*""", "$1")
| STATS requests = COUNT(*), chains = COUNT_DISTINCT(site), sites = VALUES(site), agents = VALUES(user_agent.original),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip, wallet
| EVAL known_wallet = CASE(wallet IN ("0xb18eca22c43a34021d885c63340e81f4d5a6a68e", "0xc117688c530b660e15085bf3a2b664117d8672aa"), 1, 0)
| WHERE chains >= 2 OR known_wallet == 1
| SORT known_wallet DESC, chains DESC, requests DESC
```

KQL, for every transaction lookup through the Blockscout API:

```kql
url.domain : *blockscout* and (url.path : */api/v2/addresses/*/transactions* or url.query : *action=txlist*)
```

**False positives and tuning.** A person who tracks one wallet across chains in a browser will match. Look at `agents` and at the timing: the implant repeats the lookup when its C2 fails, so the same wallet shows up again and again from one address. Without TLS inspection this hunt sees nothing; use H2 instead.

**Rating.** Confidence medium, noise low, cost high.

### H4: PSBridge files or the PowerShell engine inside another process

**Hypothesis.** The `ps_start` command wrote the PSBridge helper to `%TEMP%\psb_<hex>.dll` and each `ps_exec` left a `psb_<hex>.out` file, while `System.Management.Automation` ran [inside the implant's own process][1].

**Data source.** Elastic Defend library and file events, or Sysmon events 7 and 11. Fields: `dll.name`, `dll.path`, `file.path`, `process.name`, `process.executable`.

```esql
FROM logs-endpoint.events.library-*, logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL name = TO_LOWER(process.name), path = TO_LOWER(COALESCE(dll.path, file.path)), lib = TO_LOWER(COALESCE(dll.name, file.name))
| EVAL signal = CASE(
    path RLIKE """.*\\temp\\psb_[0-9a-f]+\.dll""", "PSBridge helper DLL in Temp",
    path RLIKE """.*\\temp\\psb_[0-9a-f]+\.out""", "PSBridge output file in Temp",
    (event.category == "library" OR event.code == "7") AND lib RLIKE """system\.management\.automation(\.ni)?\.dll"""
      AND NOT name IN ("powershell.exe", "pwsh.exe", "powershell_ise.exe", "wsmprovhost.exe"),
      "PowerShell engine loaded by another program",
    null)
| WHERE signal IS NOT NULL
| EVAL psbridge = CASE(signal LIKE "PSBridge*", 1, 0)
| STATS events = COUNT(*), signals = VALUES(signal), paths = VALUES(path), psbridge = MAX(psbridge),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, process.executable
| SORT psbridge DESC, first_seen
```

KQL, for the PSBridge files alone:

```kql
file.name : psb_*.dll or file.name : psb_*.out or dll.name : psb_*.dll
```

Sigma: [h4_psbridge_files.yml](sigma/h4_psbridge_files.yml)

**False positives and tuning.** The `psb_` files are short-lived because the implant deletes each output file after reading it, so file events matter more than a disk search. Many legitimate programs host PowerShell, such as management agents, installers and Visual Studio. Build a list of normal hosts by `process.executable` over a few weeks, exclude them, and look first at hosts in user-writable folders and at `psbridge` rows.

**Rating.** Confidence low, noise high, cost medium.

### H5: Scheduled task persistence that runs a stub DLL through rundll32

**Hypothesis.** The earlier build installed three tasks, `DotNetSvcUpdateTask`, `DotNetSvcCoreTask` and `DotNetSvcUserTask`, that run `rundll32.exe "<stub_dll>",DllRegisterServer`, with the stub at `%ProgramData%\AssetMon\svcagent.dll` and fallbacks in AppData and Temp. The boot task sits under [`\Microsoft\Windows\NetFramework\`][3]. The December report does not describe persistence for the new build, so the last branch looks for the same pattern under other names.

**Data source.** Elastic Defend or Sysmon process and file events. Fields: `process.name`, `process.parent.name`, `process.command_line`, `file.path`.

```esql
FROM logs-endpoint.events.process-*, logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL name = TO_LOWER(process.name), parent = TO_LOWER(process.parent.name),
       cmd = TO_LOWER(process.command_line), path = TO_LOWER(file.path)
| EVAL signal = CASE(
    name == "rundll32.exe" AND cmd RLIKE """.*svcagent\.dll.*dllregisterserver.*""", "rundll32 runs svcagent.dll",
    path RLIKE """.*\\(assetmon\\svcagent|temp\\svcagent)\.dll""", "stub DLL written",
    path RLIKE """.*\\system32\\tasks\\(microsoft\\windows\\netframework\\)?dotnetsvc(update|core|user|elevate)task""", "task named like PHANTOMPULSE persistence",
    name == "rundll32.exe" AND parent == "svchost.exe"
      AND cmd RLIKE """.*\\(programdata|appdata\\roaming|appdata\\local\\temp)\\.*\.dll.*,dllregisterserver.*""",
      "scheduled rundll32 calls DllRegisterServer from a user-writable folder",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line), files = VALUES(file.path),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
(process.name : "rundll32.exe" and process.command_line : *svcagent.dll*DllRegisterServer*) or file.path : (*AssetMon*svcagent.dll or *DotNetSvcUpdateTask or *DotNetSvcCoreTask or *DotNetSvcUserTask or *DotNetSvcElevateTask)
```

Sigma: [h5_rundll32_stub_dll.yml](sigma/h5_rundll32_stub_dll.yml)

**False positives and tuning.** Real .NET tasks live under `\Microsoft\Windows\.NET Framework\` and are named after NGEN, so they do not match. The last branch can catch software that registers its own COM DLL from ProgramData on a schedule. Confirm the DLL's signer and exclude it by path. Remove all tasks and the stub in one go from an elevated session, because the implant [repairs missing tasks][3].

**Rating.** Confidence medium, noise low, cost medium.

### H6: Published indicators

**Hypothesis.** A host contacted known PHANTOMPULSE infrastructure, requested one of its C2 paths or holds one of its files.

**Data source.** Endpoint, DNS, proxy and firewall logs. Fields: `dns.question.name`, `url.domain`, `url.path`, `destination.domain`, `destination.ip`, `dll.hash.sha256`, `process.hash.sha256`, `file.hash.sha256`.

```esql
FROM logs-endpoint.events.*, logs-network_traffic.dns-*, logs-zscaler_zia.web-*, logs-squid.log-*, logs-panw.panos-*
| WHERE @timestamp > NOW() - 60 days
| EVAL domain = REPLACE(TO_LOWER(COALESCE(dns.question.name, url.domain, destination.domain)), """\.""", "[.]"),
       dst = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1"),
       path = TO_LOWER(url.path),
       sha256 = COALESCE(dll.hash.sha256, process.hash.sha256, file.hash.sha256)
| WHERE domain IN ("fddddee32[.]com", "sergifdhs[.]com", "panel[.]fefea22134[.]net", "0x666[.]info", "thoroughly-publisher-troy-clara[.]trycloudflare[.]com")
  OR domain LIKE "*[.]fddddee32[.]com" OR domain LIKE "*[.]sergifdhs[.]com"
  OR dst == "195.3.222[.]251"
  OR (path == "/v1/updates/check" AND url.query == "build=payloads")
  OR path RLIKE """/(eb0340fb/dfc0af|344bbc164/09300d5ac/.*|1542a992e/f8662a5/.*|3061d18a/7f83cd9|9f74664/cf60243e/.*)"""
  OR sha256 IN (
    "2ba84f218b65b2f15a8514c0b2ac530f490576d3f083139bf4267c150facf002",
    "1d9f89f590f68f12126c1196ed5520c1bf40eb2631392497a55d109e3cec32ed",
    "6dcf6401113111e7b4991efbcbb1735f5abe84a7ea2b866ccda10daf80f86820",
    "70bbb38b70fd836d66e8166ec27be9aa8535b3876596fc80c45e3de4ce327980",
    "33dacf9f854f636216e5062ca252df8e5bed652efd78b86512f5b868b11ee70f")
| STATS events = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, domain, dst, path, sha256
| SORT first_seen
```

**False positives and tuning.** The query defangs the log value before it compares, so you can paste it as it is. The C2 paths are likely build-specific and need TLS inspection to see. The 60-day window will miss the older domains; widen it to the start of 2026 for a full look back.

**Rating.** Confidence high, noise low, cost high.

## Triage

1. On a hit, open the vault folder the user synced and read `.obsidian\plugins\obsidian-shellcommands\data.json`. Save it before you change anything.
2. Ask the user how they got the vault. A fake investor, a Telegram group and a request to turn on plugin sync [match this campaign][2].
3. Look in `%TEMP%` for `syncobs.exe`, `tt.ps1` and `psb_*` files, and in `%ProgramData%\AssetMon` and `%APPDATA%\AssetMon` for `svcagent.dll`.
4. List scheduled tasks whose action runs rundll32 with `DllRegisterServer`, including hidden tasks under `\Microsoft\Windows\NetFramework\`.
5. Check proxy logs for Blockscout lookups and C2 paths from the same host, and pull the wallet from the request (H3).
6. On macOS, look for a new plist in `~/Library/LaunchAgents` that runs osascript through `/bin/bash -c`. The first report found [`com.vfrfeufhtjpwgray.plist`][2].

## Containment

1. If any step confirms the implant, isolate the host and treat its wallets, messenger sessions and saved passwords as stolen. The implant has a keylogger and [watches the clipboard][3].
2. Block the domains and addresses in [iocs.csv](iocs.csv) at DNS, the proxy and the firewall.
3. Add the file hashes in [iocs.csv](iocs.csv) to the block list of your endpoint protection.

## Hardening

- Tell finance and crypto staff that an investor who asks them to log in to an Obsidian vault and turn on plugin sync is a known lure. Elastic notes that [plugin sync is off by default][2].
- Where Obsidian is allowed, block community plugins or allow only a reviewed list.
- Block Blockscout explorer hosts at the proxy for hosts that have no need for them.
- Alert on H1 and on the H4 Sigma rule all the time, not only during this campaign.

## References

1. [PHANTOMPULSE revisited: a new resolver and persistent PowerShell][1], Elastic Security Labs, 2026-12-10
2. [Phantom in the vault: Obsidian abused to deliver PhantomPulse RAT][2], Elastic Security Labs, 2026-04-14
3. [PHANTOMPULSE: anatomy of a hijackable blockchain-C2 RAT][3], Elastic Security Labs, 2026-05-22

[1]: https://www.elastic.co/security-labs/threat-command/phantompulse-blockchain-c2-powershell
[2]: https://www.elastic.co/security-labs/threat-command/phantom-in-the-vault
[3]: https://www.elastic.co/security-labs/threat-command/blockchain-c2-phantompulse-rat-sinkhole
