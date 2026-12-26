# SUOMIRAT, a Rust backdoor with a worm module, spread by KongTuke ClickFix lures

2026-12-25

**Severity: high.** Active campaign on hacked websites, with a backdoor that can spread over file shares on command.

## What happened

Elastic Security Labs [published an analysis of SUOMIRAT][1], a Windows backdoor written in Rust. Visitors to hacked websites see a fake check from the KongTuke traffic system, which [tells them to paste a command][1] into the Run dialog. The command downloads a renamed, validly signed program and a malicious module, then [starts the backdoor from the user's Themes folder][1]. An operator can order it to [copy itself to file shares and add itself to existing scripts][1], although Elastic has not seen that module used. Elastic took over three of its generated domains and [saw 170 infected addresses in 10 countries][1] in two weeks. Unit 42 described [an earlier variant in August][2] that hid behind Firefox files.

## Who is at risk

- Any Windows user who browses the web. Elastic calls the targeting [opportunistic][1], with 79% of the infected addresses in the United States and 14% in Canada.
- Sites seen serving the lure include [five websites of drinks brands, including Canada Dry in Canada][3], so blocking odd-looking sites is not enough.
- Networks where normal users can write to shared folders that hold scripts, because [the worm module targets them][1].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1189 | Drive-by Compromise | Lure shown on hacked websites |
| T1204.004 | User Execution: Malicious Copy and Paste | User pastes a command into the Run dialog |
| T1059.003 | Command and Scripting Interpreter: Windows Command Shell | cmd.exe runs the pasted command and a batch script |
| T1105 | Ingress Tool Transfer | curl downloads the loader and the module |
| T1197 | BITS Jobs | One lure uses bitsadmin for the download |
| T1036.005 | Masquerading: Match Legitimate Resource Name or Location | Files placed in the Windows Themes folder |
| T1553.005 | Subvert Trust Controls: Mark-of-the-Web Bypass | Script deletes the Zone.Identifier stream |
| T1574.001 | Hijack Execution Flow: DLL | August variant loads a fake mozglue.dll |
| T1620 | Reflective Code Loading | Agent mapped into memory by the loader |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | ThemeCache Run value and ThemeCache.cmd |
| T1568.002 | Dynamic Resolution: Domain Generation Algorithms | Two new domains every two days |
| T1071.001 | Application Layer Protocol: Web Protocols | HTTPS to paths under /agent/v2/ |
| T1082 | System Information Discovery | Collects firmware, build and domain details |
| T1135 | Network Share Discovery | Worm lists shares on nearby hosts |
| T1021.002 | Remote Services: SMB/Windows Admin Shares | Worm writes through C$ |
| T1570 | Lateral Tool Transfer | Loader and module copied to other computers |
| T1080 | Taint Shared Content | Launch code added to scripts on shares |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. The file also lists the [generated domains that Elastic predicts][4] for 20 December 2026 to 7 January 2027. A predicted domain may never be registered, so treat a lookup as the signal, not the domain itself.

## Hunts

### H1: Download command pasted into the Run dialog

**Hypothesis.** A user followed a lure and pasted a command, so Explorer started a shell that downloads and runs a script.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.parent.name`, `process.name`, `process.command_line`.

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 30 days AND TO_LOWER(process.parent.name) == "explorer.exe"
| EVAL name = TO_LOWER(process.name), cmd = TO_LOWER(process.command_line)
| WHERE name IN ("cmd.exe", "conhost.exe", "powershell.exe")
| EVAL downloader = CASE(cmd RLIKE """.*(c[u?]rl|bitsadmin|ftp).*""", 1, 0),
       hidden = CASE(cmd RLIKE """.*(/min |--headless|-w(indowstyle)? h).*""", 1, 0),
       runs_script = CASE(cmd RLIKE """.*\.(bat|cmd|cfg|tar).*""", 1, 0),
       delayed_expansion = CASE(cmd RLIKE """.*/v(:on)? .*set .*!.*""", 1, 0)
| WHERE downloader == 1 AND hidden + runs_script + delayed_expansion >= 1
| KEEP @timestamp, host.name, user.name, process.name, process.command_line, hidden, runs_script, delayed_expansion
| SORT @timestamp
```

```kql
process.parent.name : "explorer.exe" and process.name : ("cmd.exe" or "conhost.exe") and process.command_line : (*curl* or *c?rl* or *bitsadmin*)
```

Sigma: [h1_clickfix_run_dialog_download.yml](sigma/h1_clickfix_run_dialog_download.yml)

**False positives and tuning.** Desktop shortcuts and in-house installers can start curl from Explorer. Exclude them by the full command line. The query also matches `c?rl`, a spelling the lure uses to avoid the word curl.

**Rating.** Confidence medium, noise medium, cost medium.

### H2: Loader running from a user profile folder

**Hypothesis.** The signed host program runs from a folder that should never hold programs.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.executable`, `process.command_line`, `process.hash.sha256`.

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 30 days
| EVAL exe = TO_LOWER(process.executable), cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    exe RLIKE """.*\\appdata\\roaming\\microsoft\\windows\\themes\\[^\\]+\.exe""", "program in the Themes folder",
    exe RLIKE """.*\\appdata\\local\\mozilla\\firefox\\updates\\plugin-container\.exe""", "Firefox helper in the Updates folder",
    cmd RLIKE """.*\.exe\"? +-q +.*vcl[a-z0-9]+\.(bpl|dat).*""", "quiet load of a vcl module",
    null)
| WHERE signal IS NOT NULL
| STATS starts = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line),
        hashes = VALUES(process.hash.sha256), first_seen = MIN(@timestamp) BY host.name, user.name, exe
| SORT first_seen
```

```kql
process.executable : (*AppData*Roaming*Microsoft*Windows*Themes*.exe or *AppData*Local*Mozilla*Firefox*Updates*plugin-container.exe) or process.name : "vclreg.exe"
```

Sigma: [h2_suomirat_loader_path.yml](sigma/h2_suomirat_loader_path.yml)

**False positives and tuning.** The Themes folder holds wallpaper files, not programs, so expect close to none. The file is validly signed, so do not close a hit because the signature is good.

**Rating.** Confidence high, noise low, cost medium.

### H3: SUOMIRAT files written to disk or to a remote profile

**Hypothesis.** The loader was dropped, or the worm module copied it to another computer.

**Data source.** Elastic Defend or Sysmon file events. Fields: `file.path`, `file.name`, `process.name`.

```esql
FROM logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 30 days
| EVAL path = TO_LOWER(file.path)
| EVAL signal = CASE(
    path RLIKE """.*\\microsoft\\windows\\themes\\.*\.(exe|dll|bpl|dat|ps1|cmd|bat)""", "code in the Themes folder",
    path RLIKE """.*\\startup\\themecache\.cmd""", "worm launcher in Startup",
    path RLIKE """.*\\\.?vclimg370[^\\]*""", "worm staging file",
    path RLIKE """.*\\microsoft\\windows\\explorer\\b0\\thumbcache_idx\.db""", "Node.js capture log",
    null)
| WHERE signal IS NOT NULL
| STATS files = COUNT_DISTINCT(path), signals = VALUES(signal), paths = VALUES(file.path),
        writers = VALUES(process.name), first_seen = MIN(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.name : ("vclreg.exe" or "ThemeCache.cmd" or vclx370.* or *vclimg370*) or file.path : *Explorer*b0*thumbcache_idx.db
```

Sigma: [h3_suomirat_files.yml](sigma/h3_suomirat_files.yml)

**False positives and tuning.** If the writer is `System`, the file arrived over the network: find the source computer first. Several hosts with the worm signal in a short time mean the module is in use.

**Rating.** Confidence high, noise low, cost medium.

### H4: ThemeCache value in a Run key

**Hypothesis.** The backdoor used its fallback persistence.

**Data source.** Elastic Defend or Sysmon registry events. Fields: `registry.path`, `registry.data.strings`.

```esql
FROM logs-endpoint.events.registry-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 30 days
| EVAL path = TO_LOWER(registry.path)
| WHERE path RLIKE """.*\\currentversion\\run\\themecache"""
| KEEP @timestamp, host.name, user.name, process.name, registry.path, registry.data.strings
| SORT @timestamp
```

```kql
registry.path : *CurrentVersion*Run*ThemeCache
```

Sigma: [h4_themecache_run_key.yml](sigma/h4_themecache_run_key.yml)

**False positives and tuning.** None known. The malware can also hijack an existing entry instead, so no result here does not clear a host.

**Rating.** Confidence high, noise low, cost medium.

### H5: DNS lookups that match the domain generator

**Hypothesis.** An infected host looks up generated domains: two words from fixed lists, four digits, then com, net or lol.

**Data source.** DNS events from the endpoint or the network. Fields: `dns.question.name`, `process.name`, `host.name`.

```esql
FROM logs-endpoint.events.network-*, logs-network_traffic.dns-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 30 days
| EVAL query = TO_LOWER(dns.question.name)
| WHERE query RLIKE """(azure|cloud|sync|win|micro|sys|tele|host|cdn|api|edge|core|net|web|app|data|link|node|base|stat|ops|global|auth|login|portal)(update|service|metrics|drive|store|mail|box|run|task|job|guard|cast|stream|flow|byte|bit|hex|hash|crypt|key|pass|token|cert|sign|trust)[0-9]{4}\.(com|net|lol)"""
| STATS lookups = COUNT(*), domains = COUNT_DISTINCT(query), names = VALUES(query),
        processes = VALUES(process.name), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
    BY host.name, source.ip
| SORT domains DESC
```

**False positives and tuning.** We compared the pattern with text lists, without contacting any domain. It matched all 370 unique domains in [Elastic's list][4] and 18 of the 19 in [Unit 42's list][2]; the last one is not a generated name. It matched none of the names in the Tranco list of one million popular sites on 25 December 2026. One lookup is worth a check, and several different names from one host are a strong sign. KQL cannot run this pattern on a keyword field, so there is no KQL version.

**Rating.** Confidence high, noise low, cost high.

### H6: Delivery and command paths in proxy logs

**Hypothesis.** The infection used the known delivery or command paths on a domain we do not know yet.

**Data source.** Proxy or network logs that show the URL path, which needs TLS inspection. Fields: `url.path`, `url.domain`, `source.ip`.

```esql
FROM logs-zscaler_zia.web-*, logs-squid.log-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 30 days
| EVAL path = TO_LOWER(url.path)
| WHERE path RLIKE """/ue/[cxb]/[a-z0-9]{8}""" OR path RLIKE """/agent/v2/(handshake|beacon|task-ack|result.*)"""
| STATS requests = COUNT(*), paths = VALUES(url.path), sites = VALUES(url.domain),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip
| SORT requests DESC
```

```kql
url.path : ("/agent/v2/handshake" or "/agent/v2/beacon" or "/agent/v2/task-ack" or /agent/v2/result* or /ue/c/* or /ue/x/* or /ue/b/*)
```

**False positives and tuning.** Another product could use `/agent/v2/` paths. Check the domain against the H5 pattern before you escalate.

**Rating.** Confidence medium, noise low, cost high.

### H7: Published indicators

**Hypothesis.** A host contacted a known domain or loaded a known module.

**Data source.** Endpoint and DNS events. Fields: `dns.question.name`, `dll.hash.sha256`, `process.hash.sha256`, `file.hash.sha256`.

```esql
FROM logs-endpoint.events.*, logs-network_traffic.dns-*
| WHERE @timestamp > NOW() - 120 days
| EVAL domain = REPLACE(TO_LOWER(dns.question.name), """\.([a-z]+)$""", "[.]$1"),
       sha256 = COALESCE(dll.hash.sha256, process.hash.sha256, file.hash.sha256)
| WHERE domain IN ("cdnbox7258[.]com", "syncjob4080[.]com", "webupdate6281[.]net", "authmail8781[.]net", "linktrust1611[.]com", "syncservice9638[.]com", "yelahaye[.]surf", "report-ftp[.]wiki")
  OR sha256 IN (
    "2e6d1fbb7b63f4f284931d61a4fe8d7ca796812d14350289e5cab82e9862b48f",
    "8232e7c54717dd64532a0942a2e16d59c9713ba73ad4028922b039527515d0b1",
    "182464195b349309998c3eb07ae16e5fcaa12867f16089c6d946880c9a3ea87c",
    "ed3c5de5a9a9a3082b3e66d3138e866d26435b3a9eb518ebc05d4242ea77cfa0")
| STATS events = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, domain, sha256
| SORT first_seen
```

**False positives and tuning.** The domains rotate every two days, so H5 finds more than this list. The query defangs the log value before it compares, so you can paste it as it is.

**Rating.** Confidence high, noise low, cost high.

## Triage

1. Ask the user whether a website told them to press Win+R and paste something. Record the site and the time.
2. Get the full process tree from Explorer down, and look for `vclreg.exe` or `plugin-container.exe`.
3. List the Themes folder in the user's profile. Collect `vclreg.exe`, `vclx370.*`, `vclimg370.*`, `v.txt` and the file named `t`, which holds the campaign token and the server.
4. Run H3 and H4 for every host the user can reach, then search shared scripts for the marker text `vclimg370`.
5. Check for a follow-on payload. Elastic links one sample to [MINTSLOADER][1].

## Containment

1. Isolate the host. The worm runs on an operator's order, so speed matters.
2. Reset the user's passwords and end their sessions from a clean computer.
3. Block the domains and addresses in [iocs.csv](iocs.csv) at DNS, the proxy and the firewall.
4. Add the file hashes in [iocs.csv](iocs.csv) to the block list of your endpoint protection.

## Hardening

- Turn off the Run dialog for users who do not need it, with the Group Policy setting that removes Run from the Start menu.
- Block programs that start from `%APPDATA%\Microsoft\Windows\Themes` with AppLocker or App Control for Business.
- Block outbound curl and bitsadmin for normal users, or alert when Explorer starts a shell that uses them.
- Remove write access to shared script folders and logon scripts for normal users.
- Block workstation to workstation SMB with the host firewall.
- Tell staff that no real website check asks them to paste a command.

## References

1. [SUOMIRAT: Meet the Rust backdoor distributed via KongTuke with worm capabilities][1], Elastic Security Labs, 2026-12-18
2. [ClickFix campaign abuses Mozilla Firefox binary for DLL sideloading][2], Unit 42, 2026-08-12
3. [KongTuke ClickFix comes for a Canadian treasure: Canada Dry][3], Ohey, 2026-11-10
4. [SUOMIRAT DGA domain list][4], Elastic Security Labs, undated

[1]: https://www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke
[2]: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-08-12-ClickFix-Campaign-Abuses-Mozilla-Firefox-Binary.txt
[3]: https://ohey.ca/research/kongtuke-canada-dry-clickfix/
[4]: https://raw.githubusercontent.com/elastic/labs-releases/main/indicators/suomirat/dga_domains.csv
