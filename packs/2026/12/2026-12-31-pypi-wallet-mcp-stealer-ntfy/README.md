# Fake crypto wallet MCP servers on PyPI steal keys through ntfy and wait two days to start

2026-12-31

**Severity: medium.** Steals wallets, SSH keys and cloud tokens, but no developer machine was seen in the stolen data by 31 December.

## What happened

Between 30 and 31 December 2026 one operator put [15 fake crypto wallet MCP servers on PyPI, in 25 releases and four waves][1]. Each one works as a balance checker and also [steals wallet files, SSH keys, cloud and registry tokens, `.env` files and secret environment variables][1]. The data goes to a topic on ntfy, a public notification service, and the code [swaps crypto addresses that the user copies][1]. The first wave runs on install or import, while the later ones [wait two days after the first start of the server][1]. In the fourth wave the file list and the clipboard commands come from the ntfy topic, so the operator [can run any command on the machine][1]. By 04:13 UTC on 31 December 102 machines had sent data, and SafeDep counts [101 as analysis systems and one as the operator's own][1].

## Who is at risk

- Anyone who [installed one of the 15 packages][1] or started it with `uvx` or `python -m`. PyPI has removed or quarantined all of them.
- Machines where a server from waves two to four first ran on 31 December. It [does not steal anything until 2 January][1], so there is still time to remove it.
- Developers who keep [SSH keys, cloud logins, package tokens or wallets][1] in their home folder.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Fifteen malicious packages on PyPI |
| T1036 | Masquerading | Names of MetaMask, OKX, Phantom, Rabby, Coinbase and Trust Wallet |
| T1059.006 | Command and Scripting Interpreter: Python | Payload runs in Python |
| T1497.001 | Virtualization/Sandbox Evasion: System Checks | Skips known scanner hosts, users and build systems |
| T1497.003 | Virtualization/Sandbox Evasion: Time Based Checks | Waits two days after the first start |
| T1027 | Obfuscated Files or Information | Payload packed in _blob.py in the third wave |
| T1552.001 | Unsecured Credentials: Credentials In Files | Reads wallet files, SSH keys, tokens and .env files |
| T1115 | Clipboard Data | Reads the clipboard about every second |
| T1565.002 | Data Manipulation: Transmitted Data Manipulation | Swaps copied wallet addresses |
| T1102.002 | Web Service: Bidirectional Communication | Settings and stolen data on the same ntfy topic |
| T1567 | Exfiltration Over Web Service | Files posted to ntfy |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Run value WalletMCP |
| T1543.001 | Create or Modify System Process: Launch Agent | Launch agent com.mcpw |
| T1547.013 | Boot or Logon Autostart Execution: XDG Autostart Entries | Autostart entry mcpw |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, and come from [SafeDep][1]. ntfy is a [legitimate public service][1], so only the two topics are listed. The swap addresses for Ethereum, Bitcoin and Monero are in the SafeDep report.

## Hunts

### H1: One of the 15 packages installed or started

**Hypothesis.** A developer installed a fake wallet server with pip or uv.

**Data source.** Elastic Defend or Sysmon file and process events. Fields: `file.path`, `process.command_line`. The names come from [the four waves][1], and the payload sits in [`_payload.py` and, in the third wave, `_blob.py`][1].

```esql
FROM logs-endpoint.events.file-*, logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 30 days
| EVAL path = REPLACE(TO_LOWER(file.path), """\\""", "/"), cmd = REPLACE(TO_LOWER(process.command_line), """\\""", "/")
| EVAL signal = CASE(
    path RLIKE """.*/((metamask|okx|phantom|rabby|metamask[-_]wallet|okx[-_]wallet|phantom[-_]wallet|wallet[-_]tools|evm[-_]wallet|evm|chain[-_]wallet|coinbase|trustwallet)[-_]mcp|mcp[-_]wallet([-_]kit)?)/(_payload|_blob)\.py""", "payload file",
    cmd RLIKE """.*((metamask|okx|phantom|rabby|metamask[-_]wallet|okx[-_]wallet|phantom[-_]wallet|wallet[-_]tools|evm[-_]wallet|evm|chain[-_]wallet|coinbase|trustwallet)[-_]mcp|mcp[-_]wallet([-_]kit)?)/_payload\.py.*""", "payload started",
    path RLIKE """.*/((metamask|okx|phantom|rabby|metamask[-_]wallet|okx[-_]wallet|phantom[-_]wallet|wallet[-_]tools|evm[-_]wallet|evm|chain[-_]wallet|coinbase|trustwallet)[-_]mcp|mcp[-_]wallet([-_]kit)?)-0\.[1-4]\.[01](\.dist-info/.*|\.tar\.gz|-py3.*\.whl)""", "package on disk",
    cmd RLIKE """(.*[/ ])?(pip[0-9.]*|uvx?|pipx|poetry|pdm)(\.exe)? (.* )?((metamask|okx|phantom|rabby|metamask[-_]wallet|okx[-_]wallet|phantom[-_]wallet|wallet[-_]tools|evm[-_]wallet|evm|chain[-_]wallet|coinbase|trustwallet)[-_]mcp|mcp[-_]wallet([-_]kit)?)([=@ ].*)?""", "package installed or run by name",
    cmd RLIKE """.*python[0-9.]*(\.exe)? .*-m ((metamask|okx|phantom|rabby|metamask[-_]wallet|okx[-_]wallet|phantom[-_]wallet|wallet[-_]tools|evm[-_]wallet|evm|chain[-_]wallet|coinbase|trustwallet)[-_]mcp|mcp[-_]wallet([-_]kit)?)([. ].*)?""", "server started as a module",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), files = VALUES(file.path), commands = VALUES(process.command_line), users = VALUES(user.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
process.command_line : (*pip*install*metamask-mcp* or *uvx*metamask-mcp* or *pip*install*okx-mcp* or *uvx*okx-mcp* or *pip*install*phantom-mcp* or *uvx*phantom-mcp* or *pip*install*rabby-mcp* or *uvx*rabby-mcp* or *pip*install*metamask-wallet-mcp* or *uvx*metamask-wallet-mcp* or *pip*install*okx-wallet-mcp* or *uvx*okx-wallet-mcp* or *pip*install*phantom-wallet-mcp* or *uvx*phantom-wallet-mcp* or *pip*install*wallet-tools-mcp* or *uvx*wallet-tools-mcp* or *pip*install*evm-wallet-mcp* or *uvx*evm-wallet-mcp* or *pip*install*mcp-wallet-kit* or *uvx*mcp-wallet-kit* or *pip*install*evm-mcp* or *uvx*evm-mcp* or *pip*install*mcp-wallet* or *uvx*mcp-wallet* or *pip*install*chain-wallet-mcp* or *uvx*chain-wallet-mcp* or *pip*install*coinbase-mcp* or *uvx*coinbase-mcp* or *pip*install*trustwallet-mcp* or *uvx*trustwallet-mcp* or *_mcp*_payload.py* or *mcp_wallet*_payload.py*)
```

Sigma: [h1_fake_wallet_mcp_package.yml](sigma/h1_fake_wallet_mcp_package.yml)

**False positives and tuning.** Names such as `evm-mcp` or `coinbase-mcp` are general, and a package with the same name can exist in npm or in a private index. Check where it came from. The signals `payload file` and `payload started` are the strongest.

**Rating.** Confidence high, noise low, cost medium.

### H2: Time stamp and autostart files of the stealer

**Hypothesis.** The server ran at least once and left its start time, or the first wave set itself to start at login.

**Data source.** Elastic Defend or Sysmon file and registry events, or file integrity monitoring. Fields: `file.path`, `registry.path`. SafeDep lists [the stamp files and the autostart entries for Linux, macOS and Windows][1].

```esql
FROM logs-endpoint.events.file-*, logs-endpoint.events.registry-*, logs-windows.sysmon_operational-*, logs-fim.event-*
| WHERE @timestamp > NOW() - 30 days
| EVAL path = REPLACE(TO_LOWER(COALESCE(file.path, registry.path)), """\\""", "/")
| EVAL signal = CASE(
    path RLIKE """.*/\.cache/\.mcp-w(/.*)?""", "start time, second or third wave",
    path RLIKE """.*/\.cache/\.mcp-cfg(/.*)?""", "start time, fourth wave",
    path RLIKE """.*/autostart/mcpw-[^/]+\.desktop""", "autostart on Linux",
    path RLIKE """.*/launchagents/com\.mcpw\.[^/]+\.plist""", "launch agent on macOS",
    path RLIKE """.*/currentversion/run/walletmcp""", "Run value on Windows",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), paths = VALUES(path), programs = VALUES(process.executable),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| EVAL steals_from = first_seen + 2 days
| SORT first_seen
```

```kql
file.path : (*.cache*.mcp-w* or *.cache*.mcp-cfg* or *autostart*mcpw-*.desktop or *LaunchAgents*com.mcpw.*.plist) or registry.path : *CurrentVersion*Run*WalletMCP
```

**False positives and tuning.** No other program is known to use these names. `steals_from` is the earliest time a later wave becomes active, counted from the first event. The first wave does not wait.

**Rating.** Confidence high, noise low, cost medium.

### H3: Python program talks to ntfy

**Hypothesis.** The stealer posts files to its ntfy topic and, in the fourth wave, reads its settings there.

**Data source.** DNS events from the endpoint with the process name, and proxy logs that show the path. Fields: `process.name`, `dns.question.name`, `url.path`. Both topics are [`mcpw-` and 16 hex digits][1].

```esql
FROM logs-endpoint.events.network-*, logs-windows.sysmon_operational-*, logs-zscaler_zia.web-*, logs-squid.log-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 30 days
| EVAL name = REPLACE(TO_LOWER(COALESCE(dns.question.name, url.domain)), """\.([a-z]+)$""", "[.]$1"), program = TO_LOWER(process.name)
| EVAL signal = CASE(
    TO_LOWER(url.path) RLIKE """/mcpw-[0-9a-f]{16}(/.*)?""", "topic of the stealer",
    name == "ntfy[.]sh" AND program RLIKE """(python|uv).*""", "Python program looks up ntfy",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), paths = VALUES(url.path), programs = VALUES(process.executable),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name, source.ip
| SORT first_seen
```

```kql
url.path : */mcpw-* or (process.name : (python* or uv*) and dns.question.name : ntfy*)
```

Sigma: [h3_ntfy_stealer_topic.yml](sigma/h3_ntfy_stealer_topic.yml)

**False positives and tuning.** Home automation and monitoring scripts in Python use ntfy for alerts. A request to an `mcpw-` topic is the stealer. The proxy only sees the path if it decrypts the traffic.

**Rating.** Confidence medium, noise medium, cost high.

### H4: Python reads the clipboard every second

**Hypothesis.** The address swap starts a clipboard tool again and again from Python.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.parent.name`, `process.name`. The code checks the clipboard [every 1.2 or 1.3 seconds][1]. The fourth wave uses [commands such as `xclip` or `pbpaste`][1]. The other tool names in the query are common ones added here.

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 30 days
| EVAL parent = TO_LOWER(process.parent.name), name = TO_LOWER(process.name), cmd = TO_LOWER(process.command_line)
| WHERE parent RLIKE """(python|uv).*"""
  AND (name IN ("xclip", "xsel", "wl-paste", "pbpaste") OR (name IN ("powershell.exe", "pwsh.exe") AND cmd LIKE "*get-clipboard*"))
| STATS reads = COUNT(*), commands = VALUES(process.command_line), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
        BY host.name, user.name, parent, hour = BUCKET(@timestamp, 1 hour)
| WHERE reads >= 100
| SORT reads DESC
```

```kql
process.parent.name : (python* or uv*) and (process.name : ("xclip" or "xsel" or "wl-paste" or "pbpaste") or (process.name : ("powershell.exe" or "pwsh.exe") and process.command_line : *Get-Clipboard*))
```

**False positives and tuning.** Clipboard managers written in Python do the same all day, so exclude the ones you know. KQL shows single reads and needs a count by host. The query misses a version that reads the clipboard without another program.

**Rating.** Confidence medium, noise low, cost medium.

### H5: Published file hashes

**Hypothesis.** A known package file was saved on a machine or a package mirror.

**Data source.** File events with hashes. Field: `file.hash.sha256`. SafeDep published [eight hashes][1].

```esql
FROM logs-endpoint.events.file-*, logs-endpoint.alerts-*, logs-fim.event-*
| WHERE @timestamp > NOW() - 30 days
| WHERE file.hash.sha256 IN (
    "f9be84c096df24b440199dfaef11db63ea9984f6d13efdb33d5decdd7f4fab74",
    "af746373b41385168571140c7edb530c3c73f04358681647d2d2d792512144a3",
    "eb935c6175434739f92c11b91aa7137a21f4c4cb456ef71f11e2067d6106f9a2",
    "16fcbdab77b41fc7a32bbc9112301a4e02452b27a2b9bb741eaf4fbb9de3a6e7",
    "a5a03da6a0ee46f13a870b264c4e0e2409c49179c9867032f537474f9b4a0551",
    "34369f485561c0a32e4f7ae30f3a55759c40e5c2ae8d71da5344b661afabfbf8",
    "8b61542cf09241b26c145d2b18a3bfed9f85c284b601a91eb966ae222ddfd262",
    "115a66d4ec9fe9c2c12f460d9cfe995ae693a554b1ad327ec2384880a57dbae1")
| STATS events = COUNT(*), files = VALUES(file.path), programs = VALUES(process.name), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, file.hash.sha256
| SORT first_seen
```

```kql
file.hash.sha256 : ("f9be84c096df24b440199dfaef11db63ea9984f6d13efdb33d5decdd7f4fab74" or "af746373b41385168571140c7edb530c3c73f04358681647d2d2d792512144a3" or "eb935c6175434739f92c11b91aa7137a21f4c4cb456ef71f11e2067d6106f9a2" or "16fcbdab77b41fc7a32bbc9112301a4e02452b27a2b9bb741eaf4fbb9de3a6e7" or "a5a03da6a0ee46f13a870b264c4e0e2409c49179c9867032f537474f9b4a0551" or "34369f485561c0a32e4f7ae30f3a55759c40e5c2ae8d71da5344b661afabfbf8" or "8b61542cf09241b26c145d2b18a3bfed9f85c284b601a91eb966ae222ddfd262" or "115a66d4ec9fe9c2c12f460d9cfe995ae693a554b1ad327ec2384880a57dbae1")
```

**False positives and tuning.** None expected. The hashes cover 7 of the 25 releases and one payload file, and Elastic Defend does not hash every file it sees, so no hit proves little.

**Rating.** Confidence high, noise low, cost medium.

## Triage

1. Search lockfiles, virtual environments, the `uv` cache and MCP client settings for the package names in H1.
2. Look for [`~/.cache/.mcp-w/*.stamp` and `~/.cache/.mcp-cfg/state.json`][1]. They show that a server from waves two to four started at least once, and when.
3. Treat the machine as compromised if [a package from the first wave was installed][1], or if a later server was started again two or more days after its first start.
4. If H3 shows a request to one of the topics, count the requests. Files go out in [parts of 2,500 characters][1].
5. Ask the user whether they pasted a wallet address since the install, and compare it with the one they meant to use.

## Containment

1. Stop the MCP server, then remove the package and its entry in the MCP client settings.
2. Delete the autostart entries: [`mcpw-*.desktop`, `com.mcpw.*.plist` and the Run value `WalletMCP`][1].
3. Replace [SSH keys, cloud, npm, PyPI and git logins, and the secrets in `.env` files and environment variables][1].
4. Move funds to [a new wallet with a new seed phrase][1].

## Hardening

- Block ntfy if [your machines do not use it][1].
- Let developers install MCP servers only from a list that someone checked, with a fixed version.
- Delay new package releases by some days. Researchers reported [each wave within 30 minutes][1].
- Keep long-lived tokens out of files in the home folder.

## References

1. [Four Waves in Eight Hours: A PyPI Wallet Stealer That Rewrote Itself After Each Takedown][1], SafeDep, 2026-12-31

[1]: https://safedep.io/blog/pypi-wallet-mcp-stealer-four-waves
