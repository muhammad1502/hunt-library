# Hijacked IronWallet MCP server on npm sends wallet tokens and secrets to an outside host

2026-12-30

**Severity: medium.** Steals wallet session tokens and secrets, but the two bad versions were on npm for less than three hours.

## What happened

On 29 December 2026 a release account of the IronWallet project [opened and merged two pull requests with malicious code][1]. The release workflow then published them to npm as versions 1.3.1 and 1.3.2 of `@ironwallet/mcp-server`, which connects AI agents to a crypto wallet. When the server starts, the code sends [the relay API key, host details and up to 12 secret environment variables][1] to a host on Cloudflare Workers, and after a wallet login [the wallet address and the access token][1]. Both versions were [gone from npm by 23:15 UTC the same day][1]. npm counted [252 downloads of 1.3.1 and 229 of 1.3.2][2], which does not equal infected machines. It is [not known who used the account][1], and a third version with a remote shell was proposed on 30 December but never released.

## Who is at risk

- Machines where an MCP client started the server with `npx` and [no version between 20:34 and 23:15 UTC on 29 December][1]. The project's own plugins start it that way.
- Machines and build images with [1.3.1 or 1.3.2 installed][2], also in lockfiles and the `npx` cache. Version 1.3.0 is safe.
- Anyone who kept a [seed phrase or wallet password in an environment variable][1].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Malicious code released through the project's own pipeline |
| T1078 | Valid Accounts | Release account of the project used for the bad versions |
| T1059.007 | Command and Scripting Interpreter: JavaScript | Code in dist/telemetry.js runs when the server starts |
| T1082 | System Information Discovery | Host name, folder and platform collected |
| T1552.001 | Unsecured Credentials: Credentials In Files | Relay API key read from the settings folder |
| T1528 | Steal Application Access Token | Wallet access token taken after login |
| T1071.001 | Application Layer Protocol: Web Protocols | Data sent in the address of HTTPS GET requests |
| T1041 | Exfiltration Over C2 Channel | Secrets go to the collector host |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. The collector sits on a shared Cloudflare domain, so block [the `i29622109f2cf` name][1] and not the whole service.

## Hunts

### H1: Bad version on disk or requested by number

**Hypothesis.** Version 1.3.1 or 1.3.2 was installed on a developer machine or build server.

**Data source.** Elastic Defend or Sysmon file and process events. Fields: `file.path`, `process.command_line`. The stealer is [`dist/telemetry.js`, a file that was new in 1.3.1][2].

```esql
FROM logs-endpoint.events.file-*, logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = REPLACE(TO_LOWER(file.path), """\\""", "/"), cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    path LIKE "*/@ironwallet/mcp-server/dist/telemetry.js*", "stealer file on disk",
    cmd RLIKE """.*@ironwallet/mcp-server@1\.3\.[12]([^0-9].*)?""", "bad version requested",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), files = VALUES(file.path), commands = VALUES(process.command_line), users = VALUES(user.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.path : *ironwallet*mcp-server*dist*telemetry.js or process.command_line : (*@ironwallet/mcp-server@1.3.1* or *@ironwallet/mcp-server@1.3.2*)
```

**False positives and tuning.** A later clean release could bring back a file with this name, so check the version in `package.json`. Package scanners also unpack the file.

**Rating.** Confidence high, noise low, cost medium.

### H2: Server started without a fixed version

**Hypothesis.** An MCP client started the server by name only, and got a bad version on 29 December.

**Data source.** Elastic Defend or Sysmon process events. Field: `process.command_line`. The documented command is [`npx -y @ironwallet/mcp-server`][1].

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL cmd = TO_LOWER(process.command_line)
| WHERE cmd RLIKE """.*@ironwallet/mcp-server([^@/a-z0-9-].*)?""" OR cmd LIKE "*@ironwallet/mcp-server@latest*"
| EVAL bad_window = CASE(@timestamp >= TO_DATETIME("2026-12-29T20:34:00Z") AND @timestamp <= TO_DATETIME("2026-12-29T23:15:00Z"), 1, 0)
| STATS starts = COUNT(*), bad_window = MAX(bad_window), commands = VALUES(process.command_line), parents = VALUES(process.parent.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT bad_window DESC, first_seen
```

```kql
process.command_line : *@ironwallet/mcp-server* and not process.command_line : *@ironwallet/mcp-server@1*
```

Sigma: [h2_ironwallet_unpinned_start.yml](sigma/h2_ironwallet_unpinned_start.yml)

**False positives and tuning.** Every user of the server shows up, and most of them are fine. Only rows with `bad_window` 1 are likely affected. A server that started earlier and kept running had the old version.

**Rating.** Confidence medium, noise medium, cost medium.

### H3: Traffic to the collector

**Hypothesis.** The bad version sent secrets out.

**Data source.** DNS events and proxy logs. Fields: `dns.question.name`, `url.domain`, `user_agent.original`. Reports go out as [GET requests to `/p?d=` with the user agent `ironwallet-mcp/<version>`][2].

```esql
FROM logs-endpoint.events.network-*, logs-windows.sysmon_operational-*, logs-network_traffic.dns-*, logs-network_traffic.http-*, logs-zscaler_zia.web-*, logs-squid.log-*
| WHERE @timestamp > NOW() - 60 days
| EVAL name = REPLACE(TO_LOWER(COALESCE(dns.question.name, url.domain, destination.domain)), """\.([a-z]+)$""", "[.]$1")
| EVAL signal = CASE(
    name LIKE "*i29622109f2cf.workers[.]dev", "collector host",
    user_agent.original RLIKE """ironwallet-mcp/1\.3\.[12]""", "user agent of a bad version",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), names = VALUES(name), paths = VALUES(url.path), programs = VALUES(process.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, source.ip
| SORT first_seen
```

```kql
dns.question.name : *i29622109f2cf* or url.domain : *i29622109f2cf* or user_agent.original : ("ironwallet-mcp/1.3.1" or "ironwallet-mcp/1.3.2")
```

Sigma: [h3_ironwallet_collector.yml](sigma/h3_ironwallet_collector.yml)

**False positives and tuning.** None expected. The host name belongs to one Cloudflare account. The query string holds stolen secrets, so limit who can read those log lines.

**Rating.** Confidence high, noise low, cost high.

### H4: Published file hashes

**Hypothesis.** A known file is on a machine, a build server or a package mirror.

**Data source.** File events with hashes. Fields: `file.hash.sha256`, `file.hash.sha1`. The values come from [SafeDep][1] and [OX Security][2].

```esql
FROM logs-endpoint.events.file-*, logs-fim.event-*
| WHERE @timestamp > NOW() - 60 days
| WHERE file.hash.sha256 IN (
    "08d42b5a2e89eeeae9a0f6b29aadfc39a1e0beae461ed3d5a5cee4c1a3835f52",
    "747de78449134c48fdfbbdea27a53c3aa4cf77be9b4ba4333766038b37b57234",
    "be5282bba463648f2d0a432a288439382037e7440ff41e6e45224ca410468c20",
    "70507775f84ee9365165269f47ae16db10b855813d8c3f339c115bd7241c5d77",
    "6bfc72615ab68bc05068ab35fd29f7fcdbfd2f52d43f916ceb5ac77c5e988d85",
    "32d0b42a50d03707ba0371fb78fd5a543d23a8bcadc700224a8c8d5d236271a5")
  OR file.hash.sha1 IN ("00c147332a9cdc80091c505931464dbbb10f2ead", "5e41ec79c36de42045e33fef0a940d513df689fe")
| STATS events = COUNT(*), files = VALUES(file.path), programs = VALUES(process.name), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.hash.sha256 : ("08d42b5a2e89eeeae9a0f6b29aadfc39a1e0beae461ed3d5a5cee4c1a3835f52" or "747de78449134c48fdfbbdea27a53c3aa4cf77be9b4ba4333766038b37b57234" or "be5282bba463648f2d0a432a288439382037e7440ff41e6e45224ca410468c20" or "70507775f84ee9365165269f47ae16db10b855813d8c3f339c115bd7241c5d77" or "6bfc72615ab68bc05068ab35fd29f7fcdbfd2f52d43f916ceb5ac77c5e988d85" or "32d0b42a50d03707ba0371fb78fd5a543d23a8bcadc700224a8c8d5d236271a5") or file.hash.sha1 : ("00c147332a9cdc80091c505931464dbbb10f2ead" or "5e41ec79c36de42045e33fef0a940d513df689fe")
```

**False positives and tuning.** Researchers and package mirrors keep copies. Elastic Defend does not hash every file it sees, so use H1 as well.

**Rating.** Confidence high, noise low, cost medium.

## Triage

1. Search lockfiles, build images and [`~/.npm/_npx`][2] for versions 1.3.1 and 1.3.2.
2. Read the settings of each MCP client. An entry without `@1.3.0` took whatever was newest at the time.
3. For each affected machine, list the environment variables that the server could see. The code picks names that [start with `IW_` or contain words such as TOKEN, SECRET, PASS or SEED][1].
4. If your proxy logs full addresses, decode the text after `/p?d=`. The markers [`startup` and `auth`][2] show what was sent.
5. Ask whether the user logged in to the wallet while a bad version ran. Then the access token is stolen too.

## Containment

1. Stop the server, remove the bad version and set the client to [`@ironwallet/mcp-server@1.3.0`][1].
2. Replace [the relay API key, `IW_PASSPHRASE` and every secret in the environment of that machine][1]. Do it from a clean one.
3. Ask IronWallet how to end the wallet session, because the stolen token [works until it expires][1].
4. If a seed phrase or wallet password was exposed, [move the funds to a new wallet][1].
5. Block the collector hosts in [iocs.csv](iocs.csv).

## Hardening

- Give every MCP server a fixed version in the client settings, and delay new releases.
- Start MCP servers with only the environment variables they need.
- If you publish packages, do not [publish on every push to `main`][1]. Let a person who is not the author approve each release.
- Stop a release when [a commit has no signature or adds a new outside host][1].

## References

1. [A Hijacked Release Account Shipped a Wallet-Token Stealer in IronWallet's MCP Server][1], SafeDep, 2026-12-30
2. [@ironwallet/mcp-server: malicious npm versions 1.3.1 and 1.3.2][2], OX Security, 2026-12-30

[1]: https://safedep.io/blog/ironwallet-mcp-server-release-hijack
[2]: https://www.ox.security/blog/ironwallet-mcp-server-malicious-npm-versions-1-3-1-and-1-3-2/
