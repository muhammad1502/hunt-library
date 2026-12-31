# RPG Stealer poses as a Chrome updater on Macs and stays for remote control

2026-12-29

**Severity: high.** Steals passwords, wallets and cloud keys, then gives the operator a shell and hidden browser sessions on the Mac.

## What happened

Jamf Threat Labs [described RPG Stealer][1], a macOS stealer that poses as a Google Chrome updater. Victims paste a [curl command into Terminal][1], which downloads a loader signed with a valid Apple Developer ID and runs it. The loader installs an agent and a watchdog behind [a LaunchAgent with an Apple-like name][1]. The agent takes [browser, keychain, wallet, cloud and developer secrets][1], and shows fake windows that ask for Full Disk Access, the Mac password and wallet recovery phrases. The operator can also [open a shell, use the Mac as a proxy and drive hidden browser sessions][1] with the victim's own logins. Apple has [revoked the Developer ID][1].

## Who is at risk

- Mac users who can [paste commands into Terminal][1]. Files saved by curl get no quarantine mark, so Gatekeeper never checks the loader.
- Developers and cloud administrators, because the agent collects [SSH keys, AWS, Azure and Google Cloud tokens, Docker and Kubernetes settings and `.env` files][1].
- Owners of crypto wallets, including [Ledger and Trezor hardware wallets][1], through fake recovery phrase windows.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1204.004 | User Execution: Malicious Copy and Paste | Victim pastes a curl command into Terminal |
| T1105 | Ingress Tool Transfer | curl saves the loader as /tmp/chrome |
| T1553.001 | Subvert Trust Controls: Gatekeeper Bypass | No quarantine mark on the file, and the agent removes it from itself |
| T1553.002 | Subvert Trust Controls: Code Signing | Loader and agent signed with a Developer ID |
| T1036.005 | Masquerading: Match Legitimate Resource Name or Location | Names that copy Chrome and an Apple service |
| T1543.001 | Create or Modify System Process: Launch Agent | com.apple.systemservices.launcher in the user's LaunchAgents folder |
| T1548.006 | Abuse Elevation Control Mechanism: TCC Manipulation | Fake update window leads the user to grant Full Disk Access |
| T1056.002 | Input Capture: GUI Input Capture | Fake password and recovery phrase windows |
| T1555.001 | Credentials from Password Stores: Keychain | Copies the login keychain and runs security dump-keychain |
| T1555.003 | Credentials from Password Stores: Credentials from Web Browsers | Decrypts Chrome passwords with the Safe Storage key |
| T1539 | Steal Web Session Cookie | Reads cookies through the DevTools protocol |
| T1552.001 | Unsecured Credentials: Credentials In Files | Collects cloud, SSH and .env files |
| T1564.003 | Hide Artifacts: Hidden Window | Operator drives a browser the user cannot see |
| T1090 | Proxy | SOCKS5 traffic through the Mac |
| T1071.001 | Application Layer Protocol: Web Protocols | HTTPS and WebSocket on port 8443 |
| T1041 | Exfiltration Over C2 Channel | Archives sent to the same server |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. The NotesHelper copy is [signed again on every Mac][1], so its hash differs per host. Jamf also saw unrelated names on the server address, which fits shared hosting, so they are left out.

## Hunts

### H1: curl saves a file from a bare address to /tmp without a certificate check

**Hypothesis.** A user pasted the lure command, so curl fetched the loader from an IP address into `/tmp`.

**Data source.** Elastic Defend process events on macOS. Fields: `process.name`, `process.command_line`. The [published command][1] uses `-fsSk`, an IP address with port 8443 and `/tmp/chrome`.

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 60 days AND host.os.type == "macos" AND process.name == "curl"
| EVAL cmd = process.command_line
| EVAL no_check = CASE(cmd RLIKE """.* (-[a-zA-Z]*k[a-zA-Z]*|--insecure) .*""", 1, 0),
       bare_address = CASE(cmd RLIKE """.*https?://[0-9]{1,3}(\.[0-9]{1,3}){3}[:/].*""", 1, 0),
       to_tmp = CASE(cmd RLIKE """.*(/private)?/tmp/.*""", 1, 0)
| WHERE no_check + bare_address + to_tmp == 3
| KEEP @timestamp, host.name, user.name, process.parent.name, process.command_line
| SORT @timestamp
```

```kql
host.os.type : "macos" and process.name : "curl" and process.command_line : */tmp/* and process.command_line : (*-k* or *-fsSk* or *--insecure*)
```

Sigma: [h1_macos_curl_tmp_insecure.yml](sigma/h1_macos_curl_tmp_insecure.yml)

**False positives and tuning.** Administrators and developers sometimes fetch files from lab devices this way. Exclude your internal ranges by address. The KQL and Sigma versions do not check for a bare address, so they return more rows.

**Rating.** Confidence medium, noise low, cost medium.

### H2: RPG Stealer files or an Apple-named LaunchAgent in a user folder

**Hypothesis.** The loader installed the agent, the watchdog and the LaunchAgent. It [finishes in under a second][1], so the files it leaves are the better trace.

**Data source.** Elastic Defend file events on macOS. Fields: `file.path`, `process.name`.

```esql
FROM logs-endpoint.events.file-*
| WHERE @timestamp > NOW() - 60 days AND host.os.type == "macos"
| EVAL path = TO_LOWER(file.path)
| EVAL signal = CASE(
    path RLIKE """.*/library/launchagents/(com\.apple\.systemservices\.launcher|chrome\.updater(\.watch)?)\.plist""", "RPG Stealer LaunchAgent",
    path RLIKE """.*/library/application support/(com\.apple\.systemservices\.launcher|chrome\.updater)/.*""", "RPG Stealer folder",
    path RLIKE """.*/library/logs/chrome\.updater\.log""", "RPG Stealer log",
    path RLIKE """/users/[^/]+/library/launchagents/com\.apple\..*\.plist""", "other Apple-named LaunchAgent in a user folder",
    null)
| WHERE signal IS NOT NULL
| STATS files = COUNT_DISTINCT(path), signals = VALUES(signal), paths = VALUES(file.path), writers = VALUES(process.name),
        first_seen = MIN(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
file.path : (*LaunchAgents/com.apple.* or *LaunchAgents/Chrome.Updater* or *com.apple.systemservices.launcher* or *Chrome.Updater/* or *Chrome.Updater.log) and file.path : /Users/*
```

**False positives and tuning.** The first three signals come from this malware. The last one is broader: Apple keeps its own agents under `/System/Library`, but an older Apple tool may write to the user folder. Check the program that the file starts. The real Chrome updater uses `com.google` names.

**Rating.** Confidence high, noise low, cost medium.

### H3: Agent, watchdog or signer seen in a process

**Hypothesis.** The agent runs, tests for Full Disk Access or starts its Notes copy.

**Data source.** Elastic Defend process events on macOS. Fields: `process.command_line`, `process.code_signature.team_id`. The [flags and the Team ID][1] come from the report.

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 60 days AND host.os.type == "macos"
| EVAL cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    process.code_signature.team_id == "HFB2HC2T4J", "signed with the revoked Developer ID",
    cmd RLIKE """.*chrome\.updater.* --(daemon|fda-probe|reload).*""", "agent flag",
    cmd RLIKE """.*--notes-worker.*""", "Notes copy of the agent",
    cmd RLIKE """.*chrome\.updater\.noteshelper.*""", "agent signs its Notes copy",
    cmd RLIKE """.*launchctl .*com\.apple\.systemservices\.launcher.*""", "LaunchAgent started or restarted",
    null)
| WHERE signal IS NOT NULL
| STATS starts = COUNT(*), signals = VALUES(signal), programs = VALUES(process.executable), commands = VALUES(process.command_line),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
process.code_signature.team_id : "HFB2HC2T4J" or process.command_line : (*Chrome.Updater*--daemon* or *Chrome.Updater*--fda-probe* or *--notes-worker* or *Chrome.Updater.noteshelper* or *launchctl*com.apple.systemservices.launcher*)
```

Sigma: [h3_rpg_stealer_agent_process.yml](sigma/h3_rpg_stealer_agent_process.yml)

**False positives and tuning.** None known. A [dense burst of `--fda-probe` starts][1] means the fake Full Disk Access window is open right now, so call the user.

**Rating.** Confidence high, noise low, cost medium.

### H4: Browser started on a hidden copy of a profile

**Hypothesis.** The operator uses the victim's logged-in sessions through a hidden browser.

**Data source.** Elastic Defend process events on macOS. Fields: `process.command_line`. The agent [clones the profile into a folder with `hvnc_` in its name][1] and also cleans up folders that contain `ckd_` or `ckdlink_`.

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 60 days AND host.os.type == "macos"
| EVAL cmd = TO_LOWER(process.command_line)
| WHERE cmd RLIKE """.*--user-data-dir=.*(hvnc|ckd|ckdlink)_.*"""
| STATS starts = COUNT(*), programs = VALUES(process.name), commands = VALUES(process.command_line),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
host.os.type : "macos" and process.command_line : (*--user-data-dir=*hvnc_* or *--user-data-dir=*ckd_* or *--user-data-dir=*ckdlink_*)
```

**False positives and tuning.** Test tools start browsers with their own profile folder, but not with these names. A `pkill` command with the same text is the agent cleaning up old sessions, so it counts as a hit. Firefox may start with other options, which this hunt does not see.

**Rating.** Confidence high, noise low, cost medium.

### H5: Keychain dumped from the command line

**Hypothesis.** The agent has the Mac password and reads all keychain secrets with [`security dump-keychain -d`][1].

**Data source.** Elastic Defend process events on macOS. Fields: `process.name`, `process.command_line`, `process.parent.name`.

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 60 days AND host.os.type == "macos" AND process.name == "security"
| WHERE process.command_line RLIKE """.*dump-keychain .*-d.*"""
| KEEP @timestamp, host.name, user.name, process.parent.name, process.parent.executable, process.command_line
| SORT @timestamp
```

```kql
host.os.type : "macos" and process.name : "security" and process.command_line : *dump-keychain*-d*
```

Sigma: [h5_macos_keychain_dump.yml](sigma/h5_macos_keychain_dump.yml)

**False positives and tuning.** Other stealers use the same command, and so do a few support scripts. The parent program tells them apart.

**Rating.** Confidence medium, noise low, cost medium.

### H6: Published server address and file hashes

**Hypothesis.** A Mac contacted the known server or ran a known file.

**Data source.** Endpoint and firewall events. Fields: `destination.ip`, `process.hash.sha256`, `file.hash.sha256`.

```esql
FROM logs-endpoint.events.*, logs-panw.panos-*, logs-fortinet_fortigate.log-*, logs-cisco_asa.log-*
| WHERE @timestamp > NOW() - 60 days
| EVAL address = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1"),
       sha256 = COALESCE(process.hash.sha256, file.hash.sha256)
| WHERE address == "196.251.107[.]17"
  OR sha256 IN (
    "7e98217bc7fa74ccfcff44d1a832b1885e6fa6dae9e619fe26bcd7e210d70ca8",
    "f4186e6cfd951ca37d0395a75485ef252c7c1cb9daebe07820d2239627e06ad1",
    "39cc4d67ab53defefa3a2ae109142a5be0522b10f296b5f3c26b17d14e5d0955",
    "0b24eff0b09dee087fbd1a2e8f1439a33eafa41e0a71afb7cd5cca1feedb571e")
| STATS events = COUNT(*), ports = VALUES(destination.port), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
    BY host.name, source.ip, address, sha256
| SORT first_seen
```

**False positives and tuning.** The address looks like [shared hosting][1]. A connection to port 8443 is the strong signal. The query defangs the log value before it compares, so you can paste it as it is.

**Rating.** Confidence high, noise low, cost high.

## Triage

1. Ask the user what they pasted into Terminal and which page told them to.
2. Collect `~/Library/Logs/Chrome.Updater.log`. The agent [logs each step by name][1], so it shows what was taken and when.
3. Check `~/Library/Application Support/Chrome.Updater/` for `checkpoints` and queued uploads. The `.payload` files are [plain ZIP archives][1] of the stolen data.
4. Check whether the agent holds Full Disk Access in the privacy settings.
5. Ask whether the user typed a password or a recovery phrase into a window that appeared next to Chrome, Ledger Live or Trezor Suite.

## Containment

1. Isolate the Mac. Stop the watchdog first: it [restarts the agent][1] when only the agent is killed.
2. Remove both LaunchAgents, both folders under Application Support and any `@reboot` crontab line with `--daemon`.
3. From a clean computer, change the Mac password and all passwords saved in the browser or keychain, and end all browser sessions.
4. Replace SSH keys, cloud tokens and secrets from `.env` files.
5. Move crypto funds to a new wallet if a recovery phrase was typed in.
6. Block the server in [iocs.csv](iocs.csv). The agent [pins its server certificate][1], so TLS inspection shows nothing.

## Hardening

- Tell staff that no browser update asks them to paste a command into Terminal.
- Allow only approved developers' apps through your Mac management tool, and block the Team ID in [iocs.csv](iocs.csv).
- Manage Full Disk Access with a privacy profile, so users cannot grant it to unknown apps.
- Alert on new files in user LaunchAgents folders that use an Apple name.
- Use short-lived cloud credentials on developer Macs instead of keys in files.

## References

1. [RPG Stealer: signed macOS stealer and RAT posing as a Chrome updater][1], Jamf Threat Labs, 2026-12-29

[1]: https://www.jamf.com/blog/rpg-stealer-signed-macos-stealer/
