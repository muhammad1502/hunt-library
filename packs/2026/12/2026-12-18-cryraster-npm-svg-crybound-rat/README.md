# CryRaster: npm packages hide the CryBound trojan inside a logo file

2026-12-18

**Severity: medium.** The trojan steals passwords, sessions and wallets, but the packages are off npm and the known impact was small.

## What happened

On 18 December 2026 a new npm account published [`raster-svg` and `raster-decode`][1], two parts of a Windows malware kit. The first holds a logo file with an [encrypted 64 MB installer in its metadata][1], and the second holds the key and the code to unpack it. A third package, `raster-run`, is the launcher, but its code was [never made public][1]. The installer starts an Electron app that asks the attacker's server for a key, then downloads [CryBound, a remote access trojan sold as a service][1]. The trojan takes [browser passwords, Discord accounts and wallets][1], streams the screen, webcam and microphone, and runs PowerShell commands. The packages have since been [removed from npm][2].

## Who is at risk

- Windows machines where someone installed [both packages and ran the decoder][1]. Installing them alone runs nothing.
- Developers and build servers that use npm. SafeDep found [no other package that depends on the kit][1] on 18 December.
- Anyone who meets CryBound another way. An earlier build spread as [a fake Minecraft mod through Discord][1], with different indicators.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Kit split across three npm packages |
| T1027.009 | Obfuscated Files or Information: Embedded Payloads | Encrypted installer inside the metadata of an SVG file |
| T1036.001 | Masquerading: Invalid Code Signature | Certificate chain that copies Microsoft and DigiCert names |
| T1497.001 | Virtualization/Sandbox Evasion: System Checks | Loader stops on sandbox names or under 4 GiB of memory |
| T1055 | Process Injection | Second stage injects into Notepad |
| T1574.001 | Hijack Execution Flow: DLL | Fake advapi32.dll loaded by a Windows program |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Run value SecurityHealthSystray |
| T1037.001 | Boot or Logon Initialization Scripts: Logon Script (Windows) | UserInitMprLogonScript value |
| T1555.003 | Credentials from Password Stores: Credentials from Web Browsers | Passwords taken from 11 browsers |
| T1539 | Steal Web Session Cookie | Browser cookies taken |
| T1113 | Screen Capture | Screen streamed to the operator |
| T1059.001 | Command and Scripting Interpreter: PowerShell | PowerShell commands from the operator |
| T1071.001 | Application Layer Protocol: Web Protocols | Commands and uploads over HTTPS and WebSocket |

## IOCs

Domains, hashes, file paths, registry values and other markers are in [iocs.csv](iocs.csv), all from [the SafeDep report][1]. The file and registry names come from the malware's code and may differ in other builds.

## Hunts

### H1: CryBound files dropped or loaded from the user profile

**Hypothesis.** The injector writes its identity file and a fake `advapi32.dll` to the user profile, next to a renamed copy of the real one.

**Data source.** File and library events from Elastic Defend or Sysmon. Fields: `file.path`, `dll.path`, `process.executable`. SafeDep lists [the two libraries and `xd.txt`][1].

```esql
FROM logs-endpoint.events.file-*, logs-endpoint.events.library-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = REPLACE(TO_LOWER(COALESCE(dll.path, file.path)), """\\""", "/")
| EVAL signal = CASE(
    path RLIKE """.*/advapi32_orig\.dll""", "renamed copy of the real advapi32.dll",
    path RLIKE """.*/appdata/local/microsoft/windows/caches/advapi32\.dll""", "advapi32.dll in the Caches folder",
    path RLIKE """.*/appdata/roaming/microsoft/crypto/keys/xd\.txt""", "identity file xd.txt",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), paths = VALUES(path), programs = VALUES(process.executable),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.path : (*advapi32_orig.dll or *AppData*Local*Microsoft*Windows*Caches*advapi32.dll or *AppData*Roaming*Microsoft*Crypto*Keys*xd.txt) or dll.path : (*advapi32_orig.dll or *AppData*Local*Microsoft*Windows*Caches*advapi32.dll)
```

Sigma: [h1_crybound_profile_files.yml](sigma/h1_crybound_profile_files.yml)

**False positives and tuning.** These names have no normal use in these folders. The Caches and Keys folders themselves are normal, so do not hunt for the folder alone. The fake library is only one of [three ways to load the trojan][1], so an empty result does not clear a host.

**Rating.** Confidence high, noise low, cost medium.

### H2: Autostart value that copies the Windows Security name, or a logon script set by a program

**Hypothesis.** The trojan starts with Windows through a Run value that looks like Windows Security, or through a logon script value.

**Data source.** Registry events. Fields: `registry.path`, `registry.data.strings`, `process.executable`. SafeDep found [both values in the decoded strings][1] and did not see them run.

```esql
FROM logs-endpoint.events.registry-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = REPLACE(TO_LOWER(registry.path), """\\""", "/")
| EVAL signal = CASE(
    path RLIKE """.*/currentversion/run/securityhealthsystray""", "Run value SecurityHealthSystray",
    path RLIKE """.*/environment/userinitmprlogonscript""", "logon script in the user environment",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), data = VALUES(registry.data.strings), writers = VALUES(process.executable),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
registry.path : (*CurrentVersion*Run*SecurityHealthSystray or *Environment*UserInitMprLogonScript)
```

Sigma: [h2_crybound_autostart.yml](sigma/h2_crybound_autostart.yml)

**False positives and tuning.** The real Windows entry is named `SecurityHealth` and starts `SecurityHealthSystray.exe`, so the exact value name matters. Some companies still set `UserInitMprLogonScript` on purpose. Exclude the known script path.

**Rating.** Confidence high, noise low, cost medium.

### H3: Program with a false Microsoft signature or the installer's version text

**Hypothesis.** A user starts the installer or the app inside it, which claims to come from Microsoft.

**Data source.** Process events. Fields: `process.pe.company` and `process.pe.description` from Sysmon, `process.code_signature.subject_name` and `process.code_signature.trusted` from Elastic Defend. The version text and [the false certificate chain][1] are in the report.

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL signal = CASE(
    TO_LOWER(process.pe.company) == "secure systems" AND TO_LOWER(process.pe.description) == "system update utility", "version text of the installer",
    process.code_signature.subject_name == "Microsoft Corporation" AND process.code_signature.trusted == false, "Microsoft signature that Windows does not trust",
    null)
| WHERE signal IS NOT NULL
| STATS starts = COUNT(*), signals = VALUES(signal), programs = VALUES(process.executable), parents = VALUES(process.parent.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
(process.pe.company : "Secure Systems" and process.pe.description : "System Update Utility") or (process.code_signature.subject_name : "Microsoft Corporation" and process.code_signature.trusted : false)
```

Sigma: [h3_cryraster_installer_version_text.yml](sigma/h3_cryraster_installer_version_text.yml)

**False positives and tuning.** The signature check covers any malware that copies Microsoft's name. Damaged Microsoft files and hosts that cannot update their root certificates also show up. A file seen on many hosts is likely one of those.

**Rating.** Confidence medium, noise low, cost medium.

### H4: Package from the kit installed on a developer machine or build server

**Hypothesis.** A developer or build job installed one of the three packages.

**Data source.** Process and file events. Fields: `process.command_line`, `file.path`. The [package names][1] are public.

```esql
FROM logs-endpoint.events.process-*, logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL cmd = TO_LOWER(process.command_line), path = REPLACE(TO_LOWER(file.path), """\\""", "/")
| EVAL signal = CASE(
    path RLIKE """.*/node_modules/raster-(svg|decode|run)/.*""", "package files on disk",
    cmd RLIKE """.*(npm|npx|pnpm|yarn|bun).* raster-(svg|decode|run)(@[^ ]*)?( .*)?""", "package named in an install command",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
file.path : (*node_modules*raster-svg* or *node_modules*raster-decode* or *node_modules*raster-run*) or process.command_line : (*npm*raster-svg* or *npm*raster-decode* or *npm*raster-run* or *npx*raster-* or *yarn*raster-svg* or *yarn*raster-decode* or *yarn*raster-run*)
```

**False positives and tuning.** The names are specific. Security staff who study the kit are the likely exception. Also search lock files in your code repositories, because a cached package leaves no install event.

**Rating.** Confidence high, noise low, cost medium.

### H5: Traffic to the CryBound servers, or a file with a known hash

**Hypothesis.** A host talks to the CryBound servers or holds one of the known files.

**Data source.** DNS, proxy, firewall and endpoint logs. Fields: `dns.question.name`, `url.domain`, `user_agent.original`, `file.hash.sha256`. All values are from [the indicator list][1].

```esql
FROM logs-endpoint.events.*, logs-network_traffic.dns-*, logs-network_traffic.http-*, logs-zscaler_zia.web-*, logs-squid.log-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*
| WHERE @timestamp > NOW() - 60 days
| EVAL name = TO_LOWER(COALESCE(dns.question.name, url.domain, destination.domain)),
       sha256 = COALESCE(process.hash.sha256, file.hash.sha256, dll.hash.sha256)
| EVAL domain = REPLACE(name, """\.([a-z]+)$""", "[.]$1")
| WHERE domain IN ("breakingxz[.]lat", "artxz[.]lat")
  OR domain LIKE "*.breakingxz[.]lat" OR domain LIKE "*.artxz[.]lat"
  OR user_agent.original == "CryTunnel/1.0"
  OR sha256 IN (
    "2d453e6bb605a42dd8e96265b57b20033a08f623ae81a0c1ccab0dd973e91b2f",
    "89c82948859923d17747ff8f6104dfb6add4596995ff6882d403d46f6a7648c9",
    "260d30a876963024d3a0a481b354ca6d9dac002515dbefed5087160111d39153",
    "2d0f3b843af70d8a8e9a52bd6fbc98c25d7a4130702d04974ea85fc501c98dcb",
    "1ec69ff66addfeea9f59e602e8bd16c90175505996e52e7feebbef9239c5bf82")
| STATS events = COUNT(*), agents = VALUES(user_agent.original), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
        BY host.name, source.ip, domain, sha256
| SORT first_seen
```

**False positives and tuning.** A lookup alone can come from a mail or link scanner. Check for a program behind it. The query defangs the logged name before it compares.

**Rating.** Confidence high, noise low, cost high.

## Triage

1. Find out how the file arrived: npm, Discord, a download or another program.
2. Check whether the installer was started. The packages alone [do not start anything][1].
3. Look for `lib/cry.bin` inside an `app.asar` file, and for named pipes that start with [`cry_inject_` or `cvh_`][1].
4. List browsers, Discord and wallet programs on the host, since the trojan [targets all three][1].
5. Search for the second server after a hit on the first. One hands out the trojan, the other sends commands.

## Containment

1. Isolate the host and rebuild it. SafeDep advises to [treat it as compromised][1] once the installer ran.
2. From a clean device, change the Discord password and [set up two-factor sign-in again with new backup codes][1].
3. Change every password saved in a browser and sign out of all sessions.
4. Move cryptocurrency from the host to a new wallet.
5. Block both domains and the file hashes in [iocs.csv](iocs.csv).

## Hardening

- Wait some days before installing new npm versions, and use a lock file in builds.
- Flag very large image files in packages. SafeDep suggests [SVG files above 500 KB in `node_modules`][1].
- Allow only programs with a trusted signature, not just a known signer name.
- Keep passwords in a password manager instead of the browser.

## References

1. [CryRaster: A Four-Stage npm Attack That Drops a Windows RAT][1], SafeDep, 2026-12-18
2. [CryRaster Hides 64 MB Windows Installer for CryBound RAT in npm Package's SVG Logo][2], The Hacker News, 2026-12-28

[1]: https://safedep.io/blog/raster-svg-npm-svg-dropper
[2]: https://thehackernews.com/2026/12/cryraster-hides-64-mb-windows-installer.html
