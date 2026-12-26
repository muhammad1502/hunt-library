# DEUTZ SerDia updater hijacked to plant a credential stealer on over a thousand devices

2026-12-14

**Severity: high.** A trusted updater delivered a credential stealer to over a thousand devices in hundreds of organizations.

## What happened

Field Effect [found VBScript malware][2] in `C:\ProgramData\zz9911probe\` on Windows endpoints in several client environments on 3 December 2026, with references to DEUTZ and Sontheim in the code. Microsoft [traced the delivery to DeutzUpdateTool.exe][1], the updater for the DEUTZ SerDia engine-diagnostic software, which started writing payloads on 2 December and reached over a thousand devices. The attackers had breached deutz-diagnose[.]de, the host the updater pulls from, and [used the same host to collect the stolen data][1]. Scripts placed in Startup folders [gathered browser, Windows, cloud, remote access and VPN credentials][1] and posted them in chunks over HTTPS. Microsoft saw the collection script [revised and pushed again seven times in under two hours][1] and links the naming to an agentic attack framework, possibly derived from ARTEX, with lower confidence in the exact framework.

## Who is at risk

- Windows devices that run SerDia and its updater, `DeutzUpdateTool.exe`. The attack [hit hundreds of organizations][1].
- Devices that received the files but show no execution yet, because the scripts [run at the next sign-in][1].
- Every account whose secrets were stored on an affected device: browser passwords and cookies, Credential Manager, SSH keys, AWS and Git credentials, and [Wi-Fi keys][2].
- Organizations that copy the updater into deployment shares or internal mirrors. Microsoft advises [suspending it there too][1].
- Microsoft found [no sign that deutz[.]com itself was affected][1]. The breached host was the separate update domain.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | The updater wrote the payloads from a breached update host |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Scripts, a launcher and a shortcut in the all-users Startup folder |
| T1059.005 | Command and Scripting Interpreter: Visual Basic | wscript.exe runs the zz9911 VBScript files |
| T1059.001 | Command and Scripting Interpreter: PowerShell | Hidden PowerShell with ExecutionPolicy Bypass runs zz9911.ps1 |
| T1059.003 | Command and Scripting Interpreter: Windows Command Shell | cmd.exe used for discovery and registry queries |
| T1218.011 | System Binary Proxy Execution: Rundll32 | rundll32 loads zzd64.dll from the staging folder |
| T1555.003 | Credentials from Password Stores: Credentials from Web Browsers | Browser logins, cookies and keys, with DPAPI key recovery |
| T1555.004 | Credentials from Password Stores: Windows Credential Manager | Credential Manager entries and files |
| T1552.001 | Unsecured Credentials: Credentials In Files | AWS, Git, remote access, VPN and SerDia configuration files |
| T1552.004 | Unsecured Credentials: Private Keys | SSH private keys |
| T1082 | System Information Discovery | Account and installed program details |
| T1016 | System Network Configuration Discovery | ipconfig output |
| T1005 | Data from Local System | Files copied from the device |
| T1074.001 | Data Staged: Local Data Staging | Copies kept under C:\ProgramData\zz9911probe\ |
| T1132.001 | Data Encoding: Standard Encoding | File contents sent as Base64 |
| T1030 | Data Transfer Size Limits | Uploads split into numbered parts |
| T1048.002 | Exfiltration Over Alternative Protocol: Exfiltration Over Asymmetric Encrypted Non-C2 Protocol | HTTPS POST to /zz9911b/c.php |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. Hashes, host paths and the network paths come from [Microsoft][1]. Five script paths come from [Field Effect][2]. The domain also serves the real SerDia updates, and the listed address is past hosting, so treat both as context and not as proof.

## Hunts

The payloads use the number 9911 in every name. Microsoft [also saw 9977 in passive DNS][1] and links the `zz` plus number style to other attacks, so most hunts below match the pattern and not only 9911.

### H1: SerDia updater writes code to a startup or staging folder

**Hypothesis.** The updater wrote scripts, a launcher or a shortcut into a Startup folder, the machine startup scripts folder or a `zz`-numbered folder in ProgramData.

**Data source.** Elastic Defend or Sysmon file events. Fields: `file.path`, `process.name`, `file.hash.sha256`.

```esql
FROM logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(file.path), writer = TO_LOWER(process.name)
| EVAL code = CASE(path RLIKE """.*\.(vbs|vbe|js|jse|wsf|ps1|bat|cmd|exe|dll|lnk|hta)""", 1, 0),
       startup = CASE(path RLIKE """.*\\programdata\\microsoft\\windows\\start menu\\programs\\startup\\.*""", 1, 0),
       gpo_startup = CASE(path RLIKE """.*\\windows\\(system32|syswow64)\\grouppolicy\\machine\\scripts\\startup\\.*""", 1, 0),
       zz_name = CASE(path RLIKE """.*\\zz[0-9]{3,}[^\\]*""", 1, 0)
| EVAL signal = CASE(
    writer == "deutzupdatetool.exe" AND code == 1 AND startup + gpo_startup > 0, "SerDia updater wrote code to a startup folder",
    writer == "deutzupdatetool.exe" AND path RLIKE """.*\\programdata\\zz[0-9]{3,}.*""", "SerDia updater wrote to a zz-numbered ProgramData folder",
    code == 1 AND gpo_startup == 1 AND NOT writer IN ("mmc.exe", "svchost.exe"), "code written to the machine startup scripts folder",
    code == 1 AND startup == 1 AND zz_name == 1, "zz-numbered file in the all-users Startup folder",
    code == 1 AND startup == 1 AND writer IN ("wscript.exe", "cscript.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe"), "script host wrote to the all-users Startup folder",
    null)
| WHERE signal IS NOT NULL
| STATS files = COUNT_DISTINCT(path), signals = VALUES(signal), paths = VALUES(file.path), writers = VALUES(process.name),
        hashes = VALUES(file.hash.sha256), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
process.name : "DeutzUpdateTool.exe" and file.path : (*Start*Menu*Programs*Startup* or *GroupPolicy*Machine*Scripts*Startup* or *ProgramData*zz*)
```

Sigma: [h1_serdia_updater_startup_write.yml](sigma/h1_serdia_updater_startup_write.yml)

**False positives and tuning.** The updater rows have no known clean cause. Rows for the machine startup scripts folder can come from local policy tools other than `mmc.exe`, so check the writer. Script hosts that add Startup items for logon scripts can show up too. Exclude them by full path after review.

**Rating.** Confidence high, noise low, cost medium.

### H2: Startup payloads, hidden PowerShell and DLL helpers

**Hypothesis.** At sign-in, Explorer started the Startup payloads. They ran hidden PowerShell with a policy bypass and rundll32 helpers. The first rule also covers the updater starting a script host itself. Microsoft did not report that, but an updater has little reason to do it.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.name`, `process.parent.name`, `process.command_line`.

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL name = TO_LOWER(process.name), parent = TO_LOWER(process.parent.name), cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    parent == "deutzupdatetool.exe" AND name IN ("wscript.exe", "cscript.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "mshta.exe"), "SerDia updater started a script host or shell",
    name IN ("wscript.exe", "cscript.exe") AND cmd RLIKE """.*\\zz[0-9]{3,}[^\\]*\.(vbs|vbe|js|wsf).*""", "zz-numbered script run by Windows Script Host",
    name IN ("powershell.exe", "pwsh.exe") AND (parent IN ("wscript.exe", "cscript.exe") OR parent RLIKE """zz[0-9]{3,}.*\.exe""")
      AND cmd RLIKE """.*-w(indowstyle)? +h.*""" AND cmd RLIKE """.*-(ep|ex|executionpolicy) +bypass.*""", "hidden PowerShell with policy bypass from a script host or launcher",
    name == "rundll32.exe" AND (parent IN ("wscript.exe", "cscript.exe") OR cmd RLIKE """.*\\programdata\\zz[0-9]{3,}.*\.dll.*"""), "rundll32 helper started by a script or from a zz folder",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line),
        parents = VALUES(process.parent.name), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
process.parent.name : "DeutzUpdateTool.exe" or (process.name : "rundll32.exe" and process.command_line : *ProgramData*zz*.dll*) or (process.name : "powershell.exe" and process.parent.name : ("wscript.exe" or "cscript.exe") and process.command_line : *Hidden* and process.command_line : *Bypass*)
```

Sigma: [h2_startup_payload_helpers.yml](sigma/h2_startup_payload_helpers.yml)

**False positives and tuning.** Some logon scripts start hidden PowerShell with a bypass. Compare the script path with your Group Policy and Startup inventory. The KQL and Sigma versions do not need the `zz` pattern for PowerShell, so they are wider than the ES|QL version.

**Rating.** Confidence medium, noise medium, cost medium.

### H3: Credential discovery commands from Windows Script Host

**Hypothesis.** The VBScript collectors ran commands that read PuTTY and WinSCP settings, list stored credentials and search browser credential files. Microsoft reports [stored credentials enumerated and cmd.exe used for registry queries][1], and its own hunting guidance looks for reg.exe, cmdkey and findstr under the script host. Field Effect saw [stored Wi-Fi keys taken][2]. The netsh command is the usual way to read them, but the report does not show the command.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.parent.name`, `process.command_line`.

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days AND TO_LOWER(process.parent.name) IN ("wscript.exe", "cscript.exe")
| EVAL cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    cmd RLIKE """.*reg(\.exe)? +query.*(simontatham|putty|winscp|terminal server client).*""", "remote access settings read from the registry",
    cmd RLIKE """.*cmdkey(\.exe)? +/list.*""", "stored Windows credentials listed",
    cmd RLIKE """.*findstr.*(login data|cookies|web data|local state).*""", "browser credential files searched",
    cmd RLIKE """.*reg(\.exe)? +save +hklm\\(sam|system|security).*""", "registry hive saved",
    cmd RLIKE """.*netsh.*wlan.*key *= *clear.*""", "Wi-Fi keys shown in clear text",
    cmd RLIKE """.*(whoami|ipconfig|systeminfo).*""", "host discovery",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), credential_signals = SUM(CASE(signal == "host discovery", 0, 1)), signals = VALUES(signal),
        commands = VALUES(process.command_line), first_seen = MIN(@timestamp) BY host.name, user.name
| WHERE credential_signals > 0
| SORT first_seen
```

```kql
process.parent.name : ("wscript.exe" or "cscript.exe") and process.command_line : (*SimonTatham* or *WinSCP* or *cmdkey*list* or *findstr*Login*Data* or *findstr*Cookies* or *key=clear*)
```

Sigma: [h3_wsh_credential_discovery.yml](sigma/h3_wsh_credential_discovery.yml)

**False positives and tuning.** The ES|QL version ignores `whoami` and `ipconfig` alone, because logon scripts run them. It needs one credential command from the same host and user. Inventory scripts that collect PuTTY or WinSCP settings will match. Exclude them by script path in the parent command line.

**Rating.** Confidence medium, noise medium, cost medium.

### H4: Credential files and markers staged under ProgramData

**Hypothesis.** The collectors copied credential files and wrote reports into `C:\ProgramData\zz9911probe\` or into a folder literally named `zz_$COMPUTERNAME_$USERNAME`. The PowerShell and DLL helpers wrote recovered keys to `keys.txt` and `bk_<USERNAME>.txt`.

**Data source.** Elastic Defend or Sysmon file events. Fields: `file.path`, `file.name`, `process.name`.

```esql
FROM logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(file.path), name = TO_LOWER(file.name), writer = TO_LOWER(process.name)
| EVAL script_writer = CASE(writer IN ("wscript.exe", "cscript.exe", "powershell.exe", "pwsh.exe", "rundll32.exe"), 1, 0),
       programdata = CASE(path RLIKE """.*\\programdata\\.*""", 1, 0)
| EVAL signal = CASE(
    path RLIKE """.*\\programdata\\zz[0-9]{3,}[a-z_]*\\.*""", "file in a zz-numbered ProgramData folder",
    path RLIKE """.*\\zz_\$computername_\$username.*""", "literal staging folder name from the beacon bug",
    script_writer == 1 AND programdata == 1 AND name IN ("login data", "cookies", "web data", "local state", "key4.db", "logins.json", "id_rsa", "id_ed25519", ".git-credentials", "consolehost_history.txt", "unattend.xml", "global.config.xmc", "local.config.xmc"), "credential file copied into ProgramData by a script host",
    script_writer == 1 AND programdata == 1 AND name RLIKE """(keys|done[0-9]+|zzd_ran|sys|bk_.+)\.txt""", "collection output or marker file",
    null)
| WHERE signal IS NOT NULL
| STATS files = COUNT_DISTINCT(path), signals = VALUES(signal), names = VALUES(file.name), writers = VALUES(process.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.path : (*ProgramData*zz9911* or *zz_$COMPUTERNAME_$USERNAME*)
```

Sigma: [h4_programdata_staging.yml](sigma/h4_programdata_staging.yml)

**False positives and tuning.** Microsoft notes that marker files such as `done10.txt` [do not prove that data left the device][1]. Use H5 for that. A script host that writes `sys.txt` or `keys.txt` to ProgramData for a real tool will match the last rule. Exclude it by folder.

**Rating.** Confidence medium, noise low, cost medium.

### H5: Chunked uploads to a zz-numbered collector path

**Hypothesis.** The collectors posted text and Base64 file parts to `/zz9911b/c.php` with query strings like `h=<host>_<tag>_p<part>&t=v10` and `t=f10`.

**Data source.** Web proxy logs. Fields: `url.path`, `url.query`, `http.request.method`, `http.request.bytes`, `source.ip`.

```esql
FROM logs-zscaler_zia.web-*, logs-squid.log-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(url.path), query = TO_LOWER(url.query)
| EVAL signal = CASE(
    path RLIKE """.*/zz[0-9]+b/(b|c|g)\.php""", "zz-numbered collector or beacon page",
    path RLIKE """.*/zz[0-9]+b/p\.ps1""", "zz-numbered PowerShell download",
    query RLIKE """.*h=[^&]*_p[0-9]+&t=[vf][0-9]+.*""", "chunked upload parameters",
    null)
| WHERE signal IS NOT NULL
| STATS requests = COUNT(*), posts = SUM(CASE(http.request.method == "POST", 1, 0)), bytes_sent = SUM(http.request.bytes),
        signals = VALUES(signal), paths = VALUES(url.path), sites = VALUES(url.domain),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip
| SORT requests DESC
```

```kql
url.path : (/zz*b/c.php or /zz*b/b.php or /zz*b/g.php or /zz*b/p.ps1)
```

**False positives and tuning.** The path and query pattern is narrow, so any row needs a look. Microsoft advises checking proxy logs for [POST requests to the collector path][1] and not relying on domain contacts alone. Endpoint network events rarely carry the URL path, so run this on proxy logs that inspect HTTPS. No Sigma rule, because the pattern needs a regular expression.

**Rating.** Confidence high, noise low, cost high.

### H6: Script hosts and DLL helpers that reach the internet

**Hypothesis.** wscript.exe or a rundll32 helper from ProgramData connected out to send data or fetch PowerShell.

**Data source.** Elastic Defend or Sysmon network events. Fields: `process.name`, `destination.ip`, `destination.port`, `dns.question.name`.

```esql
FROM logs-endpoint.events.network-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL name = TO_LOWER(process.name), cmd = TO_LOWER(process.command_line)
| WHERE name IN ("wscript.exe", "cscript.exe") OR (name == "rundll32.exe" AND cmd RLIKE """.*\\programdata\\.*""")
| EVAL public_web = CASE(destination.port IN (80, 443) AND NOT CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"), 1, 0)
| WHERE public_web == 1 OR dns.question.name IS NOT NULL
| STATS events = COUNT(*), lookups = VALUES(dns.question.name), destinations = VALUES(destination.ip),
        commands = VALUES(process.command_line), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, process.name
| SORT first_seen
```

```kql
process.name : ("wscript.exe" or "cscript.exe") and (dns.question.name : * or (destination.port : (80 or 443) and not destination.ip : ("10.0.0.0/8" or "172.16.0.0/12" or "192.168.0.0/16")))
```

**False positives and tuning.** Some logon scripts call internal web services, which the private range filter drops. Add your public proxy or cloud ranges to the filter if scripts reach them by design. Microsoft notes that the collector domain [also serves the real updates][1], so script hosts and rundll32 are the processes to rank first.

**Rating.** Confidence medium, noise medium, cost high.

### H7: Published indicators

**Hypothesis.** A device holds a known payload or contacted the update host.

**Data source.** Endpoint, DNS and proxy logs. Fields: `file.hash.sha256`, `process.hash.sha256`, `dll.hash.sha256`, `dns.question.name`, `url.domain`, `destination.domain`, `url.path`.

```esql
FROM logs-endpoint.events.*, logs-network_traffic.dns-*, logs-zscaler_zia.web-*, logs-squid.log-*
| WHERE @timestamp > NOW() - 60 days
| EVAL domain = REPLACE(TO_LOWER(COALESCE(dns.question.name, url.domain, destination.domain)), """\.([a-z]+)$""", "[.]$1"),
       path = TO_LOWER(url.path),
       sha256 = COALESCE(dll.hash.sha256, process.hash.sha256, file.hash.sha256)
| WHERE path RLIKE """.*/zz99(11|77)b/.*"""
  OR domain == "deutz-diagnose[.]de"
  OR sha256 IN (
    "b09ff6356f3c540ab735e25eeae925b02e5ca8acc0e63ac80ab709d6f886d3fb",
    "0e178997831f78d6765ca7b4605e5902e7ffd5a23acae315513f52595eaa1470",
    "07b5af87bb962b204ee92a750e8afce32b7763d22f9d69d2121130c5798c8505",
    "030e9c477dfd2f834e856023af6bd1d7f8485202d1d28fa17ca3ddc3151a9d51",
    "b722a866140a2886bf7b4d6e4568d23d73c734146d2501fa38821b587bf5becd",
    "2ef8fead7ea21cd22005c4f952f633c6cc54eac2c972420c8cf89190fc675606",
    "fe7ec093fbfe3d4e5524e90a65d5cb3fe1b0ea0b74a4b3366a116275ad33eedf",
    "7759df9d7d413610bbc214962fa700ebd6dc614b77920d5582da0890488de905",
    "9809cdc14163c2de4ed9135aa7846d4a8dcd163ffc8a7289c5e438176069722b",
    "c0ce01e3a25603c92bfff3f4f55cd9900a44c8041e3e6679f90709624698d389",
    "9585ccea8cdd4782e9a54e549a7b484f5cf9f4e87bf65f9a9e66bf9834481d38",
    "65faa114fc52ef8ebd0c789f93747e867ec035355cadb6144bbe05c472876715",
    "228a45ba3d3deab12a808e55b7d2d0d09963e822c7ff8babcfc01c8b15dd9f47",
    "ada106ec13d0225673257fee6691bf2a0250c154453ea42a31d823bdde07b42b",
    "682fc7554ee24aa375bf3acf358f47dfb81149c291b6c10cdd328153297353ea",
    "32bc2918b72ffed2c0f9e21680fbeecac3e309185d0a3e7aeed8b0020e7483b3",
    "847945ee0357ba428a66f3f6d39caa42ae1d326a657998335fd4488de341febf",
    "83523ecf05d88e5c61ddd9851e70a0a01c81dfd7f4094adc6dbfa53d7ccdb436",
    "1710288e724fb86719aad4cb9ff17c844151e20bc5acc3c73ad24aa42e530478")
| EVAL updater = CASE(TO_LOWER(process.name) == "deutzupdatetool.exe", 1, 0)
| STATS events = COUNT(*), updater_events = SUM(updater), processes = VALUES(process.name), paths = VALUES(path),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, source.ip, domain, sha256
| SORT updater_events, first_seen
```

**False positives and tuning.** The query defangs the domain before it compares, so you can paste it as it is. Every SerDia install contacts deutz-diagnose[.]de, so rows where `updater_events` equals `events` are normal update traffic. Rows from other processes and every hash match need a look. A hash match is a file event, not proof of execution.

**Rating.** Confidence medium, noise medium, cost high.

## Triage

1. List devices with SerDia installed. Check H1 and H7 for any of them since 2 December 2026.
2. Hash the files in `C:\ProgramData\zz9911probe\`, the all-users Startup folder and `C:\Windows\SysWOW64\GroupPolicy\Machine\Scripts\Startup\`. Do not open or run them. Copy them before you clean up.
3. Check Group Policy script registrations and shortcut targets. Do not delete other Startup items only because they share the folder.
4. Search proxy logs for POST requests to `/zz9911b/c.php` (H5). Field Effect saw the updater [send more data than it received][2], so compare bytes sent and received for the updater too.
5. List every account that signed in to an affected device and the secrets it stored there.

## Containment

1. If any step confirms execution, isolate the device, rebuild it from a clean source and rotate those secrets from a clean device.
2. Block the domains and addresses in [iocs.csv](iocs.csv) at DNS, the proxy and the firewall.
3. Add the file hashes in [iocs.csv](iocs.csv) to the block list of your endpoint protection.

## Hardening

- Block or disable the SerDia updater until DEUTZ publishes verified recovery steps, including copies in deployment shares and mirrors. Microsoft [advises this][1].
- Reinstalling SerDia does not remove the payloads. Remove them from [every launch location][1].
- Rotate browser passwords, cloud keys, Git credentials, SSH keys and remote access secrets used on affected devices. Revoke sessions and refresh tokens.
- Block scripts and programs from running in ProgramData and Startup folders with App Control or AppLocker.
- Turn on the attack surface reduction rules that block VBScript from launching downloaded content and block obfuscated scripts. Test them in audit mode first.
- Do not store passwords in browsers on shared diagnostic workstations. Use phishing-resistant multifactor authentication.
- Alert on H1 and H2 all the time on devices that run vendor diagnostic or update tools.

## References

1. [Agentic offensive framework used in software supply chain attack affecting hundreds][1], Microsoft Threat Intelligence, 2026-12-14
2. [Credential-stealing VBS malware references DEUTZ][2], Field Effect, 2026-12-04

[1]: https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/
[2]: https://fieldeffect.com/blog/credential-stealing-vbs-malware-deutz
