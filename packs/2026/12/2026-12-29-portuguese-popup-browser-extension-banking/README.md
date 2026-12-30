# Fake Portuguese error message installs a browser extension that steals bank logins

2026-12-29

**Severity: high.** The extension takes cookies, one-time codes and screenshots, and a remote module lets the attacker use the browser.

## What happened

On 29 December 2026 FortiGuard Labs described a campaign that starts with [a script posing as a Microsoft update][1] and shows a false system error in Portuguese. The script unpacks a set of files into the temporary folder, where a program described as ["BDE UI Launcher" loads a malicious `wtsapi32.dll`][1]. PowerShell then downloads a ZIP file and [installs an MSI package silently with msiexec][1]. That package runs the launcher again as `ChromeUpdate.exe`, closes the browser and [adds a malicious extension][1]. The extension takes [cookies, screenshots, PINs and one-time codes][1] from sites that the attacker picks, and FortiGuard found a second module that appears to give remote control of a hidden browser.

## Who is at risk

- Windows users of [Edge, Chrome, Opera, Brave, Arc and Firefox][1].
- Customers of banks, investment firms, crypto exchanges and payment services. The target list also covers [all commercial and government domains in Brazil][1].
- Companies whose staff use [webmail, hosting panels and collaboration tools][1] in the browser, since those are on the list too.
- Portuguese speakers most of all, because [the false error is in Portuguese][1]. FortiGuard does not say how the script reaches its victims.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1059.007 | Command and Scripting Interpreter: JavaScript | Script that poses as a Microsoft update |
| T1059.001 | Command and Scripting Interpreter: PowerShell | Two PowerShell stages that fetch the package |
| T1497.001 | Virtualization/Sandbox Evasion: System Checks | Checks for virtual machines |
| T1574.001 | Hijack Execution Flow: DLL | BDE UI Launcher loads a malicious wtsapi32.dll |
| T1036.005 | Masquerading: Match Legitimate Resource Name or Location | Launcher renamed to ChromeUpdate.exe |
| T1218.007 | System Binary Proxy Execution: Msiexec | Package installed silently with msiexec |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Two scheduled tasks start the modules |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Batch file in the Startup folder |
| T1176.001 | Software Extensions: Browser Extensions | Malicious extension added to the browser |
| T1102.001 | Web Service: Dead Drop Resolver | Command server address read from another website |
| T1539 | Steal Web Session Cookie | Cookies taken with patterns from the attacker |
| T1056 | Input Capture | PIN, one-time code and keyboard input captured |
| T1113 | Screen Capture | Screenshots of chosen websites |

## IOCs

Eight domains and six file hashes are in [iocs.csv](iocs.csv), all from [the FortiGuard report][1]. The report does not say which file each hash belongs to.

## Hunts

### H1: wtsapi32.dll written or loaded outside the Windows folder

**Hypothesis.** The attacker places a malicious `wtsapi32.dll` next to a Windows program, which loads it instead of the real one.

**Data source.** File and library events from Elastic Defend or Sysmon. Fields: `dll.path`, `file.path`, `process.executable`. The file set sits in [a folder in `%TEMP%` that copies a browser cache folder][1], and again in the installed package.

```esql
FROM logs-endpoint.events.file-*, logs-endpoint.events.library-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = REPLACE(TO_LOWER(COALESCE(dll.path, file.path)), """\\""", "/"), action = COALESCE(TO_LOWER(MV_CONCAT(event.action, ",")), "")
| WHERE path RLIKE """.*/wtsapi32\.dll""" AND NOT action LIKE "*delet*"
  AND NOT path RLIKE """[a-z]:/(windows|\$windows\.~bt|windows\.old)/.*"""
| EVAL in_temp = CASE(path LIKE "*/temp/*", 1, 0)
| STATS events = COUNT(*), in_temp = MAX(in_temp), paths = VALUES(path), programs = VALUES(process.executable),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT in_temp DESC, first_seen
```

```kql
(file.path : *wtsapi32.dll and not file.path : (*Windows*System32* or *Windows*SysWOW64* or *Windows*WinSxS*) and not event.action : (deletion or deleted)) or (dll.path : *wtsapi32.dll and not dll.path : (*Windows*System32* or *Windows*SysWOW64* or *Windows*WinSxS*))
```

Sigma: [h1_wtsapi32_outside_windows.yml](sigma/h1_wtsapi32_outside_windows.yml)

**False positives and tuning.** The real file lives only in the Windows folder. Compatibility tools such as Wine and copies of a Windows folder on another drive are the usual exceptions. `in_temp` marks the first stage.

**Rating.** Confidence high, noise low, cost medium.

### H2: BitLocker launcher run under another name or from another folder

**Hypothesis.** A Windows program runs from a user folder, or under the name `ChromeUpdate.exe`, to load the malicious library.

**Data source.** Process events. Fields: `process.name`, `process.executable`, `process.command_line`, and `process.pe.description` from Sysmon. The report names [the description, the new file name and the modules `_boot`, `_assist` and `_edge`][1].

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL name = TO_LOWER(process.name), exe = REPLACE(TO_LOWER(process.executable), """\\""", "/"), cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    TO_LOWER(process.pe.description) == "bde ui launcher" AND NOT exe RLIKE """[a-z]:/windows/(system32|syswow64|winsxs)/.*""", "BDE UI Launcher outside the Windows folder",
    name == "chromeupdate.exe" AND cmd RLIKE """.*(_boot|_assist|_edge).*""", "chromeupdate.exe with a campaign module",
    name == "chromeupdate.exe", "program named chromeupdate.exe",
    null)
| WHERE signal IS NOT NULL
| STATS starts = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line), parents = VALUES(process.parent.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name, process.executable
| SORT first_seen
```

```kql
process.name : ("chromeupdate.exe" or "ChromeUpdate.exe") or (process.pe.description : "BDE UI Launcher" and not process.executable : (*Windows*System32* or *Windows*SysWOW64* or *Windows*WinSxS*))
```

Sigma: [h2_bitlocker_launcher_moved.yml](sigma/h2_bitlocker_launcher_moved.yml)

**False positives and tuning.** Google's updater has other names, so any `chromeupdate.exe` needs an explanation. The description check needs Sysmon or another source that reads version data. How the module name is passed on the command line is not published, so the second signal is a guess.

**Rating.** Confidence high, noise low, cost medium.

### H3: PowerShell installs an MSI package from the user profile without a window

**Hypothesis.** The second PowerShell stage installs the unpacked MSI package without showing a window.

**Data source.** Process events. Fields: `process.parent.name`, `process.command_line`. FortiGuard describes [a ZIP file unpacked to a folder like a browser cache, then msiexec][1]. The exact command is not in the text, so the query looks for any silent install from the user profile.

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL name = TO_LOWER(process.name), parent = TO_LOWER(process.parent.name), cmd = TO_LOWER(process.command_line)
| WHERE name == "msiexec.exe" AND parent IN ("powershell.exe", "pwsh.exe")
  AND cmd RLIKE """.*(/|-)(i|package)[ \"].*""" AND cmd RLIKE """.* (/|-)q(n|b|uiet)?( .*)?""" AND cmd LIKE "*\\\\appdata\\\\*"
| STATS installs = COUNT(*), commands = VALUES(process.command_line), scripts = VALUES(process.parent.command_line),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
process.name : "msiexec.exe" and process.parent.name : ("powershell.exe" or "pwsh.exe") and process.command_line : (*/q* or *-q*) and process.command_line : (*AppData* or *appdata* or *APPDATA*)
```

Sigma: [h3_powershell_silent_msi_profile.yml](sigma/h3_powershell_silent_msi_profile.yml)

**False positives and tuning.** Some developer tools and support scripts install this way. Look at the folder: a path that copies a browser cache is the sign. Software deployment runs from `C:\Windows\ccmcache` or a share and is not matched.

**Rating.** Confidence medium, noise medium, cost medium.

### H4: Contact with a campaign domain, or a file with a known hash

**Hypothesis.** A host looked up a campaign domain or holds a known file.

**Data source.** DNS, proxy, firewall and endpoint logs. Fields: `dns.question.name`, `url.domain`, `file.hash.sha256`, `dll.hash.sha256`. All values are from [the indicator list][1].

```esql
FROM logs-endpoint.events.*, logs-network_traffic.dns-*, logs-network_traffic.http-*, logs-zscaler_zia.web-*, logs-squid.log-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*
| WHERE @timestamp > NOW() - 90 days
| EVAL name = TO_LOWER(COALESCE(dns.question.name, url.domain, destination.domain)),
       sha256 = COALESCE(process.hash.sha256, file.hash.sha256, dll.hash.sha256)
| EVAL domain = REPLACE(name, """\.""", "[.]")
| WHERE domain IN (
    "usuario[.]mdfiscal[.]com", "intranet[.]bupcartorios[.]com", "rect[.]edgefiscal[.]com", "infra[.]grupoatpv[.]com",
    "fl[.]mvfiscal[.]com", "edata[.]psmassessoria[.]com", "intra[.]lpcontabil[.]com", "estoque[.]lojalumaia[.]store")
  OR sha256 IN (
    "00b0be8deed075f09f85b8e332a87f6a0198bef22f1befea8a2ed97330fe0481",
    "8579c60643bcd73be3eaab3ae8413f013b234cdd5b641f7a03a0b406d78e8e96",
    "74116835c2b69ba598f6008c968724950a5bb79e83293432ddc9176b2269f120",
    "4715fa7403f4a51241e13b356ee014b22621bf734aed98a6d0412f664095ed9f",
    "5ae40ee70bee501a46bcf0f5ed89f483e86caa9fe501182290360f44b0a0d2e1",
    "151f1dc713682fe3c3f6afdee1b53443d3f09e47181a01be972a940e79369186")
| STATS events = COUNT(*), programs = VALUES(process.name), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
        BY host.name, source.ip, domain, sha256
| SORT first_seen
```

**False positives and tuning.** The domains look like ordinary Brazilian business names, and the report does not say who owns the parent domains. The query therefore matches full names only. It defangs the logged name before it compares.

**Rating.** Confidence high, noise low, cost high.

## Triage

1. Ask the user about a Portuguese error with the code `0x80040154`, which [the first script shows][1].
2. List the extensions in every browser on the host and look for one that [poses as a generic viewer][1].
3. Check scheduled tasks that start `chromeupdate.exe` and [batch files in the Startup folder][1].
4. Look at which bank, mail and admin sites the user opened since the first hit.
5. The malware [removes files from earlier stages][1], so rely on recorded events more than on the disk.

## Containment

1. Isolate the host. The attacker may be [using the browser remotely][1].
2. Rebuild it, or remove the extension, scheduled tasks, Startup file and installed package together.
3. End all web sessions of the user first, then change passwords from a clean device. Stolen cookies work without a password.
4. Tell the bank if a financial site was open, and check recent payments.
5. Block the domains and hashes in [iocs.csv](iocs.csv).

## Hardening

- Allow only approved browser extensions by policy, in every browser you support.
- Open `.js`, `.jse` and `.wsf` files in a text editor by default, so a double click does not run them.
- Block programs that run from the temporary folder with application control.
- Use passkeys or hardware keys for bank and admin sites. One-time codes can be read by this extension.

## References

1. [Portuguese Pop-Up Campaign Uses Browser Extensions to Steal Financial Data][1], Fortinet FortiGuard Labs, 2026-12-29

[1]: https://feeds.fortinet.com/~/978196715/0/fortinet/blog/threat-research~Portuguese-PopUp-Campaign-Uses-Browser-Extensions-to-Steal-Financial-Data
