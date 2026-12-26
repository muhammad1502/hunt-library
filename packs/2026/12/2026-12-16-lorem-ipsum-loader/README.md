# Lorem Ipsum loader: a signed program, a patched DLL and commands hidden in bitmaps

2026-12-16

**Severity: high.** Loader kit linked to a ransomware group, with stolen credentials, a tunnel into the network and lateral movement in two hours.

## What happened

Huntress [took apart the loader][1] from an intrusion that started with a fake Cloudflare check [pasted into Windows Terminal][2]. The pasted command fetched an archive and started `bin.exe`, a real signed anti-spyware program, which loads a copy of `cpulib.dll` changed by [a three-byte patch and a loader stub][1]. The payload is written as English words, reads its C2 names from a forum profile and takes commands hidden inside [bitmap images][1]. Within about two hours the operator [stole registry hives, opened a Python tunnel and logged on to a server][2] with its local Administrator account. BlueVoyant attributes Lorem Ipsum [with high confidence][1] to Rapid Brigantine, also tracked as Vanilla Tempest, DEV-0832 and Vice Society, a group that [Sophos links to Rhysida ransomware][3].

## Who is at risk

- Windows users who visit hacked websites. The lure tells them to [paste a command into Windows Terminal][2], which slips past rules that expect PowerShell under Explorer.
- Domain-joined machines. The first download request [sends the domain name and join status][2] to the operator before any malware arrives.
- Networks where hosts share one local Administrator password. In this case a stolen hash was [likely replayed against a server][2].
- Organizations in any sector. Microsoft saw the same TerminalFix campaign [across multiple industries][4].
- Teams that trust a signer name without checking the file hash. One build [carries a copied Microsoft signature][1] that names Microsoft but does not verify.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1204.004 | User Execution: Malicious Copy and Paste | Fake Cloudflare check pasted into Windows Terminal |
| T1059.001 | Command and Scripting Interpreter: PowerShell | Headless PowerShell download and task scripts named `.txt.ps1` |
| T1574.001 | Hijack Execution Flow: DLL | `bin.exe` loads a patched `cpulib.dll` from its own folder |
| T1036.001 | Masquerading: Invalid Code Signature | `faultrep.dll` carries a Microsoft signature lifted from the clean file |
| T1027.013 | Obfuscated Files or Information: Encrypted/Encoded File | Payload `Qx2PYf3KE` coded as words, then XOR |
| T1102.001 | Web Service: Dead Drop Resolver | C2 names read from forum profile fields |
| T1001.002 | Data Obfuscation: Steganography | Commands and stolen data hidden in bitmap pixels |
| T1071.001 | Application Layer Protocol: Web Protocols | Polling of `/photo/<uuid>.bmp` |
| T1041 | Exfiltration Over C2 Channel | Bitmaps posted to `/photo/upload/office/<uuid>` |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Run value that starts `bin.exe` |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Hourly SYSTEM task named `ArcserveUDP` |
| T1564.001 | Hide Artifacts: Hidden Files and Directories | `attrib +h +s` on staging folders |
| T1087.002 | Account Discovery: Domain Account | `net user /domain` and `net group "domain admins" /domain` |
| T1482 | Domain Trust Discovery | `nltest /domain_trusts` |
| T1113 | Screen Capture | Screenshot compiled in PowerShell and saved as `ss.png` |
| T1003.002 | OS Credential Dumping: Security Account Manager | SAM, SYSTEM and SECURITY hives saved with `RegSaveKey` |
| T1567 | Exfiltration Over Web Service | `curl -T` uploads to a file sharing site |
| T1572 | Protocol Tunneling | `pythonw.exe client.py` WebSocket tunnel on port 443 |
| T1550.002 | Use Alternate Authentication Material: Pass the Hash | NTLM logon to a server with its local Administrator |
| T1021.006 | Remote Services: Windows Remote Management | Operator session on the server over WinRM |
| T1070.003 | Indicator Removal: Clear Command History | PSReadLine history wiped four times |
| T1685 | Disable or Modify Tools | `DisableAntiSpyware` policy set for Defender |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. They come from the [loader analysis][1] and the [intrusion write-up][2]. `bin.exe` is a clean vendor file, so hunt on its path, not its hash. Huntress counted 23 delivery domains but names only one, and the DLL builds change fast, with [three cpulib builds in three weeks][1]. Trust the behaviour hunts more than the hashes.

## Hunts

Most hunts need Elastic Defend or Sysmon on Windows endpoints. H3 and H7 also read proxy logs.

### H1: Sideloading host started from a staging folder

**Hypothesis.** A signed host from the kit runs from a profile folder, from a ProgramData folder named after a backup product, or under a new name.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.executable`, `process.name`, `process.pe.original_file_name`, `process.parent.name`. Host and DLL pairs come from [Huntress][1] and [Sophos][3].

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL exe = TO_LOWER(process.executable), name = TO_LOWER(process.name), original = TO_LOWER(process.pe.original_file_name)
| EVAL windows_host = CASE(name IN ("changepk.exe", "werfaultsecure.exe", "synchost.exe", "lockscreencontentserver.exe", "phoneactivate.exe", "sessionmsg.exe", "wlrmdr.exe", "embeddedapplauncher.exe", "certenrollctrl.exe", "vdsldr.exe", "wuauclt.exe"), 1, 0)
| EVAL signal = CASE(
    windows_host == 1 AND NOT STARTS_WITH(exe, "c:\\windows\\"), "Windows binary outside the Windows folder",
    original == "werfaultsecure.exe" AND name != original, "renamed WerFaultSecure",
    name == "bin.exe" AND NOT STARTS_WITH(exe, "c:\\program files"), "bin.exe outside Program Files",
    exe RLIKE """c:\\programdata\\(arcserveudp|veritasaltarecoveryvault|commvaultcompletebackup|azurerecoveryservices)\\[^\\]+\.exe""", "program in a backup vendor folder",
    exe RLIKE """c:\\users\\[^\\]+\\[0-9]{3}\\[^\\]+\.exe""", "program in a three digit profile folder",
    null)
| WHERE signal IS NOT NULL
| STATS starts = COUNT(*), signals = VALUES(signal), parents = VALUES(process.parent.name),
        commands = VALUES(process.command_line), first_seen = MIN(@timestamp) BY host.name, user.name, exe
| SORT first_seen
```

```kql
process.executable : (*ProgramData*ArcserveUDP* or *ProgramData*VeritasAltaRecoveryVault* or *ProgramData*CommvaultCompleteBackup* or *ProgramData*AzureRecoveryServices*) or (process.name : ("changepk.exe" or "werfaultsecure.exe" or "synchost.exe" or "lockscreencontentserver.exe") and not process.executable : C*Windows*)
```

Sigma: [h1_sideload_host_staging_folder.yml](sigma/h1_sideload_host_staging_folder.yml)

**False positives and tuning.** `bin.exe` is a common file name, so check the signer and product name of any match outside Program Files. The KQL version skips any path that contains `Windows` and only covers four hosts. A real backup product in one of these folders is installed by its own setup program and has a service, not a hidden folder.

**Rating.** Confidence medium, noise medium, cost medium.

### H2: Signed host loading a trojanised DLL from its own folder

**Hypothesis.** A host from the kit loads its partner DLL from the folder it was unpacked to, or a DLL signed by Microsoft fails its signature check.

**Data source.** Elastic Defend library events or Sysmon event 7. Fields: `dll.name`, `dll.path`, `dll.code_signature.subject_name`, `dll.code_signature.trusted`, `process.name`.

```esql
FROM logs-endpoint.events.library-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days AND dll.name IS NOT NULL
| EVAL loader = TO_LOWER(process.name), lib = TO_LOWER(dll.name), lib_path = TO_LOWER(dll.path)
| EVAL known_pair = CASE(
    loader == "bin.exe" AND lib == "cpulib.dll", 1,
    loader == "changepk.exe" AND lib IN ("slc.dll", "faultrep.dll", "sppcext.dll"), 1,
    loader IN ("werfaultsecure.exe", "resilientstoragecoordinator.exe") AND lib == "faultrep.dll", 1,
    loader == "synchost.exe" AND lib == "propsys.dll", 1,
    loader IN ("lockscreencontentserver.exe", "phoneactivate.exe", "sessionmsg.exe", "wlrmdr.exe") AND lib == "dui70.dll", 1,
    loader == "sessionmsg.exe" AND lib == "duser.dll", 1,
    loader IN ("embeddedapplauncher.exe", "wuauclt.exe") AND lib IN ("sspicli.dll", "secur32.dll"), 1,
    loader == "certenrollctrl.exe" AND lib == "certenroll.dll", 1,
    loader == "vdsldr.exe" AND lib == "vdsutil.dll", 1,
    0),
       outside = CASE(STARTS_WITH(lib_path, "c:\\windows\\") OR STARTS_WITH(lib_path, "c:\\program files"), 0, 1),
       bad_microsoft_signature = CASE(dll.code_signature.subject_name LIKE "Microsoft*" AND dll.code_signature.trusted == false, 1, 0)
| WHERE (known_pair == 1 AND outside == 1) OR bad_microsoft_signature == 1
| STATS loads = COUNT(*), dlls = VALUES(dll.path), signers = VALUES(dll.code_signature.subject_name),
        hashes = VALUES(dll.hash.sha256), first_seen = MIN(@timestamp) BY host.name, process.executable, known_pair, bad_microsoft_signature
| SORT first_seen
```

```kql
(process.name : "bin.exe" and dll.name : "cpulib.dll" and not dll.path : C*Program*Files*) or (process.name : ("changepk.exe" or "werfaultsecure.exe" or "synchost.exe" or "lockscreencontentserver.exe") and dll.name : ("slc.dll" or "faultrep.dll" or "propsys.dll" or "dui70.dll") and not dll.path : C*Windows*)
```

Sigma: [h2_trojanised_dll_load.yml](sigma/h2_trojanised_dll_load.yml)

**False positives and tuning.** A portable copy of the anti-spyware product run from a download folder will match. Check the hash of `cpulib.dll` against the vendor's installer. Huntress notes that every trojanised DLL keeps the vendor's stored PE checksum while the computed one differs, so [a stale checksum][1] is a strong second check. The broken signature branch can also find damaged or partly updated files.

**Rating.** Confidence high, noise low, cost medium.

### H3: Delivery and bitmap command requests in proxy logs

**Hypothesis.** An infected host polls `/photo/<uuid>.bmp`, posts bitmaps to `/photo/upload/office/<uuid>`, or fetched the loader from `/get_verify` with the domain name in the query.

**Data source.** Web proxy logs. Fields: `url.path`, `url.query`, `url.domain`, `http.request.method`, `http.request.mime_type`, `source.ip`. The paths come from [Huntress][1]. The bitmap is built fresh for every reply, so do not hunt on its size.

```esql
FROM logs-zscaler_zia.web-*, logs-squid.log-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(url.path), query = TO_LOWER(url.query)
| EVAL signal = CASE(
    path RLIKE """/photo/[0-9a-f-]{32,36}\.bmp""", "bitmap tasking request",
    path RLIKE """/photo/upload/office/[0-9a-f-]{32,36}""", "bitmap upload",
    http.request.method == "POST" AND TO_LOWER(http.request.mime_type) == "image/bmp", "bitmap posted to a server",
    path == "/get_verify" AND query RLIKE """i=[0-9a-z]+\&a=.*\&b=.*""", "delivery request carrying the domain name",
    path IN ("/first_allow_host", "/debug_info"), "delivery panel path",
    null)
| WHERE signal IS NOT NULL
| STATS requests = COUNT(*), signals = VALUES(signal), sites = VALUES(url.domain), paths = VALUES(url.path),
        agents = VALUES(user_agent.original), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip
| SORT requests DESC
```

```kql
url.path : (/photo/*.bmp or /photo/upload/office/* or "/get_verify" or "/first_allow_host" or "/debug_info")
```

Sigma: [h3_bitmap_c2_paths.yml](sigma/h3_bitmap_c2_paths.yml)

**False positives and tuning.** Few sites serve bitmaps named after a UUID, and fewer accept bitmap uploads. The `/get_verify` branch needs the `a=` and `b=` parameters, while the KQL and Sigma versions match the path alone. Proxies that do not inspect TLS will not see paths. Then use the domains in H7.

**Rating.** Confidence high, noise low, cost high.

### H4: Hidden staging folders, hourly tasks and Run values

**Hypothesis.** The loader hides its folder, adds a Run value and, once elevated, adds an hourly SYSTEM task named after a backup product.

**Data source.** Elastic Defend or Sysmon process and registry events. Fields: `process.command_line`, `registry.path`, `registry.data.strings`. The folder and task names come from the [intrusion write-up][2]. Microsoft saw the same [Run key and 60 minute task][4] in the wider campaign.

```esql
FROM logs-endpoint.events.process-*, logs-endpoint.events.registry-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL cmd = TO_LOWER(process.command_line), reg = TO_LOWER(registry.path), data = TO_LOWER(MV_CONCAT(registry.data.strings, " "))
| EVAL signal = CASE(
    cmd RLIKE """.*attrib(\.exe)?\"? +\+h +\+s +['\"]?c:\\(programdata|users\\[^\\]+)\\[^\\.'\"]+['\"]?\\?""", "folder hidden with attrib +h +s",
    cmd RLIKE """.*schtasks.*/create.*(arcserveudp|veritasaltarecoveryvault|commvaultcompletebackup|azurerecoveryservices).*""", "task named after a backup product",
    cmd RLIKE """.*schtasks.*/create.*/ru +\"?system.*c:\\programdata\\[^\\]+\\[^\\]+\.exe.*""", "SYSTEM task running a program from ProgramData",
    reg RLIKE """.*\\currentversion\\run\\[^\\]+""" AND data RLIKE """.*(\\bin|changepk|werfaultsecure|synchost|lockscreencontentserver)\.exe.*""", "Run value starting a known sideloading host",
    reg RLIKE """.*\\currentversion\\run\\[^\\]+""" AND data RLIKE """.*c:\\users\\[^\\]+\\[0-9]{3}\\[^\\]+\.exe.*""", "Run value starting a program in a three digit profile folder",
    null)
| WHERE signal IS NOT NULL
| EVAL detail = COALESCE(process.command_line, data)
| STATS events = COUNT(*), signals = VALUES(signal), details = VALUES(detail), first_seen = MIN(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
process.command_line : (*schtasks*ArcserveUDP* or *schtasks*VeritasAltaRecoveryVault* or *schtasks*CommvaultCompleteBackup* or *schtasks*AzureRecoveryServices*) or (process.name : "attrib.exe" and process.command_line : *+h*+s*ProgramData*)
```

Sigma: [h4_backup_folder_persistence.yml](sigma/h4_backup_folder_persistence.yml)

**False positives and tuning.** The Run value name and the three digit folder change for every victim, so the query keys on the folder shape and the host file names. Some installers hide folders in ProgramData. Check what is inside before you exclude one. The registry branch is in ES|QL only.

**Rating.** Confidence medium, noise medium, cost medium.

### H5: Task scripts with eight digit names

**Hypothesis.** The stage-3 module writes each task as eight digits plus `.txt`, renames it to `.txt.ps1`, runs it and deletes it.

**Data source.** Elastic Defend or Sysmon file and process events. Fields: `file.name`, `file.path`, `process.command_line`. Huntress gives the name pattern [`[0-7]{8}` with `.txt`, `.bat` and `.txt.ps1`][1].

```esql
FROM logs-endpoint.events.file-*, logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL fname = TO_LOWER(file.name), cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    fname RLIKE """[0-7]{8}\.txt\.ps1""", "task script renamed to .txt.ps1",
    fname RLIKE """[0-7]{8}\.(txt|bat)""", "eight digit task or output file",
    cmd RLIKE """.*powershell.*[\\ ]['\"]?[0-7]{8}\.txt\.ps1.*""", "PowerShell running a .txt.ps1 task",
    null)
| WHERE signal IS NOT NULL
| EVAL strong = CASE(signal == "eight digit task or output file", 0, 1)
| STATS events = COUNT(*), strong_events = SUM(strong), signals = VALUES(signal), files = VALUES(file.path),
        commands = VALUES(process.command_line), processes = VALUES(process.name), first_seen = MIN(@timestamp) BY host.name
| WHERE strong_events >= 1
| SORT first_seen
```

```kql
file.name : *.txt.ps1 or process.command_line : *powershell*.txt.ps1*
```

**False positives and tuning.** Eight digit text files alone are common, such as dates, so the ES|QL query needs a `.txt.ps1` file or a PowerShell run of one. The KQL version matches any `.txt.ps1` name. The files live for seconds, so file events are more reliable than a disk search.

**Rating.** Confidence medium, noise low, cost medium.

### H6: Hands-on follow-up after the loader

**Hypothesis.** The operator ran domain discovery, archived registry hives, uploaded files with curl, started a Python tunnel, wiped history and turned off Defender.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.command_line`, `process.executable`, `process.parent.name`. Commands come from the [intrusion write-up][2].

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL cmd = TO_LOWER(process.command_line), exe = TO_LOWER(process.executable)
| EVAL signal = CASE(
    cmd RLIKE """.*conhost(\.exe)?\"? +--headless +.*powershell.*(iwr|invoke-webrequest).*""", "headless PowerShell download",
    cmd RLIKE """.*pythonw?(\.exe)?\"? +.*client\.py.*--server.*""", "Python tunnel client",
    exe RLIKE """c:\\users\\public\\[^\\]+\\pythonw?\.exe""", "Python runtime in the Public folder",
    cmd RLIKE """.*compress-archive.*\.hive.*""", "registry hive archive",
    cmd RLIKE """.*curl(\.exe)? +-t +.* -k.*""", "file upload with curl and no TLS check",
    cmd RLIKE """.*windows defender.*disableantispyware.*/d +1.*""", "Defender turned off by policy",
    cmd RLIKE """.*(clearhistory|historysavepath).*""", "PowerShell history wiped",
    cmd RLIKE """.*nltest.*/(domain_trusts|dclist:).*""", "domain controller or trust listing",
    cmd RLIKE """.*net(1)?(\.exe)? +group +\"?domain admins\"? +/domain.*""", "domain admins listing",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signal_count = COUNT_DISTINCT(signal), signals = VALUES(signal), commands = VALUES(process.command_line),
        parents = VALUES(process.parent.name), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT signal_count DESC, first_seen
```

```kql
process.command_line : (*client.py*--server* or *DisableAntiSpyware* or *Compress-Archive*.hive* or *--headless*powershell*iwr*)
```

Sigma: [h6_lorem_followup.yml](sigma/h6_lorem_followup.yml)

**False positives and tuning.** `nltest` and `net group` are common admin commands, so rank by `signal_count` and look first at hosts with three or more signals. The tunnel ran from `C:\Users\Public\python\`, which has no normal use. Sophos saw a [different folder under Public][3], so the path branch matches any folder there.

**Rating.** Confidence low, noise medium, cost medium.

### H7: Published indicators

**Hypothesis.** A host contacted known delivery, C2 or dead drop infrastructure, or holds a file from the kit.

**Data source.** Endpoint, DNS and proxy logs. Fields: `dns.question.name`, `url.domain`, `destination.domain`, `url.path`, `dll.hash.sha256`, `process.hash.sha256`, `file.hash.sha256`.

```esql
FROM logs-endpoint.events.*, logs-windows.sysmon_operational-*, logs-zscaler_zia.web-*, logs-squid.log-*, logs-network_traffic.http-*, logs-network_traffic.dns-*
| WHERE @timestamp > NOW() - 60 days
| EVAL domain = REPLACE(TO_LOWER(COALESCE(dns.question.name, url.domain, destination.domain)), """\.([a-z]+)$""", "[.]$1"),
       sha256 = COALESCE(dll.hash.sha256, process.hash.sha256, file.hash.sha256),
       path = TO_LOWER(url.path)
| WHERE domain IN ("cloudredirect[.]online", "externalfavicons[.]online", "fetchcatimages[.]online", "yellow-tree[.]online", "greenpark-lake[.]com", "forest-pet[.]com", "qurl[.]sh")
  OR (ENDS_WITH(domain, "webmastersun[.]com") AND path IN ("/members/joseph-gordon.170884/", "/members/johnathanblake.168489", "/members/johnathanblake.168489/"))
  OR sha256 IN (
    "07e74d98e8f3e5e6757d537bb3d0a8fd3410f8956d3b20b561f56b3c166d9b45",
    "529ea16a0610324923f2eee1463ce7634e7d3d9bbcad5911bb622af96f432367",
    "0e75b3da134986cc28ba474d7da0801ab7f667e2dcdb7f17ab3057cff7cd9ea3",
    "55dcbc51704a4267a704188e1327ca1116a3a1dda4129f605e87f3bcb89d7ee8",
    "9440b191b4bcf4e8e37d1888a7dac6bb5df4f6b32fc43974a7b1d27d2f3d6d92",
    "b5775fbfaada7c99403ea7c4c44ae1f737353e16d4e52928c291aae38547070b")
| STATS events = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, source.ip, domain, sha256
| SORT first_seen
```

**False positives and tuning.** The query defangs the log value before it compares, so you can paste it as it is. The forum and the file sharing site have real users, so the forum only matches on the two profile paths, and a hit on the file sharing site needs context. The clean `bin.exe` hash is left out on purpose.

**Rating.** Confidence medium, noise medium, cost high.

## Triage

1. Find the host binary and the folder it ran from. Copy the folder before you change anything. Look for `Qx2PYf3KE` or another random name next to the DLL.
2. Compare the DLL with the vendor's copy. A size match with a different hash and a stale PE checksum points to [this kit][1].
3. List Run values, scheduled tasks named after backup products and hidden folders in `C:\ProgramData\` and in the profile root.
4. Read the user's PSReadLine history. Huntress lists the lure strings [`I am not a robot - Cloudflare ID:`, `get_verify?i=`, `debug_info?i=` and `&runned=`][2].
5. Look for `C:\Users\Public\python\` and for `pythonw.exe` connections on port 443.
6. On servers the workstation can reach, check NTLM network logons from its address with local accounts. The Windows PowerShell log, event 800, [recovered the WinRM session][2] even without script block logging.
7. The mutex name is the campaign UUID and also the key for the bitmap traffic, so a memory capture helps you [decode the C2 replies][1].

## Containment

1. If the hives were taken, reset every local account, the service accounts and the machine account on that host, and the domain users who logged on to it, as [Huntress advises][2].
2. Block the domains and addresses in [iocs.csv](iocs.csv) at DNS, the proxy and the firewall.
3. Add the file hashes in [iocs.csv](iocs.csv) to the block list of your endpoint protection.

## Hardening

- Train users to recognise fake verification pages. Consider blocking `wt.exe` for standard users with [AppLocker or WDAC][2].
- Alert on `conhost.exe --headless` starting PowerShell with a download command. It [works whatever the parent process][2].
- Give every host a unique local Administrator password, so one stolen hive does not open other machines.
- Check the file hash inside a signature, not only the signer name. One build [fails this check][1] while it still shows Microsoft.
- Turn on PowerShell script block logging and keep the Windows PowerShell log.
- Block file sharing sites you do not use, such as the one [used for exfiltration][2].

## References

1. [Verified, Part 2: Inside the Lorem Ipsum Loader][1], Huntress, 2026-12-16
2. [Verified, Part 1: A TerminalFix Lure to Hands-on-Keyboard Intrusion][2], Huntress, 2026-12-15
3. [TerminalFix and Lorem Ipsum Loader enable covert tunneling][3], Sophos, 2026-09-30
4. [TerminalFix campaign deploys a reverse tunnel through multistage intrusion][4], Microsoft, 2026-08-28

[1]: https://www.huntress.com/blog/inside-lorem-ipsum-loader
[2]: https://www.huntress.com/blog/terminalfix-lure-hands-on-keyboard-intrusion
[3]: https://www.sophos.com/en-us/blog/terminalfix-and-lorem-ipsum-loader-enable-covert-tunneling
[4]: https://www.microsoft.com/en-us/security/blog/2026/08/28/terminalfix-campaign-deploys-reverse-tunnel-through-multistage-intrusion/
