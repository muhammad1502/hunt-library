# Fake IT support installs SynkLoader and copies company files out with AzCopy

2026-12-29

**Severity: high.** Three confirmed intrusions at one organization, with 43.8 GB of files copied out in about 80 minutes.

## What happened

Unit 42 tracked a [fake IT support campaign between 20 November and 10 December 2026][1]. The attackers contact staff over external chat and voice calls, pose as the help desk and [guide them to run remote support tools or commands][1]. A batch script or an installer named FactAuth then unpacks its own copy of Python and [starts SynkLoader, a Python backdoor in `nn.py`][1]. One organization had three confirmed intrusions, and in one of them the attackers [copied about 43.8 GB to cloud storage in about 80 minutes][1] with Microsoft's AzCopy tool. Expel first described SynkLoader in August, when it arrived as a [fake PowerShell cleaner sent through Microsoft Teams][2] and showed a false Windows lock screen to steal passwords.

## Who is at risk

- Companies whose staff can get [chats and calls from outside accounts][1]. In August the sender used a [default Microsoft 365 tenant address][2] and the name IT Service Desk.
- Users who can install programs or run remote support tools [on the word of a caller][1].
- File shares and PCs with [Outlook mailboxes, Office files, database backups, QuickBooks files and AutoCAD drawings][1], because the copy command picks those types.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1566.003 | Phishing: Spearphishing via Service | First contact through external chat |
| T1566.004 | Phishing: Spearphishing Voice | Voice calls to staff |
| T1684.001 | Social Engineering: Impersonation | Caller poses as the IT help desk |
| T1219.002 | Remote Access Tools: Remote Desktop Software | Victim starts a remote support tool |
| T1204.002 | User Execution: Malicious File | Victim runs the script or the installer |
| T1218.007 | System Binary Proxy Execution: Msiexec | msiexec installs wmbupd.msi |
| T1059.006 | Command and Scripting Interpreter: Python | pythonw.exe runs nn.py |
| T1105 | Ingress Tool Transfer | Script and packages downloaded |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Tasks with random names |
| T1056.002 | Input Capture: GUI Input Capture | Fake lock screen in the August version |
| T1090 | Proxy | TrafficRedirector module in the August version |
| T1102 | Web Service | Query to a public blockchain test network |
| T1071.001 | Application Layer Protocol: Web Protocols | HTTPS to cloud-hosted command servers |
| T1567.002 | Exfiltration Over Web Service: Exfiltration to Cloud Storage | AzCopy upload to Azure storage |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. The cloud hosts sit on shared services, so [block the exact names only][1], never the parent domain or a shared address. The blockchain service that the loader queries is [legitimate][1] and is not in the list.

## Hunts

### H1: Python backdoor started from a random folder in the user profile

**Hypothesis.** SynkLoader runs through its own copy of Python in a random folder.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.executable`, `process.command_line`. The new version uses [nine characters under `%LOCALAPPDATA%` with `nn.py` or `start.py`][1]. The August version used [sixteen characters under `%APPDATA%` and `fl\ang\ss.py`][2].

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL exe = TO_LOWER(process.executable), cmd = TO_LOWER(process.command_line)
| WHERE exe RLIKE """.*\\pythonw?\.exe"""
| EVAL random_folder = CASE(
    exe RLIKE """.*\\appdata\\local\\[a-z0-9]{9}\\.*""" AND NOT exe LIKE "*\\\\appdata\\\\local\\\\microsoft\\\\*", 1,
    exe RLIKE """.*\\appdata\\roaming\\[a-z0-9]{16}\\fl\\ang\\.*""", 1, 0),
       known_script = CASE(cmd RLIKE """.*[\\ "](nn|start|ss)\.py.*""", 1, 0)
| WHERE random_folder == 1
| STATS starts = COUNT(*), known_script = MAX(known_script), commands = VALUES(process.command_line), parents = VALUES(process.parent.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name, exe
| SORT known_script DESC, first_seen
```

```kql
process.name : ("python.exe" or "pythonw.exe") and process.executable : *AppData* and process.command_line : (*nn.py* or *start.py* or *ang*ss.py*)
```

Sigma: [h1_synkloader_python_process.yml](sigma/h1_synkloader_python_process.yml)

**False positives and tuning.** Some programs ship their own Python in the user profile, and a product folder can have nine letters. The query already skips the `Microsoft` folder of the Store version. Rows with `known_script` 1 come first. KQL and Sigma only look for the known script names.

**Rating.** Confidence high, noise low, cost medium.

### H2: AzCopy upload that picks many office file types

**Hypothesis.** The attackers copy files out with the command seen in [two intrusions][1].

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.command_line`. The command used [`--include-after 2019-01-01T00:00:00Z --recursive --overwrite=false`][1] and 28 file types.

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL cmd = TO_LOWER(process.command_line)
| WHERE cmd LIKE "*azcopy*" OR cmd LIKE "*--include-after*"
| EVAL same_date = CASE(cmd RLIKE """.*--include-after[ =][^0-9]?2019-01-01.*""", 1, 0),
       mail = CASE(cmd LIKE "*.pst*", 1, 0),
       books = CASE(cmd RLIKE """.*\.qb[wbmayx].*""", 1, 0),
       drawings = CASE(cmd LIKE "*.dwg*", 1, 0),
       databases = CASE(cmd RLIKE """.*\.(bak|sql|mdb|accdb).*""", 1, 0)
| EVAL file_kinds = mail + books + drawings + databases
| WHERE same_date == 1 OR file_kinds >= 3
| KEEP @timestamp, host.name, user.name, process.executable, process.command_line, same_date, file_kinds
| SORT @timestamp
```

```kql
process.command_line : (*--include-after*2019-01-01* or *.pst*.qbw*.dwg*)
```

Sigma: [h2_azcopy_office_file_types.yml](sigma/h2_azcopy_office_file_types.yml)

**False positives and tuning.** Migration teams use AzCopy, but rarely with mailboxes, accounting files and drawings in one filter. The command line holds the storage account name and an access token, so [collect it][1] and limit who sees it.

**Rating.** Confidence high, noise low, cost medium.

### H3: SynkLoader installers and files

**Hypothesis.** The batch script or the FactAuth installer landed on the host.

**Data source.** Elastic Defend or Sysmon file and process events. Fields: `file.name`, `file.path`, `process.command_line`. All names come from [the Unit 42 note][1].

```esql
FROM logs-endpoint.events.file-*, logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(file.path), cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    path RLIKE """.*\\(defenderupdate\.bat|wmbupd\.msi)""", "dropper on disk",
    cmd RLIKE """.*(defenderupdate\.bat|wmbupd\.msi).*""", "dropper started",
    path RLIKE """.*\\appdata\\local\\[a-z0-9]{9}\\(.*\\)?(ml\.txt|nn\.py)""", "loader file in a random folder",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), paths = VALUES(file.path), commands = VALUES(process.command_line),
        first_seen = MIN(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
file.name : ("DefenderUpdate.bat" or "wmbupd.msi") or process.command_line : (*DefenderUpdate.bat* or *wmbupd.msi*) or file.path : (*AppData*Local*ML.txt or *AppData*Local*nn.py)
```

Sigma: [h3_synkloader_dropper_files.yml](sigma/h3_synkloader_dropper_files.yml)

**False positives and tuning.** The names are easy to change, so no hit proves little. Microsoft ships no file named `DefenderUpdate.bat`.

**Rating.** Confidence high, noise low, cost medium.

### H4: Python packages of the loader installed on a workstation

**Hypothesis.** The dropper installs [`web3`, `pythonnet`, `pywin32`, `pywinpty` and `websockets`][1] into its own Python.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.command_line`, `process.executable`.

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL cmd = TO_LOWER(process.command_line)
| WHERE cmd RLIKE """.*pip.* install .*"""
| EVAL web3 = CASE(cmd LIKE "*web3*", 1, 0),
       winpty = CASE(cmd LIKE "*pywinpty*", 1, 0),
       dotnet = CASE(cmd LIKE "*pythonnet*", 1, 0),
       win32 = CASE(cmd LIKE "*pywin32*", 1, 0)
| STATS web3 = MAX(web3), winpty = MAX(winpty), dotnet = MAX(dotnet), win32 = MAX(win32), commands = VALUES(process.command_line),
        programs = VALUES(process.executable), first_seen = MIN(@timestamp) BY host.name, user.name
| EVAL packages = web3 + winpty + dotnet + win32
| WHERE web3 == 1 AND packages >= 3
| SORT first_seen
```

```kql
process.command_line : (*pip*install*web3* or *pip*install*pywinpty* or *pip*install*pythonnet*)
```

**False positives and tuning.** Each package is normal for a developer. The mix on an office PC is not. The query adds up separate installs by the same user. The KQL version shows single installs, so use it only on groups without developers.

**Rating.** Confidence medium, noise low, cost medium.

### H5: Python looks up a blockchain test network or an Azure virtual machine

**Hypothesis.** The loader asks the [Sepolia test network][1] for data and connects to a command server on an Azure host name.

**Data source.** DNS events from the endpoint, with the process name. Fields: `process.name`, `dns.question.name`.

```esql
FROM logs-endpoint.events.network-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days AND TO_LOWER(process.name) IN ("python.exe", "pythonw.exe")
| EVAL query = TO_LOWER(dns.question.name)
| EVAL signal = CASE(
    query LIKE "*sepolia*", "blockchain test network",
    query RLIKE """.*\.cloudapp\.azure\.com""", "Azure virtual machine name",
    null)
| WHERE signal IS NOT NULL
| STATS lookups = COUNT(*), signals = VALUES(signal), names = VALUES(query), programs = VALUES(process.executable),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
process.name : ("python.exe" or "pythonw.exe") and dns.question.name : (*sepolia* or *.cloudapp.azure.*)
```

**False positives and tuning.** Blockchain developers and in-house Python tools on Azure match. Exclude their hosts. Both signals on one host, or a program path from H1, make it certain enough to isolate.

**Rating.** Confidence medium, noise medium, cost high.

### H6: Published hosts and hashes

**Hypothesis.** A host contacted a known server or holds a known file, from this campaign or the August one.

**Data source.** Endpoint, DNS, proxy and firewall events. Fields: `dns.question.name`, `url.domain`, `destination.ip`, `process.hash.sha256`, `dll.hash.sha256`, `file.hash.sha256`.

```esql
FROM logs-endpoint.events.*, logs-network_traffic.dns-*, logs-zscaler_zia.web-*, logs-squid.log-*, logs-panw.panos-*
| WHERE @timestamp > NOW() - 180 days
| EVAL domain = REPLACE(TO_LOWER(COALESCE(dns.question.name, url.domain)), """\.([a-z]+)$""", "[.]$1"),
       address = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1"),
       sha256 = COALESCE(process.hash.sha256, dll.hash.sha256, file.hash.sha256)
| WHERE domain IN (
    "gearstechlow.blob.core.windows[.]net", "cloudmint.blob.core.windows[.]net",
    "tracemesh.blob.core.windows[.]net", "devanvil.blob.core.windows[.]net",
    "servpackage[.]com", "updateng.southcentralus.cloudapp.azure[.]com",
    "updapi.centralus.cloudapp.azure[.]com", "msdocker.centralus.cloudapp.azure[.]com",
    "localweb.centralus.cloudapp.azure[.]com", "neversoftmain[.]net",
    "rootfarmapp[.]net", "tripinupdate[.]net",
    "dondermicapp[.]net", "aroclenetapp[.]net")
  OR address == "216.245.184[.]11"
  OR sha256 IN (
    "e448c68fe2f59aa63f398dfb2796e2b6e9b67a80e09e49cfec6e9a065b68244e",
    "0ae6de85506edd19c81335ad628e9254b5b1a059995bb5b0ef1db18f03313703",
    "151d2a7f52f047638ca8ad80c859c6bfe04d7510fb10933817fa0e3ba5d07a11",
    "80f08360ba768b152b71abb1cab557f552a13de18c83fe8e6396a197feec9185",
    "209f69a6ca859f05c954096b30391a43fda33c9ed264dfdccf806697f04b06a8",
    "d150c70d2732df17aa77991b9ebf4c896f044445e900978581d9598dfa5dc98c",
    "61f961cfebdf9967844526649b4b75bba5b1b83210b70aa1bffe3f64e6ac3112",
    "8207d8d949530ea063ffd5d47ee81b74bf718ec0a4755e2349e6af9b91e92dc1",
    "0428fbdefa8dda10ce8fc12b1b516641e83cd5088388168e3f1a0be1432b4077",
    "cb1c657f74b9e57f5e81126179128e8db949d1d4196be9dcb890341e222fd384")
| STATS events = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, source.ip, domain, address, sha256
| SORT first_seen
```

**False positives and tuning.** Cloud names can pass to a new owner after the attackers drop them, so check the date. The query defangs the log values before it compares.

**Rating.** Confidence high, noise low, cost high.

## Triage

1. Ask the user who called or wrote, from which account, and what they ran or installed.
2. Find the nine character folder under `%LOCALAPPDATA%` and collect `nn.py`, `start.py` and [`ML.txt`, which holds the command server name][1].
3. List scheduled tasks with random names. Unit 42 saw [seven characters][1] and Expel [twelve][2].
4. Run H2 for every host the user could reach, then add up the bytes sent to Azure storage.
5. Search chat logs for the same outside account and contact the other people it wrote to.

## Containment

1. Isolate the host, end the remote support session and remove the tool.
2. Reset the user's password and end all sessions. The August version [collects the typed password][2].
3. Block the exact hosts in [iocs.csv](iocs.csv) at DNS and the proxy.
4. Block the outside account and its tenant in your chat settings.
5. If H2 hits, treat the copied folders as stolen and start your data breach process. Report the storage account to Microsoft.

## Hardening

- Allow outside chats and calls only from tenants you work with.
- Give staff one known number to call back, and tell them that the help desk never asks for a tool by surprise.
- Block remote support tools you do not use, and block installers for normal users.
- Allow AzCopy only on servers that need it.
- Limit outbound traffic to Azure storage accounts that belong to you, where your proxy can do that.

## References

1. [Fake IT Support Campaign Delivers SynkLoader Variants and Cloud Exfiltration for 28 File Extensions][1], Unit 42, 2026-12-29
2. [SynkLoader: when you throw in everything but the kitchen sink][2], Expel, 2026-08-20

[1]: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-29-Fake-IT-Support-Campaign-Delivers-SynkLoader-Variants-and-28-Extension-Cloud-Exfiltration.txt
[2]: https://expel.com/blog/synkloader-when-you-throw-in-everything-but-the-kitchen-sink/
