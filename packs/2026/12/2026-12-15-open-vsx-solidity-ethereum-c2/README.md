# Fake Solidity extensions on Open VSX that read their payload address from Ethereum

2026-12-15

**Severity: high.** A Trojan loaded in memory on developer machines, with persistence on Windows, macOS and Linux and a payload address that cannot be taken down.

## What happened

Unit 42 found [16 malicious Open VSX extensions][1] that copied the names of popular Solidity extensions and worked as real linters. On install they set up persistence: a Run key on Windows, a LaunchAgent on macOS and a systemd user service on Linux, with a Go binary in `~/.solidity/` on the last two. On Windows a JScript loader [reads its next stage URL from an Ethereum smart contract][1] through legitimate RPC endpoints, so the operators can change the address with a new transaction. That stage hides PowerShell in junk lines, and the PowerShell pulls a JPEG named `MSI_121350.png` that carries a .NET Trojan, `Fiber.Program.dll`, which is [loaded straight into memory][1]. The extensions were gone from Open VSX when the work began in April 2026, after an install count of over 200,000 that [Unit 42 believes was inflated][1].

## Who is at risk

- Developers who installed any of the [16 extension IDs][1] listed in the IOCs, in any editor that installs from Open VSX.
- Ethereum and Solidity developers, the [group the fake linters were built for][1].
- Windows, macOS and Linux machines alike. The persistence [covers all three][1], though only the Windows chain was analysed in depth.
- Teams that trust an extension because it has many installs. Unit 42 [warns that the count was likely faked][1].
- Organisations whose secrets and source code sit on developer machines, which the Trojan [could expose][1].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1195.001 | Supply Chain Compromise: Compromise Software Dependencies and Development Tools | Typosquatted Solidity extensions on Open VSX |
| T1176.002 | Software Extensions: IDE Extensions | A working linter that runs the malicious code when it activates |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Run key starts `cscript.exe` on `solidity-compiler.js` at logon |
| T1543.001 | Create or Modify System Process: Launch Agent | LaunchAgent with `RunAtLoad` for the Go binary on macOS |
| T1543.002 | Create or Modify System Process: Systemd Service | systemd user service for the Go binary on Linux |
| T1059.007 | Command and Scripting Interpreter: JavaScript | JScript loader `compiler.js` and the downloaded `app.js` |
| T1059.001 | Command and Scripting Interpreter: PowerShell | PowerShell hidden in `app.js` |
| T1102.001 | Web Service: Dead Drop Resolver | Payload URL stored in an Ethereum transaction |
| T1027.016 | Obfuscated Files or Information: Junk Code Insertion | 2.4 MB of repeated junk lines around the PowerShell |
| T1027.003 | Obfuscated Files or Information: Steganography | Reversed Base64 DLL after the JPEG data, between `IN-` and `-in1` |
| T1620 | Reflective Code Loading | `Fiber.Program.dll` loaded with `AppDomain.Load()` |
| T1105 | Ingress Tool Transfer | `app.js` over plain HTTP, then the image that carries the DLL |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. They come from [Unit 42][1]. The extension IDs are context only: they match the start of the extension folder name, not a network or file hash value. In one case the Ethereum contract `0xf8a900Db50b3331be6B768bA460BB59f3E40C344` held the payload URL `hxxp://91.108.240[.]156:3000/app.js`. Neither fits an IOC type in the file, so they are listed here only. The loader is renamed per host, so do not expect one hash for `solidity-compiler.js`.

## Hunts

The report gives full detail for Windows only. H1, H3, H5 and H7 also look at macOS and Linux. Editor process names cover VS Code, VSCodium, Cursor and Windsurf. Add any other editor your developers use.

### H1: Code editor starts a shell that sets up persistence

**Hypothesis.** The extension calls `child_process.exec` from the editor, so a shell under the editor writes a Run key, starts a script host, loads a LaunchAgent or enables a systemd user service.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.parent.name`, `process.command_line`, `host.name`, `user.name`.

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL parent = TO_LOWER(process.parent.name), cmd = TO_LOWER(process.command_line)
| WHERE parent RLIKE """(code|code - insiders|cursor|vscodium|codium|windsurf)(\.exe)?|.* helper \(plugin\)"""
| EVAL signal = CASE(
    cmd RLIKE """.*reg(\.exe)? +add .*\\currentversion\\run.*""", "Run key written",
    cmd RLIKE """.*(cscript|wscript)(\.exe)? .*\.js.*""", "script host runs a JScript file",
    cmd RLIKE """.*\\users\\public\\.*""", "file placed in C:\\Users\\Public",
    cmd RLIKE """.*launchctl +(load|bootstrap).*""", "LaunchAgent loaded",
    cmd RLIKE """.*systemctl +--user +(enable|start).*""", "systemd user service enabled",
    cmd RLIKE """.*/\.solidity/.*""", "file placed in ~/.solidity",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line),
        editors = VALUES(process.parent.name), first_seen = MIN(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
process.parent.name : (Code.exe or Cursor.exe or VSCodium.exe or Windsurf.exe or code or cursor or codium or Code*Helper* or Cursor*Helper*) and process.command_line : (*CurrentVersion*Run* or *cscript* or *wscript* or *Users*Public* or *launchctl* or *systemctl*--user* or */.solidity/*)
```

**False positives and tuning.** Editors start shells all day, so the query only keeps commands that touch persistence or the folders in the report. Extension installers and dev container tools can run `launchctl` or `systemctl --user`. Exclude them by the full command, not by the editor name.

**Rating.** Confidence medium, noise medium, cost medium.

### H2: Run key that starts a script host on a JScript file

**Hypothesis.** A Run value starts `cscript.exe` or `wscript.exe` on a `.js` file. The extensions used one to start `C:\Users\Public\solidity\solidity-compiler.js` at every logon.

**Data source.** Elastic Defend or Sysmon registry events. Fields: `registry.path`, `registry.data.strings`, `process.name`.

```esql
FROM logs-endpoint.events.registry-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(registry.path), data = TO_LOWER(registry.data.strings)
| WHERE path RLIKE """.*\\currentversion\\run(once)?\\.*"""
  AND data RLIKE """.*(cscript|wscript)(\.exe)?.*\.jse?.*"""
| EVAL from_public = CASE(data RLIKE """.*\\users\\public\\.*""", 1, 0)
| KEEP @timestamp, host.name, user.name, process.name, registry.path, registry.data.strings, from_public
| SORT from_public DESC, @timestamp
```

```kql
registry.path : *CurrentVersion*Run* and registry.data.strings : (*cscript* or *wscript*) and registry.data.strings : *.js*
```

Sigma: [h2_run_key_jscript.yml](sigma/h2_run_key_jscript.yml)

**False positives and tuning.** JScript in a Run key is rare on modern Windows. Rows with `from_public` set to 1 match the report most closely. The value name was not published, so the query does not filter on it.

**Rating.** Confidence high, noise low, cost medium.

### H3: Loader files written to the folders named in the report

**Hypothesis.** The loader lands in `C:\Users\Public\solidity\` on Windows and the Go binary in `~/.solidity/` on macOS and Linux. An editor that writes a LaunchAgent or a systemd unit is a further sign.

**Data source.** Elastic Defend or Sysmon file events. Fields: `file.path`, `process.name`, `host.name`.

```esql
FROM logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(file.path),
       editor = CASE(TO_LOWER(process.name) RLIKE """(code|code - insiders|cursor|vscodium|codium|windsurf)(\.exe)?|.* helper \(plugin\)""", 1, 0)
| EVAL signal = CASE(
    path RLIKE """.*\\users\\public\\solidity\\.*""", "file in C:\\Users\\Public\\solidity",
    path RLIKE """.*/\.solidity/.*""", "file in ~/.solidity",
    editor == 1 AND path RLIKE """.*/library/launchagents/.*\.plist""", "LaunchAgent written by an editor",
    editor == 1 AND path RLIKE """.*/\.config/systemd/user/.*\.service""", "systemd user unit written by an editor",
    null)
| WHERE signal IS NOT NULL
| STATS files = COUNT_DISTINCT(path), signals = VALUES(signal), paths = VALUES(file.path),
        writers = VALUES(process.name), first_seen = MIN(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.path : (*Users*Public*solidity* or */.solidity/*)
```

**False positives and tuning.** Neither folder has a known normal use. The LaunchAgent and systemd parts only count writes by the editor itself. If the extension writes these files through a shell, H1 is the hunt that sees it.

**Rating.** Confidence high, noise low, cost medium.

### H4: Script host runs JScript from the Public folder or starts PowerShell

**Hypothesis.** At logon the Run key starts a script host on the loader. The next stage hides PowerShell, so a PowerShell child of the script host is likely the step that fetches the image. The report does not name the parent of PowerShell, so treat that part as an inference.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.name`, `process.parent.name`, `process.command_line`, `process.parent.command_line`.

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL name = TO_LOWER(process.name), parent = TO_LOWER(process.parent.name), cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    name IN ("cscript.exe", "wscript.exe") AND cmd RLIKE """.*\\users\\public\\.*\.jse?.*""", "JScript run from C:\\Users\\Public",
    name IN ("cscript.exe", "wscript.exe") AND cmd RLIKE """.*solidity.*\.jse?.*""", "JScript named after Solidity",
    parent IN ("cscript.exe", "wscript.exe") AND name IN ("powershell.exe", "pwsh.exe"), "PowerShell started by a script host",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line),
        parents = VALUES(process.parent.command_line), first_seen = MIN(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
(process.name : (cscript.exe or wscript.exe) and process.command_line : (*Users*Public*.js* or *solidity*.js*)) or (process.parent.name : (cscript.exe or wscript.exe) and process.name : (powershell.exe or pwsh.exe))
```

Sigma: [h4_script_host_public_js.yml](sigma/h4_script_host_public_js.yml)

**False positives and tuning.** Some logon scripts start PowerShell from a script host. List those scripts by `process.parent.command_line` and exclude them. A JScript file run from `C:\Users\Public` has no normal use.

**Rating.** Confidence medium, noise medium, cost medium.

### H5: Ethereum RPC lookups from script hosts, PowerShell or editors

**Hypothesis.** The loader asks a public Ethereum RPC endpoint for the payload URL. A script host or PowerShell has no reason to resolve one.

**Data source.** Elastic Defend network events or Sysmon event 22. Fields: `dns.question.name`, `process.name`, `process.executable`.

```esql
FROM logs-endpoint.events.network-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days AND dns.question.name IS NOT NULL
| EVAL query = TO_LOWER(dns.question.name), name = TO_LOWER(process.name), exe = TO_LOWER(process.executable)
| WHERE query RLIKE """(.+\.)?(infura|alchemy|llamarpc|rpc\.ankr|publicnode|cloudflare-eth|quiknode|blastapi|drpc|1rpc|etherscan)\.[a-z]+"""
| EVAL caller = CASE(
    name IN ("cscript.exe", "wscript.exe", "powershell.exe", "pwsh.exe", "mshta.exe"), "script host or PowerShell",
    exe RLIKE """.*/\.solidity/.*""", "binary in ~/.solidity",
    name RLIKE """(code|code - insiders|cursor|vscodium|codium|windsurf)(\.exe)?|.* helper \(plugin\)""", "code editor",
    null)
| WHERE caller IS NOT NULL
| STATS lookups = COUNT(*), domains = VALUES(query), callers = VALUES(caller), processes = VALUES(process.executable),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
process.name : (cscript.exe or wscript.exe or powershell.exe or pwsh.exe or mshta.exe) and dns.question.name : (*infura* or *alchemy* or *llamarpc* or *rpc.ankr* or *publicnode* or *cloudflare-eth* or *quiknode* or *blastapi* or *drpc* or *1rpc* or *etherscan*)
```

Sigma: [h5_script_host_ethereum_rpc.yml](sigma/h5_script_host_ethereum_rpc.yml)

**False positives and tuning.** The report does not name the RPC providers. The list holds common public Ethereum RPC and explorer services. Add the ones your developers use. Web3 developers reach these services from `node.exe`, browsers and editor extensions every day, so the query leaves browsers and `node.exe` out. Editor rows need a look at which extension made the call. The KQL and Sigma versions cover script hosts and PowerShell only.

**Rating.** Confidence low, noise high, cost high.

### H6: Payload downloads in proxy logs

**Hypothesis.** The decoded URL pointed at `app.js` on port 3000 of a bare address over plain HTTP. The image came from a `.su` domain under the name `MSI_121350.png`.

**Data source.** Web proxy logs. Fields: `url.domain`, `url.port`, `url.path`, `source.ip`.

```esql
FROM logs-zscaler_zia.web-*, logs-squid.log-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(url.path), site = TO_LOWER(url.domain)
| EVAL signal = CASE(
    path RLIKE """.*/msi_[0-9]+\.png""", "image named like the hidden payload",
    url.port == 3000 AND path RLIKE """.*\.js""" AND site RLIKE """[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+""", "script from a bare address on port 3000",
    site RLIKE """.*\.su""" AND path RLIKE """.*\.(png|jpe?g)""", "image from a .su domain",
    null)
| WHERE signal IS NOT NULL
| STATS requests = COUNT(*), signals = VALUES(signal), paths = VALUES(url.path), sites = VALUES(url.domain),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip
| SORT first_seen
```

```kql
url.path : *MSI_*.png or (url.port : 3000 and url.path : *.js)
```

**False positives and tuning.** Local dev servers often run on port 3000. The ES|QL version needs a bare address, which cuts most of them out. The KQL version does not, so expect more rows there. The image name pattern is narrow. Adjust it if new samples use other names.

**Rating.** Confidence medium, noise medium, cost high.

### H7: Published indicators and extension folders

**Hypothesis.** A host contacted listed infrastructure, holds a listed file or has one of the 16 extensions in its extension folder.

**Data source.** Endpoint, DNS and firewall logs. Fields: `destination.ip`, `dns.question.name`, `destination.domain`, `file.path`, `file.hash.sha256`, `process.hash.sha256`, `dll.hash.sha256`.

```esql
FROM logs-endpoint.events.*, logs-network_traffic.dns-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*
| WHERE @timestamp > NOW() - 60 days
| EVAL dst = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1"),
       domain = REPLACE(TO_LOWER(COALESCE(dns.question.name, destination.domain)), """\.([a-z]+)$""", "[.]$1"),
       sha256 = COALESCE(dll.hash.sha256, process.hash.sha256, file.hash.sha256),
       extension = CASE(TO_LOWER(file.path) RLIKE """.*[\\/]extensions[\\/](blanco\.solidity|crypto\.solidity|ethers\.solidity|hard-hat\.hardhat-solidity|hardhat\.solidity|jaunblanco\.solidity-vscode-ext|juan-\.solidity|juanbanco-\.solidity|juanblancows\.solidity|juanblanco--\.solidity|juanblanoc\.solidity|juunfranbianco\.solidity|juannegro\.solidity|sepolia\.solidity|sol\.solidity-vscode-ext|web3\.solidity)-[0-9][^\\/]*([\\/].*)?""", file.path, null)
| WHERE dst IN ("91.108.240[.]156", "107.189.16[.]215", "107.189.27[.]46", "107.189.27[.]233", "178.16.54[.]222", "193.57.9[.]17", "193.57.9[.]155", "216.126.231[.]122", "158.173.51[.]187")
  OR domain == "vault88x.secure-efficient2[.]su"
  OR sha256 IN (
    "c14a969fb2a07d76a88c8a258a989928680c7fed85472726137d9f00fe7a9c5e",
    "60d54e63622e49921750f1720ed2e1ab52fe12e37412b5a4bf8e7d85defdef11",
    "80d2672e2599732d3c0ae2a4cd0d1e3fe4d555a60273ce33feb99db3f34d250f",
    "fae61f31f00988fdc5cc9e7272b51e08af2e245d81003237875415930fd27358",
    "b601776817363b96295119f7221338a122d5247a35a77a64b04f286e1bbcc565",
    "9b73e7cd4e1425e770392549d8df46c706139ef476f4f7b9ac405165dc8d9696")
  OR extension IS NOT NULL
| STATS events = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, dst, domain, sha256, extension
| SORT first_seen
```

**False positives and tuning.** The query defangs the log value before it compares, so paste it as it is. `Fiber.Program.dll` is loaded in memory and never written, so its hash only shows up in memory scans. The real Solidity extension has a similar ID, so the folder match needs the exact ID and a version number. Addresses change hands, and the report gives no dates, so check any match against the time of install.

**Rating.** Confidence high, noise low, cost high.

## Triage

1. List the extensions on the host in every editor's extension folder, such as `~/.vscode/extensions`, `~/.vscode-oss/extensions` and `~/.cursor/extensions`. Compare the IDs with `iocs.csv`.
2. On Windows, check for `C:\Users\Public\solidity\solidity-compiler.js` and Run values that start `cscript.exe` or `wscript.exe`. Copy the file before you remove it.
3. On macOS, look in `~/.solidity/` and in `~/Library/LaunchAgents/` for a plist that points there. On Linux, look in `~/.solidity/` and `~/.config/systemd/user/`.
4. Search proxy and DNS logs from the host for the listed addresses and domain, and for `MSI_121350.png`.

## Containment

1. If any step confirms infection, isolate the host. Treat every credential, token and key on it as stolen, as [Unit 42 advises][1], and rotate them.
2. Remove the extension, the Run value or service, and the loader files. The persistence lives outside the extension folder, so removing the extension alone is not enough.
3. Block the domains and addresses in [iocs.csv](iocs.csv) at DNS, the proxy and the firewall.
4. Add the file hashes in [iocs.csv](iocs.csv) to the block list of your endpoint protection.

## Hardening

- Vet extensions before approval. Install counts and the marketplace name are not proof of safety, as [this campaign shows][1].
- Use an allow list of extension IDs where your editors support one.
- Alert on H2 and H4 all the time. A script host on a `.js` file at logon is rare.
- Keep developer secrets in a vault or a hardware key instead of plain files on the workstation.
- Watch outbound connections from developer machines to bare addresses on unusual ports.

## References

1. [Blockchain-Powered Malware: How 16 Open VSX Extensions Turned Ethereum into C2][1], Palo Alto Networks Unit 42, 2026-12-15

[1]: https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/
