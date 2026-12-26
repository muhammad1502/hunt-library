# PLUME CASTLE: NetScaler bootkit, SharePoint zero-day and a memory-only framework on IIS

2026-12-10

**Severity: critical.** Espionage group with a SharePoint zero-day, a NetScaler bootkit that survives firmware upgrades, and implants that live only in memory.

## What happened

Google Threat Intelligence Group and Mandiant [investigated months-long intrusions][1] between July 2025 and July 2026 by PLUME CASTLE (formerly UNC6851), a suspected PRC-nexus espionage cluster that hit telecommunications, aerospace and other organizations in North America and Europe. On NetScaler gateways the group [replaced the bootloader with FLASHHILL][1], which plants a PHP web shell, a SUID root shell and a trojanized `tar` (SMOKEHILL) at every boot, and SMOKEHILL puts the bootkit back after a firmware upgrade. It also [added hidden policies to `ns.conf`][1] so that requests with a secret header skip login and MFA and reach internal StoreFront servers. On SharePoint it exploited CVE-2026-56164 [as a zero-day in May 2026][1], which Microsoft [fixed in July 2026][2] and CISA [added to its KEV catalog][3] on 14 July 2026. Inside IIS and WinRM processes it ran [COLDSTART, a memory-only .NET framework][1], stole ASP.NET machine keys to forge ViewState payloads, read LSASS memory and moved laterally over WinRM and SMB.

## Who is at risk

- SharePoint Server Subscription Edition before build 16.0.19725.20434, SharePoint Server 2019 before 16.0.10417.20175 and SharePoint Server 2016 before 16.0.5561.1001, on [every web farm node][1]. Microsoft marks CVE-2026-56164 as [exploited][2].
- NetScaler ADC and Gateway appliances at the edge. The way in was a [suspected NetScaler flaw that GTIG does not name][1].
- Citrix StoreFront IIS servers behind a NetScaler, where the group [staged FLOATWIRE to steal ASP.NET keys][1].
- Telecommunications, aerospace and other organizations [in North America and Europe][1].
- Servers that were patched or rebooted after a compromise. GTIG says [patching or rebooting alone will not evict the group][1].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1190 | Exploit Public-Facing Application | CVE-2026-56164 on SharePoint and a suspected NetScaler flaw |
| T1584.008 | Compromise Infrastructure: Network Devices | VoIP, NAS and router devices used to hide the source |
| T1090.003 | Proxy: Multi-hop Proxy | Obfuscation network and chained WinRM hops |
| T1542.003 | Pre-OS Boot: Bootkit | FLASHHILL replaces `/flash/boot/loader` |
| T1554 | Compromise Host Software Binary | SMOKEHILL written over `/usr/bin/tar` in memory |
| T1553.006 | Subvert Trust Controls: Code Signing Policy Modification | `.sigchk.disabled` turns off NetScaler signature checks |
| T1548.001 | Abuse Elevation Control Mechanism: Setuid and Setgid | SUID copy of `/bin/sh` under `/var/python/bin` |
| T1505.003 | Server Software Component: Web Shell | PHP shell, WINDHILL, PEATWIRE, FLOATWIRE and PHASEWIRE |
| T1556.004 | Modify Authentication Process: Network Device Authentication | Header-based policies skip login and MFA |
| T1620 | Reflective Code Loading | COLDSTART loads .NET payloads into `w3wp.exe` and `wsmprovhost.exe` |
| T1685 | Disable or Modify Tools | WINTER patches AMSI and ETW in memory |
| T1003.001 | OS Credential Dumping: LSASS Memory | LSASS read from inside IIS and WinRM processes |
| T1021.006 | Remote Services: Windows Remote Management | Multi-hop WinRM sessions to SCCM, Exchange and domain controllers |
| T1021.002 | Remote Services: SMB/Windows Admin Shares | Files pulled from remote shares |
| T1649 | Steal or Forge Authentication Certificates | ADCS PKINIT certificate abuse |
| T1074.001 | Data Staged: Local Data Staging | Archives named `.log` and `.logs` in `C:\ProgramData` |
| T1070 | Indicator Removal | Lines deleted from IIS logs |
| T1070.006 | Indicator Removal: Timestomp | RUBY, SLUSH and `touch -r` |
| T1041 | Exfiltration Over C2 Channel | Data sent out through the WinRM proxy path |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. They come from [GTIG][1], which keeps the full set in a collection for registered users. The 18 addresses belong to a suspected obfuscation network of compromised devices, so expect them to change hands. Treat the SharePoint pages and `Primitives.dll` as context only: real users and real .NET files use the same names.

## Hunts

A NetScaler cannot run an endpoint agent. Send its syslog (H1) and its web access logs (H3) to Elastic. For H2, feed the results of a scheduled file check or of the NetScaler Console IoC scan. GTIG notes that WINDHILL [stops Apache from logging its own requests][1], so log H3 at a proxy or WAF in front of the gateway too.

### H1: NetScaler policy that routes on a custom header

**Hypothesis.** The attacker added a content switching or authentication policy that sends requests with a secret header around the login page.

**Data source.** NetScaler syslog with command audit records (`CMD_EXECUTED`). Field: `message`. GTIG published the [two header names][1], `Sec-Fetch-VpnAuth` and `Sec-Fetch-Vpnmfa`. Browsers never send these.

```esql
FROM logs-citrix_adc.log-*
| WHERE @timestamp > NOW() - 60 days
| EVAL msg = TO_LOWER(message)
| WHERE msg RLIKE """.*add (cs|authentication) policy .*""" AND msg LIKE "*http.req.header(*"
| EVAL known_header = CASE(msg RLIKE """.*sec-fetch-vpn(auth|mfa).*""", 1, 0)
| KEEP @timestamp, host.name, user.name, known_header, message
| SORT known_header DESC, @timestamp
```

KQL, for the two known header names:

```kql
message : "Sec-Fetch-VpnAuth" or message : "Sec-Fetch-Vpnmfa"
```

**False positives and tuning.** Header-based routing has real uses, so the ES|QL version shows every new policy that reads a header. Rows with `known_header` set to 1 need action now. For the rest, ask who added the policy and why. Also search `/nsconfig/ns.conf` and its backups by hand, because a policy restored from a backup or copied by HA sync leaves no `add` command.

**Rating.** Confidence medium, noise medium, cost low.

### H2: FLASHHILL, SMOKEHILL and WINDHILL files on a NetScaler

**Hypothesis.** FLASHHILL left its files on the persistent `/flash` and `/var` partitions.

**Data source.** File events from a file integrity check or a scripted collection. Fields: `file.path`, `file.name`, `host.name`. The paths are from [GTIG's list of files to inspect][1].

```esql
FROM logs-endpoint.events.file-*, logs-fim.event-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(file.path)
| EVAL signal = CASE(
    path == "/flash/nsconfig/.sigchk.disabled", "signature check turned off",
    path IN ("/var/python/bin/sh", "/var/python/bin/pyrs"), "shell copied under /var/python",
    path IN ("/var/netscaler/logon/logonpoint/logon.htm", "/var/netscaler/gui/vpn/mtmedia.html"), "web shell file name",
    path == "/flash/boot/loader.bak", "bootloader backup made during an upgrade",
    path == "/flash/boot/loader", "bootloader changed",
    path LIKE "*/mod_auth_main.so", "WINDHILL Apache module",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), paths = VALUES(file.path),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.path : ("/flash/nsconfig/.sigchk.disabled" or "/var/python/bin/sh" or "/var/python/bin/pyrs" or "/var/netscaler/logon/LogonPoint/Logon.htm" or "/var/netscaler/gui/vpn/mtmedia.html" or "/flash/boot/loader.bak") or file.name : "mod_auth_main.so"
```

**False positives and tuning.** A firmware upgrade changes `/flash/boot/loader`, so match that signal to your change records. Every other file in the list has no normal use. The newer FLASHHILL build sets file times to match nearby files, so do not trust the file date. Compare the hash of `/flash/boot/loader` with a clean appliance on the same build.

**Rating.** Confidence high, noise low, cost medium.

### H3: Requests for the NetScaler web shell and WINDHILL pages

**Hypothesis.** The attacker called the PHP web shell that FLASHHILL drops, or opened a WINDHILL session through a theme page.

**Data source.** Gateway web access logs, or a proxy or WAF in front of the gateway. Fields: `url.path`, `http.request.method`, `http.response.status_code`, `source.ip`. The shell [answers with HTTP 401][1]. WINDHILL [answers with HTTP 202][1] and waits on a theme path that ends in `tmindex.html`. The URL paths in the query are inferred from the file locations GTIG gives.

```esql
FROM logs-apache.access-*, logs-nginx.access-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(url.path)
| EVAL signal = CASE(
    path LIKE "*/logonpoint/logon.htm", "web shell name, older variant",
    path LIKE "*/vpn/mtmedia.html", "web shell name, newer variant",
    path RLIKE """.*/logon/themes/[^/]+/tmindex\.html""" AND http.request.method == "POST", "POST to a theme page",
    path LIKE "*/logon/themes/*" AND http.response.status_code == 202, "202 reply from a theme path",
    null)
| WHERE signal IS NOT NULL
| STATS requests = COUNT(*), signals = VALUES(signal), paths = VALUES(url.path), methods = VALUES(http.request.method),
        statuses = VALUES(http.response.status_code), agents = VALUES(user_agent.original),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip
| SORT first_seen
```

```kql
url.path : (*/LogonPoint/Logon.htm or */vpn/mtmedia.html) or (url.path : */logon/themes/*/tmindex.html and http.request.method : "POST")
```

Sigma: [h3_netscaler_webshell_windhill_request.yml](sigma/h3_netscaler_webshell_windhill_request.yml)

**False positives and tuning.** Normal gateway pages in these folders use other names, such as `index.html`, so `Logon.htm` and `mtmedia.html` should not appear. A custom theme can use a `tmindex.html` name. Check the theme folder on the appliance before you exclude it.

**Rating.** Confidence high, noise low, cost high.

### H4: POST to the SharePoint pages used for CVE-2026-56164

**Hypothesis.** The attacker sent the CVE-2026-56164 exploit to `AddGallery.aspx`, together with `ToolPane.aspx` in edit mode, to load COLDSTART.

**Data source.** IIS logs from SharePoint, or a WAF in front of it. Fields: `url.path`, `http.request.method`, `user.name`, `source.ip`. GTIG names [both pages][1] and advises watching for unauthenticated POST requests to them.

```esql
FROM logs-iis.access-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 60 days AND http.request.method == "POST"
| EVAL path = TO_LOWER(url.path)
| EVAL page = CASE(path LIKE "*/_layouts/15/addgallery.aspx", "AddGallery.aspx",
                   path LIKE "*/_layouts/15/toolpane.aspx", "ToolPane.aspx", null),
       anonymous = CASE(user.name IS NULL OR user.name == "-", 1, 0)
| WHERE page IS NOT NULL
| STATS requests = COUNT(*), pages = VALUES(page), anonymous = MAX(anonymous), queries = VALUES(url.query),
        statuses = VALUES(http.response.status_code), users = VALUES(user.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip, host.name
| SORT anonymous DESC, first_seen
```

```kql
http.request.method : "POST" and url.path : (*/_layouts/15/AddGallery.aspx or */_layouts/15/addgallery.aspx or */_layouts/15/ToolPane.aspx or */_layouts/15/toolpane.aspx)
```

Sigma: [h4_sharepoint_addgallery_toolpane_post.yml](sigma/h4_sharepoint_addgallery_toolpane_post.yml)

**False positives and tuning.** Site owners post to these pages when they edit galleries and web parts. Start with rows where `anonymous` is 1. GTIG warns that the traffic comes through home routers, so [blocking by country does not help][1].

**Rating.** Confidence low, noise medium, cost high.

### H5: ViewState verification failures on IIS and SharePoint

**Hypothesis.** The attacker sent forged ViewState payloads with stolen machine keys, and some failed the check.

**Data source.** Windows Application log, event 1316 from ASP.NET. Fields: `event.code`, `message`, `event.provider`. GTIG lists [event 1316 with event code 4009][1] as a sign to watch.

```esql
FROM logs-system.application-*, logs-windows.forwarded-*
| WHERE @timestamp > NOW() - 60 days AND event.code == "1316"
| WHERE TO_LOWER(message) LIKE "*4009*"
| STATS failures = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
    BY host.name, event.provider, day = BUCKET(@timestamp, 1 day)
| SORT first_seen
```

```kql
event.code : "1316" and message : "4009"
```

Sigma: [h5_aspnet_viewstate_verification_failed.yml](sigma/h5_aspnet_viewstate_verification_failed.yml)

**False positives and tuning.** Clustered servers with different machine keys and expired pages also fail the check. A sudden burst on one server, or failures after you rotate keys, needs a look. The Sigma rule matches every 1316 event, so filter it on event code 4009 in the message.

**Rating.** Confidence low, noise medium, cost low.

### H6: Rogue ASP.NET assemblies, staged archives and edited IIS logs

**Hypothesis.** The attacker placed a compiled web shell in Temporary ASP.NET Files, staged stolen data as `.log` files in `C:\ProgramData`, or edited IIS logs.

**Data source.** Elastic Defend or Sysmon file events. Fields: `file.path`, `file.name`, `process.name`. GTIG names the [assembly patterns][1] `App_global.asax.*.dll` and `App_Web_signout.aspx.*.dll`, and the [staging and log editing][1].

```esql
FROM logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(file.path), proc = TO_LOWER(process.name)
| EVAL signal = CASE(
    path RLIKE """.*\\temporary asp\.net files\\.*\\app_web_signout\.aspx\.[^\\]+\.dll""", "compiled SignOut.aspx assembly",
    path RLIKE """.*\\temporary asp\.net files\\.*\\(app_global\.asax|app_web_)[^\\]*\.dll""" AND NOT proc IN ("csc.exe", "vbc.exe", "w3wp.exe"), "assembly placed by a process that does not compile pages",
    path RLIKE """.*\\global\.asax""", "Global.asax changed",
    path RLIKE """c:\\programdata\\[^\\]+\.logs?""" AND proc IN ("w3wp.exe", "wsmprovhost.exe"), "web or WinRM host wrote a .log file to ProgramData",
    path RLIKE """.*\\inetpub\\logs\\logfiles\\.*""" AND NOT proc IN ("system", "http.sys"), "IIS log changed by a process",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), paths = VALUES(file.path), writers = VALUES(process.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

KQL, for the assemblies alone:

```kql
file.name : App_Web_signout.aspx.*.dll or (file.name : App_global.asax.*.dll and not process.name : (csc.exe or vbc.exe or w3wp.exe))
```

Sigma: [h6_rogue_aspnet_assembly.yml](sigma/h6_rogue_aspnet_assembly.yml)

**False positives and tuning.** GTIG lists a compiled `SignOut.aspx` assembly as a sign of PEATWIRE, so treat every one as suspect until you prove otherwise. Deployments change `Global.asax`, so check the time against your change window. Log shippers and archive jobs can touch IIS logs. Exclude them by process name after you confirm what they are.

**Rating.** Confidence high, noise low, cost medium.

### H7: IIS or WinRM host process opening SMB, RPC or WinRM

**Hypothesis.** COLDSTART inside `w3wp.exe` or `wsmprovhost.exe` is moving to other servers.

**Data source.** Elastic Defend or Sysmon network events. Fields: `process.name`, `destination.ip`, `destination.port`. GTIG says COLDSTART [hijacked both processes for WinRM and SMB lateral movement][1] and advises blocking IIS workers from ports 445, 5985, 5986 and 135.

```esql
FROM logs-endpoint.events.network-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
  AND TO_LOWER(process.name) IN ("w3wp.exe", "wsmprovhost.exe")
  AND destination.port IN (135, 445, 5985, 5986)
  AND (network.direction IS NULL OR network.direction IN ("egress", "outbound"))
  AND NOT CIDR_MATCH(destination.ip, "127.0.0.0/8", "::1/128")
| STATS connections = COUNT(*), targets = COUNT_DISTINCT(destination.ip), target_list = VALUES(destination.ip),
        ports = VALUES(destination.port), users = VALUES(user.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, process.name
| SORT targets DESC
```

```kql
process.name : (w3wp.exe or wsmprovhost.exe) and destination.port : (135 or 445 or 5985 or 5986)
```

Sigma: [h7_iis_winrm_host_lateral_connection.yml](sigma/h7_iis_winrm_host_lateral_connection.yml)

**False positives and tuning.** Some web apps read files from a share, which gives port 445 from `w3wp.exe`. List those servers and shares, then exclude them by `host.name` and destination. WinRM and RPC from either process have very few normal uses.

**Rating.** Confidence medium, noise low, cost high.

### H8: Published indicators

**Hypothesis.** A gateway, web server or firewall saw traffic from the obfuscation network.

**Data source.** Gateway, web, endpoint and firewall logs. Fields: `source.ip`, `destination.ip`.

```esql
FROM logs-endpoint.events.network-*, logs-iis.access-*, logs-apache.access-*, logs-citrix_adc.log-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*, logs-cisco_asa.log-*
| WHERE @timestamp > NOW() - 60 days
| EVAL src = REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1"),
       dst = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1")
| WHERE src IN ("104.175.8[.]179", "104.190.218[.]248", "104.195.140[.]74", "104.33.27[.]217", "104.34.182[.]166", "108.204.95[.]81",
    "134.215.20[.]85", "136.25.55[.]216", "136.30.3[.]71", "141.134.17[.]224", "142.196.99[.]19", "149.75.160[.]10",
    "162.221.31[.]13", "2.249.119[.]198", "204.57.248[.]246", "24.113.137[.]50", "50.246.30[.]1", "76.132.44[.]17")
  OR dst IN ("104.175.8[.]179", "104.190.218[.]248", "104.195.140[.]74", "104.33.27[.]217", "104.34.182[.]166", "108.204.95[.]81",
    "134.215.20[.]85", "136.25.55[.]216", "136.30.3[.]71", "141.134.17[.]224", "142.196.99[.]19", "149.75.160[.]10",
    "162.221.31[.]13", "2.249.119[.]198", "204.57.248[.]246", "24.113.137[.]50", "50.246.30[.]1", "76.132.44[.]17")
| STATS events = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, src, dst
| SORT first_seen
```

**False positives and tuning.** The query defangs the log value before it compares, so you can paste it as it is. These are likely home and small office devices that the group took over, so a match can also be an innocent user of the same address. GTIG gives no dates for them. Weigh a match by what the address did, not by the match alone.

**Rating.** Confidence low, noise medium, cost high.

## Triage

1. Before you reboot anything or recycle an IIS application pool, take full memory dumps of `w3wp.exe` and `wsmprovhost.exe`. COLDSTART [lives only in memory][1] and is gone after a restart.
2. On each NetScaler, preserve evidence first as Citrix describes in [CTX694799][4]: snapshot, logs, a support bundle and core dumps.
3. Check the NetScaler files from H2 and the policies from H1, including `ns.conf` backups and the HA peer. Run the NetScaler Console IoC scan too, but a clean result [does not prove the appliance is clean][1].
4. On SharePoint and StoreFront servers, list `Temporary ASP.NET Files` for `App_global.asax.*.dll`, `App_Web_signout.aspx.*.dll` and other `App_Web_*.dll` files created outside maintenance windows. Check `Global.asax` in each site root.
5. Look for gaps in IIS logs under `C:\inetpub\logs\LogFiles\`. GTIG found the edits because [the $MFT times changed days after the logs closed][1].
6. Search `C:\ProgramData` for large `.log` and `.logs` files and open them as archives.
7. Review WinRM logons from web servers and service accounts to SCCM, Exchange and domain controllers, and review ADCS for certificates issued to unusual requesters.

## Containment

1. If any step confirms access, treat the ASP.NET machine keys, the NetScaler secrets and every account used on those hosts as stolen.
2. Block the domains and addresses in [iocs.csv](iocs.csv) at DNS, the proxy and the firewall.

## Hardening

- Patch SharePoint for [CVE-2026-56164][2] on every farm node. Patching alone does not remove an implant that is already there.
- Rebuild a compromised NetScaler instead of cleaning it. A firmware upgrade and `clear ns config full` [do not remove FLASHHILL][1]. Follow [CTX694799][4] and restore only configuration backups you have checked.
- Rotate ASP.NET machine keys twice on all nodes after you evict the implant, as [GTIG advises][1].
- Rotate `nsroot`, the KEK, TLS keys and the LDAP and RADIUS service accounts used by the NetScaler.
- Turn on AMSI request body scanning set to Full for SharePoint and IIS, as both [Microsoft][2] and [GTIG][1] advise.
- Block `w3wp.exe` on SharePoint and StoreFront servers from opening ports 445, 5985, 5986 and 135 to internal hosts.
- Turn on IIS Enhanced Logging for the `request-id` and `SPRequestGuid` headers, or log full headers at a proxy. Default IIS logs [miss the headers PEATWIRE and PHASEWIRE use][1].
- Turn off anonymous access to `/_layouts/15/` on internet-facing SharePoint where you can.

## References

1. [From Edge Appliances to Fileless Windows Residency: PLUME CASTLE Deploys FLASHHILL Bootkit and COLDSTART Memory-Only Framework][1], Google Threat Intelligence Group, 2026-12-10
2. [Microsoft SharePoint Server Elevation of Privilege Vulnerability CVE-2026-56164][2], Microsoft, 2026-07-14
3. [CISA Adds Four Known Exploited Vulnerabilities to Catalog][3], CISA, 2026-07-14
4. [Steps to Take if NetScaler ADC is Suspected to be Compromised (CTX694799)][4], Citrix, undated

[1]: https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework/
[2]: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-56164
[3]: https://www.cisa.gov/news-events/alerts/2026/07/14/cisa-adds-four-known-exploited-vulnerabilities-catalog
[4]: https://support.citrix.com/external/article/CTX694799/steps-to-take-if-netscaler-adc-is-suspec.html
