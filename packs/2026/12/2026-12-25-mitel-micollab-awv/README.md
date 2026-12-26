# Mitel MiCollab attacks that turn a phone server into a path to Active Directory

2026-12-25

**Severity: critical.** Eight flaws confirmed as exploited, code execution without a login, and tooling aimed at domain takeover.

## What happened

Mitel says attackers are [actively exploiting eight flaws][1] in MiCollab and in the client service of MiVoice Business Solution Virtual Instance (MiVB SVI). CISA [added all eight][2] to its Known Exploited Vulnerabilities catalog on 18 December 2026. They follow [five earlier flaws][4] in the Audio, Web and Video Conferencing (AWV) component, which Mitel published on 16 November. Lupovis [obtained the toolkit of one crew][3] and saw the same crew try to plant PHP web shells on its sensors on 13 December. The kit exploits the conference upload, reads the credentials stored on the server, then [tries them against domain controllers][3]. It also carries [readers for Veeam backup files][3], which points to data theft.

## Who is at risk

- MiCollab 10.3 (10.3.0.18) and earlier. The fix is [10.3 HF1 (10.3.0.105) or later][1].
- MiVB SVI R2.1.0.9-5 and earlier. The fix is [R2.1.0.9-6 or later][1].
- Servers that expose AWV to the internet on port 443 or port 80. One observed attempt [came over plain HTTP][3].
- One crew's target list was built from MiCollab servers [in Canada and Germany][3]. Other operators are active too, so do not treat other regions as safe.
- Networks where the MiCollab server can reach domain controllers or backup servers, because [that is where the toolkit goes next][3].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1190 | Exploit Public-Facing Application | Crafted upload to the AWV conference scheduler |
| T1505.003 | Server Software Component: Web Shell | PHP files written to the AWV slides folder |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | Second stage scripts run from /tmp |
| T1105 | Ingress Tool Transfer | curl downloads of scripts, chisel and Impacket |
| T1552.001 | Unsecured Credentials: Credentials In Files | Directory root password and configuration database read from disk |
| T1087.002 | Account Discovery: Domain Account | User lists built from MiCollab and LDAP |
| T1018 | Remote System Discovery | Sweep of local subnets for LDAP servers |
| T1110.004 | Brute Force: Credential Stuffing | MiCollab passcodes tried as domain passwords |
| T1558.004 | Steal or Forge Kerberos Tickets: AS-REP Roasting | Tickets requested for every MiCollab user name |
| T1068 | Exploitation for Privilege Escalation | PwnKit (CVE-2021-4034) for root on the server |
| T1210 | Exploitation of Remote Services | Zerologon (CVE-2020-1472) and EternalBlue in the kit |
| T1187 | Forced Authentication | Four coercion tools, including PetitPotam |
| T1572 | Protocol Tunneling | chisel client opens a reverse SOCKS proxy |
| T1686 | Disable or Modify System Firewall | iptables rule that accepts port 445 |
| T1048.003 | Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol | Results posted with curl |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. They come from [Lupovis][3], which keeps four more addresses behind a login. Treat the upload paths as context only: real conferences use them too.

## Hunts

MiCollab is an appliance. If you cannot install an agent, forward its web server logs (`/var/log/httpd/`) and rely on H1, H3, H4 and H5.

### H1: AWV upload followed by a script request in the slides folder

**Hypothesis.** An attacker used the conference upload to write a script into `/awc/slides/` and then called it.

**Data source.** Web access logs from MiCollab or the reverse proxy in front of it. Fields: `url.path`, `http.request.method`, `source.ip`, `user_agent.original`.

```esql
FROM logs-apache.access-*, logs-nginx.access-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(url.path)
| EVAL upload = CASE(http.request.method == "POST" AND path RLIKE """.*/awcuser/cgi-bin/(vcs_conf_schedule|upload_new_docs).*""", 1, 0),
       script = CASE(path RLIKE """.*/awc/slides/.*\.(php[0-9]?|phtml|sh|cgi|pl)""", 1, 0),
       version_check = CASE(path LIKE "*/ucs/micollab/version.json", 1, 0),
       internal = CIDR_MATCH(source.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
| WHERE upload + script + version_check > 0
| STATS uploads = SUM(upload), script_requests = SUM(script), version_checks = SUM(version_check),
        paths = VALUES(path), agents = VALUES(user_agent.original),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip, internal
| WHERE script_requests > 0 OR (uploads > 0 AND version_checks > 0 AND NOT internal)
| SORT script_requests DESC, uploads DESC
```

KQL, for the script request alone:

```kql
url.path : */awc/slides/*.php* or url.path : */awc/slides/*.phtml or url.path : */awc/slides/*.sh
```

Sigma: [h1_awv_slides_script_request.yml](sigma/h1_awv_slides_script_request.yml)

**False positives and tuning.** A script under the slides folder has no normal use, so any row with `script_requests` above zero needs a look. Rows without one mean an outside address checked the version and uploaded a file. Remote staff on the MiCollab client may do both, so compare the address with your VPN and known users.

**Rating.** Confidence high, noise low, cost high.

### H2: Attack tooling started on the MiCollab server

**Hypothesis.** Code execution on the server led to scripts in `/tmp`, a tunnel or Active Directory tools.

**Data source.** Elastic Defend process events from Linux. Fields: `process.command_line`, `process.parent.name`, `host.name`, `user.name`.

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 60 days AND host.os.type == "linux"
| EVAL cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    cmd LIKE "*${pwd:0:1}*", "slash hidden with a PWD substring",
    cmd RLIKE """.*(setsid|nohup).*/tmp/[^ ]+\.sh.*""", "script detached from /tmp",
    cmd RLIKE """.*chisel.* client .*""", "chisel tunnel client",
    cmd RLIKE """.*iptables.*(-a|-i) input.*--dport 445.*accept.*""", "firewall opened for SMB",
    cmd RLIKE """.*(getnpusers|zerologon|petitpotam|dfscoerce|shadowcoerce|printerbug).*""", "Active Directory attack tool",
    cmd RLIKE """.*(cat|cp|tar|grep) .*/etc/masldap.*""", "directory root password read",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line),
        parents = VALUES(process.parent.name), first_seen = MIN(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
host.os.type : "linux" and process.command_line : (*PWD\:0\:1* or *setsid*nohup*/tmp/*.sh* or *chisel*client* or *GetNPUsers* or *zerologon*)
```

Sigma: [h2_micollab_tooling.yml](sigma/h2_micollab_tooling.yml)

**False positives and tuning.** The query covers all Linux hosts on purpose, because the same tools matter anywhere. Exclude administrators who run chisel or detached scripts by `user.name` and `host.name`, not by command text.

**Rating.** Confidence medium, noise medium, cost medium.

### H3: AS-REP roasting of a user list from one address

**Hypothesis.** The attacker requests Kerberos tickets for every MiCollab user name and keeps those that come back without pre-authentication.

**Data source.** Domain controller Security log, event 4768. Fields: `winlog.event_data.PreAuthType`, `winlog.event_data.Status`, `winlog.event_data.TargetUserName`, `source.ip`. Microsoft documents [type 0 as no pre-authentication and status 0x6 as an unknown user][5].

```esql
FROM logs-system.security-*, logs-windows.forwarded-*
| WHERE @timestamp > NOW() - 60 days AND event.code == "4768"
| EVAL roasted = CASE(winlog.event_data.PreAuthType == "0" AND winlog.event_data.Status == "0x0", 1, 0),
       unknown_user = CASE(winlog.event_data.Status == "0x6", 1, 0)
| WHERE roasted + unknown_user > 0
| STATS roasted = SUM(roasted), unknown_users = SUM(unknown_user),
        accounts = COUNT_DISTINCT(winlog.event_data.TargetUserName),
        names = VALUES(winlog.event_data.TargetUserName),
        first_seen = MIN(@timestamp) BY source.ip, hour = BUCKET(@timestamp, 1 hour)
| WHERE accounts >= 5 AND roasted >= 1
| SORT accounts DESC
```

KQL, for every ticket issued without pre-authentication:

```kql
event.code : "4768" and winlog.event_data.PreAuthType : "0" and winlog.event_data.Status : "0x0"
```

Sigma: [h3_asrep_no_preauth.yml](sigma/h3_asrep_no_preauth.yml)

**False positives and tuning.** One old service account that has pre-authentication turned off will not trigger the ES|QL version, because it needs five different accounts in an hour. The KQL and Sigma versions will show it. Fix the account instead of excluding it.

**Rating.** Confidence medium, noise low, cost low.

### H4: One password try per user from one address

**Hypothesis.** The attacker tests each MiCollab passcode once as that user's domain password.

**Data source.** Domain controller Security log, events 4625 and 4771. Fields: `source.ip`, `winlog.event_data.TargetUserName`.

```esql
FROM logs-system.security-*, logs-windows.forwarded-*
| WHERE @timestamp > NOW() - 60 days AND event.code IN ("4625", "4771") AND source.ip IS NOT NULL
| STATS failures = COUNT(*), users = COUNT_DISTINCT(winlog.event_data.TargetUserName),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip, window = BUCKET(@timestamp, 1 hour)
| EVAL tries_per_user = ROUND(TO_DOUBLE(failures) / users, 1)
| WHERE users >= 15 AND tries_per_user <= 2
| SORT users DESC
```

**False positives and tuning.** Shared addresses such as VPN gateways, mail relays and load balancers can pass 15 users in an hour. Exclude them by address after you confirm their role. Raise the user limit in large sites. If the address is the MiCollab server, do not exclude it. This hunt needs counting, so there is no KQL version.

**Rating.** Confidence medium, noise medium, cost low.

### H5: MiCollab server reaching Windows services

**Hypothesis.** A phone server that opens SMB, RPC, Kerberos or RDP sessions, or sweeps for LDAP servers, is being used as a bridge into the domain.

**Data source.** Firewall or endpoint network events. Fields: `source.ip`, `destination.ip`, `destination.port`.

```esql
FROM logs-endpoint.events.network-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*, logs-cisco_asa.log-*
| WHERE @timestamp > NOW() - 60 days
  AND source.ip == TO_IP("192.0.2.10") // replace with the address of your MiCollab server
  AND destination.port IN (88, 135, 139, 389, 445, 636, 3389, 5985)
| EVAL ldap_target = CASE(destination.port IN (389, 636), TO_STRING(destination.ip), null)
| STATS connections = COUNT(*), ports = VALUES(destination.port), targets = COUNT_DISTINCT(destination.ip),
        ldap_targets = COUNT_DISTINCT(ldap_target), target_list = VALUES(destination.ip),
        windows_service = MAX(CASE(destination.port IN (389, 636), 0, 1)),
        first_seen = MIN(@timestamp) BY source.ip
| WHERE windows_service == 1 OR ldap_targets >= 5
```

```kql
source.ip : "192.0.2.10" and destination.port : (88 or 135 or 139 or 445 or 3389 or 5985)
```

**False positives and tuning.** Replace `192.0.2.10` with your server's address first. Directory sync over LDAP to a few domain controllers is normal and is left out unless it reaches five or more targets. If your server uses Kerberos sign-in, remove port 88.

**Rating.** Confidence medium, noise low, cost high.

### H6: Published indicators

**Hypothesis.** A host contacted known infrastructure or holds a file from the toolkit.

**Data source.** Endpoint, web and firewall logs. Fields: `source.ip`, `destination.ip`, `process.hash.sha256`, `file.hash.sha256`.

```esql
FROM logs-endpoint.events.*, logs-apache.access-*, logs-nginx.access-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*, logs-cisco_asa.log-*
| WHERE @timestamp > NOW() - 60 days
| EVAL src = REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1"),
       dst = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1"),
       sha256 = COALESCE(process.hash.sha256, file.hash.sha256)
| WHERE src IN ("204.76.203[.]204", "188.191.144[.]63")
  OR dst IN ("204.76.203[.]204", "188.191.144[.]63")
  OR sha256 IN (
    "7ac74ec1bd7df7d31004ec19460b19dc823d1bac612948baf127ec5833a59ad8",
    "14b14004ff501d6c609dc2a09b63f68bbff92ffbe90d95fdd43ab234717134d9",
    "e413dba565308435727ef00d8009c88650cf56e71e72b5c7ea4f810971fd8503",
    "9c03788e52ce81a69c16ae913148cf26682488361e7273763a159e9f8faa94e3",
    "7f20cb8f5126bd0611469d918039d9067a320de81156ffdf650ac4130546c626",
    "e11b4b6ce75a5b56058a10656333eeac27b610ebb3ffb284e88cf4df05c5bc64",
    "894b03144681007534ce1bcf90da04c01ab00d16ed56efbcc93a1ef49531fd3c",
    "44e83f84a5d5219e2f7c3cf1e4f02489cae81361227f46946abe4b8d8245b879",
    "cca9accd3c1554703ab11eb9c10b146d9d8a84ea165450003200de1ebbc2ac4c")
| STATS events = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, src, dst, sha256
| SORT first_seen
```

**False positives and tuning.** The query defangs the log value before it compares, so you can paste it as it is. Addresses change hands: check the date of any match against `first_seen` in `iocs.csv`. PwnKit and chisel are public tools, so a hash match can also be an approved test.

**Rating.** Confidence medium, noise low, cost high.

## Triage

1. Confirm the server's role and version. If it runs MiCollab 10.3.0.18 or earlier and AWV was reachable from the internet since early November, assume it was targeted.
2. List recent files in `/home/e-smith/awc/slides` and look for `.php`, `.sh`, `.log`, `.out` and `.txt` files. Copy them before you change anything.
3. Check `/tmp` for `r2.sh`, `r2.log`, `rc`, folders that start with `ru_`, and an Impacket folder.
4. Look for a running chisel process and an iptables rule that accepts port 445.
5. Check the web logs for gaps. Lupovis notes that the November actor [removed its own requests from the logs][3].
6. On the domain controllers, search for logons and Kerberos requests from the server's address. Review H3 and H4 for the same time window.
7. Check access to backup servers from the MiCollab address.

## Containment

1. If any step confirms access, isolate the server, keep a disk image and treat every credential stored on it as stolen.
2. Block the domains and addresses in [iocs.csv](iocs.csv) at DNS, the proxy and the firewall.
3. Add the file hashes in [iocs.csv](iocs.csv) to the block list of your endpoint protection.

## Hardening

- Upgrade to [MiCollab 10.3 HF1 or MiVB SVI R2.1.0.9-6][1], then apply Mitel's extra hardening script. Mitel warns that the script affects some features.
- Block AWV from the internet on both 80 and 443. If staff need it, put it behind the VPN.
- Block traffic from the MiCollab server to backup servers. Allow only the directory ports it needs to named domain controllers.
- Reset domain passwords for MiCollab users whose passcode could match, and rotate the directory service account.
- Turn on Kerberos pre-authentication for every account.
- Alert on H1 and on the H3 Sigma rule all the time, not only during this campaign.

## References

1. [Mitel Product Security Advisory MISA-2026-0015][1], Mitel, 2026-12-02, updated 2026-12-17
2. [CISA Adds 10 Known Exploited Vulnerabilities to Catalog][2], CISA, 2026-12-18
3. [MiCollab AWV: from a conference upload to the domain controller][3], Lupovis, 2026-12-14
4. [Mitel Product Security Advisory MISA-2026-0012][4], Mitel, 2026-11-16
5. [4768(S, F): A Kerberos authentication ticket (TGT) was requested][5], Microsoft, undated

[1]: https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015
[2]: https://www.cisa.gov/news-events/alerts/2026/12/18/cisa-adds-10-known-exploited-vulnerabilities-catalog
[3]: https://www.lupovis.io/blog/mitel-micollab-awv-exploitation-active-directory
[4]: https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0012
[5]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768
