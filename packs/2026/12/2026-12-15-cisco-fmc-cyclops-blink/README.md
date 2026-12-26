# Cisco FMC devices hacked to run a Cyclops Blink variant and tunnel tools

2026-12-15

**Severity: critical.** Two exploited flaws give root on firewall managers, and a state backdoor uses them to reach the domain.

## What happened

Sophos says attackers broke into internet-facing Cisco Secure Firewall Management Center (FMC) devices in April and May 2026 and [planted a new Cyclops Blink variant][1], a backdoor it says is likely linked to the Russia-based group IRON VIKING (Sandworm). On one device the attacker read `/etc/passwd` and `/etc/shadow`, ran `uname -a`, added an account named `ciscoSupport`, then [made a downloaded file executable][1]; the file beaconed every hour on ports 43856 and 49172. The same devices also ran [chisel, a gsocket copy named `defunct`, a gost SOCKS5 proxy and a netcat reverse shell][1], some started from cron, and Sophos could not tie all of them to the same actor. From one device the attackers [probed Active Directory and moved into domain systems][1] with admin accounts that were likely stolen. Cisco Talos saw two FMC flaws, [CVE-2026-20079 and CVE-2026-20316][5], exploited by three clusters, one of which deployed Cyclops Blink, and CISA lists both as known exploited ([CVE-2026-20079][6], [CVE-2026-20316][7]).

## Who is at risk

- Cisco Secure FMC Software. CVE-2026-20079 lets an attacker with no login [run scripts as root through the web interface][3]. The first fixed releases are 7.0.10, 7.2.12, 7.4.8, 7.6.6, 7.7.13, 10.0.2 and 10.1.0.
- The same FMC releases have [static credentials for a low-privileged account][4] (CVE-2026-20316). Cisco says it can be chained with other FMC flaws to gain more rights.
- FMC devices whose management interface is reachable from the internet. Cisco says the [attack surface is smaller][3] when it is not.
- Networks where the FMC can reach domain controllers and admin systems. That is [where the attackers went next][1].
- Other x86-64 Linux network appliances, such as SD-WAN controllers and VPN concentrators. Sophos says the implant is [not tied to one vendor][2].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1190 | Exploit Public-Facing Application | CVE-2026-20079 in the FMC web interface |
| T1078.001 | Valid Accounts: Default Accounts | Static low-privileged FMC account (CVE-2026-20316) |
| T1003.008 | OS Credential Dumping: /etc/passwd and /etc/shadow | Shell reads of both files |
| T1082 | System Information Discovery | `uname -a` |
| T1136.001 | Create Account: Local Account | New account `ciscoSupport` |
| T1105 | Ingress Tool Transfer | Implant pulled from the C2 address, chisel pulled with Wget |
| T1222.002 | File and Directory Permissions Modification: Linux and Mac Permissions | Downloaded implant made executable |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | Netcat named pipe reverse shell |
| T1053.003 | Scheduled Task/Job: Cron | Cron entries start gsocket, gost and the reverse shell |
| T1037.004 | Boot or Logon Initialization Scripts: RC Scripts | `timezone_check` start script in `/etc/init.d` and runlevel links |
| T1140 | Deobfuscate/Decode Files or Information | Cron script decodes a Base64 blob before it runs |
| T1572 | Protocol Tunneling | chisel and gsocket tunnels |
| T1090 | Proxy | gost SOCKS5 proxy |
| T1571 | Non-Standard Port | Implant C2 on TCP 43856 and 49172 |
| T1686 | Disable or Modify System Firewall | gost script and implant change local firewall rules |
| T1087.002 | Account Discovery: Domain Account | Active Directory accounts probed from the FMC |
| T1078.002 | Valid Accounts: Domain Accounts | Lateral movement with stolen admin accounts |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. Most come from [Sophos][1]. The install path is from the [earlier Sophos analysis][2] and the license file path is from [Cisco][3]. Sophos and Talos [disagree on who ran which tool][1], so do not read a match on one indicator as proof of the whole campaign.

## Hunts

FMC is an appliance. Most sites cannot install an agent on it. Forward its syslog and run H1, H5 and H6 from firewall data. H2, H3 and H4 need process or file events, from Elastic Defend or auditd, and also cover other Linux appliances.

### H1: FMC log shows a license file run as root

**Hypothesis.** An attacker exploited the FMC and ran a crafted `license.tmp` package through `package_info.pl`. Cisco gives this log line as a [sign of possible exploitation][3]. Talos saw it used to [start a reverse shell][5].

**Data source.** FMC syslog and auth logs sent to Elastic. Field: `message`, `host.name`.

```esql
FROM logs-system.syslog-*, logs-system.auth-*
| WHERE @timestamp > NOW() - 60 days
  AND message LIKE "*package_info.pl*" AND message LIKE "*/var/tmp/license.tmp*"
| STATS events = COUNT(*), lines = VALUES(message), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
message : "package_info.pl /var/tmp/license.tmp"
```

**False positives and tuning.** None known. If the FMC does not forward logs, run Cisco's check from expert mode instead: `zgrep "package_info.*license" /var/log/messages*`. Contact Cisco TAC on any hit, because Cisco says the hot fixes may not address an existing compromise.

**Rating.** Confidence high, noise low, cost low.

### H2: Account recon and a new local account on an appliance

**Hypothesis.** After access, the attacker reads the account files, checks the host and adds a local account, as Sophos saw on [one FMC][1].

**Data source.** Elastic Defend or auditd process events from Linux. Fields: `process.command_line`, `process.name`, `host.name`, `user.name`.

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 60 days AND host.os.type == "linux"
| EVAL cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    cmd LIKE "*ciscosupport*", "account name from the report",
    cmd RLIKE """.*(cat|head|tail|less|more|grep|cp|awk) .*/etc/shadow.*""", "shadow file read",
    cmd RLIKE """.*(cat|head|tail|less|more|grep|cp|awk) .*/etc/passwd.*""", "passwd file read",
    cmd RLIKE """uname +-a.*""", "host details",
    process.name IN ("useradd", "adduser") OR cmd RLIKE """.*(useradd|adduser) .*""", "new account",
    cmd RLIKE """.*chmod .*(\+x|7[0-7][0-7]) +/(var/)?tmp/.*""", "file in tmp made executable",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signal_count = COUNT_DISTINCT(signal), signals = VALUES(signal),
        named_account = MAX(CASE(signal == "account name from the report", 1, 0)),
        commands = VALUES(process.command_line), users = VALUES(user.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, window = BUCKET(@timestamp, 1 day)
| WHERE signal_count >= 3 OR named_account == 1
| SORT signal_count DESC
```

KQL, for the account name and a shadow read:

```kql
host.os.type : "linux" and process.command_line : (*ciscoSupport* or *cat*/etc/shadow*)
```

Sigma: [h2_fmc_account_recon.yml](sigma/h2_fmc_account_recon.yml)

**False positives and tuning.** Admins read `/etc/passwd` and run `uname -a` often, so one or two of these signals mean little. The ES|QL version needs three different signals on one host in a day. On an appliance such as FMC, any new local account is worth a call to the owner. Attackers can pick another account name, so do not rely on `ciscoSupport` alone.

**Rating.** Confidence medium, noise medium, cost medium.

### H3: Tunnels and reverse shells started on a Linux host

**Hypothesis.** The attacker keeps access with chisel, a gsocket copy named `defunct`, a gost SOCKS5 proxy from `start-gost.sh` or a netcat named pipe shell, [often started from cron][1].

**Data source.** Elastic Defend or auditd process events from Linux. Fields: `process.command_line`, `process.executable`, `process.parent.name`.

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 60 days AND host.os.type == "linux"
| EVAL cmd = TO_LOWER(process.command_line), exe = TO_LOWER(process.executable)
| EVAL signal = CASE(
    cmd LIKE "*chisel*" AND (cmd LIKE "* client *" OR cmd LIKE "* server *"), "chisel tunnel",
    cmd RLIKE """.*(wget|curl) .*chisel.*""", "chisel download",
    exe == "/usr/bin/defunct" OR process.name == "defunct", "gsocket copy named defunct",
    cmd LIKE "*start-gost.sh*" OR cmd RLIKE """.*gost .*-l[= ]+socks5.*""", "gost SOCKS5 proxy",
    cmd LIKE "*mkfifo*" AND cmd RLIKE """(.*[ /;|])?(nc|ncat|netcat) .*""", "netcat named pipe shell",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line),
        parents = VALUES(process.parent.name), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
host.os.type : "linux" and (process.executable : "/usr/bin/defunct" or process.command_line : (*chisel*client* or *start-gost.sh* or *mkfifo*nc*))
```

Sigma: [h3_fmc_tunnels.yml](sigma/h3_fmc_tunnels.yml)

**False positives and tuning.** IT teams use chisel and netcat for support. Exclude known admin hosts by `host.name` and `user.name`, not by command text. The KQL pattern `*mkfifo*nc*` can match other words that contain "nc", so check each hit. On an FMC, any of these tools is a finding. Also read the crontab files: `crontab -l` for each user and `/etc/cron*`.

**Rating.** Confidence medium, noise medium, cost medium.

### H4: Cyclops Blink files and firewall rules

**Hypothesis.** The implant copies itself to `/lib/tz/timezone_check`, adds a SysV start script with `S89` links in runlevels 2 to 5, and opens the local firewall for its two C2 ports. All of this is in the [earlier Sophos analysis][2].

**Data source.** Elastic Defend file and process events from Linux. Fields: `file.path`, `file.name`, `process.executable`, `process.command_line`.

```esql
FROM logs-endpoint.events.file-*, logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 60 days AND host.os.type == "linux"
| EVAL path = TO_LOWER(COALESCE(file.path, process.executable)), cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    path == "/lib/tz/timezone_check", "implant in /lib/tz",
    path == "/etc/init.d/timezone_check" OR path RLIKE """/etc/rc[2-5]\.d/s89timezone_check""", "SysV start script",
    process.name == "timezone_check" OR file.name == "timezone_check", "file or process named timezone_check",
    cmd RLIKE """.*iptables.* output .*--dport (43856|49172).*""", "firewall opened for the C2 ports",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), paths = VALUES(path), commands = VALUES(process.command_line),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
host.os.type : "linux" and (file.path : ("/lib/tz/timezone_check" or "/etc/init.d/timezone_check") or process.name : "timezone_check" or process.command_line : (*iptables*43856* or *iptables*49172*))
```

Sigma: [h4_cyclops_blink_timezone_check.yml](sigma/h4_cyclops_blink_timezone_check.yml)

**False positives and tuning.** No Linux tool by this name is known. Sophos says the implant [first tries the iptables library][2] and only falls back to the `iptables` command, so the firewall signal can be missing. Without an agent, check the device by hand: `ls -l /lib/tz /etc/init.d/timezone_check /etc/rc?.d/S89timezone_check` and `iptables -S OUTPUT`.

**Rating.** Confidence high, noise low, cost medium.

### H5: Hourly beacons on the two C2 ports

**Hypothesis.** An infected host connects out once an hour on TCP 43856 or 49172, [as Sophos saw][1]. The implant can [swap its C2 addresses at run time][2], so the port and the rhythm matter more than the address.

**Data source.** Firewall or endpoint network events. Fields: `source.ip`, `destination.ip`, `destination.port`.

```esql
FROM logs-endpoint.events.network-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*, logs-cisco_asa.log-*
| WHERE @timestamp > NOW() - 60 days AND destination.port IN (43856, 49172)
  AND NOT CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
| EVAL hour = DATE_TRUNC(1 hour, @timestamp)
| STATS connections = COUNT(*), hours = COUNT_DISTINCT(hour), ports = VALUES(destination.port),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip, destination.ip
| WHERE hours >= 3
| SORT hours DESC
```

KQL, for every outbound connection on the two ports:

```kql
destination.port : (43856 or 49172) and not destination.ip : ("10.0.0.0/8" or "172.16.0.0/12" or "192.168.0.0/16")
```

**False positives and tuning.** Both ports sit in the range that clients pick at random, so make sure the field is the destination port, not the source port. Peer-to-peer and game traffic can land on them by chance, but not in a steady hourly pattern from a server. Any row where `source.ip` is an FMC or another appliance is a strong lead. There is no Sigma rule because this hunt needs counting.

**Rating.** Confidence medium, noise low, cost high.

### H6: FMC reached from the internet or reaching into the domain

**Hypothesis.** An outside address reaches the FMC management interface, or the FMC opens Windows admin ports inside the network. Sophos advises reviewing logs for [reconnaissance or lateral movement from the device][1].

**Data source.** Firewall or endpoint network events. Fields: `source.ip`, `destination.ip`, `destination.port`.

```esql
FROM logs-panw.panos-*, logs-fortinet_fortigate.log-*, logs-cisco_asa.log-*, logs-endpoint.events.network-*
| WHERE @timestamp > NOW() - 60 days
  AND (destination.ip == TO_IP("192.0.2.20") OR source.ip == TO_IP("192.0.2.20")) // replace with the address of your FMC
| EVAL inbound_public = CASE(destination.ip == TO_IP("192.0.2.20") AND destination.port IN (22, 80, 443)
         AND NOT CIDR_MATCH(source.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"), 1, 0),
       to_windows = CASE(source.ip == TO_IP("192.0.2.20") AND destination.port IN (88, 135, 139, 445, 3389, 5985), 1, 0),
       peer = CASE(destination.ip == TO_IP("192.0.2.20"), TO_STRING(source.ip), TO_STRING(destination.ip))
| WHERE inbound_public + to_windows > 0
| STATS connections = COUNT(*), public_inbound = SUM(inbound_public), windows_service = SUM(to_windows),
        ports = VALUES(destination.port), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY peer
| SORT first_seen
```

KQL, for the FMC reaching Windows admin ports:

```kql
source.ip : "192.0.2.20" and destination.port : (88 or 135 or 139 or 445 or 3389 or 5985)
```

**False positives and tuning.** Replace `192.0.2.20` with your FMC address first, and add the address ranges of your VPN to the internal list. LDAP is left out because directory lookups from the FMC can be normal. Kerberos to domain controllers may be normal if you set up single sign-on; remove port 88 then. Any public address reaching the management interface means it is exposed and should be closed.

**Rating.** Confidence medium, noise medium, cost high.

### H7: Published indicators

**Hypothesis.** A host contacted the reported infrastructure or holds the gsocket binary.

**Data source.** Endpoint and firewall logs. Fields: `source.ip`, `destination.ip`, `process.hash.*`, `file.hash.*`.

```esql
FROM logs-endpoint.events.*, logs-panw.panos-*, logs-fortinet_fortigate.log-*, logs-cisco_asa.log-*
| WHERE @timestamp > NOW() - 60 days
| EVAL src = REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1"),
       dst = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1"),
       sha256 = COALESCE(process.hash.sha256, file.hash.sha256),
       sha1 = COALESCE(process.hash.sha1, file.hash.sha1),
       md5 = COALESCE(process.hash.md5, file.hash.md5)
| WHERE src IN ("89.34.96[.]56", "91.214.78[.]118", "89.44.80[.]7")
  OR dst IN ("89.34.96[.]56", "91.214.78[.]118", "89.44.80[.]7")
  OR sha256 == "d94f75a70b5cabaf786ac57177ed841732e62bdcc9a29e06e5b41d9be567bcfa"
  OR sha1 == "18821dbb53892d6faa14b1f063517a0302057290"
  OR md5 == "d75cb9920d1d3d280518ddccfe4789d2"
| STATS events = COUNT(*), ports = VALUES(destination.port), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
        BY host.name, src, dst, sha256
| SORT first_seen
```

**False positives and tuning.** The query defangs the log value before it compares, so you can paste it as it is. Sophos warns that [addresses can be reallocated][1], so check the date of any match. gsocket is a public tool, so a hash match can also be an approved admin copy.

**Rating.** Confidence medium, noise low, cost high.

## Triage

1. Find every FMC you run and its release. Below the first fixed release, with the management interface open to the internet since March 2026, assume it was targeted.
2. Run Cisco's log check from H1 in expert mode. Contact Cisco TAC on any hit before you change the device.
3. List local accounts and compare with a known good list. Look for `ciscoSupport` and any account you did not create.
4. Check `/lib/tz/`, `/etc/init.d/` and `/etc/rc2.d` to `/etc/rc5.d` for `timezone_check`, and `/usr/bin/defunct`, `defunct.dat` and `/usr/local/bin/start-gost.sh`.
5. Read every crontab for Base64 blobs, gost, netcat and `mkfifo`.
6. Pull firewall logs for the FMC address. Look for hourly connections on 43856 or 49172, traffic to the listed addresses, and sessions to domain controllers or admin hosts.

## Containment

1. If any step confirms access, isolate the FMC, keep a copy of its disk and logs, and treat every credential stored on or typed into it as stolen. Review the admin accounts used from it for lateral movement.
2. Block the domains and addresses in [iocs.csv](iocs.csv) at DNS, the proxy and the firewall.
3. Add the file hashes in [iocs.csv](iocs.csv) to the block list of your endpoint protection.

## Hardening

- Upgrade FMC to [the first fixed release or later][3]. Cisco says the older hot fixes block future exploitation but [may not undo a compromise][3].
- Remove internet access to the FMC management interface. Allow it only from an admin network or VPN.
- Block outbound traffic from the FMC except to the update and licensing services and the devices it manages.
- Block the FMC from Windows admin ports on domain systems.
- Forward FMC syslog to Elastic so H1 runs all the time.
- Alert on the H4 Sigma rule and the H5 query on every Linux appliance, not only FMC. Sophos warns the implant [can run on other appliances][2].

## References

1. [Additional details on Cisco FMC attacks delivering Cyclops Blink][1], Sophos, 2026-12-15
2. [Eye spy: Cyclops Blink returns with extended capabilities][2], Sophos, 2026-09-11
3. [Cisco Secure Firewall Management Center Software Authentication Bypass Vulnerability][3], Cisco, 2026-03-04
4. [Cisco Secure Firewall Management Center Software Static Credential Vulnerability][4], Cisco, 2026-07-29
5. [Active exploitation of Cisco Secure Firewall Management Center vulnerabilities][5], Cisco Talos, 2026-09-09
6. [CISA Adds Four Known Exploited Vulnerabilities to Catalog][6], CISA, 2026-09-09
7. [CISA Adds One Known Exploited Vulnerability to Catalog][7], CISA, 2026-07-29

[1]: https://www.sophos.com/en-us/blog/additional-details-on-cisco-fmc-attacks-delivering-cyclops-blink
[2]: https://www.sophos.com/en-us/blog/-eye-spy-cyclops-blink-returns-with-extended-capabilities
[3]: https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-onprem-fmc-authbypass-5JPp45V2
[4]: https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-fmc-static-cred-BET3Cjh
[5]: https://blog.talosintelligence.com/fmc-ongoing-exploitation/
[6]: https://www.cisa.gov/news-events/alerts/2026/09/09/cisa-adds-four-known-exploited-vulnerabilities-catalog
[7]: https://www.cisa.gov/news-events/alerts/2026/07/29/cisa-adds-one-known-exploited-vulnerability-catalog
