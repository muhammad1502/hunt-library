# Aurora ransomware: VPN access, a reverse tunnel, WinRM and RDP, then encrypted shares

2026-12-14

**Severity: high.** Ransomware delivered through a VPN login with valid accounts, with network shares encrypted from one host.

## What happened

Huntress [investigated a 27 November 2026 Aurora ransomware attack][1] on a legal-sector organization, where encrypted files got the `.aurora` extension. The actor [got in through the VPN][1] from one address after failed logins on several accounts, three days before the Huntress agent was installed. On an endpoint it installed a reverse tunnel named `WpnAgentManager.exe`, [kept alive by a scheduled task][1], then ran commands over WinRM and later used RDP. The ransomware was [run against network shares from one central host][1], and nine endpoints were reported soon after. Huntress also found a renamed copy of the s5cmd transfer tool, but [cannot say what data was taken][1], if any, because there was no endpoint monitoring at the time.

## Who is at risk

- Organizations whose VPN accepts a password alone. Huntress advises [MFA on VPN access][1].
- Networks where one compromised host can reach every file share. The encryptor [worked remotely against the shares][1].
- Windows hosts and their file shares, as in this case. The encryptor's help text [mentions Linux and ESXi modes][1], but Huntress did not run the sample, so those modes are untested.
- Aurora is sold as a service, so [other affiliates may use different steps][1] before the same encryptor. Treat the tunnel, WinRM and RDP hunts as one affiliate's path.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1133 | External Remote Services | Initial access through the VPN |
| T1110.003 | Brute Force: Password Spraying | Failed VPN logins on different accounts from one address |
| T1078 | Valid Accounts | VPN and remote logons with working credentials |
| T1572 | Protocol Tunneling | WpnAgentManager.exe reverse tunnel to an outside address |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Task that keeps the tunnel running |
| T1036.005 | Masquerading: Match Legitimate Resource Name or Location | s5cmd renamed to scvhost.exe |
| T1021.006 | Remote Services: Windows Remote Management | Remote commands over WinRM |
| T1021.001 | Remote Services: Remote Desktop Protocol | Interactive access after WinRM |
| T1486 | Data Encrypted for Impact | Shares encrypted with the .aurora extension |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. They come from [Huntress][1]. The two actor workstation names, `VPS-95986A6F` and `WIN-RDODG09PILB`, are in H4 and H7 only, because the file has no type for host names. Huntress also shows the encryptor's possible recovery-blocking commands and the ransom note text only as images, so they are not listed here.

## Hunts

The actor was inside for three days before any agent was running. If you have no endpoint data for that time, start with H1, H4 and H7 on VPN and domain controller logs.

### H1: VPN login that succeeds after failures on several accounts

**Hypothesis.** One outside address fails to log in to the VPN as several users, then gets in as one of them.

**Data source.** VPN or firewall authentication logs. Fields: `source.ip`, `user.name`, `event.outcome`.

```esql
FROM logs-fortinet_fortigate.log-*, logs-panw.panos-*, logs-cisco_asa.log-*, logs-sonicwall_firewall.log-*
| WHERE @timestamp > NOW() - 60 days AND user.name IS NOT NULL AND event.outcome IN ("failure", "success")
  AND NOT CIDR_MATCH(source.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
| EVAL failed_user = CASE(event.outcome == "failure", TO_LOWER(user.name), null),
       good_user = CASE(event.outcome == "success", TO_LOWER(user.name), null)
| STATS failures = COUNT(failed_user), failed_users = COUNT_DISTINCT(failed_user), successes = COUNT(good_user),
        logged_in_as = VALUES(good_user), tried = VALUES(failed_user),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip, day = BUCKET(@timestamp, 1 day)
| WHERE failed_users >= 3 AND successes >= 1
| SORT failed_users DESC
```

**False positives and tuning.** A shared address, such as a hotel or a mobile carrier, can carry failures from several real users. Check the account that got in and where it went next. Lower the limit to two accounts in small sites. This hunt needs counting, so there is no KQL version.

**Rating.** Confidence medium, noise medium, cost high.

### H2: Tunnel implant and tools in the Public user folder

**Hypothesis.** The actor started its tunnel and tools from `C:\Users\Public`, kept them running with a scheduled task, and connected out.

**Data source.** Elastic Defend or Sysmon process and network events. Fields: `process.name`, `process.executable`, `process.command_line`, `destination.ip`.

```esql
FROM logs-endpoint.events.process-*, logs-endpoint.events.network-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL exe = TO_LOWER(process.executable), name = TO_LOWER(process.name), cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    name == "wpnagentmanager.exe", "WpnAgentManager.exe tunnel implant name",
    name == "scvhost.exe", "scvhost.exe, a renamed tool in this case",
    name == "schtasks.exe" AND cmd LIKE "*/create*" AND cmd RLIKE """.*\\users\\public\\.*""", "scheduled task that runs from C:\\Users\\Public",
    exe RLIKE """c:\\users\\public\\.*""" AND destination.ip IS NOT NULL
      AND NOT CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"), "outbound connection from C:\\Users\\Public",
    exe RLIKE """c:\\users\\public\\(music|videos|pictures|documents|downloads)\\.*\.exe""", "program run from a C:\\Users\\Public media folder",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), programs = VALUES(process.executable), commands = VALUES(process.command_line),
        destinations = VALUES(destination.ip), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
process.name : ("WpnAgentManager.exe" or "scvhost.exe") or process.executable : *Users*Public*Music*.exe
```

Sigma: [h2_public_folder_tunnel_tools.yml](sigma/h2_public_folder_tunnel_tools.yml)

**False positives and tuning.** `WpnAgentManager.exe` is not a Windows file name, and `scvhost.exe` only looks like `svchost.exe`. Some old installers run from `C:\Users\Public`. Exclude them by path and hash after review, not by folder.

**Rating.** Confidence high, noise low, cost high.

### H3: Commands run over WinRM

**Hypothesis.** The actor ran commands on remote hosts over WinRM, so they started under `wsmprovhost.exe`.

**Data source.** Elastic Defend or Sysmon process events on servers and workstations. Fields: `process.parent.name`, `process.name`, `process.command_line`, `user.name`.

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days AND TO_LOWER(process.parent.name) == "wsmprovhost.exe"
| EVAL name = TO_LOWER(process.name)
| WHERE name NOT IN ("conhost.exe", "werfault.exe")
| STATS starts = COUNT(*), programs = VALUES(process.name), commands = VALUES(process.command_line),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
process.parent.name : "wsmprovhost.exe" and not process.name : ("conhost.exe" or "WerFault.exe")
```

Sigma: [h3_winrm_child_process.yml](sigma/h3_winrm_child_process.yml)

**False positives and tuning.** PowerShell remoting is normal for many admins and tools. Exclude known admin accounts and management servers by `user.name` and host. Look harder at accounts that also logged in over the VPN from a new address.

**Rating.** Confidence low, noise high, cost medium.

### H4: Remote logons from a default Windows or VPS workstation name

**Hypothesis.** The actor's own machines kept names like `WIN-` plus random characters or `VPS-` plus a hex string, and those names show up in remote logons.

**Data source.** Security log, events 4624 and 4625. Logon type 3 is network and type 10 is RDP, and the workstation name is the [machine the logon came from][2]. The Elastic System integration stores it in `source.domain`. Fields: `source.domain`, `winlog.event_data.LogonType`, `winlog.event_data.TargetUserName`.

```esql
FROM logs-system.security-*, logs-windows.forwarded-*
| WHERE @timestamp > NOW() - 60 days AND event.code IN ("4624", "4625")
  AND winlog.event_data.LogonType IN ("3", "10")
| EVAL workstation = TO_UPPER(source.domain)
| WHERE workstation RLIKE """WIN-[A-Z0-9]{11}""" OR workstation RLIKE """VPS-[A-Z0-9]{6,}"""
| EVAL rdp = CASE(winlog.event_data.LogonType == "10", 1, 0), failed = CASE(event.code == "4625", 1, 0)
| STATS logons = COUNT(*), rdp_logons = SUM(rdp), failures = SUM(failed), users = VALUES(winlog.event_data.TargetUserName),
        targets = VALUES(host.name), addresses = VALUES(source.ip),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY workstation
| SORT first_seen
```

```kql
event.code : ("4624" or "4625") and winlog.event_data.LogonType : ("3" or "10") and source.domain : (WIN-* or VPS-*)
```

Sigma: [h4_default_workstation_name_logon.yml](sigma/h4_default_workstation_name_logon.yml)

**False positives and tuning.** New servers keep a `WIN-` name until someone renames them. List your own hosts with such names and exclude them by name. Kerberos network logons often have no workstation name, so RDP logons are the stronger signal.

**Rating.** Confidence medium, noise medium, cost low.

### H5: Ransom notes and renamed files written over SMB

**Hypothesis.** The encryptor ran on one host and worked across the network, so the file server shows the notes and renamed files written by `System`, the process that serves SMB.

**Data source.** Elastic Defend file events on file servers, or Sysmon event 11. Fields: `file.path`, `file.directory`, `event.action`, `process.name`.

```esql
FROM logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(file.path), writer = TO_LOWER(process.name)
| EVAL note = CASE(path LIKE "*!!!readme!!!do_not_delete.txt", 1, 0),
       encrypted = CASE(path LIKE "*.aurora", 1, 0),
       smb_rename = CASE(writer == "system" AND event.action == "rename", 1, 0)
| WHERE note + encrypted + smb_rename > 0
| STATS notes = SUM(note), encrypted = SUM(encrypted), smb_renames = SUM(smb_rename), folders = COUNT_DISTINCT(file.directory),
        writers = VALUES(process.name), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
    BY host.name, window = BUCKET(@timestamp, 10 minutes)
| WHERE notes >= 1 OR encrypted >= 20 OR smb_renames >= 500
| SORT first_seen
```

```kql
file.name : "!!!README!!!DO_NOT_DELETE.txt" or file.extension : "aurora"
```

Sigma: [h5_aurora_note_and_extension.yml](sigma/h5_aurora_note_and_extension.yml)

**False positives and tuning.** The note name and the extension have no normal use. The `smb_renames` count catches remote encryption with another extension. Raise it on busy file servers or during migrations. To find the host that ran the encryptor, match the time window with Security event 5140 or 5145 on the file server and read the source address.

**Rating.** Confidence high, noise low, cost medium.

### H6: Encryptor switches and a renamed s5cmd

**Hypothesis.** The encryptor ran with switches from its help text, such as `-nohyperv`, and s5cmd ran under another name to copy files to S3 storage.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.command_line`, `process.name`, `process.pe.original_file_name`.

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL cmd = TO_LOWER(process.command_line), name = TO_LOWER(process.name), original = TO_LOWER(process.pe.original_file_name)
| EVAL signal = CASE(
    cmd LIKE "*-nohyperv*", "encryptor switch -nohyperv",
    original LIKE "encrypter*" OR name LIKE "encrypter*", "file named encrypter",
    cmd RLIKE """.*s3://.*""" AND cmd RLIKE """.* (cp|sync|mv) .*""" AND name NOT IN ("s5cmd.exe", "aws.exe", "rclone.exe"), "S3 copy by a renamed program",
    cmd LIKE "*--endpoint-url*" AND name NOT IN ("s5cmd.exe", "aws.exe"), "custom S3 endpoint by a renamed program",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), programs = VALUES(process.executable), commands = VALUES(process.command_line),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
process.command_line : *-nohyperv* or process.pe.original_file_name : encrypter* or (process.command_line : *--endpoint-url* and not process.name : ("s5cmd.exe" or "aws.exe"))
```

Sigma: [h6_encryptor_switch.yml](sigma/h6_encryptor_switch.yml)

**False positives and tuning.** Backup and sync jobs copy to S3 too. They usually run under their real names, so a copy to `s3://` by a program with a system-like name needs a look. Huntress did not see the encryptor run, so its real command line is not known. Treat a miss here as no proof.

**Rating.** Confidence medium, noise low, cost medium.

### H7: Published indicators

**Hypothesis.** A host or log contains an address, workstation name, file or folder from this intrusion.

**Data source.** Endpoint, Windows Security, VPN and firewall logs. Fields: `source.ip`, `destination.ip`, `source.domain`, `file.name`, `process.name`, `process.executable`.

```esql
FROM logs-endpoint.events.*, logs-windows.sysmon_operational-*, logs-system.security-*, logs-windows.forwarded-*, logs-fortinet_fortigate.log-*, logs-panw.panos-*, logs-cisco_asa.log-*, logs-sonicwall_firewall.log-*
| WHERE @timestamp > NOW() - 60 days
| EVAL src = REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1"),
       dst = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1"),
       workstation = TO_UPPER(source.domain), file = TO_LOWER(file.name), name = TO_LOWER(process.name),
       folder = TO_LOWER(COALESCE(process.executable, file.path))
| WHERE src IN ("144.172.86[.]184", "136.0.213[.]165")
  OR dst IN ("144.172.86[.]184", "136.0.213[.]165")
  OR workstation IN ("VPS-95986A6F", "WIN-RDODG09PILB")
  OR file == "!!!readme!!!do_not_delete.txt"
  OR name IN ("wpnagentmanager.exe", "scvhost.exe")
  OR folder RLIKE """c:\\users\\public\\music\\.*\.(exe|dll|ps1|bat|cmd)"""
| STATS events = COUNT(*), programs = VALUES(process.executable), files = VALUES(file.path),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, src, dst, workstation
| SORT first_seen
```

**False positives and tuning.** The query defangs the log value before it compares, so you can paste it as it is. Addresses change hands, so check the date of any match. `C:\Users\Public\Music` only counts when it holds programs or scripts.

**Rating.** Confidence medium, noise low, cost high.

## Triage

1. Pull VPN logs for the last 60 days and look for the H1 pattern and for logins from new countries or hosting providers.
2. For any account that matched, list its remote logons in the Security logs and check the workstation names (H4).
3. On hosts it reached, check `C:\Users\Public` and its subfolders for programs, and list scheduled tasks that run from there.
4. Look for outbound connections from those programs and block the address while you investigate.
5. On file servers, check for `!!!README!!!DO_NOT_DELETE.txt` and `.aurora` files. Use share access logs to find the host that wrote them.
6. Look for `scvhost.exe` and other S3 transfer tools, and check firewall logs for large uploads from that host. Huntress could not tell if data left, so do not assume it did not.
7. Check Hyper-V hosts. Huntress names `vmwp.exe` as a [possible detection point][1], but did not see how the encryptor uses it.

## Containment

1. If the hunts confirm access, reset the VPN and domain passwords of every account used, isolate the central host and keep a disk image.
2. Block the domains and addresses in [iocs.csv](iocs.csv) at DNS, the proxy and the firewall.

## Hardening

- Require MFA for every VPN login and block repeated failures from one address.
- Allow WinRM and RDP only from admin hosts and jump servers.
- Limit write access to file shares to the people who need it.
- Collect endpoint, VPN and Windows logs in one place before an incident, so the first days are not lost.
- Keep tested backups that a domain account cannot reach.
- Alert on the H5 Sigma rule all the time.

## References

1. [Aurora Ransomware: From VPN Access to Encryption][1], Huntress, 2026-12-14
2. [4624(S): An account was successfully logged on][2], Microsoft, undated

[1]: https://www.huntress.com/blog/aurora-ransomware
[2]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624
