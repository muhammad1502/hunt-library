# Backdoor in the Debian anacron package that runs a hidden payload as root

2026-12-25

**Severity: medium.** Root code execution shipped by default in Ubuntu 26.10 Desktop, but it needs local access and a payload only its author has.

## What happened

Google Security found [a backdoor in the anacron package][1] while auditing Debian packages and published it on 24 December 2026. The code arrived in December 2025 as [a feature that checks file hashes][1] and hides another hash inside an error message. If a 4 KB file with that hash is waiting in `/tmp`, anacron [runs its content as root][1]. Google does not know the payload and [presumes it is a stager][1] for more code. Debian has [removed the change][3], and Ubuntu released [a fixed package for 26.10][4] on 25 December. Google's post [reports no exploitation][5].

## Who is at risk

- Systems with anacron [2.3-46 through 2.3-53][1]. The fixed Debian version is [2.3-53.1][4].
- Ubuntu 26.10 Desktop, which [installs 2.3-50ubuntu1 by default][2]. Ubuntu 26.04 and older releases [are not affected][4].
- Debian testing and unstable, and Kali Linux, if they [have not been updated][5] since the fix. Debian 12 and 13 are [not affected][5].
- Raspbian testing [also ships 2.3-53][2].
- Shared desktops, lab machines and jump hosts matter most, because an attacker [needs local access][4] to place the file.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Backdoor added to a Linux distribution package |
| T1027 | Obfuscated Files or Information | Payload hash hidden inside an error message |
| T1480 | Execution Guardrails | Runs only when a file matches one hash |
| T1068 | Exploitation for Privilege Escalation | A local user gets root through anacron |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | Payload runs as a shell command |
| T1564 | Hide Artifacts | The backdoor job is left out of the anacron log |

## IOCs

There are few, and they are in [iocs.csv](iocs.csv) with their source. Google published [the hash of the payload][1], and Shmulik Cohen of Apiiro worked out [the line that anacron adds to the trigger file][2]. No network indicators exist.

## Hunts

### H1: Hosts with an affected anacron package

**Hypothesis.** A desktop, laptop or build host still runs an anacron version that contains the backdoor.

**Data source.** Package inventory from the Elastic System Audit integration. Fields: `package.name`, `package.version`, `host.name`. Google lists [2.3-46 through 2.3-53][1] as affected. Ubuntu fixed 26.10 in [2.3-50ubuntu1.1][4], which differs from the bad version only at the end.

```esql
FROM logs-system_audit.package-*
| WHERE @timestamp > NOW() - 60 days AND package.name == "anacron"
| EVAL affected = CASE(package.version RLIKE """2\.3-(4[6-9]|5[0-3])(ubuntu1)?""", 1, 0)
| EVAL affected_time = CASE(affected == 1, @timestamp, null), other_time = CASE(affected == 0, @timestamp, null)
| STATS versions = VALUES(package.version), last_affected = MAX(affected_time), last_other = MAX(other_time) BY host.name
| WHERE last_affected IS NOT NULL AND (last_other IS NULL OR last_affected > last_other)
| SORT host.name
```

```kql
package.name : "anacron" and package.version : ("2.3-46" or "2.3-47" or "2.3-48" or "2.3-49" or "2.3-50" or "2.3-51" or "2.3-52" or "2.3-53" or "2.3-50ubuntu1")
```

**False positives and tuning.** An affected version means the host is exposed, not that anyone used the backdoor. Rebuilt packages from other Debian-based distributions can carry their own version suffix, so read any version between 2.3-46 and 2.3-53 by hand. If you do not collect packages, run `apt-cache policy anacron` on each host.

**Rating.** Confidence high, noise low, cost low.

### H2: Anacron starts something that is not a scheduled job

**Hypothesis.** The backdoor fired, so anacron started the payload as a shell command instead of its normal run-parts jobs.

**Data source.** Elastic Defend process events from Linux. Fields: `process.parent.name`, `process.command_line`. The backdoor hands the content of the trigger file [to the function that runs jobs][1], and it [hides its job from the log messages of anacron][1], so process events are the place to look.

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 60 days AND host.os.type == "linux" AND process.parent.name == "anacron"
| EVAL cmd = TO_LOWER(process.command_line)
| WHERE process.name != "anacron" AND NOT cmd RLIKE """.*(run-parts|sendmail).*"""
| STATS events = COUNT(*), hosts = COUNT_DISTINCT(host.name), host_list = VALUES(host.name), users = VALUES(user.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY process.command_line
| SORT hosts, first_seen
```

```kql
host.os.type : "linux" and process.parent.name : "anacron" and not process.name : "anacron" and not process.command_line : (*run-parts* or *sendmail*)
```

Sigma: [h2_anacron_unexpected_child.yml](sigma/h2_anacron_unexpected_child.yml)

**False positives and tuning.** Administrators can add their own lines to `/etc/anacrontab`. Those commands repeat on many days and match the file, so exclude the exact text. A command seen on a single host comes first in the results. A payload that mentions run-parts would slip past this hunt, so use H3 as well.

**Rating.** Confidence medium, noise low, cost medium.

### H3: Another program creates anacron temporary files

**Hypothesis.** The attacker places the trigger file in `/tmp` under many possible names and waits for anacron to pick one.

**Data source.** Elastic Defend file events from Linux. Fields: `file.path`, `process.name`, `user.name`. The backdoor looks for [a 4 KB file named `/tmp/anacron-` plus seven characters][1]. The test script from Google creates [30 such files][1], one for each second it wants to cover.

```esql
FROM logs-endpoint.events.file-*
| WHERE @timestamp > NOW() - 60 days AND host.os.type == "linux"
  AND file.path RLIKE """/tmp/anacron-[a-zA-Z0-9]{7}"""
  AND process.name != "anacron"
| STATS files = COUNT_DISTINCT(file.path), events = COUNT(*), actions = VALUES(event.action), samples = VALUES(file.path),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name, process.executable
| SORT files DESC, first_seen
```

```kql
host.os.type : "linux" and file.path : /tmp/anacron-* and not process.name : "anacron"
```

**False positives and tuning.** Only anacron itself should create these names, and it is left out. Cleanup tools that empty `/tmp` can appear with deletions: exclude them by path, for example systemd-tmpfiles. Security teams that run the published test script will match.

**Rating.** Confidence high, noise low, cost medium.

### H4: The payload hash

**Hypothesis.** A copy of the secret payload exists on a host or passed through a mail or file scanner.

**Data source.** Any log with file hashes. Fields: `file.hash.sha256`, `process.hash.sha256`. This is the hash that Google [decoded from the backdoor][1].

```esql
FROM logs-endpoint.events.*, logs-fim.event-*
| WHERE @timestamp > NOW() - 365 days
| EVAL sha256 = COALESCE(file.hash.sha256, process.hash.sha256)
| WHERE sha256 == "d7f2db3b224f3a5fe4365534d3c64bbf893f5329beabd698d3c65fb93964d01d"
| STATS events = COUNT(*), files = VALUES(file.path), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
file.hash.sha256 : "d7f2db3b224f3a5fe4365534d3c64bbf893f5329beabd698d3c65fb93964d01d" or process.hash.sha256 : "d7f2db3b224f3a5fe4365534d3c64bbf893f5329beabd698d3c65fb93964d01d"
```

**False positives and tuning.** No false positives are expected. A hit would be the first public trace of the payload: keep the file. Anacron [adds text to the trigger file after the match][2], so the hash fits only before the backdoor runs. No result proves nothing.

**Rating.** Confidence high, noise low, cost medium.

## Triage

1. Run `apt-cache policy anacron` and read the full installed version. `2.3-50ubuntu1` is bad and `2.3-50ubuntu1.1` is fixed.
2. Before you update or reboot, search for a used trigger file: `grep -laF 'Message-ID:1_LbOyJPOl_kNlU008ZLv4k_Uym-q9aY08ZfuTlk0B0=' /tmp/anacron-*`. The line comes from [tests of the affected programs][2].
3. No match does not clear the host. The attacker [owns the file and can delete it][2].
4. For any command found by H2, compare it with `/etc/anacrontab` and look at what root did in the following minutes.
5. List the local accounts and services that could write to `/tmp` on affected hosts since they were installed.

## Containment

1. Update anacron. If your distribution has no fix yet, remove the package or stop its timer.
2. If H2, H3 or H4 gives a hit you cannot explain, isolate the host, keep the disk and a copy of `/tmp`, and treat it as fully compromised.
3. Rebuild such a host instead of cleaning it, because the payload ran as root and is unknown.

## Hardening

- Install [2.3-53.1 on Debian or 2.3-50ubuntu1.1 on Ubuntu 26.10][4]. Update installation images too, because the original 26.10 images [contain the affected version][5].
- Use long-term support releases for servers and jump hosts.
- Collect installed packages from Linux hosts, so that the next package backdoor is one query away.
- Remove anacron from hosts that are always on, where cron or systemd timers do the same work.

## References

1. [backdoor in upstream anacron since Dec 2025][1], Google Security on oss-security, 2026-12-24
2. [Re: backdoor in upstream anacron since Dec 2025 (trigger file details)][2], Apiiro on oss-security, 2026-12-24
3. [Re: backdoor in upstream anacron since Dec 2025 (Debian fix)][3], Debian Security Team on oss-security, 2026-12-24
4. [CVE-2026-159651][4], Ubuntu, 2026-12-25
5. [CVE-2026-159651: Frequently asked questions about the anacron supply chain backdoor][5], Tenable, 2026-12-25

[1]: https://www.openwall.com/lists/oss-security/2026/12/24/12
[2]: https://www.openwall.com/lists/oss-security/2026/12/24/24
[3]: https://www.openwall.com/lists/oss-security/2026/12/24/20
[4]: https://ubuntu.com/security/CVE-2026-159651
[5]: https://www.tenable.com/blog/cve-2026-159651-frequently-asked-questions-about-the-anacron-supply-chain-backdoor
