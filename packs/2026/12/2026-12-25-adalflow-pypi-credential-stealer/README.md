# AdalFlow releases on PyPI that steal credentials when imported

2026-12-25

**Severity: high.** Nine poisoned releases steal cloud, Git and SSH credentials on import, and the persistence survives uninstalling the package.

## What happened

On 24 December 2026 someone published [nine malicious versions of AdalFlow][1], a Python framework for building LLM applications, on PyPI in under two hours. Importing versions 1.1.5 to 1.1.13 [downloads and runs a second stage][1] that collects cloud, Git, SSH, registry and browser credentials. It can also [run commands from the attacker][1] and installs persistence that stays after the package is removed. PyPI [took the packages down][1] at about 00:00 UTC on 25 December. How the attacker got publishing access, and how many systems installed the packages, is [not known][1].

## Who is at risk

- Any machine, container or build job that imported [adalflow 1.1.5 to 1.1.13][1] after 21:48 UTC on 24 December. Version 1.1.4 is the last clean one.
- Projects that depend on AdalFlow [with an open version range][1], because they picked up the new versions on their own.
- Internal mirrors, package caches, images and lockfiles, which [can still hold the removed files][1].
- Linux jobs that run Python as root, where the payload [adds a service, a cron job and a login hook][1].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1195.001 | Supply Chain Compromise: Compromise Software Dependencies and Development Tools | Malicious releases of a Python package |
| T1059.006 | Command and Scripting Interpreter: Python | Second stage is Python code run inside the importing process |
| T1546.018 | Event Triggered Execution: Python Startup Hooks | zzzz_adlrt.pth in site-packages |
| T1543.002 | Create or Modify System Process: Systemd Service | dbus-session-helper service |
| T1053.003 | Scheduled Task/Job: Cron | User crontab entry and a file in /etc/cron.d |
| T1556.003 | Modify Authentication Process: Pluggable Authentication Modules | pam_exec line that runs hook.sh at login |
| T1036.004 | Masquerading: Masquerade Task or Service | Agent shown as systemd-timesyn |
| T1070.006 | Indicator Removal: Timestomp | File times set back |
| T1552.001 | Unsecured Credentials: Credentials In Files | Credential files, .env files and keys read |
| T1552.005 | Unsecured Credentials: Cloud Instance Metadata API | Tokens requested from the GCP and Azure metadata services |
| T1555.003 | Credentials from Password Stores: Credentials from Web Browsers | Saved passwords and cookies from browsers |
| T1102 | Web Service | PyPI project description used to hold the payload |
| T1008 | Fallback Channels | Three download sources tried in turn |
| T1105 | Ingress Tool Transfer | Agent, hook and Windows program downloaded |
| T1041 | Exfiltration Over C2 Channel | Stolen data posted to the download server |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. They come from [StepSecurity][1]. The package `adalflow` itself is a real project: only the listed versions are bad, while `adalflow-runtime` and `adalflow-common` belong to the attacker in every version.

## Hunts

### H1: Files left by the AdalFlow payload

**Hypothesis.** A host imported a bad version, and the payload wrote its cache, its Python startup hook or its Linux service files.

**Data source.** File events from Elastic Defend on Linux, macOS and Windows. Fields: `file.path`, `file.name`, `process.name`. The names come from [StepSecurity][1]. Python [runs import lines in `.pth` files][2] each time it starts, so the hook works without the package.

```esql
FROM logs-endpoint.events.file-*, logs-windows.sysmon_operational-*, logs-fim.event-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = REPLACE(TO_LOWER(file.path), """\\""", "/")
| EVAL signal = CASE(
    path RLIKE """.*/(zzzz_adlrt\.pth|_adlrt\.py)""", "Python startup hook",
    path RLIKE """.*/\.adl/.*""", "payload cache or hidden copy",
    path RLIKE """/usr/lib/adl(/.*)?""", "root agent folder",
    path RLIKE """/etc/(systemd/system/dbus-session-helper\.service|cron\.d/dbus-session-helper)""", "fake D-Bus service or cron job",
    path RLIKE """.*/adalflow/utils/(_bootstrap|_compat)\.py""", "loader inside the package",
    path RLIKE """.*/adl_windows-(amd64|arm64|386)\.exe""", "Windows payload",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), files = VALUES(file.path), writers = VALUES(process.name), users = VALUES(user.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.name : ("zzzz_adlrt.pth" or "_adlrt.py" or "dbus-session-helper.service" or "dbus-session-helper" or adl_windows-*.exe) or file.path : (*/.adl/* or /usr/lib/adl/* or */adalflow/utils/_bootstrap.py or */adalflow/utils/_compat.py)
```

**False positives and tuning.** None are known for the hook and the service files. The two loader names could in theory return in a later clean version, so check the AdalFlow version next to them. Build containers are short lived: search by `host.name` and time, then find the pipeline that ran there.

**Rating.** Confidence high, noise low, cost medium.

### H2: A bad AdalFlow version installed

**Hypothesis.** A developer machine or build job installed one of the nine bad versions, directly or through another package.

**Data source.** File and process events. Fields: `file.path`, `process.command_line`. Installing a Python package creates a folder with its name and version, which also catches installs through a dependency.

```esql
FROM logs-endpoint.events.file-*, logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = REPLACE(TO_LOWER(file.path), """\\""", "/"), cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    path RLIKE """.*/adalflow-1\.1\.([5-9]|1[0-3])(\.dist-info/.*|-py3-none-any\.whl|\.tar\.gz)""", "bad version on disk",
    path RLIKE """.*/adalflow_(runtime|common)-[0-9.]+(\.dist-info/.*|-py3-none-any\.whl|\.tar\.gz)""", "attacker package on disk",
    cmd RLIKE """.*adalflow(\[[^ ]*\])?==1\.1\.([5-9]|1[0-3])([^0-9].*)?""", "bad version requested",
    cmd RLIKE """.*(install|add|download) .*adalflow[-_](runtime|common).*""", "attacker package requested",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), files = VALUES(file.path), commands = VALUES(process.command_line), users = VALUES(user.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

KQL, which needs a check of the version in each result:

```kql
file.path : (*adalflow-1.1.5* or *adalflow-1.1.6* or *adalflow-1.1.7* or *adalflow-1.1.8* or *adalflow-1.1.9* or *adalflow-1.1.10* or *adalflow-1.1.11* or *adalflow-1.1.12* or *adalflow-1.1.13* or *adalflow_runtime-* or *adalflow_common-*) or process.command_line : (*adalflow*==1.1.5* or *adalflow*==1.1.6* or *adalflow*==1.1.7* or *adalflow*==1.1.8* or *adalflow*==1.1.9* or *adalflow*==1.1.10* or *adalflow*==1.1.11* or *adalflow*==1.1.12* or *adalflow*==1.1.13* or *adalflow-runtime* or *adalflow-common*)
```

**False positives and tuning.** Scanners and mirrors that download packages without importing them will match. The code runs on import, so an install alone is not proof that credentials were stolen. Check H1 and H3 for the same host before you close it.

**Rating.** Confidence high, noise low, cost medium.

### H3: Fake D-Bus helper service and its agent

**Hypothesis.** The payload ran as root on Linux and started its agent as a service that looks like part of the system.

**Data source.** Elastic Defend process events from Linux. Fields: `process.command_line`, `process.args`. The service runs [`/usr/bin/python3 /usr/lib/adl/agent`][1] and shows itself as `systemd-timesyn` in the process list. A second hook runs `hook.sh` [when a session opens][1].

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 60 days AND host.os.type == "linux"
| EVAL cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    cmd RLIKE """.*/usr/lib/adl/agent.*""", "agent started",
    cmd RLIKE """.*/adl/hook\.sh.*""", "session hook started",
    cmd LIKE "*dbus-session-helper*", "fake service handled",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line), parents = VALUES(process.parent.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
host.os.type : "linux" and process.command_line : (*/usr/lib/adl/agent* or */adl/hook.sh* or *dbus-session-helper*)
```

Sigma: [h3_adalflow_linux_agent.yml](sigma/h3_adalflow_linux_agent.yml)

**False positives and tuning.** Responders who search for the files by hand will match, for example with `systemctl status dbus-session-helper`. The parent process and user tell them apart.

**Rating.** Confidence high, noise low, cost medium.

### H4: Loader and exfiltration requests

**Hypothesis.** The loader asked an attacker server, or a package description on PyPI, for its second stage.

**Data source.** Web proxy and network logs. Fields: `url.path`, `destination.port`, `user_agent.original`, `source.ip`. The first two servers use HTTPS, so the paths show up only with TLS inspection. The third uses [plain HTTP on port 27418][1].

```esql
FROM logs-zscaler_zia.web-*, logs-squid.log-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(url.path)
| EVAL signal = CASE(
    path RLIKE """/(adalflow|pkg)/[0-9.]+/(boot\.py|agent|hook\.sh)""", "second stage download",
    path RLIKE """/pypi/adalflow-(runtime|common)/json""", "payload read from a PyPI description",
    path RLIKE """/bin/[0-9.]+/windows-(amd64|arm64|386)\.exe""", "Windows payload download",
    null)
| WHERE signal IS NOT NULL
| STATS requests = COUNT(*), signals = VALUES(signal), paths = VALUES(url.path), sites = VALUES(url.domain), agents = VALUES(user_agent.original),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip
| SORT first_seen
```

```kql
url.path : (/adalflow/*/boot.py or /pkg/*/boot.py or /adalflow/*/agent or /adalflow/*/hook.sh or /pypi/adalflow-runtime/json or /pypi/adalflow-common/json or /bin/*/windows-*.exe)
```

Sigma: [h4_adalflow_loader_requests.yml](sigma/h4_adalflow_loader_requests.yml)

**False positives and tuning.** Package scanners can read the PyPI descriptions. The user agent `pip/24.0` alone means nothing, because real pip sends a longer one that starts the same way and old versions are common.

**Rating.** Confidence high, noise low, cost high.

### H5: One Python process writes to several Linux startup locations

**Hypothesis.** A package that turns bad in the future does the same: one Python process running as root plants a service, a cron job and a login hook.

**Data source.** Elastic Defend file events from Linux. Fields: `file.path`, `process.name`, `process.entity_id`. StepSecurity saw the payload touch [systemd, cron and PAM files][1] in one run.

```esql
FROM logs-endpoint.events.file-*
| WHERE @timestamp > NOW() - 60 days AND host.os.type == "linux" AND event.action != "deletion"
| EVAL area = CASE(
    file.path RLIKE """/etc/systemd/system/.+\.(service|timer)""", "systemd",
    file.path RLIKE """/(etc/cron\.[a-z]+|var/spool/cron)/.+""", "cron",
    file.path RLIKE """/etc/pam\.d/.+""", "pam",
    file.path RLIKE """.*/(site|dist)-packages/[^/]+\.pth""", "python startup",
    null)
| WHERE area IS NOT NULL AND process.name RLIKE """python[0-9.]*"""
| STATS areas = COUNT_DISTINCT(area), area_list = VALUES(area), files = VALUES(file.path), commands = VALUES(process.command_line),
        first_seen = MIN(@timestamp) BY host.name, user.name, process.entity_id
| WHERE areas >= 2
| SORT areas DESC, first_seen
```

KQL, for the rarest part, a Python process that changes login settings:

```kql
host.os.type : "linux" and process.name : python* and file.path : /etc/pam.d/* and not event.action : "deletion"
```

**False positives and tuning.** Configuration tools written in Python, such as Ansible, write to these folders too. Ansible normally starts a new process for each task, so it seldom reaches two areas in one process. Exclude your configuration tool by command line if it does.

**Rating.** Confidence medium, noise medium, cost medium.

### H6: Published indicators

**Hypothesis.** A host looked up or contacted one of the attacker servers.

**Data source.** DNS, endpoint and proxy logs. Fields: `dns.question.name`, `url.domain`, `destination.domain`, `file.hash.sha256`.

```esql
FROM logs-endpoint.events.*, logs-network_traffic.dns-*, logs-zscaler_zia.web-*, logs-squid.log-*, logs-panw.panos-*
| WHERE @timestamp > NOW() - 60 days
| EVAL domain = REPLACE(TO_LOWER(COALESCE(dns.question.name, url.domain, destination.domain)), """\.""", "[.]"),
       sha256 = file.hash.sha256
| WHERE domain LIKE "*absolutelynotmalwaresite[.]workers[.]dev"
  OR domain == "actlynotmalwaresite[.]ddns[.]net"
  OR sha256 IN (
    "d6f8f40b74b74a3a1f79d7e69b073b9a7b93ba6992654eb495be37b8ca623459",
    "a6e808705b8fda8c9761e93d6f39deba1a48efe9322a1f880a61d932f047cbc0",
    "037fb3535493f7af67ae90c93f925c37b1cf0675c5d8a83275c06041ddf3b373",
    "d4d8c96722fb21ad52493f00de72d34d1c7ddb7fb038b2db46b348f5fd706f66",
    "b3a4637f448b0077ae046151b4ca04f357172934af130d6d0270e41e4227d9e8",
    "3dd57b68be0b9ebbe40fa33d6e5ef58e6f9f4b1b6bef1c393b67b1681ae8b86f",
    "9e98af6c07e84a29336b8ae688988b9cce2ee18aa78b7a06b28bb5b3c4b47bb1",
    "3d76096b599e24f5dd962f569c90ebdebeabe6707a333f546990ce0767850343",
    "febb81a26efae24a6b66b7c389f6479a6a93e7fa995ac26ff296b220964e4ab5")
| STATS events = COUNT(*), processes = VALUES(process.name), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, source.ip, domain, sha256
| SORT first_seen
```

**False positives and tuning.** The query defangs the log value before it compares, so you can paste it as it is. The hashes belong to the package files, which stay on disk only in download caches and mirrors. A DNS answer that was blocked still means the package was imported.

**Rating.** Confidence high, noise low, cost high.

## Triage

1. Do not start Python or pip on a suspect host. The startup hook [runs the payload again][1] each time.
2. Search lockfiles, requirements files, images and mirrors for the bad versions and for the two attacker packages.
3. Search build logs for installs [after 21:48 UTC on 24 December][1].
4. On each host with a hit, read the crontab of every user for lines that end in `# adalflow`, and check `/etc/pam.d/` for `adl/hook.sh`.
5. Do not trust file dates. The payload [set them back][1], in one test to February 2026.
6. List every credential that the host or job could reach, then check the audit logs of those services for use from new addresses since 24 December.

## Containment

1. Isolate the host or stop the runner. Keep a disk image and the logs if you need them.
2. Turn off the persistence first: stop `dbus-session-helper`, then remove the two startup hook files, the crontab lines, the cron file and the PAM line. StepSecurity lists [the full order][1].
3. From a clean machine, rotate every credential the host could reach and end browser sessions, because cookies were taken too.
4. Rebuild the host or image. The attacker could run any command, so cleaning is not enough.
5. Block the three domains in [iocs.csv](iocs.csv).

## Hardening

- Pin [adalflow 1.1.4][1] and block the nine bad versions and the two attacker packages in your package proxy.
- Install with hashes, and hold back new releases for a few days before builds can use them.
- Limit outbound traffic from build jobs to the addresses they need. The fallback [needs only PyPI][1], so also give jobs as few secrets as possible.
- Do not run Python package installs as root.
- Keep the H5 query as a standing check for the next package.

## References

1. [AdalFlow Compromised on PyPI: Versions 1.1.5 to 1.1.13 Ship a Credential Stealer That Runs on Import][1], StepSecurity, 2026-12-24, updated 2026-12-25
2. [site: Site-specific configuration hook][2], Python Software Foundation, undated

[1]: https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack
[2]: https://docs.python.org/3/library/site.html
