# New Rekoobe variant hides on Linux servers behind the name of a system daemon

2026-12-18

**Severity: high.** Gives full remote control of a Linux server and hides well, but it needs another way in and no wide campaign is reported.

## What happened

During an incident response case, Kaspersky found [a new variant of Rekoobe][1], a Linux backdoor built on the open-source Tiny SHell. It [shows itself as `iscsistatd`][1] in the process list, with no options and no hint of its real location. The analysed sample [waits for its operator on TCP port 35895][1], while other samples connect out to a server. It [never sends data first][1], so a port scan gets no answer that gives it away. Kaspersky [did not find any built-in persistence][1], so something else must start it. APT31 is [known to use Rekoobe][1], but the code is based on open source and Kaspersky does not name who was behind this case.

## Who is at risk

- Linux servers that an attacker has already reached another way. The backdoor [does not exploit anything itself][1].
- Servers with ports open to the internet, because the analysed sample [listens on all interfaces][1].
- SELinux hosts too. The backdoor [tries to move itself into an unconfined domain][1].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | `bash --noprofile --norc` or `/bin/sh -c` for the operator |
| T1036.011 | Masquerading: Overwrite Process Arguments | Runs itself again under the name of a daemon |
| T1027.013 | Obfuscated Files or Information: Encrypted/Encoded File | Configuration encoded with XOR |
| T1140 | Deobfuscate/Decode Files or Information | Configuration decoded at startup |
| T1685 | Disable or Modify Tools | Core dumps turned off and SELinux context changed |
| T1690 | Prevent Command History Logging | `HISTFILE=/dev/null` in the shell it opens |
| T1564 | Hide Artifacts | Hidden tmpfs under `/usr/share` in its own mount namespace |
| T1205 | Traffic Signaling | One sample redirects traffic from chosen source ports to its listener |
| T1571 | Non-Standard Port | Listeners on ports 35895, 8958 and 49413 |
| T1573.001 | Encrypted Channel: Symmetric Cryptography | AES with a shared secret |
| T1082 | System Information Discovery | Sends kernel version, interfaces, routes and process IDs |
| T1040 | Network Sniffing | Raw socket to capture packets |
| T1090 | Proxy | Relays traffic to other hosts |
| T1105 | Ingress Tool Transfer | Receives files from the operator |
| T1070.006 | Indicator Removal: Timestomp | Sets the timestamps of received files |
| T1041 | Exfiltration Over C2 Channel | Sends files to the operator |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. They come from [Kaspersky][1]. Every sample has [its own configuration][1], so names, ports and addresses change from case to case. Kaspersky also published a YARA rule that scans files and process memory, which is the most reliable check.

## Hunts

### H1: Program that calls itself a daemon it is not

**Hypothesis.** The backdoor runs under a daemon name, but the executable behind it is another file.

**Data source.** Process events from Elastic Defend. Fields: `process.command_line`, `process.executable`. The backdoor [starts itself again with only the fake name][1] as its command line, while the path still points to the real file. The names come from [the decoded configurations and file names][1].

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 60 days AND host.os.type == "linux" AND NOT process.command_line LIKE "* *"
| EVAL exe = process.executable, alias = REPLACE(process.command_line, """^.*/""", "")
| EVAL signal = CASE(
    alias IN ("iscsistatd", "rpcbin", "dmisp", "picl", "nsc", "saslpasswd32"), "name used by a known sample",
    alias IN ("rpcbind", "nscd", "auditd") AND NOT exe RLIKE """/(usr/)?s?bin/(rpcbind|nscd|auditd)""", "daemon name on a different program",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line), parents = VALUES(process.parent.name),
        sha1 = VALUES(process.hash.sha1), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name, exe
| SORT first_seen
```

```kql
host.os.type : linux and (process.command_line : (iscsistatd or rpcbin or dmisp or picl or nsc or saslpasswd32) or (process.command_line : (rpcbind or nscd or auditd or */rpcbind or */nscd or */auditd) and not process.executable : (*bin/rpcbind or *bin/nscd or *bin/auditd)))
```

Sigma: [h1_rekoobe_fake_daemon_name.yml](sigma/h1_rekoobe_fake_daemon_name.yml)

**False positives and tuning.** The NATS command line tool is also called `nsc`, but it normally runs with arguments and the hunt skips those. A daemon in an unusual folder, for example in a container image, can match too. The next sample can use any name, so add the daemons you run to the second list.

**Rating.** Confidence high, noise low, cost medium.

### H2: Backdoor options or its firewall redirect on a command line

**Hypothesis.** The attacker starts the tool with visible options, or the tool runs its startup command that redirects traffic to the hidden listener.

**Data source.** Process events. Fields: `process.command_line`, `process.parent.executable`. Kaspersky lists [the `-l` and `-c` formats and a sample that adds iptables rules][1] for source ports 1007 to 1010.

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 60 days
| EVAL cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    cmd RLIKE """.* -[lc] *(tcp|udp|sctp):[^: ]+:[0-9]+:[^ ]{8,}.*""", "Rekoobe listen or connect option",
    cmd RLIKE """.*iptables.*--sport +[0-9]+:[0-9]+ .*-j +redirect +--to-ports? +[0-9]+.*""", "redirect chosen by source port",
    cmd RLIKE """.*iptables.*--sport +1007:1010.*""", "source ports used by a known sample",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line), parents = VALUES(process.parent.executable),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
process.command_line : (*-l*tcp\:*\:*\:* or *-c*tcp\:*\:*\:* or *iptables*--sport*-j*REDIRECT*--to-port* or *iptables*--sport*1007\:1010*)
```

Sigma: [h2_rekoobe_source_port_redirect.yml](sigma/h2_rekoobe_source_port_redirect.yml)

**False positives and tuning.** A redirect chosen by source port is rare in normal setups. The options are usually stored inside the file and stay hidden, so an empty result proves little.

**Rating.** Confidence high, noise low, cost medium.

### H3: Interactive bash without profile, started by an unusual parent

**Hypothesis.** The operator opens a shell, and the backdoor starts bash without its profile files.

**Data source.** Process events. Fields: `process.command_line`, `process.parent.executable`. The backdoor uses [`--noprofile` and `--norc` for an interactive shell][1].

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 60 days AND process.name == "bash"
| WHERE process.command_line RLIKE """[^ ]*bash( +-i)? +--(noprofile +--norc|norc +--noprofile)( +-i)? *"""
| EVAL parent = COALESCE(process.parent.name, "")
| WHERE NOT parent IN ("bash", "sh", "dash", "zsh", "fish", "sudo", "su", "tmux", "screen", "sshd", "login")
| STATS shells = COUNT(*), users = VALUES(user.name), parent_commands = VALUES(process.parent.command_line),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, process.parent.executable
| SORT first_seen
```

```kql
process.name : bash and process.args : "--noprofile" and process.args : "--norc" and process.args_count <= 4 and not process.parent.name : (bash or sh or dash or zsh or fish or sudo or su or tmux or screen or sshd or login)
```

Sigma: [h3_bash_noprofile_unusual_parent.yml](sigma/h3_bash_noprofile_unusual_parent.yml)

**False positives and tuning.** Editors, terminals and test tools open clean shells as well. Exclude their path once you know them. Build runners add more options, such as `-e`, and are not matched. A parent in `/tmp`, `/var/tmp` or `/usr/share` needs a closer look.

**Rating.** Confidence medium, noise medium, cost medium.

### H4: Inbound connection that fits a published listener

**Hypothesis.** The operator connects from the internet to a listener, either on a published port or from the source ports that open the redirect.

**Data source.** Firewall and endpoint network events. Fields: `source.port`, `destination.port`, `network.bytes`. The ports come from [the decoded configurations][1].

```esql
FROM logs-endpoint.events.network-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*, logs-cisco_asa.log-*
| WHERE @timestamp > NOW() - 30 days AND destination.ip IS NOT NULL AND source.ip IS NOT NULL
| WHERE NOT CIDR_MATCH(source.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fe80::/10", "fc00::/7")
| WHERE network.transport IS NULL OR network.transport == "tcp"
| EVAL signal = CASE(
    source.port >= 1007 AND source.port <= 1010, "source port redirected to a hidden listener",
    destination.port IN (35895, 8958, 49413), "port of a published listener",
    null)
| WHERE signal IS NOT NULL
| STATS connections = COUNT(*), ports = VALUES(destination.port), actions = VALUES(event.action), processes = VALUES(process.executable), bytes = SUM(network.bytes),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY signal, destination.ip, source.ip
| SORT signal DESC, first_seen
```

```kql
((source.port >= 1007 and source.port <= 1010) or destination.port : (35895 or 8958 or 49413)) and not network.transport : udp and not source.ip : ("10.0.0.0/8" or "172.16.0.0/12" or "192.168.0.0/16" or "127.0.0.0/8" or "169.254.0.0/16" or "::1" or "fe80::/10" or "fc00::/7")
```

**False positives and tuning.** Internet scanners hit every port and some use low source ports. Look for allowed connections that carry data in both directions, and for the same source more than once. Remove blocked events if your firewall logs them.

**Rating.** Confidence low, noise medium, cost high.

### H5: Published hashes and connect-back addresses

**Hypothesis.** A host holds a known sample or connects to an address from one of the configurations.

**Data source.** Endpoint, file integrity and firewall logs. Fields: `destination.ip`, `process.hash.sha1`, `file.hash.sha1`. All values come from [Kaspersky][1].

```esql
FROM logs-endpoint.events.*, logs-fim.event-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*, logs-cisco_asa.log-*
| WHERE @timestamp > NOW() - 90 days
| EVAL dst = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1"),
       sha1 = COALESCE(process.hash.sha1, file.hash.sha1)
| WHERE dst IN ("194.233.171[.]63", "172.105.131[.]142", "95.179.148[.]90")
  OR sha1 IN (
    "b1862e1f31e79fa2388da314f50146761e3a7b64",
    "95cac022787ff610c593d4cf5f903e49f3e4d1da",
    "284e8a0b6b8d5bd7fd657fbe011137914ec1fb61",
    "517a4f1c197b1c757df23a57b85562dd07e13d4e",
    "3f6f9c376c6049131374aaaf2518c91db28501a8",
    "a7a1b6191ca1c39111bc6381e2c9003d38918bcf",
    "86ac9177d8cd0bd02b4a3b010a528c8f4db9d586",
    "254fb4f4ebb48d779dad37c672e26a6b9a67bbf8",
    "ebb9f634ae7fec9b4627b7d33479ea802454e661",
    "2c659f552f54428dc6bc8c7212741e897344b7a0",
    "6f01cd49c559ff36f86ddb79d1833f591f81c9ea")
| STATS events = COUNT(*), programs = VALUES(process.executable), files = VALUES(file.path), ports = VALUES(destination.port),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, source.ip, dst, sha1
| SORT first_seen
```

**False positives and tuning.** The report does not say when each address was in use, and an address can change owner. Treat an address hit as a lead and check the process behind it. A hash hit is strong evidence.

**Rating.** Confidence medium, noise low, cost high.

## Triage

1. For a hit in H1, read the target of `/proc/<PID>/exe` and compare it with the name in the process list.
2. Copy `/proc/<PID>/exe` before you stop the process, as [Kaspersky advises][1]. The copy holds the configuration with the secret, port or address.
3. Run the [Kaspersky YARA rule][1] over all running processes and over the disk.
4. List listening sockets with their process and compare them with what the server should offer.
5. Find what starts it. Check [cron, systemd units and rc scripts][1], and the login history of the account that ran it.

## Containment

1. Isolate the server from the network. The operator can use it to [relay traffic to other hosts][1], so check its internal connections too.
2. Save memory and the executable, then stop every process that the YARA rule finds.
3. Remove iptables rules you did not set, after you have recorded them.
4. Rebuild the server, and change every password and key that was stored or used on it.

## Hardening

- Allow inbound traffic only to the ports a server needs, and restrict outbound traffic from servers.
- Send process events from Linux servers to your log platform, with the executable path and the command line.
- Keep SELinux in enforcing mode and alert on processes in an unconfined domain.
- Monitor cron, systemd and rc folders for new files.

## References

1. [A new Rekoobe variant seen in the wild][1], Kaspersky Securelist, 2026-12-18

[1]: https://securelist.com/new-rekoobe-variant-linux-backdoor/122374/
