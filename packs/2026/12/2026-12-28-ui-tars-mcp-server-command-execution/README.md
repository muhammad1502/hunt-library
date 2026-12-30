# UI-TARS tool servers run commands for anyone who can reach the port

2026-12-28

**Severity: critical.** The flaw is under attack, needs no login and gives a shell, and the packages on npm have no fix.

## What happened

On 28 December 2026 Pluto Security described a flaw in the tool servers that ship with UI-TARS, ByteDance's open source AI agent for controlling a computer. Started with a port, as the README shows, the servers [listen on every network interface and ask for no credentials][1]. The command server has a `run_command` tool that [passes its input to a shell][2], so one request runs a command as the user who started it. VulnCheck lists the flaw in its [database of exploited vulnerabilities][2], which public tracking dates to [26 December][1]. The fix exists only in the source code: npm [still installs the vulnerable packages][1], and ByteDance archived the project in November.

## Who is at risk

- Machines that run [`@agent-infra/mcp-server-commands`, `-filesystem` or `-browser` with `--port` or `--host`][1]. Without these options the servers use stdio and do not listen.
- npm versions [1.2.0 to 1.2.29 of the command and filesystem servers][1], and 1.2.0 to 1.2.4 of `mcp-http-server`.
- Other tools built on `mcp-http-server`. The npm registry lists [26 packages that depend on it][1].
- Servers limited to the local machine have a second problem. A web page can reach them through [DNS rebinding][1], and that has no patch.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1190 | Exploit Public-Facing Application | Tool call sent to an open MCP server port |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | `run_command` hands the text to a shell |
| T1059.003 | Command and Scripting Interpreter: Windows Command Shell | The same tool on a Windows machine |

## IOCs

No attacker addresses or files are public. [iocs.csv](iocs.csv) holds only the request path from the [Pluto Security test][1], which other MCP servers share. Do not block it on its own.

## Hunts

### H1: UI-TARS tool server started in network mode

**Hypothesis.** A developer started one of the servers with a port, which opens it to the whole network.

**Data source.** Process events from Elastic Defend or Sysmon. Fields: `process.command_line`, `host.name`, `user.name`. Pluto Security names [the three servers and the two options][1].

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 90 days
| EVAL cmd = TO_LOWER(process.command_line)
| WHERE cmd RLIKE """.*mcp-server-(commands|filesystem|browser).*"""
  AND cmd RLIKE """.*--(port|host)[ =].*"""
  AND NOT cmd RLIKE """.*--host[ =]\"?(127\.0\.0\.1|localhost|::1).*"""
| EVAL runs_commands = CASE(cmd LIKE "*mcp-server-commands*", 1, 0)
| STATS starts = COUNT(*), runs_commands = MAX(runs_commands), commands = VALUES(process.command_line),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT runs_commands DESC, first_seen
```

```kql
process.command_line : (*mcp-server-commands* or *mcp-server-filesystem* or *mcp-server-browser*) and process.command_line : (*--port* or *--host*) and not process.command_line : (*--host*127.0.0.1* or *--host*localhost*)
```

Sigma: [h1_ui_tars_mcp_server_network_mode.yml](sigma/h1_ui_tars_mcp_server_network_mode.yml)

**False positives and tuning.** Every hit is a server that is open to the network, wanted or not. The query leaves out servers limited to `127.0.0.1` or `localhost`. A server started from a configuration file or wrapper with other options is missed, so also search disks for `node_modules/mcp-http-server`.

**Rating.** Confidence high, noise low, cost medium.

### H2: Shell started by the UI-TARS command server in network mode

**Hypothesis.** An attacker sends a command to the open server, and its process starts a shell to run it.

**Data source.** Process events. Fields: `process.parent.command_line`, `process.name`, `process.command_line`. The server runs each command through [Node's `exec` function][2], which starts a shell. Pluto Security advises to [look for unexpected child processes of the server][1].

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 90 days
| EVAL parent = TO_LOWER(process.parent.command_line), name = TO_LOWER(process.name), cmd = TO_LOWER(process.command_line)
| WHERE parent LIKE "*mcp-server-commands*" AND parent RLIKE """.*--(port|host)[ =].*"""
  AND name IN ("sh", "bash", "dash", "zsh", "cmd.exe", "powershell.exe", "pwsh.exe")
  AND NOT cmd LIKE "*mcp-server-*"
| EVAL attacker_like = CASE(cmd RLIKE """.*(whoami|uname|curl |wget |base64|/dev/tcp|\.ssh|\.aws|/etc/passwd|authorized_keys|crontab|invoke-webrequest|encodedcommand).*""", 1, 0)
| STATS runs = COUNT(*), attacker_like = MAX(attacker_like), commands = VALUES(process.command_line),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT attacker_like DESC, first_seen
```

```kql
process.parent.command_line : *mcp-server-commands* and process.parent.command_line : (*--port* or *--host*) and process.name : ("sh" or "bash" or "dash" or "zsh" or "cmd.exe" or "powershell.exe" or "pwsh.exe") and not process.command_line : *mcp-server-*
```

**False positives and tuning.** The owner's own agent uses the same path, so read the commands. Builds and file listings in a project folder are normal. Rows with `attacker_like` set to 1 contain download, discovery or key file words and come first. That word list is ours, not from a report.

**Rating.** Confidence medium, noise medium, cost medium.

### H3: Tool call sent over the network to an MCP server

**Hypothesis.** A machine other than the owner's sends a tool call to the server.

**Data source.** Network packet capture with HTTP decoding. Fields: `url.path`, `http.request.method`, `source.ip`, `destination.port`. The published test sends [one POST to `/mcp` with no login or session][1].

```esql
FROM logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 30 days AND http.request.method IN ("POST", "post") AND source.ip != destination.ip
| EVAL path = TO_LOWER(url.path), body = TO_LOWER(http.request.body.content)
| WHERE path RLIKE """/mcp/?"""
| EVAL runs_commands = CASE(body RLIKE """.*(run_command|run_script).*""", 1, 0),
       answered = CASE(http.response.status_code == 200, 1, 0)
| STATS requests = COUNT(*), answered = SUM(answered), runs_commands = MAX(runs_commands), clients = VALUES(user_agent.original),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY destination.ip, destination.port, source.ip
| SORT runs_commands DESC, answered DESC, first_seen
```

```kql
http.request.method : ("POST" or "post") and url.path : ("/mcp" or "/mcp/") and not source.ip : ("127.0.0.0/8" or "::1")
```

**False positives and tuning.** Other MCP servers use the same path, and many are meant to be reached over the network. List those and exclude them. `runs_commands` works only when the capture records request bodies. Encrypted traffic is not seen.

**Rating.** Confidence low, noise medium, cost high.

## Triage

1. For each H1 host, find out which networks could reach the port: office, guest Wi-Fi, VPN or internet.
2. Read the commands in H2 and ask the owner which ones their agent ran.
3. Check the default on disk. A copy whose [`startServer.js` sets the host to `'::'`][1] is open. The version number does not help, because fixed and vulnerable code both say 1.2.4.
4. List what the user could read: SSH keys, cloud credentials, tokens and source code.
5. On servers that ran only the filesystem tool, check the allowed folders for changed or new files.

## Containment

1. Stop the server. If it is needed, start it [without `--port` and `--host`][1] so it uses stdio.
2. If it was ever reachable from a network, [treat the machine as compromised][1] and isolate it.
3. [Rotate the SSH keys, cloud credentials and tokens][1] that the user could read.
4. Block inbound traffic to the port on the host firewall.

## Hardening

- Remove the packages. The project is archived, so [no update will come][1].
- If HTTP mode is a must, pass `--host 127.0.0.1`, and [reject unknown Host headers and any Origin header][1]. The address alone does not stop DNS rebinding.
- Block inbound connections to developer laptops by default.
- Keep a list of MCP servers in use, and run H1 on a schedule.

## References

1. [TARS Wars: Exploited CVSS 10 Vulnerability in ByteDance’s AI Agent Exposes Hundreds of Thousands][1], Pluto Security, 2026-12-28
2. [UI-TARS-desktop @agent-infra MCP Servers Bind Every Interface Without Authentication, Exposing Arbitrary Command Execution][2], VulnCheck, 2026-08-27

[1]: https://pluto.security/blog/cvss-10-in-bytedance/
[2]: https://www.vulncheck.com/advisories/ui-tars-desktop-agent-infra-mcp-servers-bind-every-interface-without-authentication-exposing-arbitrary-command-execution
