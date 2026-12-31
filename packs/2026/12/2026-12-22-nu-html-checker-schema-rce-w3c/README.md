# Nu Html Checker flaw let attackers run commands and move through W3C

2026-12-22

**Severity: critical.** Exploited without a login in the W3C breach, and one web request is enough to run commands on the checker server.

## What happened

The Nu Html Checker, also called vnu, is the open source program behind the W3C HTML validator. Its web service [fetched and compiled any schema named in the `schema` or `preset` parameter][1] of a request, including schemas sent inline as `data:` URLs. A Schematron schema could [call Java methods and start programs][1] with the rights of the checker, without a login. On 19 December 2026 an attacker [used this flaw at W3C][2], then moved to other internal systems for 32 hours with SSH keys and passwords found on the way. CISA lists the flaw as [exploited, added on 29 December][3]. Version 26.12.22 [fixes it][1].

## Who is at risk

- Anyone who runs the checker as a web service [before version 26.12.22][1]: `nu.validator.servlet.Main`, `vnu.war` or the Docker image.
- Services that [pass a visitor's schema address][1] to the command-line checker or to `SimpleDocumentValidator`.
- Builds from the Maven artifact with its default Saxon-HE. They [block the command execution but still let a visitor read local files][3].
- The command-line checker is [not affected by itself][1], because the person who runs it picks the schema.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1190 | Exploit Public-Facing Application | Crafted schema sent to the checker web service |
| T1059 | Command and Scripting Interpreter | Commands started by the Java process of the checker |
| T1552.001 | Unsecured Credentials: Credentials In Files | System passwords found on W3C servers |
| T1552.004 | Unsecured Credentials: Private Keys | SSH keys found on W3C servers |
| T1021.004 | Remote Services: SSH | Moves to other internal systems with those keys |
| T1213.003 | Data from Information Repositories: Code Repositories | Read access to source code repositories |
| T1114.002 | Email Collection: Remote Email Collection | Staff and board mailboxes copied or read |

## IOCs

W3C says it [blocked the attacker's addresses][2] but does not publish them, and the advisory has no indicators. So [iocs.csv](iocs.csv) has no rows and the hunts look for behaviour.

## Hunts

### H1: Checker request with a schema that is not built in

**Hypothesis.** An attacker sends the checker a schema of their own, inline as a `data:` URL or from an outside address.

**Data source.** Access logs of the proxy in front of the checker, or packet capture. Fields: `url.query`, `url.path`, `http.response.status_code`, `source.ip`. The [`schema` and `preset` parameters][1] carry the attack. The built-in values all point to [`s.validator.nu` and `c.validator.nu`][4].

```esql
FROM logs-nginx.access-*, logs-apache.access-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 60 days
| EVAL query = TO_LOWER(url.query)
| WHERE query LIKE "*schema=*" OR query LIKE "*preset=*"
| EVAL rest = REPLACE(query, """https?(:|%3a)(/|%2f){2}[sc]\.validator\.nu(/|%2f)((?!%20|%09|%0a)[a-z0-9._%/-])*""", "builtin")
| EVAL signal = CASE(
    rest RLIKE """(.*[&?])?(schema|preset)=[^&]*data(:|%3a).*""", "schema sent inline as a data URL",
    rest RLIKE """(.*[&?])?(schema|preset)=[^&]*(https?|ftp|file|jar)(:|%3a).*""", "schema from another address",
    null),
    answered = CASE(http.response.status_code == 200, 1, 0)
| WHERE signal IS NOT NULL
| STATS requests = COUNT(*), answered = SUM(answered), signals = VALUES(signal), queries = VALUES(url.query),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, source.ip
| SORT answered DESC, first_seen
```

```kql
url.query : (*schema=data* or *schema=http* or *preset=data* or *preset=http*) and not url.query : *validator.nu*
```

Sigma: [h1_nu_checker_foreign_schema.yml](sigma/h1_nu_checker_foreign_schema.yml)

**False positives and tuning.** Other web programs also use a parameter named `schema`, so limit `host.name` to your checker servers. A user may point the checker at a schema of their own on purpose. Ask before you escalate. The KQL and Sigma versions skip any request that names a built-in schema, so use ES|QL to catch a mix of both. [POST bodies are often not logged][1], so no hit does not clear a server.

**Rating.** Confidence medium, noise medium, cost high.

### H2: Program started by the checker service

**Hypothesis.** A crafted schema made the checker's Java process start a shell or another program.

**Data source.** Elastic Defend process events on the checker server. Fields: `process.parent.command_line`, `process.command_line`, `user.name`. The service runs as [`vnu.jar` or `nu.validator.servlet.Main`][5]. It checks documents inside Java, so we expect no child processes.

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 60 days
| EVAL parent = TO_LOWER(process.parent.command_line)
| WHERE parent RLIKE """.*(vnu\.jar|nu\.validator\.servlet).*"""
| STATS starts = COUNT(*), programs = VALUES(process.name), commands = VALUES(process.command_line),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name, parent
| SORT first_seen
```

```kql
process.parent.command_line : (*vnu.jar* or *nu.validator.servlet*)
```

**False positives and tuning.** Build jobs that wrap the checker appear as its parent, not its child, so they do not match. If you run `vnu.war`, the parent is the servlet container, such as Tomcat. Replace the pattern with that container's command line and expect more rows. Events inside a container need a sensor on the container host.

**Rating.** Confidence high, noise low, cost medium.

### H3: One address signs in to many servers over SSH

**Hypothesis.** The attacker uses keys and passwords from the checker server to reach other internal systems, as [happened at W3C over 32 hours][2].

**Data source.** Linux login logs. Fields: `event.action`, `event.outcome`, `source.ip`, `host.name`, `user.name`.

```esql
FROM logs-system.auth-*
| WHERE @timestamp > NOW() - 30 days AND event.action == "ssh_login" AND event.outcome == "success"
| EVAL window = DATE_TRUNC(1 day, @timestamp)
| STATS servers = COUNT_DISTINCT(host.name), logins = COUNT(*), names = VALUES(host.name), accounts = VALUES(user.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip, window
| WHERE servers >= 5
| SORT servers DESC
```

**False positives and tuning.** Jump hosts, configuration management, backup and monitoring servers do this every day. Exclude their addresses after you check them, because W3C lost [credentials its configuration and backup systems rely on][2]. Look first at the address of a server from H1 or H2.

**Rating.** Confidence low, noise high, cost low.

## Triage

1. Find every checker service and its version. Look for `vnu.jar`, `vnu.war`, `nu.validator.servlet.Main` and the Docker image.
2. Treat a checker that was open to the internet as [possibly compromised][1], even when H1 finds nothing.
3. For each H1 hit, decode the parameter and read the schema. Do not fetch a schema address that it names.
4. For each H2 hit, collect the full process tree and the files written by the same user in the next hours.
5. List every key, password and token the checker user could read, then check where each was used since 19 December.

## Containment

1. Take the service offline or [limit it to trusted clients][1] until it runs 26.12.22.
2. If it must stay up, let a reverse proxy [reject any `schema` or `preset` value that is not in the presets file][1]. The proxy must read POST bodies too.
3. [Replace every credential][1] the checker user could read, starting with SSH keys and backup or configuration management accounts.
4. Rebuild a server with an H2 hit instead of cleaning it. W3C found [a second, smaller intrusion][2] on 26 December, after the first cleanup.

## Hardening

- Run the checker in its own container or network segment, with no stored keys and no route to internal systems. It [fetches any address by design][1].
- Give configuration management and backup systems their own accounts, and do not leave those keys on public servers.
- Log POST bodies, or at least parameter names, for services that take addresses from visitors.
- Alert on any child process of a Java service that should not start programs.

## References

1. [Remote code execution in the checker service through request-supplied schemas][1], validator project on GitHub, 2026-12-22
2. [Security incident of 19-20 December 2026][2], W3C, 2026-12-21
3. [NVD record for CVE-2026-161211][3], NIST National Vulnerability Database, 2026-12-28
4. [Nu Html Checker presets file][4], validator project on GitHub, undated
5. [Nu Html Checker README][5], validator project on GitHub, undated

[1]: https://github.com/validator/validator/security/advisories/GHSA-h42g-x9f9-rgvr
[2]: https://www.w3.org/blog/2026/security-incident-of-19-20-december-2026/
[3]: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-161211
[4]: https://raw.githubusercontent.com/validator/validator/main/resources/presets.txt
[5]: https://raw.githubusercontent.com/validator/validator/main/README.md
