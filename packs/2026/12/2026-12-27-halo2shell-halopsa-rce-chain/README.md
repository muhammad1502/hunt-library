# Halo2Shell: public exploit chain takes over HaloPSA servers without a login

2026-12-27

**Severity: critical.** Public exploit code reaches SYSTEM without a login, and attackers already use it on self-hosted servers without the fix.

## What happened

On 27 December 2026 researcher Sean Bales published Halo2Shell, a working exploit chain that [starts without a login and ends in a SYSTEM shell][1] on HaloPSA 2.250.112. An anonymous ticket request marked as a Slack import [runs SQL as the HaloPSA database login][1] and creates an Administrator API application. With that key the exploit [writes files under the IIS web root and runs code through the bundled `wkhtmltoimage.exe`][1], then resets the Administrator password. Halo blocked the requests on its hosted platform, found [a second endpoint with the same flaw][2] and took all hosted instances offline until a fix was ready. On 28 December Halo released [2.250.115 (stable) and 2.264.9 (beta)][4] with the fix, and Huntress [saw attacks on one organisation][5] that had not installed it, and on 31 December CISA listed the flaw as [exploited, under CVE-2026-160777][6].

## Who is at risk

- Self-hosted HaloPSA servers that the internet can reach. [Every version before 2.250.115 (stable) and 2.264.9 (beta)][4] is affected.
- The exploit was [built and tested for 2.250.112 with database version 2250][1]. Halo confirms that [earlier versions are affected too][4].
- The SYSTEM step needs an app pool with `SeImpersonatePrivilege`, a writable attachment store under the web root and [a database login with wide rights][1]. Without them the attacker still gets an Administrator API key.
- Every credential kept in tickets and integrations. Field Effect lists them among the secrets to [rotate after a compromise][3].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1190 | Exploit Public-Facing Application | Anonymous POST to the ticket endpoint that runs SQL |
| T1098 | Account Manipulation | Administrator API application created and Administrator password reset |
| T1105 | Ingress Tool Transfer | web.config, helper, script and JavaScript written to the attachment store |
| T1059.001 | Command and Scripting Interpreter: PowerShell | PowerShell runner and SYSTEM shell |
| T1134.001 | Access Token Manipulation: Token Impersonation/Theft | Helper takes a SYSTEM token through a COM service |

## IOCs

Three attacker addresses and two user agents from [the attack Huntress saw][5], one address of a group that [created anonymous tickets on 3 December][7], before the exploit was public, and the file name and address prefix from the public exploit, are in [iocs.csv](iocs.csv). The names and user agents are defaults that an attacker can change. No hashes have been published.

## Hunts

### H1: Ticket or article vote request from a client that walks the exploit chain

**Hypothesis.** An attacker posts to the ticket or article vote endpoint without a login, and the same address then asks for staged files or changes an agent.

**Data source.** IIS access logs of the HaloPSA server, or a proxy or WAF in front of it. Fields: `url.path`, `http.request.method`, `source.ip`, `user_agent.original`. Halo named [POST requests to `/api/tickets` and `/api/kbarticle/vote`][2]. The exploit also calls [`/api/InstanceInfo`, `/api/Attachments/SentItems/` and `/api/Agent`][1]. Halo says it cannot skip [`/api/EmailStore` and `/api/EmailTemplate/preview`][4].

```esql
FROM logs-iis.access-*, logs-network_traffic.http-*, logs-nginx.access-*, logs-apache.access-*
| WHERE @timestamp > NOW() - 30 days
| EVAL path = TO_LOWER(url.path), method = TO_UPPER(http.request.method)
| EVAL entry = CASE(method == "POST" AND path RLIKE """/api/(tickets|kbarticle/vote)/?""", 1, 0),
       version_check = CASE(method == "GET" AND path RLIKE """/api/instanceinfo/?""", 1, 0),
       staged_file = CASE(path RLIKE """/api/attachments/sentitems/.*\.(config|exe|dll|ps1|js)""", 1, 0),
       agent_change = CASE(method == "POST" AND path RLIKE """/api/agent/?""", 1, 0),
       mail_step = CASE(method == "POST" AND path RLIKE """/api/(emailstore|emailtemplate/preview)/?""", 1, 0),
       src = REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1")
| EVAL known_tool = CASE(TO_LOWER(user_agent.original) LIKE "*halo2shell*" OR src IN ("103.77.192[.]145", "69.8.133[.]250", "213.218.161[.]200", "85.193.68[.]77"), 1, 0)
| STATS entry_posts = SUM(entry), version_checks = SUM(version_check), staged_files = SUM(staged_file), agent_changes = SUM(agent_change),
        mail_steps = SUM(mail_step), known_tool = MAX(known_tool),
        clients = VALUES(user_agent.original), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, source.ip
| WHERE entry_posts > 0 OR known_tool == 1
| EVAL chain_steps = CASE(version_checks > 0, 1, 0) + CASE(staged_files > 0, 1, 0) + CASE(agent_changes > 0, 1, 0) + CASE(mail_steps > 0, 1, 0)
| SORT known_tool DESC, chain_steps DESC, first_seen
```

```kql
(http.request.method : "POST" and url.path : ("/api/Tickets" or "/api/tickets" or "/api/TICKETS" or "/api/kbarticle/vote" or "/api/KBArticle/vote" or "/api/KBArticle/Vote")) or user_agent.original : *Halo2Shell*
```

Sigma: [h1_halopsa_ticket_endpoint_post.yml](sigma/h1_halopsa_ticket_endpoint_post.yml)

**False positives and tuning.** Email, Slack and monitoring integrations create tickets through the same endpoint all day. List their addresses and exclude them. A row with `known_tool` set to 1 matches a published user agent or address and comes first, then rows with `chain_steps` above 0 from an address you do not know. An attacker can change the user agent, so check the `clients` column for other script clients too. IIS does not log the request body, so the import marker inside it cannot be seen here.

**Rating.** Confidence medium, noise medium, cost high.

### H2: Program, script or web.config written to the HaloPSA attachment store

**Hypothesis.** The attacker uses the stolen API key to write a `web.config`, a helper program, a PowerShell runner and JavaScript into the folder for sent email attachments.

**Data source.** File events from Elastic Defend or Sysmon. Fields: `file.path`, `event.action`, `process.name`. The exploit writes to [`Attachments\SentItems` under the web root, by default `C:\Halo\WebApp\api`][1]. Halo adds [`.rxt` text files that the tool reads back][4].

```esql
FROM logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 30 days
| EVAL path = REPLACE(TO_LOWER(file.path), """\\""", "/"), action = COALESCE(TO_LOWER(MV_CONCAT(event.action, ",")), "")
| WHERE path RLIKE """.*/attachments/sentitems/.*""" AND NOT action LIKE "*delet*"
| EVAL signal = CASE(
    path RLIKE """.*/web\.config""", "web.config in the attachment store",
    path RLIKE """.*/objrefsystemhelper\.exe""", "helper from the public exploit",
    path RLIKE """.*\.(exe|dll)""", "program in the attachment store",
    path RLIKE """.*\.(ps1|bat|cmd|vbs)""", "script in the attachment store",
    path RLIKE """.*\.(js|aspx?|ashx)""", "web script in the attachment store",
    path RLIKE """.*\.rxt""", "output file the tool reads back",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), files = VALUES(file.path), writers = VALUES(process.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.path : (*Attachments*SentItems*web.config or *Attachments*SentItems*.exe or *Attachments*SentItems*.dll or *Attachments*SentItems*.ps1 or *Attachments*SentItems*.bat or *Attachments*SentItems*.cmd or *Attachments*SentItems*.vbs or *Attachments*SentItems*.js or *Attachments*SentItems*.aspx or *Attachments*SentItems*.ashx or *Attachments*SentItems*.rxt) and not event.action : (deletion or deleted)
```

Sigma: [h2_halopsa_attachment_store_program.yml](sigma/h2_halopsa_attachment_store_program.yml)

**False positives and tuning.** Staff sometimes send a script or installer to a customer from a ticket. Those are single files with a ticket behind them. A `web.config` in this folder has no normal reason. The exploit [removes its files before it exits][1], so run this over file events, not over the folder as it is now.

**Rating.** Confidence high, noise low, cost medium.

### H3: HTML renderer starts a program, or a program runs from the attachment store

**Hypothesis.** The exploit runs code inside `wkhtmltoimage.exe`, which then starts the helper from the attachment store, and the helper starts a SYSTEM shell.

**Data source.** Process events from Elastic Defend or Sysmon. Fields: `process.parent.name`, `process.name`, `process.executable`, `process.parent.executable`. The chain calls [`CreateProcessW` from the renderer as the app pool account][1].

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 30 days
| EVAL parent = TO_LOWER(process.parent.name), name = TO_LOWER(process.name),
       exe = REPLACE(TO_LOWER(process.executable), """\\""", "/"), parent_exe = REPLACE(TO_LOWER(process.parent.executable), """\\""", "/")
| EVAL signal = CASE(
    name == "objrefsystemhelper.exe", "helper from the public exploit",
    parent == "wkhtmltoimage.exe" AND NOT name IN ("conhost.exe", "werfault.exe", "wkhtmltoimage.exe"), "HTML renderer started a program",
    exe RLIKE """.*/attachments/sentitems/.*""", "program run from the attachment store",
    parent_exe RLIKE """.*/attachments/sentitems/.*""", "started by a program in the attachment store",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line), programs = VALUES(process.executable),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
(process.parent.name : "wkhtmltoimage.exe" and not process.name : ("conhost.exe" or "WerFault.exe" or "wkhtmltoimage.exe")) or process.executable : *Attachments*SentItems* or process.parent.executable : *Attachments*SentItems* or process.name : "ObjrefSystemHelper.exe"
```

Sigma: [h3_halopsa_renderer_child_process.yml](sigma/h3_halopsa_renderer_child_process.yml)

**False positives and tuning.** The renderer turns HTML into images and has no reason to start other programs. Console host and crash reporter are excluded. Any other child is worth a look on a HaloPSA server. On other servers that use `wkhtmltoimage.exe`, check what the child is before you act.

**Rating.** Confidence high, noise low, cost medium.

## Triage

1. Find every self-hosted HaloPSA server, its build under ? > About, and whether the internet can reach it.
2. Copy IIS, HaloPSA, database and endpoint logs before you change anything.
3. In HaloPSA, list API applications and look for one with Administrator rights that nobody created. The public exploit [keeps its application for 30 minutes by default][1], an attacker can keep it longer.
4. Check for [Administrator password resets, unknown files in attachment folders and new services, scheduled tasks or local accounts][3].
5. Look for the default names Halo lists: an API application described as [`HALOPSA operator temporary API key`][4] and assets that start with `HALOPSA-OP-`.
6. For each H1 hit, note whether the same address also asked for `/api/InstanceInfo` shortly before. The exploit uses it to [read the build][1].
7. Search ticket titles and texts since 1 December for [`numa` and `authorized assessment`][7]. An automated crew used the same ticket endpoint without a login on 3 December. Lupovis found no sign that it knew the rest of the chain.

## Containment

1. Block POST requests to [`/api/tickets` and `/api/kbarticle/vote`][2] at the WAF. Check that the rule blocks and does not only log, and that [other capital letters in the path do not get past it][3].
2. Take a server without the fix offline until [2.250.115 or 2.264.9][4] is installed. Copy the logs and `SentItems` folders first, because an upgrade could overwrite them.
3. If H2 or H3 hits, isolate the server and rebuild it from a trusted source.
4. Delete unknown API applications and reset every agent password.
5. Rotate the credentials stored in tickets and integrations, because an Administrator key can read them.

## Hardening

- Install [2.250.115 or 2.264.9][4], then check the build number. The upgrade [does not remove an attacker who already got in][4].
- Give the HaloPSA database login only the rights it needs. The exploit relied on [rights equal to `db_owner`][1].
- Run the app pool with an account that has few rights, and keep the attachment store outside the web root if your setup allows it.
- Limit which addresses can reach the API, and keep the server away from domain controllers and backup systems.

## References

1. [Halo2Shell][1], Sean Bales, 2026-12-27
2. [Zero day vulnerability found in the /api/tickets endpoint][2], Halo Service Solutions, 2026-12-27
3. [Halo2Shell could compromise Windows servers][3], Field Effect, 2026-12-27
4. [Checking an on-premise Halo server for the Halo2Shell exploit][4], Halo Service Solutions, 2026-12-28
5. [Public "Halo2Shell" Exploit Gives Unauthenticated Attackers SYSTEM Access on HaloPSA Servers][5], Huntress, 2026-12-27, updated 2026-12-28
6. [CISA Adds One Known Exploited Vulnerability to Catalog][6], CISA, 2026-12-31
7. [Halo2Shell: an AI pentest crew was opening anonymous tickets on Halo 24 days before the exploit][7], Lupovis, 2026-12-28

[1]: https://github.com/MSPNightmare/CVEs/blob/main/0-Days/Halo/Halo2Shell/README.md
[2]: https://status.haloservicesolutions.com/pages/incident/63ef45da7ee94905308a1a4a/6b318584f2a4d403d2308306
[3]: https://fieldeffect.com/blog/halo2shell-could-compromise-windows-servers
[4]: https://www.usehalo.com/checking-for-a-halo2shell-exploit
[5]: https://www.huntress.com/blog/halo2shell-halopsa
[6]: https://www.cisa.gov/news-events/alerts/2026/12/31/cisa-adds-one-known-exploited-vulnerability-catalog
[7]: https://www.lupovis.io/blog/halo2shell-numa-anonymous-tickets-24-days-before
