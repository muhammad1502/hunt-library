# Movable Type flaws under attack: installation wizard, Data API and code execution

2026-12-22

**Severity: critical.** Three flaws are exploited in the wild, among them code execution without a login, and versions past end of life are affected.

## What happened

On 22 December 2026 Six Apart released Movable Type 9.3.3, 9.0.13 and 8.8.9 to fix [four flaws in the Listing Framework and the Data API][1]. The company had already [seen attacks on the Data API flaw CVE-2026-144980][2], and on 24 December it added that the code execution flaw [CVE-2026-139968 is attacked too][2]. Three weeks earlier it had fixed CVE-2026-125615, which lets a request to the installation wizard [run operating system commands][3]. CISA added [CVE-2026-125615 and CVE-2026-144980][5] to its list of exploited flaws on 23 December. JVN states that the attacker [needs no login][4] for the code execution, SQL injection and information disclosure flaws.

## Who is at risk

- Every Movable Type from 5.1 on, [including versions past end of life][2], and all Movable Type Premium versions, when the admin panel or the Data API [can be reached from the internet][1].
- Servers that installed the 1 December update only. That update fixed [the wizard flaw alone][3], so they still need 9.3.3, 9.0.13 or 8.8.9.
- Servers from version 3.3 on that still have `mt-wizard.cgi` on disk and run [a version older than 9.3.2, 9.0.12 or 8.8.8][3].
- The cloud version was [fixed by Six Apart on 22 December][4], and the company says it has [contacted the cloud customers it suspects were attacked][2].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1190 | Exploit Public-Facing Application | Requests to the wizard, the admin panel and the Data API without a login |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | Commands run through the installation wizard |

## IOCs

Nobody has published attacker addresses, requests or files. [iocs.csv](iocs.csv) lists the two scripts that Six Apart names: the wizard to [remove][3] and the Data API script whose [access log to review][2].

## Hunts

### H1: Request to the Movable Type installation wizard

**Hypothesis.** An attacker sends a crafted request to `mt-wizard.cgi` on a server that was set up long ago, to run commands through CVE-2026-125615.

**Data source.** Web server access logs. Fields: `url.path`, `http.request.method`, `http.response.status_code`, `source.ip`. Six Apart says the wizard is [only needed during the first installation][3].

```esql
FROM logs-apache.access-*, logs-nginx.access-*, logs-iis.access-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(url.path)
| WHERE path RLIKE """.*/mt-wizard\.cgi(/.*)?"""
| EVAL post = CASE(http.request.method == "POST", 1, 0),
       answered = CASE(http.response.status_code >= 200 AND http.response.status_code < 400, 1, 0)
| STATS requests = COUNT(*), posts = SUM(post), answered = SUM(answered), status = VALUES(http.response.status_code),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, source.ip
| SORT answered DESC, posts DESC, first_seen
```

```kql
url.path : *mt-wizard.cgi*
```

Sigma: [h1_movable_type_wizard_request.yml](sigma/h1_movable_type_wizard_request.yml)

**False positives and tuning.** A new installation uses the wizard once, from an administrator's address. Scanners ask for the file everywhere, so read the `answered` column. A 404 means the file is gone. An answered POST on a server older than the 1 December fix needs a full check of the host.

**Rating.** Confidence medium, noise low, cost high.

### H2: One client sends many different requests to the Data API

**Hypothesis.** An attacker reads hidden information through CVE-2026-144980 by sending many list requests with changing filters and comparing the answers.

**Data source.** Web server access logs. Fields: `url.path`, `url.query`, `source.ip`. Six Apart tells administrators to [check the access log for suspicious requests to `mt-data-api.cgi`][2]. JVN describes the flaw as an information leak through [differences in responses][4].

```esql
FROM logs-apache.access-*, logs-nginx.access-*, logs-iis.access-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(url.path)
| WHERE path RLIKE """.*/mt-data-api\.cgi(/.*)?"""
| EVAL refused = CASE(http.response.status_code >= 400, 1, 0)
| STATS requests = COUNT(*), endpoints = COUNT_DISTINCT(url.path), query_strings = COUNT_DISTINCT(url.query), refused = SUM(refused),
        methods = VALUES(http.request.method), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, source.ip
| WHERE query_strings >= 20 OR endpoints >= 20
| SORT query_strings DESC
```

KQL, for every Data API request:

```kql
url.path : *mt-data-api.cgi*
```

**False positives and tuning.** Sites that build pages from the Data API send many requests, mostly the same few. The query counts different query strings per client, and the limit of 20 is a starting point, not a published value. Raise it for your own front end and exclude its address. If you do not use the Data API at all, every request is worth a look.

**Rating.** Confidence low, noise medium, cost high.

### H3: Movable Type CGI script starts a shell or a download tool

**Hypothesis.** After a command injection through the wizard, the Perl process of a Movable Type script becomes the parent of a shell or a download.

**Data source.** Process events from Elastic Defend. Fields: `process.parent.name`, `process.parent.command_line`, `process.name`, `process.command_line`. CVE-2026-125615 [runs operating system commands][3] through `mt-wizard.cgi`.

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 60 days
| EVAL parent = TO_LOWER(process.parent.name), parent_cmd = TO_LOWER(process.parent.command_line), name = TO_LOWER(process.name)
| WHERE (parent RLIKE """mt(-wizard|-data-api)?\.cgi""" OR parent_cmd RLIKE """.*mt(-wizard|-data-api)?\.cgi.*""")
  AND (name IN ("sh", "bash", "dash", "curl", "wget", "nc", "ncat", "id", "whoami", "uname") OR name RLIKE """python.*""")
| EVAL wizard = CASE(parent LIKE "*mt-wizard*" OR parent_cmd LIKE "*mt-wizard*", 1, 0)
| STATS events = COUNT(*), wizard = MAX(wizard), commands = VALUES(process.command_line), parents = VALUES(process.parent.command_line),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT wizard DESC, first_seen
```

```kql
(process.parent.name : (mt.cgi or mt-wizard.cgi or mt-data-api.cgi) or process.parent.command_line : (*mt.cgi* or *mt-wizard.cgi* or *mt-data-api.cgi*)) and process.name : (sh or bash or dash or curl or wget or nc or ncat or id or whoami or uname or python*)
```

**False positives and tuning.** Movable Type starts mail and image tools, which are not in the list. Plugins that call a shell on purpose will show up, so exclude their exact command. Under PSGI or FastCGI the parent is the application server and not the script, so add its name. CVE-2026-139968 runs [Perl code inside the process][4] and may start no child at all.

**Rating.** Confidence medium, noise low, cost medium.

## Triage

1. Find every Movable Type installation and its version, also old ones that nobody maintains.
2. Check whether `mt-wizard.cgi` is still on disk and whether `mt.cgi` and `mt-data-api.cgi` answer from the internet.
3. Search the access logs for requests to `mt-data-api.cgi` and `mt-wizard.cgi` from addresses you do not know, as far back as the logs go.
4. On a server with an H1 or H3 hit, look for new files in the web root and the CGI folder, new cron entries and new accounts.
5. Review Movable Type users and recent password resets, because one of the fixed flaws lets an attacker [put text into the password reset email][1].

## Containment

1. Upgrade to [9.3.3, 9.0.13 or 8.8.9][1], or the matching Premium version.
2. If you cannot upgrade now, [delete `mt-wizard.cgi`][3], then [disable the Data API and limit `mt.cgi` and `mt-data-api.cgi` to trusted addresses][1].
3. If commands ran on the server, isolate it, rebuild it and change the database password and every secret in `mt-config.cgi`.
4. Reset the passwords of Movable Type users if the Data API was reachable before the fix.

## Hardening

- Keep the admin panel and the Data API behind a VPN or an address list for good.
- Remove setup scripts after installation and remove execute rights from scripts you do not use.
- Move installations past end of life to a supported version.
- Send web access logs to your log platform, so the checks Six Apart asks for can run on a schedule.

## References

1. [Movable Type 9.3.3 / 9.0.13 / 8.8.9 Released][1], Six Apart, 2026-12-22
2. [[重要] Movable Type 9.3.3 / 9.0.13 / 8.8.9、Movable Type Premium 9.3.3 / 9.0.13 / 2.21 の提供を開始（セキュリティアップデート）][2], Six Apart, 2026-12-22, updated 2026-12-24
3. [Movable Type 9.3.2 / 9.0.12 / 8.8.8 Released][3], Six Apart, 2026-12-01
4. [JVN#87281170: Movable Typeにおける複数の脆弱性][4], JVN, 2026-12-22, updated 2026-12-24
5. [CISA Adds Four Known Exploited Vulnerabilities to Catalog][5], CISA, 2026-12-23

[1]: https://movabletype.org/news/2026/12/mt-933-released.html
[2]: https://www.sixapart.jp/movabletype/news/2026/12/22-1100.html
[3]: https://movabletype.org/news/2026/12/mt-932-released.html
[4]: https://jvn.jp/jp/JVN87281170/index.html
[5]: https://www.cisa.gov/news-events/alerts/2026/12/23/cisa-adds-four-known-exploited-vulnerabilities-catalog
