# Drupal module web shell that turns a victim's own site into a Microsoft 365 phishing relay

2026-12-09

**Severity: high.** A stolen Drupal admin login gave shell access, cloud credentials and an internal tunnel, and the site itself became a phishing page.

## What happened

Huntress found an attacker who [logged in to a Linux Drupal server with a valid administrator account][1] and used the module installer to add a fake module named `edge_metrics`. The module's controller passes the `c` URL parameter to PHP's `shell_exec`, and its route needs only the "access content" permission, so [any visitor could run commands][1]. On 16 November 2026, four addresses ran 92 commands in 14 minutes: they read secrets, queried the AWS metadata service, started a renamed chisel tunnel, scanned internal ranges and [tried database logins][1]. About eight and a half minutes after the first command, the attacker placed [a Microsoft 365 adversary-in-the-middle relay][1] in a new web root folder, with an `.htaccess` rule that sends every request there to one PHP file. Huntress could not tell how the credential was obtained, and the code came in [through Drupal's own installer, not an exploit][1].

## Who is at risk

- Drupal sites whose administrator accounts have no MFA or whose admin pages are open to the internet. The way in here was [an administrator login][1].
- Production sites that still allow modules to be installed from the web interface, because [installing a module runs code on the server][1].
- Servers where PHP runs as a user with sudo rights. Here the worker ran as `ubuntu` and [37 of the 92 commands used sudo][1].
- Cloud servers where the web worker can reach the instance metadata service. The attacker [asked it for the role's credentials][1].
- Staff of the site owner. The phishing link [uses the company's real domain and certificate][1].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1595.002 | Active Scanning: Vulnerability Scanning | 14,197 requests from the later staging address before the login |
| T1078 | Valid Accounts | Drupal administrator login after three failures |
| T1505.003 | Server Software Component: Web Shell | `edge_metrics` controller runs the `c` parameter |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | `sh -c "<command> 2>&1"` under the php-fpm worker |
| T1059.006 | Command and Scripting Interpreter: Python | asyncio port scanner started with `setsid nohup` |
| T1036.005 | Masquerading: Match Legitimate Resource Name or Location | "Edge metric collection" module, `svc-relay` and `docshare` names |
| T1552.001 | Unsecured Credentials: Credentials In Files | `settings.php`, a MySQL password file and AKIA key searches |
| T1552.003 | Unsecured Credentials: Shell History | Shell history searched for ssh, mysql and redis commands |
| T1552.005 | Unsecured Credentials: Cloud Instance Metadata API | Role name and credentials read from the AWS metadata service |
| T1046 | Network Service Discovery | Sweeps of internal ranges for domain, remote access and database ports |
| T1105 | Ingress Tool Transfer | Tunnel, scanner, probe and kit pulled from the staging server |
| T1572 | Protocol Tunneling | Renamed chisel client with a reverse SOCKS proxy |
| T1564.001 | Hide Artifacts: Hidden Files and Directories | Hidden `.d` folder holds the capture log |
| T1557 | Adversary-in-the-Middle | Kit relays Microsoft's real sign-in page |
| T1528 | Steal Application Access Token | Authorization code captured from a sign-in with the Office client ID |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. They come from [Huntress][1]. `curl/8.5.0` is common, so use it only together with other signals.

## Hunts

H1 and H6 need web access logs. H2 to H5 need a Linux agent such as Elastic Defend on the web server. If Apache sits behind nginx, as on the victim server, collect both: Apache sees the local proxy address, nginx sees the visitor.

### H1: Drupal module web shell and the installer use before it

**Hypothesis.** An address that fingerprinted the site posted to the module installer, then sent shell commands in a URL parameter.

**Data source.** nginx or Apache access logs. Fields: `url.path`, `url.query`, `http.request.method`, `source.ip`, `user_agent.original`.

```esql
FROM logs-nginx.access-*, logs-apache.access-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(url.path), q = TO_LOWER(COALESCE(url.query, ""))
| EVAL shell = CASE(path LIKE "*/edge-metrics/run*", 1,
                    q RLIKE """(.*\&)?c=(id|uname|whoami|curl|wget|sudo|cat|ls|env|grep|find|python3?|bash|sh)((%20|\+|\&).*)?""", 1, 0),
       installer = CASE(http.request.method == "POST" AND path RLIKE """.*/(admin/modules(/install)?|core/authorize\.php).*""", 1, 0),
       devel = CASE(path RLIKE """.*/devel(/php)?""", 1, 0),
       fingerprint = CASE(path RLIKE """.*/(core/changelog\.txt|core/install\.php|.*\.info\.yml)""", 1, 0)
| WHERE shell + installer + devel + fingerprint > 0
| STATS shell_requests = SUM(shell), installer_posts = SUM(installer), devel_probes = SUM(devel),
        fingerprints = SUM(fingerprint), paths = VALUES(path), agents = VALUES(user_agent.original),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip
| WHERE shell_requests > 0 OR (installer_posts > 0 AND devel_probes + fingerprints > 0)
| SORT shell_requests DESC, installer_posts DESC
```

KQL, for the web shell requests alone:

```kql
url.path : */edge-metrics/run* or url.query : (c=id or c=uname* or c=whoami* or c=curl* or c=wget* or c=sudo* or c=python3*)
```

Sigma: [h1_drupal_module_webshell_request.yml](sigma/h1_drupal_module_webshell_request.yml)

**False positives and tuning.** Any row with `shell_requests` above zero needs a look. A parameter named `c` that holds a word such as `ls` or `cat` can be normal on some sites, so check the full query. Rows without shell requests mean an address read Drupal version files and then used the installer. Compare that address with your administrators.

**Rating.** Confidence high, noise low, cost high.

### H2: PHP or web server worker starts a shell

**Hypothesis.** A web shell makes the PHP-FPM worker start `sh`, which then runs curl, python3 or sudo.

**Data source.** Elastic Defend process events from Linux. Fields: `process.parent.name`, `process.name`, `process.command_line`, `user.name`, `host.name`.

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 60 days AND host.os.type == "linux"
| EVAL parent = TO_LOWER(process.parent.name), proc = TO_LOWER(process.name), cmd = TO_LOWER(process.command_line)
| WHERE parent RLIKE """(php-fpm.*|php[0-9.]*|lsphp|apache2|httpd|nginx)""" AND proc IN ("sh", "bash", "dash")
  AND NOT cmd LIKE "*sendmail*"
| EVAL with_stderr = CASE(cmd LIKE "* 2>&1*", 1, 0), with_sudo = CASE(cmd LIKE "*sudo *", 1, 0)
| STATS shells = COUNT(*), stderr_folded = SUM(with_stderr), sudo_used = SUM(with_sudo),
        commands = VALUES(process.command_line), parents = VALUES(process.parent.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT shells DESC
```

```kql
host.os.type : "linux" and process.parent.name : (php-fpm* or apache2 or httpd or nginx) and process.name : (sh or bash or dash) and not process.command_line : *sendmail*
```

Sigma: [h2_web_worker_spawns_shell.yml](sigma/h2_web_worker_spawns_shell.yml)

**False positives and tuning.** PHP's `mail()` starts sendmail through a shell and is left out. Image tools and backup plugins can also start shells. Exclude them by command text after you review them. The web shell here appended ` 2>&1` to every command, so a high `stderr_folded` count is a strong sign.

**Rating.** Confidence medium, noise medium, cost medium.

### H3: Secret hunting, cloud metadata, tunnel and scanner commands on a Linux host

**Hypothesis.** After getting a shell, the attacker reads secrets, asks the metadata service for role credentials, starts a tunnel and detaches a scanner.

**Data source.** Elastic Defend process events from Linux. Fields: `process.command_line`, `process.parent.name`, `user.name`, `host.name`.

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 60 days AND host.os.type == "linux"
| EVAL cmd = TO_LOWER(process.command_line)
| EVAL signal = CASE(
    cmd LIKE "*169.254.169.254*" AND cmd LIKE "*security-credentials*", "cloud role credentials read from metadata",
    cmd RLIKE """.* client .*r:socks.*""", "reverse SOCKS tunnel client",
    cmd RLIKE """.*setsid +nohup +python3?.*""", "Python script detached from the session",
    cmd RLIKE """.*grep.*akia.*""", "search for AWS access keys",
    cmd LIKE "*settings.php*" AND cmd RLIKE """.*(hash_salt|secret|client_id|oauth|tenant).*""", "Drupal settings searched for secrets",
    cmd LIKE "*mysql_pwd=*" OR cmd RLIKE """.*mysql .*-h *[^ ]+.* -p[^ ]+.*""", "database login with a password on the command line",
    cmd RLIKE """.*/proc/[0-9]+/environ.*""", "process environment read",
    cmd RLIKE """.*(\.bash_history|\.mysql_history).*""", "shell or MySQL history read",
    cmd LIKE "*sudo -n -l*", "sudo rights listed without a prompt",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), kinds = COUNT_DISTINCT(signal), signals = VALUES(signal), commands = VALUES(process.command_line),
        parents = VALUES(process.parent.name), first_seen = MIN(@timestamp) BY host.name, user.name
| SORT kinds DESC, first_seen
```

```kql
host.os.type : "linux" and process.command_line : (*meta-data/iam/security-credentials* or *client*R\:socks* or *setsid*nohup*python* or *MYSQL_PWD=* or *grep*AKIA*)
```

Sigma: [h3_web_host_secret_tunnel_commands.yml](sigma/h3_web_host_secret_tunnel_commands.yml)

**False positives and tuning.** Cloud agents read role credentials from the metadata service. Exclude them by parent process, not by command text. Database admins sometimes put passwords on the command line. Rows with three or more `kinds` on a web server are the ones to start with.

**Rating.** Confidence medium, noise medium, cost medium.

### H4: Internal port sweep from a Linux server

**Hypothesis.** A scanner on the web server connects to many internal hosts on Kerberos, LDAP, SMB, RDP, WinRM, SSH and database ports.

**Data source.** Elastic Defend network events from Linux. Fields: `destination.ip`, `destination.port`, `process.name`, `host.name`.

```esql
FROM logs-endpoint.events.network-*
| WHERE @timestamp > NOW() - 60 days AND host.os.type == "linux"
  AND CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
  AND destination.port IN (22, 53, 80, 88, 135, 389, 443, 445, 636, 1433, 1521, 3268, 3306, 3389, 5432, 5985, 6379, 9200, 11211, 27017)
| STATS attempts = COUNT(*), targets = COUNT_DISTINCT(destination.ip), ports = COUNT_DISTINCT(destination.port),
        port_list = VALUES(destination.port), users = VALUES(user.name),
        first_seen = MIN(@timestamp) BY host.name, process.name, window = BUCKET(@timestamp, 1 hour)
| WHERE targets >= 20 OR (ports >= 5 AND targets >= 3)
| SORT targets DESC
```

**False positives and tuning.** Monitoring and inventory servers do this every day. Exclude them by `host.name`. A web server or a `python3` process in the results is unusual. This hunt needs counting, so there is no KQL version.

**Rating.** Confidence low, noise medium, cost high.

### H5: Phishing relay and module files written on the web server

**Hypothesis.** The attacker downloads a kit and an `.htaccess` file into the web root, creates a hidden capture log, and installs module code through the PHP worker.

**Data source.** Elastic Defend file events from Linux. Fields: `file.path`, `file.name`, `process.name`, `host.name`.

```esql
FROM logs-endpoint.events.file-*
| WHERE @timestamp > NOW() - 60 days AND host.os.type == "linux" AND file.path IS NOT NULL
| EVAL path = TO_LOWER(file.path), writer = TO_LOWER(process.name)
| EVAL signal = CASE(
    path LIKE "*/.htaccess" AND writer IN ("curl", "wget", "mv", "cp", "python3"), ".htaccess written by a download or copy tool",
    path RLIKE """.*/\.d/ev\.jsonl""", "capture log name used by this kit",
    path LIKE "*/edge_metrics/*", "module folder name used in this attack",
    path RLIKE """.*/modules/.*/src/controller/[^/]+\.php""" AND writer RLIKE """php.*""", "module controller written by the PHP worker",
    path RLIKE """.*/(svc-relay-[0-9a-f]{6}|svc-diag-[0-9a-f]{6}\.py|svc-out-[0-9a-f]{6}\.log)""", "tool or output file name used in this attack",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), paths = VALUES(file.path), writers = VALUES(process.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

KQL, for the `.htaccess` write and the names from this attack:

```kql
(file.name : ".htaccess" and process.name : (curl or wget or mv or cp)) or file.path : (*/.d/ev.jsonl or */edge_metrics/*)
```

**False positives and tuning.** Drupal writes its own `.htaccess` into the files folder through PHP, so PHP writers are left out of that signal. The module controller signal also fires on real module installs. Match it against your change records.

**Rating.** Confidence medium, noise medium, cost medium.

### H6: Microsoft sign-in relay served from your own site

**Hypothesis.** A relay on your site answers Microsoft sign-in paths, requests with the Office client ID, and the operator's capture log route.

**Data source.** nginx or Apache access logs. Fields: `url.path`, `url.query`, `source.ip`, `user_agent.original`. The kit's click route [sends the visitor to a Microsoft sign-in URL on the kit's own address][1], with the Office client ID `d3590ed6-52b3-4102-aeff-aad2292ab01c`.

```esql
FROM logs-nginx.access-*, logs-apache.access-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(url.path), q = TO_LOWER(COALESCE(url.query, ""))
| EVAL folder = REPLACE(path, """^(/[^/]+)/.*""", "$1")
| EVAL dump = CASE(path RLIKE """.*/k/[^/]+/dump""", 1, 0),
       signin = CASE(path RLIKE """.*/oauth2/(v2\.0/)?(authorize|token).*""" OR q LIKE "*client_id=d3590ed6-52b3-4102-aeff-aad2292ab01c*", 1, 0),
       lure = CASE(path RLIKE """/[^/]+/(s|o)/[0-9a-f]{6}""", 1, 0)
| WHERE dump + signin + lure > 0
| STATS dumps = SUM(dump), signin_paths = SUM(signin), lure_hits = SUM(lure), sources = COUNT_DISTINCT(source.ip),
        paths = VALUES(path), agents = VALUES(user_agent.original),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY folder
| WHERE dumps > 0 OR signin_paths > 0
| SORT dumps DESC, signin_paths DESC
```

```kql
url.path : (*/k/*/dump or */oauth2/*authorize*) or url.query : *client_id=d3590ed6-52b3-4102-aeff-aad2292ab01c*
```

**False positives and tuning.** A site that is itself an OAuth server can serve `oauth2/authorize`. Exclude that folder after you confirm it. Short links of the form `/x/s/abc123` are only shown as context and do not make a row on their own.

**Rating.** Confidence high, noise low, cost high.

### H7: Published indicators

**Hypothesis.** A host contacted the attacker's addresses or holds a file from this attack.

**Data source.** Endpoint, web and firewall logs. Fields: `source.ip`, `destination.ip`, `process.hash.sha256`, `file.hash.sha256`.

```esql
FROM logs-endpoint.events.*, logs-nginx.access-*, logs-apache.access-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*, logs-cisco_asa.log-*
| WHERE @timestamp > NOW() - 60 days
| EVAL src = REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1"),
       dst = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1"),
       sha256 = COALESCE(process.hash.sha256, file.hash.sha256)
| WHERE src IN ("185.158.138[.]61", "176.62.228[.]75", "87.249.157[.]194", "191.243.36[.]45",
    "188.75.131[.]212", "194.36.247[.]72", "94.41.172[.]145", "45.140.95[.]100", "84.245.108[.]83", "5.34.137[.]24",
    "109.120.37[.]30", "193.86.97[.]87", "62.182.112[.]119", "185.160.21[.]61", "91.103.248[.]111", "190.47.106[.]10")
  OR dst IN ("185.158.138[.]61", "176.62.228[.]75", "87.249.157[.]194", "191.243.36[.]45")
  OR sha256 IN (
    "c59053319aa771d12b186486c2014d0516992d57dde903623a21e48a2d0e2f02",
    "5f884c17de8b35d43626732767e912896fc6f6262321f8ae216ebe01dc487d53",
    "bf6f3687b89cf84e394fe74b924f9768a371077ccce650b97a58b6b8cb08eade",
    "1a4ab343954ecb51d7509eaa3fa9376fb1f1a7ed0a33b1fc45a5e73b915df79d",
    "a61428195b6b9e90cdcd586350600b467973b535ced738757a6639b06cc01c40",
    "f0b769a379e487937ad3d2304c6bef488e8c21d2d386e877c01bc380f3d833a4",
    "6907dbbc7a205bc5b8ca336a58881b563de762a818d995bb72fdd7891a268e39")
| STATS events = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, src, dst, sha256
| SORT first_seen
```

**False positives and tuning.** The query defangs the log value before it compares, so you can paste it as it is. Addresses change hands, so check the date of a match against `first_seen` in `iocs.csv`. The 12 dump addresses were [likely a rotating pool][1] and are only matched as sources.

**Rating.** Confidence medium, noise low, cost high.

## Triage

1. List the modules on the site and look for `edge_metrics` or any module you did not install. Check each controller for `shell_exec`, `exec`, `system` or `passthru`.
2. Search the web logs for the module's routes and for `c=` parameters, and note every source address.
3. Look for new folders in the web root, an `.htaccess` that rewrites to `index.php`, and a hidden `.d` folder with `ev.jsonl`. Copy them before you change anything.
4. Check the home directory of the web user for `svc-relay-*`, `svc-diag-*.py` and `svc-out-*.log`, and look for a running tunnel client.
5. In Microsoft 365 and Entra ID, review sign-ins for the users who may have received the lure link.
6. Review Drupal administrator logins and reset the account that installed the module.

## Containment

1. Treat every secret the worker could read as stolen: database passwords, `hash_salt`, SMTP and OAuth secrets, and the cloud role.
2. Block the domains and addresses in [iocs.csv](iocs.csv) at DNS, the proxy and the firewall.
3. Add the file hashes in [iocs.csv](iocs.csv) to the block list of your endpoint protection.

## Hardening

- Require MFA for every Drupal administrator and limit the admin pages by address or VPN, as [Huntress advises][1].
- Turn off module installation from the web interface in production and deploy code through a pipeline.
- Add `shell_exec` and similar functions to `disable_functions` in `php.ini` unless an application needs them.
- Run PHP as a low-privilege user without sudo rights, and move off PHP 7.0, which no longer gets security fixes.
- Require the token-based metadata service and limit which processes can reach it.
- Block outbound connections from the web server except to the hosts it needs.

## References

1. [Drupal Webshell Attack Stands Up Microsoft 365 Phishing Page on Victim's Site][1], Huntress, 2026-12-09

[1]: https://www.huntress.com/blog/drupal-webshell-attack
