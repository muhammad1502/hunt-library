# Cacti login check skipped on nginx, with public exploit code and no fix

2026-12-27

**Severity: critical.** Anyone who can reach an exposed server can create an administrator, exploit code is public and no fixed release exists.

## What happened

On 27 December 2026 the Cacti project published an advisory for a flaw that lets a stranger [create an administrator account without a login][1]. Cacti skips its login check for `logout.php` and `auth_changepassword.php`, and it [reads the page name from the end of the script name][1], which the address can control. A request for `/cacti/user_admin.php/logout.php/` therefore [runs the user administration page as if it were the logout page][1]. The advisory includes a proof of concept script and [lists no patched version][1]. Brandefense found [no confirmed attacks][2] as of 28 December.

## Who is at risk

- Cacti [1.2.0 to 1.2.31 and the develop branch][1], when nginx passes requests to PHP-FPM without checking that the PHP file exists.
- Servers built from the packaged PHP configuration of Rocky 9, which the reporter [tested and found open][1]. The same text ships in the Fedora, CentOS Stream and Alma packages.
- Sites where the packaged default nginx server [stays active on the same web root][2] next to a custom Cacti server block.
- Not affected, per the advisory: nginx with a file check, PHP with `cgi.fix_pathinfo=0`, and the [EPEL package 1.2.30-2.el9 with its own nginx file][1].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1190 | Exploit Public-Facing Application | Crafted address that runs an admin page without a login |
| T1136.001 | Create Account: Local Account | New Cacti administrator created through the user form |
| T1552 | Unsecured Credentials | SNMP community string read from a device page |

## IOCs

The two addresses from the advisory are in [iocs.csv](iocs.csv). The [proof of concept][1] names its accounts `marker_` followed by random hex, for example `marker_da265cb3`. No attacker addresses or files have been published.

## Hunts

### H1: Cacti page requested under a script name that skips the login check

**Hypothesis.** An attacker asks for an admin page and adds `logout.php` or `auth_changepassword.php` to the end of the path, so Cacti skips the login check.

**Data source.** Web server access logs from nginx, a proxy in front of it, or packet capture. Fields: `url.path`, `http.request.method`, `http.response.status_code`, `source.ip`. The advisory gives [`/cacti/user_admin.php/logout.php/` and `/cacti/host.php/logout.php/`][1] as working addresses.

```esql
FROM logs-nginx.access-*, logs-apache.access-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(url.path)
| WHERE path RLIKE """.*\.php/(.*/)?(logout|auth_changepassword)\.php(/.*)?"""
| EVAL signal = CASE(
    path RLIKE """.*/user_admin\.php/.*""" AND http.request.method == "POST", "user form sent without a login",
    path RLIKE """.*/host\.php/.*""", "device page opened without a login",
    "page requested under a name that skips the login check"),
    answered = CASE(http.response.status_code >= 200 AND http.response.status_code < 400, 1, 0)
| STATS requests = COUNT(*), answered = SUM(answered), signals = VALUES(signal), paths = VALUES(url.path), methods = VALUES(http.request.method),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, source.ip
| SORT answered DESC, first_seen
```

```kql
url.path : (*.php/logout.php* or *.php/auth_changepassword.php*)
```

Sigma: [h1_cacti_login_check_bypass_path.yml](sigma/h1_cacti_login_check_bypass_path.yml)

**False positives and tuning.** Normal Cacti use never puts one script name after another, so a hit is a test or an attack. Scanners will try this on servers that are not exposed. The `answered` column counts replies with a status under 400. A 404 means nginx has the file check. A POST to `user_admin.php` that was answered needs a look at the user list today.

**Rating.** Confidence high, noise low, cost high.

### H2: Client that used the bypass also posts to normal Cacti pages

**Hypothesis.** After creating an account through the bypass, the attacker signs in with it from the same address and works in the console.

**Data source.** The same web logs. Fields: `url.path`, `http.request.method`, `http.response.status_code`, `source.ip`. The proof of concept [adds an account and then signs in with it][1].

```esql
FROM logs-nginx.access-*, logs-apache.access-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(url.path)
| EVAL bypass = CASE(path RLIKE """.*\.php/(.*/)?(logout|auth_changepassword)\.php(/.*)?""" AND http.response.status_code < 400, 1, 0)
| EVAL normal_post = CASE(bypass == 0 AND http.request.method == "POST" AND path RLIKE """.*\.php""" AND http.response.status_code < 400, 1, 0),
       normal_page = CASE(bypass == 0 AND path RLIKE """.*\.php""", url.path, null)
| STATS bypass_requests = SUM(bypass), normal_posts = SUM(normal_post), pages = VALUES(normal_page),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, source.ip
| WHERE bypass_requests > 0 AND normal_posts > 0
| SORT first_seen
```

**False positives and tuning.** This needs both steps from one address, so an attacker who changes address between them is missed. Use H1 for that case. An internal security test shows up here too. Compare the time with the creation of new Cacti users.

**Rating.** Confidence high, noise low, cost high.

## Triage

1. On the Cacti server run `nginx -T` and read every PHP location. A location without a file check, or a default server on the Cacti web root, means the server is exposed.
2. List all Cacti users and their rights. Look for accounts you cannot explain, above all names that start with `marker_`.
3. For each H1 hit, note the status code and the method. Answered POST requests to `user_admin.php` come first.
4. Check the Cacti log and the user table for changes to users, devices and settings after the first hit.
5. If a device page was read through the bypass, treat the SNMP community string of that device as known to the attacker.

## Containment

1. Add the file check from the advisory to every nginx PHP location and reload nginx: `if (!-f $document_root$fastcgi_script_name) { return 404; }`.
2. Remove or disable the packaged default server that shares the Cacti web root.
3. Delete unknown accounts and reset the passwords of all Cacti administrators.
4. Change SNMP community strings and any device credentials stored in Cacti if H1 shows an answered request.

## Hardening

- Allow access to the Cacti console only from a VPN or trusted networks.
- Set `cgi.fix_pathinfo=0` in the running PHP-FPM configuration, which the advisory lists as [a closed configuration][1].
- Install the fixed Cacti release once the project publishes one. Until then the nginx change is the only protection.
- Send nginx access logs to your log platform so that H1 can run on a schedule.

## References

1. [Cacti 1.2.31 and develop: a stranger without a login creates an administrator account (nginx without a file check)][1], Cacti, 2026-12-27
2. [Cacti nginx PHP-FPM Authentication Bypass][2], Brandefense, 2026-12-28

[1]: https://github.com/Cacti/cacti/security/advisories/GHSA-qpc4-4j9q-wc9g
[2]: https://brandefense.io/security-news/cacti-nginx-php-fpm-authentication-bypass/
