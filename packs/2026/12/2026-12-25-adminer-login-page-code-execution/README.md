# Adminer login page runs code for anyone who can open it

2026-12-25

**Severity: critical.** Code execution without a login, a public proof of concept, and Docker image tags that still ship an affected version.

## What happened

On 25 December 2026 the maintainer of Adminer, a database tool that ships as one PHP file, published an advisory for [code execution by anyone who can open the login page][1]. Adminer connects to a database server that the visitor names [before it checks any login][1]. The PostgreSQL PDO driver does not reject a NUL byte in the database name, so text from the request [reaches the connection options and makes OpenSSL load a library][1] that the attacker uploaded. Version 6.3.4 fixes it, and the advisory [includes a full proof of concept][1]. The Cloud Security Alliance found the official Docker image [still on 6.3.2 hours after the fix][2], and knew of [no attacks on real installations][2] when it published.

## Who is at risk

- Every Adminer [up to 6.3.3][1] with the `pdo_pgsql` extension, even when it is only used for MySQL. The official 5.x and 6.x Docker images [include that extension][2].
- Servers that can open outbound connections, have a temporary folder that is not mounted `noexec`, and use [OpenSSL 3.x with engine support][1].
- Containers started from the `5` and `5.5.1` image tags, which [still resolve to an affected version][2] with no fixed 5.x release listed.
- Sites that rely on the `login-ip` plugin. It [did not stop the attack][1] in the reporter's test.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1190 | Exploit Public-Facing Application | Login request with a NUL byte in the database name |
| T1129 | Shared Modules | OpenSSL loads the attacker's library inside the PHP process |
| T1565.001 | Data Manipulation: Stored Data Manipulation | Web server user can rewrite Adminer to capture database logins |

## IOCs

The only published artifact is the marker file of the proof of concept, in [iocs.csv](iocs.csv). The advisory says an attack shows in the access log as [`db=...%00` with `sslkey` in `username`][1]. No attacker addresses or hashes have been published.

## Hunts

### H1: Adminer request with a NUL byte in the database name

**Hypothesis.** An attacker sends a login request with an encoded NUL byte in `db`, and connection options such as `sslkey` hidden in `username`.

**Data source.** Web server access logs. Fields: `url.query`, `url.path`, `http.request.method`, `source.ip`. The advisory names [`db=...%00` with `sslkey` in `username`][1] as the trace in the access log.

```esql
FROM logs-apache.access-*, logs-nginx.access-*, logs-iis.access-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 60 days
| EVAL query = TO_LOWER(url.query)
| WHERE query RLIKE """(.*\&)?db=[^\&]*%00.*"""
| EVAL option_in_username = CASE(query RLIKE """.*username=[^\&]*ssl(key|cert|mode).*""", 1, 0),
       answered = CASE(http.response.status_code >= 200 AND http.response.status_code < 400, 1, 0)
| STATS requests = COUNT(*), option_in_username = MAX(option_in_username), answered = SUM(answered), methods = VALUES(http.request.method),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, source.ip, url.path
| SORT option_in_username DESC, first_seen
```

```kql
url.query : *db=*%00*
```

Sigma: [h1_adminer_nul_byte_database_name.yml](sigma/h1_adminer_nul_byte_database_name.yml)

**False positives and tuning.** Scanners put NUL bytes in parameters of every site. Check that `url.path` is an Adminer page. Rows with `option_in_username` set to 1 match the published request and come first. The query needs the raw query string. If your pipeline decodes it, search for the decoded byte instead.

**Rating.** Confidence high, noise low, cost high.

### H2: Adminer script changed, or the marker file of the public proof of concept

**Hypothesis.** Code that runs as the web server user rewrites Adminer to collect the database logins of later visitors, or a tester leaves the marker file behind.

**Data source.** File events from Elastic Defend or file integrity monitoring. Fields: `file.path`, `event.action`, `process.name`. In the official Docker image the web server user [owns the web root and can change Adminer][1]. The proof of concept writes [`/tmp/visitor-was-here`][1].

```esql
FROM logs-endpoint.events.file-*, logs-fim.event-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(file.path), action = COALESCE(TO_LOWER(MV_CONCAT(event.action, ",")), ""), writer = COALESCE(TO_LOWER(process.name), "")
| WHERE NOT action LIKE "*delet*"
| EVAL signal = CASE(
    path == "/tmp/visitor-was-here", "marker file of the public proof of concept",
    path RLIKE """.*/adminer[^/]*\.php""" AND writer RLIKE """(php.*|apache2|httpd|nginx|frankenphp|sh|bash|dash)""", "Adminer script written by the web server",
    path RLIKE """.*/adminer[^/]*\.php""", "Adminer script changed",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), files = VALUES(file.path), writers = VALUES(process.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.path : ("/tmp/visitor-was-here" or */adminer*.php) and not event.action : (deletion or deleted)
```

**False positives and tuning.** Upgrades and image builds also write the Adminer file, so compare the time with your change records. A write by a PHP or web server process has no normal reason. The query only finds copies with `adminer` in the file name. Add the name you use if you renamed it.

**Rating.** Confidence medium, noise low, cost medium.

### H3: PHP or web server process connects to an outside address on a port that is not web or DNS

**Hypothesis.** During the attack the PHP process connects to a fake PostgreSQL server that the attacker runs on the internet.

**Data source.** Endpoint network events. Fields: `process.name`, `destination.ip`, `destination.port`. The attack needs the server to [connect out to a host of the attacker][1], and the proof of concept listens on TCP port 15432.

```esql
FROM logs-endpoint.events.network-*
| WHERE @timestamp > NOW() - 60 days AND destination.ip IS NOT NULL
| EVAL name = TO_LOWER(process.name)
| WHERE name RLIKE """(php.*|apache2|httpd|frankenphp)"""
  AND NOT CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fe80::/10", "fc00::/7")
  AND NOT destination.port IN (80, 443, 53)
| STATS connections = COUNT(*), ports = VALUES(destination.port), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
        BY host.name, process.name, destination.ip
| SORT first_seen DESC
```

```kql
process.name : (php* or apache2 or httpd or frankenphp) and destination.ip : * and not destination.ip : ("10.0.0.0/8" or "172.16.0.0/12" or "192.168.0.0/16" or "127.0.0.0/8" or "169.254.0.0/16" or "fe80::/10" or "fc00::/7" or "::1") and not destination.port : (80 or 443 or 53)
```

**False positives and tuning.** PHP applications call mail servers, cloud databases and payment services on other ports. Exclude the addresses you can explain. On a host that only runs Adminer for internal databases, any hit needs a look.

**Rating.** Confidence medium, noise medium, cost high.

## Triage

1. Find every copy of Adminer, also outside containers, and read the version that really runs. Do not trust the image tag.
2. Search the access logs of each one with H1, as far back as the logs go.
3. Compare each Adminer file with a clean copy of the same version.
4. For a hit, list the database logins typed into that Adminer since then and the databases it can reach on the network.
5. Check the temporary folder and the web root for files you cannot explain.

## Containment

1. Upgrade to [6.3.4][1]. For containers, pull the image and create the container again, because a pull alone leaves the old one running.
2. Until then put HTTP authentication in front of Adminer, which the advisory lists as an [untested mitigation][1], or take it offline.
3. If H1 shows an answered request before the upgrade, treat the host as compromised and rebuild it.
4. Change every database password that was entered through an exposed Adminer.

## Hardening

- Run Adminer only when needed, behind a VPN or single sign-on, never open to the internet.
- Block outbound connections from the Adminer host except to the databases it manages.
- Mount temporary folders `noexec` and remove `pdo_pgsql` where PostgreSQL is not used.
- Pin container images by digest to a build you checked, and move off the 5.x tags.

## References

1. [Anyone who can open the login page can run code on the server (PDO PostgreSQL, NUL byte in db)][1], Adminer, 2026-12-25
2. [Adminer Pre-Auth RCE and the Official Docker Image Lag][2], Cloud Security Alliance Labs, 2026-12-27

[1]: https://github.com/vrana/adminer/security/advisories/GHSA-ppcf-545x-q33p
[2]: https://labs.cloudsecurityalliance.org/research/csa-research-note-adminer-preauth-rce-official-image-lag-202/
