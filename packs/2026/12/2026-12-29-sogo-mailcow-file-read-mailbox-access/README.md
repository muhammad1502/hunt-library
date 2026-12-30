# SOGo webmail flaw in mailcow gives strangers a key to every mailbox

2026-12-29

**Severity: critical.** Attackers already use it without a login, SOGo is on by default in mailcow, and SOGo itself has no fixed release.

## What happened

SOPE, the web framework under the SOGo webmail, has a path traversal that lets a stranger [read any file the SOGo process can read][1]. Its resource handler takes names from the request path and [does not reject encoded `..`, `/` or `\` sequences][1]. In mailcow those files hold [credentials that give access to every mailbox][1]. The mailcow maintainers [reported active attacks][2] and fixed the flaw in release 2026-12b on 28 December 2026. The release notes give [no details of the attacks and no indicators][3], so the hunts are built from the flaw and the published filter rules.

## Who is at risk

- Every [mailcow server before 2026-12b][1] with SOGo turned on, which is [the default][2].
- Other SOGo servers [through 5.12.14][1]. SOGo had [no release with the fix][3] on 29 December.
- Servers that look updated: the vulnerable and the fixed image [both report SOGo 5.12.14][2]. Only the image tag shows the difference.
- Servers with a master password set by hand in `mailcow.conf`, because that password [keeps working from any address][3] after the update.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1190 | Exploit Public-Facing Application | Encoded path traversal sent to the SOGo web interface |
| T1552.001 | Unsecured Credentials: Credentials In Files | Mail store credentials read from files in the SOGo container |
| T1078 | Valid Accounts | Master credential used to sign in as any mailbox |
| T1114.002 | Email Collection: Remote Email Collection | Mail read from the server over IMAP |

## IOCs

No attacker addresses, files or example requests are public, so [iocs.csv](iocs.csv) has no rows. The release notes [give no indicators to check logs against][3].

## Hunts

### H1: Web request with an encoded path traversal sent to a mail server

**Hypothesis.** An attacker hides parent folder steps in the request path with encoding, to make SOGo return a file from outside its resource folders.

**Data source.** Access logs of the nginx in front of SOGo, or packet capture. Fields: `url.original`, `url.path`, `http.response.status_code`, `source.ip`. NVD names [encoded `..`, `/` and `\` sequences][1]. The mailcow filter rules also block [null bytes and an encoded slash in the first part of the path][3].

```esql
FROM logs-nginx.access-*, logs-apache.access-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 30 days
| EVAL raw = TO_LOWER(COALESCE(url.original, url.path))
| EVAL path = REPLACE(REPLACE(raw, """\?.*$""", ""), """^https?://[^/]+""", "")
| EVAL signal = CASE(
    path RLIKE """.*(/|%2f|%252f)(\.|%2e|%252e){2}(/|%2f|%252f|;).*""", "parent folder step",
    path RLIKE """.*(\\|%5c|%255c|%00).*""", "backslash or null byte",
    path RLIKE """/*[^/]*(%2f|%252f).*""", "encoded slash in the first part of the path",
    null),
    answered = CASE(http.response.status_code == 200, 1, 0),
    names_sogo = CASE(path LIKE "*sogo*" OR path LIKE "*webserverresources*", 1, 0)
| WHERE signal IS NOT NULL
| STATS requests = COUNT(*), answered = SUM(answered), names_sogo = MAX(names_sogo), signals = VALUES(signal), paths = VALUES(path),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, source.ip
| SORT names_sogo DESC, answered DESC, first_seen
```

```kql
url.path : (*/../* or *..%2f* or *..%2F* or *%2e%2e* or *%2E%2E* or *%252e* or *%252E* or *%5c* or *%5C* or *%255c* or *%255C* or *%00*)
```

Sigma: [h1_sogo_encoded_path_traversal.yml](sigma/h1_sogo_encoded_path_traversal.yml)

**False positives and tuning.** Scanners send such paths to every web server, so limit `host.name` to your mail servers. Rows with `names_sogo` and `answered` above 0 come first: the server returned something. Compare the response size with a normal error page. In mailcow, nginx logs to the container output, so collect the Docker logs with the nginx integration.

**Rating.** Confidence medium, noise medium, cost high.

### H2: One outside address signs in to many mailboxes

**Hypothesis.** An attacker with the master credential opens one mailbox after another from the same address.

**Data source.** Dovecot login lines from container logs or syslog. Field: `message`. By default Dovecot writes [the user and the remote address (`rip`)][4] for each login. A Dovecot master user can [sign in as any mailbox][3].

```esql
FROM logs-docker.container_logs-*, logs-system.syslog-*
| WHERE @timestamp > NOW() - 30 days
| WHERE message LIKE "*-login: *user=<*rip=*"
| GROK message """%{WORD:service}-login: (Login|Logged in): user=<%{DATA:mailbox}>.* rip=%{IP:client}"""
| WHERE mailbox IS NOT NULL AND client IS NOT NULL
| EVAL client_ip = TO_IP(client), mailbox = TO_LOWER(mailbox)
| WHERE NOT CIDR_MATCH(client_ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fe80::/10", "fc00::/7")
| STATS mailboxes = COUNT_DISTINCT(mailbox), logins = COUNT(*), names = VALUES(mailbox), services = VALUES(service),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, client_ip
| WHERE mailboxes >= 5
| SORT mailboxes DESC
```

**False positives and tuning.** An office behind one public address, a mail migration or a backup service also opens many mailboxes. Exclude those addresses, then raise or lower the limit of five. SOGo signs in from the container network, which the query leaves out, so mail read through SOGo itself is not seen here.

**Rating.** Confidence medium, noise medium, cost medium.

## Triage

1. Check the image tags. [`sogo:5.12.14-2` and `dovecot:2.3.21.1-7`][2] are fixed, `sogo:5.12.14-1` and `dovecot:2.3.21.1-6` are not.
2. Copy the nginx, SOGo and Dovecot logs before you update, because new containers start with empty logs.
3. For each H1 hit with status 200, look at the response size and what the same address did next.
4. Look for H2 hits from the same address or in the hours after an H1 hit.
5. Search back to 9 December. The patches were [public in the source code from that day][2], 19 days before the mailcow release.

## Containment

1. Update to mailcow 2026-12b with `./update.sh` and [confirm the image tags][2].
2. If `DOVECOT_MASTER_PASS` is set by hand, [change it after the update][2]. mailcow makes a new internal credential [each time Dovecot restarts][3].
3. If you cannot update, set [`SKIP_SOGO=y`][2] in `mailcow.conf`. This turns off webmail, CalDAV, CardDAV and ActiveSync.
4. On other SOGo servers, take the web interface off the internet or block encoded traversal at the proxy until a fixed release exists.
5. If H1 and H2 both hit, treat every mailbox as read. Reset passwords, including those sent by mail to other services.

## Hardening

- Limit webmail to a VPN or known addresses where users allow it.
- Do not set a fixed Dovecot master password unless you need one.
- Reject encoded backslashes, null bytes and parent folder steps at the reverse proxy for all mail hosts.
- Send nginx and Dovecot container logs to your log platform, so an update does not remove the evidence.

## References

1. [NVD record for CVE-2026-160795][1], NIST National Vulnerability Database, 2026-12-29
2. [Actively Exploited SOGo Flaw in mailcow Exposes Every Mailbox on the Server (CVE-2026-160795)][2], Orca Security, 2026-12-29
3. [mailcow Warns of Attacks Targeting SOGo Flaw That Can Expose Every Mailbox on a Server][3], The Hacker News, 2026-12-29
4. [Dovecot Core Settings][4], Dovecot, undated

[1]: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-160795
[2]: https://orca.security/resources/blog/actively-exploited-sogo-flaw-in-mailcow-exposes-every-mailbox-on-the-server-cve-2026-160795/
[3]: https://thehackernews.com/2026/12/mailcow-warns-of-attacks-targeting-sogo.html
[4]: https://doc.dovecot.org/2.3/settings/core/
