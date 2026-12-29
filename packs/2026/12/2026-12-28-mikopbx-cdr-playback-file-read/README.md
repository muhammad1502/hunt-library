# MikoPBX call recording endpoint read without a login to steal SIP credentials

2026-12-28

**Severity: high.** Attackers already read files from exposed phone systems without a login, and no stable release has the fix.

## What happened

On 28 December 2026 VulnCheck published an advisory for a path traversal in the [call recording playback endpoint of MikoPBX][1], an open source phone system. The nginx rule for `/pbxcore/api/cdr/v2/playback` checks the `view` parameter and then [removes the document root from it][2], so a blocked path can form again after the check. A stranger without a login can [read any file on the appliance][1], including `/etc/passwd` and the `mikopbx.db` database that holds SIP trunk and extension credentials. VulnCheck first saw [exploitation evidence on 19 December 2026][1], nine days before the advisory. The fix is a [commit on the develop branch][1], and news reporting found [no stable release that includes it][3].

## Who is at risk

- [MikoPBX through 2026.11.1][1], when a stranger can reach the web interface.
- Servers that already have the fixes for two earlier advisories, because [this flaw bypasses both][2].
- Every SIP trunk and extension on an exposed server, since the [database with their credentials][1] can be read.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1190 | Exploit Public-Facing Application | Crafted `view` parameter sent to the playback endpoint without a login |
| T1552.001 | Unsecured Credentials: Credentials In Files | SIP trunk and extension credentials read from `mikopbx.db` |

## IOCs

The endpoint from the advisory is in [iocs.csv](iocs.csv). VulnCheck has [not named attackers or published their addresses][1], and no example request is public for this flaw.

## Hunts

### H1: Playback request that names a system file, the database or a parent folder

**Hypothesis.** An attacker sends a `view` parameter to the playback endpoint that points at `/etc/passwd`, `mikopbx.db` or a folder above the recordings.

**Data source.** Web server access logs from the nginx on the appliance, a proxy in front of it, or packet capture. Fields: `url.path`, `url.query`, `http.response.status_code`, `source.ip`. The advisory names the [endpoint, the parameter and the two files][1].

```esql
FROM logs-nginx.access-*, logs-apache.access-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(url.path), query = TO_LOWER(COALESCE(url.query, url.original, ""))
| WHERE path LIKE "*/pbxcore/api/cdr/v2/playback*"
| EVAL signal = CASE(
    query RLIKE """.*(mikopbx\.db|passwd|shadow).*""", "names the configuration database or a system file",
    query RLIKE """.*(\.\.|%2e%2e|%252e).*""", "has a parent folder sequence",
    null),
    answered = CASE(http.response.status_code >= 200 AND http.response.status_code < 400, 1, 0)
| WHERE signal IS NOT NULL
| STATS requests = COUNT(*), answered = SUM(answered), signals = VALUES(signal), queries = VALUES(url.query),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, source.ip
| SORT answered DESC, first_seen
```

```kql
url.path : */pbxcore/api/cdr/v2/playback* and url.query : (*mikopbx.db* or *passwd* or *shadow* or *..* or *%2e%2e* or *%252e*)
```

Sigma: [h1_mikopbx_playback_file_read.yml](sigma/h1_mikopbx_playback_file_read.yml)

**False positives and tuning.** A recording path has no reason to name a password file or the database, so a hit is a test or an attack. The flaw works because the server removes text from the path after its check, so a real attack can split the words this hunt looks for. H2 covers that case. The hunt needs the web access log of the appliance in your log platform.

**Rating.** Confidence high, noise low, cost high.

### H2: Client that asks for the playback endpoint and nothing else

**Hypothesis.** An attacker without a login goes straight to the playback endpoint, while an administrator reaches it only from inside the admin panel after loading other pages.

**Data source.** The same web logs. Fields: `url.path`, `url.query`, `http.response.status_code`, `source.ip`. The flaw [needs no login][1], so the attacker has no reason to load any other page.

```esql
FROM logs-nginx.access-*, logs-apache.access-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(url.path)
| EVAL playback = CASE(path LIKE "*/pbxcore/api/cdr/v2/playback*", 1, 0)
| EVAL answered = CASE(playback == 1 AND http.response.status_code >= 200 AND http.response.status_code < 400, 1, 0),
       query = CASE(playback == 1, url.query, null)
| STATS playback_requests = SUM(playback), answered = SUM(answered), other_requests = SUM(1 - playback), queries = VALUES(query),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, source.ip
| WHERE playback_requests > 0 AND other_requests == 0
| SORT answered DESC, first_seen
```

**False positives and tuning.** A call centre tool or a script that downloads recordings through this endpoint looks the same. Read the `queries` column: a recording path is normal, anything else is not. An address that returns here after a first visit elsewhere is missed, so start with requests since 19 December and review the rest by hand on a small server.

**Rating.** Confidence medium, noise low, cost high.

## Triage

1. Check the MikoPBX version. Every release through 2026.11.1 is affected.
2. Check whether the web interface answers from the internet.
3. For each hit, read the full query string and the status code. An answered request for a file that is not a recording means the file was read.
4. If the database could have been read, treat every SIP trunk, extension and administrator password in it as known to the attacker.
5. Review call records and the provider's bill for calls you cannot explain since 19 December.

## Containment

1. Limit the web interface to a VPN or trusted addresses.
2. If it must stay reachable, block `/pbxcore/api/cdr/v2/playback` at a reverse proxy. Playing recordings in the admin panel may stop working.
3. Change SIP trunk, extension and administrator passwords on any server that was exposed. An update does not take back a stolen password.
4. Ask the SIP provider to limit calls to costly destinations until the passwords are changed.

## Hardening

- Install the next stable MikoPBX release that includes the fix once it ships.
- Keep the web interface of a phone system off the internet.
- Send the appliance's web access log to your log platform so these hunts can run on a schedule.
- Allow SIP registration only from the addresses your phones and trunks use.

## References

1. [MikoPBX <= 2026.11.1 Unauthenticated Path Traversal via CDR v2 Playback Endpoint][1], VulnCheck, 2026-12-28
2. [NVD record for CVE-2026-160790][2], NIST National Vulnerability Database, 2026-12-28
3. [MikoPBX Vulnerability CVE-2026-160790 Exploited in the Wild][3], Daily CyberSecurity, 2026-12-29

[1]: https://www.vulncheck.com/advisories/mikopbx-2026.11.1-unauthenticated-path-traversal-via-cdr-v2-playback-endpoint
[2]: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-160790
[3]: https://securityonline.info/mikopbx-vulnerability-cve-2026-160790/
