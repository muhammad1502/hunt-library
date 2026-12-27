# WordPress upload plugins mass exploited from a university firewall to plant the Alfa Team webshell

2026-12-23

**Severity: high.** No login is needed and more than 350,000 sites were scanned, but only six sites are known to have ended up with a working webshell.

## What happened

Censys found an operator [attacking WordPress file-upload plugins][1] from a firewall that belongs to an Indonesian university. From 22 December 2026 the firewall [served the operator's working folder, webshells and callback listeners][1]. The scripts [name 14 CVEs from 2026][1] in 13 plugins and WordPress core, and no attack needs a login. One scan [covered 351,366 sites][1], but a webshell answered on only six sites, and many targets ran patched versions. The payload is always the [Alfa Team webshell][1], renamed and given a new hash on each run. Censys does not name the operator.

## Who is at risk

- Sites with Ninja Forms File Uploads [up to 3.3.26][2]. This attack [placed a webshell on two sites][1].
- Sites with Drag and Drop Multiple File Upload for Contact Form 7 [up to version 1.3.9.7][3].
- Sites with Podlove Podcast Publisher [up to 4.5.1][4].
- Sites with Forminator [up to 1.56.1][5], or Elementor Pro [up to 4.2.1][6] with a public file upload form.
- Sites with Locate and Filter, which was [attacked through a flaw with no CVE][1].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1595.002 | Active Scanning: Vulnerability Scanning | Mass checks for plugin files and upload forms |
| T1584.004 | Compromise Infrastructure: Server | Attacks run from a university firewall |
| T1190 | Exploit Public-Facing Application | Upload requests to public plugin endpoints |
| T1505.003 | Server Software Component: Web Shell | Alfa Team webshell in upload and cache folders |
| T1036.008 | Masquerading: Masquerade File Type | Webshell behind a GIF header |
| T1027 | Obfuscated Files or Information | Random comment changes the file hash on each run |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | `id; uname -a` run through Locate and Filter |
| T1105 | Ingress Tool Transfer | Webshell fetched with wget or curl |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. They come from [Censys][1]. The hashes help little, because [each run changes the file][1]. File paths and names are the better lead.

## Hunts

### H1: Request for a script inside a WordPress upload or cache folder

**Hypothesis.** The operator uploads a webshell through a plugin and then opens it in the folder where the plugin stored it.

**Data source.** Web server logs or HTTP traffic. Fields: `url.path`, `http.response.status_code`, `source.ip`. The known paths are in [the Censys list of files and folders][1]. The Elementor Pro folder and its 13-character file name come from [Patchstack][6].

```esql
FROM logs-apache.access-*, logs-nginx.access-*, logs-iis.access-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(url.path)
| WHERE path RLIKE """.*/wp-content/(uploads|cache)/.*\.(php[0-9]?|phtml|phar)\.?"""
  AND NOT path RLIKE """.*/index\.php"""
  AND http.response.status_code >= 200 AND http.response.status_code < 300
| EVAL known_pattern = CASE(path RLIKE """.*/(ninja-forms/tmp/[^/]+\.(phtml|phar)|wp_dndcf7_uploads/.*2mg[^/]*|cache/podlove/[0-9a-f]{2}/[0-9a-f]+/[^/]+_original\.php|(locateandfilter-cache|pif_temp)/[^/]+|2mg[^/]*|forminator/.+/uploads/[^/]+\.php|elementor/forms/[0-9a-f]{13}\.php)""", 1, 0)
| STATS requests = COUNT(*), known_pattern = MAX(known_pattern), methods = VALUES(http.request.method), clients = COUNT_DISTINCT(source.ip),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, url.path
| SORT known_pattern DESC, first_seen
```

```kql
url.path : (*/wp-content/uploads/*.php* or */wp-content/uploads/*.PHP* or */wp-content/uploads/*.phtml* or */wp-content/uploads/*.PHTML* or */wp-content/uploads/*.phar* or */wp-content/cache/*.php*) and http.response.status_code >= 200 and http.response.status_code < 300 and not url.path : */index.php
```

Sigma: [h1_wordpress_upload_folder_script_request.yml](sigma/h1_wordpress_upload_folder_script_request.yml)

**False positives and tuning.** These folders should hold media and data, not scripts. A few plugins do run their own script there, so exclude the exact path after you read the file. Rows with `known_pattern` set to 1 fit a published path and come first. The Sigma rule does not check the response status.

**Rating.** Confidence high, noise low, cost high.

### H2: Script or .htaccess file written where WordPress keeps uploads

**Hypothesis.** The exploit leaves a PHP file in an upload folder, an `.htaccess` file that turns PHP back on, or a copy in `wp-content` that the plugin does not clean up.

**Data source.** File events from Elastic Defend or File Integrity Monitoring. Fields: `file.path`, `event.action`, `process.name`. Censys describes [the `.htaccess` upload and the second copy][1].

```esql
FROM logs-endpoint.events.file-*, logs-fim.event-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = REPLACE(TO_LOWER(file.path), """\\""", "/"), action = COALESCE(TO_LOWER(MV_CONCAT(event.action, ",")), "")
| WHERE path LIKE "*/wp-content/*" AND NOT action LIKE "*delet*"
| EVAL signal = CASE(
    path RLIKE """.*/wp-content/(uploads|cache)/.*/\.htaccess""", "htaccess in an upload folder",
    path RLIKE """.*/index\.php""", null,
    path RLIKE """.*/wp-content/2mg[^/]*""", "webshell copy in wp-content",
    path RLIKE """.*/wp-content/(uploads|cache)/.*\.(php[0-9]?|phtml|phar)\.?""", "script in an upload or cache folder",
    path RLIKE """.*/wp-content/[^/]+\.php""" AND NOT path RLIKE """.*/(advanced-cache|object-cache|db|db-error|sunrise|maintenance|install|php-error|fatal-error-handler|blog-deleted|blog-inactive|blog-suspended)\.php""", "unknown script in the root of wp-content",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), files = VALUES(file.path), writers = VALUES(process.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.path : (*wp-content*uploads*.php* or *wp-content*uploads*.phtml or *wp-content*uploads*.PHTML or *wp-content*uploads*.phar or *wp-content*uploads*.htaccess or *wp-content*cache*podlove*.php or *wp-content*2mg*) and not file.path : *index.php and not event.action : (deletion or deleted)
```

**False positives and tuning.** Security and form plugins write an `.htaccess` file to block PHP in their folder. Read the file: the operator's version [allows access to PHP files][1]. The KQL version finds only the `2mg` names in the root of `wp-content` and only Podlove files in the cache folder, while the ES|QL version shows every unknown script there.

**Rating.** Confidence medium, noise medium, cost medium.

### H3: Web server or PHP process fingerprints the host or downloads a script

**Hypothesis.** The Locate and Filter attack runs system commands through PHP and then downloads the webshell.

**Data source.** Process events from Elastic Defend. Fields: `process.parent.name`, `process.command_line`. Censys lists [`id; uname -a`, `pwd; id -u` and a download with wget or curl][1].

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 60 days
| EVAL parent = TO_LOWER(process.parent.name), cmd = TO_LOWER(process.command_line)
| WHERE parent RLIKE """(php.*|lsphp.*|apache2|httpd|nginx|litespeed)"""
| EVAL signal = CASE(
    cmd RLIKE """.*id; *uname -a.*""" OR cmd RLIKE """.*pwd; *id -u.*""", "host check used by the operator",
    cmd RLIKE """.*(wget|curl) .*(2mg|\.php|\.phtml|/wp-content/).*""", "script downloaded by the web server",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line), parents = VALUES(parent),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
process.parent.name : (php* or lsphp* or apache2 or httpd or nginx or litespeed) and process.command_line : (*uname*-a* or *pwd*id*-u* or *wget*.php* or *curl*.php* or *wget*wp-content* or *curl*wp-content*)
```

Sigma: [h3_web_server_operator_host_check.yml](sigma/h3_web_server_operator_host_check.yml)

**False positives and tuning.** Some plugins call curl or wget to start their own cron script. Exclude the exact command line. The other upload attacks need no system command, so an empty result does not clear a site.

**Rating.** Confidence medium, noise low, cost medium.

### H4: Published addresses, domain and webshell hashes

**Hypothesis.** A site was scanned by the operator, fetched the webshell from the operator's server, or still holds a known copy.

**Data source.** Web, firewall, DNS, endpoint and file integrity logs. Fields: `source.ip`, `destination.ip`, `dns.question.name`, `file.hash.sha256`. All values come from [Censys][1].

```esql
FROM logs-apache.access-*, logs-nginx.access-*, logs-iis.access-*, logs-endpoint.events.*, logs-fim.event-*, logs-network_traffic.dns-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*, logs-cisco_asa.log-*
| WHERE @timestamp > NOW() - 60 days
| EVAL src = REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1"),
       dst = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1"),
       domain = REPLACE(TO_LOWER(dns.question.name), """\.([a-z]+)$""", "[.]$1"),
       sha256 = COALESCE(process.hash.sha256, file.hash.sha256)
| EVAL signal = CASE(
    dst IN ("103.69.197[.]43", "103.69.197[.]44"), "connection to the operator server",
    sha256 IN (
      "fb251ca7542ef8bd657cf4e4ce0051c6d8125b35bd2bb1530bd2e655bc357ced",
      "4489ee578d0c0237f1602a614a9b345d3183ccb38cecd73484e16f4fda35dfba",
      "7afac77ddaab72b419f98b14c541f5a8a81a1b2defb74624ebe68730f3f811a9",
      "5dfc8ddcee15a0375f2eded0b5afc61d5eb54cc644c4cc389e6bb920a73201b1",
      "e51420b2123f8ad0c15678630eac4e8052573844dd4a25a926a1628bf34fc73a",
      "5005e2ce793b50d3f57b1e8ad32450b2485c2c041ea6f68a41fc7bd70bfa3f0c"), "webshell hash",
    domain == "gabimaru[.]live", "webshell login page opened",
    src IN ("103.69.197[.]43", "103.69.197[.]44"), "request from the operator server",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), paths = VALUES(url.path), status = VALUES(http.response.status_code),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY signal, host.name, src, dst
| SORT signal, first_seen
```

**False positives and tuning.** A request from the operator's address alone is a scan, and most scans failed. A connection from your server to that address is far more serious. The domain hosts an image on the webshell login page, so the lookup comes from the computer of the person who opens the page, not from the web server. The firewall belongs to a university, so the addresses can return to normal use.

**Rating.** Confidence high, noise medium, cost high.

## Triage

1. List every WordPress site you run and the version of each plugin named above.
2. For a hit in H1, read the file. Look for `Solevisible/Alfa-Team`, a `Better Call Saul` login page or a GIF header followed by PHP code, all [described by Censys][1].
3. Search the other folders on the same site too. On one site the operator [kept a webshell in three locations][1].
4. Check the web log for a POST to the webshell. Requests after the first two checks, [30 seconds apart][1], suggest that someone used it.
5. Look for new administrator accounts. One script [asked for one through Sneeit Framework][1].

## Containment

1. Take the site offline or block access to the upload folders, and keep a copy of the files and logs.
2. Remove the webshell, its copies and any `.htaccess` file you did not create. Restore the site from a clean backup when you can.
3. Change the WordPress administrator passwords, the database password and the keys in `wp-config.php`.
4. Block the addresses in [iocs.csv](iocs.csv), in both directions.

## Hardening

- Update the plugins: Ninja Forms File Uploads to [3.3.27][2], Elementor Pro to [4.2.2][6], and the others to a version above the ranges listed above. Remove plugins you do not use.
- Stop the web server from running PHP in `wp-content/uploads` and `wp-content/cache`. Set this in the main server configuration, so an uploaded `.htaccess` file cannot undo it.
- Allow outbound connections from web servers only to the addresses they need.
- Watch the WordPress folders with file integrity monitoring.

## References

1. [Operator mass-exploits WordPress file-upload plugins from a university firewall][1], Censys, 2026-12-23
2. [CVE-2026-0740][2], NVD, 2026-04-07
3. [CVE-2026-5718][3], NVD, 2026-04-17
4. [CVE-2026-13001][4], NVD, 2026-07-14
5. [CVE-2026-15748][5], NVD, 2026-08-18
6. [Critical Unauthenticated File Upload to RCE in Elementor Pro Plugin][6], Patchstack, 2026-08-19

[1]: https://censys.com/blog/operator-mass-exploits-wordpress-file-upload-plugins-university-firewall/
[2]: https://nvd.nist.gov/vuln/detail/CVE-2026-0740
[3]: https://nvd.nist.gov/vuln/detail/CVE-2026-5718
[4]: https://nvd.nist.gov/vuln/detail/CVE-2026-13001
[5]: https://nvd.nist.gov/vuln/detail/CVE-2026-15748
[6]: https://patchstack.com/articles/critical-unauthenticated-file-upload-to-rce-in-elementor-pro-plugin
