# One operator took sessions from 94 NetScaler gateways in minutes through CVE-2026-19490

2026-12-29

**Severity: critical.** Login bypass under mass attack, and the list of open gateways has already been copied by others.

## What happened

On 24 December 2026 one operator [scanned 9,337 NetScaler endpoints in 69 countries][1] for CVE-2026-19490, a login bypass that Citrix [fixed on 19 August][3]. Of these, 98 tested as vulnerable and [94 gave out a valid session cookie within eight seconds][1]. The flaw sits in the SAML login: a crafted `RelayState` value makes the gateway [create a session for the user `anonymous`][2]. The operator also [planted commands in failed login names on six gateways][1] through CVE-2026-88771, but the script was broken and SOCRadar found no sign that it gave root access. The operator's server was open to anyone, and at least [34 other addresses downloaded the gateway list or the results][1]. All figures come from the operator's own files, and [no victim has confirmed them][1].

## Who is at risk

- NetScaler ADC and Gateway [before 14.1-73.32 and 13.1-63.21][3], set up as a Gateway or AAA virtual server. Versions 12.1 and 13.0 have [no fix][1].
- Newer builds are only open to this flaw with a [SAML action][3]. Builds up to 14.1-43.55 and 13.1-61.27 are open [without one][3].
- Gateways where the global setting `defaultAuthorizationAction` is ALLOW. There the session can [reach internal web servers][2].
- Any gateway that was unpatched on 24 December, because [others now have the list][1]. A patch [does not end a session that was already given out][1].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1595.002 | Active Scanning: Vulnerability Scanning | Scan of 9,337 NetScaler endpoints |
| T1190 | Exploit Public-Facing Application | Crafted SAML request that returns a session |
| T1090 | Proxy | Requests passed on through clientless VPN, not confirmed |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | Shell script hidden in failed login names, attempted |
| T1499.004 | Endpoint Denial of Service: Application or System Exploitation | One gateway stopped answering three times, probably crashed on purpose |

## IOCs

The few public indicators are in [iocs.csv](iocs.csv). SOCRadar [holds back the operator's address][1], because its open files list gateways that may still be open to attack. The user agent is a lead and not proof. The file paths belong to [other attackers on NetScaler][1], not to this operator.

## Hunts

### H1: SSL VPN session for the user anonymous

**Hypothesis.** The bypass can only create sessions for `anonymous`, and the gateway writes each one to its log.

**Data source.** NetScaler syslog through the Citrix ADC integration. Field: `message`. The log shows an [SSL VPN login for user `anonymous` in clientless mode][2].

```esql
FROM logs-citrix_adc.log-*
| WHERE @timestamp > NOW() - 90 days
| EVAL msg = TO_LOWER(message)
| WHERE msg RLIKE """.*sslvpn.*""" AND msg RLIKE """.*(user|context) anonymous.*"""
| EVAL login = CASE(msg RLIKE """.*sslvpn.* login .*""", 1, 0),
       clientless = CASE(msg LIKE "*clientless*", 1, 0)
| STATS events = COUNT(*), logins = SUM(login), clientless = MAX(clientless), samples = MV_SLICE(VALUES(message), 0, 4),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT logins DESC, first_seen
```

```kql
message : "SSLVPN" and message : ("User anonymous" or "Context anonymous")
```

**False positives and tuning.** A gateway with anonymous access switched on writes the same lines. That is rare, so check the setup once and exclude that gateway. The exact text of the line differs by build.

**Rating.** Confidence high, noise low, cost low.

### H2: Shell commands planted in failed login names

**Hypothesis.** An attacker sends pieces of a script as login names, so that a log tool on the gateway runs them as root (CVE-2026-88771).

**Data source.** NetScaler syslog. Field: `message`. SOCRadar gives [two patterns][1]: a false crash line with `pitboss` and `NSPPE`, and names of four characters, five hex digits and `@b=` or `@echo`.

```esql
FROM logs-citrix_adc.log-*
| WHERE @timestamp > NOW() - 90 days
| EVAL msg = TO_LOWER(message)
| EVAL signal = CASE(
    msg RLIKE """.*[a-z0-9]{4}[0-9a-f]{5}@(b=|echo ).*""", "script piece in a login name",
    msg RLIKE """.*(user|login|aaa).*pitboss.*nsppe.*""", "crash line inside a login message",
    msg RLIKE """.*pitboss.*nsppe.*""" OR msg LIKE "*unexpectedly died*", "crash line, real or planted",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), samples = MV_SLICE(VALUES(message), 0, 4),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT events DESC
```

```kql
(message : "pitboss" and message : "NSPPE") or message : "unexpectedly died"
```

**False positives and tuning.** A real crash of the packet engine also writes a `pitboss` line, and a crash on 24 December is worth a look too. The script pieces have no normal reason. On a patched gateway a match shows [only an attempt][1]. KQL finds the crash lines but not the script pieces.

**Rating.** Confidence high, noise low, cost low.

### H3: SAML request that starts a clientless VPN session

**Hypothesis.** One address posts to the SAML endpoint and then switches the new session to clientless VPN.

**Data source.** A proxy, WAF or network sensor that sees decrypted traffic in front of the gateway. Fields: `url.path`, `url.query`, `http.request.body.content`, `source.ip`. The request goes to [`/cgi/samlauth` with a `RelayState` that starts with `Y3R4P`][1], then to [`/cgi/setclient?cvpn`][2].

```esql
FROM logs-network_traffic.http-*, logs-nginx.access-*, logs-apache.access-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(url.path), method = TO_UPPER(http.request.method)
| EVAL saml = CASE(method == "POST" AND path == "/cgi/samlauth", 1, 0),
       marked = CASE(path == "/cgi/samlauth" AND http.request.body.content RLIKE """.*RelayState=Y3R4P.*""", 1, 0),
       switched = CASE(path == "/cgi/setclient" AND TO_LOWER(url.query) LIKE "cvpn*", 1, 0)
| STATS saml_posts = SUM(saml), marked_posts = SUM(marked), clientless = SUM(switched), agents = VALUES(user_agent.original),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip
| WHERE marked_posts > 0 OR (saml_posts > 0 AND clientless > 0)
| SORT marked_posts DESC, first_seen
```

```kql
(url.path : "/cgi/samlauth" and http.request.body.content : *RelayState=Y3R4P*) or (url.path : "/cgi/setclient" and url.query : cvpn*)
```

Sigma: [h3_netscaler_clientless_switch.yml](sigma/h3_netscaler_clientless_switch.yml)

**False positives and tuning.** Users who sign in with SAML and work through clientless VPN make the same two requests, and the `Y3R4P` prefix [also appears in normal traffic][1]. Compare with logins at the identity provider. One address that does this on many gateways is the scanner. Most access logs do not hold the request body, so `marked_posts` is often 0.

**Rating.** Confidence medium, noise medium, cost high.

### H4: Many login attempts with a bare user agent

**Hypothesis.** A script plants its pieces with many quick requests to the login page.

**Data source.** The same web logs as H3. Fields: `url.path`, `user_agent.original`. The operator made [959 attempts in six hours with the user agent `Mozilla/5.0` and nothing else][1].

```esql
FROM logs-network_traffic.http-*, logs-nginx.access-*, logs-apache.access-*
| WHERE @timestamp > NOW() - 60 days AND TO_LOWER(url.path) == "/cgi/login" AND user_agent.original == "Mozilla/5.0"
| STATS attempts = COUNT(*), gateways = COUNT_DISTINCT(url.domain), statuses = VALUES(http.response.status_code),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip, day = BUCKET(@timestamp, 1 day)
| WHERE attempts >= 20
| SORT attempts DESC
```

```kql
url.path : "/cgi/login" and user_agent.original : "Mozilla/5.0"
```

Sigma: [h4_netscaler_login_bare_agent.yml](sigma/h4_netscaler_login_bare_agent.yml)

**False positives and tuning.** Simple password guessing tools and some monitors send the same user agent, so look at the login names in the NetScaler log for the same time. An attacker can change the user agent. KQL and Sigma show single requests, so count them by address.

**Rating.** Confidence medium, noise low, cost high.

### H5: Files that other attackers left on a NetScaler

**Hypothesis.** The gateway was open for months, so someone else may have used it first.

**Data source.** File integrity monitoring of the gateway or of a mounted disk image, and NetScaler syslog for shell commands. Fields: `file.path`, `message`. SOCRadar lists [a web shell, a helper file, a stolen configuration archive and hidden folders][1].

```esql
FROM logs-fim.event-*, logs-endpoint.events.file-*, logs-citrix_adc.log-*
| WHERE @timestamp > NOW() - 180 days
| EVAL text = TO_LOWER(CONCAT(COALESCE(file.path, ""), " ", COALESCE(message, "")))
| EVAL signal = CASE(
    text LIKE "*/logonpoint/custom/.ctxs.receiver*", "web shell",
    text LIKE "*/var/netscaler/.ns_suidcmd*", "helper file for root commands",
    text RLIKE """.*/var/netscaler/gui/vpn/c( .*)?""", "configuration archive in the web folder",
    text RLIKE """.*/var/tmp/\.[a-z0-9]{15,16}([/ ].*)?""", "hidden folder with a 16-character name",
    null)
| WHERE signal IS NOT NULL
| STATS events = COUNT(*), signals = VALUES(signal), paths = VALUES(file.path), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.path : (*/LogonPoint/custom/.ctxs.receiver or */var/netscaler/.ns_suidcmd or */var/netscaler/gui/vpn/c) or message : ".ctxs.receiver" or message : "ns_suidcmd"
```

**False positives and tuning.** None of these files belongs to the product as far as the report shows. Few companies collect file events from a NetScaler, so no hit means little. In that case run the checks by hand on the gateway.

**Rating.** Confidence high, noise low, cost medium.

## Triage

1. List every gateway with its build. Note which ones were older than the fixed build on 24 December.
2. Search remote syslog first. A gateway under attack may have [rotated its own logs][1].
3. For each H1 hit, look for a login of a real user at the identity provider at the same time. None means the session was taken.
4. Look at what the session did next. Requests under `/cvpn/` [without a matching login][1] can mean that the gateway passed traffic into the network.
5. Check for restarts of the packet engine on 24 December, above all [between 09:50 and 10:10 UTC][1].
6. Look in `/var/tmp/` for [hidden folders with 16-character names][1]. This operator's script could not create them, so a match points to someone else or to a repaired script.

## Containment

1. Take a forensic image before you change a gateway that shows planted login names or unknown files.
2. Upgrade, then [end every session][1]. Do both nodes of a high availability pair, because [an unpatched second node is open once it takes over][2].
3. If H2 or H5 hits, rebuild the gateway and change [all credentials, keys and certificates stored on it][1].
4. Check the internal web servers that the gateway can reach for requests from its address.

## Hardening

- Install at least [14.1-73.64 or 13.1-64.43][1]. The builds that first fixed this flaw lack later fixes.
- Set `defaultAuthorizationAction` to DENY. It [limits what a stolen session can reach, but it is not a fix][2].
- Keep the management interface and [TCP port 9771][1] off the internet.
- Send NetScaler logs to your log platform, so that a restart or rotation hides nothing.
- Move off 12.1 and 13.0.

## References

1. [CVE-2026-19490 Mass Exploitation Hits 94 NetScaler Endpoints][1], SOCRadar, 2026-12-29
2. [Mind the Config: Detecting and Weaponizing NetScaler CVE-2026-19490][2], Bishop Fox, 2026-09-10
3. [NetScaler ADC and NetScaler Gateway Security Bulletin CTX696939][3], Citrix, 2026-08-19

[1]: https://socradar.io/blog/cve-2026-19490-netscaler-mass-exploitation/
[2]: https://bishopfox.com/blog/mind-the-config-detecting-and-weaponizing-netscaler-cve-2026-19490
[3]: https://support.citrix.com/external/article/CTX696939/netscaler-adc-and-netscaler-gateway-secu.html
