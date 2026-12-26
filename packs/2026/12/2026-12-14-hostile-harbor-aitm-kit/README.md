# Hostile Harbor phishing kit adds its own authenticator seconds after a Microsoft 365 sign-in

2026-12-14

**Severity: high.** Active phishing kit tied to more than 2,890 stolen logins, with automated MFA persistence that survives a password reset.

## What happened

Huntress tracks an adversary-in-the-middle phishing kit it calls Hostile Harbor and has [tied it to more than 2,890 successful logins][1] across 286 identities in 265 partner organizations. Lures often come from a contact who was already compromised and start on trusted sites, or on Microsoft's own sign-in service, which [bounces the browser to the kit through a throwaway multitenant app][1]. Microsoft described this bounce as [OAuth redirection abuse][3] in March 2026. The kit relays the password through a [residential proxy in the victim's own city][1], drives the MFA prompt from its own host, and about 18 seconds after its first sign-in opens My Sign-Ins and registers a code-only authenticator named NO_DEVICE. The session then moves to hosting providers such as Hyonix, where the attacker opens Outlook on the web and [creates inbox rules named with dots][1] that hide mail from one outside domain. Huntress assesses with moderate-to-high confidence that it is [a variant of RedLogin][1], a kit that Push Security documents with [the same Socket.IO backend domain and page API path][2].

## Who is at risk

- Microsoft 365 tenants that rely on push, SMS or code-based MFA, which the kit [relays in real time][1].
- Business partners of a compromised mailbox, because most lures [arrive from a trusted contact][1].
- Teams that depend on impossible-travel, country or unfamiliar-location alerts, since the password step [comes from a home broadband address near the victim][1].
- Tenants where any signed-in user can add an authenticator without a device or location check. Huntress saw a new method [in as little as 18 seconds][1].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1566.002 | Phishing: Spearphishing Link | Lure links on SendGrid, Smartsheet, OneDrive and Microsoft's sign-in service |
| T1608.005 | Stage Capabilities: Link Target | Throwaway multitenant apps whose redirect address leads to the kit |
| T1557 | Adversary-in-the-Middle | PHP page relays the password and MFA approval to Microsoft |
| T1090.002 | Proxy: External Proxy | Residential proxy in the victim's city for the password step |
| T1078.004 | Valid Accounts: Cloud Accounts | Stolen accounts used against Microsoft 365 |
| T1098.005 | Account Manipulation: Device Registration | NO_DEVICE authenticator added through My Sign-Ins |
| T1550.004 | Use Alternate Authentication Material: Web Session Cookie | Stolen session replayed from Hyonix and other hosting providers |
| T1564.008 | Hide Artifacts: Email Hiding Rules | Inbox rules named ., .. or ... that hide mail |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. They come from the [Huntress report][1], and the page API path also from [Push Security][2]. Two kinds do not fit the file and are only in H7 or here:

- The current kit host is the IPv6 address 2a02[:]4780[:]75[:]359a[:][:]1 (Hostinger).
- Huntress gives the first eight characters of 11 lure app IDs: 9579c895, 5d441f36, 28e2122d, 3b85114c, 71489ddd, 4b121d9e, 801b82e7, db2d8342, 0c017aa1, 3957808d and b427f22f. The full ID of the last one is b427f22f-d294-49d8-9103-16cf5b834f9b. Search for them in the application ID of your sign-in logs.

Huntress warns that [landing domains change overnight and lure apps last about two weeks][1]. The kit host and the behaviour in H1 to H4 last longer. Do not block Cloudflare WARP or commercial VPN ranges because they appear near the kit.

## Hunts

### H1: Authenticator added within two minutes of the first sign-in from an address

**Hypothesis.** The kit signs in from its own host, opens My Sign-Ins and registers an authenticator about 18 seconds later. A person setting up a phone takes longer and usually signs in from an address they used before.

**Data source.** Entra ID sign-in and audit logs from the Azure integration. Fields: `azure.signinlogs.properties.app_display_name`, `azure.signinlogs.properties.user_principal_name`, `azure.auditlogs.operation_name`, `source.ip`. Huntress says the app shows as ["My Signins" in sign-in logs][1]; it also names Account Controls V2.

```esql
FROM logs-azure.signinlogs-*, logs-azure.auditlogs-*
| WHERE @timestamp > NOW() - 60 days
| EVAL account = TO_LOWER(COALESCE(azure.signinlogs.properties.user_principal_name, azure.auditlogs.properties.initiated_by.user.userPrincipalName)),
       address = COALESCE(TO_STRING(source.ip), azure.auditlogs.properties.initiated_by.user.ipAddress),
       ok = TO_LOWER(event.outcome) == "success",
       signin_time = CASE(azure.signinlogs.properties.user_principal_name IS NOT NULL AND ok, @timestamp, null),
       portal_time = CASE(azure.signinlogs.properties.app_display_name IN ("My Signins", "Account Controls V2") AND ok, @timestamp, null),
       added_time = CASE(azure.auditlogs.operation_name LIKE "User registered*" AND ok, @timestamp, null)
| WHERE account IS NOT NULL AND address IS NOT NULL
| STATS first_signin = MIN(signin_time), portal_signin = MIN(portal_time), method_added = MIN(added_time),
        apps = VALUES(azure.signinlogs.properties.app_display_name), methods = VALUES(azure.auditlogs.properties.result_reason),
        networks = VALUES(source.as.organization.name), agents = VALUES(user_agent.original) BY account, address
| EVAL seconds = DATE_DIFF("seconds", first_signin, method_added)
| WHERE portal_signin IS NOT NULL AND seconds >= 0 AND seconds <= 120
| SORT method_added DESC
```

KQL, to list My Sign-Ins use and every added method:

```kql
azure.signinlogs.properties.app_display_name : ("My Signins" or "Account Controls V2") or azure.auditlogs.operation_name : User registered*
```

**False positives and tuning.** A fast user on a new network can add a method within two minutes. Check the method name in the user's authentication methods. Huntress names [NO_DEVICE and, later, "iPhone" or "iPad"][1]. Look first at rows where `networks` is a hosting provider. "First" means first in the 60 days searched.

**Rating.** Confidence medium, noise medium, cost low.

### H2: One address opens My Sign-Ins or Account Controls V2 for several accounts

**Hypothesis.** The kit host takes over many identities in a day. Huntress suggests [alerting on one datacenter address that reaches these apps for several identities][1].

**Data source.** Entra ID sign-in logs. Fields: `azure.signinlogs.properties.app_display_name`, `azure.signinlogs.properties.user_principal_name`, `source.ip`, `source.as.organization.name`.

```esql
FROM logs-azure.signinlogs-*
| WHERE @timestamp > NOW() - 60 days
  AND azure.signinlogs.properties.app_display_name IN ("My Signins", "Account Controls V2")
  AND TO_LOWER(event.outcome) == "success"
| EVAL account = TO_LOWER(azure.signinlogs.properties.user_principal_name)
| STATS accounts = COUNT_DISTINCT(account), names = VALUES(account), apps = VALUES(azure.signinlogs.properties.app_display_name),
        networks = VALUES(source.as.organization.name), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
    BY source.ip, day = BUCKET(@timestamp, 1 day)
| WHERE accounts >= 3
| SORT accounts DESC
```

**False positives and tuning.** Office and VPN exit addresses match during an MFA rollout. Exclude your own addresses with `CIDR_MATCH` on `source.ip`. A hosting network in `networks` is a strong sign. This hunt needs counting, so there is no KQL version.

**Rating.** Confidence medium, noise medium, cost low.

### H3: Session handed to a hosting provider within minutes

**Hypothesis.** After the takeover, the stolen session is replayed from a separate machine. Huntress saw the [first follow-on sign-in after 18 seconds and a median of 3.5 minutes][1], mostly from Hyonix, RouterHosting and HostPapa, and also from Psychz, GSL Networks, Latitude.sh and Evolus.

**Data source.** Entra ID sign-in logs. Fields: `azure.signinlogs.properties.user_principal_name`, `source.ip`, `source.as.organization.name`. The query compares every sign-in with others within about 10 minutes.

```esql
FROM logs-azure.signinlogs-*
| WHERE @timestamp > NOW() - 60 days AND TO_LOWER(event.outcome) == "success" AND source.ip IS NOT NULL
| EVAL account = TO_LOWER(azure.signinlogs.properties.user_principal_name),
       network = TO_LOWER(source.as.organization.name),
       hosting = CASE(network RLIKE """.*(hyonix|routerhosting|hostpapa|namecheap|hostinger|psychz|gsl networks|latitude|evolus).*""", TO_STRING(source.ip), null),
       window = MV_APPEND(DATE_TRUNC(20 minutes, @timestamp), DATE_TRUNC(20 minutes, @timestamp + 10 minutes))
| MV_EXPAND window
| STATS addresses = COUNT_DISTINCT(source.ip), hosting_addresses = COUNT_DISTINCT(hosting), address_list = VALUES(source.ip),
        networks = VALUES(source.as.organization.name), apps = VALUES(azure.signinlogs.properties.app_display_name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY account, window
| WHERE addresses >= 2 AND hosting_addresses >= 1
| SORT first_seen DESC
```

**False positives and tuning.** Staff who use cloud desktops on these networks will match. Exclude them by account and address. Network names come from the ASN database and can differ from the names above, so add the hosting networks you see in H7 results. Huntress notes that [no single replay address follows every compromise][1], so do not tune by address alone.

**Rating.** Confidence medium, noise medium, cost low.

### H4: Inbox rules named with dots only

**Hypothesis.** The attacker hides mail from the lure sender with rules named `.`, `..` or `...`, which Huntress calls [a strong post-compromise signal][1].

**Data source.** Microsoft 365 audit log, Exchange. Fields: `event.action`, `o365.audit.ObjectId`, `user.id`, `source.ip`. The rule name is usually the last part of `ObjectId`.

```esql
FROM logs-o365.audit-*
| WHERE @timestamp > NOW() - 60 days
  AND event.action IN ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")
| EVAL rule = TO_LOWER(o365.audit.ObjectId)
| WHERE rule RLIKE """(.*[\\/])?\.{1,3}"""
| STATS rules = COUNT(*), names = VALUES(o365.audit.ObjectId), actions = VALUES(event.action),
        addresses = VALUES(source.ip), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY user.id
| SORT first_seen DESC
```

KQL, which also matches any rule name that ends with a dot:

```kql
event.action : ("New-InboxRule" or "Set-InboxRule" or "UpdateInboxRules") and o365.audit.ObjectId : ("." or ".." or "..." or *. )
```

**False positives and tuning.** People rarely name rules this way. If your tenant puts only the mailbox in `ObjectId`, search the rule name in the `Name` parameter instead. Check every match for a hidden outside domain or subject and remove the rule after you save it.

**Rating.** Confidence high, noise low, cost low.

### H5: New app with only failed sign-ins for several users

**Hypothesis.** A new lure app makes the sign-in fail for every user who clicks. Huntress saw [error AADSTS7000229 or AADSTS50058][1] and suggests alerting on one unfamiliar app that fails across many users in a day.

**Data source.** Entra ID sign-in logs. Fields: `azure.signinlogs.properties.app_display_name`, `azure.signinlogs.properties.user_principal_name`, `event.outcome`.

```esql
FROM logs-azure.signinlogs-*
| WHERE @timestamp > NOW() - 60 days AND azure.signinlogs.properties.app_display_name IS NOT NULL
| EVAL ok = CASE(TO_LOWER(event.outcome) == "success", 1, 0),
       failed_user = CASE(ok == 0, TO_LOWER(azure.signinlogs.properties.user_principal_name), null)
| STATS successes = SUM(ok), events = COUNT(*), users = COUNT_DISTINCT(failed_user), names = VALUES(failed_user),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY azure.signinlogs.properties.app_display_name
| WHERE successes == 0 AND users >= 3 AND first_seen > NOW() - 14 days
| SORT users DESC
```

**False positives and tuning.** A broken new integration looks the same. Check the application ID against the prefixes in the IOCs section and look for a kit sign-in (H1) 1 to 7 minutes after each failure, the gap [Huntress observed][1]. If your logs carry the error code, filter on 7000229 and 50058. This hunt needs counting, so there is no KQL version.

**Rating.** Confidence medium, noise medium, cost low.

### H6: Silent Microsoft sign-in links and kit page requests in proxy logs

**Hypothesis.** A user clicked a lure that calls Microsoft's authorize endpoint with `prompt=none` and padded slashes or an email in `state`, or reached a kit page. Huntress describes the [padded link and the `emx` parameter][1]. Both kits post to [a 25-character token under `/m/sc/`][2].

**Data source.** Proxy logs with TLS inspection. Fields: `url.domain`, `url.path`, `url.query`, `source.ip`. The query decodes `state` from Base64 to look for an address.

```esql
FROM logs-zscaler_zia.web-*, logs-squid.log-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 60 days
| EVAL host = TO_LOWER(url.domain), path = TO_LOWER(url.path), query = COALESCE(url.query, "")
| GROK query """state=(?<state>[^&]*)"""
| EVAL state_text = FROM_BASE64(REPLACE(REPLACE(state, "%3D", "="), "%3d", "="))
| EVAL signal = CASE(
    host RLIKE """login\.microsoft(online)?\.com""" AND path LIKE "*oauth2/v2.0/authorize*" AND TO_LOWER(query) LIKE "*prompt=none*"
      AND (path LIKE "//*" OR state_text LIKE "*@*"), "silent sign-in link with padded path or email in state",
    path RLIKE """.*/m/sc/[a-z0-9]{25}""", "kit page API",
    TO_LOWER(query) LIKE "emx=*" OR TO_LOWER(query) LIKE "*&emx=*", "victim email in emx parameter",
    null)
| WHERE signal IS NOT NULL
| STATS requests = COUNT(*), signals = VALUES(signal), sites = VALUES(url.domain), paths = VALUES(url.path),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip
| SORT first_seen DESC
```

```kql
(url.path : *oauth2/v2.0/authorize* and url.query : *prompt=none* and url.path : //*) or url.path : */m/sc/* or url.query : (emx=* or *&emx=*)
```

Sigma: [h6_hostile_harbor_proxy_requests.yml](sigma/h6_hostile_harbor_proxy_requests.yml)

**False positives and tuning.** Apps refresh tokens silently with `prompt=none` all day, which is why the query needs padded slashes or an address in `state`. Microsoft saw other campaigns [pass the email in `state` with other encodings][3], so also review hits without a decoded address. Match the parts separately: the padded slashes defeat a search for the full path.

**Rating.** Confidence medium, noise medium, cost high.

### H7: Published indicators

**Hypothesis.** An account signed in from a kit host or relay, or a host reached a known kit domain.

**Data source.** Entra ID, Microsoft 365, proxy, DNS and endpoint network events. Fields: `source.ip`, `destination.ip`, `dns.question.name`, `url.domain`.

```esql
FROM logs-azure.signinlogs-*, logs-azure.auditlogs-*, logs-o365.audit-*, logs-zscaler_zia.web-*, logs-squid.log-*, logs-network_traffic.http-*, logs-network_traffic.dns-*, logs-endpoint.events.network-*
| WHERE @timestamp > NOW() - 60 days
| EVAL src = REPLACE(REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1"), ":", "[:]"),
       dst = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1"),
       host = REPLACE(TO_LOWER(COALESCE(dns.question.name, url.domain, destination.domain)), """\.([a-z]+)$""", "[.]$1"),
       domain = REPLACE(host, """^(.*\.)?([a-z0-9-]+)\[\.\]([a-z]+)$""", "$2[.]$3")
| WHERE src IN ("2a02[:]4780[:]75[:]359a[:][:]1", "159.198.75[.]197", "203.161.62[.]196", "104.207.65[.]209", "209.74.64[.]63",
                "199.192.16[.]96", "203.161.52[.]116", "203.161.44[.]206")
  OR dst IN ("159.198.75[.]197", "203.161.62[.]196", "104.207.65[.]209", "209.74.64[.]63", "199.192.16[.]96", "203.161.52[.]116", "203.161.44[.]206")
  OR domain IN (
    "jacobsncompany[.]com", "xavofflence[.]com", "plandekl[.]pl", "zimageeditor[.]com", "shelngroup[.]com", "grupocapp[.]com",
    "deck-luck[.]com", "manlivep[.]org", "fenimoraxu[.]com", "samoaworshipcentre[.]shop", "knjigovodstvo-actormm[.]com",
    "kvmfindr[.]xyz", "marutizeolite[.]com", "prestigewaterestate[.]com")
  OR host == "1cb1532c.doc-expired.pages[.]dev"
| STATS events = COUNT(*), users = VALUES(user.id), hosts = VALUES(host.name), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
    BY src, dst, domain
| SORT first_seen
```

**False positives and tuning.** The query defangs the log value before it compares, so you can paste it as it is. Huntress calls marutizeolite[.]com a likely compromised site, so it may also serve real visitors. Landing hosts use random subdomains, so the query matches the parent domain, except on the shared pages[.]dev service. Huntress asks defenders to [sweep for every identity with a sign-in from a kit host or relay][1].

**Rating.** Confidence medium, noise low, cost high.

## Triage

1. List every sign-in for the account in the 60 days searched, with address, network and app. Mark the first sign-in from the kit host and every later address.
2. Look for devices joined and mail apps added after the compromise.
3. Pull the full unified audit log, including MailItemsAccessed, to scope mailbox reads.
4. Check whether the mailbox sent lures to its contacts, and warn those partners.
5. Run H2 and H7 for the same address across all accounts.

## Containment

1. Revoke all sessions and refresh tokens. Huntress saw sessions that were never revoked [still in use days later][1].
2. Remove every authentication method you cannot account for, above all NO_DEVICE and unexpected iPhone or iPad entries. Then reset the password.
3. Remove inbox rules from H4 and check forwarding settings.
4. Block the domains and addresses in [iocs.csv](iocs.csv) at DNS, the proxy and the firewall.

## Hardening

- Move to [phishing-resistant MFA][1] such as FIDO2 keys, passkeys or Windows Hello for Business. Push, SMS and code MFA can be relayed.
- Use a Conditional Access policy on the "Register security information" action that requires a compliant device, a trusted location or a Temporary Access Pass.
- Limit user consent and review which external multitenant apps can be used in the tenant.
- Require compliant or managed devices for Microsoft 365 where you can.
- Alert on H1, H2 and H4 all the time, not only during this campaign.

## References

1. [Hostile Harbor Phishing Kit Launches a Scripted Account Takeover in Seconds][1], Huntress, 2026-12-14
2. [RedLogin][2], Push Security, 2026-08-22, updated 2026-11-05
3. [OAuth redirection abuse enables phishing and malware delivery][3], Microsoft, 2026-03-02

[1]: https://www.huntress.com/blog/hostile-harbor-phishing-kit
[2]: https://pushsecurity.com/threat-intelligence/redlogin
[3]: https://www.microsoft.com/en-us/security/blog/2026/03/02/oauth-redirection-abuse-enables-phishing-malware-delivery/
