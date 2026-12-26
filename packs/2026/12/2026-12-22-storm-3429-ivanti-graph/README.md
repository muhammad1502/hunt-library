# Storm-3429 signs in with stolen Ivanti integration secrets to map tenants and search Microsoft 365 mail

2026-12-22

**Severity: high.** Active automated campaign across many tenants that needs no user sign-in or MFA and reads mailboxes for passwords.

## What happened

Microsoft Defender Experts [investigated a campaign][1] that, from 18 December 2026, signed in to Microsoft Entra ID tenants as the applications that organizations registered for Ivanti IT Service Management (ITSM). Ivanti confirmed that a database of credentials that customers shared with ITSM was accessed, and it [suspended its ITSM cloud environments][1]. Microsoft tracks the actor as Storm-3429 and [assesses that it automated the work with an agentic offensive framework][1]. With the client secrets it mapped users, roles, applications and devices through Microsoft Graph, [searched mailboxes for passwords and secrets][1] and fetched selected messages. In some tenants it also [added secrets and certificates to other applications][1] and took storage account keys and AKS admin credentials from Azure.

## Who is at risk

- Organizations that stored an application's client ID, tenant ID and secret in Ivanti ITSM, most often for [email to ticket or OpenID Connect sign-in][1]. Microsoft notes that Ivanti's advisory lists many other kinds of stored credentials.
- Applications with an application permission such as Mail.ReadWrite, which [reaches every mailbox][1] unless RBAC for Applications in Exchange Online limits it.
- Tenants where those applications also have Azure roles. There the actor [retrieved storage account keys and AKS cluster admin credentials][1].
- Every tenant with such an app: the registrations are single-tenant, so [only the tenant owner can rotate or disable them][1], not Ivanti.
- Tenants with short log retention. Sign-in logs are kept [7 days on Entra ID Free and 30 days on P1 or P2][1], and Graph activity logs [need P1 or P2 and a diagnostic setting][2] before they record anything.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1199 | Trusted Relationship | Credentials shared with Ivanti ITSM used to enter customer tenants |
| T1078.004 | Valid Accounts: Cloud Accounts | App-only sign-ins as the Ivanti service principals |
| T1098.001 | Account Manipulation: Additional Cloud Credentials | New client secrets and certificates added to other apps, then used |
| T1552.008 | Unsecured Credentials: Chat Messages | Mailbox searches for password, secret, VPN and API key |
| T1555.006 | Credentials from Password Stores: Cloud Secrets Management Stores | Attempts to list Key Vault secrets, keys and certificates |
| T1087.004 | Account Discovery: Cloud Account | Graph requests for users and their properties |
| T1069.003 | Permission Groups Discovery: Cloud Groups | Graph requests for groups, members and directory roles |
| T1580 | Cloud Infrastructure Discovery | Azure Resource Manager discovery before credential calls |
| T1114.002 | Email Collection: Remote Email Collection | Messages fetched by ID through Graph |
| T1119 | Automated Collection | Same searches and fetches repeated across tenants |
| T1651 | Cloud Administration Command | Run command request on a virtual machine, accepted but not confirmed to run |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. The 24 addresses come from [Microsoft's list][1], which marks the ones also named in Ivanti's advisory. Microsoft says the actor [rotated through cloud addresses][1] and that a match alone does not prove compromise. The user agents are common in normal scripts, so use them only as context.

## Hunts

The queries use the Elastic Azure and Microsoft 365 integrations. In Graph activity logs, Elastic puts the service principal ID in `service.id` and the request URI in `url.path` and `url.query` ([pipeline][3]). In sign-in logs it puts the service principal name in `service.name` and the user principal name in `user.name` ([pipeline][4]), so an app-only sign-in has `service.name` and no `user.name`.

### H1: Ivanti integration signs in from a scripted client or a new address

**Hypothesis.** The actor signs in as an Ivanti app with a client secret, from a new cloud address and with a scripted client. Microsoft saw [python-requests, Python-urllib and curl][1] rather than Ivanti software.

**Data source.** Entra ID sign-in logs, service principal category. Fields: `service.name`, `azure.signinlogs.properties.app_display_name`, `source.ip`, `user_agent.original`, `event.outcome`.

```esql
FROM logs-azure.signinlogs-*
| WHERE @timestamp > NOW() - 60 days AND service.name IS NOT NULL AND user.name IS NULL
| EVAL app = TO_LOWER(COALESCE(azure.signinlogs.properties.app_display_name, service.name)),
       agent = TO_LOWER(user_agent.original)
| WHERE app LIKE "*ivanti*"
| EVAL scripted = CASE(agent RLIKE """.*(python-requests|python-urllib|curl/).*""", 1, 0),
       ok = CASE(event.outcome == "success", 1, 0)
| STATS sign_ins = COUNT(*), successes = SUM(ok), scripted_sign_ins = SUM(scripted),
        agents = VALUES(user_agent.original), countries = VALUES(source.geo.country_name),
        networks = VALUES(source.as.organization.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY app, source.ip
| EVAL new_address = first_seen > NOW() - 14 days
| WHERE scripted_sign_ins > 0 OR new_address
| SORT first_seen DESC
```

KQL, for scripted clients only:

```kql
azure.signinlogs.properties.app_display_name : *Ivanti* and service.name : * and not user.name : * and user_agent.original : (python-requests* or Python-urllib* or curl*)
```

**False positives and tuning.** Organizations named their apps freely, such as "Ivanti" or "Ivanti Entra ID Connector", so [add every app whose secret you stored in Ivanti ITSM][1] to the name filter. A new address can also be a vendor network change. Ask Ivanti for its egress ranges and compare. The broader wave came from [23 addresses in one network, all in Hong Kong][1], so look at `networks` and `countries` together.

**Rating.** Confidence medium, noise medium, cost low.

### H2: Failed app sign-ins to several applications from one address

**Hypothesis.** The actor tries old secrets for many apps from one address. Microsoft saw [invalid and expired secret errors][1] and calls repeated failures across apps an early warning.

**Data source.** Entra ID sign-in logs, service principal category. Fields: `service.name`, `event.outcome`, `source.ip`.

```esql
FROM logs-azure.signinlogs-*
| WHERE @timestamp > NOW() - 60 days AND service.name IS NOT NULL AND user.name IS NULL
  AND event.outcome == "failure" AND source.ip IS NOT NULL
| STATS failures = COUNT(*), apps = COUNT_DISTINCT(service.name), app_names = VALUES(service.name),
        agents = VALUES(user_agent.original), countries = VALUES(source.geo.country_name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip, day = BUCKET(@timestamp, 1 day)
| WHERE apps >= 3
| SORT apps DESC, failures DESC
```

**False positives and tuning.** One misconfigured server that holds several old app secrets can do the same. Confirm the address belongs to you before you close it. This hunt needs counting, so there is no KQL version.

**Rating.** Confidence medium, noise low, cost low.

### H3: One application maps the tenant through Microsoft Graph

**Hypothesis.** Minutes after sign-in, the app reads [tenant details, users, groups, roles, apps and, where allowed, Intune devices][1].

**Data source.** Microsoft Graph activity logs. Fields: `service.id`, `url.path`, `http.request.method`, `http.response.status_code`, `source.ip`.

```esql
FROM logs-azure.graphactivitylogs-*
| WHERE @timestamp > NOW() - 60 days AND http.request.method == "GET" AND service.id IS NOT NULL
| EVAL path = TO_LOWER(url.path)
| EVAL root = REPLACE(path, """^/(v1\.0|beta)/([a-z0-9]+).*$""", "$2")
| EVAL area = CASE(
    root IN ("organization", "domains"), "tenant",
    root == "users", "users",
    root IN ("groups", "directoryobjects"), "groups",
    root IN ("directoryroles", "directoryroletemplates", "rolemanagement"), "roles",
    root IN ("applications", "serviceprincipals", "oauth2permissiongrants"), "apps",
    root IN ("devices", "devicemanagement", "deviceappmanagement"), "devices",
    null)
| WHERE area IS NOT NULL
| STATS requests = COUNT(*), areas = COUNT_DISTINCT(area), area_list = VALUES(area),
        failed = SUM(CASE(http.response.status_code >= 400, 1, 0)), sample_paths = VALUES(path),
        agents = VALUES(user_agent.original),
        first_seen = MIN(@timestamp) BY service.id, source.ip, window = BUCKET(@timestamp, 1 hour)
| WHERE areas >= 4
| SORT areas DESC, requests DESC
```

**False positives and tuning.** Directory sync and identity governance tools read users and groups all day, and some also read roles. Four or more areas in one hour from an email or sign-in app is not normal. Many failed requests mean the app tried more than its permissions allow. This hunt needs counting, so there is no KQL version.

**Rating.** Confidence medium, noise medium, cost low.

### H4: Mailbox searched for credentials, then messages fetched by ID

**Hypothesis.** The app runs a `$search` for terms such as [password, secret, VPN, SQL, connection string and API key][1], then requests the chosen messages by ID.

**Data source.** Microsoft Graph activity logs. Fields: `url.path`, `url.query`, `service.id`, `source.ip`. Microsoft notes the search terms [stay in the request URI][1].

```esql
FROM logs-azure.graphactivitylogs-*
| WHERE @timestamp > NOW() - 60 days AND http.request.method == "GET"
  AND http.response.status_code >= 200 AND http.response.status_code < 300
| EVAL path = TO_LOWER(url.path), query = TO_LOWER(url.query)
| WHERE path RLIKE """.*/users/[^/]+/(mailfolders/[^/]+/)?messages(/[^/]+)?"""
| EVAL credential_search = CASE(query RLIKE """.*search=.*(password|passwd|secret|vpn|sql|connection.{0,3}string|api.{0,3}key|credential).*""", 1, 0),
       fetch = CASE(path RLIKE """.*/messages/[^/]+""", 1, 0),
       mailbox = REPLACE(path, """^.*/users/([^/]+)/.*$""", "$1")
| STATS credential_searches = SUM(credential_search), messages_fetched = SUM(fetch),
        mailboxes = COUNT_DISTINCT(mailbox), mailbox_list = VALUES(mailbox),
        searches = VALUES(CASE(credential_search == 1, url.query, null)), agents = VALUES(user_agent.original),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY service.id, source.ip
| WHERE credential_searches > 0
| SORT credential_searches DESC, messages_fetched DESC
```

```kql
http.request.method : "GET" and url.path : *messages* and url.query : *search* and url.query : (*password* or *passwd* or *secret* or *vpn*)
```

**False positives and tuning.** Mail clients that use Graph also search, and a user may search their own mail for "VPN". Rows from a user's own app are less urgent than rows from a ticketing or sync app. `messages_fetched` shows how much was read. Treat every secret in those messages as exposed.

**Rating.** Confidence medium, noise medium, cost low.

### H5: Application adds a secret or certificate to an application

**Hypothesis.** With an app-only token, the actor [adds client secrets and certificates to other apps and service principals][1] and later signs in with them.

**Data source.** Entra ID audit logs. Fields: `azure.auditlogs.operation_name`, `azure.auditlogs.properties.initiated_by.user.userPrincipalName`, `event.outcome`.

```esql
FROM logs-azure.auditlogs-*
| WHERE @timestamp > NOW() - 60 days
  AND (azure.auditlogs.operation_name == "Add service principal credentials"
    OR azure.auditlogs.operation_name LIKE "Update application*Certificates and secrets management*")
  AND azure.auditlogs.properties.initiated_by.user.userPrincipalName IS NULL
| STATS changes = COUNT(*), succeeded = SUM(CASE(event.outcome == "success", 1, 0)),
        operations = VALUES(azure.auditlogs.operation_name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip, day = BUCKET(@timestamp, 1 day)
| SORT first_seen DESC
```

```kql
(azure.auditlogs.operation_name : "Add service principal credentials" or azure.auditlogs.operation_name : Update*Certificates*) and not azure.auditlogs.properties.initiated_by.user.userPrincipalName : *
```

Sigma: [h5_app_adds_app_credentials.yml](sigma/h5_app_adds_app_credentials.yml)

**False positives and tuning.** Some automation renews its own certificates. Open each change in the portal to see which app made it and which app it changed. New secrets that [expire in December 2028][1] match what Microsoft saw. The Sigma rule cannot tell a person from an app, so it shows every credential change.

**Rating.** Confidence medium, noise medium, cost low.

### H6: Mail items read from an address that signs in as an application

**Hypothesis.** The address that signed in with the app secret also shows up in Exchange `MailItemsAccessed` records. Microsoft advises reviewing [MailItemsAccessed for affected mailboxes][1].

**Data source.** Entra ID sign-in logs and the Microsoft 365 audit log. Fields: `source.ip`, `service.name`, `event.action`, `user.id`.

```esql
FROM logs-azure.signinlogs-*, logs-o365.audit-*
| WHERE @timestamp > NOW() - 60 days AND source.ip IS NOT NULL
| EVAL app_sign_in = CASE(service.name IS NOT NULL AND user.name IS NULL AND event.outcome == "success", 1, 0),
       mail_read = CASE(event.action == "MailItemsAccessed", 1, 0)
| WHERE app_sign_in + mail_read > 0
| STATS app_sign_ins = SUM(app_sign_in), mail_reads = SUM(mail_read),
        apps = VALUES(service.name), audit_users = VALUES(CASE(mail_read == 1, user.id, null)),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip
| WHERE app_sign_ins > 0 AND mail_reads > 0
| SORT mail_reads DESC
```

**False positives and tuning.** Your real ticketing integration reads its support mailbox from its own addresses and will match. Exclude those ranges only after the vendor confirms them. A match on an address outside them, or on many mailboxes, is urgent. This hunt joins two sources, so there is no KQL version.

**Rating.** Confidence medium, noise medium, cost low.

### H7: Storage keys, AKS admin credentials or Key Vault listing from one address

**Hypothesis.** Where the app has Azure roles, the actor calls [listKeys, listClusterAdminCredential and runCommand, and lists Key Vault secrets, keys and certificates][1].

**Data source.** Azure activity logs and Key Vault diagnostic logs. Fields: `event.action`, `source.ip`, `user.name`.

```esql
FROM logs-azure.activitylogs-*, logs-azure.platformlogs-*
| WHERE @timestamp > NOW() - 60 days
| EVAL op = TO_UPPER(event.action)
| EVAL step = CASE(
    op LIKE "*/STORAGEACCOUNTS/LISTKEYS/*", "storage account keys",
    op LIKE "*/MANAGEDCLUSTERS/LISTCLUSTERADMINCREDENTIAL/*", "AKS admin credentials",
    op LIKE "*/VIRTUALMACHINES/RUNCOMMAND/*", "VM run command",
    op IN ("SECRETLIST", "KEYLIST", "CERTIFICATELIST"), "Key Vault listing",
    null)
| WHERE step IS NOT NULL
| STATS events = COUNT(*), steps = COUNT_DISTINCT(step), step_list = VALUES(step), callers = VALUES(user.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip, day = BUCKET(@timestamp, 1 day)
| WHERE steps >= 2
| SORT steps DESC, first_seen
```

KQL, for every credential call:

```kql
event.action : (*LISTKEYS* or *listKeys* or *LISTCLUSTERADMINCREDENTIAL* or *listClusterAdminCredential* or SecretList or KeyList or CertificateList)
```

**False positives and tuning.** The Azure portal and deployment pipelines call listKeys often, so the ES|QL version needs two different steps from one address in a day. Key Vault logs only exist if diagnostic settings send them. A service principal behind the call is more suspect than a named admin.

**Rating.** Confidence medium, noise medium, cost low.

### H8: Published indicators

**Hypothesis.** A listed address signed in, called Graph or touched Azure or Exchange.

**Data source.** Entra ID, Graph, Azure and Microsoft 365 logs. Field: `source.ip`.

```esql
FROM logs-azure.signinlogs-*, logs-azure.graphactivitylogs-*, logs-azure.auditlogs-*, logs-azure.activitylogs-*, logs-azure.platformlogs-*, logs-o365.audit-*
| WHERE @timestamp > NOW() - 60 days
| EVAL address = REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1")
| WHERE address IN (
    "43.162.217[.]241", "43.162.133[.]89", "119.28.10[.]96", "101.32.76[.]2", "43.132.115[.]221",
    "43.132.131[.]52", "43.162.132[.]81", "101.32.72[.]225", "43.132.193[.]105", "43.154.207[.]124",
    "129.226.120[.]225", "43.135.41[.]35", "43.135.19[.]148", "43.129.162[.]44", "43.135.87[.]132",
    "43.135.15[.]21", "43.132.198[.]185", "43.132.192[.]10", "101.32.202[.]214", "124.156.107[.]54",
    "43.159.193[.]195", "150.109.104[.]46", "101.32.207[.]229", "129.226.67[.]248")
| STATS events = COUNT(*), datasets = VALUES(event.dataset), apps = VALUES(service.name), actions = VALUES(event.action),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY address
| SORT first_seen
```

**False positives and tuning.** These are commercial cloud addresses and can serve other customers. Check the app, the result and what happened next before you call it a compromise. The query defangs the log value before it compares, so you can paste it as it is. Microsoft's review window [starts on 17 December 2026][1], so keep at least that far back.

**Rating.** Confidence low, noise medium, cost low.

## Triage

1. List every app whose secret or certificate you stored in Ivanti ITSM, and every app with "Ivanti" in its name.
2. Export sign-in logs, audit logs, Purview audit records and Graph activity logs now. Entra ID Free keeps sign-ins for [only 7 days][1].
3. For each app, review successful and failed service principal sign-ins from 17 December 2026 (H1, H2, H8).
4. Follow each suspect sign-in into Graph. Microsoft [joined SignInActivityId to UniqueTokenIdentifier][1] to tie requests to the sign-in. In Elastic, Graph's SignInActivityId is copied to `token.id` ([pipeline][3]).
5. Review H3 and H4 to learn what the app read, then H6 for affected mailboxes. Check those mailboxes for new inbox rules, forwarding and delegates.
6. Review H5 across the whole tenant, not only Ivanti apps. Remove every credential nobody can explain.
7. If the app had Azure roles, review H7 and treat any storage key or kubeconfig it fetched as stolen.

## Containment

1. Disable sign-in for the affected service principal instead of deleting it. Microsoft notes that tokens already issued [keep working for 60 to 90 minutes][1] by default.
2. Block the domains and addresses in [iocs.csv](iocs.csv) at DNS, the proxy and the firewall.

## Hardening

- Replace the client secrets of every affected app yourself, and rotate passwords, keys and VPN or database credentials found in mail that [was or may have been read][1].
- Limit mail access to named mailboxes with [RBAC for Applications in Exchange Online][1], and remove the matching tenant-wide Graph grant.
- Use Conditional Access for workload identities to [allow sign-ins only from known addresses][1]. This needs Workload Identities Premium licenses.
- Move integrations away from stored client secrets where they support it, and [shorten credential lifetimes][1].
- Turn on Graph activity logs now, because they only record from the moment you enable them. Keep sign-in logs longer than 30 days.
- Alert on H5 and on the Sigma rule all the time, not only during this campaign.

## References

1. [Storm-3429 uses AOFs and targets Ivanti integration credentials for Microsoft Graph reconnaissance and mailbox access][1], Microsoft Threat Intelligence, 2026-12-22
2. [Access Microsoft Graph activity logs][2], Microsoft, undated
3. [Azure integration: Graph activity logs ingest pipeline][3], Elastic, undated
4. [Azure integration: sign-in logs ingest pipeline][4], Elastic, undated

[1]: https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/
[2]: https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview
[3]: https://github.com/elastic/integrations/blob/main/packages/azure/data_stream/graphactivitylogs/elasticsearch/ingest_pipeline/default.yml
[4]: https://github.com/elastic/integrations/blob/main/packages/azure/data_stream/signinlogs/elasticsearch/ingest_pipeline/default.yml
