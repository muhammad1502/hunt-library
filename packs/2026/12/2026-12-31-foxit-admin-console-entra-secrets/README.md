# Stolen Foxit Admin Console secrets used to sign in to customer Entra ID tenants

2026-12-31

**Severity: high.** Stolen client secrets were used against at least 100 tenants, and the vendor's fix does not revoke them.

## What happened

Foxit said on 31 December 2026 that attackers used [a cross-tenant authorization flaw in Foxit Admin Console to reach customer integration settings and credentials][1]. Some customers had stored a Microsoft Entra ID client secret there [for directory synchronization][1]. Huntress, quoted by The Hacker News, saw one address sign in to [Foxit applications in 100 tenants, 591 sign-ins in 16 minutes on 31 December][2]. Where a secret worked, the script asked for tokens for [Azure Resource Manager, Key Vault, Storage, Exchange Online and other services][2]. Foxit has released a hotfix, but it [does not revoke existing secrets][1]. The earliest activity that Foxit links to the incident is [from 24 November][1], and the number of affected customers is not known.

## Who is at risk

- Organizations that connected Foxit Admin Console to Entra ID [for directory synchronization][1], even without any alert.
- Tenants where the Foxit application holds [an Azure role, mail permissions or any write permission][1]. With read permissions only, the likely loss is the list of users and groups.
- Customers with SAML single sign-on in Foxit Admin Console. Foxit asks them to [review the setup and will publish separate guidance][1].
- Managed service providers, who should [check every customer][1].

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1199 | Trusted Relationship | Access through secrets that customers gave to a vendor |
| T1190 | Exploit Public-Facing Application | Cross-tenant authorization flaw in Foxit Admin Console |
| T1078.004 | Valid Accounts: Cloud Accounts | Sign-ins as the customer's own Foxit application |
| T1528 | Steal Application Access Token | Tokens requested for Graph, Key Vault, Storage and Exchange Online |

## IOCs

The only published indicators are one address and one user agent. They are in [iocs.csv](iocs.csv), defanged, from [Foxit][1] and [The Hacker News][2]. Foxit says [not to limit the search to this address][1].

## Hunts

### H1: Foxit application signs in from a script or a new address

**Hypothesis.** Someone used the stolen client secret to sign in as the Foxit application.

**Data source.** Service principal sign-ins from Microsoft Entra ID. Fields: `azure.signinlogs.properties.app_display_name`, `service.name`, `user_agent.original`, `source.ip`. The known sign-ins used [the user agent `python-requests/2.34.2`][2]. Foxit warns [not to look only for the known address][1].

```esql
FROM logs-azure.signinlogs-*
| WHERE @timestamp > NOW() - 60 days AND user.name IS NULL AND source.ip IS NOT NULL
| EVAL app = TO_LOWER(COALESCE(azure.signinlogs.properties.app_display_name, service.name)),
       agent = TO_LOWER(user_agent.original)
| WHERE app LIKE "*foxit*"
| EVAL scripted = CASE(agent RLIKE """.*(python-requests|python-urllib|python-httpx|aiohttp|curl/|go-http-client).*""", 1, 0),
       ok = CASE(event.outcome == "success", 1, 0)
| STATS sign_ins = COUNT(*), successes = SUM(ok), scripted_sign_ins = SUM(scripted),
        resources = VALUES(azure.signinlogs.properties.resource_display_name), agents = VALUES(user_agent.original),
        networks = VALUES(source.as.organization.name), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY app, source.ip
| EVAL new_address = first_seen > NOW() - 14 days
| WHERE scripted_sign_ins > 0 OR new_address
| SORT scripted_sign_ins DESC, first_seen DESC
```

```kql
(azure.signinlogs.properties.app_display_name : *oxit* or service.name : *oxit*) and not user.name : * and user_agent.original : (*python* or *aiohttp* or curl* or Go-http-client*)
```

Sigma: [h1_foxit_app_scripted_sign_in.yml](sigma/h1_foxit_app_scripted_sign_in.yml)

**False positives and tuning.** You chose the name of the application, so replace `*foxit*` with its real name if it differs. Foxit's own servers can also show up as a new address. Compare them with the addresses seen in earlier weeks. KQL shows scripted sign-ins only.

**Rating.** Confidence high, noise low, cost low.

### H2: One application asks for tokens to several Azure services

**Hypothesis.** The attacker tests what a stolen secret can reach, service by service.

**Data source.** Service principal sign-ins. Field: `azure.signinlogs.properties.resource_display_name`. After a first test against Microsoft Graph, the script asked for [Azure Resource Manager, Key Vault, Storage, Cognitive Services, Machine Learning and Exchange Online within minutes][2].

```esql
FROM logs-azure.signinlogs-*
| WHERE @timestamp > NOW() - 60 days AND user.name IS NULL AND source.ip IS NOT NULL
| EVAL app = COALESCE(azure.signinlogs.properties.app_display_name, service.name),
       resource = TO_LOWER(azure.signinlogs.properties.resource_display_name)
| EVAL area = CASE(
    resource LIKE "*graph*", "Graph",
    resource LIKE "*key vault*", "Key Vault",
    resource LIKE "*storage*", "Storage",
    resource LIKE "*cognitive*", "Cognitive Services",
    resource LIKE "*machine learning*", "Machine Learning",
    resource LIKE "*exchange*", "Exchange Online",
    resource LIKE "*resource manager*" OR resource LIKE "*service management*", "Resource Manager",
    null)
| WHERE area IS NOT NULL
| STATS requests = COUNT(*), areas = COUNT_DISTINCT(area), area_list = VALUES(area), outcomes = VALUES(event.outcome),
        agents = VALUES(user_agent.original), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
    BY app, source.ip, window = BUCKET(@timestamp, 1 hour)
| WHERE areas >= 4
| SORT areas DESC, first_seen
```

**False positives and tuning.** Automation that builds whole environments can touch four services in an hour. It does so again and again from the same address. A directory sync application only needs Microsoft Graph. This works for any application, not only Foxit.

**Rating.** Confidence medium, noise low, cost low.

### H3: Application calls Microsoft Graph from a script

**Hypothesis.** The attacker used the token to read the directory, mail or other data.

**Data source.** Microsoft Graph activity logs, which [must be switched on and sent to a workspace, storage or event hub first][4]. Fields: `service.id`, `url.path`, `http.request.method`. Foxit asks customers to look for [data access, new credentials and permission changes][1].

```esql
FROM logs-azure.graphactivitylogs-*
| WHERE @timestamp > NOW() - 60 days AND service.id IS NOT NULL AND source.ip IS NOT NULL
| EVAL agent = TO_LOWER(user_agent.original)
| WHERE agent RLIKE """.*(python-requests|python-urllib|python-httpx|aiohttp|curl/|go-http-client).*"""
| EVAL area = REPLACE(TO_LOWER(url.path), """^/(v1\.0|beta)/([a-z0-9]+).*$""", "$2"),
       write = CASE(http.request.method IN ("POST", "PATCH", "PUT", "DELETE"), 1, 0)
| STATS requests = COUNT(*), writes = SUM(write), failed = SUM(CASE(http.response.status_code >= 400, 1, 0)),
        areas = VALUES(area), agents = VALUES(user_agent.original),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY service.id, source.ip
| SORT writes DESC, requests DESC
```

```kql
service.id : * and url.path : (*v1.0* or *beta*) and user_agent.original : (*python* or *aiohttp* or curl* or Go-http-client*)
```

**False positives and tuning.** Your own scripts use the same libraries. Look up `service.id` in Enterprise applications, and start with the object ID of the Foxit application. An attacker can change the user agent, so also list every address that this object ID used.

**Rating.** Confidence medium, noise medium, cost medium.

### H4: Application adds credentials, permissions or roles

**Hypothesis.** An application with too many rights was used to create access that survives the deletion of the Foxit secret.

**Data source.** Microsoft Entra audit logs. Fields: `azure.auditlogs.operation_name`, `azure.auditlogs.properties.initiated_by.user.userPrincipalName`. This step is [not reported for the Foxit incident, but it followed a similar theft at Ivanti in December][3].

```esql
FROM logs-azure.auditlogs-*
| WHERE @timestamp > NOW() - 60 days
  AND (azure.auditlogs.operation_name IN ("Add service principal credentials", "Add app role assignment to service principal", "Add member to role", "Add delegated permission grant")
    OR azure.auditlogs.operation_name LIKE "Update application*Certificates and secrets management*")
  AND azure.auditlogs.properties.initiated_by.user.userPrincipalName IS NULL
| STATS changes = COUNT(*), succeeded = SUM(CASE(event.outcome == "success", 1, 0)),
        operations = VALUES(azure.auditlogs.operation_name), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
    BY source.ip, day = BUCKET(@timestamp, 1 day)
| SORT first_seen DESC
```

```kql
azure.auditlogs.operation_name : ("Add service principal credentials" or "Add app role assignment to service principal" or "Add member to role" or "Add delegated permission grant" or Update*application*Certificates*) and not azure.auditlogs.properties.initiated_by.user.userPrincipalName : *
```

Sigma: [h4_entra_app_role_assignment.yml](sigma/h4_entra_app_role_assignment.yml)

**False positives and tuning.** Provisioning tools and Microsoft services also make these changes without a user. Check which application made the change in the full event, and compare it with your change records.

**Rating.** Confidence medium, noise medium, cost low.

### H5: Azure or mail activity from an address that used the Foxit application

**Hypothesis.** The Foxit application held an Azure role or mail permission, and the attacker used it.

**Data source.** Entra sign-in logs joined by address with Azure activity logs, Key Vault and other resource logs, and the Microsoft 365 audit log. Foxit says to treat [an Azure role, a mail permission or any write permission as a priority][1].

```esql
FROM logs-azure.signinlogs-*, logs-azure.activitylogs-*, logs-azure.platformlogs-*, logs-o365.audit-*
| WHERE @timestamp > NOW() - 60 days AND source.ip IS NOT NULL
| EVAL app = TO_LOWER(COALESCE(azure.signinlogs.properties.app_display_name, service.name)),
       dataset = TO_LOWER(event.dataset)
| EVAL app_sign_in = CASE(app LIKE "*foxit*" AND user.name IS NULL AND event.outcome == "success", 1, 0),
       azure_event = CASE(dataset IN ("azure.activitylogs", "azure.platformlogs"), 1, 0),
       mail_event = CASE(dataset == "o365.audit" AND event.action == "MailItemsAccessed", 1, 0)
| WHERE app_sign_in + azure_event + mail_event > 0
| STATS app_sign_ins = SUM(app_sign_in), azure_events = SUM(azure_event), mail_reads = SUM(mail_event),
        actions = VALUES(event.action), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip
| WHERE app_sign_ins > 0 AND azure_events + mail_reads > 0
| SORT first_seen
```

**False positives and tuning.** Directory sync needs neither Azure nor mailboxes, so any hit deserves a look. The query misses an attacker who switches to another address after the sign-in.

**Rating.** Confidence high, noise low, cost medium.

### H6: Published address in Microsoft cloud logs

**Hypothesis.** The address from the known wave touched this tenant.

**Data source.** All Microsoft cloud logs with a source address. Foxit published [one address][1], which The Hacker News describes as [an exit of a commercial VPN][2].

```esql
FROM logs-azure.signinlogs-*, logs-azure.graphactivitylogs-*, logs-azure.auditlogs-*, logs-azure.activitylogs-*, logs-azure.platformlogs-*, logs-o365.audit-*
| WHERE @timestamp > NOW() - 60 days
| EVAL address = REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1")
| WHERE address == "149.88.98[.]71"
| STATS events = COUNT(*), datasets = VALUES(event.dataset), apps = VALUES(service.name), users = VALUES(user.name),
        actions = VALUES(event.action), outcomes = VALUES(event.outcome), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY address
```

**False positives and tuning.** Other people use the same VPN exit. A sign-in by an application from this address is the attack. A sign-in by a person may not be.

**Rating.** Confidence high, noise low, cost low.

## Triage

1. Export sign-in, audit, Graph and Azure activity logs first. Entra ID keeps sign-in logs for only [seven days on the free plan and 30 days on P1 and P2][3].
2. Find the application used for Foxit directory synchronization, and note its application ID, object ID and permissions.
3. List all its service principal sign-ins [since 24 November][1] by address and by resource.
4. A successful sign-in only shows that [a token was issued][3]. Use H3 and H5 to see what it was used for.
5. If the application has write permissions, run H4 for the whole tenant, not only for this application.

## Containment

1. Delete [every Foxit client secret, old and new][1], under App registrations, Certificates & secrets.
2. Leave synchronization off and [do not create a new secret until Foxit says it is safe][1].
3. Deleting the secret [does not stop SAML sign-in][1]. Disable the enterprise application too if you want to stop it.
4. Remove credentials, roles and permissions that H4 shows and nobody can explain.
5. Report findings to Foxit, but [never send the secret itself][1].

## Hardening

- Give a directory sync application read access to users and groups only.
- Limit the addresses an application may sign in from with [Conditional Access for workload identities][3].
- Keep a list of every vendor that holds a secret for your tenant.
- Prefer [federated credentials][3] to long-lived secrets.
- Send service principal sign-ins and Graph activity logs to your SIEM.

## References

1. [Security Advisory: Coordinated Cyberattack Affecting Foxit Systems, Including Foxit Admin Console][1], Foxit, 2026-12-31
2. [Foxit Confirms Admin Console Breach, Urges Microsoft Entra Users to Revoke App Secrets][2], The Hacker News, 2027-01-01
3. [Foxit Admin Console Breach: Vendor-Held Entra Secrets Used Across Tenants][3], Cloud Security Alliance Labs, 2027-01-01
4. [Access Microsoft Graph activity logs][4], Microsoft, undated

[1]: https://www.foxit.com/support/security-advisories/
[2]: https://thehackernews.com/2027/01/foxit-confirms-admin-console-breach.html
[3]: https://labs.cloudsecurityalliance.org/research/csa-research-note-foxit-admin-console-cross-tenant-entra-sec/
[4]: https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview
