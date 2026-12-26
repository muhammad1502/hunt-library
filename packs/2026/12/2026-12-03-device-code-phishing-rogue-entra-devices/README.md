# Device code phishing that plants rogue Entra ID devices on Microsoft 365 accounts

2026-12-03

**Severity: high.** Active campaign with hundreds of rogue devices, and the access survives a password reset until the device is deleted.

## What happened

Huntress tracked a device code phishing campaign that led to [468 rogue device registrations across 326 identities in 305 organizations][1] in November 2026. Victims approved a sign-in code, and the resulting sign-ins to the Microsoft Authentication Broker came from [residential proxy addresses that each served no more than two victims][1]. The attacker then redeemed the token from a new address with `python-requests` and [registered a Windows device in Entra ID][1], most often named `MH-` plus 16 uppercase hex characters and reporting build 10.0.19041.928, the ROADtools default. The new device gets a [Primary Refresh Token that keeps working after a password reset][1], which the attacker used to sign in to Azure Active Directory and Microsoft Office and reach OneDrive, SharePoint or Exchange. Huntress tracks [two other clusters of rogue devices][1], with names such as `DESKTOP-`, `Device-` and `GraphSpy-Device`, and has not tied any of the activity to a named actor.

## Who is at risk

- Any Microsoft 365 tenant where users can complete the device code flow. The lure seen by Huntress posed as an [Adobe-protected Non-Disclosure Agreement][1].
- Tenants where any user can register or join a device without MFA or a device limit, because [that is the step that gives lasting access][1].
- Organizations that answer a phished account with a password reset only. The [rogue device must be deleted][1] to cut the access.
- Tenants without Defender XDR connected: [Defender raised an incident on 25 of the 326 identities][1], and the audit log was the only record for the rest.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1566 | Phishing | Lure that walks the victim through the device code flow |
| T1528 | Steal Application Access Token | Access and refresh tokens for the Microsoft Authentication Broker handed over by the victim |
| T1550.001 | Use Alternate Authentication Material: Application Access Token | Stolen token redeemed with python-requests against the device registration service |
| T1098.005 | Account Manipulation: Device Registration | Rogue Windows device registered to the phished account |
| T1078.004 | Valid Accounts: Cloud Accounts | Later sign-ins to Microsoft Office, OneDrive, SharePoint and Exchange as the victim |
| T1090.002 | Proxy: External Proxy | Device code sign-ins routed through residential and callback proxies |
| T1588.002 | Obtain Capabilities: Tool | ROADtools and GraphSpy defaults in device builds and names |
| T1583 | Acquire Infrastructure | Rotating datacenter addresses for the scripted sign-ins |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. They come from [Huntress][1]. In the most recent stretch the five datacenter addresses were used one at a time and switched every few days, so check the date of any match. The report also lists 27 `MH-` device names seen in two or more organizations. H3 matches all of them, and any new ones, by the pattern `^MH-[0-9A-F]{16}$`. The `python-requests` user agents are common and weak on their own.

## Hunts

Huntress found the [easiest path is to follow the suspicious session][1]: interactive broker sign-ins, then non-interactive sign-ins from a new address with a script user agent, then the device registration in the audit log. H1, H2 and H5 follow that chain. H3 and H4 look at single events.

### H1: Authentication Broker sign-in followed by a scripted sign-in for the same account

**Hypothesis.** A user approved a device code for the Microsoft Authentication Broker, and within the hour the attacker redeemed the token from another address with a script.

**Data source.** Entra ID sign-in logs, interactive and non-interactive. Fields: `azure.signinlogs.properties.user_principal_name`, `azure.signinlogs.properties.app_display_name`, `user_agent.original`, `source.ip`, `event.outcome`.

```esql
FROM logs-azure.signinlogs-*
| WHERE @timestamp > NOW() - 60 days AND source.ip IS NOT NULL
| EVAL account = TO_LOWER(azure.signinlogs.properties.user_principal_name),
       app = TO_LOWER(azure.signinlogs.properties.app_display_name),
       agent = TO_LOWER(user_agent.original)
| EVAL broker_time = CASE(app == "microsoft authentication broker", @timestamp, null),
       script_time = CASE(event.outcome == "success"
         AND agent RLIKE """(python-requests|python-httpx|axios|node-fetch|undici)(/.*)?|node""", @timestamp, null)
| WHERE account IS NOT NULL AND (broker_time IS NOT NULL OR script_time IS NOT NULL)
| STATS first_broker = MIN(broker_time), last_script = MAX(script_time), addresses = COUNT_DISTINCT(source.ip),
        broker_ips = VALUES(CASE(broker_time IS NOT NULL, TO_STRING(source.ip), null)),
        script_ips = VALUES(CASE(script_time IS NOT NULL, TO_STRING(source.ip), null)),
        countries = VALUES(source.geo.country_name), agents = VALUES(user_agent.original) BY account
| EVAL minutes = DATE_DIFF("minutes", first_broker, last_script)
| WHERE minutes >= 0 AND minutes <= 60 AND addresses >= 2
| SORT last_script DESC
```

KQL, for the scripted sign-ins alone:

```kql
azure.signinlogs.properties.user_principal_name : * and event.outcome : "success" and user_agent.original : (python-requests* or python-httpx* or axios* or node-fetch* or undici* or node)
```

**False positives and tuning.** The ES|QL version compares the first broker sign-in with the last scripted one in the window, so a user who also runs an approved script can show up. Check `script_ips` against your own networks. If your sign-in data has the authentication protocol, keep rows where the broker sign-in used the device code flow. Huntress saw the first broker sign-ins return the interrupt code [AADSTS50199][1], which is another useful filter.

**Rating.** Confidence medium, noise medium, cost low.

### H2: Device registered within an hour of a broker or scripted sign-in

**Hypothesis.** The attacker used the stolen token to register a device for the same account within minutes.

**Data source.** Entra ID sign-in logs and audit logs. Microsoft lists [Register device and Add device][2] as audit activities in the Device category. Fields: `azure.auditlogs.operation_name`, `azure.auditlogs.properties.initiated_by.user.userPrincipalName`, `azure.signinlogs.properties.user_principal_name`, `user_agent.original`.

```esql
FROM logs-azure.signinlogs-*, logs-azure.auditlogs-*
| WHERE @timestamp > NOW() - 60 days
| EVAL account = TO_LOWER(COALESCE(azure.signinlogs.properties.user_principal_name, azure.auditlogs.properties.initiated_by.user.userPrincipalName)),
       app = TO_LOWER(azure.signinlogs.properties.app_display_name),
       agent = TO_LOWER(user_agent.original)
| EVAL lead_time = CASE(azure.signinlogs.properties.user_principal_name IS NOT NULL
         AND (app == "microsoft authentication broker" OR agent RLIKE """(python-requests|python-httpx|axios|node-fetch|undici)(/.*)?|node"""), @timestamp, null),
       device_time = CASE(azure.auditlogs.operation_name IN ("Register device", "Add device"), @timestamp, null)
| WHERE account IS NOT NULL AND (lead_time IS NOT NULL OR device_time IS NOT NULL)
| STATS first_lead = MIN(lead_time), first_device = MIN(device_time),
        operations = VALUES(azure.auditlogs.operation_name), apps = VALUES(azure.signinlogs.properties.app_display_name),
        agents = VALUES(user_agent.original), addresses = VALUES(TO_STRING(source.ip)),
        countries = VALUES(source.geo.country_name) BY account
| EVAL minutes = DATE_DIFF("minutes", first_lead, first_device)
| WHERE minutes >= 0 AND minutes <= 60
| SORT first_device DESC
```

KQL, for every device registration:

```kql
azure.auditlogs.operation_name : ("Register device" or "Add device")
```

Sigma: [h2_entra_device_registration.yml](sigma/h2_entra_device_registration.yml)

**False positives and tuning.** Phones and new laptops use the broker during enrollment, so a broker sign-in followed by a registration can be normal. A scripted user agent before the registration is not. Review rows where `agents` holds a script client first. The KQL and Sigma versions return every registration and suit a low-priority alert or a daily review.

**Rating.** Confidence medium, noise medium, cost low.

### H3: Device registration with an MH- name or a tool's default Windows build

**Hypothesis.** A registered device carries the campaign's name pattern or a build that public tools hardcode.

**Data source.** Entra ID audit logs. Huntress notes that these events hold the [device name, reported Windows build and join type][1]. The query reads them from the raw event in `event.original`, so check that your pipeline keeps it. Fields: `azure.auditlogs.operation_name`, `event.original`, `azure.auditlogs.properties.initiated_by.user.userPrincipalName`.

```esql
FROM logs-azure.auditlogs-*
| WHERE @timestamp > NOW() - 60 days AND azure.auditlogs.operation_name IN ("Register device", "Add device")
| EVAL raw = event.original
| EVAL name_pattern = CASE(
    raw RLIKE """.*[^A-Za-z0-9-]MH-[0-9A-F]{16}[^A-Za-z0-9].*""", "MH- plus 16 hex",
    raw RLIKE """.*GraphSpy-Device.*""", "GraphSpy default name",
    raw RLIKE """.*[^A-Za-z0-9-]Device-[0-9A-Fa-f]{8}[^A-Za-z0-9].*""", "Device- plus 8 hex",
    raw RLIKE """.*[^A-Za-z0-9-]DESKTOP-([A-Z0-9]{6}|[A-Z0-9]{8})[^A-Za-z0-9].*""", "DESKTOP- plus 6 or 8",
    null),
       tool_build = CASE(raw RLIKE """.*[^0-9.]10\.0\.(19041\.928|19045\.2006|19045\.0|26100)[^0-9.].*""",
    REPLACE(raw, """^.*[^0-9.](10\.0\.(19041\.928|19045\.2006|19045\.0|26100))[^0-9.].*$""", "$1"), null)
| WHERE tool_build IS NOT NULL OR name_pattern IN ("MH- plus 16 hex", "GraphSpy default name")
| STATS registrations = COUNT(*), builds = VALUES(tool_build), patterns = VALUES(name_pattern),
        operations = VALUES(azure.auditlogs.operation_name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY azure.auditlogs.properties.initiated_by.user.userPrincipalName
| SORT first_seen DESC
```

**False positives and tuning.** Huntress lists builds [10.0.19041.928, 10.0.19045.2006, 10.0.19045.0 and 10.0.26100][1] without a revision number. A patched Windows device reports a full build such as 10.0.26100.2894, which the query skips. A Windows 10 version 2004 machine that was never patched can still report 10.0.19041.928, so confirm that the device has no hardware identifiers. `DESKTOP-` and `Device-` names are labels only: Windows itself names computers `DESKTOP-` plus seven characters. There is no KQL version, because `event.original` is usually not indexed.

**Rating.** Confidence high, noise low, cost low.

### H4: User sign-ins from scripting clients and tool user agents

**Hypothesis.** A user account signs in with a script library, the ROADtools registration client, a headless browser or one of the odd browser strings in the report.

**Data source.** Entra ID sign-in logs. Huntress saw the non-interactive logs [switch from a normal browser to a programmatic user agent][1], and ROADtools [registers devices as `Dsreg/10.0 (Windows 10.0.19041.928)`][1]. Fields: `azure.signinlogs.properties.user_principal_name`, `user_agent.original`, `source.ip`, `source.as.organization.name`.

```esql
FROM logs-azure.signinlogs-*
| WHERE @timestamp > NOW() - 60 days AND azure.signinlogs.properties.user_principal_name IS NOT NULL
| EVAL agent = TO_LOWER(user_agent.original)
| EVAL client = CASE(
    agent RLIKE """(python-requests|python-httpx|axios|node-fetch|undici)(/.*)?|node""", "scripting library",
    agent LIKE "dsreg/*", "device registration client",
    agent LIKE "*headlesschrome*", "headless browser",
    agent LIKE "*webview/3.0*edge/18.19044*", "old embedded browser",
    agent IN ("mozilla/5.0 (windows nt 10.0; win64; x64)", "mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36"), "cut short browser string",
    null)
| WHERE client IS NOT NULL
| STATS sign_ins = COUNT(*), successes = SUM(CASE(event.outcome == "success", 1, 0)),
        apps = VALUES(azure.signinlogs.properties.app_display_name), agents = VALUES(user_agent.original),
        addresses = VALUES(TO_STRING(source.ip)), countries = VALUES(source.geo.country_name),
        networks = VALUES(source.as.organization.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY azure.signinlogs.properties.user_principal_name, client
| SORT first_seen DESC
```

```kql
azure.signinlogs.properties.user_principal_name : * and user_agent.original : (python-requests* or python-httpx* or axios* or node-fetch* or undici* or node or Dsreg* or *HeadlessChrome*)
```

Sigma: [h4_entra_signin_tool_user_agent.yml](sigma/h4_entra_signin_tool_user_agent.yml)

**False positives and tuning.** Reporting, backup and migration jobs that run as a user will show up. Exclude them by account and address, not by user agent. Windows devices that register can also send a `Dsreg/` user agent, so look at the build in brackets: 10.0.19041.928 is the ROADtools default. Huntress found that most scripted attempts from the datacenter addresses [failed][1], so failed rows count too.

**Rating.** Confidence medium, noise medium, cost low.

### H5: Device registered from an address new to the account

**Hypothesis.** The registration came from an address that the account had not used before that day, such as the datacenter or proxy address that redeemed the token.

**Data source.** Entra ID sign-in logs and audit logs. Fields: `source.ip`, `azure.auditlogs.properties.initiated_by.user.ipAddress`, `azure.auditlogs.operation_name`, user principal names from both logs.

```esql
FROM logs-azure.signinlogs-*, logs-azure.auditlogs-*
| WHERE @timestamp > NOW() - 60 days
| EVAL account = TO_LOWER(COALESCE(azure.signinlogs.properties.user_principal_name, azure.auditlogs.properties.initiated_by.user.userPrincipalName)),
       address = COALESCE(TO_STRING(source.ip), azure.auditlogs.properties.initiated_by.user.ipAddress),
       signin_time = CASE(azure.signinlogs.properties.user_principal_name IS NOT NULL AND event.outcome == "success", @timestamp, null),
       device_time = CASE(azure.auditlogs.operation_name IN ("Register device", "Add device"), @timestamp, null)
| WHERE account IS NOT NULL AND address IS NOT NULL AND (signin_time IS NOT NULL OR device_time IS NOT NULL)
| STATS first_signin = MIN(signin_time), registered = MIN(device_time),
        apps = VALUES(azure.signinlogs.properties.app_display_name), agents = VALUES(user_agent.original),
        countries = VALUES(source.geo.country_name), networks = VALUES(source.as.organization.name) BY account, address
| WHERE registered IS NOT NULL
| EVAL hours_known = DATE_DIFF("hours", first_signin, registered)
| WHERE first_signin IS NULL OR hours_known < 24
| SORT registered DESC
```

**False positives and tuning.** New staff, travel and a laptop set up in a new office all register from fresh addresses. Rows where `networks` is a hosting provider, or `countries` differs from where the user works, come first. Registrations without an address in the audit event are not covered. This hunt needs counting, so there is no KQL version.

**Rating.** Confidence low, noise high, cost low.

### H6: Published indicators

**Hypothesis.** The tenant saw sign-ins or changes from the datacenter addresses that ran the scripted sign-ins.

**Data source.** Entra ID sign-in logs and audit logs. Fields: `source.ip`, `azure.auditlogs.properties.initiated_by.user.ipAddress`.

```esql
FROM logs-azure.signinlogs-*, logs-azure.auditlogs-*
| WHERE @timestamp > NOW() - 60 days
| EVAL address = REPLACE(COALESCE(TO_STRING(source.ip), azure.auditlogs.properties.initiated_by.user.ipAddress), """\.([0-9]+)$""", "[.]$1"),
       account = TO_LOWER(COALESCE(azure.signinlogs.properties.user_principal_name, azure.auditlogs.properties.initiated_by.user.userPrincipalName))
| WHERE address IN ("181.214.147[.]42", "92.62.251[.]249", "37.252.11[.]196", "146.103.38[.]149", "193.109.193[.]166")
| STATS events = COUNT(*), successes = SUM(CASE(event.outcome == "success", 1, 0)), accounts = VALUES(account),
        agents = VALUES(user_agent.original), operations = VALUES(azure.auditlogs.operation_name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY address
| SORT first_seen
```

**False positives and tuning.** The query defangs the log value before it compares, so you can paste it as it is. Huntress says [no proxy address served more than two victims][1], so the residential proxy side cannot be blocked by list. A miss here means little; rely on H1 to H5.

**Rating.** Confidence medium, noise low, cost low.

## Triage

1. For each account from H1 to H6, list its registered devices in Entra ID. Look for names that match `^MH-[0-9A-F]{16}$`, `DESKTOP-` plus six or eight characters, `Device-` plus eight hex characters or `GraphSpy-Device`, and for devices without hardware identifiers.
2. Follow the session: broker sign-ins, then non-interactive sign-ins from the new address, then the registration. Note every address and user agent.
3. Check the sign-ins after the registration for Microsoft Office, OneDrive, SharePoint and Exchange, which is where Huntress saw the attacker [go next][1].
4. Review the account's MFA methods and inbox rules. Remove anything the user does not recognize.
5. Search the other hunts for the same address over the same days. The datacenter addresses each [hit dozens of accounts][1] across organizations.

## Containment

1. Delete the rogue device, revoke the user's sessions and reset the credentials. Huntress stresses that a [password reset alone does not remove access][1].
2. Block the domains and addresses in [iocs.csv](iocs.csv) at DNS, the proxy and the firewall.

## Hardening

- Block the device code flow with a Conditional Access [authentication flows policy][3], or allow it only for documented cases.
- Limit who can register or join devices, cap the devices per user, and [require MFA to register a device][1].
- On licenses below Entra ID P1, turn on security defaults. With P1 or P2, require compliant devices and use risk-based Conditional Access, as [Huntress recommends][1].
- Alert on H3 and on the H4 Sigma rule all the time. Review device registrations (H2 KQL) daily.

## References

1. [M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations][1], Huntress, 2026-12-03
2. [Microsoft Entra audit log activity reference][2], Microsoft, undated
3. [Block authentication flows with Conditional Access policy][3], Microsoft, undated

[1]: https://www.huntress.com/blog/device-code-phishing-m365-registrations
[2]: https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities
[3]: https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows
