# QuickBooks tech support scam hides an attacker account in QuickBooks Online

2026-12-08

**Severity: high.** A phone scam ends in a SYSTEM remote session and a hidden QuickBooks Online user that outlives a rebuild of the computer.

## What happened

On 17 November 2026 a caller posing as Intuit QuickBooks support [talked a small business user into a LogMeIn Rescue session][1], Huntress reports. The user typed a short link, most likely read out over the phone, entered a PIN and ran the applet, which was then elevated to a SYSTEM service after a UAC prompt. During the session the attacker [opened the Manage Users page in QuickBooks Online (QBO) and dropped three fake QuickBooks tools][1] in the root of the C drive. A signed billing app pushes the victim to pay a fake renewal and starts again at every logon, and a scareware scanner shows fake file corruption. An unpacked Chrome extension [hides the attacker's QBO user row][1] and the accountant count, so the owner does not see the extra seat.

## Who is at risk

- Small businesses that keep their books in QuickBooks Online. The [extra QBO seat lives at Intuit][1], so reimaging the computer or resetting its password does not remove it.
- Staff who can approve a UAC prompt. The elevation to SYSTEM [needed the user to approve one][1].
- Networks that allow PIN based LogMeIn Rescue sessions, because such a session [looks like ordinary IT support][1] to most security tools.
- Chrome users who can turn on Developer Mode. The extension [loads unpacked][1] and never went through Chrome Web Store review.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1566.004 | Phishing: Spearphishing Voice | Caller posing as QuickBooks support |
| T1204.002 | User Execution: Malicious File | User downloads and runs the Rescue applet |
| T1219.002 | Remote Access Tools: Remote Desktop Software | PIN based LogMeIn Rescue session |
| T1543.003 | Create or Modify System Process: Windows Service | Rescue applet installs itself as a SYSTEM service |
| T1548.002 | Abuse Elevation Control Mechanism: Bypass User Account Control | User approves the UAC prompt for the elevation |
| T1105 | Ingress Tool Transfer | Three fake QuickBooks tools written to the root of C: |
| T1036.005 | Masquerading: Match Legitimate Resource Name or Location | Tools named and branded as QuickBooks support |
| T1553.002 | Subvert Trust Controls: Code Signing | Billing app signed through Microsoft Trusted Signing |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Run value and Startup shortcut that start the app with --agent |
| T1176.001 | Software Extensions: Browser Extensions | Unpacked QB Premium Help extension on Intuit pages |
| T1059.007 | Command and Scripting Interpreter: JavaScript | Content script and remote script that hide the user row |
| T1564 | Hide Artifacts | Attacker user and accountant count hidden in QBO |
| T1098.003 | Account Manipulation: Additional Cloud Roles | Extra user or accountant seat in the victim's QBO company |
| T1113 | Screen Capture | Extension chat sends screenshots of the QBO tab |
| T1071.001 | Application Layer Protocol: Web Protocols | Tools call their backends over HTTPS |

## IOCs

All indicators are in [iocs.csv](iocs.csv), defanged, each with its source. They come from [Huntress][1]. The report also lists call center numbers shown by the extension (+1 201-502-4191 and +1 833-451-0059) and a publisher phone number (+1 202-595-8695). The CSV has no type for phone numbers, so check them by hand in call and payment records.

## Hunts

H1 and H2 find the remote session. H3 to H5 find the toolkit on the computer. H6 and H7 find its backend. No log source in this library shows users added inside QBO, so that check is in Triage.

### H1: LogMeIn Rescue applet started from a browser download and elevated to a service

**Hypothesis.** A user ran a LogMeIn Rescue applet that a browser saved in Downloads, and the same computer then started the Rescue service as SYSTEM.

**Data source.** Elastic Defend or Sysmon process events. Fields: `process.parent.name`, `process.executable`, `process.name`, `process.command_line`, `host.name`. Huntress notes that a PIN session is [tied to one technician account][1], so keep the `-sid` value and the time from the service command line.

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL name = TO_LOWER(process.name), parent = TO_LOWER(process.parent.name),
       exe = TO_LOWER(process.executable), cmd = TO_LOWER(process.command_line)
| EVAL browser_applet = CASE(parent IN ("chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe")
         AND exe RLIKE """.*\\downloads\\[^\\]*logmeinrescue[^\\]*\.exe""", 1, 0),
       system_service = CASE(name == "lmi_rescue_srv.exe" AND parent == "services.exe" AND cmd LIKE "*-service*", 1, 0)
| WHERE browser_applet + system_service > 0
| STATS applets = SUM(browser_applet), services = SUM(system_service), commands = VALUES(process.command_line),
        users = VALUES(user.name), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| WHERE applets > 0 AND services > 0
| SORT first_seen
```

KQL, for the applet start alone:

```kql
process.parent.name : ("chrome.exe" or "msedge.exe" or "firefox.exe" or "brave.exe" or "opera.exe") and process.executable : *Downloads*LogMeInRescue*.exe
```

Sigma: [h1_logmein_rescue_applet_from_browser.yml](sigma/h1_logmein_rescue_applet_from_browser.yml)

**False positives and tuning.** If your own help desk uses Rescue with PIN codes, each of its sessions looks the same. Match the time and the `-sid` value against your technician session list and drop the ones you own. If you never use Rescue, every row needs a look. The KQL and Sigma versions also show applets that were never elevated.

**Rating.** Confidence medium, noise medium, cost medium.

### H2: LogMeIn Rescue PIN page opened from a web browser

**Hypothesis.** A user reached the Rescue PIN entry page, often right after typing a short link the caller read out. In the case, browser history showed that the user [typed the short link with no link click before it][1], and it led to the PIN page. The link was `support[.]me`.

**Data source.** Web proxy logs. Fields: `url.domain`, `url.path`, `source.ip`. HTTPS needs TLS inspection to log the path.

```esql
FROM logs-zscaler_zia.web-*, logs-squid.log-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 60 days
| EVAL domain = TO_LOWER(url.domain), path = TO_LOWER(url.path)
| EVAL pin_page = CASE(domain LIKE "*logmeinrescue*" AND path LIKE "/customer/code.aspx*", 1, 0),
       short_link = CASE(domain RLIKE """(www\.)?support\.me""", 1, 0)
| WHERE pin_page + short_link > 0
| STATS pin_pages = SUM(pin_page), short_links = SUM(short_link), sites = VALUES(domain),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip
| WHERE pin_pages > 0
| SORT first_seen
```

```kql
url.domain : *logmeinrescue* and url.path : *Customer/Code.aspx*
```

**False positives and tuning.** The PIN page and the short link belong to LogMeIn and are not malicious. If your help desk uses Rescue, its customer sessions show here too, so compare times with help desk tickets. The `short_links` column shows whether the user typed the link first.

**Rating.** Confidence low, noise medium, cost high.

### H3: QuickBooks branded toolkit written to disk

**Hypothesis.** The remote session wrote the fake billing app, the scanner or the unpacked extension to the root of `C:\`, which needs the admin rights the elevated session gave.

**Data source.** Elastic Defend or Sysmon file events. Fields: `file.path`, `file.name`, `process.name`, `host.name`.

```esql
FROM logs-endpoint.events.file-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(file.path)
| EVAL signal = CASE(
    path RLIKE """c:\\(quickbooks support manager|intuitfilescanutil)\.exe""", "fake QuickBooks tool in the root of C:",
    path RLIKE """c:\\qb-help-chrome-ext[^\\]*\\.*""", "unpacked QB Premium Help extension",
    path RLIKE """.*\\start menu\\programs\\startup\\quickbooks support manager agent\.lnk""", "Startup shortcut for the agent",
    path RLIKE """.*\\appdata\\roaming\\quickbookssupport\\(session|app_token)\.dat""", "billing app session files",
    path RLIKE """.*\\appdata\\local\\quickqbhelp\\.*""", "billing app cache",
    path RLIKE """c:\\[^\\]+\.exe""", "other program written to the root of C:",
    null)
| WHERE signal IS NOT NULL
| STATS files = COUNT_DISTINCT(path), signals = VALUES(signal), paths = VALUES(file.path),
        writers = VALUES(process.name), first_seen = MIN(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.name : ("QuickBooks Support Manager.exe" or "IntuitFileScanUtil.exe" or "QuickBooks Support Manager Agent.lnk") or file.path : (*qb-help-chrome-ext* or *QuickQBHelp* or *QuickBooksSupport*app_token.dat)
```

Sigma: [h3_quickbooks_toolkit_files.yml](sigma/h3_quickbooks_toolkit_files.yml)

**False positives and tuning.** The named files have no normal use. The last signal, any program written to the root of `C:\`, catches renamed builds but also some installers and admin tools. Review the `writers` column and exclude known installers by process, not by path.

**Rating.** Confidence high, noise low, cost medium.

### H4: Run value that starts the billing app in agent mode

**Hypothesis.** The billing app added a Run value that [starts it with `--agent`][1] at every logon.

**Data source.** Elastic Defend or Sysmon registry events. Fields: `registry.path`, `registry.data.strings`, `process.name`.

```esql
FROM logs-endpoint.events.registry-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL reg = TO_LOWER(registry.path), data = TO_LOWER(MV_CONCAT(registry.data.strings, " "))
| EVAL signal = CASE(
    reg RLIKE """.*\\currentversion\\run\\quickbookssupportagent""", "QuickBooksSupportAgent Run value",
    reg RLIKE """.*\\currentversion\\run\\[^\\]+""" AND data RLIKE """.*c:\\[^\\]+\.exe\"? +--agent.*""", "Run value starts a program in the root of C: with --agent",
    null)
| WHERE signal IS NOT NULL
| KEEP @timestamp, host.name, user.name, process.name, registry.path, registry.data.strings, signal
| SORT @timestamp
```

```kql
registry.path : *CurrentVersion*Run*QuickBooksSupportAgent
```

Sigma: [h4_quickbooks_agent_run_key.yml](sigma/h4_quickbooks_agent_run_key.yml)

**False positives and tuning.** The `QuickBooksSupportAgent` value has no normal use. The second signal looks for any Run value that starts a program in the root of `C:\` with `--agent`, to catch a renamed value. Real QuickBooks Desktop installs under `Program Files`.

**Rating.** Confidence high, noise low, cost medium.

### H5: Fake QuickBooks programs started

**Hypothesis.** The billing app or the scanner ran from the root of `C:\`, or a program signed with the same certificate ran anywhere.

**Data source.** Elastic Defend process events, which carry the signer. Sysmon events match on the path only. Fields: `process.executable`, `process.command_line`, `process.code_signature.subject_name`.

```esql
FROM logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 60 days
| EVAL exe = TO_LOWER(process.executable), cmd = TO_LOWER(process.command_line),
       signer = TO_LOWER(process.code_signature.subject_name)
| EVAL signal = CASE(
    exe RLIKE """c:\\(quickbooks support manager|intuitfilescanutil)\.exe""", "fake QuickBooks tool",
    signer LIKE "*pavinayan sharma*", "signed with the certificate on the billing app",
    exe RLIKE """c:\\[^\\]+\.exe""" AND cmd LIKE "*--agent*", "agent mode from the root of C:",
    null)
| WHERE signal IS NOT NULL
| STATS starts = COUNT(*), signals = VALUES(signal), commands = VALUES(process.command_line),
        parents = VALUES(process.parent.name), hashes = VALUES(process.hash.sha256),
        first_seen = MIN(@timestamp) BY host.name, user.name
| SORT first_seen
```

```kql
process.name : ("QuickBooks Support Manager.exe" or "IntuitFileScanUtil.exe") or process.code_signature.subject_name : *Pavinayan*
```

Sigma: [h5_fake_quickbooks_process.yml](sigma/h5_fake_quickbooks_process.yml)

**False positives and tuning.** Microsoft Trusted Signing issues [certificates that last about three days][1], so the thumbprint in `iocs.csv` can change between builds. The subject name `Pavinayan Sharma` is the better match. Any row here needs a look.

**Rating.** Confidence high, noise low, cost medium.

### H6: Backend requests from the billing app and the extension

**Hypothesis.** The billing app and the extension call fixed API paths on their backends, such as [`/api/remote-scripts` and `/api/app/esign-link`][1]. A path match still works if the operator moves to a new domain.

**Data source.** Web proxy logs with TLS inspection. Fields: `url.path`, `url.query`, `url.domain`, `source.ip`.

```esql
FROM logs-zscaler_zia.web-*, logs-squid.log-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 60 days
| EVAL path = TO_LOWER(url.path), query = TO_LOWER(url.query)
| EVAL marker = CASE(
    path == "/api/remote-scripts", "extension remote script",
    path == "/api/app/esign-link", "billing app e-signature link",
    path == "/api/app/config" AND query LIKE "*key=support_phone*", "billing app phone number",
    path IN ("/api/help-config", "/api/library", "/api/misses", "/api/steps"), "extension help content",
    path IN ("/api/app/login", "/api/chat"), "login or chat",
    null)
| WHERE marker IS NOT NULL
| EVAL strong = CASE(marker IN ("extension remote script", "billing app e-signature link", "billing app phone number"), 1, 0)
| STATS requests = COUNT(*), markers = VALUES(marker), kinds = COUNT_DISTINCT(marker), strong = MAX(strong),
        sites = VALUES(url.domain), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip
| WHERE strong == 1 OR kinds >= 2
| SORT first_seen
```

```kql
url.path : ("/api/remote-scripts" or "/api/app/esign-link") or (url.path : "/api/app/config" and url.query : *support_phone*)
```

**False positives and tuning.** Paths such as `/api/chat` and `/api/library` are common, so the ES|QL version needs one of the three rare paths or two kinds of path from one address. Check `sites` against `iocs.csv` and look up any new domain in your proxy history.

**Rating.** Confidence medium, noise medium, cost high.

### H7: Published indicators

**Hypothesis.** A computer looked up a known backend or holds a file from the toolkit.

**Data source.** Endpoint, DNS and proxy logs. Fields: `dns.question.name`, `url.domain`, `process.hash.sha256`, `file.hash.sha256`.

```esql
FROM logs-endpoint.events.*, logs-network_traffic.dns-*, logs-zscaler_zia.web-*, logs-squid.log-*, logs-network_traffic.http-*
| WHERE @timestamp > NOW() - 60 days
| EVAL domain = REPLACE(TO_LOWER(COALESCE(dns.question.name, url.domain)), """\.""", "[.]"),
       sha256 = COALESCE(process.hash.sha256, file.hash.sha256)
| WHERE domain IN ("supportmanager[.]vercel[.]app", "qbhelp[.]gmceltd[.]com", "hqmjhwongtcvlojarsbm[.]supabase[.]co",
                   "owqzankmhocqvadnenyk[.]supabase[.]co", "gmeltd[.]com", "gmeltdus[.]com", "qbpremiumsupports[.]com")
  OR sha256 IN (
    "45c2031993c80d83727c8f9f2b4387e354adda84b94ae3c4d80e3ddc1b1065ac",
    "82defebabd7f3d2fd18c6c90cbd7141302abc0118d1ca844f7d95729e958cf4d",
    "fab4797ffcc5d7a06bec29298ebe41d2f0605375b0312d6a703e3f15a3b822af",
    "b6388c1bf3a98aff4c58d1a9dff4030c49ba82be61d64b5113c075eebf3632a8",
    "319b59afc903ab547516a6cd1e3ee65b258e1053d98395a82b19d3ef65c4edd4",
    "bb0fe17bd6987ec56309479cc1acd550ac5f83159f6a0596e35793ece4b18c4a",
    "d6ee32f302513eec72c656bd82dec65fd5beeff373cef3f827fc72c2dca8a596",
    "f862c8a65a5927e7e1f2b5886958d7f37e8e086c605013ad07dbdfb1b9d0d718",
    "0bf642bd6feb5f4945760f91b6728f4f4435c0ad235d16b71ad5a08710dfe861")
| STATS events = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, domain, sha256
| SORT first_seen
```

**False positives and tuning.** The query defangs the log value before it compares, so you can paste it as it is. The two Supabase names are projects on a shared platform, so match the full name only. The hashes of the extension files show up only if your endpoint tool hashes script files.

**Rating.** Confidence high, noise low, cost high.

## Triage

1. Ask the user about the call, the link they typed and any payment. Note the time of the Rescue session from H1.
2. Sign in to QBO from another computer, or from a browser profile without the extension, and open Manage users and the Accountants tab. Look for `nikhil@qbpremiumsupports[.]com` and any seat you did not add. The extension [only hides rows in the browser where it runs][1].
3. In Chrome, open the extensions page and look for `QB Premium Help` loaded from `C:\qb-help-chrome-ext (1)\` and for Developer Mode turned on.
4. Check the computer for the mutex `Local\QuickQBHelpAgentMutex`, the folder `%APPDATA%\QuickBooksSupport\` and the folder `C:\QuickBooks Support Manager.exe.WebView2\`.

## Containment

1. Remove any seat you did not add, then review vendor bank details, payees and payroll direct deposit changes since the session. Huntress names these as [the money paths a hidden seat can use][1].
2. If the user entered card or bank details in the billing app, treat them as exposed and contact the bank.
3. Remove the Run value, the Startup shortcut, the tools and the extension. Removing them does not remove the QBO seat, so remove the seat first.
4. Block the domains and addresses in [iocs.csv](iocs.csv) at DNS, the proxy and the firewall.
5. Add the file hashes in [iocs.csv](iocs.csv) to the block list of your endpoint protection.

## Hardening

- Tell staff that Intuit support [will not ask them to install remote access software with a PIN read over the phone][1], or to pay through a desktop app.
- If your IT team does not use LogMeIn Rescue, block the Rescue customer applet and PIN page. If it does, alert on H1 for hosts outside a ticket.
- Remove local admin rights from office staff, so a UAC prompt needs IT credentials.
- Use Chrome policy to block Developer Mode and unpacked extensions, and allow only listed extensions.
- Review QBO users and accountants on a schedule, from a clean device.
- Alert on the H3, H4 and H5 Sigma rules all the time.

## References

1. [QuickBooks Tech Support Scam Hides an Account in QBO][1], Huntress, 2026-12-08

[1]: https://www.huntress.com/blog/quickbooks-tech-support-scam
