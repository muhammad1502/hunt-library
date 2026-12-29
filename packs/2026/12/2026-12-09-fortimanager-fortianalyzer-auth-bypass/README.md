# FortiManager and FortiAnalyzer login bypass used to add a rogue administrator

2026-12-09

**Severity: critical.** A stranger can run commands on the system that manages the firewalls, and Fortinet has seen it used in attacks.

## What happened

On 9 December 2026 Fortinet published an advisory for an [improper authentication flaw in FortiManager and FortiAnalyzer][1]. A stranger without a login can [run unauthorized code or commands][1] through crafted HTTP or HTTPS requests to the administrative interface. Fortinet found the flaw [being exploited in the wild on FortiManager][1] and listed four addresses and one added file as signs of it. The file name starts with the name of a [rogue administrator account called `a`][1]. CISA added the flaw to its [Known Exploited Vulnerabilities catalog on 10 December][2].

## Who is at risk

- FortiManager and FortiAnalyzer [8.0.1 through 8.0.2 and 7.6.8][1], and the Cloud editions of the same versions.
- Not affected, per the advisory: [the 7.4 and 7.2 branches][1].
- Every device the FortiManager manages. Fortinet says data [may have been taken from the FortiManager database][1] and that the credentials of all managed devices should be changed.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1190 | Exploit Public-Facing Application | Crafted requests to the administrative interface that skip the login |
| T1136.001 | Create Account: Local Account | Rogue administrator account named `a` on the appliance |

## IOCs

The four addresses and the file `/tmp/a_auth_keys.bak` from the [Fortinet advisory][1] are in [iocs.csv](iocs.csv). The advisory gives no dates for the addresses.

## Hunts

### H1: Traffic to or from the four attacker addresses

**Hypothesis.** One of the addresses Fortinet lists connected to the management interface of a FortiManager or FortiAnalyzer, or an appliance connected out to one.

**Data source.** Firewall and endpoint network logs. Fields: `source.ip`, `destination.ip`, `destination.port`, `observer.name`. The addresses come from the [Fortinet advisory][1].

```esql
FROM logs-endpoint.events.network-*, logs-panw.panos-*, logs-fortinet_fortigate.log-*, logs-cisco_asa.log-*
| WHERE @timestamp > NOW() - 90 days
| EVAL src = REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1"),
       dst = REPLACE(TO_STRING(destination.ip), """\.([0-9]+)$""", "[.]$1")
| WHERE src IN ("166.88.100[.]226", "13.193.195[.]208", "96.126.191[.]254", "107.149.105[.]246")
  OR dst IN ("166.88.100[.]226", "13.193.195[.]208", "96.126.191[.]254", "107.149.105[.]246")
| STATS events = COUNT(*), ports = VALUES(destination.port), actions = VALUES(event.action),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY observer.name, src, dst
| SORT first_seen
```

**False positives and tuning.** The addresses can change owner, and the advisory gives no dates for them, so weigh an old or a blocked connection with care. A hit where the other side is a FortiManager or FortiAnalyzer matters most. The query looks back 90 days. Widen it if your logs go back further.

**Rating.** Confidence medium, noise low, cost high.

### H2: Administrator named a, or an attacker address, in FortiManager and FortiAnalyzer logs

**Hypothesis.** The rogue administrator `a` logged in or made changes, or one of the listed addresses appears as the source of an event on the appliance.

**Data source.** FortiManager and FortiAnalyzer event logs sent to your log platform. Fields: `user.name`, `source.ip`, `event.action`, `observer.name`. Fortinet ties the added file to a [malicious admin account with the name `a`][1].

```esql
FROM logs-fortinet_fortimanager.log-*
| WHERE @timestamp > NOW() - 90 days
| EVAL src = REPLACE(TO_STRING(source.ip), """\.([0-9]+)$""", "[.]$1")
| WHERE user.name == "a" OR src IN ("166.88.100[.]226", "13.193.195[.]208", "96.126.191[.]254", "107.149.105[.]246")
| EVAL signal = CASE(user.name == "a", "account named a", "event from an attacker address")
| STATS events = COUNT(*), signals = VALUES(signal), actions = VALUES(event.action), users = VALUES(user.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY observer.name, src
| SORT first_seen
```

```kql
data_stream.dataset : "fortinet_fortimanager.log" and user.name : "a"
```

Sigma: [h2_fortimanager_admin_named_a.yml](sigma/h2_fortimanager_admin_named_a.yml)

**False positives and tuning.** A real account with the one-letter name `a` would match, which is unlikely. The attacker can pick another name on the next target, so no hit does not clear an appliance. Check the file and the administrator list by hand as well.

**Rating.** Confidence high, noise low, cost low.

## Triage

1. Check the version of every FortiManager and FortiAnalyzer against the advisory.
2. On each appliance run `diagnose system filesystem list tmp` and look for `/tmp/a_auth_keys.bak`. Fortinet notes that a real administrator named XXX can leave a file named `/tmp/XXX_auth_keys.bak`.
3. List the administrator accounts and look for `a` or any account you cannot explain.
4. For each hit, note the first time it was seen. Review the event logs of the managed FortiGates from that date for logins and configuration changes you cannot explain.
5. Check whether the web interface of the appliance answers from the internet.

## Containment

1. Upgrade to 8.0.3 or 7.6.9 or above.
2. Until then, on FortiManager add local-in policies so that only known administrator addresses reach the interface. Other options in the advisory are trusted hosts for all administrators or disabling the HTTP and HTTPS interface.
3. If an indicator is found, follow the recovery steps in the advisory: install a fresh system or re-initialize the hardware, then restore a backup taken before the first indicator.
4. Change the credentials of all managed devices and of the FortiManager, including administrator passwords, VPN pre-shared keys, certificate keys, and LDAP and RADIUS secrets.

## Hardening

- Keep the management interface of FortiManager and FortiAnalyzer off the internet.
- Set trusted hosts for every administrator. Fortinet warns that one administrator without the setting leaves the interface open to all addresses.
- Send FortiManager and FortiAnalyzer event logs to your log platform so that H2 can run on a schedule.
- Alert on new administrator accounts on management systems.

## References

1. [Authentication bypass in administrative interface][1], Fortinet, 2026-12-09
2. [Known Exploited Vulnerabilities Catalog][2], CISA, 2026-12-10

[1]: https://www.fortiguard.com/psirt/FG-IR-26-290
[2]: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
