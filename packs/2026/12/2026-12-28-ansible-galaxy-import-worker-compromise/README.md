# Ansible Galaxy compromised through code run by its collection importer

2026-12-28

**Severity: high.** The attacker took the registry's own credentials and users' GitHub tokens, and whether any collection was changed is not yet known.

## What happened

On 28 December 2026 the Ansible community [confirmed a security incident][1] at Ansible Galaxy, the public registry for Ansible collections and roles, which has been offline since 26 December. StepSecurity recovered [14 uploads from one namespace on 7 December][1], made between 09:11 and 09:22 UTC, from a public mirror. Galaxy's import worker ran `ansible-doc` on each upload, which [executes Python code in the collection][1], so the uploads ran inside the worker with its credentials. The code read environment variables, cloud and Kubernetes credentials, and in its last version [selected users' GitHub OAuth tokens and the admin password hash][1] from Galaxy's database. StepSecurity checked 1,026 collection versions published from 7 to 26 December and [found no malicious change][1], but says this is not an all-clear because storage credentials were exposed. Red Hat has [not published a root cause][1].

## Who is at risk

- Anything that [downloaded collections or roles from Galaxy between 7 and 26 December][1], directly or through a mirror or cache. This includes CI runners and repeat downloads of old pinned versions.
- Anyone who [ever logged in to Galaxy with GitHub][1], because Galaxy stored the OAuth token and the attacker selected those tokens.
- Publishers who hold a Galaxy API token for publishing, which the report says to [replace][1].
- Self-hosted galaxy_ng and Private Automation Hub servers that [let users upload collections][1], since they run the same importer.
- Lower risk, per the report: [copies installed before 7 December][1] and not downloaded again since.

## MITRE ATT&CK

| ID | Technique | How it shows up here |
| --- | --- | --- |
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Registry storage credentials exposed, so published archives could have been replaced |
| T1059.006 | Command and Scripting Interpreter: Python | Doc fragment code run by `ansible-doc` inside the import worker |
| T1552.001 | Unsecured Credentials: Credentials In Files | Settings file, `~/.aws` and secret folders read on the worker |
| T1552.005 | Unsecured Credentials: Cloud Instance Metadata API | Cloud metadata services asked for temporary credentials |
| T1528 | Steal Application Access Token | GitHub OAuth tokens of Galaxy users selected from the database |

## IOCs

The SHA-256 values of the 14 attacker archives and the payload file name are in [iocs.csv](iocs.csv). The collections are named `exfilpoc`, `exfilprobe`, `exfilprobe2`, `exfilprobe3`, `exfilprobe4` and `exfilprobe5`, with a module named `pwn` and the error text `pwnfrag-db9-done` in import logs, all [from the StepSecurity report][1]. There is [no network indicator to block][1]: the results left through Galaxy's own import error log.

## Hunts

### H1: Host that installed Ansible content with ansible-galaxy

**Hypothesis.** A host or CI runner ran `ansible-galaxy` to install or download content between 7 and 26 December, so it may hold a copy served while the registry was compromised.

**Data source.** Endpoint process events. Fields: `process.command_line`, `process.parent.name`, `host.name`, `user.name`. The report says to [find what you downloaded since 7 December][1], including every run of a short-lived CI runner.

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 60 days
| EVAL cmd = TO_LOWER(process.command_line)
| WHERE cmd LIKE "*ansible-galaxy*install*" OR cmd LIKE "*ansible-galaxy*download*"
| EVAL period = CASE(@timestamp >= TO_DATETIME("2026-12-07T00:00:00Z") AND @timestamp < TO_DATETIME("2026-12-27T00:00:00Z"),
    "7 to 26 December, while Galaxy was compromised", "outside those dates")
| STATS runs = COUNT(*), commands = VALUES(process.command_line), parents = VALUES(process.parent.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name, period
| SORT period, runs DESC
```

```kql
process.command_line : (*ansible-galaxy*install* or *ansible-galaxy*download*)
```

Sigma: [h1_ansible_galaxy_install.yml](sigma/h1_ansible_galaxy_install.yml)

**False positives and tuning.** Every hit is normal work. This hunt builds a list of exposed hosts and does not show an attack. The `period` column separates runs inside the dates from the rest. A run that used a private hub or a Git source did not touch Galaxy, so read the command and the server setting before acting. Short-lived runners without an endpoint agent are missed, which is what H2 is for.

**Rating.** Confidence low, noise high, cost medium.

### H2: Host that contacted Ansible Galaxy or its download bucket

**Hypothesis.** A host without process logging still shows up in DNS or proxy logs when it downloads from Galaxy.

**Data source.** DNS, proxy and endpoint network events. Fields: `dns.question.name`, `destination.domain`, `url.domain`, `tls.client.server_name`, `source.ip`. A download makes [two connections][1], one to galaxy[.]ansible[.]com for the API and one to ansible-galaxy-ng[.]s3[.]dualstack[.]us-east-1[.]amazonaws[.]com for the archive. Both names belong to Galaxy and are not attacker infrastructure. They are defanged here only so that the text holds no live links.

```esql
FROM logs-endpoint.events.network-*, logs-network_traffic.dns-*, logs-zscaler_zia.web-*, logs-squid.log-*
| WHERE @timestamp > NOW() - 60 days
| EVAL domain = REPLACE(TO_LOWER(COALESCE(dns.question.name, destination.domain, url.domain, tls.client.server_name)), """\.""", "[.]")
| WHERE domain IN ("galaxy[.]ansible[.]com", "ansible-galaxy-ng[.]s3[.]dualstack[.]us-east-1[.]amazonaws[.]com")
| EVAL period = CASE(@timestamp >= TO_DATETIME("2026-12-07T00:00:00Z") AND @timestamp < TO_DATETIME("2026-12-27T00:00:00Z"),
    "7 to 26 December, while Galaxy was compromised", "outside those dates")
| STATS events = COUNT(*), domains = VALUES(domain), processes = VALUES(process.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, source.ip, period
| SORT period, events DESC
```

**False positives and tuning.** Every hit is normal use of the registry. A browser visit to the Galaxy site also matches the first name, so the bucket name is the better sign of a download. Do not block these names on the strength of this pack.

**Rating.** Confidence low, noise high, cost high.

### H3: The attacker's uploads on a hub, mirror or cache

**Hypothesis.** A self-hosted hub that accepts uploads, or a mirror or cache that copies Galaxy, holds one of the attacker's collections or its payload file.

**Data source.** Endpoint file events and file integrity monitoring. Fields: `file.name`, `file.path`, `file.hash.sha256`, `host.name`. The report gives the [archive hashes, the collection names and the file name `pwnfrag.py`][1], and says these collections should not exist anywhere in your environment.

```esql
FROM logs-endpoint.events.file-*, logs-fim.event-*
| WHERE @timestamp > NOW() - 60 days
| EVAL name = TO_LOWER(file.name), path = TO_LOWER(file.path)
| WHERE name == "pwnfrag.py" OR path LIKE "*exfilpoc*" OR path LIKE "*exfilprobe*"
  OR file.hash.sha256 IN (
    "1b8b86bf4e53c3b1d1a9b904c3d6b6ef7b318d618984a47a420a26e735ff21bc", "4be42d355faf44b0677a53a38423d7e5be706bd168a3b937232b31b4268ad089",
    "60073b37caba938f446c86360e5508f7468398d176161d13bf9d0724b5b947d9", "b9494b3aa1db0febfb7497cac9b8510b0e7a37ac38097f005844dfb22040b2d9",
    "b26a9a52c397b8ab27f008b3cf392d5bf3515b91a09a3f30b4ce5dd18108bb08", "a8ca8eaab567d385d2be33e32cf7c550746c781ab5418d3593f14db3722ebdec",
    "db10ff9bd1461c69add7b1bfa7f16630b36dd91b7b79ce61d946cb009582fdd7", "3dab1e1c08024a634568f49cccaa8d5ab9926fea65ea8d4f71b48ffd1bb18913",
    "823640903810e9759a8ed13321673dc1e79e696b5727c46396d7576ecc1775a4", "968d4a2a8fe1d97d58830554d55df6025d4900302d4aa528ecfad0cddaa69882",
    "3c746a9c64448658e0f733227eb5bce78c9df12fc5a042e8f30292898fccaf1b", "ea22f0d1d6ab804d7403dee715ad5ae9c268e52d08de3c3b8b1a802e6e5cd564",
    "83c0cbe0f563cebd90466b0c6c27baf1787453ff616a1ceb335cb6de0fa6035b", "b26894bb9d67baee7a13b95b5f5b93085a7032fa8e0be57b4a37458556db2a41")
| STATS events = COUNT(*), paths = VALUES(file.path), hashes = VALUES(file.hash.sha256), processes = VALUES(process.name),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name
| SORT first_seen
```

```kql
file.name : "pwnfrag.py" or file.path : (*exfilpoc* or *exfilprobe*) or file.hash.sha256 : ("1b8b86bf4e53c3b1d1a9b904c3d6b6ef7b318d618984a47a420a26e735ff21bc" or "4be42d355faf44b0677a53a38423d7e5be706bd168a3b937232b31b4268ad089" or "60073b37caba938f446c86360e5508f7468398d176161d13bf9d0724b5b947d9" or "b9494b3aa1db0febfb7497cac9b8510b0e7a37ac38097f005844dfb22040b2d9" or "b26a9a52c397b8ab27f008b3cf392d5bf3515b91a09a3f30b4ce5dd18108bb08" or "a8ca8eaab567d385d2be33e32cf7c550746c781ab5418d3593f14db3722ebdec" or "db10ff9bd1461c69add7b1bfa7f16630b36dd91b7b79ce61d946cb009582fdd7" or "3dab1e1c08024a634568f49cccaa8d5ab9926fea65ea8d4f71b48ffd1bb18913" or "823640903810e9759a8ed13321673dc1e79e696b5727c46396d7576ecc1775a4" or "968d4a2a8fe1d97d58830554d55df6025d4900302d4aa528ecfad0cddaa69882" or "3c746a9c64448658e0f733227eb5bce78c9df12fc5a042e8f30292898fccaf1b" or "ea22f0d1d6ab804d7403dee715ad5ae9c268e52d08de3c3b8b1a802e6e5cd564" or "83c0cbe0f563cebd90466b0c6c27baf1787453ff616a1ceb335cb6de0fa6035b" or "b26894bb9d67baee7a13b95b5f5b93085a7032fa8e0be57b4a37458556db2a41")
```

**False positives and tuning.** The names are specific to these uploads. A researcher who fetched them from the public mirror will match. On a hub that you run, a hit means someone used the same method against you, so move to triage at once.

**Rating.** Confidence high, noise low, cost medium.

## Triage

1. List the hosts and CI jobs from H1 and H2 that fall inside 7 to 26 December, and what each one installed.
2. Run `ansible-galaxy collection list --format json` on those hosts and note the versions.
3. Compare each archive or installed copy with the publisher's git tag or release, not with Galaxy. A fresh download shows what Galaxy serves now, not what you received.
4. Compare `MANIFEST.json` dependencies and `requirements.txt` with the version you used before.
5. On a self-hosted hub, search import logs for `pwnfrag-db9-done` and review imports since 7 December for collections with doc fragments or filter plugins.
6. Keep CI caches, repository manager remotes and hub caches that synced from Galaxy. Do not purge or sync them again yet.

## Containment

1. Do not download from Galaxy again when it returns until Red Hat says which versions, if any, were affected. Keep using the copies you have.
2. Revoke the "Ansible Galaxy" OAuth app in your GitHub settings if you ever logged in to Galaxy with GitHub.
3. Replace Galaxy API tokens used for publishing.
4. On a self-hosted hub, set `run_ansible_doc = False` in `/etc/galaxy-importer/galaxy-importer.cfg` and replace the credentials the import workers hold.
5. If a copy does not match its source, treat every host that the automation ran against as in scope and replace the cloud, SSH, vault and network device credentials it held.

## Hardening

- Install collections from a private hub or an internal mirror with pinned versions and recorded checksums.
- Record what each CI job downloads and keep the archives, so that a later question can be answered without the registry.
- Run CI jobs that install third-party content without long-lived secrets where possible.
- Do not let untrusted users upload collections to a hub whose importer runs their code.

## References

1. [Ansible Galaxy Compromise: What We Verified Across 1,026 Collection Versions, and How to Check Your Exposure][1], StepSecurity, 2026-12-28

[1]: https://www.stepsecurity.io/blog/ansible-galaxy-compromise-what-we-verified-how-to-check-exposure
