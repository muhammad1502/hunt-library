"""Offline checks on every pack: schema, IOCs, defanging, structure, ATT&CK, citations, style."""
import datetime as dt
import json
import re
import subprocess
import sys

import jsonschema
import yaml

from common import (IOC_COLUMNS, LANGS, ROOT, URL_RE, live_indicators, load, pack_dirs, parse_hunts, read_iocs,
                    refang, sections, strip_code)

SECTIONS = ["What happened", "Who is at risk", "MITRE ATT&CK", "IOCs", "Hunts", "Triage", "Containment", "Hardening", "References"]
HUNT_LABELS = ["**Hypothesis.**", "**Data source.**", "**False positives and tuning.**", "**Rating.**"]
RATING = r"(?m)^\*\*Rating\.\*\* Confidence (high|medium|low), noise (high|medium|low), cost (high|medium|low)\.$"
IOC_TYPES = {
    "ipv4": r"\d{1,3}\.\d{1,3}\.\d{1,3}\[\.\]\d{1,3}",
    "domain": r"(?:[a-z0-9_-]+(?:\.|\[\.\]))*[a-z0-9_-]+\[\.\][a-z]{2,}",
    "url": r"hxxps?://[^\s]*\[\.\][^\s]*",
    "email": r"[^\s@]+\[?@\]?[^\s]*\[\.\][a-z]{2,}",
    "sha256": r"[0-9a-f]{64}", "sha1": r"[0-9a-f]{40}", "md5": r"[0-9a-f]{32}",
    "url-path": r"/\S+", "file-name": r"[^/\\]+", "file-path": r".*[/\\].*",
    "registry": r"HK(?:CU|LM|U|CR)\\.+", "user-agent": r".+", "mutex": r".+", "cookie": r"\S+",
}
FILLER = r"\b(leverag\w+|seamless\w*|delv\w+|tapestry|game.chang\w+|cutting.edge|ever.evolving|in today's world|it is worth noting|it's worth noting|underscor\w+|bolster\w*|holistic\w*|elevate your|unleash\w*|pivotal|paramount)\b"
VENDOR = r"cla[u]de|anth[r]opic|(generated|written|built) (by|with) (an )?(ai|llm)\b"
ATTACK = json.loads((ROOT / "schema/attack.json").read_text())["techniques"]
SCHEMA = json.loads((ROOT / "schema/pack.schema.json").read_text())


def check_pack(pack):
    err = []
    meta, md = load(pack), (pack / "README.md").read_text()
    for e in jsonschema.Draft202012Validator(SCHEMA).iter_errors(meta):
        err.append(f"pack.json {'/'.join(map(str, e.path))}: {e.message[:150]}")
    if err:
        return err
    urls = {s["url"] for s in meta["sources"]}

    # Identity
    y, m, _ = meta["date"].split("-")
    dt.date.fromisoformat(meta["date"])
    if meta["id"] != pack.name or not pack.name.startswith(meta["date"]) or (pack.parts[-3], pack.parts[-2]) != (y, m):
        err.append("id, date and folder path do not agree")
    dt.date.fromisoformat(meta["published"])
    if not meta["date"] <= meta["published"] <= dt.date.today().isoformat():
        err.append("published must be on or after the threat date and not in the future")
    changes = [c["date"] for c in meta.get("changes", [])]
    if changes != sorted(changes) or any(d < meta["date"] or d > dt.date.today().isoformat() for d in changes):
        err.append("changes must be in date order, on or after the pack date and not in the future")
    if not md.startswith(f"# {meta['title']}\n"):
        err.append("README title differs from pack.json")
    head = md.split("\n## ")[0]
    if f"**Severity: {meta['severity']}.** {meta['severity_reason']}" not in head or meta["date"] not in head:
        err.append("README header must show the date and '**Severity: x.** reason' exactly as in pack.json")

    # Structure
    sec = sections(md)
    if list(sec) != SECTIONS:
        err.append(f"README sections must be {SECTIONS}, found {list(sec)}")
        return err
    if re.search(r"<[a-zA-Z!/]", strip_code(md)):
        err.append("raw HTML is not allowed in README")

    if bad := [t for t in re.findall(r"\]\(([^)]*)\)", strip_code(md)) if t != "iocs.csv" and not re.fullmatch(r"sigma/[\w-]+\.yml", t)]:
        err.append(f"inline links may only point to iocs.csv or sigma files: {bad}")

    # Hunts
    files = {lang: parse_hunts(f) for lang in LANGS if (f := pack / f"hunts.{lang}").exists()}
    if "esql" not in files or "kql" not in files:
        err.append("hunts.esql and hunts.kql are required")
    for h, (_, q) in files.get("kql", {}).items():
        if "\\\\" in q:
            err.append(f"hunts.kql {h}: a backslash next to a wildcard is dropped by KQL and matches nothing, use * instead")
    titles = dict(re.findall(r"(?m)^### (H\d+): (.+)$", sec["Hunts"]))
    if list(files.get("esql", {})) != list(titles):
        err.append("README hunts and hunts.esql do not list the same hunts in the same order")
    for part in re.split(r"(?m)^(?=### H\d+: )", sec["Hunts"])[1:]:
        hid = re.match(r"### (H\d+)", part)[1]
        for label in HUNT_LABELS:
            if label not in part:
                err.append(f"{hid}: missing {label}")
        if "**Rating.**" in part and not re.search(RATING, part):
            err.append(f"{hid}: rating must read '**Rating.** Confidence x, noise x, cost x.' with high, medium or low")
        for lang, found in files.items():
            if hid in found:
                if found[hid][0] != titles[hid]:
                    err.append(f"{hid}: title differs between README and hunts.{lang}")
                if f"```{lang}\n{found[hid][1]}\n```" not in part:
                    err.append(f"{hid}: README {lang} block is missing or stale, run tools/sync.py")
    rules = sorted((pack / "sigma").glob("*.yml"))
    if not rules:
        err.append("at least one Sigma rule is required")
    for r in rules:
        rule = yaml.safe_load(r.read_text())
        if f"sigma/{r.name}" not in sec["Hunts"]:
            err.append(f"{r.name}: not linked from the Hunts section")
        if not re.match(r"h\d+_", r.name) or r.name.split("_")[0].upper() not in titles:
            err.append(f"{r.name}: file name must start with the hunt it belongs to, such as h1_")
        if set(rule.get("references", [])) - urls:
            err.append(f"{r.name}: references must be sources listed in pack.json")
        if live := live_indicators("\n".join(line for line in r.read_text().splitlines() if not re.match(r"\s*- https://", line))):
            err.append(f"{r.name}: live indicators {live[:3]}")

    # ATT&CK
    rows = re.findall(r"(?m)^\| (T\d{4}(?:\.\d{3})?) \| ([^|]+?) \| [^|]+ \|$", sec["MITRE ATT&CK"])
    if sorted(i for i, _ in rows) != sorted(meta["attack"]):
        err.append("ATT&CK table and pack.json attack list differ")
    for i, name in rows:
        if ATTACK.get(i) != name:
            err.append(f"{i}: name should be '{ATTACK.get(i, 'unknown or revoked technique')}', found '{name}'")

    # CVEs
    if extra := set(re.findall(r"CVE-\d{4}-\d{4,}", md)) - set(meta["cves"]):
        err.append(f"CVEs in README but not in pack.json: {sorted(extra)}")

    # Citations: live links only in References, everything else uses [text][n]
    defs = dict(re.findall(r"(?m)^\[(\d+)\]: (\S+)$", sec["References"]))
    if set(defs.values()) != urls or len(defs) != len(urls):
        err.append("link definitions in References and pack.json sources differ")
    for s in meta["sources"]:
        if s["title"] not in sec["References"] or s["published"] not in sec["References"]:
            err.append(f"References must show title and date for {s['url']}")
    cited = set(re.findall(r"\]\[(\d+)\]", md))
    if cited != set(defs):
        err.append(f"uncited or undefined references: {sorted(cited ^ set(defs))}")
    for name in ("What happened", "Who is at risk"):
        for para in re.split(r"\n\s*\n|\n(?=- )", sec[name].strip()):
            if para.strip() and not re.search(r"\]\[\d+\]", para):
                err.append(f"{name}: no citation in '{para.strip()[:60]}'")
    sentences = len(re.findall(r"[.!?](?:\]\[\d+\])?(?=\s|$)", sec["What happened"].strip()))
    if not 3 <= sentences <= 6:
        err.append(f"What happened must be 3 to 6 sentences, found {sentences}")

    # IOCs
    cols, iocs = read_iocs(pack)
    if cols != IOC_COLUMNS:
        err.append(f"iocs.csv columns must be {IOC_COLUMNS}")
        return err
    seen = set()
    for n, row in enumerate(iocs, 2):
        if None in row or None in row.values():
            err.append(f"iocs.csv:{n}: wrong number of columns")
            continue
        if row["type"] not in IOC_TYPES or not re.fullmatch(IOC_TYPES[row["type"]], row["value"]):
            err.append(f"iocs.csv:{n}: bad {row['type']} value '{row['value']}'")
        if (row["type"], row["value"]) in seen:
            err.append(f"iocs.csv:{n}: duplicate")
        seen.add((row["type"], row["value"]))
        if row["source"] not in urls or not row["context"]:
            err.append(f"iocs.csv:{n}: needs context and a source from pack.json")
        if any(v[:1] in ("=", "+", "-", "@", "\t") for v in row.values() if v):
            err.append(f"iocs.csv:{n}: a cell must not start with = + - @ or a tab, spreadsheets run it as a formula")
        if row["first_seen"] and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", row["first_seen"]):
            err.append(f"iocs.csv:{n}: first_seen must be YYYY-MM-DD or empty")
        if live := live_indicators(row["value"] + " " + row["context"]):
            err.append(f"iocs.csv:{n}: live indicator {live}")
    hosts = {refang(r["value"]) for r in iocs if r["type"] in ("domain", "ipv4")}
    for u in urls:
        if u.split("/")[2] in hosts:
            err.append(f"source {u} is on a listed IOC host")

    # Defanging
    body = md.split("\n## References\n")[0]
    for f, text in [("README.md", body)] + [(f, (pack / f).read_text()) for f in [f"hunts.{lang}" for lang in files] + ["tests.json"]]:
        if live := live_indicators(text):
            err.append(f"{f}: live indicators outside References: {live[:5]}")
    listed = {refang(r["value"]).lower() for r in iocs if r["type"] in ("domain", "ipv4", "url", "email")}
    for f in [pack / "README.md", pack / "tests.json", *pack.glob("hunts.*"), *pack.glob("sigma/*.yml")]:
        if live := sorted(i for i in listed if re.search(rf"(?<![\w.-]){re.escape(i)}(?![\w-])", f.read_text().lower())):
            err.append(f"{f.name}: listed IOC is not defanged: {live}")
    if live := [u for u in URL_RE.findall(sec["References"]) if u not in urls]:
        err.append(f"References has URLs that are not sources: {live}")

    # Every hunt is tested
    tests = json.loads((pack / "tests.json").read_text())
    if list(tests) != list(titles):
        err.append("tests.json must have one entry per hunt, in order")
    for h, t in tests.items():
        if not t.get("hit") or not t.get("miss"):
            err.append(f"tests.json {h}: needs hit and miss events")
    return err


def check_repo():
    err = []
    files = [f for f in subprocess.check_output(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT, text=True).split("\n")
             if f and (ROOT / f).is_file()]
    for f in files:
        text = (ROOT / f).read_text(errors="ignore")
        if chr(0x2014) in text:
            err.append(f"{f}: em dash")
        if re.search(VENDOR, text, re.I):
            err.append(f"{f}: names an AI vendor or tool")
        if f.endswith((".md", "pack.json", ".yml", ".esql", ".kql")) and not f.startswith("CLA") and (w := re.search(FILLER, text, re.I)):
            err.append(f"{f}: filler word '{w[0]}'")
    return err


if __name__ == "__main__":
    failed = False
    for name, errors in [(p.name, check_pack(p)) for p in pack_dirs()] + [("repository", check_repo())]:
        print(f"{'FAIL' if errors else 'ok  '} {name}")
        for e in errors:
            failed = True
            print(f"     {e}")
    sys.exit(failed)
