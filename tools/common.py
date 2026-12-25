"""Shared helpers: pack loading, hunt-file parsing and defang rules."""
import csv
import ipaddress
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKS = ROOT / "packs"
IOC_COLUMNS = ["type", "value", "context", "source", "first_seen"]
LANGS = {"esql": "esql", "kql": "kql", "cql": "cql", "s1ql": "s1ql", "spl": "spl", "kusto": "kusto"}
TLDS = ("com net org io co info biz lol click icu top xyz surf site online shop live app dev me tv cc ru cn su ir kp "
        "de uk ca us eu fr nl pl in jp kr br it es ch se cloud tech store space website link pro sbs cfd cyou buzz "
        "monster rest quest wiki pw tk ml ga cf gq ws to ly sh gg is bond life world digital zip mov ai").split()
# Field names, file names and product names that look like domains.
NOT_DOMAINS = {"asp.net", "node.js", "socket.io"}
# Endings that are both a TLD and a file extension. A plain "name.sh" in text is read as a file name;
# check.py separately rejects any listed IOC that appears live.
FILE_LIKE = re.compile(r"[\w-]+\.(?:sh|zip|mov|ps|pl)", re.I)
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
URL_RE = re.compile(r"\b(?:https?|ftp|wss?)://[^\s\"'<>)\]`|]+", re.I)
DOMAIN_RE = re.compile(r"(?<![\w@./\\$%%{-])((?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:%s))(?![\w(]|\.\w|-\w)" % "|".join(TLDS), re.I)
IP_RE = re.compile(r"(?<![\w.-])(\d{1,3}(?:\.\d{1,3}){3})(?![\w-]|\.\d)")
VERSION_BEFORE = re.compile(r"(?:version|build|release|\bv)\s*$", re.I)


def pack_dirs():
    return sorted(p.parent for p in PACKS.glob("*/*/*/pack.json"))


def load(pack):
    return json.loads((pack / "pack.json").read_text())


def read_iocs(pack):
    with open(pack / "iocs.csv", newline="") as f:
        reader = csv.DictReader(f)
        return reader.fieldnames, list(reader)


def parse_hunts(path):
    """{'H1': (title, query)} from a hunts file split by '// H1: title' lines."""
    hunts, key = {}, None
    for line in path.read_text().splitlines():
        m = re.match(r"^// (H\d+): (.+)$", line)
        if m:
            key = m[1]
            if key in hunts:
                raise ValueError(f"{path.name}: {key} appears twice")
            hunts[key] = [m[2], []]
        elif key:
            hunts[key][1].append(line)
        elif line.strip() and not line.startswith("//"):
            raise ValueError(f"{path.name}: text before the first '// H1: title' line")
    return {k: (t, "\n".join(q).strip()) for k, (t, q) in hunts.items()}


def refang(value):
    return re.sub(r"^hxxp", "http", value.replace("[.]", ".").replace("[:]", ":").replace("[@]", "@"), flags=re.I)


def live_indicators(text):
    """URLs, domains and public IPs in text that are not defanged."""
    # .test is reserved, so test events may use it.
    found = [m[0] for m in URL_RE.finditer(text) if not m[0].split("/")[2].endswith(".test")]
    text = URL_RE.sub(" ", text)
    found += [m[1] for m in DOMAIN_RE.finditer(text) if m[1].lower() not in NOT_DOMAINS and not FILE_LIKE.fullmatch(m[1])]
    for m in IP_RE.finditer(text):
        try:
            ip = ipaddress.ip_address(m[1])
        except ValueError:
            continue
        if VERSION_BEFORE.search(text[:m.start()][-12:]):
            continue
        if ip.is_global and not any(ip in n for n in DOC_NETS):
            found.append(m[1])
    return found


def sections(md):
    """{'What happened': text} for each '## ' heading outside code fences."""
    out, name, fence = {}, None, False
    for line in md.splitlines():
        if line.startswith("```"):
            fence = not fence
        if not fence and line.startswith("## "):
            name = line[3:].strip()
            out[name] = ""
        elif name:
            out[name] += line + "\n"
    return out


def strip_code(md):
    return re.sub(r"`[^`\n]*`", " ", re.sub(r"^```.*?^```", " ", md, flags=re.S | re.M))
