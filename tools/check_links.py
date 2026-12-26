"""Check every reference URL, and that each IOC really appears in the source it cites.

Problems in packs older than 7 days are warnings, so link rot cannot block today's pack.
Timeouts and bot blocks are always warnings. Only reference URLs are fetched, never an IOC.
"""
import csv
import datetime as dt
import html
import re
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from common import load, pack_dirs, refang

AGENT = {"User-Agent": "curl/8.5.0", "Accept": "*/*"}


def fetch(url, method):
    raw = re.sub(r"^https://github\.com/([^/]+/[^/]+)/blob/", r"https://raw.githubusercontent.com/\1/", url)
    try:
        with urllib.request.urlopen(urllib.request.Request(raw, headers=AGENT, method=method), timeout=25) as r:
            return r.status, r.read().decode("utf-8", "ignore") if method == "GET" else ""
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception as e:  # timeouts, resets and TLS errors are not proof of a dead link
        return type(e).__name__, ""


def check_url(url):
    status, _ = fetch(url, "HEAD")
    if status != 200:
        status, _ = fetch(url, "GET")
    if status == 200:
        return None
    return ("fail" if status in (404, 410) else "warn", f"{url}: {status}")


def normal(text):
    text = html.unescape(re.sub(r"<[^>]+>", "", text))
    return re.sub(r"\s+", " ", refang(text).replace("\\\\", "\\")).lower()


def check_iocs(pack, url, rows):
    status, body = fetch(url, "GET")
    if status != 200:
        return [("warn", f"IOC source not readable ({status}): {url}")]
    text = normal(body).replace("hkey_current_user", "hkcu").replace("hkey_local_machine", "hklm")

    def present(r):
        # Reports name a registry key and its value separately.
        parts = r["value"].rsplit("\\", 1) if r["type"] == "registry" else [r["value"]]
        return all(normal(p) in text for p in parts)

    return [("fail", f"{r['type']} {r['value']} not found in {url}") for r in rows if not present(r)]


if __name__ == "__main__":
    failed = False
    cutoff = (dt.date.today() - dt.timedelta(days=7)).isoformat()
    with ThreadPoolExecutor(8) as pool:
        for pack in pack_dirs():
            meta = load(pack)
            by_source = {}
            with open(pack / "iocs.csv", newline="") as f:
                for r in csv.DictReader(f):
                    by_source.setdefault(r["source"], []).append(r)
            results = [r for r in pool.map(check_url, [s["url"] for s in meta["sources"]]) if r]
            for found in pool.map(lambda kv: check_iocs(pack, *kv), by_source.items()):
                results += found
            print(f"{pack.name}: {len(meta['sources'])} links, {sum(map(len, by_source.values()))} IOCs traced to their source")
            for level, msg in results:
                if meta["published"] < cutoff:
                    level = "warn"
                failed |= level == "fail"
                print(f"  {level}: {msg}")
    sys.exit(failed)
