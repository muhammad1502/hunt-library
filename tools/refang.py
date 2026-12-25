"""Print a KQL search with the live IOC values of a pack, to paste into Kibana. Usage: refang.py <pack-id>"""
import sys

from common import pack_dirs, read_iocs, refang

FIELDS = {"ipv4": ["source.ip", "destination.ip"], "domain": ["dns.question.name", "url.domain"],
          "sha256": ["file.hash.sha256", "process.hash.sha256", "dll.hash.sha256"]}
pack = next((p for p in pack_dirs() if p.name in sys.argv[1:]), None) or sys.exit(__doc__)
for kind, fields in FIELDS.items():
    if values := [f'"{refang(r["value"])}"' for r in read_iocs(pack)[1] if r["type"] == kind]:
        print(" or ".join(f"{f} : ({' or '.join(values)})" for f in fields), end="\n\n")
