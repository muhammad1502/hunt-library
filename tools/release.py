"""Record a run: rebuild CHANGELOG.md from the packs and write status.json.

release.py                      after a good run, with or without new packs
release.py --error "message"    note a problem (repeat as needed); the run still counts as good
release.py --failed --error ..  the run did not finish; last_success stays as it was
"""
import argparse
import datetime as dt
import json

from common import ROOT, load, pack_dirs

STATUS = ROOT / "status.json"


def changelog():
    """Grouped by the day a pack was added, like the list on the site."""
    lines, day = ["# Changelog", "", "One line per pack, by the day it was added, newest first. Built by tools/release.py."], None
    for m, p in sorted(((load(p), p) for p in pack_dirs()), key=lambda mp: (mp[0]["published"], mp[1].name), reverse=True):
        if m["published"] != day:
            day = m["published"]
            lines += ["", f"## {day}", ""]
        lines.append(f"- [{m['title']}]({p.relative_to(ROOT)}/README.md) ({m['severity']})")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--error", action="append", default=[])
    ap.add_argument("--failed", action="store_true")
    args = ap.parse_args()
    old = json.loads(STATUS.read_text()) if STATUS.exists() else {}
    known = set(old.get("pack_ids", []))
    ids = [p.name for p in pack_dirs()]
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    status = {
        "schedule_active": old.get("schedule_active", False),
        "last_run": now,
        "last_success": old.get("last_success") if args.failed else now,
        "packs_written": [i for i in ids if i not in known],
        "errors": args.error,
        "added": old.get("added", {}) | {i: now for i in ids if i not in known},
        "pack_ids": ids,
    }
    (ROOT / "CHANGELOG.md").write_text(changelog())
    STATUS.write_text(json.dumps(status, indent=2) + "\n")
    print(f"{now}: {len(status['packs_written'])} new, {len(ids)} total, {len(args.error)} errors")
