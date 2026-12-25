"""Copy queries from the hunt files into the matching README code blocks.

The hunt files are the source of truth. Usage: sync.py [--check]
"""
import re
import sys

from common import LANGS, pack_dirs, parse_hunts


def synced(pack):
    hunts = {lang: parse_hunts(f) for lang in LANGS if (f := pack / f"hunts.{lang}").exists()}
    parts = re.split(r"(?m)^(?=### H\d+: |## )", (pack / "README.md").read_text())
    for i, part in enumerate(parts):
        m = re.match(r"### (H\d+): ", part)
        if not m:
            continue
        for lang, found in hunts.items():
            if m[1] in found:
                block = f"```{lang}\n{found[m[1]][1]}\n```"
                part = re.sub(rf"(?ms)^```{lang}\n.*?^```$", lambda _: block, part, count=1)
        parts[i] = part
    return "".join(parts)


if __name__ == "__main__":
    stale = 0
    for pack in pack_dirs():
        new = synced(pack)
        if new != (pack / "README.md").read_text():
            if "--check" in sys.argv:
                print(f"{pack.name}: README queries differ from the hunt files. Run tools/sync.py")
                stale = 1
            else:
                (pack / "README.md").write_text(new)
                print(f"synced {pack.name}")
    sys.exit(stale)
