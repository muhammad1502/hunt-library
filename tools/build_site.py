"""Build the static site into _site/ from packs/, site.yml and status.json."""
import datetime as dt
import hashlib
import html
import json
import re
import shutil
from email.utils import format_datetime
from itertools import count, groupby
from urllib.parse import urlparse

import markdown
import yaml

from common import LANGS, ROOT, load, pack_dirs, parse_hunts, read_iocs

OUT = ROOT / "_site"
SITE = yaml.safe_load((ROOT / "site.yml").read_text())
STATUS = json.loads((ROOT / "status.json").read_text())
ATTACK = json.loads((ROOT / "schema/attack.json").read_text())["techniques"]
LANG_NAMES = {"esql": "ES|QL", "kql": "KQL", "cql": "CrowdStrike CQL", "s1ql": "SentinelOne", "spl": "Splunk SPL",
              "kusto": "Microsoft KQL", "yaml": "Sigma"}
SEVERITIES = ["critical", "high", "medium", "low"]
RECENT = 30
# The site puts what a reader acts on first. The pack files keep their own order.
ORDER = ["what-happened", "who-is-at-risk", "hunts", "triage", "containment", "hardening", "iocs", "mitre-attck", "references", "changes"]
esc = html.escape
BASE = urlparse(SITE["url"]).path


def asset(name):
    """A new address whenever the file changes, so browsers never mix a new page with an old style or script."""
    return f"{name}?v={hashlib.sha256((ROOT / 'site' / name).read_bytes()).hexdigest()[:8]}"


def human(date):
    d = dt.date.fromisoformat(date[:10])
    return f"{d.day} {d:%B %Y}"


ICONS = {
    "search": '<circle cx="11" cy="11" r="7"/><path d="M20 20l-4-4"/>',
    "down": '<path d="M6 9l6 6 6-6"/>',
    "arrow": '<path d="M12 5v14M6 13l6 6 6-6"/>',
    "right": '<path d="M5 12h14M13 6l6 6-6 6"/>',
    "save": '<path d="M12 4v11M7 11l5 5 5-5M5 20h14"/>',
    "feed": '<path d="M5 11a8 8 0 0 1 8 8M5 5a14 14 0 0 1 14 14M6 18.5v.01"/>',
    "sheet": '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h8"/>',
    "tick": '<path d="M5 12.5l5 5L19 7"/>',
    "sun": '<circle cx="12" cy="12" r="4"/><path d="M12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6L7 7M17 17l1.4 1.4M18.4 5.6L17 7M7 17l-1.4 1.4"/>',
    "moon": '<path d="M20 14A8 8 0 1 1 10 4a6.5 6.5 0 0 0 10 10z"/>',
}


def icon(name):
    return f'<svg class="{name}" viewBox="0 0 24 24" aria-hidden="true">{ICONS[name]}</svg>'


def page(title, body, root, description, cls, path=""):
    updated = STATUS.get("last_success") or STATUS["last_run"]
    find = "" if cls == "home" else f"""<form class="find" action="{root}index.html" role="search"><input type="search" name="q" aria-label="Search packs" placeholder="Search packs" autocomplete="off">{icon('search')}</form>"""
    credit = f"<p>{esc(SITE['credit'])}</p>" if SITE["credit"] else ""
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; script-src 'self'; font-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'">
<meta name="referrer" content="no-referrer">
<title>{esc(title)}</title>
<meta name="description" content="{esc(description)}">
<meta property="og:type" content="{'website' if cls == 'home' else 'article'}">
<meta property="og:site_name" content="{esc(SITE['name'])}">
<meta property="og:title" content="{esc(title)}">
<meta property="og:description" content="{esc(description)}">
<meta property="og:url" content="{SITE['url']}{path}">
<meta property="og:image" content="{SITE['url']}og.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="{esc(SITE['name'])}: {esc(SITE['headline'])}">
<meta name="twitter:card" content="summary_large_image">
<meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#1b262c" media="(prefers-color-scheme: dark)">
<link rel="canonical" href="{SITE['url']}{path}">
<link rel="preload" href="{root}fonts/inter.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="{root}{asset('style.css')}">
<link rel="icon" href="{root}icon.svg" type="image/svg+xml">
<link rel="alternate" type="application/rss+xml" title="{esc(SITE['name'])}" href="{root}feed.xml">
<script src="{root}{asset('theme.js')}"></script>
<script src="{root}{asset('app.js')}" defer></script>
</head>
<body class="{cls}">
<a class="skip" href="#main">Skip to content</a>
<header class="top"><nav class="wrap" aria-label="Main">
<a class="brand" href="{root}index.html">{esc(SITE['name'])}</a>
<span class="links"><a href="{root}index.html#how">Using a pack</a><a href="{root}feed.xml">RSS</a></span>
{find}<button class="switch" type="button" role="switch" aria-checked="false" aria-label="Dark theme"><i>{icon('sun')}{icon('moon')}</i></button>
</nav></header>
{body}
<footer><div class="wrap"><nav aria-label="Footer"><a href="{root}index.html">All packs</a><a href="{root}feed.xml">RSS feed</a><a href="{root}packs.json">Packs as JSON</a></nav>
<p>Indicators are defanged. Check every hunt in your own environment before you act on a result.</p>
<p>Last updated <time datetime="{updated}">{human(updated)}, {updated[11:16]} UTC</time></p>{credit}</div></footer>
</body>
</html>
"""


def severity(m):
    return f'<span class="sev {m["severity"]}">{m["severity"].title()}</span>'


def side(m):
    """What fills the right edge of a row on wide screens: the number of hunts and up to two CVEs."""
    more = len(m["cves"]) - 2
    return [f'{m["hunts"]} hunts', *m["cves"][:2]] + ([f"and {more} more"] if more > 0 else [])


# app.js draws the same markup when a filter is on.
def item(m):
    return (f'<li class="item"><p class="meta">{severity(m)}{esc(", ".join(m["platforms"]))}</p>'
            f'<h4><a href="packs/{m["id"]}/">{esc(m["title"])}</a></h4><p>{esc(m["summary"])}</p>'
            f'<p class="side">{"".join(f"<span>{line}</span>" for line in side(m))}</p></li>')


def days(packs):
    return "".join(f'<section class="day"><h3>{human(date)}</h3><ul>{"".join(map(item, group))}</ul></section>'
                   for date, group in groupby(packs, key=lambda p: p["published"]))


def choices(key, values, everything, label=esc):
    rows = [("", everything)] + [(v, label(v)) for v in values]
    return "".join(f'<label><input type="radio" name="{key}" value="{esc(v)}"{"" if v else " checked"}>{text}</label>' for v, text in rows)


def menu(key, name, values, label=esc):
    narrow = (f'<input class="narrow" type="search" aria-label="Narrow the {name} list" placeholder="Type to narrow" autocomplete="off">'
              '<p class="none" role="status" hidden>No match in this list.</p>') if len(values) > 12 else ""
    return (f'<button class="menu-button" type="button" popovertarget="menu-{key}" data-name="{name}"><span>{name}</span>{icon("down")}</button>'
            f'<div class="menu" id="menu-{key}" popover>{narrow}<div role="radiogroup" aria-label="{name}">{choices(key, values, "Any", label)}</div></div>')


def home(packs, first_query):
    used = lambda key: sorted({v for p in packs for v in p[key]})
    lead = packs[0]
    body = f"""<main id="main"><div class="wrap">
<div class="intro"><h1>{esc(SITE['headline'])}</h1><p class="lede">{esc(SITE['tagline'])}</p>
<p class="facts">{len(packs)} packs, {sum(p['hunts'] for p in packs)} hunts and {sum(p['iocs'] for p in packs)} indicators, all with their sources</p></div>
<section class="lead" aria-label="Newest pack"><div><p class="meta">{severity(lead)}<time datetime="{lead['published']}">{human(lead['published'])}</time></p>
<h2>{esc(lead['title'])}</h2><p>{esc(lead['severity_reason'])}</p>
<a class="button main" href="packs/{lead['id']}/">Open this pack{icon('right')}</a></div>
<pre aria-label="First query in this pack"><code>{first_query}</code></pre></section>
<div class="filters" role="search"><input id="q" type="search" aria-label="Search packs" placeholder="Malware, actor, CVE or product" autocomplete="off">
<div class="row"><div class="pick" role="radiogroup" aria-label="Severity">{choices('severity', [s for s in SEVERITIES if any(p['severity'] == s for p in packs)], 'All', str.title)}</div>
<div class="menus">{menu('platforms', 'Platform', used('platforms'))}
{menu('attack', 'ATT&amp;CK', used('attack'), lambda t: f'<b>{t}</b> {esc(ATTACK[t])}')}
{menu('cves', 'CVE', used('cves'))}</div></div></div>
<p class="plain">Search did not load. These are the newest packs. <a href="{SITE['repo']}/blob/main/CHANGELOG.md">See every pack on GitHub</a>.</p>
<div class="result"><h2 id="heading">More packs</h2><p id="count" class="sr" role="status"></p><button class="button" id="clear" type="button" hidden>Clear filters</button></div>
<div id="list">{days(packs[1:RECENT + 1])}</div>
<button class="button" id="more" type="button" hidden>Show 30 more packs</button></div>
<section class="how" id="how"><div class="wrap"><h2>Using a pack</h2><ol>
<li><span><b>Check that you are exposed.</b> Every pack names the products, versions and logs it needs.</span></li>
<li><span><b>Copy a query.</b> Open in Kibana runs the ES|QL version in Discover. Paste KQL into the search bar. Convert the Sigma rule for other tools.</span></li>
<li><span><b>Set the time range.</b> KQL uses the date picker. ES|QL queries set their own.</span></li>
<li><span><b>Check the results.</b> If a query returns rows, follow the triage steps. If the attack is real, go to containment, then hardening.</span></li></ol>
<div class="actions"><a class="button main" href="feed.xml">{icon('feed')}Follow by RSS</a></div></div></section></main>"""
    return page(f"{SITE['name']}: {SITE['headline']}", body, "", SITE["tagline"], "home")


def paint(code, lang):
    """One <span> per line, with commands and field names in <b>, strings in <i> and comments in <s>. Copying gives the plain text."""
    token = {
        "esql": r'(?P<s>//.*)|(?P<i>"""(?:.*?""")|"(?:\\.|[^"\\])*")|(?P<b>^\s*\|\s*[A-Z]+\b|^[A-Z]+\b)',
        "kql": r'(?P<s>//.*)|(?P<i>"(?:\\.|[^"\\])*")|(?P<b>\b(?:and|or|not)\b)',
        "yaml": r"(?P<s>^\s*#.*)|(?P<b>^[ -]*[\w.|@-]+:(?=\s|$))|(?P<i>'[^']*'|\"[^\"]*\")",
    }.get(lang, "(?!)")

    def line(text):
        out, at = "", 0
        for m in re.finditer(token, text):
            out += f"{esc(text[at:m.start()])}<{m.lastgroup}>{esc(m[0])}</{m.lastgroup}>"
            at = m.end()
        out += esc(text[at:])
        # Deep source indents would push wrapped lines far right. <u> hides the spaces on screen but keeps them for copying.
        deep = re.match(r" {5,}(?=[^ |])", text) if lang in ("esql", "kql") else None
        return f'<span class="deep"><u>{deep[0]}</u>{out[len(deep[0]):]}\n</span>' if deep else f"<span>{out}\n</span>"

    return "".join(map(line, code.split("\n")))


def copy_button(label, what, cls):
    """Every copy button has the same icons and the same feedback. app.js reads data-copy to know what to copy."""
    return f'<button class="{cls}" type="button" data-copy="{what}">{icon("sheet")}{icon("tick")}<span aria-live="polite">{label}</span></button>'


def label_cells(out):
    """Name each cell after its column. Phones stack the cells, where a bare value such as "H1" says nothing."""
    def table(t):
        names = [html.escape(re.sub("<[^>]+>", "", n), quote=True).replace("&amp;amp;", "&amp;") for n in re.findall(r"<th>(.*?)</th>", t[0])]
        return re.sub(r"<tr[^>]*>\s*<td>.*?</tr>", lambda r: re.sub("<td>", lambda _, n=iter(names): f'<td data-label="{next(n)}">', r[0]), t[0], flags=re.S)
    return re.sub(r"<table.*?</table>", table, out, flags=re.S)


def query_box(number, panels):
    """One box per hunt: a tab for each language, then the code."""
    tabs = "".join(f'<button type="button" role="tab" id="t{number}{lang}" aria-controls="p{number}{lang}" data-lang="{lang}">{esc(LANG_NAMES[lang])}</button>' for lang, *_ in panels)
    left = f'<div class="pick" role="tablist" aria-label="Query language">{tabs}</div>' if len(panels) > 1 else f'<span class="only">{esc(LANG_NAMES[panels[0][0]])}</span>'
    body = "".join(
        f'<div class="panel{"" if i else " on"}" id="p{number}{lang}"' + (f' role="tabpanel" aria-labelledby="t{number}{lang}" data-name="{esc(LANG_NAMES[lang])}"' if len(panels) > 1 else "") +
        f'>{note}<pre><code>{paint(code, lang)}</code></pre></div>' for i, (lang, note, code) in enumerate(panels))
    kibana = f'<button class="small kibana" type="button">{icon("right")}Open in Kibana</button>' if any(lang == "esql" for lang, *_ in panels) else ""
    return (f'<div class="query"><div class="bar">{left}<span class="tools">{kibana}{copy_button("Copy", "query", "small")}</span></div>{body}</div>')


NOT_TAGGED = '<span class="quiet nw">Not tagged</span>'


def keep_whole(out):
    """Stop CVE numbers and dates from breaking at their hyphens. Tags, code and queries stay as they are."""
    return re.sub(r"(<pre.*?</pre>|<code.*?</code>|<[^>]+>)|\b(CVE-\d{4}-\d{4,}|\d{4}-\d\d-\d\d)\b",
                  lambda t: t[1] or f'<span class="nw">{t[2]}</span>', out, flags=re.S)


def render_readme(pack, m):
    md = (pack / "README.md").read_text()
    md = md.split("\n", 1)[1].split("\n## ", 1)[1]
    engine = markdown.Markdown(extensions=["tables", "fenced_code", "toc", "sane_lists"], extension_configs={"toc": {"toc_depth": "2-2"}})
    out = engine.convert("## " + md)
    block = r'(?:<p>[^<]*:</p>\s*)?<pre><code class="language-\w+">.*?</code></pre>'
    numbers = count(1)

    def box(match):
        panels = [(lang, f'<p class="note">{note}</p>' if note else "", html.unescape(code).strip("\n"))
                  for note, lang, code in re.findall(r'(?:<p>([^<]*:)</p>\s*)?<pre><code class="language-(\w+)">(.*?)</code></pre>', match[1], re.S)]
        if match["rule"]:
            rule = match["rule"]
            panels.append(("yaml", f'<p class="note">Rule file: <a href="sigma/{rule}">{rule}</a></p>', (pack / "sigma" / rule).read_text().strip()))
        return query_box(next(numbers), panels)

    out = re.sub(rf'((?:{block}\s*)+)(?:<p>Sigma: <a href="sigma/(?P<rule>[\w.-]+)">[^<]*</a></p>)?', box, out, flags=re.S)
    out = re.sub(r"<p><strong>Rating\.</strong> Confidence (\w+), noise (\w+), cost (\w+)\.</p>",
                 lambda r: '<p class="rating">' + "".join(f'<span class="level {v}">{k} <b>{v}</b></span>' for k, v in zip(("Confidence", "Noise", "Cost"), r.groups())) + "</p>", out)
    out = re.sub(r"<td>(T\d{4}(?:\.\d{3})?)</td>", lambda t: f'<td><a href="https://attack.mitre.org/techniques/{t[1].replace(".", "/")}/">{t[1]}</a></td>', out)
    first, iocs = 8, read_iocs(pack)[1]
    rows = "".join(f'<tr{" class=extra" if i >= first else ""}><td>{esc(r["type"])}</td><td><code>{esc(r["value"])}</code></td><td>{esc(r["context"])}{f"<br><span class=quiet>First seen {esc(r['first_seen'])}</span>" if r["first_seen"] else ""}</td></tr>'
                   for i, r in enumerate(iocs))
    table = f'<table class="iocs cut"><thead><tr><th>Type</th><th>Value</th><th>Context</th></tr></thead><tbody>{rows}</tbody></table>'
    show = f'<button class="button showall" type="button">{icon("down")}Show all {m["iocs"]}</button>' if m["iocs"] > first else ""
    table += f'<div class="actions">{show}{copy_button("Copy values", "iocs", "button")}</div>'
    out = out.replace('<h2 id="hunts">', table + '\n<h2 id="hunts">', 1)
    ids = dict((i.split("-")[0].upper(), i) for i in re.findall(r'<h3 id="(h\d+-[^"]*)"', out))
    out = re.sub(r'(<h2 id="hunts">[^<]*</h2>)', lambda h: h[1] + coverage(pack, ids), out, count=1)
    by_technique = hunts_by_technique(pack)
    out = re.sub(r'(<th>How it shows up here</th>)', r'\1<th>Hunts</th>', out, count=1)
    out = re.sub(r'(<td><a href="https://attack\.mitre\.org/techniques/[^"]+">(T[\d.]+)</a></td>(?:\s*<td>.*?</td>){2})',
                 lambda r: r[1] + f'<td>{", ".join(f"""<a href="#{ids.get(h, "")}">{h}</a>""" for h in by_technique.get(r[2], [])) or NOT_TAGGED}</td>', out)
    out = re.sub(r'(<td><a href="https://attack\.mitre\.org/techniques/[^"]+">T[\d.]+</a></td>\s*)<td>(.*?)</td>',
                 lambda r: f'{r[1]}<td><span class="wide">{r[2]}</span><button class="unfold" type="button" aria-expanded="false">{r[2]}{icon("down")}</button></td>', out)
    out = re.sub(r'(<h2 id="mitre-attck">.*?)<table>', r'\1<table class="attack">', out, count=1, flags=re.S)
    out = hunt_heads(pack, out)
    body, refs = out.split('<h2 id="references">', 1)
    for s in m["sources"]:
        if s["tier"] != "primary":
            refs = refs.replace(f'<a href="{esc(s["url"])}">', f'<span class="level">{s["tier"].title()}</span> <a href="{esc(s["url"])}">', 1)
    out = label_cells(body) + '<h2 id="references">' + refs
    names = {t["id"]: esc(html.unescape(t["name"])) for t in engine.toc_tokens}
    if m.get("changes"):
        out += '<h2 id="changes">Changes</h2><ul>' + "".join(f'<li><time datetime="{c["date"]}">{human(c["date"])}</time>: {esc(c["note"])}</li>' for c in reversed(m["changes"])) + "</ul>"
        names["changes"] = "Changes"
    parts = dict((re.match(r'<h2 id="([^"]+)"', p)[1], p) for p in re.split(r'(?=<h2 id=")', out) if p.strip())
    if set(parts) != set(names) or set(names) - set(ORDER):
        raise SystemExit(f"{pack.name}: sections do not match ORDER: {sorted(set(parts) ^ set(names))}")
    order = [i for i in ORDER if i in parts]
    out = "".join(parts[i] for i in order)
    hunts = "".join(f'<li><a class="sub" href="#{i}"><b>{n}</b> <span>{title}</span></a></li>'
                    for i, n, title in re.findall(r'<h3 id="(h\d+-[^"]*)">(H\d+): (.*?)</h3>', out))
    toc = "".join(f'<li><a href="#{i}">{names[i]}</a>{f"<ul>{hunts}</ul>" if i == "hunts" else ""}</li>' for i in order)

    return keep_whole(out), toc


def sigma_techniques(pack):
    """{'H1': ['T1059.003']} from the attack tags of each hunt's Sigma rules."""
    found = {}
    for rule in sorted((pack / "sigma").glob("*.yml")):
        tags = yaml.safe_load(rule.read_text()).get("tags", [])
        found.setdefault(rule.name.split("_")[0].upper(), []).extend(
            t[7:].upper() for t in tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t))
    return found


def hunts_by_technique(pack):
    out = {}
    for hunt, techniques in sigma_techniques(pack).items():
        for t in techniques:
            out.setdefault(t, []).append(hunt)
    return out


def hunt_heads(pack, out):
    """Put the rating, techniques and test counts under each hunt title, so a reader can judge a hunt before the query."""
    tests, techniques = json.loads((pack / "tests.json").read_text()), sigma_techniques(pack)

    def head(part):
        m = re.match(r'<h3 id="h\d+-[^"]*">(H\d+): .*?</h3>', part)
        rating = re.search(r'<p class="rating">.*?</p>\s*', part)
        if not m or not rating:
            return part
        t, tags = tests[m[1]], ", ".join(sorted(set(techniques.get(m[1], []))))
        proof = f'<p class="proof">Tested to find {events(t["hit"], "attack")} and ignore {events(t["miss"], "normal")}.{f" ATT&amp;CK: {tags}." if tags else ""}</p>'
        return m[0] + rating[0] + proof + part[m.end():rating.start()] + part[rating.end():]

    return "".join(map(head, re.split(r'(?=<h3 id="h\d+-)', out)))


def events(found, kind):
    return f"{len(found)} {kind} event{'s' if len(found) != 1 else ''}"


def coverage(pack, ids):
    """Per hunt: what it looks for, the data it needs and its rating, all read from the pack's own files."""
    md = (pack / "README.md").read_text()
    rows = ""
    for hunt, title, body in re.findall(r"(?ms)^### (H\d+): (.+?)$(.*?)(?=^### H\d+: |^## )", md):
        source = re.search(r"\*\*Data source\.\*\* (.+?)(?: Fields:|\n)", body)
        rating = re.search(r"Confidence (\w+), noise (\w+), cost (\w+)\.", body).groups()
        rows += (f'<tr><td><a href="#{ids.get(hunt, '')}">{hunt}</a></td><td>{esc(title)}</td><td>{esc(source[1]) if source else ""}</td>'
                 + "".join(f"<td>{r.title()}</td>" for r in rating) + "</tr>")
    return ('<p>Confidence is how likely a hit is this threat. Noise is how many harmless hits to expect. Cost is how much data the query reads.</p>'
            '<p>Open in Kibana keeps your Kibana address in this browser only. <button class="kibana-set" type="button">Change the address</button></p>'
            f'<table class="coverage"><thead><tr><th>Hunt</th><th>Looks for</th><th>Data needed</th><th>Confidence</th><th>Noise</th><th>Cost</th></tr></thead><tbody>{rows}</tbody></table>')


def ticket(pack, m):
    """Plain text summary to paste into a ticket."""
    hunts = parse_hunts(pack / "hunts.esql")
    lines = [m["title"], f"Severity: {m['severity']}. {m['severity_reason']}", f"Date: {m['date']}", "", m["summary"], "",
             f"ATT&CK: {', '.join(m['attack'])}"]
    lines += [f"CVEs: {', '.join(m['cves'])}"] if m["cves"] else []
    lines += ["", "Hunts:"] + [f"- {h}: {t}" for h, (t, _) in hunts.items()]
    lines += ["", f"Indicators: {m['iocs']}, defanged, in {SITE['url']}packs/{m['id']}/iocs.csv", f"Pack: {SITE['url']}packs/{m['id']}/", "", "Sources:"]
    lines += [f"- {s['publisher']}, {s['title']} ({s['published']}): {s['url']}" for s in m["sources"]]
    return "\n".join(lines)


def pack_page(pack, m):
    out, toc = render_readme(pack, m)
    langs = [LANG_NAMES[lang] for lang in LANGS if (pack / f"hunts.{lang}").exists()] + ["Sigma"]
    added = f'<span>Added <time datetime="{m["published"]}">{human(m["published"])}</time></span>' if m["published"] != m["date"] else ""
    updated = added + (f'<span>Updated <time datetime="{m["changes"][-1]["date"]}">{human(m["changes"][-1]["date"])}</time></span>' if m.get("changes") else "")
    body = f"""<main id="main"><div class="wrap intro"><p class="meta">{severity(m)}<span>{"Threat date " if added else ""}<time datetime="{m['date']}">{human(m['date'])}</time></span>{updated}</p>
<h1>{esc(m['title'])}</h1><p class="lede">{esc(m['severity_reason'])}</p>
<p class="facts">{m['hunts']} hunts in {esc(', '.join(langs[:-1]))} and {langs[-1]}. {esc(', '.join(m['platforms']))}.</p>
<div class="actions"><a class="button main" href="#hunts">{icon('arrow')}Go to the hunts</a><a class="button" href="iocs.csv" download="{m['id']}-iocs.csv">{icon('save')}IOCs as CSV</a>{copy_button("Copy ticket", "ticket", "button")}</div>
<pre id="ticket" hidden>{esc(ticket(pack, m))}</pre></div>
<div class="wrap split"><div class="toc-bar"><button class="menu-button" type="button" popovertarget="toc" aria-label="On this page"><span>On this page</span>{icon('down')}</button></div>
<nav class="toc menu" id="toc" popover aria-label="On this page"><ul>{toc}</ul></nav>
<article>{out}</article></div>
<form class="menu ask" id="kibana" popover novalidate><label for="address">Your Kibana address</label>
<input type="url" id="address" name="address" placeholder="https://kibana.example.com" aria-describedby="kibana-hint" autocomplete="url">
<p id="kibana-hint" role="status">For a space, add <code>/s/space-name</code> to the end.</p>
<button class="button main" type="submit">Save</button></form></main>"""
    return page(f"{m['title']} | {SITE['name']}", body, "../../", m["summary"], "pack", f"packs/{m['id']}/")


def newest(m):
    """Sort key: the day a pack was added, then its threat date, severity and id."""
    return (m["published"], m["date"], -SEVERITIES.index(m["severity"]), m["id"])


def feed(packs):
    packs = sorted(packs, key=newest, reverse=True)
    # release.py records when each pack was added. Packs from before that have a date only.
    stamp = lambda p: format_datetime(dt.datetime.fromisoformat(STATUS.get("added", {}).get(p["id"]) or p["published"] + "T12:00:00+00:00"))
    items = "".join(f"<item><title>{esc(p['title'])}</title><link>{SITE['url']}packs/{p['id']}/</link><guid>{SITE['url']}packs/{p['id']}/</guid>"
                    f"<pubDate>{stamp(p)}</pubDate><category>{p['severity']}</category><description>{esc(p['summary'])}</description></item>" for p in packs[:50])
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"><channel><title>{esc(SITE["name"])}</title><link>{SITE["url"]}</link>'
            f'<atom:link href="{SITE["url"]}feed.xml" rel="self" type="application/rss+xml"/><description>{esc(SITE["tagline"])}</description><language>en</language>{items}</channel></rss>\n')


def check_buttons(name, text):
    """Stop the build when a page has a button outside the shared design, or two buttons with no group to space them."""
    main_part = text.split("<main", 1)[1].split("</main>")[0]
    for tag in re.findall(r"<button[^>]*>", main_part):
        cls = set((re.search(r'class="([^"]*)"', tag) or ["", ""])[1].split())
        if not cls & {"button", "small", "menu-button", "kibana-set", "unfold"} and 'role="tab"' not in tag and "data-severity" not in tag:
            raise SystemExit(f"{name}: button without a shared style: {tag}")
    rest = re.sub(r'<(div|span) class="(?:actions|tools|menus)">.*?</\1>(?!</button>)', "", main_part, flags=re.S)
    if re.search(r'</(?:button|a)>\s*<(?:button|a) class="(?:button|small)', rest):
        raise SystemExit(f"{name}: buttons side by side outside .actions or .tools")


def main():
    shutil.rmtree(OUT, ignore_errors=True)
    shutil.copytree(ROOT / "site", OUT)
    found = []
    for pack in pack_dirs():
        m = load(pack)
        m["hunts"] = len(re.findall(r"(?m)^// H\d+: ", (pack / "hunts.esql").read_text()))
        m["iocs"] = len(read_iocs(pack)[1])
        found.append((pack, m))
    found.sort(key=lambda pm: newest(pm[1]), reverse=True)
    for pack, m in found:
        dest = OUT / "packs" / m["id"]
        shutil.copytree(pack, dest, ignore=shutil.ignore_patterns("README.md", "tests.json"))
        (dest / "index.html").write_text(pack_page(pack, m))
    packs = [m for _, m in found]
    lead_dir = found[0][0]
    (OUT / "index.html").write_text(home(packs, paint(next(iter(parse_hunts(lead_dir / "hunts.esql").values()))[1], "esql")))
    missing = '<main id="main" class="wrap intro"><h1>This page does not exist</h1><p class="lede">The pack may have moved.</p><div class="actions"><a class="button main" href="index.html">See all packs</a></div></main>'
    (OUT / "404.html").write_text(page(f"Page not found | {SITE['name']}", missing.replace('href="', f'href="{BASE}'), BASE, SITE["tagline"], "missing"))
    for f in [OUT / "index.html", OUT / "404.html", *OUT.glob("packs/*/index.html")]:
        check_buttons(f.relative_to(OUT), f.read_text())
    (OUT / "packs.json").write_text(json.dumps({"updated": STATUS.get("last_success"), "packs": packs}, separators=(",", ":")))
    (OUT / "feed.xml").write_text(feed(packs))
    last = lambda p: p["changes"][-1]["date"] if p.get("changes") else p["published"]
    urls = [("", max(map(last, packs)))] + [(f"packs/{p['id']}/", last(p)) for p in packs]
    (OUT / "sitemap.xml").write_text('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                                     + "".join(f"<url><loc>{SITE['url']}{u}</loc><lastmod>{d}</lastmod></url>" for u, d in urls) + "</urlset>\n")
    (OUT / "robots.txt").write_text(f"User-agent: *\nAllow: /\nSitemap: {SITE['url']}sitemap.xml\n")
    shutil.copy(ROOT / "status.json", OUT)
    (OUT / ".nojekyll").touch()
    print(f"built {len(packs)} packs into {OUT}")


if __name__ == "__main__":
    main()
