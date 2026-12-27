"""Self-checks for the parts where a silent mistake would publish something harmful or wrong."""
import datetime as dt
import html
import re

import build_site
from build_site import check_buttons, keep_whole, feed, paint
from collect import covered_by, score, when
from common import live_indicators, refang, sections

# Defanging: live values are found, defanged values and look-alikes are not.
for live in ["see http://bad.example.com/x", "evil.com", "a.b.evil.top", "at 8.8.8.8 now", "`evil.net`", "(evil.org)", "evil.com."]:
    assert live_indicators(live), live
for safe in ["evil[.]com", "hxxp://evil[.]com/x", "1.2.3[.]4", "process.name", "dns.question.name", "host.name", "event.code", "10.3.0.18",
             "192.0.2.10", "version 9.9.9.9", "iocs.csv", "vclreg.exe", "a.sh", "logs-endpoint.events.process-*", "ASP.NET", "file.path"]:
    assert not live_indicators(safe), (safe, live_indicators(safe))
assert refang("hxxps://evil[.]com/a") == "https://evil.com/a"

# Headings inside code are not sections.
assert list(sections("## A\n```\n## no\n```\n## B\n")) == ["A", "B"]

# Dates from both feed styles, and the duplicate check by CVE, name and URL.
assert when("Fri, 25 Dec 2026 10:00:00 +0000") == when("2026-12-25T10:00:00Z") == dt.datetime(2026, 12, 25, 10, tzinfo=dt.timezone.utc)
assert when("not a date") is None
pack = {"id": "p", "cves": ["CVE-2026-1111"], "malware": ["FakeRAT"], "actors": ["Helix"], "sources": [{"url": "https://a.test/1"}]}
item = lambda title, text="", url="": {"title": title, "text": text, "url": url, "tier": "news"}
assert covered_by(item("x", "about CVE-2026-1111"), [pack]) == "p"
assert covered_by(item("New fakerat campaign"), [pack]) == "p"
assert covered_by(item("x", url="https://a.test/1"), [pack]) == "p"
assert covered_by(item("CVE-2026-11112 and FakeRATs"), [pack]) is None
assert score(item("Windows flaw actively exploited")) > score(item("Loader analysis")) > score(item("Company buys company"))

# The build stops on buttons that touch or that skip the shared styles.
check_buttons("ok", '<main><div class="actions"><a class="button">A</a><button class="button">B</button></div></main>')
for bad in ['<main><button class="button">A</button><button class="button">B</button></main>', '<main><button class="odd">A</button></main>']:
    try:
        check_buttons("bad", bad)
    except SystemExit:
        continue
    raise AssertionError(bad)
# The feed puts the pack added last first, even when its threat is older, and dates each item by when it was added.
packs = [{"id": "2026-12-20-new-threat", "title": "New threat", "date": "2026-12-20", "published": "2026-12-20", "severity": "high", "summary": "s"},
         {"id": "2026-06-01-old-threat", "title": "Old threat", "date": "2026-06-01", "published": "2026-12-21", "severity": "low", "summary": "s"}]
xml = feed(packs)
assert xml.index("<title>Old threat</title>") < xml.index("<title>New threat</title>"), "feed is not sorted by published"
assert "<pubDate>Mon, 21 Dec 2026 12:00:00 +0000</pubDate>" in xml and "packs/2026-06-01-old-threat/</guid>" in xml
# A recorded release time wins over the noon default, so a new feed item is not dated in the future.
build_site.STATUS["added"] = {packs[1]["id"]: "2026-12-21T03:34:19Z"}
assert "<pubDate>Mon, 21 Dec 2026 03:34:19 +0000</pubDate>" in feed(packs)
# CVE numbers and dates stay on one line, but links and copied queries are not touched.
code = '<a href="/x/2026-12-25-a/CVE-2026-1234"><code>CVE-2026-1234</code></a><pre>2026-12-25</pre>'
assert keep_whole(code) == code
assert keep_whole("<p>CVE-2026-1234, 2026-12-25</p>") == '<p><span class="nw">CVE-2026-1234</span>, <span class="nw">2026-12-25</span></p>'
# Hiding deep indents on screen must not change the copied query.
query = 'FROM a\n| WHERE x IN ("b",\n              "c<d")\n     | LIMIT 1'
assert html.unescape(re.sub("<[^>]+>", "", paint(query, "esql"))) == query + "\n" and paint(query, "esql").count('class="deep"') == 1
print("ok")
