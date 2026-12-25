"""Run every query against a real Elasticsearch.

For each hunt: every query must return rows for its 'hit' events and none for its 'miss' events
(tests.json). Sigma rules are converted to Lucene and go through the same test.
Also fails on unknown fields, which KQL and Lucene would silently accept.

Usage: ES_URL=http://localhost:9200 test_queries.py [pack-id ...]
"""
import datetime as dt
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

import yaml
from sigma.backends.elasticsearch import LuceneBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.elasticsearch.windows import ecs_windows
from sigma.processing.pipeline import ProcessingPipeline

from common import ROOT, pack_dirs, parse_hunts, refang

ES = os.environ.get("ES_URL", "http://localhost:9200")
ECS = json.loads((ROOT / "schema/ecs.json").read_text())["fields"]
EXTRA = yaml.safe_load((ROOT / "schema/integration-fields.yml").read_text())
KNOWN = set(ECS) | {f for fields in EXTRA.values() for f in fields}
created = set()


def call(method, path, body=None):
    data = body if isinstance(body, str) else json.dumps(body) if body is not None else None
    ctype = "application/x-ndjson" if isinstance(body, str) else "application/json"
    req = urllib.request.Request(ES + path, data and data.encode(), {"Content-Type": ctype}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        raise RuntimeError(json.loads(e.read())["error"].get("reason", "request failed")[:400]) from None


def wait():
    for _ in range(90):
        try:
            call("GET", "/_cluster/health?wait_for_status=yellow&timeout=10s")
            return call("GET", "/")["version"]["number"]
        except (OSError, RuntimeError):
            time.sleep(1)
    sys.exit(f"No Elasticsearch at {ES}")


def mapping(index):
    fields = dict(ECS)
    for prefix, extra in EXTRA.items():
        if index.startswith(prefix):
            fields.update(extra)
    props = {}
    for name in sorted(fields):
        node = props
        parts = name.split(".")
        for p in parts[:-1]:
            node = node.setdefault(p, {}).setdefault("properties", {})
        kind = fields[name]
        kind = "keyword" if kind == "constant_keyword" else kind
        leaf = {"type": kind, "scaling_factor": 1000} if kind == "scaled_float" else {"type": kind}
        node.setdefault(parts[-1], {}).update(leaf if "properties" not in node.get(parts[-1], {}) else {})
    return props


def ensure(pattern):
    """Create one empty index that matches an index pattern."""
    index = pattern.strip().replace("*", "ci")
    if index not in created:
        try:
            call("DELETE", "/" + index)
        except RuntimeError:
            pass
        call("PUT", "/" + index, {"settings": {"number_of_replicas": 0, "refresh_interval": "-1", "index.mapping.total_fields.limit": 6000},
                                  "mappings": {"dynamic": "strict", "properties": mapping(index)}})
        created.add(index)
    return index


def fill(events, patterns):
    """Replace all test documents. '@timestamp' is an offset in minutes from now, such as -30."""
    indices = ",".join(sorted(created))
    call("POST", f"/{indices}/_delete_by_query?refresh=true&conflicts=proceed", {"query": {"match_all": {}}})
    lines, now = [], dt.datetime.now(dt.timezone.utc)
    for e in events:
        e = dict(e)
        index = ensure(e.pop("_index"))
        if not any(re.fullmatch(p.replace(".", r"\.").replace("*", ".*"), index) for p in patterns):
            raise RuntimeError(f"test event index {index} is not searched by the ES|QL query")
        repeat = e.pop("_repeat", 1)
        for n in range(repeat):
            doc = json.loads(json.dumps(e).replace("{n}", str(n)))
            doc = {k: refang(v[8:]) if isinstance(v, str) and v.startswith("@refang:") else v for k, v in doc.items()}
            doc["@timestamp"] = (now + dt.timedelta(minutes=e.get("@timestamp", -30))).isoformat()
            lines += [json.dumps({"index": {"_index": index}}), json.dumps(doc)]
    res = call("POST", "/_bulk?refresh=true", "\n".join(lines) + "\n")
    if res["errors"]:
        raise RuntimeError("bad test event: " + json.dumps(next(i for i in res["items"] if "error" in i["index"])["index"]["error"])[:300])


def expand_lists(query):
    """field : (a or b) as (field : a or field : b). Kibana accepts both, the parser inside Elasticsearch 8 only the second."""
    return re.sub(r"([\w.@]+) : \(([^()]*)\)", lambda m: "(" + " or ".join(f"{m[1]} : {v}" for v in m[2].split(" or ")) + ")", query)


def rows(kind, query):
    if kind == "esql":
        return len(call("POST", "/_query?allow_partial_results=false", {"query": query})["values"])
    if kind == "kql" and VERSION.startswith("8."):
        query = expand_lists(query)
    q = {"kql": {"query": query}} if kind == "kql" else {"query_string": {"query": query, "analyze_wildcard": True}}
    return call("POST", f"/{','.join(sorted(created))}/_search", {"size": 0, "query": q})["hits"]["total"]["value"]


def unknown_fields(query):
    bare = re.sub(r'"(?:\\.|[^"\\])*"', '""', query)
    return sorted({f for f in re.findall(r"(?<![\w.])([a-zA-Z@_][\w@]*(?:\.\w+)*)\s*:", bare)} - KNOWN - {"_exists_", "@timestamp"})


def lucene(rule):
    pipeline = ecs_windows() + ProcessingPipeline.from_yaml((ROOT / "schema/sigma-ecs.yml").read_text())
    return LuceneBackend(pipeline).convert(SigmaCollection.from_yaml(rule.read_text()))


def test_pack(pack):
    errors, count = [], 0
    tests = json.loads((pack / "tests.json").read_text())
    esql, kql = parse_hunts(pack / "hunts.esql"), parse_hunts(pack / "hunts.kql")
    sources = {h: [p.strip() for p in re.search(r"(?m)^FROM (.+)$", q)[1].split(",")] for h, (_, q) in esql.items()}
    for patterns in sources.values():
        for p in patterns:
            ensure(p)
    for hid, (_, query) in esql.items():
        queries = [("esql", "hunts.esql", query)]
        if hid in kql:
            queries.append(("kql", "hunts.kql", kql[hid][1]))
        for rule in sorted((pack / "sigma").glob(f"{hid.lower()}_*.yml")):
            try:
                queries += [("sigma", rule.name, q) for q in lucene(rule)]
            except Exception as e:  # any conversion problem is a failed rule
                errors.append(f"{hid} {rule.name}: {e}")
        t = tests[hid]
        for case, want in (("hit", True), ("miss", False)):
            for scenario in t[case]:
                try:
                    fill(scenario["events"], sources[hid])
                except RuntimeError as e:
                    errors.append(f"{hid} {scenario['name']}: {e}")
                    continue
                for kind, name, q in queries:
                    # Filters cannot count or correlate, so a miss scenario can be marked as ES|QL only.
                    if kind != "esql" and (scenario.get("esql_only") or unknown_fields(q)):
                        if unknown_fields(q):
                            errors.append(f"{hid} {name}: unknown fields {unknown_fields(q)}")
                        continue
                    count += 1
                    try:
                        got = rows(kind, q)
                    except RuntimeError as e:
                        errors.append(f"{hid} {name}: {e}")
                        continue
                    if bool(got) != want:
                        errors.append(f"{hid} {name}: '{scenario['name']}' returned {got} rows, expected {'some' if want else 'none'}")
    return sorted(set(errors)), count


if __name__ == "__main__":
    VERSION = wait()
    print("Elasticsearch", VERSION)
    # Outranks the built-in template that only allows data streams for logs-*-*.
    call("PUT", "/_index_template/hunt-tests", {"index_patterns": ["logs-*"], "priority": 1000})
    failed = total = 0
    for pack in pack_dirs():
        if len(sys.argv) > 1 and pack.name not in sys.argv[1:]:
            continue
        errors, count = test_pack(pack)
        total += count
        failed += len(errors)
        print(f"{'FAIL' if errors else 'ok  '} {pack.name} ({count} query runs)")
        for e in errors:
            print("     " + e)
    print(f"{total} query runs, {failed} problems")
    sys.exit(bool(failed))
