"""Run 'sigma check' on every rule, then convert each one to Lucene and ES|QL for Elasticsearch."""
import sys

from sigma.backends.elasticsearch import ESQLBackend, LuceneBackend
from sigma.cli.check import check
from sigma.collection import SigmaCollection
from sigma.data import mitre_attack
from sigma.pipelines.elasticsearch.windows import ecs_windows
from sigma.processing.pipeline import ProcessingPipeline

from common import ROOT, pack_dirs

# Same data as the default, from a host that also works behind strict proxies.
mitre_attack.set_url("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json")
rules = [r for p in pack_dirs() for r in sorted((p / "sigma").glob("*.yml"))]
ids, failed = {}, False
for r in rules:
    for backend in (LuceneBackend, ESQLBackend):
        try:
            pipeline = ecs_windows() + ProcessingPipeline.from_yaml((ROOT / "schema/sigma-ecs.yml").read_text())
            coll = SigmaCollection.from_yaml(r.read_text())
            if not all(backend(pipeline).convert(coll)):
                raise ValueError("empty query")
        except Exception as e:  # any conversion problem fails the rule
            failed = True
            print(f"FAIL {r.name} {backend.__name__}: {e}")
    rid = str(coll.rules[0].id)
    if rid in ids:
        failed = True
        print(f"FAIL {r.name}: same id as {ids[rid]}")
    ids[rid] = r.name
print(f"{len(rules)} rules converted")
if failed:
    sys.exit(1)
check.main(["--fail-on-error", "--fail-on-issues", *map(str, rules)])
