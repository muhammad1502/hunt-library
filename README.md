# Hunt Library

Threat-hunt packs for the attacks in the news. Each pack covers one threat, with hunts in ES|QL and KQL, Sigma rules, sourced indicators, triage steps and hardening.

Packs are in [`packs/`](packs), newest in the [changelog](CHANGELOG.md).

## Use a pack

1. **Check that you are exposed.** "Who is at risk" names the products and versions. Each hunt names its data source and fields.
2. **Run a hunt.** Paste a query from `hunts.esql` into Discover in ES|QL mode, or one from `hunts.kql` into the search bar. ES|QL queries set their own time range. For KQL, use the date picker.
3. **Adapt it.** ES|QL stops with "Unknown index" if you do not have an integration, so remove that index pattern from the `FROM` line. Addresses in `192.0.2.0/24` are placeholders for your own.
4. **Read the false positives** listed under the hunt before you alert on it.
5. **Follow the triage steps** if a hunt returns rows.

For other tools, convert the rules in `sigma/` with [sigma-cli](https://github.com/SigmaHQ/sigma-cli).

### Indicators

`iocs.csv` lists every indicator, defanged, with its source and the date it was first seen. The ES|QL queries work with the defanged values. To get a KQL search with live values:

```bash
pip install -r requirements.txt
python tools/refang.py 2026-12-25-mitel-micollab-awv
```

Do not open or resolve an indicator.

## What is checked

Every push runs these checks:

- **Structure:** required sections, schema, ATT&CK names and IDs, CVE format, style
- **Indicators:** all defanged, and each one present in the source it cites
- **Queries:** run on Elasticsearch 8.19 and 9.6 against sample events. Each must find the malicious ones and ignore the similar normal ones
- **Sigma:** `sigma check`, then conversion to Lucene and ES|QL
- **Links:** every reference answers

The sample events are written by hand from the published reports. On 8.19, KQL lists such as `field : (a or b)` are written out for the test, because the parser inside Elasticsearch 8 rejects them. Kibana accepts them. The samples are not captured attack traffic, and they say nothing about how many false positives you will see. Test each hunt in your own environment.

## Build the site

```bash
python tools/build_site.py
python -m http.server -d _site
```

## Acknowledgements

Thanks to [HuntPack](https://github.com/slapopotamus/HuntPack) by slapopotamus. Its source list, threat list and pack layout shaped this library. See [NOTICE](NOTICE).

## License

Pack content is under [CC BY 4.0](LICENSE-CONTENT). Code in `tools/`, `site/` and `.github/`, and all queries and Sigma rules, are under the [MIT license](LICENSE). See [NOTICE](NOTICE) for third-party data and fonts.

Found a mistake? Open an issue with the pack name and a source.

Built by Muhammad Abdullah at Ninpo Inc.
