# Tests

```powershell
.\scripts\test.ps1          # unit tests; no lab service is touched
.\scripts\test.ps1 -E2E     # plus a run through MinIO -> NiFi -> Elasticsearch / MongoDB
```

Both run in a throwaway container of the collectors image
([compose/docker-compose.test.yml](../compose/docker-compose.test.yml)). The
container gets `collectors/`, `ingestion/`, `misp/` and `tests/` read-only from
this checkout, so a change is tested without rebuilding the image, using the
image's Python and pinned dependencies. It sits on the lab's internal networks,
which have no route to the internet, so no test can reach a real source.

| suite | covers | writes to the lab |
|---|---|---|
| `unit/` | IOC extraction and dates, redaction, URL checks, redirects and the size cap, dedup keys, each collector's parsing, run records, the MISP publisher (mapping, MISP's answers, watermark), the alerter (each rule, dead-letter reading, raised-once) | no |
| `e2e/test_pipeline.py` | the five real collectors on fixtures, through the real gateway, NiFi, Elasticsearch and MongoDB; the threat-context fields and `ingested_at` | yes |
| `e2e/test_misp.py` | one IOC from the gateway to MISP through the publisher; skipped when MISP is not running | yes |
| `e2e/test_alerts.py` | every alert rule on data that went through the real pipeline, an IOC that must raise nothing, and a second pass that must change nothing | yes |

[fixtures.py](fixtures.py) stands in for the network: it returns a fixed page
for each source URL, and `check_url` still runs on every one. All values are
RFC 2606 / RFC 5737 lab values. The `.onion` addresses exist so the NiFi
lab-safety gate has something to refuse.

## Wazuh rules

[wazuh/](wazuh/) checks the lab's Wazuh rules with `wazuh-logtest`. It covers:
- every Docker scenario verified by hand on 2026-09-21
  ([wazuh/README.md](../wazuh/README.md));
- the volume events the docker-events proxy passes on;
- the older event format that still carries `status`;
- the agent's own start, clean stop and loss, which bound the time in which
  nothing is watched.

```powershell
python tests\wazuh\run_logtest.py                                          # this checkout's rules, on a throwaway manager
python tests\wazuh\run_logtest.py --container wazuh-lab-wazuh.manager-1   # what the running manager has loaded
```

The throwaway manager takes about half a minute and up to 1 GB. The running
manager copies `local_rules.xml` only when it starts, so the two can differ.
A copy of the rules with two deliberate faults (a changed level, the Tor rule
matching a different service name) fails exactly the two cases that cover them.

The file-integrity rules (100120-100122) are not covered. FIM events reach the
manager through the agent's own channel, not as log lines wazuh-logtest reads.

## CI

`.\scripts\ci.ps1` runs every check CI runs, on this machine, and
[.github/workflows/ci.yml](../.github/workflows/ci.yml) calls the same script,
one job per stage:

| stage | checks |
|---|---|
| `config` | every compose stack parses (with `.env.example` when there is no `.env`); every PowerShell script and Python file parses; actionlint accepts the workflow |
| `unit` | the unit suite, as `test.ps1` runs it |
| `rules` | the Wazuh rules, on a throwaway manager |
| `images` | builds the five images the lab runs, as `:ci`, and scans them with Trivy. It fails on a CRITICAL or HIGH finding that has a fix, on a secret, and on a base OS past its end of life |

The end-to-end suite is not part of CI: it needs a running lab, and stays with
`test.ps1 -E2E`. Tools are pinned by digest. Trivy is one of them, and its
releases 0.69.4 to 0.69.6 were malicious (March 2026); the pinned 0.74.0 was
checked against Trivy's release signature. The workflow's jobs get a read-only
token and no secrets.

## The end-to-end suite

It needs `core` up and the flow deployed (`.\scripts\nifi_deploy.ps1`), and
takes up to three minutes because NiFi lists new batches every 30 seconds.

It leaves raw batches, events and dead letters in the lab, plus one
`collector_runs` record per collector marked `verification: tests/e2e`. Event
ids are deterministic, so a second run updates the same documents instead of
adding new ones. Only the raw batches and run records grow.

IPv4 indicators are only checked for arrival. The mock collector draws from the
same RFC 5737 ranges and can emit the same address at any time, which would
overwrite the document's `source` and `first_seen`.

`test_misp.py` also needs MISP (`.\scripts\start.ps1 misp`). It runs one
publisher pass itself instead of waiting for the service. Each run adds one new
attribute to the MISP event `OSINT lab feed: lab-e2e-misp <day>`, and the
connector carries it into OpenCTI if the `sync` profile is up.

## Each test targets a bug

Every defect fixed on 2026-09-21 has a unit test that fails on the code before
the fix. Against that code (`cfe9163`) the unit suite reports 14 failures and
errors, and `test_extract` cannot even import there because `iso_timestamp` did
not exist yet. After the fix, the whole suite passes.
