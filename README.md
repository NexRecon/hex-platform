# HEX Platform

Internal threat-intelligence platform: it collects leak and threat signals from
real sources, normalizes them into indicators, scores them against the company's
assets, stores them, and shows them in OpenCTI, Kibana, MISP and Wazuh.

**Status:** pre-beta. Baseline imported from `HEX-PLATFORM-703@11a129f` and cleaned
. Development and production run on **Ubuntu only**.

## Architecture

```text
Sources                     Processing                    Storage              Analysts
LeakRadar ─> collectors/leakradar ─> RabbitMQ ─> pipeline/ ─┬─> MongoDB          OpenCTI (via connector/)
RSS / CVE ─> collectors/rss ───────> ingestion gateway ─> NiFi ─┼─> Elasticsearch ─> Kibana
Telegram  ─> collectors/telegram ─┘                         └─> SeaweedFS (S3)   MISP (misp/publisher)
                                                                                Wazuh watches the hosts
```

- **collectors/** pull from sources. `leakradar` has its own chain through RabbitMQ;
  `rss` and `telegram` go through `ingestion/` (gateway) into NiFi.
- **pipeline/** validates, normalizes, extracts indicators, dedups, scores, redacts secrets.
- **connector/** turns canonical events into STIX 2.1 for OpenCTI.
- **alerting/** raises alerts (Telegram, Slack, email); **reporting/** renders PDF reports.
- **experimental/** holds dark-web collectors (ahmia, torbot, paste). Not wired, not supported.

## Requirements (Ubuntu 24.04)

- Docker Engine + Compose v2 (`docker compose`), Python 3.12, `uv` for local tests.
- `sudo sysctl -w vm.max_map_count=262144` (Elasticsearch and the Wazuh indexer need it;
  persist it in `/etc/sysctl.d/`).
- RAM: **dev laptop** runs `core` + one heavy stack at a time; **prod** (32 GB) runs the full set.

## Run

```bash
cp .env.example .env          # then fill every CHANGE_ME (openssl rand -base64 24)
# pick the stack: set COMPOSE_FILE in .env to one of the lines listed there
docker compose build
docker compose up -d
docker compose ps             # health of every service
docker compose down           # same COMPOSE_FILE as `up`
```

Stacks (`COMPOSE_FILE` values are in `.env.example`): `core`, `ti` (OpenCTI), `misp`,
`sync` (MISP → OpenCTI), `full` (pipeline + connector), `leak` (LeakRadar chain + reporting).
Stacks with `compose/docker-compose.geography.yml` need the reporting image first:
`docker build -t osint-reporting:local -f reporting/Dockerfile .`

One-off tasks:

```bash
python nifi/build_flow.py                 # deploy the NiFi flow (new NiFi volume)
python elasticsearch/sync_mappings.py     # add missing fields to existing indices
cd wazuh/single-node && docker compose -f generate-indexer-certs.yml run --rm generator \
  && docker compose up -d                 # Wazuh (see wazuh/single-node/README.md)
```

Never add `--remove-orphans`: stacks share one project, and it would stop the others.

## Test

```bash
uv venv -p 3.12 .venv && uv pip install -r requirements-dev.txt
PYTHONPATH=.:shared:collectors:pipeline:ingestion:misp:reporting:connector \
  .venv/bin/python -m pytest tests/unit pipeline/tests collectors/tests
```

CI (`.github/workflows/ci.yml`) runs the same suites plus compose parsing, image
builds and Trivy scans. The e2e suites (`tests/e2e`) need a running stack.

## Known gaps (tracked as issues)

- `DATA_MODE=lab` still exists for the e2e suite; the NiFi lab gate, lab indices and
  Kibana lab dashboards are to be removed once e2e runs against real stores.
- `reporting/tests` (needs `tahoma.ttf` + `pymupdf`) and one `connector/tests` case
  (low-risk events are forwarded) fail since before the baseline; not in CI yet.
- OpenCTI runs 6.2.18; the geography overlay is pinned to it. Upgrade to 7 before beta.
- Secrets are not rotated yet (planned at end of development).

## Docs

**Build plan and order of work: [PLAN.md](PLAN.md).**

`docs/` holds the current design notes (LeakRadar runbook, unlock flow, severity design,
reporting, security). `docs/archive/` holds old session logs and status reports — history only.
