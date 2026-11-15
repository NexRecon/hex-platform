# Architecture

## Layers

1. **Collection** — Mock Collector (active); TorBot / Ahmia / RSS / Telegram (disabled in Phase 1).
2. **Processing** — Apache NiFi: parse → normalize → validate → IOC extract → deduplicate → enrich → route.
3. **Storage** — Elasticsearch (search/analytics), MongoDB (documents/state), MinIO (blobs/raw).
4. **Threat Intelligence** — OpenCTI (graph, relationships, ATT&CK), MISP (IOC sharing).
5. **Monitoring / Visualization** — Kibana (TI dashboards), the alerter (rules → `ti-alerts`), Wazuh (the lab itself: container starts, failures, out-of-memory kills and configuration changes; see [wazuh/README.md](../wazuh/README.md)).
6. **Deployment** — Docker Compose, WSL2 backend, loopback-only, TLS-ready.

## Storage responsibility (no duplication)

| Store | Holds | Why |
|---|---|---|
| Elasticsearch | `ti-events`, `ti-indicators`, `ti-observables`, `ti-alerts` | fast search + Kibana |
| MongoDB | collector state, dedup ledger, source tracking, raw structured docs | document/state |
| MinIO | `raw-data`, `normalized-data`, `reports`, `evidence` | binary/large objects |

A single IOC is not stored fully in all three; ES holds the searchable record,
Mongo holds processing state, MinIO holds the original file, linked by id/hash.

## Data flow

```mermaid
flowchart TD
  MOCK[Mock Collector] --> RAW[MinIO: raw-data]
  RAW --> NIFI[NiFi pipeline]
  NIFI --> ESI[ES: ti-indicators]
  NIFI --> MGO[Mongo: state/dedup]
  NIFI --> NORM[MinIO: normalized-data]
  MGO --> PUB[misp-publisher]
  PUB --> MISP[MISP events]
  MISP --> OCTI[OpenCTI]
  ESI --> KB[Kibana]
  OCTI --> KB
  MGO --> ALR[alerter]
  RAW -. dead letters .-> ALR
  ALR --> ESA[ES: ti-alerts]
  ESA --> KB
```

The alerter reads what was stored (IOCs, collector runs, dead letters) and
writes one alert per rule match to `ti-alerts`. Details are in
[alerting/README.md](../alerting/README.md).

## Why MISP → OpenCTI (not ES → OpenCTI)

OpenCTI is the **aggregation hub**: it ingests from MISP via the official MISP
connector and maps to STIX2 + ATT&CK. Elasticsearch is OpenCTI's internal index,
not an input source. So the pipeline writes IOCs to **MISP** (and to ES for Kibana), and
OpenCTI **pulls** from MISP. This keeps provenance and STIX modeling correct.

The write to MISP is done by `misp-publisher`, which reads the IOCs NiFi stored
in MongoDB, not by a NiFi step. MISP only runs on demand, and a NiFi step would
back up the whole flow while MISP is down. See [misp/README.md](../misp/README.md).

## Threat model example (seeded in STEP 7)

```mermaid
flowchart LR
  TA[Threat Actor: LAB-APT-01] --> CMP[Campaign: LAB-CAMPAIGN-001]
  CMP --> MAL[Malware: LAB-MALWARE-Xeno]
  MAL --> INF[Infrastructure: 203.0.113.10]
  INF --> IND[Indicator: lab-c2.example]
  MAL --> AP[Attack Pattern: T1059]
```

## Network architecture

- `frontend` — UI containers, published on `127.0.0.1` only.
- `backend` — `internal: true`; ES/Mongo/Redis/RabbitMQ, no host ports.
- `collection` — `internal: true`; collectors reach storage, not the UIs.
- `misp` — `internal: true`; MISP, its database and cache, and `misp-publisher`.
