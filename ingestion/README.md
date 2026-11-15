# Data Collection / Ingestion Layer

Receives what the collectors produce and delivers it into the platform pipeline.
**The collectors themselves are not modified** — they call `Gateway.emit()` with
their own output and everything else is handled here.

```
collector  ->  Gateway.emit()  ->  MinIO raw-data  ->  NiFi  ->  ES / Mongo / MinIO
                     |
                     +-- invalid records -> dead-letter/  -> replay
                     +-- MinIO down      -> local spool    -> flush-spool
```

## Why MinIO and not a message broker

The handoff is object storage, not Kafka/Redis/HTTP, because:

- `mock-collector` already has MinIO credentials and reaches the bucket, and
  `pipeline/seed.py` already writes batches there — the contract exists.
- A batch that lands is durable immediately, so **replay is free**: the raw
  object is still there after any downstream failure.
- NiFi ingests it with `ListS3` + `FetchS3Object`, which track their own state
  and give retry/backpressure without another moving part.
- RabbitMQ exists in this lab but belongs to OpenCTI; borrowing it would couple
  ingestion to the TI profile's lifecycle.

No ingestion port is opened, so there is no new listener to authenticate or
expose (credentials come from the environment, never from code).

## Event envelope

Raw collector output is stored verbatim under `raw_data` — normalization happens
later in NiFi, so the original is always recoverable.

```json
{
  "schema_version": "1.0",
  "event_id": "<uuid5 of dedup_key>",
  "dedup_key": "IOC|url|http://lab-c2.example/Gate.PHP",
  "source": "lab-rss-mock",
  "collector": "mock",
  "collection_timestamp": "...",
  "ingestion_timestamp": "...",
  "data_type": "IOC",
  "raw_data": { "...exactly what the collector produced..." },
  "metadata": {},
  "provenance": {
    "collector", "collector_version", "source", "source_ref",
    "batch_id", "raw_object", "transformations": []
  }
}
```

`data_type` is limited to what the platform has collectors for: `IOC`,
`WEB_CONTENT`, `ONION_CONTENT`, `RSS_ITEM`, `PASTE_ITEM`, `TELEGRAM_MESSAGE`.

## Deduplication

`event_id` is a UUIDv5 over a per-type key, never over the whole document, so
re-ingesting the same item produces the same id and Elasticsearch upserts
instead of duplicating:

| data_type | key |
|---|---|
| `IOC` | `ioc_type` + canonical value (same rules as `pipeline/process.py:normalize`) |
| `WEB_CONTENT`, `ONION_CONTENT` | canonical URL + sha256(body) |
| `RSS_ITEM`, `PASTE_ITEM`, `TELEGRAM_MESSAGE` | source + guid/link/id; an item with none of them falls to the next row |
| otherwise | source + item id, else sha256 of the canonical JSON |

RSS 2.0 makes `guid` and `link` optional. Before the fallback, every such item in
a feed got the same key and overwrote the previous one.

## Layout in MinIO

```
raw-data/raw/<collector>/<YYYY>/<MM>/<DD>/<batch_id>.json
raw-data/dead-letter/<collector>/<YYYY>/<MM>/<DD>/<batch_id>.json
```

## Failure handling

- **Retries** — every write retries 5 times with exponential backoff (0.5s → 8s).
- **Spool** — if MinIO stays unreachable the batch is written to
  `INGEST_SPOOL_DIR`, so the collector's work is never lost. `flush-spool`
  re-sends it.
- **Dead letter** — records failing structural validation are written with their
  reason and stage; they never enter the pipeline and are never discarded.
- **Registry** — `ingest_batches` in MongoDB records every batch. Mongo being
  down degrades the registry only, never delivery.

## CLI

```bash
python -m ingestion.cli emit --file batch.json --collector mock --source lab-rss-mock --type IOC
python -m ingestion.cli replay --key dead-letter/mock/2026/09/20/<batch>.json [--remove]
python -m ingestion.cli flush-spool
python -m ingestion.cli status
```

Environment: `MINIO_ENDPOINT`, `MINIO_ROOT_USER`, `MINIO_ROOT_PASSWORD`,
`MONGO_URI`, `MONGO_DB`, `INGEST_SPOOL_DIR`.

## NiFi flow

Deployed from `nifi/build_flow.py` (wrapper: `scripts/nifi_deploy.ps1`), which
rebuilds the `OSINT Ingestion` process group from scratch each run - the script,
not the canvas, is the source of truth.

```
1 ListS3 (raw-data, prefix raw/)      every 30s
2 FetchS3Object
3 SplitJson  $.events
4 EvaluateJsonPath   envelope fields -> attributes
4b EvaluateJsonPath  tags (JSON return; an array cannot be a scalar attribute)
5 RouteOnAttribute   IOC -> 6 · page / post / message types -> 10 · other -> parked/
6 UpdateAttribute    value_normalized, first_seen default, ingest timestamp, tags default
7 RouteOnAttribute   lab-safety gate      -> dead-letter/ when it fails
8 ReplaceText        build the ti-observables document (+ threat context when the record has it)
9 PutElasticsearchJson  ti-observables, _id = event_id; a rejected document -> dead-letter/
10 PutMongo             ingest_events, upsert on event_id   (IOCs from 7, content from 5)
```

Normalization rules are **not** re-implemented here: the canonical value is
computed once in `envelope.py` and carried in `dedup_key`, and step 6 reads it
back out. That keeps NiFi from drifting away from `pipeline/process.py`.

Step 7 is a defence-in-depth gate, not a formality: only RFC 5737 / RFC 2606
reserved values reach storage. Anything else is dead-lettered even if the
gateway accepted it structurally.

Step 6 gives an IOC without a `first_seen` the collection time, because IOCs
found inside a page usually carry no date of their own. A `first_seen` that is
present but not ISO 8601 is still rejected by Elasticsearch, and step 9 then
sends the document to `dead-letter/` and logs the reason as a NiFi bulletin.
Until 2026-09-21 a rejected document went to `success` and vanished, while
MongoDB kept the envelope, so the two stores could disagree without a trace.

Step 8 copies the record's threat context into the document: `severity`,
`confidence`, `threat_actor`, `malware`, `campaign` and `mitre_technique`.
Only some sources have it (the mock collector's records do; indicators found in
a page do not), so a missing field is written as `null`, not an empty string.
An empty string would add a blank bucket to every dashboard panel, and ES would
reject it for the numeric `confidence`. `ingested_at` is the gateway's
`ingestion_timestamp` from the envelope, not the time NiFi processed it.

Rebuilding the group gives ListS3 an empty state, so every deploy re-reads all
of `raw/`. That is safe - `event_id` turns it into upserts - but it takes longer
as the bucket grows (1,112 batches took under a minute on 2026-09-21). Because
`ingested_at` comes from the envelope, a re-read no longer rewrites it.

## Storage mapping

| Store | What it gets | Why |
|---|---|---|
| MinIO | the raw batch, dead letters, parked events | the original artifact, never rewritten |
| Elasticsearch | `ti-observables` normalized IOC and its threat context, `_id` = `event_id` | search, detection and the live Kibana dashboard |
| MongoDB | `ingest_events` (full envelope + provenance, and the collected pages, posts and messages themselves), `ingest_batches` | provenance and ingestion state |

The raw payload is stored once, in MinIO. Elasticsearch gets only the small
normalized document; MongoDB keeps the envelope so every stored observable can
be traced back to `provenance.raw_object`.

`ingest_events` is also where the IOCs leave for threat intelligence:
`misp-publisher` reads it and publishes to MISP (see [misp/README.md](../misp/README.md)).

## Observability

| Question | Where to look |
|---|---|
| events received / processed | NiFi per-processor in/out counters |
| events failed | objects under `dead-letter/` (gateway and NiFi stages separately) |
| events duplicated | events in minus distinct `event_id` in `ti-observables` |
| batches delivered | `ingest_batches` in MongoDB |
| which stage failed | the dead-letter object records the stage; NiFi bulletins name the processor |
| queue depth / latency | NiFi process-group status |
| what needs attention | `ti-alerts` and the Kibana dashboard "TI Lab · Alerts"; dead letters and failed collector passes raise alerts too ([alerting/README.md](../alerting/README.md)) |

## Verified end to end

| Input | Result |
|---|---|
| 2 batches, 4 envelopes (2 unique IOCs sent twice) | 2 documents in `ti-observables`, 2 in `ingest_events` - dedup held |
| `8.8.8.8`, `real-evil-site.com` | dead-lettered by the safety gate, never stored |
| `203.0.113.77` | stored |
| `WEB_CONTENT` event | stored in `ingest_events` by the content route (it was parked before that route existed) |
| malformed records (bad `ioc_type`, missing `value`) | dead-lettered at the gateway, replayable |
| IOC with an RFC 822 `first_seen` | dead-lettered from step 9 with a bulletin; before the fix ES dropped it silently while MongoDB stored it |
| full re-read after a redeploy: 1,021 batches, 11,554 events | 8,982 documents before and after, nothing duplicated |
| re-read with the threat-context fields added: 1,112 batches | 9,533 documents before and after; every generated mock record now carries its threat actor (only two hand-written test records have none), and `ingested_at` stayed spread over the two days it arrived in |

The five real collectors were verified through this path on fixtures; see
[collectors/README.md](../collectors/README.md#verified).
