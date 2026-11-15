# MISP publisher

Takes the IOCs the pipeline has stored and publishes them to MISP. The
MISP -> OpenCTI connector (`sync` profile) then imports them into OpenCTI. This
is the link [docs/architecture.md](../docs/architecture.md) calls for: OpenCTI
pulls from MISP, never from Elasticsearch.

```
NiFi (lab-safety gate) -> MongoDB ingest_events -> misp-publisher -> MISP -> connector -> OpenCTI
```

## Why it is not a NiFi step

MISP is a heavy profile that only runs on demand. A step in the NiFi flow would
fail for every IOC while MISP is down, and its queue would back up until it
stalled Elasticsearch and MongoDB storage as well. The publisher reads MongoDB
instead, so the core pipeline never waits for MISP, and the publisher catches up
from its watermark whenever MISP runs.

`ingest_events` only receives IOCs that passed the NiFi lab-safety gate, so the
publisher cannot send MISP anything the gate refused.

## How it publishes

- **One MISP event per source and collection day**, for example
  `OSINT lab feed: lab-rss-mock 2026-09-21`. Each event has distribution 0
  (this organisation only), is unpublished, and is tagged `tlp:clear`,
  `lab:synthetic` and `osint-lab:source="<source>"`.
- **One attribute per IOC**, carrying the canonical value that
  `ti-observables` holds, `first_seen`, and a comment naming the collector,
  the source and the raw batch in MinIO it came from.
- **Threat names become tags.** A record's `threat_actor`, `malware` and
  `campaign` are added as attribute tags. The connector
  (`MISP_GUESS_THREAT_FROM_TAGS`) links an indicator to an OpenCTI intrusion set
  or malware that has the same name.
- **Re-sending is harmless.** Event and attribute UUIDs are deterministic, so
  MISP refuses a duplicate and the publisher counts it as already done.
- **The watermark** is the MongoDB `_id` of the last published event, kept in
  `publisher_state`. NiFi upserts on `event_id`, so the full re-read after a
  flow redeploy creates no new `_id` and publishes nothing twice.
- **On its very first run** it goes back only `MISP_PUBLISH_BACKFILL_HOURS`
  (default 1), so switching MISP on does not push the whole history into
  OpenCTI at once. After that, a stopped MISP is caught up in batches of 2,000.

| Outcome | What happens to the watermark |
|---|---|
| MISP down, or a whole request refused (bad key, missing permission) | stays; the pass is retried, and `publisher_state.last_error` says why |
| one value refused (e.g. invalid for its type) | moves on; the value is listed in `last_run.rejects` |
| duplicate | moves on; counted in `last_run.duplicates` |

## Running

It runs as `misp-publisher` in [compose/docker-compose.misp.yml](../compose/docker-compose.misp.yml),
so it starts and stops with MISP (`.\scripts\start.ps1 misp`). It is attached only to the
internal `misp` and `backend` networks.

```powershell
docker logs osint-lab-misp-publisher-1        # one line per pass
```

| Variable | Default | Meaning |
|---|---|---|
| `MISP_PUBLISH_INTERVAL_SECONDS` | `300` | seconds between passes |
| `MISP_PUBLISH_BACKFILL_HOURS` | `1` | how far back the very first pass goes |

## Verified on 2026-09-21

- **First pass:** 414 IOCs from the last hour went into 11 MISP events, with
  0 rejected.
- **OpenCTI:** the connector turned them into 13 reports (one per MISP event)
  and 456 indicators, the same number as the attributes in MISP.
- **Threat links:** an indicator tagged `LAB-APT-01` and `LAB-MALWARE-Xeno` got
  `indicates` relationships to the intrusion set and the malware seeded by
  `scripts/opencti_seed.ps1`.
- **Tests:** `.\scripts\test.ps1 -E2E` covers the path from the gateway to MISP
  (`tests/e2e/test_misp.py`).

## Known limits

- **An IOC is published once, by the first source that reports it.** A later
  sighting from another source updates the MongoDB document in place, so the
  publisher does not see it again. MISP sightings would be the way to record
  it.
- **OpenCTI's `valid_from` is the import time**, not the IOC's `first_seen`.
  The connector reads the attribute timestamp; `first_seen` stays in MISP.
- **A campaign tag stays a label.** The connector infers intrusion sets and
  malware from tags, but not campaigns.
