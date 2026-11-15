# Alerting

`alerter` watches what the pipeline has stored and writes alerts to the
`ti-alerts` index. You read them on the Kibana dashboard
**TI Lab · Alerts**:
http://127.0.0.1:5601/app/dashboards#/view/ti-alerts-dashboard

New alerts can also be delivered to Telegram, Slack and email (below).

## Delivery

`alerting/notify.py` delivers each alert the pass has just created, so every alert
goes out once: a re-read that finds an alert already stored sends nothing. Each
channel has its own switch and severity threshold (default `high`).

| channel | what goes out | needs in `.env` | host for `egress/allowed-hosts.txt` |
|---|---|---|---|
| Telegram | one message per alert | `ALERT_TELEGRAM_ENABLED`, `TELEGRAM_BOT_TOKEN`, `ALERT_TELEGRAM_CHAT_ID` | `api.telegram.org` (listed) |
| Slack | one message per pass | `ALERT_SLACK_ENABLED`, `SLACK_WEBHOOK_URL` | `hooks.slack.com` (listed) |
| email | one digest per pass | `ALERT_EMAIL_ENABLED`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `ALERT_EMAIL_FROM`, `ALERT_EMAIL_TO` | your SMTP server: **add it** |

At most `ALERT_NOTIFY_MAX_PER_PASS` alerts (default 10) go to each channel per
pass; the rest are counted in one closing line. Email uses STARTTLS on 587, or TLS
on 465, never plain SMTP. A token, webhook URL or SMTP password never appears in
an error.

If a channel cannot be reached, the alert is still stored, the pass summary
records the error under `errors.<channel>`, and the other channels still get it.
That alert is not sent again to the failed channel later.

The alerter has no route out of its own. It reaches these hosts only through the
egress proxy, which refuses anything not in `egress/allowed-hosts.txt`:

1. Fill in the channel's settings in `.env` yourself; tokens, the webhook URL and
   the SMTP password are secrets. For Gmail, `SMTP_PASSWORD` is an app password.
2. For email, add `SMTP_HOST` to `egress/allowed-hosts.txt`.
3. `docker compose --profile egress up -d egress` (or `restart egress` after
   editing the list), then `docker compose up -d alerter`.

The alerter's log names the channels that are on at start, e.g.
`delivery=telegram,email`.

Checked on 2026-09-29, from the alerter container through the proxy: Telegram and
Slack answered fake credentials with their own `401` / `404 no_team`; the email
tunnel negotiated TLS 1.3 with an allowed host; an SMTP host not on the list, port
25, and `mongodb:27017` were refused. No real message was sent: that needs your
bot, webhook or mailbox.

## Rules

| rule | fires when | severity | reads |
|---|---|---|---|
| `watchlist` | the IOC's threat context names a watched threat | high | MongoDB `ingest_events` |
| `critical-ioc` | severity `critical` and confidence >= `ALERT_CRITICAL_MIN_CONFIDENCE` | critical | MongoDB `ingest_events` |
| `known-indicator` | the IOC equals an indicator in the reference intel set | high | `ingest_events` + ES `ti-indicators` |
| `telegram-ioc` | an indicator was posted in a Telegram group or channel the bot collects from | high | MongoDB `ingest_events` (collector `telegram`) |
| `collector-failure` | a collector pass failed (medium) or partly failed (low) | medium / low | MongoDB `collector_runs` |
| `dead-letter` | the pipeline refused to store something; high when Elasticsearch rejected a document MongoDB kept | medium / high | MinIO `raw-data/dead-letter/` |

IOC rules only see IOCs that passed the NiFi lab-safety gate, because
`ingest_events` receives nothing else. Values the gate refuses reach the
`dead-letter` rule instead.

### Watchlist syntax

`ALERT_WATCHLIST` is a comma-separated list of threats. `+` joins names that
must all appear on the same IOC:

```
LAB-APT-01+LAB-MALWARE-Xeno       the actor using that malware (default)
LAB-APT-01,LAB-MALWARE-Xeno       either one
```

The default is the threat modelled in OpenCTI (`scripts/opencti_seed.ps1`). It
is a pair because the mock collector attributes every IOC to one of four actors.
Watching either name alone matches about 40% of mock IOCs, around 16 alerts an
hour. The pair matches about 5%, around 2 an hour.

### Why "known" means the reference set, not MISP

MISP only runs on demand, and an alert rule should not depend on a heavy
profile being up. The reference set (`ti-indicators`, loaded by
`scripts/seed_data.ps1`) lives in the core Elasticsearch. Matching against MISP
as well is a later step.

## Raised once

Every alert has a deterministic id: rule plus what triggered it (the IOC's
`event_id`, the run's `_id`, the dead letter's event). It is written with
`op_type=create`. So a pass repeated after an outage, or NiFi re-reading
`raw/` after a redeploy, finds the alert already there and leaves it alone,
including its `status`. IOC rules fire on the first time the platform stores an
IOC; a later sighting from another source does not raise it again.

Each source has its own watermark in MongoDB `alerter_state`, and a source that
fails (MinIO down, say) does not hold back the others. On its very first pass
the alerter looks back only `ALERT_BACKFILL_HOURS`, so switching it on does not
raise an alert for the whole history. `alerter_state.raised` counts what each
rule has raised; `last_pass` shows the latest pass and any per-source error.

## Running

It runs in `core` as the `alerter` service, on the internal `backend` network
only.

```powershell
docker logs osint-lab-alerter-1       # every new alert is logged as a WARNING line
```

| Variable | Default | Meaning |
|---|---|---|
| `ALERT_WATCHLIST` | `LAB-APT-01+LAB-MALWARE-Xeno` | watched threats, syntax above |
| `ALERT_CRITICAL_MIN_CONFIDENCE` | `90` | confidence floor for `critical-ioc` (about 1.6 alerts an hour from the mock) |
| `ALERT_INTERVAL_SECONDS` | `60` | seconds between passes |
| `ALERT_BACKFILL_HOURS` | `1` | how far back the very first pass goes |

## Verified on 2026-09-21

- **First pass:** it looked back one hour and raised 10 alerts: 3 watchlist,
  3 critical-ioc and 4 dead-letter. The dead letters were three `.onion`
  addresses the gate refused and one document Elasticsearch rejected.
- **End-to-end:** `tests/e2e/test_alerts.py` pushes one IOC per rule through
  the real pipeline, plus one that must raise nothing, and a collector pass with
  every source down. Each rule fired. The quiet IOC raised nothing, and a
  second pass rewrote none of the alerts.

## Not in Phase 1

- **Delivery:** generic webhooks.
- **Workflow:** acknowledging or closing an alert. Every alert is `open`.
