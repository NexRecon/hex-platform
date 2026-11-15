# Collection Layer

The five dark-web / OSINT sources from the architecture diagram, plus the
synthetic mock source, behind one contract.

```
TorBot ─┐
Ahmia  ─┤
RSS    ─┼─> Collector.fetch() ─> runner ─> ingestion.Gateway ─> MinIO ─> NiFi ─> storage
Paste  ─┤                          │
Telegram┘                          └─> Collector.derive() ─> IOC records
Mock   ─┘
```

## Every source ships disabled

`docs/security.md` requires it, so `enabled` defaults to **false** everywhere
except `mock` (synthetic, no egress). A collector with its switch on but no
sources configured collects nothing and says so — it never falls back to a
built-in target list.

```bash
COLLECTOR_RSS_ENABLED=true
COLLECTOR_RSS_FEEDS=https://example.org/feed.xml,https://another.test/rss
```

| name | data_type | what it retrieves | needs |
|---|---|---|---|
| `mock` | `IOC` | synthetic records, no network | — |
| `rss` | `RSS_ITEM` | forum / blog / leak-listing feeds | feed URLs |
| `ahmia` | `ONION_CONTENT` | dark-web search results (metadata only) | queries |
| `torbot` | `ONION_CONTENT` | .onion pages, passively | seeds + `--profile tor` |
| `paste` | `PASTE_ITEM` | paste / leak listings | source URLs |
| `telegram` | `TELEGRAM_MESSAGE` | posts in explicitly allowlisted channels the bot joined | `TELEGRAM_BOT_TOKEN` + `COLLECTOR_TELEGRAM_CHANNELS` |

## No route out in Phase 1

Turning a source on does not let it reach the source. The `collectors` container
is attached only to the `collection` network, which is `internal: true`, so
outside names do not resolve and there is no route to the internet. Checked on
2026-09-21: `api.telegram.org` does not resolve, and a TCP connect to
`1.1.1.1:443` fails with "network is unreachable". The `tor` service sits on the
same network, so as configured it cannot reach the Tor network either.

That matches the Phase 1 rules, and it is the strongest guard here because it
does not depend on collector code. An enabled source currently records a
`failed` run with the resolution error in `source_errors`.

**The egress proxy (since 2026-09-29).** `egress` (squid, `egress/`) runs only
with `--profile egress`. It is the only container with a route out, and it allows
`CONNECT` on port 443 to the hosts in `egress/allowed-hosts.txt`, which today is
`api.telegram.org` alone. It refuses an address inside the lab after resolving the
name, because resolution happens on its side now. The collectors reach it through
`HTTPS_PROXY`, on the internal `egress_clients` network, and the allowlist in
`framework/safety.py` stays as a second layer. Every request, allowed or refused, is
in the proxy's log (`docker logs osint-lab-egress-1`).

Checked on 2026-09-29 from the collectors container: `api.telegram.org` with a
dummy token got Telegram's own `401 Unauthorized`; `example.com`, plain `http://`
and `minio:9000` were refused by the proxy; with the proxy bypassed there was no
route at all.

**Turning Telegram collection on:**
1. Create a bot with @BotFather, and put its token in `.env` as `TELEGRAM_BOT_TOKEN`
   yourself (it is a secret).
2. Add the bot to each channel as an administrator (a bot sees channel posts only as
   an admin). In a group, either make it an admin or turn its privacy mode off with
   @BotFather's `/setprivacy`; otherwise it sees only commands addressed to it.
3. `COLLECTOR_TELEGRAM_CHANNELS=` the channels' usernames or ids, and
   `COLLECTOR_TELEGRAM_ENABLED=true`.
4. `docker compose --profile egress up -d egress`, then `docker compose up -d collectors`.

A bot receives only messages posted after it joined, and the Bot API keeps them for
about 24 hours, so the collector's interval (300 s by default) must stay well below
that. One bot cannot use `getUpdates` in two places, so if the same token also
serves a webhook elsewhere, collection stops.

## Content and indicators are separate records

A collector returns the item as it found it, and `derive()` hands back the
indicators found inside it as their own records. Both go through the gateway, so
the page keeps its full text under `raw_data` while each IOC gets its own
deterministic `event_id` and flows into `ti-observables` like any other.

Indicators are extracted with `framework/extract.py`, which refangs `hxxp://`
and `example[.]com` first, and skips a domain that is already inside a URL it
reported.

Telegram has an additional privacy boundary: `COLLECTOR_TELEGRAM_CHANNELS` is a
required comma-separated allowlist of public usernames or chat IDs. A bot token
alone never enables collection. The message text is used in memory to extract
indicators, then omitted from the stored `TELEGRAM_MESSAGE` record by default;
the record keeps its channel, timestamp and public `t.me` link. Set
`COLLECTOR_TELEGRAM_KEEP_MESSAGE_TEXT=true` only after the data policy allows it.

A derived IOC takes the item's own date as `first_seen`, converted to ISO 8601
by `iso_timestamp` (an RSS `pubDate` is RFC 822, Telegram gives Unix time). When
the source has no date, the field is left out and NiFi uses the collection
time. Elasticsearch rejects any other date format.

## Guards that are code, not convention

`framework/safety.py` applies to every collector:

- **Egress allowlist** — a request may only reach a host the operator listed,
  and never one resolving to a private or loopback address. A poisoned feed
  entry cannot turn a collector into a probe of the lab's own services.
  The fetcher follows redirects itself so that every hop is checked; when
  `requests` followed them, a 302 from an allowed host reached MinIO.
- **Redaction before storage** — private keys, JWTs, AWS/GitHub/Slack tokens,
  card numbers and `user:password` lines are masked before a record is handed
  on. Paste and Telegram are why this exists: the rules forbid keeping real
  credentials even when the page was public. The original is not kept anywhere.
- **Rate limiting** — a minimum gap between requests per collector, so
  collection stays passive rather than becoming a crawl.
- **Size cap** — responses are truncated at 2 MB.

`torbot` adds its own limits: it fetches only the configured seeds, follows
links at most one level and never off the seed's own onion host, and dials a Tor
proxy that only exists when the `tor` compose profile is started.

## Running

```bash
docker compose up -d collectors                     # mock only, by default
docker compose --profile tor up -d tor collectors   # .onion - needs a route out first (above)
```

```bash
python -m collectors.framework.runner --list          # what is enabled
python -m collectors.framework.runner --only rss --once
```

Each pass records a document in MongoDB `collector_runs` with counts, origin and
a `status`: `ok`, `partial` when some sources failed, or `failed`. Each failing
source is listed in `source_errors`, so a source that is failing is visible
without reading logs. Before 2026-09-21 a feed that failed was only logged, and
a collector whose every source was down reported `ok`.

The Telegram bot token is masked in these errors. `requests` quotes the full URL
in its error messages, and the token is part of that URL.

## Adding a source

Subclass `Collector`, implement `fetch()`, optionally `derive()`, and add one
line to `framework/registry.py`. Delivery, provenance, retries, dead-lettering
and deduplication come from the ingestion layer — do not re-implement them here.
When one of several sources fails, call `self.source_failed(source, error)` and
carry on. Do not only log it.

## Verified

On 2026-09-21 each source ran once on fixtures through the real pipeline: the
runner, redaction, `derive()`, the gateway, NiFi, Elasticsearch and MongoDB.
Only the network was replaced. `Fetcher.get` returned the fixture, but
`check_url` still ran on every URL.

| source | collected | IOCs stored | notes |
|---|---|---|---|
| `rss` (RSS 2.0 + Atom) | 4 items | 4 | `first_seen` from `pubDate` / `<published>`; two items without guid or link stayed separate |
| `ahmia` | 1 result | 1, plus 1 `.onion` URL refused by the gate | found nothing until `&amp;` in the result link was unescaped |
| `torbot` | 2 pages | 2, plus 2 `.onion` URLs refused | followed the in-host link one level, skipped the off-host one, ignored `<script>` |
| `paste` | 2 items | 3 | stored as `admin:[REDACTED_SECRET]` and `[REDACTED_AWS_KEY]`; the item without an id got a stable one |
| `telegram` | 1 message | 2 | `first_seen` from the message's Unix time; the offset was not saved |

Elasticsearch and MongoDB hold the same 12 IOCs. Not covered: live network
access, which does not exist yet (see "No route out in Phase 1"), and Ahmia's
real HTML. The parser was checked against the layout it expects, not against the
live site.

`.\scripts\test.ps1 -E2E` repeats this run, and the unit suite covers each
collector's parsing on the same fixtures ([tests/](../tests/README.md)).

## Legal note

Enabling any of these means collecting from live third-party services. Respect
their terms of service and local law, keep collection passive, and do not store
personal data. `torbot`, `paste` and `telegram` are the ones that can return
real personal information; the redaction guard reduces that risk but does not
remove the operator's responsibility for what is retrieved.
