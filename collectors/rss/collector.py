"""RSS / Atom collector - forums, blogs and leak-listing feeds.

Parsed with the standard library, so the image needs no feed dependency. Feeds
are listed explicitly in COLLECTOR_RSS_FEEDS; there is no discovery, and the
hosts of those feeds form the egress allowlist, so a poisoned <link> cannot
redirect collection somewhere else.

A feed lists the same posts for days, so the collector remembers the posts it
has delivered (collector_state in MongoDB, the last SEEN_KEEP per feed) and
sends only new ones. Without MONGO_URI in its environment it sends everything.
"""
import logging
from urllib.parse import urlparse
from xml.etree import ElementTree

from collectors.framework import Collector, CollectorError, Fetcher, extract_iocs, iso_timestamp
from ingestion import datamode

log = logging.getLogger("collector.rss")

# RSS 2.0 has no namespace; Atom does
ATOM = "{http://www.w3.org/2005/Atom}"
SEEN_KEEP = 500                  # per feed; feeds list far fewer posts than this


class RssCollector(Collector):
    name = "rss"
    data_type = "RSS_ITEM"
    description = "forums, blogs, leak listings (RSS/Atom)"

    def load_config(self):
        feeds = [f.strip() for f in (self.var("FEEDS", "") or "").split(",") if f.strip()]
        return {"feeds": feeds,
                "max_items": int(self.var("MAX_ITEMS", "50")),
                "min_interval": float(self.var("MIN_REQUEST_INTERVAL", "3"))}

    # posts already delivered ------------------------------------------------

    def _seen_store(self):
        uri = self.env.get("MONGO_URI")
        if not uri:
            return None
        if getattr(self, "_store", None) is None:
            from pymongo import MongoClient
            self._store = MongoClient(uri, serverSelectionTimeoutMS=3000)[
                datamode.stores(self.env)["mongo_db"]]["collector_state"]
        return self._store

    def _load_seen(self):
        store = self._seen_store()
        if store is None:
            return {}
        try:
            # a list, not a map: feed URLs have dots, which MongoDB keys should not
            doc = store.find_one({"collector": self.name}) or {}
            return {f["feed"]: f["ids"] for f in doc.get("seen", [])}
        except Exception as e:                       # noqa: BLE001 - dedup is an optimisation
            log.warning("rss: seen posts unavailable, sending all: %s", e)
            return {}

    def _save_seen(self, seen):
        store = self._seen_store()
        if store is None:
            return
        try:
            store.update_one({"collector": self.name},
                             {"$set": {"collector": self.name,
                                       "seen": [{"feed": f, "ids": ids} for f, ids in seen.items()]}},
                             upsert=True)
        except Exception as e:                       # noqa: BLE001
            log.warning("rss: seen posts not saved: %s", e)

    def _fetcher(self):
        hosts = {urlparse(f).hostname for f in self.config["feeds"]}
        return Fetcher(allowed_hosts={h for h in hosts if h},
                       min_interval=self.config["min_interval"])

    def fetch(self):
        if not self.config["feeds"]:
            raise CollectorError("COLLECTOR_RSS_FEEDS is empty - nothing to collect")
        fetcher = self._fetcher()
        seen = self._load_seen()
        records, skipped = [], 0
        for feed_url in self.config["feeds"]:
            try:
                xml = fetcher.get(feed_url)
                items = self._parse(xml, feed_url)
            except Exception as e:                  # noqa: BLE001 - one bad feed is not fatal
                self.source_failed(feed_url, e)
                continue
            known = set(seen.get(feed_url, []))
            new = [i for i in items if (i["guid"] or i["link"]) not in known]
            skipped += len(items) - len(new)
            records.extend(new)
            ids = [i["guid"] or i["link"] for i in new] + seen.get(feed_url, [])
            seen[feed_url] = ids[:SEEN_KEEP]
        if skipped:
            log.info("rss: %d post(s) already delivered, %d new", skipped, len(records))
        self._save_seen(seen)
        return records

    def _parse(self, xml_bytes, feed_url):
        try:
            root = ElementTree.fromstring(xml_bytes)
        except ElementTree.ParseError as e:
            raise CollectorError(f"malformed feed {feed_url}: {e}") from None

        feed_host = urlparse(feed_url).hostname or feed_url
        entries = root.findall(".//item") or root.findall(f".//{ATOM}entry")
        out = []
        for entry in entries[: self.config["max_items"]]:
            out.append({
                "guid": self._text(entry, "guid", f"{ATOM}id") or self._text(entry, "link", f"{ATOM}id"),
                "title": self._text(entry, "title", f"{ATOM}title"),
                "link": self._link(entry),
                "content": self._text(entry, "description", f"{ATOM}summary", f"{ATOM}content"),
                "published": self._text(entry, "pubDate", f"{ATOM}published", f"{ATOM}updated"),
                "source": f"rss:{feed_host}",
                "feed_url": feed_url,
            })
        return out

    @staticmethod
    def _text(entry, *tags):
        for tag in tags:
            node = entry.find(tag)
            if node is not None and (node.text or "").strip():
                return node.text.strip()
        return ""

    @staticmethod
    def _link(entry):
        node = entry.find("link")
        if node is not None:
            return (node.text or "").strip()
        node = entry.find(f"{ATOM}link")
        return node.get("href", "") if node is not None else ""

    def prepare_for_storage(self, records):
        # real data: a post is kept as its title and link; the text is used only
        # to extract indicators (docs/team-deployment.md §7.5)
        if datamode.mode(self.env) != "real":
            return records
        return [{k: v for k, v in r.items() if k != "content"} for r in records]

    def derive(self, records):
        """Indicators mentioned in a post become IOC records of their own."""
        iocs = []
        for record in records:
            text = f"{record.get('title','')}\n{record.get('content','')}"
            # pubDate is RFC 822, which ES rejects; the raw item keeps it as-is
            seen = iso_timestamp(record.get("published"))
            for ioc in extract_iocs(text):
                iocs.append({**ioc,
                             "source": record["source"],
                             **({"first_seen": seen} if seen else {}),
                             "context_url": record.get("link"),
                             "context_title": record.get("title")})
        return [("IOC", iocs)] if iocs else []
