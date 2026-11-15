"""Paste / leak-site collector.

Source URLs are configured, never hardcoded, because which paste services a lab
may poll is a legal and terms-of-service question the operator answers, not a
default this project should ship.

This is the source most likely to return real credentials, so two rules hold:
the runner redacts credential-shaped text before anything is stored, and only a
short excerpt is kept rather than the whole dump. The value the platform keeps
is the indicators, not the leaked data - storing that is what docs/security.md
forbids.
"""
import hashlib
import json
import logging
from urllib.parse import urlparse

from collectors.framework import Collector, CollectorError, Fetcher, extract_iocs, redact

log = logging.getLogger("collector.paste")


class PasteCollector(Collector):
    name = "paste"
    data_type = "PASTE_ITEM"
    description = "paste / leak listings (operator-configured sources)"

    def load_config(self):
        sources = [s.strip() for s in (self.var("SOURCES", "") or "").split(",") if s.strip()]
        return {"sources": sources,
                "max_items": int(self.var("MAX_ITEMS", "25")),
                "excerpt_chars": int(self.var("EXCERPT_CHARS", "1500")),
                "min_interval": float(self.var("MIN_REQUEST_INTERVAL", "10"))}

    def fetch(self):
        if not self.config["sources"]:
            raise CollectorError("COLLECTOR_PASTE_SOURCES is empty - nothing to collect")
        hosts = {urlparse(s).hostname for s in self.config["sources"]}
        fetcher = Fetcher(allowed_hosts={h for h in hosts if h},
                          min_interval=self.config["min_interval"])
        records = []
        for url in self.config["sources"]:
            try:
                body = fetcher.get_text(url)
                records.extend(self._parse(body, url))
            except Exception as e:                  # noqa: BLE001
                self.source_failed(url, e)
        return records

    def _parse(self, body, url):
        host = urlparse(url).hostname or url
        items = self._as_items(body)
        out = []
        for item in items[: self.config["max_items"]]:
            if isinstance(item, dict):
                ident = str(item.get("key") or item.get("id") or item.get("url") or "")
                title = str(item.get("title") or item.get("name") or "")
                content = str(item.get("content") or item.get("text") or json.dumps(item))
            else:
                ident, title, content = "", "", str(item)
            # hashlib, not hash(): str hashes are salted per process, so the same
            # paste would get a new id - and a new event_id - after every restart
            digest = hashlib.sha256(content.encode("utf-8", "replace")).hexdigest()[:16]
            out.append({
                "id": ident or f"{host}:{digest}",
                "title": title,
                # redacted here as well as in the runner: this source is the
                # reason the redaction exists, so it should not rely on a caller
                "content": redact(content)[: self.config["excerpt_chars"]],
                "source": f"paste:{host}",
                "origin_url": url,
            })
        return out

    @staticmethod
    def _as_items(body):
        """Accept a JSON array, a JSON object with a list, or newline text."""
        try:
            data = json.loads(body)
        except json.JSONDecodeError:
            return [line for line in body.splitlines() if line.strip()]
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            for key in ("data", "items", "results", "pastes"):
                if isinstance(data.get(key), list):
                    return data[key]
            return [data]
        return []

    def derive(self, records):
        iocs = []
        for record in records:
            text = f"{record.get('title','')}\n{record.get('content','')}"
            for ioc in extract_iocs(text):
                iocs.append({**ioc, "source": record["source"],
                             "context_url": record.get("origin_url"),
                             "context_title": record.get("title")})
        return [("IOC", iocs)] if iocs else []
