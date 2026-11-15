"""TorBot collector - passive retrieval of .onion pages through a Tor proxy.

Deliberately narrow, because this is the riskiest source in the platform:

- it fetches only the seed URLs an operator listed, and optionally the links
  found on them one level deep (COLLECTOR_TORBOT_DEPTH, default 1 = no crawl);
- it never follows a link off the seed's own onion host;
- it needs a Tor SOCKS proxy, which ships as a compose profile that is off by
  default, so the collector cannot reach anything unless Tor is deliberately
  started;
- page text is redacted by the runner before storage, and only the extracted
  indicators plus a short excerpt are kept.

docs/security.md forbids real Tor collection in Phase 1. Enabling this is a
Phase 2 decision, and the responsibility for what is retrieved is the
operator's.
"""
import logging
import re
from html import unescape
from urllib.parse import urljoin, urlparse

from collectors.framework import Collector, CollectorError, Fetcher, extract_iocs

log = logging.getLogger("collector.torbot")

_SCRIPT = re.compile(r"(?is)<(script|style)[^>]*>.*?</\1>")
_TAGS = re.compile(r"<[^>]+>")
_WS = re.compile(r"\s+")
_LINKS = re.compile(r'(?i)<a[^>]+href="([^"]+)"')


class TorBotCollector(Collector):
    name = "torbot"
    data_type = "ONION_CONTENT"
    description = "passive .onion retrieval via Tor (needs the tor profile)"

    def load_config(self):
        seeds = [s.strip() for s in (self.var("SEEDS", "") or "").split(",") if s.strip()]
        return {"seeds": seeds,
                "proxy": self.var("PROXY", "socks5h://tor:9050"),
                "depth": max(0, min(1, int(self.var("DEPTH", "1")))),
                "max_pages": int(self.var("MAX_PAGES", "20")),
                "excerpt_chars": int(self.var("EXCERPT_CHARS", "2000")),
                "min_interval": float(self.var("MIN_REQUEST_INTERVAL", "10"))}

    def _fetcher(self):
        return Fetcher(tor_proxy=self.config["proxy"], allow_onion=True,
                       min_interval=self.config["min_interval"], timeout=60)

    def fetch(self):
        if not self.config["seeds"]:
            raise CollectorError("COLLECTOR_TORBOT_SEEDS is empty - nothing to retrieve")
        fetcher = self._fetcher()

        queue = [(url, 0) for url in self.config["seeds"]]
        seen, records = set(), []
        while queue and len(records) < self.config["max_pages"]:
            url, depth = queue.pop(0)
            if url in seen:
                continue
            seen.add(url)
            try:
                html = fetcher.get_text(url)
            except Exception as e:                  # noqa: BLE001
                self.source_failed(url, e)
                continue

            text = self._to_text(html)
            records.append({
                "id": url, "url": url,
                "title": self._title(html),
                "content": text[: self.config["excerpt_chars"]],
                "content_length": len(text),
                "source": f"torbot:{urlparse(url).hostname}",
                "depth": depth,
            })
            if depth < self.config["depth"]:
                queue.extend((link, depth + 1) for link in self._same_host_links(html, url))
        return records

    @staticmethod
    def _to_text(html):
        return _WS.sub(" ", unescape(_TAGS.sub(" ", _SCRIPT.sub(" ", html)))).strip()

    @staticmethod
    def _title(html):
        m = re.search(r"(?is)<title[^>]*>(.*?)</title>", html)
        return unescape(m.group(1)).strip() if m else ""

    @staticmethod
    def _same_host_links(html, base):
        """Only links staying on the seed's own onion host - never off-site."""
        host = urlparse(base).hostname
        out = []
        for href in _LINKS.findall(html):
            target = urljoin(base, href)
            if urlparse(target).hostname == host:
                out.append(target)
        return out[:20]

    def derive(self, records):
        iocs = []
        for record in records:
            text = f"{record.get('url','')}\n{record.get('title','')}\n{record.get('content','')}"
            for ioc in extract_iocs(text):
                iocs.append({**ioc, "source": record["source"],
                             "context_url": record.get("url"),
                             "context_title": record.get("title")})
        return [("IOC", iocs)] if iocs else []
