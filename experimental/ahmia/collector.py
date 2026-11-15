"""Ahmia collector - dark-web search index (clearnet, no Tor needed).

Queries ahmia.fi and keeps only what the index itself returns: onion address,
title and description. It deliberately does NOT visit the .onion results; that
is the torbot collector's job, behind its own switch. Ahmia already filters
abuse material from its index, which is why it is the safer entry point.
"""
import logging
import re
from html import unescape
from urllib.parse import parse_qs, unquote, urlparse

from collectors.framework import Collector, CollectorError, Fetcher, extract_iocs

log = logging.getLogger("collector.ahmia")

AHMIA_HOST = "ahmia.fi"
SEARCH_URL = "https://ahmia.fi/search/?q={query}"

# Ahmia returns plain HTML; results are <li class="result"> blocks
_RESULT = re.compile(r'<li class="result[^"]*">(.*?)</li>', re.S | re.I)
_HREF = re.compile(r'<a[^>]+href="([^"]+)"', re.I)
_TITLE = re.compile(r"<h4>(.*?)</h4>", re.S | re.I)
_DESC = re.compile(r"<p>(.*?)</p>", re.S | re.I)
_TAGS = re.compile(r"<[^>]+>")


class AhmiaCollector(Collector):
    name = "ahmia"
    data_type = "ONION_CONTENT"
    description = "dark-web search index (metadata only, no onion visits)"

    def load_config(self):
        queries = [q.strip() for q in (self.var("QUERIES", "") or "").split(",") if q.strip()]
        return {"queries": queries,
                "max_results": int(self.var("MAX_RESULTS", "25")),
                "min_interval": float(self.var("MIN_REQUEST_INTERVAL", "5"))}

    def fetch(self):
        if not self.config["queries"]:
            raise CollectorError("COLLECTOR_AHMIA_QUERIES is empty - nothing to search")
        fetcher = Fetcher(allowed_hosts={AHMIA_HOST}, min_interval=self.config["min_interval"])
        records = []
        for query in self.config["queries"]:
            try:
                html = fetcher.get_text(SEARCH_URL.format(query=query))
                records.extend(self._parse(html, query))
            except Exception as e:                  # noqa: BLE001
                self.source_failed(f"query {query!r}", e)
        return records

    def _parse(self, html, query):
        out = []
        for block in _RESULT.findall(html)[: self.config["max_results"]]:
            link = _HREF.search(block)
            onion = self._onion_from(link.group(1) if link else "")
            if not onion:
                continue
            out.append({
                "id": onion,
                "url": onion,
                "title": self._clean(_TITLE.search(block)),
                "description": self._clean(_DESC.search(block)),
                "query": query,
                "source": "ahmia",
            })
        return out

    @staticmethod
    def _onion_from(href):
        """Ahmia links go through /search/redirect?redirect_url=<onion>."""
        if not href:
            return ""
        # an attribute value is HTML: `&` arrives as `&amp;`, and parse_qs would
        # then look for a key named `amp;redirect_url` and find nothing
        href = unescape(href)
        if ".onion" in href and href.startswith("http"):
            return href
        params = parse_qs(urlparse(href).query)
        target = (params.get("redirect_url") or params.get("search_term") or [""])[0]
        target = unquote(target)
        return target if ".onion" in target else ""

    @staticmethod
    def _clean(match):
        if not match:
            return ""
        return unescape(_TAGS.sub(" ", match.group(1))).strip()

    def derive(self, records):
        iocs = []
        for record in records:
            text = f"{record.get('url','')}\n{record.get('title','')}\n{record.get('description','')}"
            for ioc in extract_iocs(text):
                iocs.append({**ioc, "source": "ahmia",
                             "context_url": record.get("url"),
                             "context_title": record.get("title")})
        return [("IOC", iocs)] if iocs else []
