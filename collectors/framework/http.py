"""HTTP fetching for collectors: allowlisted, rate limited, size capped.

Every outbound request in the platform goes through here, so the guards in
safety.py cannot be bypassed by a collector that calls requests directly.
"""
import logging
from urllib.parse import urljoin, urlparse

import requests

from .safety import RateLimiter, check_url

log = logging.getLogger("collector.http")

DEFAULT_TIMEOUT = 30
MAX_BYTES = 2 * 1024 * 1024      # a feed or search page; anything larger is suspect
MAX_REDIRECTS = 5
USER_AGENT = "osint-threat-platform-lab/1.0 (+local research lab; contact: operator)"


class Fetcher:
    def __init__(self, *, allowed_hosts=None, min_interval=2.0, tor_proxy=None,
                 allow_onion=False, timeout=DEFAULT_TIMEOUT):
        self.allowed_hosts = allowed_hosts
        self.allow_onion = allow_onion
        self.timeout = timeout
        self.limiter = RateLimiter(min_interval)
        self.session = requests.Session()
        self.session.headers["User-Agent"] = USER_AGENT
        if tor_proxy:
            # socks5h: hostnames are resolved by Tor, which is what makes
            # .onion reachable and keeps DNS off the local resolver
            self.session.proxies = {"http": tor_proxy, "https": tor_proxy}

    def get(self, url, **kwargs):
        # redirects are followed here, not by requests, so that every hop goes
        # through check_url: an allowed host answering 302 with an internal
        # address would otherwise take the request straight past the allowlist
        for _ in range(MAX_REDIRECTS + 1):
            check_url(url, self.allowed_hosts, self.allow_onion)
            self.limiter.wait()
            resp = self.session.get(url, timeout=self.timeout, stream=True,
                                    allow_redirects=False, **kwargs)
            if not resp.is_redirect:
                break
            resp.close()
            url = urljoin(url, resp.headers["location"])
        else:
            raise requests.TooManyRedirects(f"more than {MAX_REDIRECTS} redirects")
        resp.raise_for_status()

        chunks, total = [], 0
        for chunk in resp.iter_content(8192):
            total += len(chunk)
            if total > MAX_BYTES:
                # host only: a URL can carry a credential (the Telegram token)
                log.warning("response from %s exceeded %d bytes - truncated",
                            urlparse(url).hostname, MAX_BYTES)
                break
            chunks.append(chunk)
        resp.close()
        return b"".join(chunks)

    def get_text(self, url, **kwargs):
        return self.get(url, **kwargs).decode("utf-8", "replace")

    def get_json(self, url, **kwargs):
        import json
        return json.loads(self.get_text(url, **kwargs))
