"""What each real source would return, with lab values only.

Every indicator is an RFC 2606 (.example / .test) or RFC 5737 value, apart from
the .onion addresses, which exist so the NiFi lab-safety gate has something
real-looking to refuse. None of them is ever contacted: fixture_network()
replaces the fetcher's network call, while check_url still runs on every URL.
"""
import contextlib
import hashlib
import json
from unittest import mock

import requests

from collectors.framework import Fetcher, check_url

ONION_A = "labverify" + "a" * 47 + ".onion"       # an Ahmia search result
ONION_B = "labverify" + "b" * 47 + ".onion"       # the TorBot seed
ONION_OFF = "labverify" + "z" * 47 + ".onion"     # linked from the seed; must not be followed
GUIDLESS_SHA = hashlib.sha256(b"lab-verify-rss-guidless").hexdigest()
PASTE_MD5 = hashlib.md5(b"lab-verify-paste-md5").hexdigest()
TELEGRAM_TOKEN = "000000:LAB-VERIFY-NOT-REAL"

RSS_FEED = "https://feeds.lab.example/threats.xml"
ATOM_FEED = "https://atom.lab.example/feed.atom"
AHMIA_QUERY = "lab-verify"
AHMIA_URL = f"https://ahmia.fi/search/?q={AHMIA_QUERY}"
TORBOT_SEED = f"http://{ONION_B}/"
PASTE_SOURCE = "https://paste.lab.example/api/recent"

PAGES = {
    RSS_FEED: f"""<?xml version="1.0"?>
<rss version="2.0"><channel><title>LAB verify feed</title>
<item><guid>lab-verify-rss-001</guid><title>LAB verify: new C2 panel</title>
<link>https://feeds.lab.example/posts/1</link>
<description>Panel at hxxp://verify-rss-c2[.]example/gate.php beaconing to 203.0.113.201</description>
<pubDate>Sun, 20 Sep 2026 06:00:00 GMT</pubDate></item>
<item><title>LAB verify: guid-less post A</title>
<description>Dropper hash {GUIDLESS_SHA} seen again</description></item>
<item><title>LAB verify: guid-less post B</title>
<description>No indicators in this one</description></item>
</channel></rss>""",

    ATOM_FEED: """<?xml version="1.0"?>
<feed xmlns="http://www.w3.org/2005/Atom"><title>LAB verify atom</title>
<entry><id>urn:lab:verify:atom:1</id><title>LAB verify atom entry</title>
<link href="https://atom.lab.example/e/1"/><published>2026-09-19T10:00:00Z</published>
<summary>Phishing kit mails from ops@verify-atom.test</summary></entry></feed>""",

    # the result link is HTML, so its `&` arrives escaped as `&amp;`
    AHMIA_URL: f"""<html><body><ol>
<li class="result"><h4><a href="/search/redirect?search_term={AHMIA_QUERY}&amp;redirect_url=http://{ONION_A}/">LAB verify market</a></h4>
<p>Contact vendor@verify-ahmia.example for access</p>
<p class="urlinfo"><cite>http://{ONION_A}/</cite></p></li></ol></body></html>""",

    TORBOT_SEED: f"""<html><head><title>LAB verify onion forum</title>
<script>var tracking = "http://should-not-be-extracted.example/";</script></head>
<body>Selling access to 198.51.100.77. <a href="/thread/2">thread</a>
<a href="http://{ONION_OFF}/">off-site link, must not be followed</a></body></html>""",

    TORBOT_SEED + "thread/2": """<html><head><title>LAB verify thread 2</title></head>
<body>Mirror at hxxps://verify-tor-mirror[.]test/login</body></html>""",

    PASTE_SOURCE: json.dumps([
        {"key": "lab-verify-p1", "title": "LAB verify dump",
         "content": "admin:Sup3rS3cretPass\nAKIAIOSFODNN7EXAMPLE\n"
                    "contact: leak@verify-paste.example\nserver 192.0.2.44"},
        {"title": "LAB verify paste without an id",
         "content": f"md5 {PASTE_MD5} from the lab"},
    ]),
}

TELEGRAM_UPDATES = {"ok": True, "result": [{
    "update_id": 900001,
    "channel_post": {
        "message_id": 42, "date": 1789970400,            # 2026-09-21T06:00:00Z
        "chat": {"id": -100123, "username": "lab_verify_channel",
                 "title": "LAB verify channel", "type": "channel"},
        "text": "New phishing page hxxps://verify-tg[.]example/login, C2 198.51.100.203"}}]}


def collector_env(**overrides):
    """Settings that enable the five sources against the fixtures, unthrottled."""
    env = {
        "COLLECTOR_RSS_FEEDS": f"{RSS_FEED},{ATOM_FEED}",
        "COLLECTOR_AHMIA_QUERIES": AHMIA_QUERY,
        "COLLECTOR_TORBOT_SEEDS": TORBOT_SEED,
        "COLLECTOR_PASTE_SOURCES": PASTE_SOURCE,
        "TELEGRAM_BOT_TOKEN": TELEGRAM_TOKEN,
        "COLLECTOR_TELEGRAM_CHANNELS": "lab_verify_channel",
    }
    for name in ("RSS", "AHMIA", "TORBOT", "PASTE", "TELEGRAM"):
        env[f"COLLECTOR_{name}_ENABLED"] = "true"
        env[f"COLLECTOR_{name}_MIN_REQUEST_INTERVAL"] = "0"
    env.update(overrides)
    return env


@contextlib.contextmanager
def fixture_network(down=()):
    """Serve PAGES and TELEGRAM_UPDATES instead of the network.

    URLs in `down` fail the way an unreachable host does. Yields the list of
    URLs the collectors asked for, with the Telegram token masked.
    """
    asked = []

    def get(self, url, **kwargs):
        check_url(url, self.allowed_hosts, self.allow_onion)
        asked.append(url)
        if url in down:
            raise requests.ConnectionError(f"{url} is unreachable (fixture)")
        return PAGES[url].encode()

    def get_json(self, url, **kwargs):
        check_url(url, self.allowed_hosts, self.allow_onion)
        asked.append(url.replace(TELEGRAM_TOKEN, "<token>"))
        return json.loads(json.dumps(TELEGRAM_UPDATES))       # a fresh copy per call

    with mock.patch.object(Fetcher, "get", get), mock.patch.object(Fetcher, "get_json", get_json):
        yield asked


def telegram_without_state(collector):
    """Keep the fixture's update_id out of MongoDB collector_state."""
    collector._load_offset = lambda: 0
    collector._save_offset = lambda offset: None
    return collector
