"""The five real collectors on fixtures: parsing, derived IOCs and run records."""
import os
import subprocess
import sys
import textwrap
import unittest
from unittest import mock

import requests

from experimental.ahmia.collector import AhmiaCollector
from collectors.framework import CollectorError, Fetcher
from collectors.framework.runner import run_one
from experimental.paste.collector import PasteCollector
from collectors.rss.collector import RssCollector
from collectors.telegram.collector import TelegramCollector, text_shape
from experimental.torbot.collector import TorBotCollector
from tests import fixtures


def collect(collector, **network):
    """fetch() and derive() on fixtures; returns (records, derived IOCs by value)."""
    with fixtures.fixture_network(**network):
        records = collector.fetch()
    iocs = [ioc for _, derived in collector.derive(records) for ioc in derived]
    return records, {ioc["value"]: ioc for ioc in iocs}


class Rss(unittest.TestCase):

    def setUp(self):
        self.records, self.iocs = collect(RssCollector(fixtures.collector_env()))

    def test_reads_rss_and_atom(self):
        self.assertEqual(len(self.records), 4)

    def test_a_post_already_delivered_is_not_sent_again(self):
        store = {}

        class Seen:
            def find_one(self, q):
                return store.get("doc")

            def update_one(self, q, update, upsert=False):
                store["doc"] = update["$set"]

        collector = RssCollector(fixtures.collector_env())
        collector._store = Seen()
        collector.env = dict(collector.env, MONGO_URI="mongodb://unused")
        first, _ = collect(collector)
        again, _ = collect(collector)
        self.assertEqual((len(first), len(again)), (4, 0))

    def test_real_data_keeps_the_link_not_the_text(self):
        real = RssCollector(dict(fixtures.collector_env(), DATA_MODE="real"))
        stored = real.prepare_for_storage(self.records)
        self.assertTrue(all("content" not in r and "link" in r for r in stored))
        self.assertTrue(all("content" in r for r in RssCollector(dict(fixtures.collector_env(), DATA_MODE="lab"))
                            .prepare_for_storage(self.records)))

    def test_pubdate_becomes_an_iso_first_seen(self):
        ioc = self.iocs["http://verify-rss-c2.example/gate.php"]
        self.assertEqual(ioc["first_seen"], "2026-09-20T06:00:00+00:00")

    def test_atom_published_becomes_first_seen(self):
        self.assertEqual(self.iocs["ops@verify-atom.test"]["first_seen"],
                         "2026-09-19T10:00:00+00:00")

    def test_undated_item_leaves_first_seen_out(self):
        # NiFi then uses the collection time; an empty string made ES reject the IOC
        self.assertNotIn("first_seen", self.iocs[fixtures.GUIDLESS_SHA])

    def test_raw_item_keeps_its_original_date(self):
        self.assertEqual(self.records[0]["published"], "Sun, 20 Sep 2026 06:00:00 GMT")


class Ahmia(unittest.TestCase):

    def test_result_link_with_an_escaped_ampersand(self):
        records, iocs = collect(AhmiaCollector(fixtures.collector_env()))
        self.assertEqual([r["url"] for r in records], [f"http://{fixtures.ONION_A}/"])
        self.assertIn("vendor@verify-ahmia.example", iocs)

    def test_result_link_with_a_raw_ampersand(self):
        html = fixtures.PAGES[fixtures.AHMIA_URL].replace("&amp;", "&")
        records = AhmiaCollector(fixtures.collector_env())._parse(html, fixtures.AHMIA_QUERY)
        self.assertEqual(len(records), 1)


class TorBot(unittest.TestCase):

    def setUp(self):
        collector = TorBotCollector(fixtures.collector_env())
        with fixtures.fixture_network() as asked:
            self.records = collector.fetch()
        self.asked = asked

    def test_follows_in_host_links_one_level(self):
        self.assertEqual([(r["url"], r["depth"]) for r in self.records],
                         [(fixtures.TORBOT_SEED, 0), (fixtures.TORBOT_SEED + "thread/2", 1)])

    def test_never_leaves_the_seed_host(self):
        self.assertFalse([u for u in self.asked if fixtures.ONION_OFF in u])

    def test_script_content_is_dropped(self):
        self.assertFalse([r for r in self.records if "should-not-be-extracted" in r["content"]])


class Paste(unittest.TestCase):

    def test_credentials_are_redacted_before_storage(self):
        records, iocs = collect(PasteCollector(fixtures.collector_env()))
        content = records[0]["content"]
        self.assertIn("admin:[REDACTED_SECRET]", content)
        self.assertIn("[REDACTED_AWS_KEY]", content)
        self.assertNotIn("Sup3rS3cretPass", content)
        self.assertIn("leak@verify-paste.example", iocs)      # the indicator is kept

    def test_item_without_an_id_gets_the_same_one_in_every_process(self):
        # str hashes are salted per process, so this has to run in fresh interpreters
        code = textwrap.dedent("""
            from experimental.paste.collector import PasteCollector
            from tests import fixtures
            collector = PasteCollector(fixtures.collector_env())
            print(collector._parse(fixtures.PAGES[fixtures.PASTE_SOURCE], fixtures.PASTE_SOURCE)[1]["id"])
        """)
        env = {k: v for k, v in os.environ.items() if k != "PYTHONHASHSEED"}
        ids = {subprocess.run([sys.executable, "-c", code], env=env, capture_output=True,
                              text=True, check=True).stdout.strip() for _ in range(3)}
        self.assertEqual(len(ids), 1, ids)
        self.assertTrue(ids.pop().startswith("paste.lab.example:"))


class Telegram(unittest.TestCase):

    def collector(self):
        return fixtures.telegram_without_state(TelegramCollector(fixtures.collector_env()))

    def test_message_date_becomes_first_seen(self):
        _, iocs = collect(self.collector())
        self.assertEqual(iocs["https://verify-tg.example/login"]["first_seen"],
                         "2026-09-21T06:00:00+00:00")

    def test_token_is_masked_in_errors(self):
        # what requests says when the call fails: the whole URL, token included
        failure = requests.ConnectionError(
            f"Max retries exceeded with url: /bot{fixtures.TELEGRAM_TOKEN}/getUpdates")
        with mock.patch.object(Fetcher, "get_json", side_effect=failure), \
                self.assertRaises(CollectorError) as caught:
            self.collector().fetch()
        self.assertNotIn(fixtures.TELEGRAM_TOKEN, str(caught.exception))
        self.assertIn("[REDACTED_TOKEN]", str(caught.exception))

    def test_message_text_is_not_persisted_by_default(self):
        records, _ = collect(self.collector())
        stored = self.collector().prepare_for_storage(records)
        self.assertNotIn("content", stored[0])
        self.assertEqual(stored[0]["message_url"],
                         "https://t.me/lab_verify_channel/42")

    def test_a_word_made_into_a_link_gives_its_url(self):
        update = {"ok": True, "result": [{"update_id": 7, "message": {
            "message_id": 5, "date": 1789970400,
            "chat": {"id": -1001, "title": "NIX", "type": "supergroup"},
            "text": "\u0627\u0646\u0638\u0631 \u0647\u0646\u0627",
            "entities": [{"type": "text_link", "offset": 0, "length": 4,
                          "url": "https://evil-test-domain.net/x"}]}}]}
        collector = fixtures.telegram_without_state(TelegramCollector(
            fixtures.collector_env(COLLECTOR_TELEGRAM_CHANNELS="-1001")))
        with mock.patch.object(Fetcher, "get_json", return_value=update):
            records = collector.fetch()
        (_, iocs), = collector.derive(records)
        self.assertEqual([i["value"] for i in iocs], ["https://evil-test-domain.net/x"])
        self.assertEqual(records[0]["entity_types"], ["text_link"])

    def test_the_shape_of_a_message_never_holds_its_words(self):
        text = "\u0633\u0631\u064a evil-test-domain .net 2026"
        shape = text_shape(text, ["bold"])
        self.assertEqual((shape["arabic"], shape["digits"], shape["entities"]), (3, 4, ["bold"]))
        for word in ("evil", "domain", "net", "\u0633\u0631\u064a"):
            self.assertNotIn(word, str(shape))

    def test_channel_allowlist_is_required(self):
        env = fixtures.collector_env(COLLECTOR_TELEGRAM_CHANNELS="other_channel")
        collector = fixtures.telegram_without_state(TelegramCollector(env))
        with fixtures.fixture_network():
            self.assertEqual(collector.fetch(), [])


class FakeGateway:
    """Stands in for ingestion.Gateway and accepts everything."""

    def emit(self, items, **kwargs):
        items = list(items)
        return {"accepted": len(items), "rejected": 0, "dead_letters": [],
                "batches": [{"count": len(items)}]}


class RunRecord(unittest.TestCase):

    def run_rss(self, **network):
        collector = RssCollector(fixtures.collector_env())
        with fixtures.fixture_network(**network):
            return run_one(FakeGateway(), collector), collector

    def test_every_source_down_is_failed_not_ok(self):
        run, _ = self.run_rss(down={fixtures.RSS_FEED, fixtures.ATOM_FEED})
        self.assertEqual(run["status"], "failed")
        self.assertEqual(len(run["source_errors"]), 2)

    def test_one_source_down_is_partial(self):
        run, _ = self.run_rss(down={fixtures.ATOM_FEED})
        self.assertEqual(run["status"], "partial")
        self.assertEqual([e["source"] for e in run["source_errors"]], [fixtures.ATOM_FEED])
        self.assertEqual(run["collected"], 3)

    def test_errors_do_not_carry_into_the_next_pass(self):
        collector = RssCollector(fixtures.collector_env())
        with fixtures.fixture_network(down={fixtures.RSS_FEED}):
            run_one(FakeGateway(), collector)
        with fixtures.fixture_network():
            run = run_one(FakeGateway(), collector)
        self.assertEqual(run["status"], "ok")
        self.assertNotIn("source_errors", run)

    def test_healthy_pass_counts_content_and_derived_iocs(self):
        run, _ = self.run_rss()
        self.assertEqual((run["status"], run["collected"], run["derived"]), ("ok", 4, {"IOC": 4}))


if __name__ == "__main__":
    unittest.main()
