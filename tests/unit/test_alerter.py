"""The alerter (alerting/alerter.py): rules, dead-letter reading, writing, passes."""
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import requests
from bson import ObjectId

from alerting.alerter import (Elastic, Store, dead_letter_alert, ioc_alerts, parse_watchlist,
                              run_alert, run_pass)
from alerting.notify import (ARABIC, EmailNotifier, NotifyError, SlackNotifier, TelegramNotifier,
                             format_alert, from_env)
from tests.fakes import FakeCollection, FakeMinio, stored_event

NOW = datetime(2026, 9, 21, 12, 0, tzinfo=timezone.utc)
WATCH = parse_watchlist("LAB-APT-01+LAB-MALWARE-Xeno")


def event(value="c2.example", ioc_type="domain", at=NOW - timedelta(minutes=5), **raw):
    return stored_event(ioc_type, value, at=at, **raw)


def rules(doc, known=None, watchlist=WATCH, min_confidence=90):
    return [a["rule"] for a in ioc_alerts(doc, watchlist=watchlist, min_confidence=min_confidence,
                                          known=known or {}, created_at=NOW.isoformat())]


# ------------------------------------------------------------------ rules

class Watchlist(unittest.TestCase):

    def test_parsing(self):
        self.assertEqual(parse_watchlist("LAB-APT-01+LAB-MALWARE-Xeno, LAB-CRIME-07"),
                         [("LAB-APT-01", "LAB-MALWARE-Xeno"), ("LAB-CRIME-07",)])
        self.assertEqual(parse_watchlist(""), [])

    def test_a_pair_needs_both_names(self):
        self.assertEqual(rules(event(threat_actor="LAB-APT-01", malware="LAB-MALWARE-Xeno")),
                         ["watchlist"])
        self.assertEqual(rules(event(threat_actor="LAB-APT-01", malware="LAB-MALWARE-Grimoire")), [])

    def test_a_single_name_matches_alone(self):
        watch = parse_watchlist("LAB-MALWARE-Xeno")
        self.assertEqual(rules(event(malware="LAB-MALWARE-Xeno"), watchlist=watch), ["watchlist"])

    def test_one_alert_even_if_several_entries_match(self):
        watch = parse_watchlist("LAB-APT-01, LAB-MALWARE-Xeno")
        doc = event(threat_actor="LAB-APT-01", malware="LAB-MALWARE-Xeno")
        self.assertEqual(rules(doc, watchlist=watch), ["watchlist"])


class Critical(unittest.TestCase):

    def test_needs_critical_and_enough_confidence(self):
        cases = [({"severity": "critical", "confidence": 95}, ["critical-ioc"]),
                 ({"severity": "critical", "confidence": "90"}, ["critical-ioc"]),
                 ({"severity": "critical", "confidence": 89}, []),
                 ({"severity": "high", "confidence": 99}, []),
                 ({"severity": "critical"}, [])]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(rules(event(**raw)), expected)


class KnownIndicator(unittest.TestCase):

    def test_match_carries_the_reference_context(self):
        known = {"203.0.113.10": {"value_normalized": "203.0.113.10", "threat_actor": "LAB-APT-01",
                                  "malware": "LAB-MALWARE-Xeno", "source": "lab-feed-alpha"}}
        [alert] = ioc_alerts(event("203.0.113.10", "ipv4"), watchlist=[], min_confidence=90,
                             known=known, created_at=NOW.isoformat())
        self.assertEqual(alert["rule"], "known-indicator")
        self.assertIn("LAB-APT-01 / LAB-MALWARE-Xeno", alert["message"])

    def test_no_match_no_alert(self):
        self.assertEqual(rules(event("203.0.113.11", "ipv4"), known={"203.0.113.10": {}}), [])


class Ids(unittest.TestCase):

    def test_one_alert_per_rule_and_stable_ids(self):
        doc = event("203.0.113.10", "ipv4", threat_actor="LAB-APT-01",
                    malware="LAB-MALWARE-Xeno", severity="critical", confidence=99)
        known = {"203.0.113.10": {"source": "ref"}}
        first = ioc_alerts(doc, watchlist=WATCH, min_confidence=90, known=known, created_at="t1")
        again = ioc_alerts(doc, watchlist=WATCH, min_confidence=90, known=known, created_at="t2")
        self.assertEqual([a["rule"] for a in first], ["watchlist", "critical-ioc", "known-indicator"])
        self.assertEqual(len({a["alert_id"] for a in first}), 3)
        self.assertEqual([a["alert_id"] for a in first], [a["alert_id"] for a in again])


class TelegramIocs(unittest.TestCase):
    CHAT = dict(collector="telegram", source="telegram:-1003929399075")

    def test_every_indicator_from_telegram_raises_one(self):
        doc = event("evil-test-domain.net", context_title="NIX",
                    source_ref="https://t.me/c/3929399075/12", **self.CHAT)
        (alert,) = ioc_alerts(doc, watchlist=WATCH, min_confidence=90, known={}, created_at="t")
        self.assertEqual((alert["rule"], alert["severity"]), ("telegram-ioc", "high"))
        self.assertIn("Telegram (NIX)", alert["message"])
        self.assertIn("https://t.me/c/3929399075/12", alert["message"])

    def test_without_a_title_the_chat_id_names_it(self):
        doc = event("45.95.147.236", "ipv4", **self.CHAT)
        (alert,) = ioc_alerts(doc, watchlist=WATCH, min_confidence=90, known={}, created_at="t")
        self.assertIn("Telegram (-1003929399075)", alert["message"])

    def test_other_collectors_raise_nothing(self):
        self.assertEqual(rules(event("evil-test-domain.net", collector="rss", source="rss:x.example")), [])

    def test_it_comes_on_top_of_the_other_rules(self):
        doc = event(threat_actor="LAB-APT-01", malware="LAB-MALWARE-Xeno", **self.CHAT)
        self.assertEqual(rules(doc), ["watchlist", "telegram-ioc"])


class CollectorRuns(unittest.TestCase):

    def run_doc(self, status, **extra):
        return {"_id": ObjectId.from_datetime(NOW), "collector": "rss", "status": status, **extra}

    def test_failed_and_partial(self):
        failed = run_alert(self.run_doc("failed", error="2 source(s) failed", source_errors=[
            {"source": "https://feeds.lab.example/a.xml", "error": "ConnectionError: down"}]), "t")
        self.assertEqual((failed["rule"], failed["severity"]), ("collector-failure", "medium"))
        self.assertIn("feeds.lab.example/a.xml", failed["message"])
        self.assertEqual(run_alert(self.run_doc("partial"), "t")["severity"], "low")

    def test_healthy_runs_raise_nothing(self):
        self.assertIsNone(run_alert(self.run_doc("ok"), "t"))
        self.assertIsNone(run_alert(self.run_doc(None), "t"))     # runs from before statuses


class DeadLetters(unittest.TestCase):
    ENVELOPE = {"event_id": "e-1", "data_type": "IOC", "source": "lab-rss-mock", "collector": "mock",
                "raw_data": {"ioc_type": "ipv4", "value": "8.8.8.8"}}
    REJECTED_DOC = {"observable_id": "e-2", "type": "sha256", "value": "ab" * 32, "source": "s"}

    def test_refused_by_nifi(self):
        alert = dead_letter_alert("dead-letter/nifi/2026/09/21/e-1.json", self.ENVELOPE, "t")
        self.assertEqual((alert["severity"], alert["matched_ioc"]), ("medium", "8.8.8.8"))

    def test_rejected_by_elasticsearch_is_high(self):
        alert = dead_letter_alert("dead-letter/nifi/2026/09/21/e-2.json", self.REJECTED_DOC, "t")
        self.assertEqual((alert["severity"], alert["event_id"]), ("high", "e-2"))

    def test_a_reread_on_another_day_is_the_same_alert(self):
        a = dead_letter_alert("dead-letter/nifi/2026/09/20/e-1.json", self.ENVELOPE, "t")
        b = dead_letter_alert("dead-letter/nifi/2026/09/21/e-1.json", self.ENVELOPE, "t")
        self.assertEqual(a["alert_id"], b["alert_id"])

    def test_gateway_rejects(self):
        body = {"stage": "gateway", "items": [
            {"reason": "IOC without a value", "collector": "mock", "source": "lab-rss-mock"}] * 2}
        alert = dead_letter_alert("dead-letter/mock/2026/09/21/mock-1.json", body, "t")
        self.assertIn("2 malformed record(s)", alert["message"])


# ------------------------------------------------------------ Elasticsearch

class ElasticAnswers(unittest.TestCase):

    def answer(self, status, payload):
        resp = mock.Mock(status_code=status)
        resp.json.return_value = payload
        es = Elastic("http://es.test:9200", "ti_alerter", "pw")
        patch = mock.patch.object(es.session, "request", return_value=resp)
        patch.start()
        self.addCleanup(patch.stop)
        return es

    def test_create_keeps_existing_alerts(self):
        alerts = [{"alert_id": i, "rule": "watchlist"} for i in ("a", "b", "c")]
        es = self.answer(200, {"items": [
            {"create": {"status": 201}}, {"create": {"status": 409}},
            {"create": {"status": 400, "error": {"reason": "strict mapping"}}}]})
        created, duplicates, rejected = es.create(alerts)
        self.assertEqual(([a["alert_id"] for a in created], duplicates), (["a"], 1))
        self.assertEqual(rejected[0]["error"], "strict mapping")

    def test_no_reference_set_means_nothing_known(self):
        self.assertEqual(self.answer(404, {}).known_indicators({"x"}), {})


# ------------------------------------------------------------------ passes

class FakeElastic:
    def __init__(self, known=None):
        self.known, self.alerts = known or {}, {}

    def known_indicators(self, values):
        return {v: self.known[v] for v in values if v in self.known}

    def create(self, alerts):
        new = [a for a in alerts if a["alert_id"] not in self.alerts]
        self.alerts.update((a["alert_id"], a) for a in new)
        return new, len(alerts) - len(new), []


def store(events=(), runs=()):
    return Store({"ingest_events": FakeCollection(events), "collector_runs": FakeCollection(runs),
                  "alerter_state": FakeCollection()})


def run(s, es, minio=None, now=NOW):
    return run_pass(s, es, minio or FakeMinio(), watchlist=WATCH, min_confidence=90,
                    backfill_hours=1, now=now)


class Passes(unittest.TestCase):

    def test_first_pass_only_looks_back_the_backfill_window(self):
        old = event("198.51.100.1", "ipv4", at=NOW - timedelta(hours=3), severity="critical",
                    confidence=99)
        new = event("198.51.100.2", "ipv4", at=NOW - timedelta(minutes=5), severity="critical",
                    confidence=99)
        summary = run(store([old, new]), FakeElastic())
        self.assertEqual(summary["created"], {"critical-ioc": 1})

    def test_a_second_pass_raises_nothing_again(self):
        s, es = store([event(severity="critical", confidence=99)]), FakeElastic()
        run(s, es)
        self.assertEqual(run(s, es, now=NOW + timedelta(minutes=1))["created"], {})
        self.assertEqual(len(es.alerts), 1)

    def test_a_nifi_reread_of_dead_letters_is_not_raised_again(self):
        envelope = DeadLetters.ENVELOPE
        minio = FakeMinio({"dead-letter/nifi/2026/09/21/e-1.json": (NOW - timedelta(minutes=5), envelope)})
        s, es = store(), FakeElastic()
        self.assertEqual(run(s, es, minio)["created"], {"dead-letter": 1})
        # the redeploy re-reads raw/ the next day and writes the same event again
        minio.objects["dead-letter/nifi/2026/09/22/e-1.json"] = (NOW + timedelta(days=1), envelope)
        later = run(s, es, minio, now=NOW + timedelta(days=1, minutes=1))
        self.assertEqual((later["created"], later["duplicates"]), ({}, 1))

    def test_one_source_down_does_not_hold_back_the_others(self):
        s, es = store([event(severity="critical", confidence=99)]), FakeElastic()
        summary = run(s, es, FakeMinio(down=True))
        self.assertEqual(summary["created"], {"critical-ioc": 1})
        self.assertIn("dead_letters", summary["errors"])
        self.assertNotIn("dead_letter_since", s.state.find_one({"_id": "alerter"}))

    def test_failed_collector_runs_are_raised(self):
        runs = [{"_id": ObjectId.from_datetime(NOW - timedelta(minutes=2)), "collector": "rss",
                 "status": "failed", "error": "2 source(s) failed"}]
        self.assertEqual(run(store(runs=runs), FakeElastic())["created"], {"collector-failure": 1})



# ------------------------------------------------------------------ delivery

class FakeHttp:
    """Answers like the Bot API / a Slack webhook; `fail` makes every call fail."""

    def __init__(self, fail=None):
        self.sent, self.urls, self.fail = [], [], fail

    def post(self, url, json=None, timeout=None):
        if self.fail == "down":
            raise requests.ConnectionError(f"cannot reach {url}")
        self.sent.append(json)
        self.urls.append(url)
        ok = self.fail is None
        return mock.Mock(status_code=200 if ok else 403, content=b"{}",
                         text="ok" if ok else "invalid_token",
                         json=lambda: {"ok": ok, "description": "" if ok else "Unauthorized"})


class FakeSMTP:
    """Records what an smtplib.SMTP would have done; `fail` raises on connect."""
    fail, sessions = None, []

    def __init__(self, host, port, timeout=None, context=None):
        if FakeSMTP.fail:
            raise OSError(f"egress proxy refused {host}:{port}: HTTP/1.1 403 Forbidden")
        self.calls = [("connect", host, port)]
        FakeSMTP.sessions.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.calls.append(("quit",))

    def starttls(self, context=None):
        self.calls.append(("starttls",))

    def login(self, user, password):
        self.calls.append(("login", user))

    def send_message(self, msg):
        self.calls.append(("send", msg["Subject"], msg["To"], msg.get_content()))


class FakeSMTPS(FakeSMTP):
    pass


def alert(severity, n=0):
    return {"alert_id": f"a-{severity}-{n}", "rule": "critical-ioc", "severity": severity,
            "message": f"indicator {n}", "source": "lab-rss-mock"}


ALL = [alert("low"), alert("medium"), alert("high"), alert("critical")]


class Telegram(unittest.TestCase):
    TOKEN = "123456:SECRET-token"

    def notifier(self, fail=None, **kw):
        http = FakeHttp(fail)
        return TelegramNotifier(self.TOKEN, "-100200", session=http, **kw), http

    def test_one_message_per_alert_at_or_above_the_threshold(self):
        n, http = self.notifier(min_severity="high")
        self.assertEqual(n.send(ALL), 2)
        self.assertEqual([m["text"].split("]")[0] for m in http.sent], ["[HIGH", "[CRITICAL"])
        self.assertEqual({m["chat_id"] for m in http.sent}, {"-100200"})

    def test_a_burst_is_capped_with_a_summary_line(self):
        n, http = self.notifier(max_per_pass=3)
        n.send([alert("critical", i) for i in range(8)])
        self.assertEqual(len(http.sent), 4)
        self.assertIn("+5 more alert(s)", http.sent[-1]["text"])

    def test_the_token_never_appears_in_an_error(self):
        for fail in ("down", "refused"):
            n, _ = self.notifier(fail)
            with self.assertRaises(NotifyError) as ctx:
                n.send([alert("critical")])
            self.assertNotIn(self.TOKEN, str(ctx.exception))


class Arabic(unittest.TestCase):
    IOC = {"alert_id": "a-1", "rule": "telegram-ioc", "severity": "high", "matched_ioc": "evil.net",
           "ioc_type": "domain", "source": "telegram:-1003929399075", "message": "indicator posted"}

    def test_an_ioc_alert_reads_in_arabic_and_keeps_the_value(self):
        text = format_alert(self.IOC, "ar")
        self.assertTrue(text.startswith("[%s] %s" % (ARABIC["severity"]["high"], ARABIC["rule"]["telegram-ioc"])))
        self.assertIn("%s: evil.net" % ARABIC["label"]["value"], text)
        self.assertIn("%s: %s" % (ARABIC["label"]["type"], ARABIC["type"]["domain"]), text)
        self.assertNotIn("indicator posted", text)

    def test_a_failure_keeps_its_reason(self):
        failure = {"alert_id": "a-2", "rule": "collector-failure", "severity": "medium",
                   "matched_ioc": None, "source": "rss", "message": "collector rss failed: timeout"}
        self.assertIn("collector rss failed: timeout", format_alert(failure, "ar"))

    def test_every_rule_and_severity_has_arabic_words(self):
        for rule in ("watchlist", "critical-ioc", "known-indicator", "telegram-ioc",
                     "collector-failure", "dead-letter"):
            self.assertIn(rule, ARABIC["rule"])
        self.assertEqual(set(ARABIC["severity"]), {"low", "medium", "high", "critical"})

    def test_language_comes_from_the_environment(self):
        (n,) = from_env({"ALERT_TELEGRAM_ENABLED": "true", "TELEGRAM_BOT_TOKEN": "1:x",
                         "ALERT_TELEGRAM_CHAT_ID": "-1", "ALERT_LANGUAGE": "ar"})
        http = FakeHttp()
        n.session = http
        n.send([dict(self.IOC)])
        self.assertIn(ARABIC["rule"]["telegram-ioc"], http.sent[0]["text"])
        with self.assertRaises(ValueError):
            from_env({"ALERT_TELEGRAM_ENABLED": "true", "TELEGRAM_BOT_TOKEN": "1:x",
                      "ALERT_TELEGRAM_CHAT_ID": "-1", "ALERT_LANGUAGE": "fr"})


class Slack(unittest.TestCase):
    URL = "https://hooks.slack.com/services/T000/B000/SECRETpart"

    def test_one_message_per_pass(self):
        http = FakeHttp()
        self.assertEqual(SlackNotifier(self.URL, session=http, min_severity="medium").send(ALL), 3)
        self.assertEqual((len(http.sent), http.urls), (1, [self.URL]))
        self.assertIn("[CRITICAL]", http.sent[0]["text"])
        self.assertNotIn("[LOW]", http.sent[0]["text"])

    def test_nothing_qualifying_sends_nothing(self):
        http = FakeHttp()
        self.assertEqual(SlackNotifier(self.URL, session=http).send([alert("low")]), 0)
        self.assertEqual(http.sent, [])

    def test_the_webhook_url_never_appears_in_an_error(self):
        with self.assertRaises(NotifyError) as ctx:
            SlackNotifier(self.URL, session=FakeHttp("down")).send([alert("critical")])
        self.assertNotIn("SECRETpart", str(ctx.exception))


class Email(unittest.TestCase):

    def setUp(self):
        FakeSMTP.fail, FakeSMTP.sessions = None, []

    def notifier(self, port=587):
        return EmailNotifier("smtp.lab.example", port, "ti-lab@lab.example",
                             ["soc@lab.example", "lead@lab.example"], user="ti-lab@lab.example",
                             password="SMTP-SECRET", smtp_classes=(FakeSMTP, FakeSMTPS))

    def test_a_digest_over_starttls(self):
        self.assertEqual(self.notifier().send(ALL), 2)
        (session,) = FakeSMTP.sessions
        self.assertEqual([c[0] for c in session.calls],
                         ["connect", "starttls", "login", "send", "quit"])
        _, subject, to, body = session.calls[3]
        self.assertEqual(subject, "[TI Lab] 2 new alert(s), highest CRITICAL")
        self.assertEqual(to, "soc@lab.example, lead@lab.example")
        self.assertIn("[HIGH]", body)

    def test_port_465_is_implicit_tls(self):
        self.notifier(port=465).send([alert("critical")])
        (session,) = FakeSMTP.sessions
        self.assertIsInstance(session, FakeSMTPS)
        self.assertNotIn(("starttls",), session.calls)

    def test_the_password_never_appears_in_an_error(self):
        FakeSMTP.fail = True
        with self.assertRaises(NotifyError) as ctx:
            self.notifier().send([alert("critical")])
        self.assertIn("refused", str(ctx.exception))
        self.assertNotIn("SMTP-SECRET", str(ctx.exception))


class Channels(unittest.TestCase):
    TOKEN = Telegram.TOKEN

    def test_off_unless_enabled_and_complete(self):
        self.assertEqual(from_env({"TELEGRAM_BOT_TOKEN": self.TOKEN,
                                   "SLACK_WEBHOOK_URL": Slack.URL, "SMTP_HOST": "smtp"}), [])
        for incomplete in ({"ALERT_TELEGRAM_ENABLED": "true", "TELEGRAM_BOT_TOKEN": self.TOKEN},
                           {"ALERT_SLACK_ENABLED": "true", "SLACK_WEBHOOK_URL": "http://plain"},
                           {"ALERT_EMAIL_ENABLED": "true", "SMTP_HOST": "smtp"}):
            with self.assertRaises(ValueError):
                from_env(incomplete)
        channels = from_env({"ALERT_TELEGRAM_ENABLED": "true", "TELEGRAM_BOT_TOKEN": self.TOKEN,
                             "ALERT_TELEGRAM_CHAT_ID": "-100200",
                             "ALERT_SLACK_ENABLED": "true", "SLACK_WEBHOOK_URL": Slack.URL,
                             "ALERT_EMAIL_ENABLED": "true", "SMTP_HOST": "smtp.lab.example",
                             "ALERT_EMAIL_FROM": "a@lab.example", "ALERT_EMAIL_TO": "b@lab.example"})
        self.assertEqual([n.channel for n in channels], ["telegram", "slack", "email"])

    def test_a_pass_delivers_each_new_alert_once(self):
        s, es = store([event(severity="critical", confidence=99)]), FakeElastic()
        tg, sl = FakeHttp(), FakeHttp()
        opts = dict(watchlist=WATCH, min_confidence=90, notifiers=[
            TelegramNotifier(self.TOKEN, "-1", session=tg), SlackNotifier(Slack.URL, session=sl)])
        first = run_pass(s, es, FakeMinio(), now=NOW, **opts)
        self.assertEqual(first["notified"], {"telegram": 1, "slack": 1})
        run_pass(s, es, FakeMinio(), now=NOW + timedelta(minutes=1), **opts)
        self.assertEqual((len(tg.sent), len(sl.sent)), (1, 1))

    def test_one_channel_down_neither_loses_the_alert_nor_stops_the_others(self):
        s, es = store([event(severity="critical", confidence=99)]), FakeElastic()
        sl = FakeHttp()
        summary = run_pass(s, es, FakeMinio(), now=NOW, watchlist=WATCH, min_confidence=90,
                           notifiers=[TelegramNotifier(self.TOKEN, "-1", session=FakeHttp("down")),
                                      SlackNotifier(Slack.URL, session=sl)])
        self.assertEqual((summary["created"], len(es.alerts)), ({"critical-ioc": 1}, 1))
        self.assertIn("telegram", summary["errors"])
        self.assertEqual((summary["notified"], len(sl.sent)), ({"slack": 1}, 1))

if __name__ == "__main__":
    unittest.main()
