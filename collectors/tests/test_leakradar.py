"""LeakRadar collector tests. No network, no OpenCTI, no points spent.

The tests that matter most are the ones asserting a NEGATIVE: that no code
path reaches `unlock()` without a human having approved that specific record,
and that no password reaches a log line.

    python tests/test_leakradar.py
"""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from leakradar.approval_watcher import (  # noqa: E402
    APPROVED_LABEL,
    DONE_LABEL,
    DRY_RUN_LABEL,
    FAILED_LABEL,
    ApprovalWatcher,
    SpendLedger,
)
from leakradar.client import (  # noqa: E402
    LeakRadarClient,
    LeakRadarError,
    PointsRefused,
    _as_list,
)
from leakradar.assets import (  # noqa: E402
    AssetsError,
    LeakRadarAssets,
    load_assets,
)
from leakradar.collector import LeakRadarCollector, SeenRuns  # noqa: E402
from leakradar.redact_log import safe_for_log  # noqa: E402
from leakradar.stealer_log import (  # noqa: E402
    credentials_matching,
    password_strength,
    summarize_block,
)

LEAK = {
    "id": "lr-1",
    "url": "https://vpn.corp.example.com/login",
    "username": "jdoe@corp.example.com",
    "username_masked": "j***@corp.example.com",
    "password": "Summer2026!",
    "password_strength": 0,
    "unlocked": False,
    "is_email": True,
    "added_at": "2026-01-15T09:22:00Z",
    "status": "new",
    "category": "employees",
}


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


def fake_opener(routes):
    """Map 'METHOD /path' -> payload (or an Exception to raise).

    `opener.calls` keeps 'METHOD /path' for route assertions, and `opener.urls`
    keeps the FULL url including the query string -- needed because some
    endpoints carry everything that matters as query parameters
    (GET /search/raw/part takes container_id, entry_path and seq that way), and a
    fake that dropped them could not tell a correct call from a wrong one.
    """
    calls = []
    urls = []

    def opener(request, timeout=None):  # noqa: ANN001
        path = request.full_url.split("://", 1)[-1].split("/", 1)[-1]
        key = f"{request.method} /{path.split('?')[0]}"
        calls.append(key)
        urls.append(request.full_url)
        result = routes.get(key)
        if isinstance(result, Exception):
            raise result
        if result is None:
            raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, None)
        return FakeResponse(json.dumps(result).encode())

    opener.calls = calls
    opener.urls = urls
    return opener


class TestPointsAreNotSpentByAccident(unittest.TestCase):
    """The money tests."""

    def setUp(self):
        self.opener = fake_opener({"POST /notification_runs/run-1/leaks/unlock": {"items": [{"id": "lr-1", "password": "x", "unlocked": True}]}})
        self.client = LeakRadarClient("tok", dry_run=False, opener=self.opener)

    def test_unlock_refuses_without_approval(self):
        with self.assertRaises(PointsRefused):
            self.client.unlock_run("run-1")
        self.assertEqual(self.opener.calls, [], "a request was sent despite no approval")
        self.assertEqual(self.client.points_spent, 0)

    def test_approved_must_be_keyword_only(self):
        """unlock(id, True) must not compile into an approval."""
        with self.assertRaises(TypeError):
            self.client.unlock_run("run-1", True)  # noqa: FBT003

    def test_dry_run_spends_nothing(self):
        client = LeakRadarClient("tok", dry_run=True, opener=self.opener)
        result = client.unlock_run("run-1", approved=True, search="a@b.test")
        self.assertTrue(result["dry_run"])
        self.assertEqual(self.opener.calls, [])
        self.assertEqual(client.points_spent, 0)

    def test_approved_unlock_spends_exactly_one(self):
        self.client.unlock_run("run-1", approved=True, search="a@b.test")
        self.assertEqual(self.client.points_spent, 1)
        self.assertEqual(self.opener.calls, ["POST /notification_runs/run-1/leaks/unlock"])

    def test_free_calls_never_touch_the_unlock_route(self):
        opener = fake_opener({
            "GET /notification_runs": [{"id": "run-1"}],
            "GET /notification_runs/run-1/items": [LEAK],
            "GET /notifications": [],
        })
        client = LeakRadarClient("tok", dry_run=False, opener=opener)
        client.notification_runs()
        client.run_items("run-1")
        client.notifications()
        self.assertTrue(all("unlock" not in c or c.startswith("GET /profile") for c in opener.calls))
        self.assertEqual(client.points_spent, 0)

    def test_a_4xx_on_unlock_is_not_retried(self):
        """Retrying a billable call could be charged per attempt."""
        err = urllib.error.HTTPError("u", 400, "Bad Request", {}, None)
        opener = fake_opener({"POST /notification_runs/run-1/leaks/unlock": err})
        client = LeakRadarClient("tok", dry_run=False, max_retries=3, opener=opener)
        with self.assertRaises(LeakRadarError):
            client.unlock_run("run-1", approved=True, search="a@b.test")
        self.assertEqual(len(opener.calls), 1, "a billable call was retried")


class TestEndpointsMatchTheSpec(unittest.TestCase):
    """Pins the paths to the published OpenAPI spec.

    These exist because an earlier version of the client called
    `POST /leaks/{id}/unlock` and `GET /profile/unlocked` -- neither of which
    exists at LeakRadar. Both were invented, both looked plausible, and the
    whole suite passed because the fake server answered whatever it was asked.
    A test that asserts the URL is the only thing that catches that.
    """

    def test_unlock_is_scoped_to_a_run_not_a_record_id(self):
        opener = fake_opener({"POST /notification_runs/run-9/leaks/unlock": {"items": []}})
        client = LeakRadarClient("tok", dry_run=False, opener=opener)
        client.unlock_run("run-9", approved=True, max_items=1, search="a@b.test")
        self.assertEqual(opener.calls, ["POST /notification_runs/run-9/leaks/unlock"])

    def test_unlock_always_sends_a_max_cap(self):
        """Without `max` one call unlocks every match in the run and bills each."""
        sent = {}
        def opener(request, timeout=None):  # noqa: ANN001
            sent["url"] = request.full_url
            return FakeResponse(b'{"items": []}')
        client = LeakRadarClient("tok", dry_run=False, opener=opener)
        client.unlock_run("run-1", approved=True, max_items=1, search="jdoe@corp.example.com")
        self.assertIn("max=1", sent["url"])
        self.assertIn("search=", sent["url"])

    def test_free_endpoints_use_the_documented_paths(self):
        opener = fake_opener({
            "GET /notification_runs": {"items": []},
            "GET /notification_runs/run-1/items": {"items": []},
            "GET /profile": {"subscription_points": 10, "extra_points": 0},
            "GET /profile/activities/balance-logs": {"items": []},
            "GET /notifications": {"items": []},
            "GET /notifications/stats": {},
        })
        client = LeakRadarClient("tok", dry_run=False, opener=opener)
        client.notification_runs(); client.run_items("run-1")
        client.points_remaining(); client.balance_logs()
        client.notifications(); client.notification_stats()
        self.assertEqual(client.points_spent, 0, "a free call was counted as a spend")

    def test_there_is_no_unlocked_endpoint(self):
        """It was invented; re-reading goes through unlock_run(expect_free=True)."""
        client = LeakRadarClient("tok", opener=fake_opener({}))
        self.assertFalse(hasattr(client, "unlocked"))

    def test_points_come_from_the_documented_fields(self):
        opener = fake_opener({"GET /profile": {"subscription_points": 45, "extra_points": 5}})
        client = LeakRadarClient("tok", opener=opener)
        self.assertEqual(client.points_remaining(), 50)

    def test_a_profile_without_those_fields_is_unknown_not_zero(self):
        """Zero would read as 'out of points' and stop work that should go on."""
        opener = fake_opener({"GET /profile": {"email": "x@y.z"}})
        client = LeakRadarClient("tok", opener=opener)
        self.assertIsNone(client.points_remaining())

    def test_a_free_refetch_is_not_counted_as_a_spend(self):
        opener = fake_opener({"POST /notification_runs/run-1/leaks/unlock": {"items": []}})
        client = LeakRadarClient("tok", dry_run=False, opener=opener)
        client.unlock_run("run-1", approved=True, expect_free=True, search="a@b.test")
        self.assertEqual(client.points_spent, 0)


class TestNothingLeaksIntoLogs(unittest.TestCase):
    def test_password_never_in_a_log_line(self):
        safe = safe_for_log(LEAK)
        self.assertNotIn("Summer2026!", json.dumps(safe))
        self.assertTrue(safe["has_password"])

    def test_username_is_masked_but_domain_kept(self):
        safe = safe_for_log(LEAK)
        self.assertEqual(safe["username"], "j***@corp.example.com")

    def test_unknown_fields_are_not_logged(self):
        """The allowlist must hold when LeakRadar adds a field."""
        record = dict(LEAK, secret_new_field="TOP SECRET", another="x")
        safe = safe_for_log(record)
        self.assertNotIn("secret_new_field", safe)
        self.assertNotIn("TOP SECRET", json.dumps(safe))

    def test_signal_fields_survive(self):
        safe = safe_for_log(LEAK)
        for key in ("id", "url", "category", "password_strength", "unlocked"):
            self.assertIn(key, safe)


class TestCollector(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.published = []
        self.opener = fake_opener({
            "GET /notification_runs": [
                {"id": "run-1", "dataset": "stealer_logs", "notification_value": "corp.example.com"}
            ],
            "GET /notification_runs/run-1/items": [LEAK, dict(LEAK, id="lr-2")],
        })
        self.client = LeakRadarClient("tok", dry_run=False, opener=self.opener)
        self.state = SeenRuns(os.path.join(self.tmp, "seen.json"))
        self.collector = LeakRadarCollector(
            self.client, lambda m: (self.published.append(m), True)[1], self.state,
            logger=lambda *a, **k: None,
        )

    def test_publishes_locked_leaks_without_spending(self):
        count = self.collector.poll_once()
        self.assertEqual(count, 2)
        self.assertEqual(self.client.points_spent, 0)
        self.assertEqual(self.published[0]["source"], "leakradar")
        self.assertEqual(self.published[0]["notification_run_id"], "run-1")
        self.assertEqual(self.published[0]["dataset"], "stealer_logs")

    def test_a_run_is_not_processed_twice(self):
        self.collector.poll_once()
        self.assertEqual(self.collector.poll_once(), 0)
        self.assertEqual(len(self.published), 2)

    def test_state_survives_restart(self):
        self.collector.poll_once()
        fresh = SeenRuns(os.path.join(self.tmp, "seen.json"))
        self.assertIn("run-1", fresh)

    def test_a_run_that_failed_to_publish_is_retried(self):
        """A partially published run must not be marked seen."""
        collector = LeakRadarCollector(
            self.client, lambda m: False, SeenRuns(os.path.join(self.tmp, "s2.json")),
            logger=lambda *a, **k: None,
        )
        collector.poll_once()
        self.assertNotIn("run-1", collector.state)

    def test_record_is_passed_through_untouched(self):
        """The normalizer interprets the record; the collector must not."""
        self.collector.poll_once()
        for key, value in LEAK.items():
            self.assertEqual(self.published[0][key], value, key)


class FakeOpenCTI:
    """Honours the label filter, because the auto rule's whole safety property
    is that its query is narrow. A fake that ignored filters would return
    customer records to a query asking for employees and the tests would still
    pass -- which is precisely the bug that would cost real points."""

    def __init__(self, entities):
        self._entities = entities
        self.added = []
        self.removed = []
        self.queries = []

        outer = self

        class SDO:
            def list(self, filters=None, first=None):  # noqa: ANN001
                outer.queries.append(filters)
                # MATCH ON IDS ONLY, exactly as the real server does.
                #
                # This fake used to match on label TEXT, so a filter carrying
                # text passed here and returned entities - while the live
                # OpenCTI returned nothing for the same filter. The fake was
                # more forgiving than the thing it stood in for, which is the
                # only way a fake can actively hide a bug rather than just
                # miss it. Every watcher test passed for as long as the
                # watcher was blind in production.
                #
                # Now an id matches and text matches nothing, so a regression
                # to text filtering fails here instead of in the lab.
                wanted = []
                for entry in (filters or {}).get("filters", []):
                    value = entry["values"][0]
                    name = outer.name_of(value)
                    if name is None:
                        return []      # text where an id belongs: no match
                    wanted.append(name)
                matched = [
                    e for e in outer._entities
                    if all(label in e.get("_labels", []) for label in wanted)
                ]
                return matched[:first] if first else matched

            def add_label(self, id, label_name):  # noqa: A002, ANN001
                outer.added.append((id, label_name))

            def remove_label(self, id, label_name):  # noqa: A002, ANN001
                outer.removed.append((id, label_name))

        class Label:
            def read_or_create_unchecked(self, **_kw):
                return {}

            def read(self, filters=None):  # noqa: ANN001
                name = filters["filters"][0]["values"][0]
                return {"id": outer.id_of(name)}

        self.stix_domain_object = SDO()
        self.label = Label()

    # Labels resolve to ids, and only ids match. The prefix makes a stray
    # text value obvious in a failure message.
    @staticmethod
    def id_of(name: str) -> str:
        return f"label-id::{name}"

    @staticmethod
    def name_of(value: str) -> str | None:
        prefix = "label-id::"
        return value[len(prefix):] if str(value).startswith(prefix) else None


AUTO_ELIGIBLE = ["category:employees", "asset-match", "risk:critical", "locked"]


def entity(entity_id="rep-1", event_id="ev-1", labels=None, shape="edges"):
    """`labels` defaults to the manually-approved case.

    `shape` exists because this factory only ever built the {"edges": [...]}
    connection, so every watcher test here fed _resolve() the shape it already
    expected. The live API returns a PLAIN LIST, _resolve() crashed on it, and
    this suite stayed green throughout. A fixture that can only produce the
    convenient shape is not a fixture, it is an assumption with a function
    signature.
    """
    nodes = []
    if event_id:
        nodes = [{"source_name": "pipeline-event-id", "external_id": event_id}]
    refs = {"edges": [{"node": n} for n in nodes]} if shape == "edges" else list(nodes)
    return {
        "id": entity_id,
        "externalReferences": refs,
        "_labels": list(labels) if labels is not None else [APPROVED_LABEL],
    }


# A stored event as the pipeline writes it. `notification_run_id` matters as
# much as `leakradar_id`: unlocking is scoped to the RUN plus a search filter,
# so without the run there is nothing to unlock against.
EVENT = {
    "id": "ev-1",
    "url": "https://vpn.corp.example.com/login",
    "observables": [{"type": "email", "value": "jdoe@corp.example.com"}],
    "meta": {
        "leakradar_id": "lr-1", "dataset": "stealer_logs",
        "category": "employees", "notification_run_id": "run-1", "is_email": True,
    },
}


class TestApprovalWatcher(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.published = []
        self.opener = fake_opener({
            "POST /notification_runs/run-1/leaks/unlock": {"items": [dict(LEAK, unlocked=True)]},
        })
        self.client = LeakRadarClient("tok", dry_run=False, opener=self.opener)
        self.octi = FakeOpenCTI([entity()])
        self.ledger = SpendLedger(os.path.join(self.tmp, "spent.json"))
        self.watcher = ApprovalWatcher(
            self.octi, self.client, lambda _id: EVENT,
            lambda m: (self.published.append(m), True)[1],
            self.ledger, logger=lambda *a, **k: None,
        )

    def test_approval_spends_one_point_and_republishes(self):
        self.watcher.poll_once()
        self.assertEqual(self.client.points_spent, 1)
        self.assertEqual(len(self.published), 1)
        self.assertTrue(self.published[0]["unlocked"])
        self.assertIn(("rep-1", DONE_LABEL), self.octi.added)
        self.assertIn(("rep-1", APPROVED_LABEL), self.octi.removed)

    def test_second_approval_does_not_pay_twice(self):
        self.watcher.poll_once()
        self.watcher.poll_once()
        self.assertEqual(self.client.points_spent, 1, "the same record was paid for twice")
        self.assertEqual(self.watcher.stats["already_paid"], 1)

    def test_ledger_survives_restart_and_still_blocks_a_second_payment(self):
        self.watcher.poll_once()
        fresh_ledger = SpendLedger(os.path.join(self.tmp, "spent.json"))
        fresh_client = LeakRadarClient("tok", dry_run=False, opener=self.opener)
        watcher = ApprovalWatcher(
            FakeOpenCTI([entity()]), fresh_client, lambda _id: EVENT,
            lambda m: True, fresh_ledger, logger=lambda *a, **k: None,
        )
        watcher.poll_once()
        self.assertEqual(fresh_client.points_spent, 0, "a restart allowed a second payment")

    def test_a_failed_label_swap_still_cannot_cause_a_second_payment(self):
        """The ledger, not the label, is what prevents paying twice."""
        class BrokenLabels(FakeOpenCTI):
            def __init__(self, entities):
                super().__init__(entities)
                outer = self

                class SDO:
                    def list(self, filters=None, first=None):  # noqa: ANN001
                        return outer._entities

                    def add_label(self, **_kw):
                        raise RuntimeError("permission denied")

                    def remove_label(self, **_kw):
                        raise RuntimeError("permission denied")

                self.stix_domain_object = SDO()

        octi = BrokenLabels([entity()])
        watcher = ApprovalWatcher(
            octi, self.client, lambda _id: EVENT, lambda m: True,
            self.ledger, logger=lambda *a, **k: None,
        )
        watcher.poll_once()   # label swap fails, so the entity stays approved
        watcher.poll_once()   # ... and would be seen again
        self.assertEqual(self.client.points_spent, 1)

    def test_unresolvable_entity_is_flagged_not_silently_skipped(self):
        octi = FakeOpenCTI([entity(event_id=None)])
        watcher = ApprovalWatcher(
            octi, self.client, lambda _id: None, lambda m: True,
            self.ledger, logger=lambda *a, **k: None,
        )
        watcher.poll_once()
        self.assertEqual(watcher.stats["unresolved"], 1)
        self.assertIn(("rep-1", FAILED_LABEL), octi.added)
        self.assertEqual(self.client.points_spent, 0)

    def test_dry_run_approval_spends_nothing(self):
        client = LeakRadarClient("tok", dry_run=True, opener=self.opener)
        watcher = ApprovalWatcher(
            FakeOpenCTI([entity()]), client, lambda _id: EVENT, lambda m: True,
            SpendLedger(os.path.join(self.tmp, "dry.json")), logger=lambda *a, **k: None,
        )
        watcher.poll_once()
        self.assertEqual(client.points_spent, 0)

    def test_startup_refuses_when_the_label_query_is_broken(self):
        class Broken(FakeOpenCTI):
            def __init__(self):
                super().__init__([])
                class SDO:
                    def list(self, **_kw):
                        raise RuntimeError("Unknown filter key objectLabel")
                self.stix_domain_object = SDO()

        watcher = ApprovalWatcher(
            Broken(), self.client, lambda _id: EVENT, lambda m: True,
            self.ledger, logger=lambda *a, **k: None,
        )
        with self.assertRaises(RuntimeError) as ctx:
            watcher.verify_can_see_labels()
        self.assertIn("silently never find approvals", str(ctx.exception))


class TestAutomaticUnlocking(unittest.TestCase):
    """Points renew daily and do not roll over, so an unused day is wasted.
    That is a reason to automate the ONE unambiguous case -- never a reason to
    let the budget run loose."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.opener = fake_opener({
            f"POST /notification_runs/run-{n}/leaks/unlock":
                {"items": [dict(LEAK, id=f"lr-{n}", unlocked=True)]}
            for n in range(20)
        })
        self.client = LeakRadarClient("tok", dry_run=False, opener=self.opener)

    def _watcher(self, entities, *, auto=True, budget=3, ledger=None, events=None):
        return ApprovalWatcher(
            FakeOpenCTI(entities), self.client,
            events or (lambda _id: EVENT),
            lambda m: True,
            ledger or SpendLedger(os.path.join(self.tmp, "l.json")),
            logger=lambda *a, **k: None,
            auto_unlock=auto, auto_max_per_day=budget,
        )

    def test_off_by_default(self):
        watcher = ApprovalWatcher(
            FakeOpenCTI([]), self.client, lambda _id: EVENT, lambda m: True,
            SpendLedger(os.path.join(self.tmp, "off.json")), logger=lambda *a, **k: None,
        )
        self.assertFalse(watcher.auto_unlock)
        self.assertEqual(watcher.auto_max_per_day, 0)

    @staticmethod
    def _eligible(count):
        """Records the auto rule SHOULD take: our employees, our assets, critical."""
        entities = [entity(f"rep-{n}", f"ev-{n}", labels=AUTO_ELIGIBLE) for n in range(count)]
        events = {
            f"ev-{n}": {
                "id": f"ev-{n}",
                "observables": [{"type": "email", "value": f"user{n}@corp.example.com"}],
                "meta": {"leakradar_id": f"lr-{n}", "notification_run_id": f"run-{n}"},
            }
            for n in range(count)
        }
        return entities, (lambda i: events.get(i))

    def test_disabled_spends_nothing_even_with_eligible_records(self):
        entities, events = self._eligible(3)
        watcher = self._watcher(entities, auto=False, budget=5, events=events)
        watcher.poll_once()
        self.assertEqual(self.client.points_spent, 0)

    def test_budget_is_a_hard_ceiling(self):
        entities, events = self._eligible(10)
        watcher = self._watcher(entities, budget=3, events=events)
        watcher.poll_once()
        self.assertEqual(self.client.points_spent, 3, "the daily budget was exceeded")

    def test_customer_records_are_never_taken_automatically(self):
        """The case that would quietly drain the allowance on other people's
        problems."""
        entities = [entity(f"rep-{n}", f"ev-{n}",
                           labels=["category:customers", "asset-match", "risk:critical", "locked"])
                    for n in range(5)]
        events = {f"ev-{n}": {"id": f"ev-{n}",
                              "meta": {"leakradar_id": f"lr-{n}", "notification_run_id": f"run-{n}"}}
                  for n in range(5)}
        watcher = self._watcher(entities, budget=5, events=lambda i: events.get(i))
        watcher.poll_once()
        self.assertEqual(self.client.points_spent, 0)

    def test_employee_records_not_touching_our_assets_are_not_taken(self):
        entities = [entity("rep-0", "ev-0",
                           labels=["category:employees", "risk:critical", "locked"])]
        watcher = self._watcher(entities, budget=5,
                                events=lambda i: {"id": i, "meta": {"leakradar_id": "lr-0",
                                                                    "notification_run_id": "run-0"}})
        watcher.poll_once()
        self.assertEqual(self.client.points_spent, 0, "an event not touching our estate was paid for")

    def test_already_unlocked_records_are_not_taken(self):
        """Only `locked` records are candidates; re-buying is pure waste."""
        entities = [entity("rep-0", "ev-0",
                           labels=["category:employees", "asset-match", "risk:critical", "unlocked"])]
        watcher = self._watcher(entities, budget=5,
                                events=lambda i: {"id": i, "meta": {"leakradar_id": "lr-0",
                                                                    "notification_run_id": "run-0"}})
        watcher.poll_once()
        self.assertEqual(self.client.points_spent, 0)

    def test_budget_persists_across_restarts_within_the_same_day(self):
        entities, events = self._eligible(10)
        path = os.path.join(self.tmp, "budget.json")

        self._watcher(entities, budget=3, ledger=SpendLedger(path), events=events).poll_once()
        self.assertEqual(self.client.points_spent, 3)

        # A restart must not hand out a fresh budget.
        fresh_client = LeakRadarClient("tok", dry_run=False, opener=self.opener)
        watcher = ApprovalWatcher(
            FakeOpenCTI(entities), fresh_client, events, lambda m: True,
            SpendLedger(path), logger=lambda *a, **k: None,
            auto_unlock=True, auto_max_per_day=3,
        )
        watcher.poll_once()
        self.assertEqual(fresh_client.points_spent, 0, "a restart reset the daily budget")

    def test_the_rule_asks_for_every_required_label(self):
        """The narrowness IS the safety. A missing condition here means paying
        for customer records automatically."""
        octi = FakeOpenCTI([])
        watcher = ApprovalWatcher(
            octi, self.client, lambda _id: EVENT, lambda m: True,
            SpendLedger(os.path.join(self.tmp, "r.json")), logger=lambda *a, **k: None,
            auto_unlock=True, auto_max_per_day=5,
        )
        watcher.poll_once()

        auto_filter = octi.queries[-1]
        # The filter carries label IDS now, so read them back as names. The
        # assertion is unchanged in intent: all four conditions, ANDed.
        values = [f["values"][0] for f in auto_filter["filters"]]
        names = [FakeOpenCTI.name_of(v) for v in values]
        self.assertNotIn(None, names,
                         f"the auto filter carries label text, not ids: {values}")
        self.assertEqual(auto_filter["mode"], "and", "the conditions were ORed, not ANDed")
        for required in ("category:employees", "asset-match", "risk:critical", "locked"):
            self.assertIn(required, names, f"the auto rule does not require {required}")

    def test_manual_and_automatic_budgets_are_separate(self):
        """A record the operator approved must not eat the automatic budget."""
        ledger = SpendLedger(os.path.join(self.tmp, "sep.json"))
        octi = FakeOpenCTI([entity()])
        watcher = ApprovalWatcher(
            octi, self.client, lambda _id: EVENT, lambda m: True, ledger,
            logger=lambda *a, **k: None, auto_unlock=True, auto_max_per_day=3,
        )
        watcher.poll_once()   # manual approval, since the entity carries APPROVED_LABEL
        self.assertEqual(ledger.spent_today("auto"), 0)
        self.assertEqual(ledger.spent_today("manual"), 1)

    def test_a_committed_but_failed_unlock_still_counts_against_budget(self):
        """It may have been billed, so it must not be free to retry all day."""
        ledger = SpendLedger(os.path.join(self.tmp, "fail.json"))
        ledger.record("lr-x", "committed", mode="auto")
        self.assertEqual(ledger.spent_today("auto"), 1)

    def test_yesterdays_spending_does_not_limit_today(self):
        ledger = SpendLedger(os.path.join(self.tmp, "old.json"))
        ledger.record("lr-old", "done", mode="auto")
        ledger._entries["lr-old"]["at"] = "2020-01-01T00:00:00Z"
        self.assertEqual(ledger.spent_today("auto"), 0)

    def test_auto_unlocks_are_labelled_so_they_can_be_told_apart(self):
        octi = FakeOpenCTI([entity()])
        watcher = ApprovalWatcher(
            octi, self.client, lambda _id: EVENT, lambda m: True,
            SpendLedger(os.path.join(self.tmp, "lbl.json")), logger=lambda *a, **k: None,
            auto_unlock=True, auto_max_per_day=3,
        )
        watcher._handle(entity(), mode="auto", extra_label="unlock-auto")
        self.assertIn(("rep-1", "unlock-auto"), octi.added)


class TestPointsObservation(unittest.TestCase):
    """Whether points renew or accumulate should be measured, not assumed."""

    def _collector(self, routes):
        opener = fake_opener(routes)
        client = LeakRadarClient("tok", dry_run=True, opener=opener)
        lines = []
        col = LeakRadarCollector(
            client, lambda m: True,
            SeenRuns(os.path.join(tempfile.mkdtemp(), "s.json")),
            logger=lambda lvl, msg, **kw: lines.append((msg, kw)),
        )
        return col, lines

    def test_balance_is_logged_once_per_day(self):
        col, lines = self._collector({"GET /profile": {"subscription_points": 40, "extra_points": 2}})
        col.observe_points()
        col.observe_points()
        balances = [kw for msg, kw in lines if msg == "points balance"]
        self.assertEqual(len(balances), 1, "the balance was logged more than once a day")
        self.assertEqual(balances[0]["remaining"], 42, "subscription + extra points")

    def test_a_missing_balance_field_is_reported_not_treated_as_zero(self):
        col, lines = self._collector({"GET /profile": {"email": "x@y.z"}})
        col.observe_points()
        messages = [msg for msg, _ in lines]
        self.assertIn("points balance: the account does not expose one", messages)

    def test_a_failure_to_read_the_balance_does_not_stop_collection(self):
        col, lines = self._collector({})   # /profile 404s
        col.observe_points()
        self.assertTrue(any("could not read" in m for m, _ in lines))


class TestAssetSync(unittest.TestCase):
    """assets.json is the source of truth; the other two are made to match it.

    The failure this prevents is quiet and expensive: a domain monitored at
    LeakRadar but absent from assets.json produces leaks that ARRIVE, match
    nothing, score low, and get buried. The alert works and the triage fails.
    """

    ASSETS = {"domains": ["corp.example.com", "*.shop.example.com"],
              "ips": ["203.0.113.10"], "emails": ["ceo@corp.example.com"],
              "brands": [], "keywords": [], "cves": []}

    def _lr(self, monitored):
        opener = fake_opener({
            "GET /notifications": {"items": [{"id": i, "value": v, "type": "domain"}
                                             for i, v in enumerate(monitored)]},
            "POST /notifications": {"id": 99},
        })
        client = LeakRadarClient("tok", dry_run=False, opener=opener)
        return LeakRadarAssets(client, logger=lambda *a, **k: None), opener

    def test_reports_what_is_missing(self):
        lr, _ = self._lr(["corp.example.com"])
        d = lr.diff(self.ASSETS)
        missing = [m["value"] for m in d["missing_in_leakradar"]]
        self.assertIn("shop.example.com", missing)     # the '*.' is normalised away
        self.assertIn("ceo@corp.example.com", missing)
        self.assertEqual(d["in_both"], ["corp.example.com"])

    def test_an_email_asset_is_typed_as_an_email_monitor(self):
        lr, _ = self._lr([])
        by_value = {m["value"]: m["type"] for m in lr.diff(self.ASSETS)["missing_in_leakradar"]}
        self.assertEqual(by_value["ceo@corp.example.com"], "email")
        self.assertEqual(by_value["corp.example.com"], "domain")

    def test_wildcards_and_case_do_not_create_false_differences(self):
        lr, _ = self._lr(["CORP.example.com.", "shop.example.com"])
        d = lr.diff({**self.ASSETS, "emails": []})
        self.assertEqual(d["missing_in_leakradar"], [])

    def test_reports_values_leakradar_watches_that_we_do_not(self):
        """These are the ones that arrive and score low."""
        lr, _ = self._lr(["corp.example.com", "shop.example.com", "olddomain.test"])
        extra = [e["value"] for e in lr.diff(self.ASSETS)["extra_in_leakradar"]]
        self.assertEqual(extra, ["olddomain.test"])

    def test_reporting_changes_nothing(self):
        lr, opener = self._lr(["corp.example.com"])
        lr.apply(self.ASSETS, confirm=False)
        self.assertNotIn("POST /notifications", opener.calls)

    def test_apply_adds_only_and_never_deletes(self):
        lr, opener = self._lr(["corp.example.com", "olddomain.test"])
        report = lr.apply(self.ASSETS, confirm=True)
        self.assertTrue(report["applied"])
        self.assertNotIn("DELETE /notifications/1", opener.calls)
        self.assertTrue(all(not c.startswith("DELETE") for c in opener.calls),
                        "the sync deleted a monitored value")

    def test_creating_a_monitor_requires_confirmation(self):
        client = LeakRadarClient("tok", opener=fake_opener({}))
        with self.assertRaises(PointsRefused):
            client.create_notification("corp.example.com")

    def test_deleting_a_monitor_requires_confirmation(self):
        client = LeakRadarClient("tok", opener=fake_opener({}))
        with self.assertRaises(PointsRefused):
            client.delete_notification(1)

    def test_empty_assets_file_is_loud_not_silent(self):
        import json as _json
        import tempfile
        path = os.path.join(tempfile.mkdtemp(), "a.json")
        with open(path, "w") as fh:
            _json.dump({"domains": []}, fh)
        loaded = load_assets(path)
        self.assertEqual(sum(len(v) for v in loaded.values()), 0)

    def test_a_malformed_assets_file_raises(self):
        import tempfile
        path = os.path.join(tempfile.mkdtemp(), "bad.json")
        with open(path, "w") as fh:
            fh.write('{"domains": "not-a-list"}')
        with self.assertRaises(AssetsError):
            load_assets(path)


class TestPullDirection(unittest.TestCase):
    """Adding a monitor at LeakRadar must be ENOUGH.

    If the platform also has to be edited by hand, the two lists drift, and the
    drift is silent: leaks for the forgotten asset still arrive, match nothing,
    score low, and get buried.
    """

    def _lr(self, notifications):
        opener = fake_opener({"GET /notifications": {"items": notifications}})
        client = LeakRadarClient("tok", dry_run=False, opener=opener)
        return LeakRadarAssets(client, logger=lambda *a, **k: None)

    def test_pull_writes_a_generated_file(self):
        import json as _json
        import tempfile
        lr = self._lr([
            {"id": 1, "value": "corp.example.com", "type": "domain", "is_active": True},
            {"id": 2, "value": "CEO@corp.example.com", "type": "email", "is_active": True},
        ])
        out = os.path.join(tempfile.mkdtemp(), "assets.leakradar.json")
        lr.pull(out)
        with open(out, encoding="utf-8") as fh:
            data = _json.load(fh)
        self.assertEqual(data["domains"], ["corp.example.com"])
        self.assertEqual(data["emails"], ["ceo@corp.example.com"])
        self.assertIn("GENERATED", data["_comment"])

    def test_paused_monitors_are_not_treated_as_assets(self):
        import json as _json
        import tempfile
        lr = self._lr([
            {"id": 1, "value": "live.example.com", "is_active": True},
            {"id": 2, "value": "paused.example.com", "is_active": False},
        ])
        out = os.path.join(tempfile.mkdtemp(), "a.json")
        lr.pull(out)
        with open(out, encoding="utf-8") as fh:
            self.assertEqual(_json.load(fh)["domains"], ["live.example.com"])


class TestAssetsAreMerged(unittest.TestCase):
    """The hand-written file and the generated one must both count."""

    def setUp(self):
        import json as _json
        import tempfile
        sys.path.insert(0, os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
            "pipeline"))
        self.dir = tempfile.mkdtemp()
        with open(os.path.join(self.dir, "assets.json"), "w") as fh:
            _json.dump({"_comment": "hand", "domains": ["hand.example.com"],
                        "brands": ["acme"]}, fh)
        with open(os.path.join(self.dir, "assets.leakradar.json"), "w") as fh:
            _json.dump({"_comment": "generated", "domains": ["pulled.example.com"],
                        "emails": ["ceo@corp.example.com"]}, fh)

    def _load(self):
        from app.config import PipelineConfig
        cfg = PipelineConfig()
        object.__setattr__(cfg, "assets_file", os.path.join(self.dir, "assets.json"))
        return cfg.load_assets()

    def test_both_files_contribute(self):
        assets = self._load()
        self.assertIn("hand.example.com", assets["domains"])
        self.assertIn("pulled.example.com", assets["domains"])
        self.assertIn("acme", assets["brands"])
        self.assertIn("ceo@corp.example.com", assets["emails"])

    def test_comments_are_not_loaded_as_assets(self):
        self.assertNotIn("_comment", self._load())

    def test_a_pulled_domain_actually_raises_the_score(self):
        """The point of the merge, end to end."""
        from app.enrichment import enrich
        from app.normalizer import normalize
        from app.risk_engine import RiskEngine
        from app.validator import set_lab_mode, validate_event

        set_lab_mode(False)
        engine = RiskEngine(self._load())
        event = normalize({
            "source": "leakradar", "id": "x",
            "url": "https://vpn.pulled.example.com/login",
            "username": "jdoe@pulled.example.com", "is_email": True,
            "category": "employees", "unlocked": False,
        })
        validate_event(event); enrich(event); engine.score(event)
        self.assertIn("pulled.example.com", event.risk.matched_assets,
                      "a domain pulled from LeakRadar did not count as ours")


class TestResponseShapes(unittest.TestCase):
    def test_bare_list_and_wrapped_forms_both_work(self):
        self.assertEqual(len(_as_list([{"id": 1}])), 1)
        for key in ("items", "results", "data", "leaks", "runs"):
            self.assertEqual(len(_as_list({key: [{"id": 1}]})), 1, key)

    def test_unknown_shape_is_empty_not_an_exception(self):
        self.assertEqual(_as_list({"unexpected": "shape"}), [])
        self.assertEqual(_as_list(None), [])

    def test_empty_token_refuses_to_construct(self):
        with self.assertRaises(LeakRadarError):
            LeakRadarClient("")


RAW_ITEM = {
    "id": "215414:dump.bin/RU_ISlM5_22.09.2026_23-08-31/All Passwords.txt:4",
    "item_type": "raw",
    "container_id": 215414,
    "entry_path": "dump.bin/RU_ISlM5_22.09.2026_23-08-31/All Passwords.txt",
    "seq": 4,
    "ingested_at": "2026-09-27T04:23:51.822Z",
}


class TestRawFileRunsGetTheirAsset(unittest.TestCase):
    """Resolving notification_id -> the monitored value.

    Captured from the live account: every notification run there is
    dataset='raw_files', the run reports notification_value=null, and the items
    carry no indicator at all -- not a url, not a username, nothing of ours by
    name. The ONLY link from the finding to our estate is notification_id, and
    resolving it needs a second (free) endpoint that only the collector sees.

    Get this wrong and a real hit on our own host arrives with no indicator,
    matches no asset, scores as a stranger's problem and is dropped as
    unpublishable -- with every log line green. Hence these tests.
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.published = []
        self.logs = []
        self.opener = fake_opener({
            "GET /notification_runs": [
                {"id": "204997", "dataset": "raw_files", "notification_value": None,
                 "notification_id": 14919, "new_leaks_count": 3, "points_spent": 0},
            ],
            "GET /notification_runs/204997/items": [
                dict(RAW_ITEM, seq=4), dict(RAW_ITEM, seq=10), dict(RAW_ITEM, seq=16),
            ],
            # A raw/advanced monitor keeps its target in filters.q, not value.
            "GET /notifications": [
                {"id": 14919, "type": "raw", "value": None,
                 "filters": {"q": "94.231.199.98"}, "is_active": True},
                {"id": 14900, "type": "domain", "value": "syriantec.com", "is_active": True},
            ],
        })
        self.client = LeakRadarClient("tok", dry_run=False, opener=self.opener)
        self.collector = LeakRadarCollector(
            self.client, lambda m: (self.published.append(m), True)[1],
            SeenRuns(os.path.join(self.tmp, "seen.json")),
            logger=lambda level, message, **fields: self.logs.append((level, message, fields)),
        )

    def test_the_monitored_value_is_attached_to_every_item(self):
        self.assertEqual(self.collector.poll_once(), 3)
        self.assertEqual(self.client.points_spent, 0)
        for message in self.published:
            self.assertEqual(message["notification_value"], "94.231.199.98")
            self.assertEqual(message["dataset"], "raw_files")
            self.assertEqual(message["notification_id"], 14919)

    def test_the_item_itself_is_still_passed_through_untouched(self):
        self.collector.poll_once()
        for key, value in RAW_ITEM.items():
            if key == "seq":
                continue          # varies per item by construction
            self.assertEqual(self.published[0][key], value, key)

    def test_a_monitor_added_since_the_last_refresh_is_found(self):
        # The index is built lazily, so the first run of a brand-new monitor
        # would miss it. One forced refresh on a miss is what stops that
        # becoming "the first alert for every new asset is silently lost".
        self.collector.refresh_monitor_index()          # warm, contains 14919
        self.collector._monitors = {}                   # simulate a new monitor
        self.assertEqual(
            self.collector.resolve_monitored_value(
                {"id": "204997", "notification_id": 14919}),
            "94.231.199.98",
        )

    def test_a_run_whose_asset_cannot_be_resolved_is_withheld_not_dropped(self):
        opener = fake_opener({
            "GET /notification_runs": [
                {"id": "204997", "dataset": "raw_files", "notification_value": None,
                 "notification_id": 99999},
            ],
            "GET /notification_runs/204997/items": [RAW_ITEM],
            "GET /notifications": [],          # the monitor is gone
        })
        logs = []
        collector = LeakRadarCollector(
            LeakRadarClient("tok", dry_run=False, opener=opener),
            lambda m: True, SeenRuns(os.path.join(self.tmp, "withheld.json")),
            logger=lambda level, message, **fields: logs.append((level, message, fields)),
        )
        self.assertEqual(collector.poll_once(), 0)
        # Not marked seen: it must be retried once the monitor list catches up,
        # rather than the finding being lost to a dead letter.
        self.assertNotIn("204997", collector.state)
        self.assertEqual(collector.stats["unresolved_runs"], 1)
        errors = [entry for entry in logs if entry[0] == "error"]
        self.assertTrue(errors, "withholding a run must be an error, not a shrug")
        self.assertEqual(errors[0][2]["notification_id"], 99999)

    def test_a_direct_notification_value_needs_no_lookup(self):
        calls = []
        original = self.client.notifications

        def counted():
            calls.append(1)
            return original()

        self.client.notifications = counted
        value = self.collector.resolve_monitored_value(
            {"id": "1", "notification_value": "syriantec.com", "notification_id": 14900})
        self.assertEqual(value, "syriantec.com")
        self.assertEqual(calls, [])

    def test_a_failed_refresh_keeps_the_previous_index(self):
        # Losing the index means losing the indicator on every raw-file hit, so
        # a transient API error must never empty it.
        self.collector.refresh_monitor_index()
        self.assertEqual(self.collector._monitors["14919"], "94.231.199.98")

        def boom():
            raise LeakRadarError("upstream is down")

        self.client.notifications = boom
        self.collector.refresh_monitor_index(force=True)
        self.assertEqual(self.collector._monitors["14919"], "94.231.199.98")

    def test_credential_runs_are_unaffected_by_the_resolution_step(self):
        opener = fake_opener({
            "GET /notification_runs": [
                {"id": "run-1", "dataset": "stealer_logs",
                 "notification_value": "corp.example.com"},
            ],
            "GET /notification_runs/run-1/items": [LEAK],
            "GET /notifications": [],
        })
        published = []
        collector = LeakRadarCollector(
            LeakRadarClient("tok", dry_run=False, opener=opener),
            lambda m: (published.append(m), True)[1],
            SeenRuns(os.path.join(self.tmp, "cred.json")),
            logger=lambda *a, **k: None,
        )
        self.assertEqual(collector.poll_once(), 1)
        self.assertEqual(published[0]["notification_value"], "corp.example.com")


class TestRoutingKeysCanActuallyReachThePipeline(unittest.TestCase):
    """Every publish into osint.collected must match the pipeline's binding.

    THE FAILURE THIS EXISTS FOR
    ---------------------------
    The pipeline binds `osint.collected` with `collected.#`. The collector was
    publishing with `leakradar.leak`, which matches no binding -- and a topic
    exchange does NOT fail on an unroutable message. RabbitMQ accepted the
    publish, returned success, and threw the message away. `publish()` returned
    True, nothing was logged, the container stayed healthy, and no leak ever
    arrived.

    The same bug was still live in approval_watcher.py (`leakradar.unlocked`)
    after the collector was fixed, and there it is worse than lost data: that
    message is the one that cost a real point. The credential would be revealed,
    billed, and silently discarded.

    No other test could see this. Unit tests call publish() through a fake,
    integration checks assert the container is up, and even replaying a message
    end-to-end through both images -- as tools/preview_messages.py does -- skips
    RabbitMQ entirely and so stays green. The only thing that catches it is
    comparing the keys to the binding, which is what this does. Scanning the
    source rather than checking a constant is deliberate: it also catches a
    publisher someone adds next month.
    """

    # From compose/docker-compose.pipeline.yml: PIPELINE_IN_ROUTING_KEY.
    REQUIRED_PREFIX = "collected."

    def _routing_keys(self) -> dict[str, str]:
        import pathlib
        import re

        root = pathlib.Path(__file__).resolve().parent.parent      # collectors/
        pattern = re.compile(r"""routing_key\s*=\s*["']([^"']+)["']""")
        found: dict[str, str] = {}
        for path in sorted(root.rglob("*.py")):
            if "__pycache__" in path.parts or "tests" in path.parts:
                continue
            for number, line in enumerate(path.read_text("utf-8").splitlines(), 1):
                match = pattern.search(line)
                if match:
                    found[f"{path.relative_to(root)}:{number}"] = match.group(1)
        return found

    def test_every_publisher_uses_a_routable_key(self):
        found = self._routing_keys()
        self.assertTrue(
            found,
            "no routing_key= literal found anywhere in collectors/ -- either "
            "publishing moved somewhere this test cannot see, or the pattern "
            "changed. Either way this guard is no longer guarding anything.",
        )
        unroutable = {
            where: key for where, key in found.items()
            if not key.startswith(self.REQUIRED_PREFIX)
        }
        self.assertEqual(
            unroutable, {},
            "these publish with a key the pipeline does not bind, so RabbitMQ "
            f"will accept the message and discard it silently: {unroutable}. "
            f"Every key must start with {self.REQUIRED_PREFIX!r}.",
        )

    def test_the_unlock_path_is_covered_too(self):
        # Named explicitly because this is the expensive one: the collector was
        # fixed and this was left behind, and a lost message here means a point
        # was spent for nothing.
        found = self._routing_keys()
        unlock = [key for where, key in found.items() if "approval_watcher" in where]
        self.assertEqual(unlock, ["collected.unlocked"], found)


RAW_EVENT = {
    "id": "ev-raw-1",
    "source": "leakradar",
    "event_type": "data_leak",
    "title": "94.231.199.98 found in leaked file All Passwords.txt (entry 4)",
    "url": "",
    "observables": [
        {"type": "ipv4", "value": "94.231.199.98"},
        {"type": "file_name", "value": "All Passwords.txt"},
    ],
    "meta": {
        "dataset": "raw_files",
        "leakradar_id": "215414:dump.bin/RU_X_22.09.2026/All Passwords.txt:4",
        "notification_run_id": "204997",
        "monitored_value": "94.231.199.98",
        # All three of these matter: GET /search/raw/part takes exactly
        # (container_id, entry_path, seq), and the normalizer stores exactly
        # those. An earlier version of this fixture left entry_path out, so
        # _raw_target() returned None and every test using it silently exercised
        # the credential path instead -- proving nothing about the raw one.
        "container_id": 215414,
        "entry_path": "dump.bin/RU_X_22.09.2026/All Passwords.txt",
        "seq": 4,
    },
}

# The same hit with the triple incomplete, for the fallback path only.
RAW_EVENT_NO_PART = {
    **RAW_EVENT,
    "id": "ev-raw-nopart",
    "meta": {k: v for k, v in RAW_EVENT["meta"].items() if k != "entry_path"},
}

CRED_EVENT = {
    "id": "ev-cred-1",
    "source": "leakradar",
    "event_type": "credential_leak",
    "title": "Credential leak: j.doe@corp.example.com",
    "url": "https://vpn.corp.example.com/login",
    "observables": [
        {"type": "url", "value": "https://vpn.corp.example.com/login"},
        {"type": "email", "value": "j.doe@corp.example.com"},
    ],
    "meta": {"dataset": "stealer_logs", "leakradar_id": "lr-9",
             "notification_run_id": "run-9", "is_email": True},
}


class TestAnUnlockCannotBuyTheWrongRecord(unittest.TestCase):
    """The rail between an approval and the record the point actually buys.

    LeakRadar has no unlock-by-id. Unlocking is scoped to a RUN and narrowed
    with a `search` filter, so which record a point buys depends entirely on
    that term. And an EMPTY term is not "no filter, same result" -- it unlocks
    the run from the top.

    That was live. A raw_files event has no url and no username (the hit is a
    line inside a file), so _unlock_target returned search="", the client
    omitted the parameter, and approving the third hit in a passwords file would
    have bought the first -- then fed it back against the approved report, which
    would be labelled unlock-done. A point spent on a record nobody chose,
    attributed to a record it does not describe.
    """

    def test_an_empty_search_is_refused_by_the_client(self):
        client = LeakRadarClient("tok", dry_run=False, opener=fake_opener({}))
        with self.assertRaises(PointsRefused) as caught:
            client.unlock_run("204997", approved=True, max_items=1, search="")
        self.assertIn("arbitrary record", str(caught.exception))
        self.assertEqual(client.points_spent, 0)

    def test_an_unfiltered_unlock_is_possible_but_must_be_asked_for(self):
        # Deliberately buying any one match is a legitimate operation; doing it
        # by accident is not. So it exists, and it has to be named.
        opener = fake_opener({"POST /notification_runs/204997/leaks/unlock": {"items": []}})
        client = LeakRadarClient("tok", dry_run=False, opener=opener)
        client.unlock_run("204997", approved=True, max_items=1, search="",
                          allow_unfiltered=True)
        self.assertEqual(client.points_spent, 1)

    def test_a_credential_event_aims_at_exactly_one_record(self):
        run_id, search, is_email, aim = ApprovalWatcher._unlock_target(CRED_EVENT)
        self.assertEqual(run_id, "run-9")
        self.assertEqual(search, "j.doe@corp.example.com")
        self.assertTrue(is_email)
        self.assertEqual(aim, "record")

    def test_a_raw_file_event_aims_at_the_asset_and_says_so(self):
        # The honest answer, not a convenient one: the term is the monitored
        # value, and the other hits in the same file match it too.
        run_id, search, is_email, aim = ApprovalWatcher._unlock_target(RAW_EVENT)
        self.assertEqual(run_id, "204997")
        self.assertEqual(search, "94.231.199.98")
        self.assertEqual(aim, "asset")

    def test_an_event_with_nothing_to_search_on_aims_at_nothing(self):
        bare = {"id": "ev-x", "observables": [{"type": "file_name", "value": "a.txt"}],
                "url": "", "meta": {"notification_run_id": "204997"}}
        _run, search, _is_email, aim = ApprovalWatcher._unlock_target(bare)
        self.assertEqual(search, "")
        self.assertEqual(aim, "none")

    def test_the_watcher_refuses_to_spend_when_it_cannot_aim(self):
        bare = {"id": "ev-x", "observables": [], "url": "",
                "meta": {"notification_run_id": "204997", "leakradar_id": "lr-x"}}
        logs = []
        octi = FakeOpenCTI([])
        client = LeakRadarClient("tok", dry_run=False, opener=fake_opener({}))
        with tempfile.TemporaryDirectory() as tmp:
            watcher = ApprovalWatcher(
                opencti=octi, client=client, events=lambda _id: bare,
                publish=lambda m: True,
                ledger=SpendLedger(os.path.join(tmp, "spent.json")),
                logger=lambda level, message, **f: logs.append((level, message, f)),
            )
            watcher._handle(entity(event_id="ev-x"))
        self.assertEqual(client.points_spent, 0)
        errors = [entry for entry in logs if entry[0] == "error"]
        self.assertTrue(any("cannot aim" in entry[1] for entry in errors), logs)

    def test_a_broad_aim_warns_before_it_spends(self):
        # Reached only when the (container_id, entry_path, seq) triple is
        # incomplete, so the exact endpoint cannot be used and the run-scoped one
        # has to narrow by our monitored value instead. Allowed -- buying one hit
        # from a passwords file is worth a point -- but never silently.
        logs = []
        opener = fake_opener({
            "POST /notification_runs/204997/leaks/unlock": {"items": []},
        })
        client = LeakRadarClient("tok", dry_run=False, opener=opener)
        with tempfile.TemporaryDirectory() as tmp:
            watcher = ApprovalWatcher(
                opencti=FakeOpenCTI([]), client=client, events=lambda _id: RAW_EVENT_NO_PART,
                publish=lambda m: True,
                ledger=SpendLedger(os.path.join(tmp, "spent.json")),
                logger=lambda level, message, **f: logs.append((level, message, f)),
            )
            watcher._handle(entity(event_id="ev-raw-nopart"))
        warnings = [entry for entry in logs if entry[0] == "warn"]
        self.assertTrue(
            any("not this single record" in entry[1] for entry in warnings),
            f"a broad aim must warn before spending: {logs}",
        )

    def test_a_different_record_coming_back_is_never_silent(self):
        # The point bought something real, just not what the report shows. The
        # report is about to be labelled unlock-done, so this has to be loud.
        logs = []
        returned = {"items": [{"id": "215414:dump.bin/RU_X_22.09.2026/All Passwords.txt:10",
                               "url": "https://x.example/", "username": "someone"}]}
        opener = fake_opener({"POST /notification_runs/204997/leaks/unlock": returned})
        client = LeakRadarClient("tok", dry_run=False, opener=opener)
        published = []
        with tempfile.TemporaryDirectory() as tmp:
            watcher = ApprovalWatcher(
                opencti=FakeOpenCTI([]), client=client,
                events=lambda _id: RAW_EVENT_NO_PART,
                publish=lambda m: (published.append(m), True)[1],
                ledger=SpendLedger(os.path.join(tmp, "spent.json")),
                logger=lambda level, message, **f: logs.append((level, message, f)),
            )
            watcher._handle(entity(event_id="ev-raw-nopart"))
        self.assertTrue(
            any("not the one approved" in entry[1] for entry in logs if entry[0] == "warn"),
            f"a mismatched record must be reported: {logs}",
        )
        # And it is still republished: the record was paid for, so losing it
        # would be the worse failure.
        self.assertEqual(len(published), 1)
        self.assertTrue(published[0]["unlocked"])

    def test_a_rehearsal_is_not_labelled_as_a_purchase(self):
        # The label is the only record of an unlock an operator sees in OpenCTI.
        # Labelling a dry run `unlock-done` made a rehearsal indistinguishable
        # from a spent point, with no way to tell them apart afterwards.
        octi = FakeOpenCTI([])
        client = LeakRadarClient("tok", dry_run=True, opener=fake_opener({}))
        with tempfile.TemporaryDirectory() as tmp:
            watcher = ApprovalWatcher(
                opencti=octi, client=client, events=lambda _id: RAW_EVENT,
                publish=lambda m: True,
                ledger=SpendLedger(os.path.join(tmp, "spent.json")),
                logger=lambda *a, **k: None,
            )
            watcher._handle(entity(event_id="ev-raw-1"))
        added = [label for _entity_id, label in octi.added]
        self.assertIn(DRY_RUN_LABEL, added, octi.added)
        self.assertNotIn(DONE_LABEL, added,
                         "a rehearsal must never be labelled as a completed unlock")

    def test_dry_run_still_spends_nothing_on_a_raw_file_event(self):
        client = LeakRadarClient("tok", dry_run=True, opener=fake_opener({}))
        with tempfile.TemporaryDirectory() as tmp:
            watcher = ApprovalWatcher(
                opencti=FakeOpenCTI([]), client=client, events=lambda _id: RAW_EVENT,
                publish=lambda m: True,
                ledger=SpendLedger(os.path.join(tmp, "spent.json")),
                logger=lambda *a, **k: None,
            )
            watcher._handle(entity(event_id="ev-raw-1"))
        self.assertEqual(client.points_spent, 0)


class TestTheDailyCeilingCoversHumanApprovalsToo(unittest.TestCase):
    """A ceiling on manual spending, which the platform did not have.

    The automatic rule was capped by LEAKRADAR_AUTO_MAX_PER_DAY and the manual
    path was capped by nothing -- so the expensive case was the unguarded one.
    Label five reports, or label one and forget it while experimenting, and the
    watcher spends five points on its next pass 120 seconds later. Nothing in
    the platform would have stopped it and nothing would have warned first.
    """

    def _watcher(self, tmp, entities, limit, client=None):
        self.logs = []
        self.client = client or LeakRadarClient(
            "tok", dry_run=False,
            opener=fake_opener({
                "POST /notification_runs/run-9/leaks/unlock": {"items": []},
            }),
        )
        return ApprovalWatcher(
            opencti=FakeOpenCTI(entities),
            client=self.client,
            # Each approved report represents a different LeakRadar record.
            # Reusing the same fixture id made the second through fifth reports
            # look like free re-approvals after the first purchase, so the test
            # was not actually exercising the between-approval ceiling it names.
            events=lambda event_id: {
                **CRED_EVENT,
                "meta": {
                    **CRED_EVENT["meta"],
                    "leakradar_id": event_id.replace("ev-", "lr-"),
                },
            },
            publish=lambda m: True,
            ledger=SpendLedger(os.path.join(tmp, "spent.json")),
            logger=lambda level, message, **f: self.logs.append((level, message, f)),
            manual_max_per_day=limit,
        )

    @staticmethod
    def _approved(count):
        # Distinct leakradar ids, or the ledger would treat them as one record.
        return [entity(entity_id=f"rep-{n}", event_id=f"ev-{n}",
                       labels=[APPROVED_LABEL]) for n in range(count)]

    def test_a_ceiling_of_one_stops_after_one_point(self):
        with tempfile.TemporaryDirectory() as tmp:
            watcher = self._watcher(tmp, self._approved(5), limit=1)
            watcher.poll_once()
        self.assertLessEqual(self.client.points_spent, 1,
                             f"the ceiling was 1 but {self.client.points_spent} were spent")
        self.assertTrue(
            any("ceiling" in message for _level, message, _f in self.logs),
            f"hitting the ceiling must be reported: {self.logs}",
        )

    def test_the_remaining_approvals_keep_their_label(self):
        # They must be handled tomorrow, not dropped: a withheld approval is a
        # delay, a cleared label is a finding nobody comes back to.
        with tempfile.TemporaryDirectory() as tmp:
            watcher = self._watcher(tmp, self._approved(3), limit=1)
            watcher.poll_once()
            removed = watcher.octi.removed
        self.assertLessEqual(len(removed), 1, f"labels were cleared without paying: {removed}")

    def test_zero_means_no_ceiling_so_nothing_changes_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            watcher = self._watcher(tmp, self._approved(2), limit=0)
            watcher.poll_once()
        self.assertEqual(watcher.stats["manual_budget_hit"], 0)

    def test_the_ceiling_is_rechecked_between_approvals_not_once_per_pass(self):
        # Checked once, a ceiling of 1 would let the rest of the batch through.
        # This is the only failure mode here that costs money.
        with tempfile.TemporaryDirectory() as tmp:
            watcher = self._watcher(tmp, self._approved(4), limit=2)
            watcher.poll_once()
        self.assertLessEqual(self.client.points_spent, 2)

    def test_a_paid_raw_part_can_be_re_read_after_the_spending_ceiling(self):
        """The spending rail must guard purchases, not free evidence recovery."""
        published, logs = [], []
        client = LeakRadarClient("tok", dry_run=False, opener=fake_opener({
            "GET /search/raw/part": {
                "container_id": "215414", "seq": 4,
                "entry_path": "dump.bin/RU_X_22.09.2026/All Passwords.txt",
                "text": STEALER_BLOCK,
            },
        }))
        with tempfile.TemporaryDirectory() as tmp:
            ledger = SpendLedger(os.path.join(tmp, "spent.json"))
            # This is the live state that exposed the defect: the only approved
            # report is already paid for, and that purchase has filled today's
            # manual ceiling. Re-reading it cannot bill, so the ceiling must not
            # stop the evidence from being recovered.
            ledger.record(RAW_EVENT["meta"]["leakradar_id"], "done", mode="manual")
            watcher = ApprovalWatcher(
                opencti=FakeOpenCTI([
                    entity(entity_id="rep-paid", event_id="ev-raw-1",
                           labels=[APPROVED_LABEL]),
                ]),
                client=client,
                events=lambda _id: RAW_EVENT,
                publish=lambda message: (published.append(message), True)[1],
                ledger=ledger,
                manual_max_per_day=1,
                logger=lambda level, message, **fields:
                    logs.append((level, message, fields)),
            )
            watcher.poll_once()

        self.assertEqual(client.points_spent, 0)
        self.assertEqual(len(published), 4)
        self.assertEqual(watcher.stats["manual_budget_hit"], 0)
        self.assertTrue(any("already paid" in message for _l, message, _f in logs), logs)


class TestTheBalanceLogIsReadWithTheRealFieldNames(unittest.TestCase):
    """The field names in the balance log, pinned to what the account returns.

    points_audit.py was written to stop this project guessing at API shapes, and
    its first version guessed: it looked for ("amount", "points", "delta",
    "change", "value", "quantity"), the endpoint returns none of those, so every
    row printed +0. The tool reported that nothing had been spent while fifteen
    points were gone -- a confident wrong answer, which is worse than no tool.

    The real shape, captured from the live account:

        created_at · delta_total · delta_subscription · delta_extra
        id · kind · metadata · reason · user_email · user_id

    where `kind` is one of raw_unlock_part / unlock_bulk / unlock, and `reason`
    carries the container id and path, so it is unique per row.
    """

    def setUp(self):
        import importlib.util
        import pathlib

        path = pathlib.Path(__file__).resolve().parent.parent / "tools" / "points_audit.py"
        spec = importlib.util.spec_from_file_location("points_audit", path)
        self.audit = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.audit)

    def test_delta_total_is_what_gets_counted(self):
        row = {"created_at": "2026-09-27T11:06:47", "kind": "raw_unlock_part",
               "reason": "raw_unlock_part:353:353.zip/Facebook_BF.7z/F",
               "delta_total": -1, "delta_subscription": -1, "delta_extra": 0}
        self.assertEqual(self.audit.amount_of(row), (-1, True))

    def test_the_fields_the_first_version_looked_for_are_not_there(self):
        # The guard against re-introducing the guess: if someone adds these back
        # as fallbacks, a real row would match the wrong one.
        for guessed in ("amount", "points", "delta", "change", "quantity"):
            self.assertNotIn(guessed, self.audit.AMOUNT_KEYS)
        self.assertEqual(self.audit.AMOUNT_KEYS[0], "delta_total")

    def test_an_unrecognised_row_is_unknown_not_zero(self):
        # Counting an unknown as 0 is exactly how the false reading happened.
        value, known = self.audit.amount_of({"created_at": "x", "kind": "something_new"})
        self.assertEqual(value, 0)
        self.assertFalse(known, "a row with no readable amount must not count as zero")

    def test_a_zero_delta_is_still_a_known_zero(self):
        # unlock_bulk:2000 really did come back as 0, so 0 and unknown must not
        # be the same thing.
        self.assertEqual(self.audit.amount_of({"delta_total": 0}), (0, True))

    def test_the_spend_kinds_seen_on_the_account_are_explained(self):
        # raw_unlock_part is what a raw_files approval does -- the thing this
        # platform is about to spend on -- so it must not read as a mystery.
        self.assertIn("raw_unlock_part", self.audit.KIND_MEANING)
        self.assertIn("unlock_bulk", self.audit.KIND_MEANING)


class TestTheDeliberateSingleUnlock(unittest.TestCase):
    """tools/unlock_once.py -- spend one point on purpose, and see what came back.

    Built because one thing about unlocking cannot be reasoned out: what the
    response CONTAINS for a raw-file part. The balance log proves the operation
    exists and costs one point (`kind=raw_unlock_part`), but not whether it
    returns a record with an id, file content, or a download reference -- and
    `_feed_back` is written for records with ids, so anything else means the
    point is spent and nothing is ingested.

    The tool exists so that is discovered deliberately rather than by an
    approval quietly producing nothing.
    """

    def setUp(self):
        import importlib.util
        import pathlib

        path = pathlib.Path(__file__).resolve().parent.parent / "tools" / "unlock_once.py"
        spec = importlib.util.spec_from_file_location("unlock_once", path)
        self.tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.tool)

    def test_a_password_in_the_response_is_never_printed(self):
        lines = "\n".join(self.tool.shape({"username": "j.doe", "password": "hunter2"}))
        self.assertIn("j.doe", lines)
        self.assertNotIn("hunter2", lines)
        self.assertIn("<hidden>", lines)

    def test_a_secret_nested_inside_a_list_is_still_hidden(self):
        # The shape walker recurses, so redaction has to recurse with it.
        response = {"items": [{"id": "x", "password": "hunter2", "content": "line of a file"}]}
        lines = "\n".join(self.tool.shape(response))
        self.assertNotIn("hunter2", lines)
        self.assertNotIn("line of a file", lines)
        self.assertIn("id", lines)

    def test_the_structure_is_described_not_just_the_values(self):
        # This is what a mapping gets written from: names, types, sizes.
        lines = "\n".join(self.tool.shape({"items": [{"id": "a"}, {"id": "b"}],
                                           "run_id": 204997}))
        self.assertIn("list of 2", lines)
        self.assertIn("run_id", lines)
        self.assertIn("204997", lines)

    def test_without_the_flag_nothing_is_sent(self):
        # The whole safety property of the tool. If this regresses, running it to
        # look at the plan spends a point.
        import contextlib
        import io

        argv = ["unlock_once.py", "--run", "204997", "--search", "94.231.199.98"]
        with tempfile.TemporaryDirectory() as tmp:
            env = {"LEAKRADAR_TOKEN": "tok",
                   "LEAKRADAR_LEDGER": os.path.join(tmp, "spent.json")}
            old_argv, old_env = sys.argv, dict(os.environ)
            sys.argv = argv
            os.environ.update(env)
            buffer = io.StringIO()
            try:
                with contextlib.redirect_stdout(buffer):
                    code = self.tool.main()
            finally:
                sys.argv = old_argv
                os.environ.clear()
                os.environ.update(old_env)
        self.assertEqual(code, 0)
        self.assertIn("DRY RUN", buffer.getvalue())
        self.assertIn("no point was spent", buffer.getvalue())

    def test_every_tool_that_prints_a_record_shares_one_secret_list(self):
        # A field hidden by one tool and printed by the next is the same leak
        # with extra steps -- so there must be exactly one list, not a copy per
        # tool. Written as an identity check, because a copy that happens to
        # agree today is what drifts tomorrow.
        import importlib.util
        import pathlib
        import re

        from leakradar.redact_log import NEVER_PRINT as CANONICAL

        tools = pathlib.Path(__file__).resolve().parent.parent / "tools"
        printers = ("inspect_run.py", "preview_messages.py", "unlock_once.py")
        for name in printers:
            path = tools / name
            with self.subTest(tool=name):
                source = path.read_text("utf-8")
                self.assertIsNone(
                    re.search(r"^NEVER_PRINT\s*=", source, re.M),
                    f"{name} defines its own copy of NEVER_PRINT; import it from "
                    "leakradar.redact_log instead",
                )
                spec = importlib.util.spec_from_file_location(
                    name.replace(".py", "") + "_probe", path)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                self.assertIs(module.NEVER_PRINT, CANONICAL,
                              f"{name} is not using the shared list")

    def test_no_layout_of_a_stealer_file_leaks_a_password_through_the_shape(self):
        # inspect_part.py handles 31 KB of plaintext credentials in order to
        # describe the format. Both layouts a stealer log uses are checked,
        # because the masking has to hold for whichever this account's files use.
        import importlib.util
        import pathlib

        path = (pathlib.Path(__file__).resolve().parent.parent
                / "tools" / "inspect_part.py")
        spec = importlib.util.spec_from_file_location("inspect_part", path)
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)

        secrets = ("Sup3rS3cret!", "Hunter2Pass", "g.abdlatif", "someone@x.com")
        lines = [
            "SOFT: Chrome 118",
            "URL: https://vpn.94.231.199.98/login",
            "USER: g.abdlatif",
            "PASS: Sup3rS3cret!",
            "https://vpn.94.231.199.98/login:g.abdlatif:Sup3rS3cret!",
            "https://other.example/login:someone@x.com:Hunter2Pass",
        ]
        for line in lines:
            rendered = tool.skeleton(line, "94.231.199.98", ":")
            for secret in secrets:
                with self.subTest(line=line[:40], secret=secret):
                    self.assertNotIn(secret, rendered)

    def test_the_monitored_value_itself_is_shown_because_it_is_ours(self):
        # The one literal the tool prints. Without it the output cannot be used
        # to locate the match, which is the whole point.
        import importlib.util
        import pathlib

        path = (pathlib.Path(__file__).resolve().parent.parent
                / "tools" / "inspect_part.py")
        spec = importlib.util.spec_from_file_location("inspect_part2", path)
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        rendered = tool.skeleton("URL: https://vpn.94.231.199.98/login",
                                 "94.231.199.98", ":")
        self.assertIn("94.231.199.98", rendered)

    def test_reading_a_part_back_cannot_bill(self):
        # inspect_part.py must never spend: it calls raw_part without approval,
        # so auto_unlock is not sent and the provider returns the part only if it
        # is already paid for.
        client = LeakRadarClient("tok", dry_run=False, opener=fake_opener({
            "GET /search/raw/part": {"text": "x", "seq": 4},
        }))
        client.raw_part(215414, "a/b.txt", 4)
        self.assertEqual(client.points_spent, 0)
        self.assertNotIn("auto_unlock", client._opener.urls[-1])

    def test_approving_from_the_command_line_needs_an_explicit_yes(self):
        # Adding the label IS the approval, and on a locked entry it spends a
        # point. A tool that could do it as a side effect of listing would be a
        # worse version of the button it replaces.
        import importlib.util
        import pathlib

        path = (pathlib.Path(__file__).resolve().parent.parent / "tools" / "approve.py")
        source = path.read_text("utf-8")
        self.assertIn('"--yes"', source)
        self.assertIn("Nothing was changed", source)
        # The write calls must be behind the flag, not before it.
        write_at = source.index("add_label(")
        guard_at = source.index("if not args.yes:")
        self.assertLess(guard_at, write_at,
                        "the label is written before --yes is checked")

    def test_the_cost_probe_in_the_approval_tool_cannot_bill(self):
        # It calls raw_part WITHOUT approval, so auto_unlock is never sent.
        import pathlib

        source = (pathlib.Path(__file__).resolve().parent.parent
                  / "tools" / "approve.py").read_text("utf-8")
        self.assertIn("client.raw_part(container_id, entry_path, seq)", source)
        self.assertNotIn("approved=True", source)

    def test_the_shape_verdict_knows_the_raw_mapping_exists(self):
        # inspect_run.py's verdict checked only url/username and declared
        # everything else unhandled. That was right until the raw_files mapping
        # landed, and then the tool kept telling the operator "a mapping for this
        # dataset is needed" about a dataset that had one. A stale diagnostic is
        # worse than none, because it is believed.
        import pathlib

        source = (pathlib.Path(__file__).resolve().parent.parent
                  / "tools" / "inspect_run.py").read_text("utf-8")
        self.assertNotIn("The leakradar normalizer CANNOT handle this shape", source)
        self.assertIn("normalize_raw_file_record", source)
        self.assertIn("normalize_credential_record", source)

    def test_a_raw_file_unlock_is_expected_to_return_content_so_content_is_covered(self):
        # A raw-file unlock is expected to return file content, and a line of a
        # passwords file IS the credential. If these are not held back, the one
        # tool built to look at that response prints it into a terminal.
        from leakradar.redact_log import NEVER_PRINT

        for key in ("content", "data", "body", "text", "line", "raw_line"):
            self.assertIn(key, NEVER_PRINT)


class TestTheRawPartEndpointAimsExactly(unittest.TestCase):
    """`GET /search/raw/part` -- one approval, one specific line.

    Verified against /openapi.json (LeakRadar.io API 1.0.0):

        container_id   query  REQUIRED  integer
        entry_path     query  REQUIRED  string
        seq            query  REQUIRED  integer
        trim_overlap   query  optional  boolean  default False
        overlap_chars  query  optional  integer  default 256
        auto_unlock    query  optional  boolean  default False

    This settles something that looked like a hard limitation. Sending a raw hit
    to `/notification_runs/{id}/leaks/unlock` returned 400, and that endpoint can
    only narrow by a `search` string -- which for a raw hit is our monitored
    value, matched by every other hit in the same file. So one point bought one
    of several. The conclusion drawn from that was that raw hits are not
    addressable. Wrong: they are, by exactly the triple the item already carries.
    The limitation was the endpoint, not the data.
    """

    RAW_ROUTE = "GET /search/raw/part"

    def _client(self, response=None, dry_run=False):
        return LeakRadarClient("tok", dry_run=dry_run, opener=fake_opener({
            # A real stanza block, because the watcher now parses it. The
            # previous fixture was a single unstructured line, which parsed to
            # nothing -- so these tests would have passed while the parse failed.
            self.RAW_ROUTE: response if response is not None else {
                "container_id": "215414",
                "entry_path": "dump.bin/RU_X_22.09.2026/All Passwords.txt",
                "seq": 4, "offset": 0, "censored": False,
                "text": STEALER_BLOCK,
            },
        }))

    def test_the_triple_is_read_out_of_meta(self):
        self.assertEqual(
            ApprovalWatcher._raw_target(RAW_EVENT),
            (215414, "dump.bin/RU_X_22.09.2026/All Passwords.txt", 4),
        )

    def test_an_incomplete_triple_is_none_not_a_partial_call(self):
        # A call missing one of the three is rejected by the API, or worse,
        # answered about a different part.
        self.assertIsNone(ApprovalWatcher._raw_target(RAW_EVENT_NO_PART))
        self.assertIsNone(ApprovalWatcher._raw_target({"meta": {"container_id": 1}}))
        self.assertIsNone(ApprovalWatcher._raw_target(None))

    def test_auto_unlock_is_not_sent_without_approval(self):
        # Without it the call returns the part only if already unlocked, and
        # never bills -- so the same method is both the free re-read and the paid
        # first read, and the paid one cannot be reached by accident.
        client = self._client()
        client.raw_part(215414, "a/b.txt", 4)
        sent = client._opener.urls[-1]
        self.assertNotIn("auto_unlock", sent)
        self.assertEqual(client.points_spent, 0)

    def test_an_approved_call_sends_the_exact_triple_and_bills_one(self):
        client = self._client()
        client.raw_part(215414, "dump.bin/RU_X_22.09.2026/All Passwords.txt", 4,
                        approved=True)
        sent = client._opener.urls[-1]
        self.assertIn("container_id=215414", sent)
        self.assertIn("seq=4", sent)
        self.assertIn("auto_unlock=true", sent)
        # The path is url-encoded, so assert on a distinctive encoded fragment
        # rather than the raw string.
        self.assertIn("All+Passwords.txt", sent.replace("%20", "+"))
        self.assertEqual(client.points_spent, 1)

    def test_a_free_re_read_is_not_counted_as_a_spend(self):
        client = self._client()
        client.raw_part(215414, "a/b.txt", 4, approved=True, expect_free=True)
        self.assertEqual(client.points_spent, 0)

    def test_dry_run_sends_nothing_and_reports_what_it_would_send(self):
        client = self._client(dry_run=True)
        result = client.raw_part(215414, "a/b.txt", 4, approved=True)
        self.assertTrue(result["dry_run"])
        self.assertEqual(client.points_spent, 0)
        self.assertEqual(result["would_request"]["path"], "/search/raw/part")
        self.assertEqual(result["would_request"]["seq"], 4)

    def test_an_already_unlocked_entry_is_read_free_and_never_billed(self):
        # Measured on the live account: ONE point unlocks the whole entry, so
        # blocks 4, 10 and 16 of the same file are all free after one purchase.
        # The watcher therefore asks without auto_unlock first -- a call that
        # cannot bill -- instead of trusting the provider not to charge twice.
        logs, published = [], []
        client = self._client()
        with tempfile.TemporaryDirectory() as tmp:
            watcher = ApprovalWatcher(
                opencti=FakeOpenCTI([]), client=client, events=lambda _id: RAW_EVENT,
                publish=lambda m: (published.append(m), True)[1],
                ledger=SpendLedger(os.path.join(tmp, "spent.json")),
                logger=lambda level, message, **f: logs.append((level, message, f)),
            )
            watcher._handle(entity(event_id="ev-raw-1"))
        self.assertEqual(client.points_spent, 0)
        self.assertNotIn("auto_unlock", " ".join(client._opener.urls))
        self.assertNotIn("leaks/unlock", " ".join(client._opener.urls))
        self.assertEqual(len(published), 4)
        self.assertTrue(any("already unlocked" in m for _l, m, _f in logs), logs)

    def test_a_locked_entry_is_paid_for_exactly_once(self):
        # The free probe fails, so the paid call runs -- with auto_unlock, through
        # the raw endpoint, and billed once.
        calls = {"n": 0}
        block = STEALER_BLOCK

        def opener(request, timeout=None):  # noqa: ANN001
            calls["n"] += 1
            client_opener_urls.append(request.full_url)
            if "auto_unlock" not in request.full_url:
                raise urllib.error.HTTPError(request.full_url, 403, "Forbidden", {}, None)
            return FakeResponse(json.dumps({
                "container_id": "215414", "seq": 4,
                "entry_path": "dump.bin/RU_X_22.09.2026/All Passwords.txt",
                "text": block,
            }).encode())

        client_opener_urls: list[str] = []
        opener.calls = []
        opener.urls = client_opener_urls
        client = LeakRadarClient("tok", dry_run=False, opener=opener)
        published, logs = [], []
        with tempfile.TemporaryDirectory() as tmp:
            watcher = ApprovalWatcher(
                opencti=FakeOpenCTI([]), client=client, events=lambda _id: RAW_EVENT,
                publish=lambda m: (published.append(m), True)[1],
                ledger=SpendLedger(os.path.join(tmp, "spent.json")),
                logger=lambda level, message, **f: logs.append((level, message, f)),
            )
            self.assertTrue(watcher._handle(entity(event_id="ev-raw-1")))
        self.assertEqual(client.points_spent, 1)
        self.assertTrue(any("auto_unlock=true" in u for u in client_opener_urls))
        self.assertEqual(len(published), 4)

    def test_a_second_block_of_a_paid_entry_is_recognised_by_the_ledger(self):
        # The ledger keys by ENTRY now. Keyed per part, approving block 10 after
        # buying block 4 would find no record and spend a second point.
        with tempfile.TemporaryDirectory() as tmp:
            ledger = SpendLedger(os.path.join(tmp, "spent.json"))
            key = ApprovalWatcher._entry_key(
                215414, "dump.bin/RU_X_22.09.2026/All Passwords.txt")
            ledger.record(key, "done", mode="manual")
            client = self._client()
            published = []
            watcher = ApprovalWatcher(
                opencti=FakeOpenCTI([]), client=client,
                events=lambda _id: {**RAW_EVENT, "meta": {**RAW_EVENT["meta"], "seq": 10}},
                publish=lambda m: (published.append(m), True)[1],
                ledger=ledger, logger=lambda *a, **k: None,
            )
            watcher._handle(entity(event_id="ev-raw-1"))
        self.assertEqual(client.points_spent, 0)
        self.assertEqual(len(published), 4)

    def test_the_unlocked_part_keeps_the_link_to_our_asset(self):
        # The part carries the content but, like the locked version, nothing that
        # names the monitored value. Losing it means the republished record
        # matches no asset and is dropped -- after being paid for.
        published = []
        client = self._client()
        with tempfile.TemporaryDirectory() as tmp:
            watcher = ApprovalWatcher(
                opencti=FakeOpenCTI([]), client=client, events=lambda _id: RAW_EVENT,
                publish=lambda m: (published.append(m), True)[1],
                ledger=SpendLedger(os.path.join(tmp, "spent.json")),
                logger=lambda *a, **k: None,
            )
            watcher._handle(entity(event_id="ev-raw-1"))
        # Four stanzas in the block name our asset, so one point yields four
        # credential events -- not one copy of the block.
        self.assertEqual(len(published), 4)
        message = published[0]
        self.assertEqual(message["notification_value"], "94.231.199.98")
        self.assertEqual(message["dataset"], "stealer_logs")
        self.assertTrue(message["unlocked"])
        self.assertEqual(message["seq"], 4)
        self.assertNotIn("text", message)

    def test_a_missing_monitored_value_is_an_error_not_a_silent_drop(self):
        starved = {**RAW_EVENT,
                   "meta": {k: v for k, v in RAW_EVENT["meta"].items()
                            if k != "monitored_value"}}
        logs, published = [], []
        client = self._client()
        with tempfile.TemporaryDirectory() as tmp:
            watcher = ApprovalWatcher(
                opencti=FakeOpenCTI([]), client=client, events=lambda _id: starved,
                publish=lambda m: (published.append(m), True)[1],
                ledger=SpendLedger(os.path.join(tmp, "spent.json")),
                logger=lambda level, message, **f: logs.append((level, message, f)),
            )
            watcher._handle(entity(event_id="ev-raw-1"))
        self.assertTrue([e for e in logs if e[0] == "error"], logs)
        # NOTHING is published: without the monitored value the block cannot be
        # narrowed to our stanzas, and publishing it whole would archive hundreds
        # of other people's credentials. The error is the deliverable here.
        self.assertEqual(published, [])

    def test_the_cost_preview_and_the_unlocked_list_are_free(self):
        client = LeakRadarClient("tok", dry_run=False, opener=fake_opener({
            "GET /raw/download/preview": {"cost": 1, "already_unlocked": False},
            "GET /profile/raw/unlocked-parts": [{"container_id": 353, "seq": 1}],
            "GET /search/raw/parts": [{"seq": 1}, {"seq": 2}],
        }))
        client.preview_raw_cost(container_id=215414, entry_path="a/b.txt")
        client.unlocked_parts()
        client.raw_parts(215414, "a/b.txt")
        self.assertEqual(client.points_spent, 0)

    def test_a_meaningless_preview_is_refused_rather_than_sent(self):
        client = LeakRadarClient("tok", dry_run=False, opener=fake_opener({}))
        with self.assertRaises(LeakRadarError):
            client.preview_raw_cost()


# Reproduced from the shape tools/inspect_part.py read off the real file:
# blank-separated stanzas of SOFT / URL / USER / PASS. The real block had 217
# stanzas and 4 of them named the monitored asset; this has 5 and 4.
STEALER_BLOCK = "\n".join([
    "SOFT: Google [Chrome] Default", "URL: https://other.example/login",
    "USER: bystander", "PASS: Ln6Enough99!", "",
    "SOFT: Google [Chrome] Default", "URL: http://94.231.199.98/",
    "USER: g.abdlatif", "PASS: Zq", "",
    "SOFT: Google [Chrome] Default", "URL: http://94.231.199.98/",
    "USER: admin.panel1", "PASS: Qx7v", "",
    "SOFT: Microsoft [Edge] Default", "URL: http://94.231.199.98/",
    "USER: netadmin01", "PASS: Wm3k", "",
    "SOFT: Google [Chrome] Default", "URL: http://94.231.199.98/",
    "USER: operator01", "PASS: Jp9", "",
])

# Chosen so none is a substring of a username, a url or a software string in the
# block. An earlier version used "ab", which is inside "g.abdlatif", so the
# no-leak assertion fired on the fixture instead of on a leak. The LENGTHS are
# the ones measured in the real part: 2, 4, 4, 3.
PASSWORDS_IN_BLOCK = ("Ln6Enough99!", "Zq", "Qx7v", "Wm3k", "Jp9")


class TestTheStealerBlockParser(unittest.TestCase):
    """Parsing 31 KB of plaintext down to the few lines that concern us.

    The format is not guessed: tools/inspect_part.py read it off the real part --
    1,166 lines, 217 blank-separated stanzas, labels pass 217 / soft 217 /
    user 216 / url 214, and 4 lines naming the monitored asset.

    Two properties matter more than the parsing itself:
      * no password value ever appears in the output, and
      * only the stanzas naming our asset come out -- the other 213 are other
        people's credentials, which we have no business storing.
    """

    def test_only_our_stanzas_come_out(self):
        records = credentials_matching(STEALER_BLOCK, "94.231.199.98")
        self.assertEqual(len(records), 4)
        self.assertFalse(any("bystander" in str(r) for r in records),
                         "a stranger's credential was included")

    def test_no_password_value_survives_in_any_field(self):
        records = credentials_matching(STEALER_BLOCK, "94.231.199.98")
        blob = json.dumps(records)
        for password in PASSWORDS_IN_BLOCK:
            with self.subTest(password=password):
                self.assertNotIn(password, blob)

    def test_the_fact_and_the_weakness_are_kept(self):
        # 'a 2-character password on our own host' is the sentence an analyst
        # needs, and it cannot be said without the length.
        records = credentials_matching(STEALER_BLOCK, "94.231.199.98")
        by_user = {r["username"]: r for r in records}
        self.assertTrue(by_user["g.abdlatif"]["has_password"])
        self.assertEqual(by_user["g.abdlatif"]["password_length"], 2)
        self.assertEqual(by_user["g.abdlatif"]["password_strength"], 0)
        self.assertEqual(by_user["g.abdlatif"]["url"], "http://94.231.199.98/")
        self.assertEqual(by_user["g.abdlatif"]["host"], "94.231.199.98")

    def test_the_strength_scale_separates_trivial_from_strong(self):
        # A scale that rated everything the same would make the escalation
        # meaningless, which is the mistake the risk engine already made once.
        self.assertEqual(password_strength(""), 0)
        for trivial in ("ab", "1234", "abc", "root"):
            self.assertEqual(password_strength(trivial), 0, trivial)
        self.assertGreaterEqual(password_strength("Sup3rS3cret!"), 3)
        self.assertGreater(password_strength("Passw0rd"), password_strength("1234"))

    def test_a_stanza_missing_a_field_does_not_shift_the_others(self):
        # The real block had 214 urls to 217 passwords, so some stanza is
        # incomplete. Reading fixed groups of four lines would misalign every
        # stanza after it -- attaching one person's password to another's account.
        block = "\n".join([
            "SOFT: Chrome", "URL: http://94.231.199.98/", "PASS: ab", "",
            "SOFT: Chrome", "URL: http://94.231.199.98/", "USER: second",
            "PASS: wxyz", "",
        ])
        records = credentials_matching(block, "94.231.199.98")
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["username"], "")
        self.assertEqual(records[1]["username"], "second")
        self.assertEqual(records[1]["password_length"], 4)

    def test_a_block_in_an_unknown_format_yields_nothing_visibly(self):
        summary = summarize_block("some,csv,file\nwith,no,labels\n")
        self.assertEqual(summary["stanzas_with_url"], 0)
        self.assertGreater(summary["unlabelled_lines"], 0)

    def test_an_empty_needle_matches_nothing_rather_than_everything(self):
        # Guarding the obvious catastrophe: an empty monitored value must not
        # return all 217 stanzas.
        self.assertEqual(credentials_matching(STEALER_BLOCK, ""), [])
        self.assertEqual(credentials_matching(STEALER_BLOCK, "   "), [])


class TestTheUnlockedBlockIsNeverPublished(unittest.TestCase):
    """What leaves the watcher after a point is spent.

    The block must not reach RabbitMQ: from there it goes to the MinIO archive,
    and nothing in the pipeline's redaction caught a field named `text`. So the
    watcher publishes structured credentials and never the block.
    """

    def _run(self, text, event=None):
        self.logs, self.published = [], []
        client = LeakRadarClient("tok", dry_run=False, opener=fake_opener({
            "GET /search/raw/part": {
                "container_id": "215414",
                "entry_path": "dump.bin/RU_X_22.09.2026/All Passwords.txt",
                "seq": 4, "offset": 0, "trim_overlap": True, "overlap_chars": 256,
                "censored": False, "text": text,
            },
        }))
        with tempfile.TemporaryDirectory() as tmp:
            watcher = ApprovalWatcher(
                opencti=FakeOpenCTI([]), client=client,
                events=lambda _id: event if event is not None else RAW_EVENT,
                publish=lambda m: (self.published.append(m), True)[1],
                ledger=SpendLedger(os.path.join(tmp, "spent.json")),
                logger=lambda level, message, **f: self.logs.append((level, message, f)),
            )
            watcher._handle(entity(event_id="ev-raw-1"))
        return client

    def test_one_point_becomes_one_event_per_matching_credential(self):
        self._run(STEALER_BLOCK)
        self.assertEqual(len(self.published), 4)
        self.assertEqual({m["url"] for m in self.published}, {"http://94.231.199.98/"})

    def test_the_block_itself_is_never_on_the_queue(self):
        self._run(STEALER_BLOCK)
        blob = json.dumps(self.published)
        for password in PASSWORDS_IN_BLOCK:
            self.assertNotIn(password, blob)
        for field in ("text", "content", "body"):
            self.assertFalse(any(field in m for m in self.published),
                             f"{field} reached the queue")

    def test_each_record_keeps_the_way_back_to_the_source(self):
        self._run(STEALER_BLOCK)
        first = self.published[0]
        self.assertEqual(first["container_id"], "215414")
        self.assertEqual(first["seq"], 4)
        self.assertIn("All Passwords.txt", first["entry_path"])
        self.assertEqual(first["notification_value"], "94.231.199.98")
        self.assertEqual(first["notification_run_id"], "204997")
        self.assertTrue(first["unlocked"])
        # Published as a credential, because that is what it now is.
        self.assertEqual(first["dataset"], "stealer_logs")

    def test_ids_are_distinct_so_dedup_keeps_all_four(self):
        self._run(STEALER_BLOCK)
        ids = [m["id"] for m in self.published]
        self.assertEqual(len(set(ids)), 4, ids)

    def test_a_block_that_does_not_parse_is_an_error_not_silence(self):
        # Zero stanzas reads as "no credentials found", which sounds like good
        # news. It means the format changed and a paid block was wasted.
        self._run("")
        self.assertEqual(self.published, [])
        self.assertTrue([e for e in self.logs if e[0] == "error"], self.logs)

    def test_without_a_monitored_value_nothing_is_published_at_all(self):
        # NOT "publish everything": that would archive 213 strangers' credentials.
        starved = {**RAW_EVENT,
                   "meta": {k: v for k, v in RAW_EVENT["meta"].items()
                            if k != "monitored_value"}}
        self._run(STEALER_BLOCK, event=starved)
        self.assertEqual(self.published, [])
        self.assertTrue([e for e in self.logs if e[0] == "error"], self.logs)

    def test_a_part_already_paid_for_is_re_read_free_through_its_own_endpoint(self):
        # The path an operator reaches FIRST, and it was broken.
        # tools/unlock_once.py writes the ledger under `container:entry_path:seq`,
        # which is exactly the item id stored as meta.leakradar_id -- so a part
        # paid for from the command line is found as already-paid here, and was
        # then sent to the CREDENTIAL endpoint: the same call that returns 400 for
        # a raw run. A block already paid for would have yielded nothing.
        logs, published = [], []
        client = LeakRadarClient("tok", dry_run=False, opener=fake_opener({
            "GET /search/raw/part": {
                "container_id": "215414", "seq": 4,
                "entry_path": "dump.bin/RU_X_22.09.2026/All Passwords.txt",
                "text": STEALER_BLOCK,
            },
        }))
        with tempfile.TemporaryDirectory() as tmp:
            ledger = SpendLedger(os.path.join(tmp, "spent.json"))
            # Exactly what unlock_once.py records.
            ledger.record(RAW_EVENT["meta"]["leakradar_id"], "done", mode="manual")
            watcher = ApprovalWatcher(
                opencti=FakeOpenCTI([]), client=client, events=lambda _id: RAW_EVENT,
                publish=lambda m: (published.append(m), True)[1],
                ledger=ledger,
                logger=lambda level, message, **f: logs.append((level, message, f)),
            )
            watcher._handle(entity(event_id="ev-raw-1"))

        # Free, and through the raw endpoint -- never the one that 400s.
        self.assertEqual(client.points_spent, 0)
        self.assertIn("/search/raw/part", client._opener.urls[-1])
        self.assertNotIn("auto_unlock", client._opener.urls[-1])
        self.assertNotIn("leaks/unlock", " ".join(client._opener.urls))
        # And the four credentials still come out.
        self.assertEqual(len(published), 4)
        self.assertTrue(any("already paid" in message for _l, message, _f in logs), logs)

    def test_a_block_that_parses_but_names_nothing_of_ours_warns(self):
        block = "\n".join(["SOFT: Chrome", "URL: https://other.example/",
                           "USER: someone", "PASS: whatever", ""])
        self._run(block)
        self.assertEqual(self.published, [])
        self.assertTrue([e for e in self.logs if e[0] == "warn"], self.logs)


if __name__ == "__main__":
    unittest.main(verbosity=2)
