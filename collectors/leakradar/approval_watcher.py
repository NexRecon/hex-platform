"""Stage two -- spend a point, but only when a human said so.

HOW APPROVAL REACHES US
-----------------------
OpenCTI has no button that can call back into this platform, so the approval
is expressed the way OpenCTI already knows how: a label.

    1. A locked leak arrives in OpenCTI as a Report, labelled `locked` and
       `risk:<level>` (the connector already does this -- tags become labels).
    2. The operator opens it, decides it is worth a point, and adds the label
       `unlock-approved`.
    3. This watcher notices, resolves the Report back to the LeakRadar record,
       spends exactly one point, and re-feeds the full credential through the
       normal pipeline so the event is updated in place.
    4. The label is swapped to `unlock-done` so it is visibly handled.

WHY THE BOOKKEEPING IS HEAVIER THAN IT LOOKS
--------------------------------------------
Points are real money and the failure that matters is paying twice. If the
unlock succeeds and the label swap then fails -- network blip, permissions,
restart -- the next pass would see `unlock-approved` still set and pay again.

So the spend is recorded BEFORE it is attempted and confirmed after, in a
store that survives restarts. The label is the operator's intent; the ledger
is the record of what was actually bought. They are not the same thing and
must not share one source of truth.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from .client import LeakRadarClient, LeakRadarError, PointsRefused, _as_list

APPROVED_LABEL = "unlock-approved"
DONE_LABEL = "unlock-done"
FAILED_LABEL = "unlock-failed"
AUTO_LABEL = "unlock-auto"
# A rehearsal must not look like a purchase. While DRY_RUN is on nothing is
# billed, and labelling the report `unlock-done` made a rehearsed unlock
# indistinguishable from a real one -- in OpenCTI, where the label is the only
# record an operator sees. This says what actually happened.
DRY_RUN_LABEL = "unlock-dry-run"
DEFAULT_LEDGER = "/var/lib/leakradar/spent.json"

# The narrow auto-unlock rule.
#
# Points renew daily and do NOT roll over, so a day with no decision is a day
# of wasted allowance. But "use them or lose them" is a bad reason to spend on
# the wrong thing, so the rule is deliberately the narrowest case where the
# answer is never in doubt: OUR OWN employee's credential, on an asset we
# monitor, already scored critical.
#
# Everything else -- customers, suppliers, anything not touching our estate --
# waits for a human, however many points are left.
AUTO_REQUIRED_LABELS = ("category:employees", "asset-match")
AUTO_MIN_LEVEL = "critical"


class SpendLedger:
    """Which LeakRadar ids this platform has already paid to unlock.

    Append-only. An entry means 'a point was committed for this id' -- it is
    written before the call, so a crash mid-unlock leaves the id marked and the
    operator can check /profile/unlocked rather than risk paying twice.
    """

    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self._entries: dict[str, dict] = {}
        try:
            self._entries = json.loads(self.path.read_text("utf-8"))
        except FileNotFoundError:
            self._entries = {}
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError("spend ledger unreadable; refusing to assume no prior spending") from exc
        if not isinstance(self._entries, dict) or any(not isinstance(v, dict) for v in self._entries.values()):
            raise RuntimeError("invalid spend ledger; manual reconciliation required")

    def __contains__(self, leak_id: str) -> bool:
        return leak_id in self._entries

    def get(self, leak_id: str) -> dict | None:
        return self._entries.get(leak_id)

    def record(self, leak_id: str, state: str, **fields: Any) -> None:
        entry = self._entries.setdefault(leak_id, {})
        entry.update(state=state, at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **fields)
        self._flush()

    def spent_today(self, mode: str = "auto", today: str = "") -> int:
        """How many points this mode has already committed today.

        Counts `committed` as well as `done`: a commit that never completed may
        still have been billed, so it must count against the budget. Erring the
        other way would let a run of failures spend the day's allowance.
        """
        today = today or time.strftime("%Y-%m-%d", time.gmtime())
        return sum(
            1
            for entry in self._entries.values()
            if entry.get("mode") == mode
            and str(entry.get("at", "")).startswith(today)
            and entry.get("state") in ("committed", "done", "unknown", "paid-but-censored")
        )

    def _flush(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._entries, indent=2), "utf-8")
            tmp.replace(self.path)
        except OSError as exc:
            # This one IS serious: without the ledger we can double-spend.
            raise RuntimeError("spend ledger could not be persisted; refusing to continue") from exc

    def has_paid_without_content(self) -> bool:
        return any(e.get("state") == "paid-but-censored" for e in self._entries.values())


def label_filter(*label_ids: str) -> dict:
    """pycti 6.x FilterGroup form. Takes label IDs, NOT label text.

    THE BUG THIS SIGNATURE EXISTS TO END
    ------------------------------------
    This function used to take label text, on the documented-nowhere belief
    that "`objectLabel` is resolved server-side". It is not, on this OpenCTI.
    Measured on the live platform, against a report that demonstrably carried
    the label:

        objectLabel = 'unlock-approved'                      -> 0 results
        objectLabel = 'adac22b4-24e6-4e00-9a3c-ee4b3fc0a98f' -> 1 result

    Given text where it wants an id, the filter matches nothing and reports no
    error. So the watcher started cleanly, logged "label query verified", and
    ignored every approval ever made - for as long as it has existed. Nothing
    crashed, nothing warned, no point was spent and no evidence appeared.

    Taking IDs in the signature makes the mistake unrepeatable: a caller now
    has to resolve first, and resolution fails loudly when a label is missing.
    Use label_filter_for() unless you already hold ids.

    Several labels are ANDed: each becomes its own filter entry, because one
    entry with several values is an OR and would match far too much -- for the
    auto rule that difference is the difference between 'our employee on our
    domain' and 'any employee record at all'.
    """
    return {
        "mode": "and",
        "filters": [
            {"key": "objectLabel", "values": [label_id], "operator": "eq", "mode": "or"}
            for label_id in label_ids
        ],
        "filterGroups": [],
    }


def resolve_label_ids(octi: Any, *labels: str) -> list[str]:
    """Label text -> label id, raising rather than returning a blind filter.

    A label that cannot be resolved would silently produce a filter matching
    nothing, which is the failure this whole area is about. So it raises: a
    watcher that cannot see approvals must not look healthy.
    """
    ids = []
    for label in labels:
        found = octi.label.read(filters={
            "mode": "and",
            "filters": [{"key": "value", "values": [label]}],
            "filterGroups": [],
        }) or {}
        label_id = found.get("id")
        if not label_id:
            raise RuntimeError(
                f"the label {label!r} does not exist in OpenCTI, so a filter on it "
                "would match nothing forever. Create it (the watcher does this at "
                "startup via ensure_labels_exist) and try again."
            )
        ids.append(label_id)
    return ids


def label_filter_for(octi: Any, *labels: str) -> dict:
    """The filter for these label NAMES, resolved to ids first."""
    return label_filter(*resolve_label_ids(octi, *labels))



def external_refs(entity: dict) -> list[dict]:
    """The external references of an OpenCTI entity, whichever shape it came in.

    OpenCTI returns this field as a PLAIN LIST in some selections and as a
    {"edges": [{"node": ...}]} connection in others, and nothing documents
    which you get. Three separate places in this codebase assumed the
    connection shape:

        approve.py          crashed with AttributeError: 'list' has no 'get'
        explain_unlock.py   same assumption
        _resolve() below    same assumption, and this one runs in the WATCHER

    The last is the dangerous one: it executes when a human labels a report
    "approved", which is the exact moment the platform is about to spend a
    point. A crash there is not a broken report - it is an approval that
    silently never happens.

    Fixing the one file that happened to crash would have left the other two.
    So: one helper, used by all three, and test_external_refs.py fails if
    anyone hand-rolls the pattern again.

    Always returns a list of node dicts. Never raises.
    """
    refs = entity.get("externalReferences") or []
    if isinstance(refs, dict):
        refs = refs.get("edges") or []
    if not isinstance(refs, (list, tuple)):
        return []
    out = []
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        node = ref.get("node", ref)
        if isinstance(node, dict):
            out.append(node)
    return out


class ApprovalWatcher:
    def __init__(
        self,
        opencti: Any,
        client: LeakRadarClient,
        events: Any,
        publish: Any,
        ledger: SpendLedger,
        logger: Any = None,
        auto_unlock: bool = False,
        auto_max_per_day: int = 0,
        manual_max_per_day: int = 0,
        evidence_store: Any = None,
    ) -> None:
        self.octi = opencti          # pycti OpenCTIApiClient
        self.client = client
        self.evidence_store = evidence_store
        self.events = events         # callable(event_id) -> dict | None  (Mongo lookup)
        self.publish = publish       # callable(dict) -> bool
        self.ledger = ledger
        self.log = logger or _print_logger
        self.auto_unlock = auto_unlock
        self.auto_max_per_day = max(0, int(auto_max_per_day))
        # A ceiling on HUMAN approvals too, which the platform did not have.
        # The automatic rule was capped and the manual path was not, so the
        # expensive case was the unguarded one: label five reports, or label one
        # and forget, and the watcher spends five points on its next pass 120
        # seconds later. 0 means no ceiling (the previous behaviour).
        self.manual_max_per_day = max(0, int(manual_max_per_day))
        self.stats = {
            "approved": 0, "unlocked": 0, "already_paid": 0,
            "failed": 0, "unresolved": 0, "auto_unlocked": 0, "auto_budget_hit": 0,
            "manual_budget_hit": 0,
        }

    # --- startup ------------------------------------------------------------

    def _label_filter(self, *labels: str) -> dict:
        """Filter by these label names, resolving ids once and remembering them.

        Cached per watcher: label ids do not change while the process runs, and
        poll_once() runs every 120 seconds forever.
        """
        cache = getattr(self, "_label_id_cache", None)
        if cache is None:
            cache = self._label_id_cache = {}
        missing = [name for name in labels if name not in cache]
        if missing:
            for name, resolved in zip(missing, resolve_label_ids(self.octi, *missing)):
                cache[name] = resolved
        return label_filter(*[cache[name] for name in labels])

    def _approved_filter(self) -> dict:
        return self._label_filter(APPROVED_LABEL)

    def verify_can_see_labels(self) -> None:
        """Probe the label query once, loudly.

        `objectLabel` is an OpenCTI server-side filter key that pycti passes
        through untouched, so a rename upstream would not raise here -- it would
        return an empty list forever, and the watcher would look healthy while
        silently ignoring every approval. One probe at startup turns that into
        a crash with a message.
        """
        # This guard caught an exception and nothing else, so the failure it was
        # written for walked straight past it: a filter given label TEXT where
        # OpenCTI wants an ID returns an empty list, raises nothing, and the
        # watcher logs "verified" while being completely blind. It printed that
        # reassurance on every start for as long as the watcher has existed.
        #
        # Resolving the id IS the check now. A label that cannot be resolved
        # raises from resolve_label_ids(), and the id is logged so the thing the
        # filter actually uses is visible rather than assumed.
        try:
            label_id = resolve_label_ids(self.octi, APPROVED_LABEL)[0]
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(
                f"cannot resolve the label '{APPROVED_LABEL}' to an id: {exc}. "
                "A filter on an unresolved label matches nothing and reports no "
                "error, so the watcher would silently never find approvals. It "
                "refuses to start instead."
            ) from exc

        try:
            self.octi.stix_domain_object.list(filters=self._approved_filter(), first=1)
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(
                f"cannot query OpenCTI by label '{APPROVED_LABEL}': {exc}. "
                "The approval watcher would silently never find approvals, so it "
                "refuses to start. Check the OpenCTI version and the token's permissions."
            ) from exc
        self.log("info", "label query verified", label=APPROVED_LABEL, label_id=label_id)

    def ensure_labels_exist(self) -> None:
        """Create the labels so they can be picked from the UI dropdown rather
        than typed correctly by hand under pressure."""
        for value, colour in (
            (APPROVED_LABEL, "#f59e0b"),
            (DONE_LABEL, "#16a34a"),
            (FAILED_LABEL, "#dc2626"),
            (AUTO_LABEL, "#2563eb"),
            (DRY_RUN_LABEL, "#94a3b8"),   # grey: a rehearsal, not an outcome
        ):
            try:
                self.octi.label.read_or_create_unchecked(value=value, color=colour)
            except Exception as exc:  # noqa: BLE001
                self.log("warn", "could not pre-create label", label=value, error=str(exc))

    # --- the loop -----------------------------------------------------------

    def poll_once(self) -> int:
        entities = self.octi.stix_domain_object.list(
            filters=self._approved_filter(), first=100
        ) or []

        # SAY WHAT THE PASS SAW, ALWAYS.
        #
        # This used to log nothing when it found nothing, which made three very
        # different situations produce byte-identical output: there was no work;
        # the label query is blind and will never see any work; the watcher is
        # wedged. A report was labelled, the watcher ran, and the only evidence
        # available was an absence - which is not evidence.
        #
        # One line per pass. It is cheap, and it turns "nothing happened" into
        # a statement that can be read.
        self._passes = getattr(self, "_passes", 0) + 1
        if entities or self._passes == 1 or self._passes % 30 == 0:
            self.log("info", "approval pass", found=len(entities), pass_no=self._passes,
                     label=APPROVED_LABEL)

        spent = 0
        for entity in entities:
            self.stats["approved"] += 1
            if self._handle(entity):
                spent += 1
        spent += self._auto_pass()
        return spent

    def _manual_budget_allows(self) -> bool:
        """Is there room left in today's ceiling for human approvals?

        Checked before EACH approval rather than once per pass, because the
        ledger is what counts and it changes as the pass proceeds. A ceiling
        that were checked once could be overshot by the rest of the batch --
        which is the only failure mode that costs money here.
        """
        if self.manual_max_per_day <= 0:
            return True
        already = self.ledger.spent_today("manual")
        if already < self.manual_max_per_day:
            return True
        self.stats["manual_budget_hit"] += 1
        self.log("warn", "today's ceiling for approved unlocks is reached; NOT spending",
                 spent=already, limit=self.manual_max_per_day,
                 hint="the remaining approved reports keep their label and will be "
                      "handled tomorrow, or raise LEAKRADAR_MAX_PER_DAY")
        return False

    # --- the narrow automatic rule -----------------------------------------

    def _auto_pass(self) -> int:
        """Unlock the unambiguous case without waiting for a human.

        Runs AFTER the manual pass on purpose: a record the operator has
        already approved should be paid for as a manual decision, and should
        not consume the automatic budget.
        """
        if not self.auto_unlock or self.auto_max_per_day <= 0:
            return 0

        already = self.ledger.spent_today("auto")
        budget = self.auto_max_per_day - already
        if budget <= 0:
            self.stats["auto_budget_hit"] += 1
            self.log("info", "automatic budget for today is used up",
                     spent=already, limit=self.auto_max_per_day)
            return 0

        candidates = self.octi.stix_domain_object.list(
            filters=self._label_filter(*AUTO_REQUIRED_LABELS,
                                       f"risk:{AUTO_MIN_LEVEL}", "locked"),
            first=budget,
        ) or []

        spent = 0
        for entity in candidates:
            if spent >= budget:
                break
            leak_id, _event = self._resolve(entity)
            if not leak_id or leak_id in self.ledger:
                continue
            self.log("info", "auto-unlocking: our own employee credential on a monitored asset",
                     leak_id=leak_id, budget_left=budget - spent)
            if self._handle(entity, mode="auto", extra_label=AUTO_LABEL):
                spent += 1
                self.stats["auto_unlocked"] += 1
        return spent

    def _handle(self, entity: dict, mode: str = "manual", extra_label: str = "") -> bool:
        entity_id = entity.get("id", "")
        leak_id, event = self._resolve(entity)

        if not leak_id:
            self.stats["unresolved"] += 1
            self.log("error", "approved entity does not map to a LeakRadar record",
                     entity_id=entity_id,
                     hint="the pipeline-event-id external reference is missing or the event is gone")
            self._swap_label(entity_id, FAILED_LABEL)
            return False

        # Already bought? Then this is a re-approval, not a second purchase.
        #
        # Two keys are checked, because a point buys an ENTRY and the ledger used
        # to key per part. The legacy per-part key is still honoured so a record
        # bought before this change is not paid for twice.
        previous = self.ledger.get(leak_id)
        raw_probe = self._raw_target(event)
        if not previous and raw_probe:
            previous = (self.ledger.get(self._entry_key(*raw_probe)) or
                        self.ledger.get(self._entry_key(raw_probe[0], raw_probe[1])))
        if previous and previous.get("state") in ("committed", "unknown"):
            # A timeout/4xx or interrupted process is not permission to retry a
            # billable call. Keep the ledger for explicit reconciliation.
            self.log("warn", "billing unresolved; held for manual reconciliation", leak_id=leak_id)
            self._swap_label(entity_id, FAILED_LABEL)
            return False
        if previous and previous.get("state") == "done":
            self.stats["already_paid"] += 1
            self.log("info", "already paid for this record, not spending again",
                     leak_id=leak_id, previous=previous.get("state"))
            self._republish_already_paid(leak_id, event)
            self._swap_label(entity_id, DONE_LABEL)
            return False

        if self.ledger.has_paid_without_content():
            self.log("error", "paid-but-censored billing hold; no further purchases until reconciled")
            return False

        # A raw-file hit takes a different endpoint, and takes it EXACTLY.
        raw_target = self._raw_target(event)
        if raw_target:
            return self._handle_raw(entity_id, leak_id, event, raw_target, mode, extra_label)

        run_id, search, is_email, exactness = self._unlock_target(event)
        if not run_id:
            # Without the run there is nothing to unlock against, and guessing
            # a run would spend points on the wrong records.
            self.stats["unresolved"] += 1
            self.log("error", "no notification_run_id on this event; cannot unlock",
                     leak_id=leak_id, entity_id=entity_id,
                     hint="only leaks that arrived through a notification run can be unlocked")
            self._swap_label(entity_id, FAILED_LABEL)
            return False

        if exactness == "none":
            # Refusing is the whole point: an unfiltered unlock spends a point on
            # a record nobody looked at, and then attaches it to this event.
            self.stats["unresolved"] += 1
            self.log("error", "cannot aim the unlock at this record; NOT spending",
                     leak_id=leak_id, entity_id=entity_id, run_id=run_id,
                     hint="the event carries no account name, url or monitored value to "
                          "search on, so the point would buy an arbitrary record")
            self._swap_label(entity_id, FAILED_LABEL)
            return False

        if exactness == "asset":
            # Allowed, but never quietly: the operator must be able to tell from
            # the log that they bought one hit of several, not the one they read.
            self.log("warn", "the search term matches this asset, not this single record",
                     leak_id=leak_id, run_id=run_id, search=search,
                     note="one point buys ONE matching hit in this run, which may not be "
                          "the hit shown on the approved report")

        # The ceiling guards the call that can spend, not the approval itself.
        # Keep this after all free/already-paid exits. Otherwise a full daily
        # budget blocks recovery of evidence that the provider will return for
        # free, which is exactly when an operator most needs to re-run a fixed
        # parser without raising the financial limit.
        if mode == "manual" and not self._manual_budget_allows():
            return False

        # Commit BEFORE spending: a crash here must look like "maybe paid",
        # never like "not paid". `mode` is written now so that a crash cannot
        # let an automatic spend reappear as a manual one and escape the budget.
        self.ledger.record(leak_id, "committed", entity_id=entity_id, mode=mode,
                           run_id=run_id, aimed_at=exactness, search=search)

        try:
            result = self.client.unlock_run(
                run_id, approved=True,
                max_items=1,          # the hard rail: one approval buys one record
                search=search,
                is_email=is_email,
                reason=f"{mode} approval in OpenCTI ({entity_id})",
            )
        except PointsRefused as exc:
            self.ledger.record(leak_id, "refused", error=str(exc), mode=mode)
            self.stats["failed"] += 1
            self.log("error", "unlock refused", leak_id=leak_id, error=str(exc))
            self._swap_label(entity_id, FAILED_LABEL)
            return False
        except LeakRadarError as exc:
            # Unknown outcome: the request may or may not have been billed.
            self.ledger.record(leak_id, "unknown", error=str(exc), mode=mode)
            self.stats["failed"] += 1
            self.log("error", "unlock failed, billing state unknown - check /profile/unlocked",
                     leak_id=leak_id, error=str(exc))
            self._swap_label(entity_id, FAILED_LABEL)
            return False

        if result.get("dry_run"):
            self.ledger.record(leak_id, "dry-run", mode=mode, aimed_at=exactness)
            self.log("info", "DRY RUN: would have unlocked, nothing was billed",
                     leak_id=leak_id, mode=mode, aimed_at=exactness,
                     would_send=result.get("would_request"),
                     hint="to do it for real: set LEAKRADAR_DRY_RUN=false, then add "
                          f"'{APPROVED_LABEL}' to the report again")
            # NOT unlock-done: nothing was bought, and a label that says otherwise
            # is a lie the operator has no way to catch.
            self._swap_label(entity_id, DRY_RUN_LABEL, extra_label)
            return False

        self.ledger.record(leak_id, "done", mode=mode)
        self.stats["unlocked"] += 1
        self._feed_back(result, event, leak_id)
        # The auto label stays on the entity permanently: the operator must be
        # able to see at a glance which unlocks they chose and which the rule
        # made for them.
        self._swap_label(entity_id, DONE_LABEL, extra_label)
        self.log("info", "unlocked", leak_id=leak_id, mode=mode,
                 points_spent=self.client.points_spent)
        return True

    # --- helpers ------------------------------------------------------------

    def _resolve(self, entity: dict) -> tuple[str, dict | None]:
        """Report -> our event id -> the LeakRadar id we need to unlock."""
        event_id = ""
        for node in external_refs(entity):
            if node.get("source_name") == "pipeline-event-id":
                event_id = str(node.get("external_id") or "")
                break
        if not event_id:
            return "", None
        event = self.events(event_id)
        if not event:
            return "", None
        leak_id = str((event.get("meta") or {}).get("leakradar_id") or "")
        return leak_id, event

    @staticmethod
    def _unlock_target(event: dict | None) -> tuple[str, str, bool | None, str]:
        """What LeakRadar needs to unlock this record, AND how precisely it aims.

        Unlocking is scoped to a notification RUN plus a search filter -- there
        is no unlock-by-id -- so the run id and a term that identifies the
        record inside it both have to survive from ingest to approval.

        The fourth value is the part that was missing, and it matters because a
        point is real money:

          "record"  the term identifies this one record (an account name or a
                    url). One approval buys the record that was approved.
          "asset"   the term is our monitored asset, which several records in
                    the run also match -- every raw_files hit is like this,
                    because a file-line hit carries no account of its own. One
                    approval buys ONE of them, and not necessarily this one.
          "none"    no usable term. Unlocking would buy an arbitrary record
                    from the run. The caller must refuse.

        Before this existed, a raw_files event produced search="" and the call
        went out unfiltered: approving the third hit in a passwords file bought
        the first, and the result was fed back against the wrong event.

        Returns (run_id, search_term, is_email, exactness).
        """
        meta = (event or {}).get("meta") or {}
        run_id = str(meta.get("notification_run_id") or "")
        observables = (event or {}).get("observables", []) or []

        # An account name is the narrowest term available: a url can be shared
        # by many leaked accounts, an account name usually is not.
        for observable in observables:
            if observable.get("type") in ("email", "username"):
                value = str(observable.get("value") or "").strip()
                if value:
                    is_email = meta.get("is_email")
                    return run_id, value, (bool(is_email) if is_email is not None else None), "record"

        url = str((event or {}).get("url") or "").strip()
        if url:
            return run_id, url, None, "record"

        # raw_files used to end here, with the monitored value as a "asset"-wide
        # term, because the run-scoped endpoint can only narrow by a search
        # string and every hit in the same file matches ours. That limitation
        # belonged to the endpoint, not to the data: `GET /search/raw/part`
        # addresses a part by (container_id, entry_path, seq) -- exactly the
        # triple the item already carries -- so the aim is exact after all. The
        # raw path is taken by `_raw_target` / `raw_part()`, and this fallback is
        # only reached when those three are missing from meta.
        monitored = str(meta.get("monitored_value") or "").strip()
        if not monitored:
            for observable in observables:
                if observable.get("type") in ("ipv4", "ipv6", "domain"):
                    monitored = str(observable.get("value") or "").strip()
                    if monitored:
                        break
        if monitored:
            return run_id, monitored, None, "asset"

        return run_id, "", None, "none"

    def _handle_raw(self, entity_id: str, leak_id: str, event: dict | None,
                    target: tuple[int, str, int], mode: str, extra_label: str) -> bool:
        """Unlock one exact part of a raw file. One approval, one line.

        Kept separate from the credential path rather than folded into it: the
        two use different endpoints, bill differently (`raw_unlock_part` vs
        `unlock`), and return different shapes. The version of this file that
        tried to express both as one call is what sent a raw hit to
        `/leaks/unlock` and got a 400 back.
        """
        container_id, entry_path, seq = target

        # TRY FREE FIRST. Measured on the live account: one point unlocks the
        # whole ENTRY, not one block -- blocks 4, 10 and 16 of the same file all
        # came back with 0 points spent after a single purchase. So a block of an
        # entry that was already paid for is free, and the ledger cannot know
        # that on its own: it keys per part (`container:entry_path:seq`), and
        # approving block 10 after buying block 4 would find no record and spend.
        #
        # Without `auto_unlock` the call CANNOT bill, and it returns the block
        # only if the entry is already unlocked. So asking first is free, and it
        # removes the guesswork about the provider's billing rule entirely --
        # rather than trusting it not to charge twice.
        try:
            free = self.client.raw_part(container_id, entry_path, seq)
        except LeakRadarError:
            free = None            # locked: fall through to the paid path
        if self.part_is_readable(free):
            self.ledger.record(self._entry_key(container_id, entry_path, seq), "done",
                               entity_id=entity_id, mode=mode, via="free re-read",
                               entry_path=entry_path, container_id=container_id, seq=seq)
            self.log("info", "this part is already unlocked; read it for free",
                     leak_id=leak_id, container_id=container_id, seq=seq)
            self._feed_back_raw(free, event, leak_id)
            self._swap_label(entity_id, DONE_LABEL, extra_label)
            return False           # nothing was spent, so this is not a purchase

        if free is not None and free.get("censored"):
            # The case that used to be read as success: a masked body with text
            # in it. Logged plainly, because the difference between this and a
            # finding is the whole point of the unlock.
            self.log("info", "the free read came back censored; this part is locked",
                     leak_id=leak_id, container_id=container_id, seq=seq)

        if mode == "manual" and not self._manual_budget_allows():
            self.log("warn", "the entry is locked and today's ceiling is reached",
                     leak_id=leak_id, hint="the label stays; it is handled tomorrow")
            return False

        # Commit BEFORE spending, exactly as the credential path does: a crash
        # here must look like "maybe paid", never like "not paid". Keyed by ENTRY,
        # because that is what a point actually buys.
        self.ledger.record(self._entry_key(container_id, entry_path, seq), "committed",
                           entity_id=entity_id, mode=mode, aimed_at="record",
                           container_id=container_id, entry_path=entry_path, seq=seq)
        try:
            result = self.client.raw_part(
                container_id, entry_path, seq, approved=True,
                reason=f"{mode} approval in OpenCTI ({entity_id})",
            )
        except PointsRefused as exc:
            self.ledger.record(self._entry_key(container_id, entry_path, seq), "refused",
                               error=str(exc), mode=mode)
            self.stats["failed"] += 1
            self.log("error", "raw unlock refused", leak_id=leak_id, error=str(exc))
            self._swap_label(entity_id, FAILED_LABEL)
            return False
        except LeakRadarError as exc:
            self.ledger.record(self._entry_key(container_id, entry_path, seq), "unknown",
                               error=str(exc), mode=mode)
            self.stats["failed"] += 1
            self.log("error", "raw unlock failed, billing state unknown",
                     leak_id=leak_id, error=str(exc),
                     hint="check with: python tools/points_audit.py --limit 5")
            self._swap_label(entity_id, FAILED_LABEL)
            return False

        if result.get("dry_run"):
            self.ledger.record(self._entry_key(container_id, entry_path, seq), "dry-run",
                               mode=mode, aimed_at="record")
            self.log("info", "DRY RUN: would have unlocked this exact part",
                     leak_id=leak_id, mode=mode, would_send=result.get("would_request"))
            self._swap_label(entity_id, DRY_RUN_LABEL, extra_label)
            return False

        # A POINT HAS NOW BEEN SPENT. What came back still has to be checked:
        # the provider can answer a paid call with a censored body, and storing
        # that as evidence would file a masked placeholder as a finding while
        # the ledger says "done" and the report says unlocked. That is the
        # worst outcome available here - it costs a point AND corrupts the
        # record - so it is recorded as its own state and labelled as a
        # failure, not swallowed.
        if not self.part_is_readable(result):
            self.ledger.record(self._entry_key(container_id, entry_path, seq),
                               "paid-but-censored", mode=mode, aimed_at="record",
                               censored=bool(result.get("censored")))
            self.stats["failed"] += 1
            self.log("error", "A POINT WAS SPENT AND THE PART CAME BACK CENSORED",
                     leak_id=leak_id, container_id=container_id, seq=seq,
                     points_spent=self.client.points_spent,
                     hint="stop approving: what is being bought is not what is needed")
            self._swap_label(entity_id, FAILED_LABEL)
            return True            # it WAS a purchase, even though it gave nothing

        self.ledger.record(self._entry_key(container_id, entry_path, seq), "done",
                           mode=mode, aimed_at="record")
        self.stats["unlocked"] += 1
        self._feed_back_raw(result, event, leak_id)
        self._swap_label(entity_id, DONE_LABEL, extra_label)
        self.log("info", "raw part unlocked", leak_id=leak_id, mode=mode,
                 container_id=container_id, seq=seq,
                 points_spent=self.client.points_spent)
        return True

    def _feed_back_raw(self, result: dict, event: dict | None, leak_id: str) -> None:
        """Parse the unlocked block HERE and publish only structured records.

        The response is not a record. It is `text`: a block of the stealer log,
        measured at 31,297 characters and 217 SOFT/URL/USER/PASS stanzas, of which
        a handful mention our asset. So this does two things that matter:

        1. IT NEVER PUBLISHES THE BLOCK. Putting it on the queue would leave
           hundreds of plaintext passwords in RabbitMQ and then in the MinIO
           archive -- and nothing in redaction.py caught a field called `text`,
           because the secret is in the value, not the key. Parsing happens in
           this process, which already holds the plaintext, and only url /
           username / has_password / password_strength leave it.

        2. It keeps only the stanzas that name our monitored value. The other 213
           are other people's credentials: archiving them would bury the finding
           and store what we have no business storing.

        What comes out has `url` and `username`, which the existing credential
        normalizer already reads -- so an unlocked raw part becomes ordinary
        credential events, with no new mapping in the pipeline.
        """
        from .stealer_log import credentials_matching, summarize_block, matching_evidence

        meta = (event or {}).get("meta") or {}
        monitored = str(meta.get("monitored_value") or "").strip()
        text = result.get("text") or result.get("content") or ""

        if not text:
            self.log("error", "the unlocked part carried no text",
                     leak_id=leak_id, fields=sorted(result),
                     hint="the point was spent; re-reading it is free once the shape "
                          "is understood: tools/inspect_part.py")
            return

        shape = summarize_block(text)
        if not shape.get("parsed_usefully"):
            # "Did it parse" used to mean "are there zero stanzas", and that
            # test could not fail: parse_stanzas() returns ONE stanza holding
            # the whole unlabelled file, so a 408-line combolist scored
            # stanzas=1 and sailed past the alarm written to catch exactly it.
            # The honest question is whether anything came out with a url or a
            # username in it.
            self.log("error", "the unlocked block did not parse into usable records",
                     leak_id=leak_id, **shape,
                     hint="inspect the shape with tools/inspect_block_format.py "
                          "(free - the part is already paid for) and extend "
                          "leakradar/stealer_log.py")
            return

        if not monitored:
            self.log("error", "no monitored value to match inside the block",
                     leak_id=leak_id, **shape,
                     hint="the event in MongoDB is missing meta.monitored_value, so the "
                          "stanzas cannot be narrowed to ours and NOTHING is published "
                          "rather than archiving hundreds of other people's credentials")
            return

        records = credentials_matching(text, monitored)
        evidence = matching_evidence(text, monitored) if self.evidence_store else {}
        self.log("info", "unlocked block parsed", leak_id=leak_id,
                 matched=len(records), **shape)
        if not records:
            self.log("warn", "our asset is not named in any stanza of this block",
                     leak_id=leak_id, monitored=monitored,
                     hint="the match may be in another seq of the same entry, or in an "
                          "overlap region that trim_overlap removed")
            return

        published = 0
        for record in records:
            message = dict(record)
            message["source"] = "leakradar"
            message["dataset"] = "stealer_logs"   # it IS a credential now
            message["unlocked"] = True
            message["category"] = meta.get("category") or "employees"
            message["id"] = f"{leak_id}#{record['stanza_index']}"
            message["notification_value"] = monitored
            message["notification_run_id"] = meta.get("notification_run_id") or ""
            if meta.get("notification_id") is not None:
                message["notification_id"] = meta["notification_id"]
            # Where it was found, so an analyst can get back to the source.
            message["container_id"] = result.get("container_id")
            message["entry_path"] = result.get("entry_path")
            message["seq"] = result.get("seq")
            if self.evidence_store:
                eid = self.evidence_store.save('leakradar', message['id'], (event or {}).get('id'),
                    {'kind': 'raw_stanza', 'record': evidence[record['stanza_index']],
                     'container_id': message['container_id'], 'entry_path': message['entry_path'],
                     'seq': message['seq'], 'monitored_value': monitored})
                message['evidence_ref'] = eid
                message['evidence_available_at'] = self.evidence_store.meta.find_one({'_id': eid})['available_at']
            if self.publish(message):
                published += 1

        if published != len(records):
            self.log("error", "some unlocked credentials could not be republished - the "
                              "point was spent but the events were not created",
                     leak_id=leak_id, published=published, expected=len(records))

    @staticmethod
    def _entry_key(container_id: Any, entry_path: str, seq: Any = None) -> str:
        """The ledger key for one raw PART.

        This used to key per ENTRY, on a measurement that turned out to be a
        misreading: blocks 4, 10 and 16 of one file appeared to come back
        "with 0 points spent" after a single purchase, so the conclusion was
        that a point buys the whole entry. Re-probing 54 parts later showed
        what those responses actually were - 53 came back `censored: true`,
        carrying a MASKED body. They had text, so they looked free, and they
        were not unlocked at all. The paid record carries `first_unlocked_seq`,
        singular: a point buys ONE part.

        Keyed per part, the "already paid, skip" shortcut can only fire for the
        exact part that was bought. Any other part falls through to the free
        probe, which now reads `censored` and so decides correctly whichever
        way the provider actually bills.

        `seq=None` keeps the old entry-level key readable, so the two records
        already in the ledger are still found rather than silently orphaned.
        """
        if seq is None:
            return f"raw:{container_id}:{entry_path}"
        return f"raw:{container_id}:{entry_path}:{seq}"

    @staticmethod
    def part_is_readable(probe: dict | None) -> bool:
        """Did this probe return CONTENT, or a censored stand-in for content?

        The single most expensive assumption in this project was that a body
        with text in it is an unlocked body. LeakRadar answers a locked part
        with `censored: true` and a masked body, so `if probe.get("text")` is
        true for a part nobody has paid for. Acting on that meant:

          * the watcher declared locked parts "already unlocked", recorded them
            as done, stored the MASKED text as evidence, and never unlocked
            anything - silently, while reporting success;
          * approve.py printed "FREE - the provider already has this entry
            unlocked" against all 25 reports, inviting 25 purchases at a point
            each on the belief they were free.

        The provider states the answer in the response. Read it, do not infer
        it from the presence of characters.
        """
        if not probe:
            return False
        if probe.get("censored"):
            return False
        return bool(probe.get("text") or probe.get("content"))

    @staticmethod
    def _raw_target(event: dict | None) -> tuple[int, str, int] | None:
        """(container_id, entry_path, seq) for a raw_files hit, or None.

        These three are what `GET /search/raw/part` takes, and the normalizer
        already stores all three in meta -- so a raw hit can be unlocked exactly,
        without the search-term guesswork the run-scoped endpoint forces.

        Returns None rather than a partial triple: a call missing one of them
        would be rejected, or worse, answered about a different part.
        """
        meta = (event or {}).get("meta") or {}
        container_id = meta.get("container_id")
        entry_path = str(meta.get("entry_path") or "").strip()
        seq = meta.get("seq")
        if container_id in (None, "") or not entry_path or seq is None:
            return None
        try:
            return int(container_id), entry_path, int(seq)
        except (TypeError, ValueError):
            return None

    def _feed_back(self, response: dict, event: dict | None, leak_id: str = "") -> None:
        """Send the now-complete record(s) back through the normal pipeline.

        The unlock response is run-scoped, so it carries a LIST of items rather
        than the single record the old (invented) per-id endpoint implied. Only
        the record that was approved is republished -- the rest of the run was
        not paid for and must not be treated as if it had been.

        Not written straight to OpenCTI on purpose: the pipeline is where
        normalization, validation, redaction and scoring live, and a second
        path into OpenCTI would be a second set of rules to keep in step.
        """
        items = _items_of(response)
        if leak_id:
            exact = [i for i in items if str(i.get("id")) == leak_id]
            if exact:
                items = exact
            elif items:
                # The point bought a real record, just not the one on the report.
                # This is the expected outcome for a raw_files hit, where the
                # search term matches the asset and not one line -- but it must
                # never pass silently, because the report is about to be labelled
                # unlock-done and the credential belongs to a different hit.
                self.log("warn", "the record that was unlocked is not the one approved",
                         approved_id=leak_id,
                         unlocked_ids=[str(i.get("id")) for i in items][:5],
                         note="the point was spent and the record IS republished, but it "
                              "will land on its own event, not on the approved report")
        if not items:
            self.log("warn", "unlock returned no record to republish",
                     leak_id=leak_id, run_id=response.get("run_id"))
            return

        meta = (event or {}).get("meta") or {}
        for item in items:
            message = dict(item)
            if self.evidence_store:
                parent = (event or {}).get('id') if str(item.get('id')) == str(leak_id) else None
                eid = self.evidence_store.save('leakradar', str(item.get('id')), parent,
                                               {'kind': 'api_record', 'record': item})
                # Only known non-secret fields are published. Full original record is encrypted.
                message = {k: v for k, v in item.items() if k in {
                    'id', 'url', 'username', 'is_email', 'software', 'host', 'dataset',
                    'category', 'password_strength', 'password_length', 'has_password',
                    'container_id', 'entry_path', 'seq', 'created_at', 'notification_value'}}
                message['has_password'] = bool(item.get('password') or item.get('has_password'))
                message['evidence_ref'] = eid
                message['evidence_available_at'] = self.evidence_store.meta.find_one({'_id': eid})['available_at']
            message["source"] = "leakradar"
            message["unlocked"] = True
            message.setdefault("dataset", meta.get("dataset") or "stealer_logs")
            message.setdefault("category", meta.get("category") or "")
            message.setdefault("notification_run_id",
                               response.get("run_id") or meta.get("notification_run_id") or "")
            if not self.publish(message):
                self.log("error", "unlocked record could not be republished - the point was "
                                  "spent but the event was not updated",
                         leak_id=message.get("id"))

    def _republish_already_paid(self, leak_id: str, event: dict | None) -> None:
        """Re-approval of something already bought: fetch it without paying.

        Calling unlock again is the supported way to do this -- the provider
        charges only for items not already unlocked -- so an already-paid record
        comes back for free.
        """
        # A raw part is re-read through its OWN endpoint, without auto_unlock, so
        # the call cannot bill at all rather than relying on the provider not to.
        #
        # This branch was missing, and it is the path an operator reaches first:
        # tools/unlock_once.py writes the ledger under `container:entry_path:seq`,
        # which is exactly the item id the event stores as meta.leakradar_id. So a
        # part paid for from the command line IS found here -- and was then sent
        # to the credential endpoint, which is the call that already returned 400
        # for a raw run. The free re-read would have failed, and the four
        # credentials inside a block already paid for would never have appeared.
        raw_target = self._raw_target(event)
        if raw_target:
            container_id, entry_path, seq = raw_target
            try:
                result = self.client.raw_part(container_id, entry_path, seq)
            except LeakRadarError as exc:
                self.log("warn", "could not re-read a part already paid for",
                         leak_id=leak_id, error=str(exc),
                         hint="if this is a 4xx the part is locked again; check "
                              "python tools/points_audit.py and /profile/raw/unlocked-parts")
                return
            if self.client.points_spent:
                self.log("error", "a free re-read billed; this should be impossible",
                         leak_id=leak_id, points_spent=self.client.points_spent)
            self._feed_back_raw(result, event, leak_id)
            return

        run_id, search, is_email, exactness = self._unlock_target(event)
        if not run_id or exactness == "none":
            return
        try:
            result = self.client.unlock_run(
                run_id, approved=True, max_items=1, search=search, is_email=is_email,
                reason="re-reading a record already paid for",
                expect_free=True,   # already unlocked in this run -> no charge
            )
            self._feed_back(result, event, leak_id)
        except LeakRadarError as exc:
            self.log("warn", "could not re-read an already-unlocked record",
                     leak_id=leak_id, error=str(exc))

    def _swap_label(self, entity_id: str, new_label: str, extra_label: str = "") -> None:
        if not entity_id:
            return
        try:
            self.octi.stix_domain_object.add_label(id=entity_id, label_name=new_label)
            if extra_label:
                self.octi.stix_domain_object.add_label(id=entity_id, label_name=extra_label)
            self.octi.stix_domain_object.remove_label(id=entity_id, label_name=APPROVED_LABEL)
        except Exception as exc:  # noqa: BLE001
            # Not fatal: the ledger already prevents a second purchase.
            self.log("warn", "could not update labels", entity_id=entity_id, error=str(exc))

    def run_forever(self, interval_seconds: int = 120) -> None:
        self.verify_can_see_labels()
        self.ensure_labels_exist()
        self.log("info", "approval watcher started",
                 interval=interval_seconds, dry_run=self.client.dry_run, label=APPROVED_LABEL)
        if self.auto_unlock and self.auto_max_per_day > 0:
            self.log("warn", "AUTOMATIC UNLOCKING IS ON - points can be spent without a human",
                     max_per_day=self.auto_max_per_day,
                     rule=f"{'+'.join(AUTO_REQUIRED_LABELS)}+risk:{AUTO_MIN_LEVEL}",
                     already_today=self.ledger.spent_today("auto"))
        else:
            self.log("info", "automatic unlocking is off; every point needs a human")
        while True:
            try:
                self.poll_once()
            except Exception as exc:  # noqa: BLE001
                self.log("error", "approval poll failed", error=str(exc))
            time.sleep(interval_seconds)


def _items_of(response: dict) -> list[dict]:
    """The records inside a run-unlock response, whatever it wraps them in."""
    if not isinstance(response, dict):
        return []
    for key in ("items", "leaks", "results", "data", "unlocked"):
        value = response.get(key)
        if isinstance(value, list):
            return [i for i in value if isinstance(i, dict)]
    # Some responses return the record fields at the top level.
    return [response] if response.get("id") else []


def _print_logger(level: str, message: str, **fields: Any) -> None:
    extra = " ".join(f"{k}={v}" for k, v in fields.items())
    print(f"[{level.upper()}] {message} {extra}".rstrip(), flush=True)


def main() -> int:
    import json as _json

    import pika
    from pycti import OpenCTIApiClient
    from pymongo import MongoClient

    token = os.getenv("LEAKRADAR_TOKEN", "")
    octi_url = os.getenv("OPENCTI_URL", "http://opencti:8080")
    octi_token = os.getenv("OPENCTI_TOKEN", "")
    if not token or not octi_token:
        print("ERROR LEAKRADAR_TOKEN and OPENCTI_TOKEN must both be set", flush=True)
        return 2

    dry_run = os.getenv("LEAKRADAR_DRY_RUN", "true").lower() not in ("false", "0", "no")
    client = LeakRadarClient(token=token, dry_run=dry_run)
    octi = OpenCTIApiClient(octi_url, octi_token, ssl_verify=False, log_level="error")

    mongo = MongoClient(os.getenv("MONGO_URI", "mongodb://mongo:27017"))
    events_col = mongo[os.getenv("MONGO_DB", "osint")]["events"]
    evidence_store = None
    if os.getenv('EVIDENCE_KEY_FILE'):
        from platform_common.evidence import EvidenceStore
        evidence_store = EvidenceStore(events_col.database, os.environ['EVIDENCE_KEY_FILE'])

    def find_event(event_id: str) -> dict | None:
        return events_col.find_one({"id": event_id})

    params = pika.ConnectionParameters(
        host=os.getenv("RABBITMQ_HOST", "rabbitmq"),
        credentials=pika.PlainCredentials(
            os.getenv("RABBITMQ_USER", "guest"), os.getenv("RABBITMQ_PASS", "guest")
        ),
        heartbeat=600,
    )
    connection = pika.BlockingConnection(params)
    channel = connection.channel()
    exchange = os.getenv("RABBITMQ_OUT_EXCHANGE", "osint.collected")
    channel.exchange_declare(exchange=exchange, exchange_type="topic", durable=True)

    def publish(message: dict) -> bool:
        try:
            channel.basic_publish(
                exchange=exchange,
                # MUST stay under `collected.` -- the pipeline binds
                # osint.collected with `collected.#`. This was
                # `leakradar.unlocked`, which matched no binding, so RabbitMQ
                # accepted the publish and threw the message away: the point
                # had been spent, the credential revealed, and the platform
                # never saw it. basic_publish does not fail on an unroutable
                # message, so publish() returned True and nothing was logged.
                routing_key="collected.unlocked",
                body=_json.dumps(message, default=str),
                properties=pika.BasicProperties(delivery_mode=2, content_type="application/json"),
            )
            return True
        except Exception:  # noqa: BLE001
            return False

    watcher = ApprovalWatcher(
        opencti=octi,
        client=client,
        events=find_event,
        evidence_store=evidence_store,
        publish=publish,
        ledger=SpendLedger(os.getenv("LEAKRADAR_LEDGER", DEFAULT_LEDGER)),
        auto_unlock=os.getenv("LEAKRADAR_AUTO_UNLOCK", "false").lower() in ("true", "1", "yes"),
        auto_max_per_day=int(os.getenv("LEAKRADAR_AUTO_MAX_PER_DAY", "0")),
        manual_max_per_day=int(os.getenv("LEAKRADAR_MAX_PER_DAY", "0")),
    )
    try:
        watcher.run_forever(int(os.getenv("LEAKRADAR_APPROVAL_INTERVAL", "120")))
    finally:
        connection.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
