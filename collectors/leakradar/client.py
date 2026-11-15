"""LeakRadar API client.

Written against the official OpenAPI specification (LeakRadar.io API 1.0.0).
See docs/sources/leakradar.md for the field-by-field mapping.

TWO THINGS THIS FILE IS RESPONSIBLE FOR
---------------------------------------

1. NOT SPENDING POINTS BY ACCIDENT.
   Searching and listing are free; unlocking costs one point per item, out of
   a daily allowance. So `unlock()` is the only method that can spend, it is
   never called from a polling loop, and it refuses to run unless the caller
   passes `approved=True` -- a positional mistake or a retry cannot reach it.
   In dry-run mode (the default) it returns what it WOULD have unlocked and
   spends nothing.

2. NOT LEAKING THE CREDENTIAL.
   Responses carry plaintext passwords. Nothing in this file logs a response
   body, and `summarize()` is what callers log instead.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .redact_log import safe_for_log

DEFAULT_BASE_URL = "https://api.leakradar.io"
USER_AGENT = "osint-threat-platform/1.0 (+leakradar-collector)"


class LeakRadarError(RuntimeError):
    """Any failure talking to LeakRadar. Carries the status when there is one."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class PointsRefused(LeakRadarError):
    """An unlock was attempted without explicit approval, or the account is out
    of points. Deliberately its own type: this is the one failure the operator
    must see rather than have retried."""


class LeakRadarClient:
    def __init__(
        self,
        token: str,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = 30.0,
        dry_run: bool = True,
        max_retries: int = 3,
        opener: Any = None,
    ) -> None:
        if not token:
            raise LeakRadarError("LEAKRADAR_TOKEN is empty; the collector cannot start")
        self._token = token
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        # Defaults to True on purpose: a misconfigured deployment should cost
        # nothing, not silently drain the day's points.
        self.dry_run = dry_run
        self.max_retries = max_retries
        # Injectable so tests never touch the network. See tests/fake_api.py.
        self._opener = opener or urllib.request.urlopen
        self.points_spent = 0

    # --- transport ----------------------------------------------------------

    def _request(
        self, method: str, path: str, params: dict | None = None, body: dict | None = None
    ) -> Any:
        url = f"{self.base_url}{path}"
        if params:
            url = f"{url}?{urllib.parse.urlencode(params)}"

        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")

        request = urllib.request.Request(url, data=payload, method=method)
        request.add_header("Authorization", f"Bearer {self._token}")
        request.add_header("Accept", "application/json")
        request.add_header("User-Agent", USER_AGENT)
        if payload is not None:
            request.add_header("Content-Type", "application/json")

        last_error: Exception | None = None
        for attempt in range(self.max_retries):
            try:
                with self._opener(request, timeout=self.timeout) as response:
                    body = response.read().decode("utf-8", errors="replace")
                    return json.loads(body) if body.strip() else {}
            except urllib.error.HTTPError as exc:
                status = exc.code
                # The RESPONSE BODY is where the API says what was actually
                # wrong; `exc.reason` is only the generic status text. Throwing
                # the body away turned a 400 that presumably named the offending
                # parameter into the useless message "400: Bad Request", and the
                # next step after that is guessing -- which is what this client's
                # docstrings keep warning about.
                detail = _error_detail(exc)
                if status == 401:
                    raise LeakRadarError(
                        f"LeakRadar rejected the token (401){detail}", status) from exc
                if status == 402 or status == 429 and "point" in str(exc.reason).lower():
                    raise PointsRefused(
                        f"LeakRadar refused: {exc.reason} ({status}){detail}", status) from exc
                if 400 <= status < 500 and status != 429:
                    raise LeakRadarError(
                        f"LeakRadar returned {status}: {exc.reason}{detail}", status) from exc
                last_error = exc
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
                last_error = exc

            if attempt < self.max_retries - 1:
                time.sleep(2**attempt)  # 1s, 2s

        raise LeakRadarError(f"LeakRadar unreachable after {self.max_retries} attempts: {last_error}")

    # --- free calls ---------------------------------------------------------

    def notification_runs(self, limit: int = 50) -> list[dict]:
        """What has fired since we last looked. Free.

        This is the entry point for the whole collector: it names the monitored
        value that matched and how many new leaks there are, all before any
        point is spent.
        """
        data = self._request("GET", "/notification_runs", {"limit": limit})
        return _as_list(data)

    def run_items(self, run_id: str, limit: int = 200) -> list[dict]:
        """The leak records belonging to one notification run. Free, and they
        arrive locked -- every field except the password."""
        data = self._request("GET", f"/notification_runs/{run_id}/items", {"limit": limit})
        return _as_list(data)

    def search_domain(self, domain: str, category: str = "employees", limit: int = 100) -> list[dict]:
        """Free search. `category` is employees | customers | third_parties."""
        path = f"/search/domain/{urllib.parse.quote(domain)}/{urllib.parse.quote(category)}"
        return _as_list(self._request("GET", path, {"limit": limit}))

    # CORRECTION, verified against /openapi.json (LeakRadar.io API 1.0.0).
    #
    # This spot used to carry a comment claiming that GET /profile/unlocked was
    # invented and does not exist, and that there is no unlock-by-id. Both
    # claims are wrong. The spec has:
    #
    #     GET  /profile/unlocked            List your unlocked leaks
    #     GET  /profile/raw/unlocked-parts  List your unlocked raw files
    #     POST /unlock                      Unlock selected leaks by ID (leak_ids[])
    #
    # The lesson is not "the comment was wrong" but that an assertion about an
    # API belongs next to the call that proves it. `tools/api_spec.py --check`
    # now compares every path in this file against the live document, so a claim
    # like that one cannot survive unexamined again.

    def unlocked_parts(self, page_size: int = 100, query: str = "") -> list[dict]:
        """Raw parts this account has already paid to unlock. Free.

        The cheap half of never paying twice: a part listed here can be fetched
        again without `auto_unlock`, so re-reading it costs nothing. The local
        ledger still guards the spend, because a provider's billing rule is not
        something to confirm with money.
        """
        params: dict[str, Any] = {"page": 1, "page_size": page_size}
        if query:
            params["q"] = query
        return _as_list(self._request("GET", "/profile/raw/unlocked-parts", params))

    def preview_raw_cost(self, *, container_id: int | str = "", entry_path: str = "",
                         sha256_original: str = "") -> dict:
        """What unlocking a raw file WOULD cost. Free -- this is the cost preview.

        GET /raw/download/preview. Every parameter is optional in the spec, but
        a call with none of them describes nothing, so at least one is required
        here rather than letting a meaningless request go out.
        """
        params: dict[str, Any] = {}
        if container_id != "":
            params["container_id"] = int(container_id)
        if entry_path:
            params["entry_path"] = entry_path
        if sha256_original:
            params["sha256_original"] = sha256_original
        if not params:
            raise LeakRadarError(
                "preview_raw_cost() needs container_id + entry_path, or sha256_original")
        result = self._request("GET", "/raw/download/preview", params)
        return result if isinstance(result, dict) else {"result": result}

    def raw_parts(self, container_id: int | str, entry_path: str,
                  page_size: int = 100) -> list[dict]:
        """Which parts exist for one entry inside a raw container. Free."""
        return _as_list(self._request("GET", "/search/raw/parts", {
            "container_id": int(container_id),
            "entry_path": entry_path,
            "page": 1,
            "page_size": page_size,
        }))

    # --- the calls that cost ------------------------------------------------

    def raw_part(
        self,
        container_id: int | str,
        entry_path: str,
        seq: int,
        *,
        approved: bool = False,
        trim_overlap: bool = True,
        overlap_chars: int = 256,
        reason: str = "",
        expect_free: bool = False,
    ) -> dict:
        """One exact part of a raw file. COSTS 1 POINT unless already unlocked.

        GET /search/raw/part?container_id=&entry_path=&seq=&auto_unlock=

        THIS IS THE RECORD-EXACT UNLOCK FOR raw_files, and it settles a problem
        that looked unsolvable. `/notification_runs/{id}/leaks/unlock` narrows by
        a `search` string, which for a raw hit can only be our monitored value --
        and every other hit in the same file matches that too, so one point bought
        one of several and not the one a human approved. That limitation was real
        for the credential endpoint and does NOT apply here: this call addresses
        the part by (container_id, entry_path, seq), which is exactly the triple
        our raw_files items already carry. One approval, one specific line.

        The provider records the spend as `kind=raw_unlock_part`, with the reason
        `<container_id>:<entry_path>` -- the same shape seen in this account's
        balance log, which is how this endpoint was identified.

        `approved` is keyword-only and defaults to False, and while it is False
        `auto_unlock` is not sent at all: without it the call returns the part
        only if it is already unlocked, and never bills. So the same method is
        both the free re-read and the paid first read, and the paid one cannot be
        reached by accident.
        """
        params: dict[str, Any] = {
            "container_id": int(container_id),
            "entry_path": entry_path,
            "seq": int(seq),
            "trim_overlap": "true" if trim_overlap else "false",
            "overlap_chars": int(overlap_chars),
        }
        if approved:
            params["auto_unlock"] = "true"

        if self.dry_run and approved:
            return {
                "dry_run": True,
                "unlocked": False,
                "would_request": {"path": "/search/raw/part", **params},
                "reason": reason,
                "note": "DRY_RUN is on; no point was spent and no content was retrieved",
            }

        result = self._request("GET", "/search/raw/part", params)
        if approved and not expect_free:
            self.points_spent += 1
        if isinstance(result, dict):
            result.setdefault("container_id", int(container_id))
            result.setdefault("entry_path", entry_path)
            result.setdefault("seq", int(seq))
            return result
        return {"container_id": int(container_id), "entry_path": entry_path,
                "seq": int(seq), "part": result}

    def unlock_run(
        self,
        run_id: str,
        *,
        approved: bool = False,
        max_items: int = 1,
        search: str = "",
        is_email: bool | None = None,
        reason: str = "",
        expect_free: bool = False,
        allow_unfiltered: bool = False,
    ) -> dict:
        """Unlock credentials inside ONE notification run. COSTS POINTS.

        THE SHAPE OF THIS CALL IS NOT WHAT IT LOOKS LIKE. LeakRadar does not
        unlock a record by its id -- there is no such endpoint. Unlocking is
        scoped to a notification RUN and narrowed with a `search` filter, so
        "unlock this one record" is expressed as:

            run_id = the run the record arrived in
            search = its username or url
            max    = 1

        `max` is the hard safety rail: without it a single call would unlock
        every matching item in the run and charge for each one.

        Points are charged only for items not already unlocked in this run, so
        a repeat call is not double-billed by the provider -- but the local
        ledger still guards it, because "the provider says so" is not something
        to find out by testing with real money.

        `approved` is keyword-only and defaults to False so no loop, retry or
        refactor can reach this by accident.
        """
        if not approved:
            raise PointsRefused(
                f"refusing to unlock inside run {run_id}: no approval was recorded. "
                "unlock_run() must be called with approved=True by the approval watcher."
            )
        if max_items < 1:
            raise PointsRefused("max_items must be at least 1")

        # An empty `search` does not mean "no filter, same result". It means the
        # run is unlocked from the top, so the point buys WHICHEVER record the
        # provider returns first -- not the one a human looked at and approved.
        # On a raw_files run of three hits in one passwords file, approving the
        # third would buy the first, and the result would be fed back against
        # the wrong event. Spending is allowed to be wrong only when the caller
        # says out loud that any matching record will do.
        if not search and not allow_unfiltered:
            raise PointsRefused(
                f"refusing to unlock inside run {run_id} with no search filter: the point "
                "would buy an arbitrary record from the run, not the approved one. Pass a "
                "search term, or allow_unfiltered=True to deliberately buy any one match."
            )

        params: dict[str, Any] = {"max": int(max_items)}
        if search:
            params["search"] = search
        if is_email is not None:
            params["is_email"] = "true" if is_email else "false"

        if self.dry_run:
            return {
                "dry_run": True,
                "unlocked": False,
                "run_id": run_id,
                "would_request": params,
                "reason": reason,
                "note": "DRY_RUN is on; no point was spent and no credential was retrieved",
            }

        result = self._request(
            "POST", f"/notification_runs/{urllib.parse.quote(str(run_id))}/leaks/unlock", params
        )
        # `points_spent` counts what we expect to be BILLED, not requests made.
        # Re-reading a record already unlocked in this run is free (the provider
        # charges only for newly unlocked items), and counting it would make the
        # budget look spent when no money moved -- which would then block real
        # unlocks for the rest of the day.
        if not expect_free:
            self.points_spent += int(max_items)
        if isinstance(result, dict):
            result.setdefault("run_id", run_id)
            return result
        return {"run_id": run_id, "unlocked": True, "items": _as_list(result)}

    # --- account ------------------------------------------------------------

    def profile(self) -> dict:
        data = self._request("GET", "/profile")
        return data if isinstance(data, dict) else {}

    def points_remaining(self) -> int | None:
        """Points available now: the plan's quota plus any purchased add-on.

        Field names are from the OpenAPI spec, not guessed. None means the
        account did not report them, and callers must treat that as UNKNOWN --
        never as zero, which would read as "out of points" and stop work that
        should have continued.
        """
        profile = self.profile()
        subscription = profile.get("subscription_points")
        extra = profile.get("extra_points")
        if not isinstance(subscription, int) and not isinstance(extra, int):
            return None
        return (subscription if isinstance(subscription, int) else 0) + (
            extra if isinstance(extra, int) else 0
        )

    def balance_logs(self, limit: int = 100) -> list[dict]:
        """History of point and GB changes on the account.

        This is how "do points renew daily or accumulate?" gets ANSWERED
        rather than estimated: the log shows every credit and debit with its
        timestamp, so a single call settles it instead of a week of polling.
        """
        return _as_list(self._request("GET", "/profile/activities/balance-logs", {"limit": limit}))

    # --- monitored values (what LeakRadar watches for us) -------------------

    def notifications(self) -> list[dict]:
        """The account's monitored values.

        LeakRadar has no endpoint called "monitors" or "assets" -- monitoring
        IS a notification: `value` holds the domain or address being watched
        and `type` says which dataset. This is the list that has to be kept in
        step with config/assets.json, and it is free to read.
        """
        return _as_list(self._request("GET", "/notifications"))

    def notification_stats(self) -> dict:
        """Account-level usage of the monitored-asset allowance."""
        data = self._request("GET", "/notifications/stats")
        return data if isinstance(data, dict) else {}

    def create_notification(
        self,
        value: str,
        type_: str = "domain",
        *,
        confirm: bool = False,
        method_id: int | None = None,
        **extra: Any,
    ) -> dict:
        """Start monitoring a value. Consumes the account's monitored-asset
        allowance, which the plan caps -- hence `confirm`, keyword-only, as
        with unlock_run().

        NOT FULLY VERIFIED: the spec documents POST /notifications with `type`
        and `value`, but does not make clear whether `method_id` (which
        delivery method to use) is mandatory. It is passed when given and
        omitted otherwise; if the API requires it the call fails with a 4xx
        naming the field, which is the honest outcome -- better than this
        client inventing a default and silently creating a monitor that never
        alerts anyone.
        """
        if not confirm:
            raise PointsRefused(
                f"refusing to create a monitor for {value!r}: create_notification() "
                "must be called with confirm=True."
            )
        body: dict[str, Any] = {"type": type_, "value": value, **extra}
        if method_id is not None:
            body["method_id"] = method_id
        result = self._request("POST", "/notifications", body=body)
        return result if isinstance(result, dict) else {"value": value, "type": type_}

    def delete_notification(self, notification_id: Any, *, confirm: bool = False) -> bool:
        """Stop monitoring a value.

        Deleting a monitor silently stops the alerts that depend on it, so this
        is never called by the sync tool -- it exists so a human can act on the
        'extra in LeakRadar' list deliberately.
        """
        if not confirm:
            raise PointsRefused(
                f"refusing to delete monitor {notification_id}: confirm=True is required."
            )
        self._request("DELETE", f"/notifications/{urllib.parse.quote(str(notification_id))}")
        return True


def _error_detail(exc: Any, limit: int = 600) -> str:
    """The API's own explanation of a 4xx, taken out of the response body.

    Returns ' -- <body>' or '' so it can be appended to any message. The body is
    read defensively: it may be empty, not JSON, or already consumed, and a
    failure to read the explanation must never replace the error being
    explained.

    Truncated, and never logged by the client itself: an error body from an
    unlock endpoint could contain part of a record.
    """
    try:
        raw = exc.read()
    except Exception:  # noqa: BLE001
        return ""
    if not raw:
        return ""
    text = raw.decode("utf-8", errors="replace").strip()
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return f" -- {text[:limit]}"
    if isinstance(parsed, dict):
        # FastAPI-style {"detail": ...}; fall back to the whole object.
        for key in ("detail", "message", "error", "errors", "reason"):
            if parsed.get(key):
                return f" -- {json.dumps(parsed[key], ensure_ascii=False)[:limit]}"
    return f" -- {json.dumps(parsed, ensure_ascii=False)[:limit]}"


def _as_list(data: Any) -> list[dict]:
    """Endpoints may return a bare list or wrap it. Accept both rather than
    guessing one and getting an empty result that looks like 'no leaks'."""
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        for key in ("items", "results", "data", "leaks", "runs"):
            value = data.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
    return []


def summarize(record: dict) -> dict:
    """What is safe to log about a leak record. Use this, never the record."""
    return safe_for_log(record)
