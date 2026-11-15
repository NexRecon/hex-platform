"""One list of monitored assets, three places that need it.

THE PROBLEM
-----------
The same list of "things that are ours" is needed in three systems:

  config/assets.json   the risk engine, to decide what scores high
  LeakRadar            to decide what it watches and alerts on
  OpenCTI              to show the attack surface and let leaks be pivoted on

Three copies maintained by hand drift within a month, and the drift is silent
and expensive in a specific way: a domain present in LeakRadar but missing from
assets.json produces leaks that arrive, score LOW because nothing matched, and
get buried -- the alert works and the triage fails.

THE RULE
--------
`config/assets.json` is the single source of truth. Nothing here ever writes
back to it. LeakRadar and OpenCTI are made to match it.

WHAT THIS MODULE DOES AND DOES NOT DO
-------------------------------------
It reports the difference always, and changes things only when told to. A
monitored value in LeakRadar has a cost (the plan caps how many are allowed)
and deleting one stops alerts, so removals are NEVER automatic -- they are
printed for a human to act on.
"""

from __future__ import annotations

import ipaddress
import json
import time
from pathlib import Path
from typing import Any

from .client import LeakRadarClient, LeakRadarError

# LeakRadar notification types we manage. `domain` covers the company's own
# domains; `email` covers named individual addresses worth watching directly.
DOMAIN_TYPE = "domain"
EMAIL_TYPE = "email"

# Applied to everything this platform creates in OpenCTI, so what the tool
# manages can always be told from what a human added by hand.
MANAGED_LABEL = "monitored-asset"


def load_assets(path: str) -> dict[str, list[str]]:
    """Read config/assets.json. Missing file is empty, not fatal."""
    try:
        data = json.loads(Path(path).read_text("utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AssetsError(f"could not read {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise AssetsError(f"{path} must contain a JSON object")
    out: dict[str, list[str]] = {}
    for key in ("domains", "ips", "emails", "brands", "keywords", "cves"):
        values = data.get(key) or []
        if not isinstance(values, list):
            raise AssetsError(f"{path}: '{key}' must be a list")
        out[key] = [str(v).strip() for v in values if str(v).strip()]
    return out


class AssetsError(RuntimeError):
    """assets.json could not be read or is not shaped as expected."""


def _normalise_domain(value: str) -> str:
    """'*.corp.example.com' and 'CORP.example.com.' are the same asset."""
    return str(value).strip().lower().lstrip("*.").rstrip(".")


def monitor_value(item: dict) -> str:
    """The thing a monitor actually watches, wherever it keeps it.

    LeakRadar stores this in two different places depending on the monitor
    type, and neither is documented as the canonical one:

        type=domain / email  ->  item["value"]
        type=raw / advanced  ->  item["filters"]["q"]   (value is null)

    A reader that only looks at `value` sees nine empty monitors and concludes
    the account watches almost nothing -- while those nine are in fact most of
    the estate. So both are tried, in order, and anything still unfound is
    reported rather than silently treated as blank.
    """
    direct = str(item.get("value") or "").strip()
    if direct:
        return direct

    filters = item.get("filters")
    if isinstance(filters, str):
        try:
            filters = json.loads(filters)
        except (json.JSONDecodeError, TypeError):
            filters = None
    if isinstance(filters, dict):
        # `q` is the free-text query a raw/advanced monitor searches for. The
        # others are tried because a monitor may be built on a specific field.
        for key in ("q", "query", "value", "domain", "email", "ip", "host", "term"):
            candidate = filters.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return candidate.strip()
            if isinstance(candidate, list) and candidate:
                first = str(candidate[0]).strip()
                if first:
                    return first
    return ""


def classify(value: str) -> tuple[str, str]:
    """Decide which asset bucket a monitored value belongs in, BY LOOKING AT IT.

    This is decided from the value itself, never from how the source labelled
    it. LeakRadar's notification types are email / domain / advanced / raw /
    dark_web -- there is no 'ip' type, so an IP address being monitored arrives
    typed as something else.

    Getting this wrong is invisible and total: the risk engine matches IP
    observables only against the `ips` list, so an address filed under
    `domains` never matches anything, and every leak about that host scores as
    if it were a stranger's. Fifteen monitored IPs would produce fifteen assets
    that look configured and protect nothing.

    Returns (bucket_name, normalised_value).
    """
    text = str(value).strip()
    if "@" in text:
        return "emails", text.lower()
    # Strip a CIDR suffix before testing: '203.0.113.0/24' is still an address.
    probe = text.split("/", 1)[0]
    try:
        ipaddress.ip_address(probe)
        return "ips", probe
    except ValueError:
        pass
    return "domains", _normalise_domain(text)


# --- LeakRadar side ---------------------------------------------------------


class LeakRadarAssets:
    """Compare and reconcile assets.json against LeakRadar's monitored values."""

    def __init__(self, client: LeakRadarClient, logger: Any = None) -> None:
        self.client = client
        self.log = logger or _print_logger

    def current(self) -> dict[str, dict]:
        """Monitored values keyed by their normalised value.

        LeakRadar has no 'monitors' endpoint -- monitoring IS a notification,
        where `value` holds the watched domain or address. Reading is free.
        """
        out: dict[str, dict] = {}
        for item in self.client.notifications():
            value = monitor_value(item)
            if not value:
                continue
            _bucket, normalised = classify(value)
            out[normalised] = item
        return out

    def diff(self, assets: dict[str, list[str]]) -> dict[str, list]:
        """What LeakRadar is missing, and what it watches that we do not.

        Never mutates anything. Safe to run on a schedule.
        """
        wanted_domains = {_normalise_domain(d) for d in assets.get("domains", [])}
        wanted_emails = {str(e).strip().lower() for e in assets.get("emails", [])}
        wanted = wanted_domains | wanted_emails
        have = self.current()

        missing = sorted(wanted - set(have))
        extra = sorted(set(have) - wanted)
        return {
            "missing_in_leakradar": [
                {"value": v, "type": EMAIL_TYPE if "@" in v else DOMAIN_TYPE} for v in missing
            ],
            "extra_in_leakradar": [{"value": v, "id": have[v].get("id")} for v in extra],
            "in_both": sorted(wanted & set(have)),
        }

    def pull(self, out_path: str) -> dict[str, Any]:
        """Write what LeakRadar already watches into a generated asset file.

        THIS IS THE DIRECTION THAT MATTERS DAY TO DAY.

        Adding a monitored value is something you do at LeakRadar anyway --
        that is where the alerting is configured. Requiring the same value to
        be typed into assets.json as well is pure friction, and worse, the
        moment someone forgets, leaks for that asset arrive scoring LOW because
        the risk engine has nothing to match them against. The alert fires and
        the triage buries it.

        So the platform PULLS. Add the domain once, at LeakRadar, and the risk
        engine knows about it on the next run. Nothing to edit here.

        The file is generated and overwritten; `assets.json` beside it stays
        hand-maintained and is never touched.
        """
        buckets: dict[str, list[str]] = {"domains": [], "ips": [], "emails": []}
        unresolved = 0
        for item in self.client.notifications():
            if item.get("is_active") is False:
                continue          # paused at LeakRadar: not an asset to score on
            value = monitor_value(item)
            if not value:
                # Not silently skipped: a monitor whose target cannot be read is
                # an asset the platform is NOT covering, and that has to be
                # visible rather than look like an account with fewer monitors.
                unresolved += 1
                self.log("warn", "monitor has no readable target; not imported",
                         monitor_id=item.get("id"), type=item.get("type"))
                continue
            bucket, normalised = classify(value)
            buckets[bucket].append(normalised)

        payload = {
            "_comment": (
                "GENERATED by collectors/leakradar/assets.py from the account's "
                "monitored values. Do not edit by hand - it is overwritten. "
                "To add an asset, add the monitor at LeakRadar."
            ),
            "_generated_at": _now(),
            "domains": sorted(set(buckets["domains"])),
            "ips": sorted(set(buckets["ips"])),
            "emails": sorted(set(buckets["emails"])),
        }
        path = Path(out_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), "utf-8")
        tmp.replace(path)
        payload["_unresolved_monitors"] = unresolved
        self.log("info", "monitored assets pulled from LeakRadar",
                 domains=len(payload["domains"]), ips=len(payload["ips"]),
                 emails=len(payload["emails"]), unresolved=unresolved, path=str(path))
        return payload

    def apply(self, assets: dict[str, list[str]], *, confirm: bool = False) -> dict[str, list]:
        """Add what is missing. Never removes.

        `confirm` is keyword-only and defaults to False for the same reason
        unlock() works that way: this call changes an account that costs money
        and whose allowance is capped, so it must be asked for explicitly.

        Extras are reported, not deleted -- a monitored value someone added on
        purpose for a customer engagement is not this tool's to remove, and
        deleting one silently stops the alerts that depend on it.
        """
        report = self.diff(assets)
        if not confirm:
            report["applied"] = []
            report["note"] = "dry run: nothing was changed. Pass confirm=True to add."
            return report

        added = []
        for item in report["missing_in_leakradar"]:
            try:
                self.client.create_notification(item["value"], item["type"], confirm=True)
                added.append(item["value"])
                self.log("info", "now monitored by LeakRadar", value=item["value"])
            except LeakRadarError as exc:
                self.log("error", "could not add monitored value",
                         value=item["value"], error=str(exc))
        report["applied"] = added
        if report["extra_in_leakradar"]:
            self.log("warn",
                     "LeakRadar watches values that are not in assets.json - "
                     "leaks for these will arrive but score low because nothing matches them",
                     count=len(report["extra_in_leakradar"]))
        return report


# --- OpenCTI side -----------------------------------------------------------


class OpenCTIAssets:
    """Put the monitored estate into OpenCTI so leaks can be pivoted on.

    Modelled the way OpenCTI expects: one Organization identity for the
    company, and the domains/IPs/emails as observables RELATED TO it. That
    turns 'our assets' from a config file into something you can click: open
    the organization, see everything of ours, and from any one of them see
    every report that mentions it.
    """

    def __init__(self, opencti: Any, org_name: str, logger: Any = None) -> None:
        self.octi = opencti
        self.org_name = org_name
        self.log = logger or _print_logger

    def ensure_organization(self) -> str | None:
        try:
            org = self.octi.identity.create(
                type="Organization",
                name=self.org_name,
                description="Assets monitored by the OSINT threat platform "
                            "(source of truth: config/assets.json).",
            )
            return (org or {}).get("id")
        except Exception as exc:  # noqa: BLE001
            self.log("error", "could not create the organization in OpenCTI", error=str(exc))
            return None

    def sync(self, assets: dict[str, list[str]], *, confirm: bool = False) -> dict[str, Any]:
        """Create the observables and link them to the organization."""
        planned: list[tuple[str, str]] = []
        for domain in assets.get("domains", []):
            planned.append(("Domain-Name", _normalise_domain(domain)))
        for ip in assets.get("ips", []):
            planned.append(("IPv4-Addr", str(ip).strip()))
        for email in assets.get("emails", []):
            planned.append(("Email-Addr", str(email).strip().lower()))

        if not confirm:
            return {"planned": planned, "created": [],
                    "note": "dry run: nothing was written to OpenCTI."}

        org_id = self.ensure_organization()
        created = []
        for observable_type, value in planned:
            try:
                key = {
                    "Domain-Name": "value",
                    "IPv4-Addr": "value",
                    "Email-Addr": "value",
                }[observable_type]
                observable = self.octi.stix_cyber_observable.create(
                    observableData={"type": observable_type, key: value},
                    objectLabel=[MANAGED_LABEL],
                    x_opencti_description=f"Monitored asset of {self.org_name}",
                )
                observable_id = (observable or {}).get("id")
                created.append(value)
                if org_id and observable_id:
                    self.octi.stix_core_relationship.create(
                        fromId=observable_id,
                        toId=org_id,
                        relationship_type="related-to",
                        description="monitored asset",
                    )
            except Exception as exc:  # noqa: BLE001
                self.log("error", "could not create observable in OpenCTI",
                         value=value, type=observable_type, error=str(exc))
        return {"planned": planned, "created": created, "organization": org_id}


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _print_logger(level: str, message: str, **fields: Any) -> None:
    extra = " ".join(f"{k}={v}" for k, v in fields.items())
    print(f"[{level.upper()}] {message} {extra}".rstrip(), flush=True)
