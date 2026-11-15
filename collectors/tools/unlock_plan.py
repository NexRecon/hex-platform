#!/usr/bin/env python3
"""Decide what is worth unlocking, in what order, and queue it.

    python tools/unlock_plan.py                    # the plan. Spends nothing.
    python tools/unlock_plan.py --limit 20         # the top 20
    python tools/unlock_plan.py --asset syriantec.com
    python tools/unlock_plan.py --apply --limit 20 --yes   # queue them

WHY THIS EXISTS
---------------
Measured on the live platform: 458 findings, 346 of them locked raw blocks,
and 5 pieces of evidence actually readable. The platform SEES 458 things and
can READ 5.

The only tool for closing that gap was approve.py, which labels ONE report
chosen by a search string. At one unlock per invocation, and a ceiling of 55
points a day, working through 346 records by hand is months of typing - and
every one of those invocations is a human deciding, with no information, which
of 346 identical-looking rows to buy next.

That choice is the whole problem, and it is answerable from data already
stored: which asset, confirmed or merely probable, credential or raw block,
password present or not, how many OTHER records sit behind the same file.

THIS TOOL NEVER SPENDS A POINT
------------------------------
It selects and labels. The approval watcher does the spending, because the
watcher is where every guard lives: the ledger keyed per part, the free probe
that reads the provider's `censored` flag instead of guessing, the daily
ceiling, and the `paid-but-censored` state that marks a purchase which bought
nothing. A second spending path would mean a second place for all of that to
be got wrong, and the first one took six overlapping bugs to get right.

So `--apply` adds `unlock-approved` to the chosen reports and stops. Points
are spent later, by the watcher, under LEAKRADAR_MAX_PER_DAY.

HOW IT RANKS
------------
Highest first, and every term is a fact already in the record - nothing is
inferred or scored into a single opaque number:

  1. applicability: confirmed beats probable beats a bare mention
  2. a credential with a password behind the lock beats a raw block
  3. an asset we hold fewer open findings for - breadth before depth
  4. ONE part per entry first. Twenty blocks of one stealer log cost twenty
     points and tend to describe the same compromise; twenty different files
     is twenty different answers. Later rounds go deeper.
  5. newer observations first

The ranking is printed WITH each row so a person can disagree with it.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from leakradar.approval_watcher import (  # noqa: E402
    APPROVED_LABEL, DEFAULT_LEDGER, DONE_LABEL, DRY_RUN_LABEL,
    ApprovalWatcher, SpendLedger, external_refs,
)

APPLICABILITY_RANK = {"confirmed": 0, "probable": 1, "mentioned": 2,
                      "none": 3, "unknown": 2}
TYPE_RANK = {"credential_pair": 0, "session_token": 1, "credential_no_password": 2,
             "raw_file_block": 3, "asset_mention": 4}


def event_label(event: dict) -> str:
    assessment = event.get("assessment") or {}
    return (f"{assessment.get('information_type', '?')}/"
            f"{assessment.get('asset_applicability', '?')}")


def candidates(events_col, ledger, asset_filter=""):
    """Locked findings we could still buy, with the facts used to rank them.

    TWO UNLOCK PATHS, AND THE FIRST VERSION ONLY SAW ONE.
    -----------------------------------------------------
    This queried `meta.container_id exists`, which is the raw-file path. The
    49 credential_pair records reach LeakRadar through the OTHER endpoint -
    a notification run plus a search term - and carry no container_id at all.

    So the planner could not see a single credential, while its own ranking
    put credentials first. The top 25 came back as 25 raw blocks and the rule
    that was supposed to prioritise accounts could never once apply. Exactly
    the shape of the KEV rule that required `confirmed` while the code could
    only ever produce `probable`: a rule that exists, reads correctly, and is
    unreachable.

    Both paths are gathered now, each with the aim the watcher would use.
    """
    rows = []
    # Why each rejected record was rejected. A planner that quietly drops 48
    # of 49 accounts and prints a tidy list of 25 is the same failure as a
    # report that hides its filters: the output looks complete.
    excluded = {"already_paid": 0, "no_run_id": 0, "cannot_aim": 0,
                "other_asset": 0, "not_unlockable": 0}
    for event in events_col.find({}):
        meta = event.get("meta") or {}
        assessment = event.get("assessment") or {}
        assets = (((meta.get("classification") or {}).get("matched_values"))
                  or [meta.get("monitored_value")] or [])
        assets = [str(a) for a in assets if a]
        if asset_filter and not any(asset_filter.lower() in a.lower() for a in assets):
            excluded["other_asset"] += 1
            continue

        common = {
            "event_id": event.get("id"),
            "title": str(event.get("title", ""))[:70],
            "assets": assets,
            "asset": assets[0] if assets else "—",
            "observed_at": event.get("observed_at") or "",
            "info_type": assessment.get("information_type", "unknown"),
            "applicability": assessment.get("asset_applicability", "unknown"),
            "has_password": bool(meta.get("has_password")),
        }

        raw = ApprovalWatcher._raw_target(event)
        if raw:
            container_id, entry_path, seq = raw
            # Keyed per part: the entry-level key turned out to be built on
            # censored reads that looked unlocked.
            previous = ledger.get(
                ApprovalWatcher._entry_key(container_id, entry_path, seq))
            if previous and previous.get("state") in ("committed", "done"):
                excluded["already_paid"] += 1
                continue
            # EXACT, not "one of several". `raw_part()` addresses a part by
            # (container_id, entry_path, seq) - the narrowest purchase this
            # provider offers. The first version hardcoded "asset" here, so
            # every raw row told the reader its point would buy one of several
            # matching records. That is the opposite of the truth and would
            # push someone toward the vaguer option. The run-scoped endpoint's
            # "asset" aim is a limitation of THAT endpoint, and
            # `_unlock_target` says so in as many words.
            rows.append({**common, "path": "raw", "aim": "record",
                         "container_id": container_id, "entry_path": entry_path,
                         "seq": seq, "run_id": ""})
            continue

        run_id, search, _is_email, aim = ApprovalWatcher._unlock_target(event)
        if not run_id or aim == "none":
            # The watcher refuses these rather than buy an arbitrary record
            # from the run. Offering one would waste a slot - but it is NOT
            # nothing, so it is counted and named on the page.
            info = (event.get("assessment") or {}).get("information_type", "")
            if info.startswith("credential") or info == "session_token":
                excluded["no_run_id" if not run_id else "cannot_aim"] += 1
            else:
                excluded["not_unlockable"] += 1
            continue
        leak_id = str(meta.get("leakradar_id") or "")
        previous = ledger.get(leak_id) if leak_id else None
        if previous and previous.get("state") in ("committed", "done"):
            excluded["already_paid"] += 1
            continue
        rows.append({**common, "path": "credential", "aim": aim,
                     "container_id": None, "entry_path": search or "", "seq": "",
                     "run_id": run_id})
    return rows, excluded


def rank(rows):
    """Order the candidates, and say why each one sits where it does."""
    per_entry = Counter()
    per_asset = Counter()
    for row in rows:
        per_entry[(row.get("path"), row["container_id"], row["entry_path"])] += 1
        per_asset[row["asset"]] += 1

    seen_entry = Counter()
    # Two stable passes, least significant first: newest within a tier, then
    # the tier itself. Python's sort is stable, so the second pass preserves
    # the first's order inside each group.
    ordered = sorted(rows, key=lambda r: r["observed_at"], reverse=True)
    ordered.sort(key=lambda r: (APPLICABILITY_RANK.get(r["applicability"], 2),
                                TYPE_RANK.get(r["info_type"], 3),
                                0 if r["has_password"] else 1,
                                # "record" buys the record approved; "asset"
                                # buys ONE of several matching the same term,
                                # and not necessarily this one.
                                0 if r.get("aim") == "record" else 1))

    # Breadth before depth: one part per entry in the first pass.
    first, rest = [], []
    for row in ordered:
        key = (row.get("path"), row["container_id"], row["entry_path"])
        seen_entry[key] += 1
        siblings = per_entry[key] - 1
        row["siblings"] = siblings
        aim_note = {"record": "، يشتري هذا السجل بالتحديد",
                    "asset": "، يشتري واحداً من عدة تطابق الأصل"}.get(row.get("aim"), "")
        row["why"] = (f"{row['applicability']}/{row['info_type']}"
                      + (", كلمة مرور خلف القفل" if row["has_password"] else "")
                      + aim_note
                      + (f"، و{siblings} جزءاً آخر من نفس الملف" if siblings else ""))
        (first if seen_entry[key] == 1 else rest).append(row)
    return first + rest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--limit", type=int, default=25, help="how many to plan for")
    parser.add_argument("--asset", default="", help="only this asset")
    parser.add_argument("--apply", action="store_true", help="label the chosen reports")
    parser.add_argument("--yes", action="store_true", help="required with --apply")
    args = parser.parse_args()

    from pycti import OpenCTIApiClient
    from pymongo import MongoClient

    mongo = MongoClient(os.getenv("MONGO_URI", "mongodb://mongo:27017"))
    events_col = mongo[os.getenv("MONGO_DB", "osint")]["events"]
    ledger = SpendLedger(os.getenv("LEAKRADAR_LEDGER", DEFAULT_LEDGER))

    rows, excluded = candidates(events_col, ledger, args.asset)
    rows = rank(rows)
    if not rows:
        print("\nلا يوجد سجل مقفل قابل للفتح ضمن هذا الاختيار.\n")
        return 0

    by_asset = defaultdict(int)
    for row in rows:
        by_asset[row["asset"]] += 1

    labels = {
        "already_paid": "مدفوعة سابقاً — موجودة في الدفتر",
        "no_run_id": "بيانات اعتماد بلا notification_run_id — لا يمكن فتحها إطلاقاً",
        "cannot_aim": "بيانات اعتماد بلا ما يُصوَّب به — المراقب يرفضها",
        "other_asset": "خارج الأصل المختار",
        "not_unlockable": "ليست سجلاً قابلاً للفتح (ادعاء، ثغرة، أو ذكر عابر)",
    }
    cap = os.getenv("LEAKRADAR_MAX_PER_DAY", "0")
    print(f"\nسجلات مقفلة قابلة للفتح: {len(rows)}")
    print(f"السقف اليومي المضبوط    : {cap} (0 = بلا سقف)")
    print("موزّعة على الأصول:")
    for asset, count in sorted(by_asset.items(), key=lambda item: -item[1]):
        print(f"  {asset:28} {count}")

    shown = [(labels[k], v) for k, v in excluded.items() if v and k in labels]
    if shown:
        print("\nما استُبعد ولم يدخل الخطة:")
        for label, count in sorted(shown, key=lambda item: -item[1]):
            print(f"  {count:5}  {label}")
        if excluded["no_run_id"] or excluded["cannot_aim"]:
            print("  هذه حسابات نعرفها ولا نستطيع شراء محتواها. غيّر كلمات مرورها")
            print("  الآن — إبطال كلمة المرور لا يحتاج معرفتها.")

    chosen = rows[:args.limit]
    print(f"\nالخطة — أعلى {len(chosen)} أولوية، جزء واحد لكل ملف أولاً:\n")
    kinds = Counter(row["path"] for row in chosen)
    print(f"  منها بيانات اعتماد: {kinds.get('credential', 0)}  |  "
          f"كتل خام: {kinds.get('raw', 0)}")
    print()
    for index, row in enumerate(chosen, 1):
        where = f"seq={row['seq']}" if row["path"] == "raw" else f"run={row['run_id']}"
        print(f"{index:3}. {row['asset']:24} {where:<16} {row['title']}")
        print(f"     لماذا: {row['why']}")

    deeper = len(rows) - len(chosen)
    if deeper:
        print(f"\nو{deeper} سجلاً آخر خارج هذه الدفعة.")

    if not args.apply:
        print("\n  لم يتغيّر شيء ولم تُصرف نقطة. أضف --apply --yes لوسم هذه "
              "التقارير بـ'unlock-approved'.")
        print("  المراقب هو من يصرف، تحت السقف اليومي، ويتوقّف عند أول جزء "
              "يرجع مُقنَّعاً بعد الدفع.\n")
        return 0

    if not args.yes:
        print("\n  --apply يحتاج --yes. لم يتغيّر شيء.\n")
        return 0

    octi = OpenCTIApiClient(os.getenv("OPENCTI_URL", "http://opencti:8080"),
                            os.getenv("OPENCTI_TOKEN", ""), ssl_verify=False,
                            log_level="error")
    octi.label.read_or_create_unchecked(value=APPROVED_LABEL, color="#f59e0b")

    # ONE SMALL SEARCH PER CHOSEN ROW, not one big one.
    #
    # This asked OpenCTI for 500 reports in a single call and got back
    # `DATABASE_ERROR: Fail to execute engine pagination`. Elasticsearch
    # refuses a window that deep, so the whole --apply died after printing a
    # plan: nothing was labelled and nothing was spent, but the failure came
    # after the output that looked like success.
    #
    # Twenty narrow searches cost more round trips and cannot hit that limit.
    # They are also more precise: each one looks for the report belonging to
    # one event rather than filtering a large page down to twenty.
    labelled, skipped, missing, failed = 0, 0, 0, 0
    for row in chosen:
        term = str(row.get("title") or "")[:60].strip()
        if not term:
            missing += 1
            continue
        try:
            found = octi.report.list(search=term, first=10) or []
        except Exception as exc:  # noqa: BLE001
            print(f"  search failed for {term[:40]!r}: {type(exc).__name__}")
            failed += 1
            continue

        report = None
        for candidate in found:
            for node in external_refs(candidate):
                if (node.get("source_name") == "pipeline-event-id"
                        and str(node.get("external_id") or "") == row["event_id"]):
                    report = candidate
                    break
            if report:
                break
        if report is None:
            missing += 1
            continue

        names = []
        labels = report.get("objectLabel") or []
        if isinstance(labels, dict):
            labels = labels.get("edges") or []
        for item in labels:
            node = item.get("node", item) if isinstance(item, dict) else {}
            if node.get("value"):
                names.append(node["value"])
        if APPROVED_LABEL in names or DONE_LABEL in names or DRY_RUN_LABEL in names:
            skipped += 1
            continue
        try:
            octi.stix_domain_object.add_label(id=report["id"], label_name=APPROVED_LABEL)
            labelled += 1
        except Exception as exc:  # noqa: BLE001
            print(f"  could not label {term[:40]!r}: {type(exc).__name__}")
            failed += 1

    print(f"\n  وُسم للفتح : {labelled}")
    print(f"  متجاوَز    : {skipped} (موسوم أو مفتوح سابقاً)")
    if failed:
        print(f"  فشل البحث أو الوسم: {failed}")
    if missing:
        print(f"  لم يُعثر على تقرير في OpenCTI لـ{missing} حدثاً — "
              "لم يُنشر بعد أو عنوانه مختلف.")
    print("\n  المراقب سيلتقطها خلال 120 ثانية ويصرف نقطة لكل جزء، تحت السقف.")
    print("  راقب: docker logs -f osint-lab-leakradar-approval-1")
    print("  وتوقّف فوراً إن ظهرت حالة paid-but-censored.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
