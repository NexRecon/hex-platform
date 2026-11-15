#!/usr/bin/env python3
"""Where did the points go? Reads the provider's own balance log. Free.

    docker exec osint-lab-leakradar-collector-1 python tools/points_audit.py
    ... --limit 200      look further back
    ... --ledger         also show what THIS platform believes it spent

WHY THIS MATTERS BEFORE THE NEXT SPEND
--------------------------------------
The account showed 300000 points, then 299985. Fifteen points left without this
platform recording a single unlock -- and a budget you cannot reconcile is not a
budget. Either something outside the platform spent them (the LeakRadar web UI
counts), or something inside spent them without writing to the ledger, and those
two have very different consequences.

This also settles the question that decides whether automatic unlocking is worth
having at all: do points RENEW each day, so an unused day is wasted allowance, or
ACCUMULATE, so nothing is lost by waiting? The balance log carries every credit
and debit with its timestamp, so one call answers it instead of a week of
guessing from the daily total.

Read-only. Spends nothing.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from leakradar.client import LeakRadarClient, LeakRadarError  # noqa: E402

# VERIFIED against the live account, not guessed. The first version of this file
# tried ("amount", "points", "delta", "change", "value", "quantity") -- and the
# real endpoint returns none of them, so every row printed +0 and the tool built
# to stop guessing reported that nothing had been spent while 15 points were
# gone. The real fields are:
#
#   delta_total          the change in the balance (this is the one that counts)
#   delta_subscription   how much of it came out of the monthly allowance
#   delta_extra          how much came out of purchased extra points
#   created_at · reason · kind · metadata · id · user_email · user_id
#
# `delta_total` is listed first deliberately: falling back to a field that does
# not exist is what produced the false reading, so anything unrecognised is now
# reported as unknown rather than silently counted as zero.
AMOUNT_KEYS = ("delta_total", "delta_subscription", "delta_extra")
WHEN_KEYS = ("created_at", "timestamp", "date", "at", "occurred_at")
WHY_KEYS = ("reason", "kind", "type", "action", "description", "event", "source")

# What the provider calls each kind of spend, learned from the live log.
KIND_MEANING = {
    "raw_unlock_part": "one part of a raw file unlocked (this is what a raw_files "
                       "approval does) -- reason is <container_id>:<path>",
    "unlock_bulk": "a bulk unlock, usually from the LeakRadar web UI -- "
                   "reason is the number of records asked for",
    "unlock": "a single credential unlocked",
}


def pick(row: dict, keys: tuple[str, ...], default=None):
    for key in keys:
        if row.get(key) not in (None, ""):
            return row[key]
    return default


def amount_of(row: dict) -> tuple[int, bool]:
    """The balance change for one row, and whether it was actually readable.

    Returns (value, known). `known` is False when none of the expected fields is
    present, and the caller says so instead of showing a confident 0 -- the
    mistake that made an earlier version of this tool report "nothing spent"
    while the balance had dropped by fifteen.
    """
    for key in AMOUNT_KEYS:
        if key in row and row[key] is not None:
            try:
                return int(row[key]), True
            except (TypeError, ValueError):
                return 0, False
    return 0, False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--ledger", action="store_true",
                        help="also print this platform's own spend ledger")
    parser.add_argument("--unlocked", action="store_true",
                        help="also list the raw parts already paid for (free to re-read)")
    args = parser.parse_args()

    token = os.getenv("LEAKRADAR_TOKEN", "")
    if not token:
        print("ERROR LEAKRADAR_TOKEN is not set")
        return 2
    client = LeakRadarClient(token=token, dry_run=True)

    balance = None
    try:
        balance = client.points_remaining()
        print(f"\nPoints available now: {balance if balance is not None else 'unknown'}")
    except LeakRadarError as exc:
        print(f"\nWARN could not read the balance: {exc}")

    try:
        rows = client.balance_logs(limit=args.limit)
    except LeakRadarError as exc:
        print(f"\nERROR could not read the balance log: {exc}")
        print("      The endpoint may not exist on this plan. In that case the only")
        print("      record of spending is this platform's own ledger (--ledger).")
        return 1

    if not rows:
        print("\nThe balance log is empty: the provider records no credits or debits.")
        print("Nothing here can explain a change in the total.\n")
        return 1

    print(f"\n{len(rows)} balance-log entr(ies), newest first:")
    print("  " + "-" * 74)
    # The field names are unverified, so the raw keys of the first row are shown
    # once -- a mapping built from a guess is worse than no mapping.
    print(f"  fields present: {sorted(rows[0])}")
    print("  " + "-" * 74)

    debits = 0
    credits = 0
    unreadable = 0
    # Grouped by KIND, not by the full reason: the reason carries the container
    # id and path, so it is unique per row and grouping on it just reprints the
    # list -- which is what the first version of this tool did.
    by_kind: dict[str, list[int]] = defaultdict(list)
    by_day: dict[str, int] = defaultdict(int)
    rows_by_day: dict[str, int] = defaultdict(int)

    for row in rows[:40]:
        value, known = amount_of(row)
        when = str(pick(row, WHEN_KEYS, "?"))
        kind = str(row.get("kind") or pick(row, WHY_KEYS, "?"))
        why = str(pick(row, WHY_KEYS, "?"))
        if not known:
            unreadable += 1
        elif value < 0:
            debits += -value
        else:
            credits += value
        by_kind[kind].append(value if known else 0)
        by_day[when[:10]] += value if known else 0
        rows_by_day[when[:10]] += 1
        shown = f"{value:+6}" if known else "     ?"
        print(f"  {when[:19]:20} {shown}  {kind:18} {why[:40]}")

    if len(rows) > 40:
        print(f"  ... and {len(rows) - 40} older entr(ies); raise --limit to see them")

    print("\n  by kind:")
    for kind, values in sorted(by_kind.items(), key=lambda kv: sum(kv[1])):
        total = sum(values)
        print(f"    {kind:20} {len(values):4} row(s)  {total:+7}")
        if kind in KIND_MEANING:
            print(f"      {KIND_MEANING[kind]}")

    print("\n  by day (rows / balance change):")
    for day in sorted(rows_by_day, reverse=True)[:14]:
        print(f"    {day:12} {rows_by_day[day]:4} row(s)  {by_day[day]:+7}")

    print(f"\n  credited {credits:+}   debited -{debits}"
          + (f"   UNREADABLE {unreadable}" if unreadable else ""))
    if unreadable:
        print(f"  {unreadable} row(s) carried none of the expected amount fields "
              f"{AMOUNT_KEYS}.")
        print("  Those are shown as '?' rather than 0: the provider changed the shape,")
        print("  and counting an unknown as zero is how a spend goes unnoticed.")
    if credits and len(by_day) > 1:
        print("  A credit on more than one day means the allowance RENEWS: a day spent")
        print("  without unlocking is allowance lost, not saved.")
    elif not credits:
        print("  No credit appears in this window, so nothing here shows the allowance")
        print("  renewing. Do not assume it accumulates either -- check again tomorrow.")

    # RECONCILIATION, against today only.
    #
    # Comparing the balance to every debit in the window gives the wrong answer
    # on this account: the allowance RESETS. Observed directly -- 300000, then
    # 299985 after 15 UI unlocks, then 299984 after one of ours, then 300000
    # again with all of it wiped. So debits from an earlier period do not reduce
    # today's balance, and only today's do.
    import time as _time

    today = _time.strftime("%Y-%m-%d", _time.gmtime())
    today_debit = -min(0, by_day.get(today, 0))
    if balance is not None:
        print(f"\n  today ({today}): {rows_by_day.get(today, 0)} row(s), "
              f"{today_debit} point(s) debited")
        implied = balance + today_debit
        print(f"  balance {balance} + today's debits {today_debit} = {implied}")
        if implied % 1000 == 0:
            print(f"  {implied} is a round figure, which is consistent with an allowance")
            print("  that RESETS to it. A day spent without unlocking is allowance lost,")
            print("  not saved.")
        older = debits - today_debit
        if older:
            print(f"  {older} point(s) were debited on earlier days and are NOT reflected")
            print("  in today's balance -- that is the reset, not a discrepancy.")
    if balance is not None and debits == 0 and unreadable == 0:
        print("\n  The log shows no debit at all. If the balance has dropped, the spend")
        print("  happened outside this window -- raise --limit.")

    if args.unlocked:
        # Does a part paid for BEFORE the reset still count as unlocked? The
        # allowance resetting and an unlock being permanent are different things,
        # and assuming they move together would either waste a point or make a
        # free re-read look broken.
        try:
            parts = client.unlocked_parts()
        except LeakRadarError as exc:
            print(f"\n  could not list unlocked parts: {exc}")
        else:
            print(f"\n  raw parts already paid for: {len(parts)}")
            for part in parts[:15]:
                print(f"    container {part.get('container_id')!s:10} "
                      f"seq {part.get('seq')!s:6} "
                      f"{str(part.get('entry_path') or part.get('file_name') or '')[-58:]}")
            if len(parts) > 15:
                print(f"    ... and {len(parts) - 15} more")
            print("  Any part listed here is FREE to fetch again (no auto_unlock), so a")
            print("  re-approval in OpenCTI costs nothing.")

    if args.ledger:
        from leakradar.approval_watcher import DEFAULT_LEDGER, SpendLedger

        path = os.getenv("LEAKRADAR_LEDGER", DEFAULT_LEDGER)
        ledger = SpendLedger(path)
        print(f"\n  this platform's ledger ({path}):")
        print(f"    committed or done today - manual: {ledger.spent_today('manual')}"
              f"   auto: {ledger.spent_today('auto')}")
        print("\n  If the provider debited points that this ledger does not account for,")
        print("  they were spent outside the platform (the LeakRadar web UI counts) --")
        print("  or by something here that bypassed the ledger, which is the serious case.")
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
