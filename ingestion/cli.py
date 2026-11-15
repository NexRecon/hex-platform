"""Operator CLI for the ingestion layer.

  python -m ingestion.cli emit  --file batch.json --collector mock --source lab-rss-mock
  python -m ingestion.cli replay --key dead-letter/mock/2026/09/20/mock-...json
  python -m ingestion.cli flush-spool
  python -m ingestion.cli status
"""
import argparse
import json
import logging
import sys

from .gateway import DEAD_LETTER_PREFIX, RAW_PREFIX, Gateway

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")


def cmd_emit(gw, args):
    records = json.load(open(args.file, encoding="utf-8"))
    if isinstance(records, dict):
        records = [records]
    report = gw.emit(records, collector=args.collector, source=args.source,
                     data_type=args.type, source_ref=args.source_ref)
    print(json.dumps(report, indent=2))
    return 0 if report["accepted"] else 1


def cmd_replay(gw, args):
    """Re-emit dead-lettered records once the cause is fixed.

    The original raw record is kept in the dead-letter object, so replay is a
    fresh ingest of that record - not a patch of a half-processed event.
    """
    obj = gw.client.get_object(gw.raw_bucket, args.key)
    try:
        doc = json.loads(obj.read())
    finally:
        obj.close()
        obj.release_conn()

    items = doc.get("items", [])
    if not items:
        print("nothing to replay")
        return 0

    by_group = {}
    for it in items:
        k = (it.get("collector", "unknown"), it.get("source", "unknown"),
             it.get("data_type", "IOC"))
        by_group.setdefault(k, []).append(it["raw_data"])

    total = {"accepted": 0, "rejected": 0}
    for (collector, source, data_type), records in by_group.items():
        rep = gw.emit(records, collector=collector, source=source, data_type=data_type,
                      metadata={"replayed_from": args.key})
        total["accepted"] += rep["accepted"]
        total["rejected"] += rep["rejected"]
        print(json.dumps(rep, indent=2))

    if total["rejected"] == 0 and args.remove:
        gw.client.remove_object(gw.raw_bucket, args.key)
        print(f"removed {args.key} (fully replayed)")
    return 0


def cmd_flush(gw, _args):
    print(f"flushed {gw.flush_spool()} spooled batch(es)")
    return 0


def cmd_status(gw, _args):
    for label, prefix in (("raw batches", RAW_PREFIX), ("dead letters", DEAD_LETTER_PREFIX)):
        objs = list(gw.client.list_objects(gw.raw_bucket, prefix=prefix + "/", recursive=True))
        print(f"{label:14} {len(objs):5d}  ({sum(o.size for o in objs)} bytes)")
        for o in objs[-5:]:
            print(f"               {o.object_name}")
    coll = gw._mongo_coll("ingest_batches")
    if coll is not None:
        print(f"{'mongo batches':14} {coll.count_documents({}):5d}")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="ingestion.cli")
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("emit", help="wrap a JSON file of records and deliver it")
    e.add_argument("--file", required=True)
    e.add_argument("--collector", required=True)
    e.add_argument("--source", required=True)
    e.add_argument("--type", default="IOC")
    e.add_argument("--source-ref", default=None)
    e.set_defaults(fn=cmd_emit)

    r = sub.add_parser("replay", help="re-ingest a dead-letter object")
    r.add_argument("--key", required=True)
    r.add_argument("--remove", action="store_true", help="delete it once fully replayed")
    r.set_defaults(fn=cmd_replay)

    sub.add_parser("flush-spool", help="re-send batches spooled while MinIO was down").set_defaults(fn=cmd_flush)
    sub.add_parser("status", help="show raw/dead-letter counts").set_defaults(fn=cmd_status)

    args = p.parse_args(argv)
    return args.fn(Gateway(), args)


if __name__ == "__main__":
    sys.exit(main())
