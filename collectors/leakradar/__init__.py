"""LeakRadar collector: a free polling half and a paid, human-approved half.

    collector.py         /notification_runs -> RabbitMQ      (costs nothing)
    approval_watcher.py  OpenCTI label      -> unlock        (one point each)
    client.py            the API, with unlock() gated on approved=True
    redact_log.py        the allowlist for what may appear in a log line

See docs/sources/leakradar.md.
"""
