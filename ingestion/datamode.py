"""Lab or real data: which stores this environment uses.

DATA_MODE is chosen once per environment, never per record
(docs/team-deployment.md §7.4). Synthetic lab data and real data never share a
bucket, a database or an index, so switching the mode never mixes them, and
switching back finds the lab as it was.

    lab    raw-data        <MONGO_DB>        ti-observables       ti-alerts
    real   real-raw-data   <MONGO_DB>_real   ti-real-observables  ti-real-alerts

No dependencies, so the alerter and publisher images can carry this file alone.
"""
import os

MODES = ("lab", "real")


def mode(env=None):
    env = os.environ if env is None else env
    value = str(env.get("DATA_MODE") or "real").strip().lower()
    if value not in MODES:
        raise ValueError(f"DATA_MODE must be one of {', '.join(MODES)}, not {value!r}")
    return value


def stores(env=None):
    env = os.environ if env is None else env
    real = mode(env) == "real"
    db = env.get("MONGO_DB") or "osint"
    return {
        "mode": "real" if real else "lab",
        "raw_bucket": "real-raw-data" if real else "raw-data",
        "mongo_db": f"{db}_real" if real else db,
        "observables_index": "ti-real-observables" if real else "ti-observables",
        "alerts_index": "ti-real-alerts" if real else "ti-alerts",
        "reference_index": "ti-real-indicators" if real else "ti-indicators",
    }
