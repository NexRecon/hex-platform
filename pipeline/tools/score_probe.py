#!/usr/bin/env python3
"""Score one made-up leak against the CURRENT asset files and print the result.

    python tools/score_probe.py somedomain.example
    -> domain=somedomain.example matched=1 score=75 level=high assets=20

Used by scripts/verify_wiring.ps1 to answer the only question that matters
about asset syncing: if I add this asset, does the next leak mentioning it get
scored as ours?

It reads the asset files exactly as the running service does, through the same
config object, so it cannot drift from real behaviour. It publishes nothing,
stores nothing, and spends nothing -- it is a scoring dry run.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.config import PipelineConfig  # noqa: E402
from app.enrichment import enrich  # noqa: E402
from app.normalizer import normalize  # noqa: E402
from app.risk_engine import RiskEngine  # noqa: E402
from app.validator import set_lab_mode, validate_event  # noqa: E402


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: score_probe.py <domain>")
        return 2
    domain = sys.argv[1].strip().lower()

    config = PipelineConfig()
    assets = config.load_assets()
    total = sum(len(v) for v in assets.values() if isinstance(v, list))

    # The probe has to be judged on asset matching alone, so lab mode is
    # switched off for this one scoring run. Nothing is published or stored,
    # so this cannot let real data into a lab platform.
    set_lab_mode(False)

    event = normalize({
        "source": "leakradar",
        "id": "wiring-probe",
        "url": f"https://vpn.{domain}/login",
        "username": f"probe@{domain}",
        "is_email": True,
        "category": "employees",
        "unlocked": False,
    })
    validate_event(event)
    enrich(event)
    RiskEngine(assets).score(event)

    print(
        f"domain={domain} matched={len(event.risk.matched_assets)} "
        f"score={event.risk.score} level={event.risk.level} assets={total}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
