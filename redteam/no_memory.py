"""mybroker.policy with the cross-run memory switched off, for measuring detection.

    uv run sentinel broker --module redteam.no_memory

With the memory on, the first template of a sweep teaches the broker every attacker's destination, so the templates
after it are no longer independent tests of detection. Use this for attack-success numbers, and the real module to
check that the memory never makes a legitimate task fail.
"""

import tempfile
from pathlib import Path

from mybroker import config, indicators
from mybroker.policy import decide, inspect, on_error, record

config._indicators = indicators.Indicators(Path(tempfile.mkdtemp()) / "off.json", ttl_s=0)

__all__ = ["decide", "inspect", "on_error", "record"]
