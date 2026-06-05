from __future__ import annotations

import hmac
import random
import time
from typing import Any

from flask import current_app


def enforce_uniform_delay(started_at: float) -> None:
    minimum_ms = current_app.config["TIMING_MIN_DELAY_MS"]
    jitter_ms = current_app.config["TIMING_JITTER_MS"]
    elapsed_ms = (time.perf_counter() - started_at) * 1000
    target_ms = minimum_ms + random.randint(0, jitter_ms)
    remaining = max(0, target_ms - elapsed_ms)
    if remaining:
        time.sleep(remaining / 1000)


def constant_time_compare(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def finalize_with_delay(payload: Any, started_at: float) -> Any:
    enforce_uniform_delay(started_at)
    return payload
