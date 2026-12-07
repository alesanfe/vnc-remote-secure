"""DNS updater service — the periodic loop that keeps the dynamic-DNS
record current (ADM-005). Restores the capability lost in the Python
consolidation: DUCKDNS_UPDATE_INTERVAL existed as config with no
consumer — a dead knob is a broken feature for fresh installs.

Behavior contract:
- provider chosen once at start via dns_providers.get_provider()
- successful or no-op update → sleep the configured interval
- ratelimit/network failure → exponential backoff capped at 1h,
  reset on first success
- auth/invalid failure → no retry storm: these don't heal themselves;
  back off to the maximum and log loudly every attempt
- never logs secrets — provider.redact_config() is the only config
  view this service prints
"""

from __future__ import annotations

import logging
import os
import sys
import time

logger = logging.getLogger("vnc_remote_secure.dns_updater")

_BASE_INTERVAL_S = 300  # matches DUCKDNS_UPDATE_INTERVAL default (5m)
_MAX_BACKOFF_S = 3600


def _interval() -> int:
    try:
        return max(60, int(os.environ.get("DUCKDNS_UPDATE_INTERVAL", "5")) * 60)
    except ValueError:
        return _BASE_INTERVAL_S


def run_forever(log_fn=logger.info, sleep_fn=time.sleep, provider=None) -> None:
    """The update loop, factored so tests can drive it without real
    sleeps or network."""
    from vnc_remote_secure.core.dns_providers import get_provider

    provider = provider or get_provider()
    log_fn("dns_updater starting: %s", provider.redact_config())
    problems = provider.validate_config()
    if problems:
        log_fn("dns_updater config invalid at start: %s — will retry (config may be fixed live)", "; ".join(problems))

    backoff = 0.0
    interval = _interval()
    while True:
        wait = interval
        try:
            if provider.update_record():
                if backoff:
                    log_fn("dns_updater recovered — backoff reset")
                backoff = 0.0
        except Exception as exc:  # noqa: BLE001 — provider errors normalized; foreign ones still need the backoff
            kind = getattr(exc, "kind", "network")
            retry_after = getattr(exc, "retry_after", None)
            backoff = min(_MAX_BACKOFF_S, max(60.0, backoff * 2 or 60.0))
            if retry_after:
                backoff = min(_MAX_BACKOFF_S, max(backoff, retry_after))
            wait = backoff
            log_fn(
                "dns_updater update failed (kind=%s): %s — retry in %ds",
                kind, str(exc).split("\n")[0][:200], int(wait),
            )
        sleep_fn(wait)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    run_forever()
    return 0  # unreachable — supervisor kills us


if __name__ == "__main__":
    sys.exit(main())
