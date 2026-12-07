"""DNS provider abstraction (ADM-005) — the minimal interface every
dynamic-DNS backend implements.

Design contract:

- **Secrets never exposed**: ``redact_config`` produces the log-safe
  view; no method ever returns or logs secret material. Token-bearing
  URLs are constructed inside the provider and never stringified into
  logs.
- **Timeouts defined**: every network operation takes an explicit
  timeout; there is no such thing as a blocking-until-heat-death DNS
  operation in this product.
- **Errors normalized**: providers raise ``DnsProviderError`` with a
  stable ``kind`` (auth/ratelimit/network/invalid/notfound) so the
  updater loop can back off correctly without parsing vendor strings.
- **Idempotent operations**: ``update_record`` with the already-current
  value is a successful no-op, never an error.
"""

from __future__ import annotations

from dataclasses import dataclass


class DnsProviderError(Exception):
    """Normalized provider failure.

    ``kind`` is one of: ``auth``, ``ratelimit``, ``network``,
    ``invalid``, ``notfound`` — the updater loop decides retry/backoff
    from the kind, not from vendor-specific messages.
    """

    def __init__(self, kind: str, message: str, retry_after: float | None = None):
        super().__init__(message)
        self.kind = kind
        self.retry_after = retry_after


@dataclass(frozen=True)
class DnsRecord:
    """A resolved DNS record view."""

    hostname: str
    addresses: tuple[str, ...]


class DnsProvider:
    """The interface every backend implements. Not a formal Protocol
    because the mock provider must subclass it in tests regardless of
    typing runtime support."""

    name = "abstract"

    def validate_config(self) -> list[str]:
        """Return config problems (empty list = valid). Pure — no I/O."""
        raise NotImplementedError

    def get_current_record(self, timeout: float = 10.0) -> DnsRecord | None:
        """Resolve the managed hostname; None when unresolvable."""
        raise NotImplementedError

    def update_record(self, timeout: float = 15.0) -> bool:
        """Point the managed hostname at the current public IP.
        Returns True when the record is correct afterwards (including
        the already-correct no-op). Raises DnsProviderError otherwise."""
        raise NotImplementedError

    def verify_propagation(self, timeout: float = 10.0) -> bool:
        """Whether public resolution matches the intended record."""
        raise NotImplementedError

    def delete_managed_record(self, timeout: float = 15.0) -> bool:
        """Remove the managed record when the provider supports it;
        providers without deletion support return False harmlessly."""
        return False

    def redact_config(self) -> dict:
        """The log/diagnostics-safe view of provider config."""
        raise NotImplementedError

    def diagnose(self) -> dict:
        """Structured provider-specific diagnostics for doctor."""
        return {"provider": self.name, "config": self.redact_config()}
