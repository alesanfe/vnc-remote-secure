"""Manual / BYO-DNS provider — the operator owns DNS management; the
product only verifies resolution and reports honestly."""

from __future__ import annotations

import os
import socket

from vnc_remote_secure.core.dns_providers.base import DnsProvider, DnsRecord


class ManualDnsProvider(DnsProvider):
    name = "manual"

    def __init__(self, domain: str | None = None):
        self.domain = (domain if domain is not None else os.environ.get("DUCK_DOMAIN", "")).strip()

    def validate_config(self) -> list[str]:
        return [] if self.domain else ["domain is empty — manual DNS still needs a hostname"]

    def get_current_record(self, timeout: float = 10.0) -> DnsRecord | None:
        try:
            infos = socket.getaddrinfo(self.domain, None)
        except (socket.gaierror, socket.timeout, UnicodeError):
            return None
        addrs = tuple(sorted({i[4][0] for i in infos}))
        return DnsRecord(hostname=self.domain, addresses=addrs) if addrs else None

    def update_record(self, timeout: float = 15.0) -> bool:
        # Manual mode: updating is the operator's job. The honest answer
        # is whether the record already resolves — reporting success for
        # doing nothing would be a lie, reporting failure for a design
        # decision would be noise.
        return self.get_current_record(timeout=timeout) is not None

    def verify_propagation(self, timeout: float = 10.0) -> bool:
        return self.get_current_record(timeout=timeout) is not None

    def redact_config(self) -> dict:
        return {"provider": self.name, "domain": self.domain or None}

    def diagnose(self) -> dict:
        d = super().diagnose()
        d["note"] = "operator-managed DNS — updates happen outside the product"
        return d
