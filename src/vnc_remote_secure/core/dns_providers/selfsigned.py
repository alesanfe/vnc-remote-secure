"""Self-signed mode — no public DNS at all: LAN/local access only.
Exists so the abstraction covers the full deployment matrix and doctor
can report the mode honestly instead of a missing provider."""

from __future__ import annotations

from vnc_remote_secure.core.dns_providers.base import DnsProvider


class SelfSignedProvider(DnsProvider):
    name = "selfsigned"

    def validate_config(self) -> list[str]:
        return []

    def get_current_record(self, timeout: float = 10.0):
        return None  # no public record exists in this mode, by design

    def update_record(self, timeout: float = 15.0) -> bool:
        return True  # nothing to update is the correct outcome here

    def verify_propagation(self, timeout: float = 10.0) -> bool:
        return True  # trivially satisfied — there is nothing to propagate

    def redact_config(self) -> dict:
        return {"provider": self.name, "note": "LAN/self-signed — no public DNS"}

    def diagnose(self) -> dict:
        d = super().diagnose()
        d["note"] = "no dynamic DNS in self-signed mode — access is local"
        return d
