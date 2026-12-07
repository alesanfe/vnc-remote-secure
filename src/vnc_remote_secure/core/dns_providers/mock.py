"""Mock provider for tests — scriptable outcomes, no network."""

from __future__ import annotations

from vnc_remote_secure.core.dns_providers.base import DnsProvider, DnsProviderError, DnsRecord


class MockDnsProvider(DnsProvider):
    name = "mock"

    def __init__(self, domain: str = "test.example.com"):
        self.domain = domain
        self.updates: list[bool] = []
        self.resolves = True
        self.fail_kind: str | None = None

    def validate_config(self) -> list[str]:
        return []

    def get_current_record(self, timeout: float = 10.0):
        if not self.resolves:
            return None
        return DnsRecord(hostname=self.domain, addresses=("203.0.113.10",))

    def update_record(self, timeout: float = 15.0) -> bool:
        if self.fail_kind:
            raise DnsProviderError(self.fail_kind, f"scripted {self.fail_kind} failure")
        self.updates.append(True)
        return True

    def verify_propagation(self, timeout: float = 10.0) -> bool:
        return self.resolves

    def delete_managed_record(self, timeout: float = 15.0) -> bool:
        self.resolves = False
        return True

    def redact_config(self) -> dict:
        return {"provider": self.name, "domain": self.domain}
