"""DuckDNS provider — the historical default backend, restored as a
first-class implementation of the ADM-005 interface."""

from __future__ import annotations

import ipaddress
import os
import socket

from vnc_remote_secure.core.dns_providers.base import DnsProvider, DnsProviderError, DnsRecord

_UPDATE_URL = "https://www.duckdns.org/update"


def _strip_suffix(domain: str) -> str:
    """DuckDNS update API wants the bare subdomain label."""
    d = (domain or "").strip().lower()
    return d[: -len(".duckdns.org")] if d.endswith(".duckdns.org") else d.split(".", 1)[0]


class DuckDnsProvider(DnsProvider):
    name = "duckdns"

    def __init__(self, domain: str | None = None, token: str | None = None):
        self.domain = (domain if domain is not None else os.environ.get("DUCK_DOMAIN", "")).strip()
        self.token = token if token is not None else os.environ.get("DUCKDNS_TOKEN", "")

    def validate_config(self) -> list[str]:
        problems = []
        if not self.domain:
            problems.append("DUCK_DOMAIN is empty")
        if not self.token:
            problems.append("DUCKDNS_TOKEN is empty")
        elif len(self.token) < 20:
            problems.append("DUCKDNS_TOKEN looks truncated (DuckDNS tokens are 36 chars)")
        return problems

    def _fqdn(self) -> str:
        d = self.domain.strip().lower()
        return d if ".duckdns.org" in d else f"{_strip_suffix(d)}.duckdns.org"

    def get_current_record(self, timeout: float = 10.0) -> DnsRecord | None:
        try:
            infos = socket.getaddrinfo(self._fqdn(), None)
        except (socket.gaierror, UnicodeError):
            return None
        except socket.timeout:
            return None
        addrs = tuple(sorted({i[4][0] for i in infos}))
        return DnsRecord(hostname=self._fqdn(), addresses=addrs) if addrs else None

    def update_record(self, timeout: float = 15.0) -> bool:
        """Hit the DuckDNS update endpoint. Empty ip= means 'the IP you
        are calling from' — correct for the common NAT case and avoids
        a separate what-is-my-IP dependency."""
        problems = self.validate_config()
        if problems:
            raise DnsProviderError("invalid", "; ".join(problems))
        from urllib.parse import urlencode

        from vnc_remote_secure.security.http_client import secure_request

        query = urlencode({"domains": _strip_suffix(self.domain), "token": self.token, "ip": ""})
        try:
            resp = secure_request("GET", f"{_UPDATE_URL}?{query}", timeout=timeout)
        except Exception as exc:  # noqa: BLE001 — normalized below
            raise DnsProviderError("network", f"DuckDNS update unreachable: {exc}") from exc
        body = (resp.text or "").strip().upper()
        if resp.status_code == 200 and body.startswith("OK"):
            return True
        if resp.status_code in (401, 403) or body.startswith("KO"):
            raise DnsProviderError("auth", "DuckDNS rejected the token/domain pair")
        if resp.status_code == 429:
            raise DnsProviderError("ratelimit", "DuckDNS rate limited the update")
        raise DnsProviderError(
            "network", f"DuckDNS update failed: HTTP {resp.status_code}"
        )

    def verify_propagation(self, timeout: float = 10.0) -> bool:
        """Propagation check: the record resolves to a globally routable
        address — exact-IP matching is the operator's visual check, the
        provider's job is reachability."""
        rec = self.get_current_record(timeout=timeout)
        if rec is None:
            return False
        for addr in rec.addresses:
            try:
                ip = ipaddress.ip_address(addr)
                if ip.is_global:
                    return True
            except ValueError:
                continue
        return False

    def redact_config(self) -> dict:
        return {
            "provider": self.name,
            "domain": self._fqdn() if self.domain else None,
            "token": "set" if self.token else "missing",
        }

    def diagnose(self) -> dict:
        d = super().diagnose()
        d["config_problems"] = self.validate_config()
        try:
            rec = self.get_current_record(timeout=5.0)
            d["current_record"] = list(rec.addresses) if rec else None
        except Exception:  # noqa: BLE001 — diagnostics must never raise
            d["current_record"] = None
        return d
