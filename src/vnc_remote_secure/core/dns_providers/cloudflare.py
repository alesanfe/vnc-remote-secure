"""Cloudflare provider — API-token backed. Minimal but real: zone
lookup, record lookup, record create/update. Secrets live in env,
never in logs."""

from __future__ import annotations

import os
import socket

from vnc_remote_secure.core.dns_providers.base import DnsProvider, DnsProviderError, DnsRecord

_API = "https://api.cloudflare.com/client/v4"


class CloudflareProvider(DnsProvider):
    name = "cloudflare"

    def __init__(self, domain: str | None = None, token: str | None = None, zone: str | None = None):
        self.domain = (domain if domain is not None else os.environ.get("CF_DOMAIN", "")).strip()
        self.token = token if token is not None else os.environ.get("CF_API_TOKEN", "")
        # zone defaults to the registrable domain tail — correct for
        # simple setups, overridable for delegated subdomains.
        self.zone = (zone if zone is not None else os.environ.get("CF_ZONE", "")).strip() or (
            ".".join(self.domain.split(".")[-2:]) if self.domain.count(".") >= 1 else self.domain
        )

    def validate_config(self) -> list[str]:
        problems = []
        if not self.domain:
            problems.append("CF_DOMAIN is empty")
        if not self.token:
            problems.append("CF_API_TOKEN is empty")
        if not self.zone:
            problems.append("CF_ZONE could not be derived from CF_DOMAIN")
        return problems

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"}

    def _request(self, method: str, path: str, timeout: float, **kw):
        import json as _json

        from vnc_remote_secure.security.http_client import secure_request

        body = _json.dumps(kw["json"]).encode() if "json" in kw else None
        try:
            resp = secure_request(
                method, f"{_API}{path}", body=body, headers=self._headers(), timeout=timeout
            )
        except Exception as exc:  # noqa: BLE001
            raise DnsProviderError("network", f"Cloudflare API unreachable: {exc}") from exc
        if resp.status_code in (401, 403):
            raise DnsProviderError("auth", "Cloudflare rejected the API token")
        if resp.status_code == 429:
            raise DnsProviderError("ratelimit", "Cloudflare rate limited the request")
        try:
            return resp.json()
        except ValueError as exc:
            raise DnsProviderError("network", f"Cloudflare returned non-JSON: HTTP {resp.status_code}") from exc

    def _zone_id(self, timeout: float) -> str:
        data = self._request("GET", f"/zones?name={self.zone}", timeout)
        zones = data.get("result") or []
        if not zones:
            raise DnsProviderError("notfound", f"zone '{self.zone}' not found in this account")
        return zones[0]["id"]

    def get_current_record(self, timeout: float = 10.0) -> DnsRecord | None:
        # Public resolution, not the API view — propagation is what the
        # user experiences.
        try:
            infos = socket.getaddrinfo(self.domain, None)
        except (socket.gaierror, socket.timeout, UnicodeError):
            return None
        addrs = tuple(sorted({i[4][0] for i in infos}))
        return DnsRecord(hostname=self.domain, addresses=addrs) if addrs else None

    def _public_ipv4(self, timeout: float) -> str | None:
        """Public IPv4 detection — explicit config wins (CF_RECORD_IP);
        otherwise api.ipify.org through the pinned client. Returns None
        when undetectable."""
        explicit = os.environ.get("CF_RECORD_IP", "").strip()
        if explicit:
            return explicit
        import ipaddress

        from vnc_remote_secure.security.http_client import secure_request

        try:
            resp = secure_request("GET", "https://api.ipify.org", timeout=timeout)
            candidate = (resp.text or "").strip()
            ipaddress.IPv4Address(candidate)
            return candidate
        except Exception:  # noqa: BLE001 — detection failure is data, not a crash
            return None

    def update_record(self, timeout: float = 15.0) -> bool:
        problems = self.validate_config()
        if problems:
            raise DnsProviderError("invalid", "; ".join(problems))
        ip = self._public_ipv4(timeout)
        if not ip:
            raise DnsProviderError("network", "could not determine public IPv4")
        zid = self._zone_id(timeout)
        data = self._request(
            "GET", f"/zones/{zid}/dns_records?type=A&name={self.domain}", timeout
        )
        records = data.get("result") or []
        if records and records[0].get("content") == ip:
            return True  # already correct — idempotent no-op
        if records:
            rid = records[0]["id"]
            out = self._request(
                "PUT", f"/zones/{zid}/dns_records/{rid}", timeout,
                json={"type": "A", "name": self.domain, "content": ip, "ttl": 120, "proxied": False},
            )
        else:
            out = self._request(
                "POST", f"/zones/{zid}/dns_records", timeout,
                json={"type": "A", "name": self.domain, "content": ip, "ttl": 120, "proxied": False},
            )
        if out.get("success"):
            return True
        raise DnsProviderError("network", "Cloudflare rejected the record write")

    def verify_propagation(self, timeout: float = 10.0) -> bool:
        return self.get_current_record(timeout=timeout) is not None

    def redact_config(self) -> dict:
        return {
            "provider": self.name,
            "domain": self.domain or None,
            "zone": self.zone or None,
            "token": "set" if self.token else "missing",
        }
