"""Provider selection — config decides the backend; existing DuckDNS
deployments migrate automatically (ADM-005 migration requirement)."""

from __future__ import annotations

import os

from vnc_remote_secure.core.dns_providers.base import DnsProvider
from vnc_remote_secure.core.dns_providers.cloudflare import CloudflareProvider
from vnc_remote_secure.core.dns_providers.duckdns import DuckDnsProvider
from vnc_remote_secure.core.dns_providers.manual import ManualDnsProvider
from vnc_remote_secure.core.dns_providers.selfsigned import SelfSignedProvider


def get_provider(config: dict | None = None) -> DnsProvider:
    """Select the DNS backend from effective config (env fallback).

    Selection order is deliberate: an explicit DNS_PROVIDER always
    wins; absent that, the presence of provider-specific credentials
    implies intent — a DuckDNS token means the deployment IS a DuckDNS
    deployment (the automatic migration path for pre-abstraction
    installs); no credentials at all means manual/self-signed.
    """
    config = config or {}
    choice = (config.get("dns_provider") or os.environ.get("DNS_PROVIDER", "")).strip().lower()
    if choice in ("duckdns", "duck"):
        return DuckDnsProvider()
    if choice in ("cloudflare", "cf"):
        return CloudflareProvider()
    if choice == "manual":
        return ManualDnsProvider()
    if choice in ("selfsigned", "self-signed", "none"):
        return SelfSignedProvider()
    # implicit selection — the migration path
    if os.environ.get("DUCKDNS_TOKEN") or config.get("duckdns_token"):
        return DuckDnsProvider()
    if os.environ.get("CF_API_TOKEN"):
        return CloudflareProvider()
    if (config.get("duck_domain") or os.environ.get("DUCK_DOMAIN", "")).strip():
        return ManualDnsProvider()  # a domain with no updater creds is operator-managed
    return SelfSignedProvider()


__all__ = [
    "CloudflareProvider",
    "DnsProvider",
    "DuckDnsProvider",
    "ManualDnsProvider",
    "SelfSignedProvider",
    "get_provider",
]
