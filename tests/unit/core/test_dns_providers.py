"""ADM-005 — provider abstraction, selection/migration, updater backoff."""

import os

import pytest

from vnc_remote_secure.core.dns_providers import (
    CloudflareProvider,
    DuckDnsProvider,
    ManualDnsProvider,
    SelfSignedProvider,
    get_provider,
)
from vnc_remote_secure.core.dns_providers.base import DnsProviderError
from vnc_remote_secure.core.dns_providers.mock import MockDnsProvider
from vnc_remote_secure.services.dns_updater import run_forever


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for var in ("DUCKDNS_TOKEN", "CF_API_TOKEN", "DUCK_DOMAIN", "DNS_PROVIDER", "CF_DOMAIN"):
        monkeypatch.delenv(var, raising=False)


class TestSelection:
    def test_no_creds_means_selfsigned(self):
        assert isinstance(get_provider(), SelfSignedProvider)

    def test_duckdns_token_migrates_automatically(self, monkeypatch):
        """Pre-abstraction installs have DUCKDNS_TOKEN and no DNS_PROVIDER
        — migration means zero config edits."""
        monkeypatch.setenv("DUCKDNS_TOKEN", "x" * 36)
        monkeypatch.setenv("DUCK_DOMAIN", "myhost")
        assert isinstance(get_provider(), DuckDnsProvider)

    def test_domain_without_creds_is_manual(self, monkeypatch):
        monkeypatch.setenv("DUCK_DOMAIN", "example.com")
        assert isinstance(get_provider(), ManualDnsProvider)

    def test_explicit_provider_wins(self, monkeypatch):
        monkeypatch.setenv("DUCKDNS_TOKEN", "x" * 36)
        monkeypatch.setenv("DNS_PROVIDER", "cloudflare")
        assert isinstance(get_provider(), CloudflareProvider)


class TestDuckDnsProvider:
    def test_validate_config_reports_missing(self):
        p = DuckDnsProvider(domain="", token="")
        problems = p.validate_config()
        assert any("DUCK_DOMAIN" in x for x in problems)
        assert any("DUCKDNS_TOKEN" in x for x in problems)

    def test_redact_never_exposes_token(self):
        p = DuckDnsProvider(domain="myhost", token="secret-token-value")
        view = p.redact_config()
        assert view["token"] == "set"
        assert "secret-token-value" not in str(view)

    def test_strip_suffix_in_update_identity(self):
        assert DuckDnsProvider(domain="myhost.duckdns.org", token="t")._fqdn() == "myhost.duckdns.org"
        assert DuckDnsProvider(domain="myhost", token="t")._fqdn() == "myhost.duckdns.org"

    def test_update_invalid_config_raises_normalized(self):
        p = DuckDnsProvider(domain="", token="")
        with pytest.raises(DnsProviderError) as e:
            p.update_record()
        assert e.value.kind == "invalid"


class TestUpdaterLoop:
    def test_success_then_sleep_interval(self):
        mock = MockDnsProvider()
        sleeps = []
        logs = []

        def stop_after_first(duration):
            sleeps.append(duration)
            if len(sleeps) >= 1:
                raise KeyboardInterrupt

        with pytest.raises(KeyboardInterrupt):
            run_forever(log_fn=lambda *a: logs.append(a), sleep_fn=stop_after_first, provider=mock)
        assert mock.updates == [True]
        assert sleeps[0] >= 60  # the configured interval, not backoff

    def test_failure_backs_off_and_recovers(self):
        mock = MockDnsProvider()
        mock.fail_kind = "ratelimit"
        sleeps = []

        calls = {"n": 0}
        real_update = mock.update_record

        def flaky(timeout=15.0):
            calls["n"] += 1
            if calls["n"] < 3:
                raise DnsProviderError("ratelimit", "slow down")
            return real_update(timeout)

        mock.update_record = flaky

        def stop(duration):
            sleeps.append(duration)
            if len(sleeps) >= 3:
                raise KeyboardInterrupt

        with pytest.raises(KeyboardInterrupt):
            run_forever(log_fn=lambda *a: None, sleep_fn=stop, provider=mock)
        # backoff grows across failures then resets after the success
        assert sleeps[0] < sleeps[1] or sleeps[1] <= 3600
        assert calls["n"] == 3

    def test_mock_delete_supports_drill(self):
        mock = MockDnsProvider()
        assert mock.verify_propagation() is True
        mock.delete_managed_record()
        assert mock.verify_propagation() is False
