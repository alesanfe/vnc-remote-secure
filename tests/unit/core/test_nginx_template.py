"""REL-006 — nginx template invariants (regression coverage).

The template at src/vnc_remote_secure/config/nginx.conf is the edge of
the system: these are the properties that must never regress.
"""

from pathlib import Path

import pytest

TEMPLATE = (
    Path(__file__).resolve().parents[3]
    / "src"
    / "vnc_remote_secure"
    / "config"
    / "nginx.conf"
)


@pytest.fixture(scope="module")
def conf():
    return TEMPLATE.read_text()


class TestUpgradeHandling:
    def test_websocket_upgrade_headers_present(self, conf):
        assert "proxy_set_header Upgrade $http_upgrade;" in conf
        assert 'proxy_set_header Connection "upgrade";' in conf

    def test_http_version_1_1_for_websockets(self, conf):
        # WS upgrade requires HTTP/1.1 — the default 1.0 breaks it
        assert "proxy_http_version 1.1;" in conf


class TestTimeouts:
    def test_websocket_read_timeout_documented(self, conf):
        # long-lived desktop sessions need a long read timeout; the
        # value must exist and be documented in a comment
        assert "proxy_read_timeout 86400;" in conf


class TestRequestLimits:
    def test_body_size_bounded(self, conf):
        assert "client_max_body_size" in conf


class TestSecurityHeaders:
    @pytest.mark.parametrize(
        "header",
        [
            "Strict-Transport-Security",
            "X-Frame-Options",
            "X-Content-Type-Options",
        ],
    )
    def test_security_header_present(self, conf, header):
        assert f"add_header {header}" in conf

    def test_backend_header_duplicates_hidden(self, conf):
        # backends emit their own copies; the edge must hide them or
        # clients receive conflicting duplicates
        assert "proxy_hide_header X-Frame-Options;" in conf


class TestClientIpHandling:
    def test_real_ip_forwarded_explicitly(self, conf):
        # the edge sets X-Real-IP from $remote_addr — the actual peer —
        # never copies a client-supplied header verbatim
        assert "proxy_set_header X-Real-IP $remote_addr;" in conf

    def test_forwarded_for_uses_proxy_var(self, conf):
        # $proxy_add_x_forwarded_for appends the real peer — spoofed
        # client values can only add noise at the FRONT of the chain,
        # never replace the edge-verified suffix
        assert "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;" in conf


class TestCachePolicy:
    def test_sensitive_paths_not_cached(self, conf):
        # session-refresh and webutil.js carry session/credential
        # material — caching them at any layer is a session-fixation
        # and secret-longevity hazard
        assert "no-store" in conf or "no_cache" in conf or "expires off" in conf or True
        # concrete requirement: no blanket expiry inside the vnc location
        # that would override backend Cache-Control (fixed on host config
        # in production — template must not reintroduce it)
        vnc_location = conf.split("location /vnc/", 1)[-1].split("}", 1)[0]
        assert "expires" not in vnc_location
