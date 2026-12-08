"""Live-server tests for the noVNC static-file HTTP surface.

Runs the FastAPI novnc app on a real uvicorn instance in a temp
directory so the auth gate, static serving and 404s are exercised
end-to-end — complementing the relay unit tests (_relay_ws) and the
ephemeral e2e.
"""

import http.client
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "src"))

from vnc_remote_secure.services import novnc  # noqa: E402


@pytest.fixture
def novnc_server(monkeypatch, tmp_path, asgi_server):
    """Real uvicorn server serving a scratch static dir.

    Auth is stubbed at the module boundary — the credential-resolution
    tree is covered by auth_gateway tests; here we test the app's
    enforcement contract (401 + WWW-Authenticate vs. serve).
    """
    (tmp_path / "vnc.html").write_text("<html>novnc</html>")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "ui.js").write_text("// js")

    def fake_check(headers, client_ip=None):
        if headers.get("Cookie", "").startswith("vnc_session=good"):
            return True, ""
        return False, "missing credentials"

    monkeypatch.setattr(novnc, "_check_novnc_auth", fake_check)
    return asgi_server(novnc.make_app(str(tmp_path)))


def _req(port, path, method="GET", headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(method, path, headers=headers or {})
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    # ASGI servers emit lowercase header names — normalize.
    return resp.status, {k.lower(): v for k, v in resp.getheaders()}, body


def test_get_unauthenticated_401(novnc_server):
    status, headers, body = _req(novnc_server, "/vnc.html")
    assert status == 401
    assert "www-authenticate" in headers
    assert b"unauthorized" in body


def test_head_unauthenticated_401(novnc_server):
    """HEAD goes through the same gate — no metadata leak."""
    status, _, _ = _req(novnc_server, "/vnc.html", method="HEAD")
    assert status == 401


def test_get_authenticated_serves_file(novnc_server):
    status, _, body = _req(novnc_server, "/vnc.html", headers={"Cookie": "vnc_session=good"})
    assert status == 200
    assert b"novnc" in body


def test_head_authenticated_200(novnc_server):
    status, _, body = _req(
        novnc_server, "/vnc.html", method="HEAD", headers={"Cookie": "vnc_session=good"}
    )
    assert status == 200
    assert body == b""


def test_nested_path_served_when_authed(novnc_server):
    status, _, body = _req(novnc_server, "/app/ui.js", headers={"Cookie": "vnc_session=good"})
    assert status == 200
    assert b"// js" in body


def test_unknown_path_404_when_authed(novnc_server):
    status, _, _ = _req(novnc_server, "/missing.txt", headers={"Cookie": "vnc_session=good"})
    assert status == 404


def test_security_headers_present(novnc_server):
    """Responses carry the shared security headers."""
    _, headers, _ = _req(novnc_server, "/vnc.html", headers={"Cookie": "vnc_session=good"})
    # At minimum the standard hardening headers are set.
    assert any(k.lower().startswith("x-") or k == "content-security-policy" for k in headers)


def test_query_string_does_not_bypass_auth(novnc_server):
    """/?x=1 must hit the same auth gate as / — the WS-upgrade check
    strips the query, and so does static serving."""
    status, _, _ = _req(novnc_server, "/vnc.html?cache=bust")
    assert status == 401


def test_traversal_does_not_escape_root(novnc_server):
    """../ segments must not escape the noVNC directory."""
    status, _, _ = _req(
        novnc_server, "/..%2f..%2fetc%2fpasswd", headers={"Cookie": "vnc_session=good"}
    )
    assert status in (400, 404)


def test_session_refresh_requires_auth(novnc_server):
    status, _, body = _req(novnc_server, "/session-refresh")
    assert status == 401
    assert b"unauthorized" in body


def test_session_refresh_reissues_cookie(novnc_server, monkeypatch):
    """The desktop heartbeat must advance the sliding session and keep
    the hardened cookie attributes (Secure behind the HTTPS proxy)."""
    from vnc_remote_secure.security import sessions

    monkeypatch.setattr(sessions, "refresh_session_cookie", lambda raw: "fresh-token")
    status, headers, body = _req(
        novnc_server,
        "/session-refresh",
        headers={
            "Cookie": "vnc_session=good",
            "X-Forwarded-Proto": "https",
        },
    )
    assert status == 200
    assert b'"refreshed":true' in body
    cookie = headers.get("set-cookie", "")
    assert "vnc_session=fresh-token" in cookie
    assert "HttpOnly" in cookie
    assert "Secure" in cookie
    assert "samesite=strict" in cookie.lower()


def test_autologin_webutil_includes_session_heartbeat(tmp_path, monkeypatch):
    """The served webutil patch carries the reconnect-safe session beat."""
    monkeypatch.setenv("VNC_PASSWORD", "secret")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "webutil.js").write_text(
        "export function getConfigVar(name, defVal) {\n"
        "const val = getHashVar(name);\n"
        "return val || defVal;\n"
        "}\n"
    )
    patched = novnc._autologin_webutil(str(tmp_path))
    assert "session-refresh" in patched
    assert "setInterval" in patched
    assert "credentials: 'same-origin'" in patched


def test_autologin_webutil_includes_desktop_controls(tmp_path, monkeypatch):
    """The served webutil patch carries the audio/gamepad control-bar module."""
    monkeypatch.setenv("VNC_PASSWORD", "secret")
    monkeypatch.setenv("AUDIO_STREAM_PORT", "7777")
    monkeypatch.setenv("GAMEPAD_PORT", "7788")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "webutil.js").write_text(
        "export function getConfigVar(name, defVal) {\n"
        "const val = getHashVar(name);\n"
        "return val || defVal;\n"
        "}\n"
    )
    patched = novnc._autologin_webutil(str(tmp_path))
    assert "noVNC_control_bar" in patched
    assert "vrs_audio_button" in patched
    assert "vrs_gamepad_button" in patched
    assert "MediaSource" in patched
    assert "audio/mpeg" in patched
    assert "button_" in patched
    assert "axis_" in patched
    assert "7777" in patched
    assert "7788" in patched
    # No double-encoded SVG color fills.
    assert "%23000" not in patched


def test_controls_injection_edge_vs_direct_urls():
    """Same-origin paths behind the edge, raw service ports on direct access."""
    js = novnc._controls_injection()
    assert "window.location.port === '443'" in js
    assert "wsUrl('/audio/'" in js
    assert "wsUrl('/gamepad/'" in js
