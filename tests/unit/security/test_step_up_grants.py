"""Unit tests for operation-bound step-up grants and test isolation."""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "src"))

from vnc_remote_secure.core import test_isolation  # noqa: E402
from vnc_remote_secure.security import step_up_auth  # noqa: E402


def test_grant_and_consume():
    assert step_up_auth.grant_step_up("op", "backup.restore", "b.tar", sid="s1")
    assert step_up_auth.pending_step_up("op", "backup.restore", "b.tar")
    assert step_up_auth.consume_step_up("op", "backup.restore", "b.tar", sid="s1")


def test_consume_is_single_use():
    step_up_auth.grant_step_up("op", "backup.restore", "b.tar")
    assert step_up_auth.consume_step_up("op", "backup.restore", "b.tar")
    assert not step_up_auth.consume_step_up("op", "backup.restore", "b.tar")


def test_consume_rejects_wrong_resource():
    """A grant for backup A must not restore backup B."""
    step_up_auth.grant_step_up("op", "backup.restore", "a.tar")
    assert not step_up_auth.consume_step_up("op", "backup.restore", "b.tar")
    assert step_up_auth.consume_step_up("op", "backup.restore", "a.tar")


def test_consume_rejects_wrong_operation():
    step_up_auth.grant_step_up("op", "secrets.rotate", "X")
    assert not step_up_auth.consume_step_up("op", "backup.create", "")


def test_consume_rejects_foreign_session():
    """A grant minted under sid A must not satisfy sid B."""
    step_up_auth.grant_step_up("op", "lifecycle.action", "restart", sid="session-A")
    assert not step_up_auth.consume_step_up("op", "lifecycle.action", "restart", sid="session-B")
    assert step_up_auth.consume_step_up("op", "lifecycle.action", "restart", sid="session-A")


def test_consume_rejects_missing_sid_on_bound_grant():
    """A grant minted for session A must not be consumable by a caller
    that presents no session id — the binding is only meaningful when
    equality is required, not just non-mismatch."""
    step_up_auth.grant_step_up("op", "lifecycle.action", "restart", sid="session-A")
    assert not step_up_auth.consume_step_up("op", "lifecycle.action", "restart", sid="")
    # The grant survives the rejected consume — the real session can
    # still use it.
    assert step_up_auth.consume_step_up("op", "lifecycle.action", "restart", sid="session-A")


def test_grants_are_per_user():
    step_up_auth.grant_step_up("alice", "backup.restore", "b.tar")
    assert not step_up_auth.consume_step_up("bob", "backup.restore", "b.tar")


def test_grant_expires_after_ttl():
    """A grant older than GRANT_TTL_SECONDS is dead — expiry is enforced
    by the backend TTL, not by caller discipline."""
    import time_machine

    step_up_auth.grant_step_up("op", "backup.restore", "b.tar", sid="s1")
    assert step_up_auth.pending_step_up("op", "backup.restore", "b.tar")
    with time_machine.travel(step_up_auth.time.time() + step_up_auth.GRANT_TTL_SECONDS + 5):
        assert not step_up_auth.consume_step_up("op", "backup.restore", "b.tar", sid="s1")
        assert not step_up_auth.pending_step_up("op", "backup.restore", "b.tar")


# --- isolation guard ----------------------------------------------------------


def test_guard_blocks_repo_write_in_test_mode(tmp_path, monkeypatch):
    monkeypatch.setenv("VRS_TEST_MODE", "1")
    repo_env = test_isolation._REPO_ROOT / ".env"
    with pytest.raises(test_isolation.TestIsolationError):
        test_isolation.guard_write(repo_env)


def test_guard_allows_tmp_writes(tmp_path, monkeypatch):
    monkeypatch.setenv("VRS_TEST_MODE", "1")
    test_isolation.guard_write(tmp_path / ".env")  # no raise


def test_guard_allows_override_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("VRS_TEST_MODE", "1")
    monkeypatch.setenv("VRS_DATA_DIR", str(tmp_path / "data"))
    # A repo path is still refused even with overrides set.
    with pytest.raises(test_isolation.TestIsolationError):
        test_isolation.guard_write(test_isolation._REPO_ROOT / "backups/x")


def test_guard_noop_outside_test_mode(monkeypatch):
    monkeypatch.delenv("VRS_TEST_MODE", raising=False)
    test_isolation.guard_write(test_isolation._REPO_ROOT / ".env")
    test_isolation.guard_spawn("anything")


def test_guard_spawn_blocks_in_test_mode(monkeypatch):
    monkeypatch.setenv("VRS_TEST_MODE", "1")
    monkeypatch.delenv("VRS_TEST_ALLOW_SPAWN", raising=False)
    with pytest.raises(test_isolation.TestIsolationError):
        test_isolation.guard_spawn("lifecycle runner")
    monkeypatch.setenv("VRS_TEST_ALLOW_SPAWN", "1")
    test_isolation.guard_spawn("lifecycle runner")


def test_grant_payload_missing_sid_key_denied():
    """A grant payload without a sid key is malformed — current minting
    always writes the key — and must fail closed even for a caller
    presenting an empty sid. Otherwise a foreign/corrupted row would be
    consumable as if it were an unbound grant."""
    import json
    from unittest import mock

    import vnc_remote_secure.security.step_up_auth as sua
    from vnc_remote_secure.security.shared_state import MemoryBackend

    backend = MemoryBackend()
    key = sua._grant_key("u", "open_terminal", "")
    backend.set_ttl(sua._GRANT_NS, key, json.dumps({"nonce": "abc", "issued_at": 1}), 120)
    with mock.patch.object(sua, "_grant_backend", lambda: backend):
        assert sua.consume_step_up("u", "open_terminal", "", sid="") is False


def test_legacy_null_sid_grant_not_consumable():
    """Grants minted before the sid-binding fix stored sid as JSON null
    (unbound). They must fail closed for every caller — the binding was
    never established, so nothing legitimate can match."""
    import json
    from unittest import mock

    import vnc_remote_secure.security.step_up_auth as sua
    from vnc_remote_secure.security.shared_state import MemoryBackend

    backend = MemoryBackend()
    key = sua._grant_key("u", "open_terminal", "")
    backend.set_ttl(sua._GRANT_NS, key, json.dumps({"nonce": "abc", "sid": None, "issued_at": 1}), 120)
    with mock.patch.object(sua, "_grant_backend", lambda: backend):
        assert sua.consume_step_up("u", "open_terminal", "", sid="") is False
        assert sua.consume_step_up("u", "open_terminal", "", sid="real-sid") is False
