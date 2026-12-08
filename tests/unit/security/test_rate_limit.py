"""Unit tests for rate limiting module."""

import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "src"))

from vnc_remote_secure.security.rate_limit import RateLimiter


class TestRateLimiter:
    def test_allows_initial_attempts(self):
        rl = RateLimiter(max_attempts=3, lockout_seconds=60, window_seconds=60)
        assert not rl.is_locked("user1")
        assert rl.remaining_attempts("user1") == 3

    def test_records_failures(self):
        rl = RateLimiter(max_attempts=3, lockout_seconds=60, window_seconds=60)
        rl.record_failure("user1")
        rl.record_failure("user1")
        assert rl.remaining_attempts("user1") == 1
        assert not rl.is_locked("user1")

    def test_locks_after_max_attempts(self):
        rl = RateLimiter(max_attempts=3, lockout_seconds=60, window_seconds=60)
        for _ in range(3):
            rl.record_failure("user1")
        assert rl.is_locked("user1")
        assert rl.get_lockout_remaining("user1") > 0

    def test_success_clears_history(self):
        rl = RateLimiter(max_attempts=3, lockout_seconds=60, window_seconds=60)
        rl.record_failure("user1")
        rl.record_failure("user1")
        rl.record_success("user1")
        assert rl.remaining_attempts("user1") == 3
        assert not rl.is_locked("user1")

    def test_different_keys_independent(self):
        rl = RateLimiter(max_attempts=2, lockout_seconds=60, window_seconds=60)
        rl.record_failure("user1")
        rl.record_failure("user1")
        assert rl.is_locked("user1")
        assert not rl.is_locked("user2")
        assert rl.remaining_attempts("user2") == 2

    def test_lockout_expires(self):
        # Unique key: lockout-escalation strikes persist in the shared
        # backend and would leak from earlier tests using 'user1'.
        import time_machine

        rl = RateLimiter(max_attempts=1, lockout_seconds=1, window_seconds=10)
        rl.record_failure("expiry-user")
        assert rl.is_locked("expiry-user")
        with time_machine.travel(datetime.now(timezone.utc) + timedelta(seconds=2), tick=False):
            assert not rl.is_locked("expiry-user")

    def test_window_pruning(self):
        import time_machine

        rl = RateLimiter(max_attempts=2, lockout_seconds=60, window_seconds=1)
        rl.record_failure("user1")
        with time_machine.travel(datetime.now(timezone.utc) + timedelta(seconds=2), tick=False):
            # Old attempt should be pruned
            assert rl.remaining_attempts("user1") == 2


class TestLockoutEscalation:
    """Progressive lockout: a persistent brute-force sweep must cost
    exponentially more than a one-off typo."""

    def test_second_lockout_doubles(self):
        import time_machine

        rl = RateLimiter(max_attempts=1, lockout_seconds=1, window_seconds=60)
        rl.record_failure("u")
        first = rl.get_lockout_remaining("u")
        with time_machine.travel(datetime.now(timezone.utc) + timedelta(seconds=2), tick=False):
            rl.is_locked("u")  # expire + clean
            rl.record_failure("u")
            second = rl.get_lockout_remaining("u")
        assert second > first

    def test_escalation_capped_at_max(self):
        rl = RateLimiter(max_attempts=1, lockout_seconds=60, window_seconds=60)
        rl.lockout_max_seconds = 120
        dur = 0
        for _ in range(6):
            dur = rl._next_lockout("u")
        # 60*2^5 = 1920 → capped at 120
        assert dur == 120

    def test_escalation_disabled(self, monkeypatch):
        monkeypatch.setenv("AUTH_LOCKOUT_ESCALATION", "false")
        rl = RateLimiter(max_attempts=1, lockout_seconds=60, window_seconds=60)
        assert rl._next_lockout("u") == 60
        assert rl._next_lockout("u") == 60

    def test_success_resets_strikes(self):
        rl = RateLimiter(max_attempts=1, lockout_seconds=60, window_seconds=60)
        rl._next_lockout("u")
        rl._next_lockout("u")
        rl.record_success("u")
        assert rl._next_lockout("u") == rl.lockout_seconds

    def test_default_ceiling_is_thirty_minutes(self):
        """Regression: the escalation ceiling must stay humane.

        A misconfigured client in a retry loop (or a shared-NAT
        attacker) must never be able to push lockouts beyond 30 min —
        the 24 h ceiling turned a simple auth mismatch into a
        day-long self-inflicted denial of service.
        """
        rl = RateLimiter(max_attempts=1, lockout_seconds=900, window_seconds=60)
        dur = 0
        for _ in range(10):
            dur = rl._next_lockout("u")
        assert dur <= 1800
        assert rl.lockout_max_seconds == 1800


class TestSecurityUnlockCli:
    def test_unlock_clears_lockout_and_strikes(self, capsys):
        """The operator recovery path must clear every namespace."""
        import argparse

        from vnc_remote_secure.cli.commands.security import _security_unlock

        rl = RateLimiter(max_attempts=1, lockout_seconds=60, window_seconds=60)
        rl.record_failure("10.0.0.9")
        assert rl.is_locked("10.0.0.9")
        args = argparse.Namespace(key=None)
        assert _security_unlock(args) == 0
        assert not rl.is_locked("10.0.0.9")
        assert rl._next_lockout("10.0.0.9") == rl.lockout_seconds

    def test_unlock_key_scoped(self, capsys):
        import argparse

        from vnc_remote_secure.cli.commands.security import _security_unlock

        rl = RateLimiter(max_attempts=1, lockout_seconds=60, window_seconds=60)
        rl.record_failure("10.0.0.1")
        rl.record_failure("10.0.0.2")
        args = argparse.Namespace(key="10.0.0.1")
        assert _security_unlock(args) == 0
        assert not rl.is_locked("10.0.0.1")
        assert rl.is_locked("10.0.0.2")


class TestCheckRateLimitEdges:
    def test_corrupt_counter_fails_closed(self, monkeypatch):
        """increment() returning garbage must deny, not fail open."""
        from vnc_remote_secure.security import rate_limit as rl

        monkeypatch.setattr(
            (
                "vnc_remote_secure.security.shared_state.get_backend"
                if False
                else "vnc_remote_secure.security.rate_limit.get_backend"
            ),
            lambda: type("B", (), {"increment": lambda self, *a, **k: None})(),
        )
        assert rl.check_rate_limit("1.2.3.4") is False

    def test_boundary_at_max(self, monkeypatch):
        """Requests == max allowed; max+1 denied."""
        import itertools

        from vnc_remote_secure.security import rate_limit as rl

        counter = itertools.count(1)
        monkeypatch.setattr(
            rl,
            "get_backend",
            lambda: type("B", (), {"increment": lambda self, *a, **k: next(counter)})(),
        )
        assert rl.check_rate_limit("1.2.3.4", max_requests=3) is True
        assert rl.check_rate_limit("1.2.3.4", max_requests=3) is True
        assert rl.check_rate_limit("1.2.3.4", max_requests=3) is True
        assert rl.check_rate_limit("1.2.3.4", max_requests=3) is False
