"""FREEZE-002 — pin the frozen exit-code contract (docs/policies/cli-exit-codes.md)."""

import sys

import pytest


class TestUsageErrorsReturn2:
    """Usage errors (missing/invalid input) exit 2 — never 0/1."""

    def test_restore_without_file_is_usage_error(self, capsys):
        from vnc_remote_secure.cli.commands import ops

        class Args:
            backup_file = None

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(sys, "argv", ["vnc-remote", "restore"])
            rc = ops.cmd_restore(Args())
        assert rc == 2

    def test_operator_invalid_action_is_usage_error(self):
        from vnc_remote_secure.cli.commands import operator

        class Args:
            action = "not-a-real-action"
            username = "x"

        rc = operator.cmd_operator(Args())
        assert rc == 2


class TestSuccessAndFailureClasses:
    def test_sigint_maps_to_130(self):
        """130 = 128+SIGINT — the shell convention, documented in the
        contract; pinned here against accidental remapping."""
        # verified in cli/_app.py main() KeyboardInterrupt path
        import inspect

        from vnc_remote_secure.cli import _app

        source = inspect.getsource(_app)
        assert "return 130" in source
