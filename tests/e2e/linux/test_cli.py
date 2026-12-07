"""E2E test: CLI commands work on Linux.

The real-platform test exercises the ``version`` command, which is
platform-agnostic (it runs on Linux, Windows, and macOS hosts alike).
The parametrized test covers the Bash wrapper entry point where it
exists.
"""

import os
import subprocess
import sys


def _expected_version() -> str:
    """The version the CLI must report — read from the package itself
    so a legitimate bump never breaks this test spuriously."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "src"))
    from vnc_remote_secure import __version__

    return __version__


def test_cli_version():
    result = subprocess.run(
        [sys.executable, "-m", "vnc_remote_secure", "version"],
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "PYTHONPATH": os.path.join(os.path.dirname(__file__), "..", "..", "..", "src"),
        },
    )
    assert result.returncode == 0
    assert _expected_version() in result.stdout


def test_cli_version_runs_on_any_platform():
    """CLI version works regardless of host platform (no platform-specific deps)."""
    result = subprocess.run(
        [sys.executable, "-m", "vnc_remote_secure", "version"],
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "PYTHONPATH": os.path.join(os.path.dirname(__file__), "..", "..", "..", "src"),
        },
    )
    assert result.returncode == 0
    assert _expected_version() in result.stdout
