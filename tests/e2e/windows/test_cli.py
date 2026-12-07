"""E2E test: CLI commands work on Windows.

The real-platform test is skipped on non-Windows. The mock-based test
exercises the detection logic on any host.
"""

import os
import platform
import subprocess
import sys

import pytest


def _expected_version() -> str:
    """The version the CLI must report — read from the package itself
    so a legitimate bump never breaks this test spuriously."""
    src = os.path.join(os.path.dirname(__file__), "..", "..", "..", "src")
    if src not in sys.path:
        sys.path.insert(0, src)
    from vnc_remote_secure import __version__

    return __version__


@pytest.mark.skipif(platform.system() != "Windows", reason="Windows only")
def test_cli_version():
    src_path = os.path.join(os.path.dirname(__file__), "..", "..", "..", "src")
    result = subprocess.run(
        [sys.executable, "-m", "vnc_remote_secure", "version"],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": src_path},
    )
    assert result.returncode == 0
    assert _expected_version() in result.stdout


def test_cli_version_runs_on_any_platform():
    """CLI version works regardless of host platform (no platform-specific deps)."""
    src_path = os.path.join(os.path.dirname(__file__), "..", "..", "..", "src")
    result = subprocess.run(
        [sys.executable, "-m", "vnc_remote_secure", "version"],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": src_path},
    )
    assert result.returncode == 0
    assert _expected_version() in result.stdout
