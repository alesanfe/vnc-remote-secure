"""GOV-004: single-source-of-truth version consistency.

pyproject.toml is the canonical version. Every format-required static
copy (PowerShell .psd1 manifest, Pester assertions) must match it —
a drift means the Windows build ships a lie.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def _pyproject_version() -> str:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.M)
    assert m, "pyproject.toml must declare version"
    return m.group(1)


def test_package_version_matches_pyproject():
    from importlib.metadata import version

    assert version("vnc-remote-secure") == _pyproject_version()


def test_psd1_module_version_matches_pyproject():
    psd1 = (ROOT / "src/vnc_remote_secure/native/windows/VncRemote.psd1").read_text(
        encoding="utf-8"
    )
    m = re.search(r"ModuleVersion\s*=\s*'([^']+)'", psd1)
    assert m, "VncRemote.psd1 must declare ModuleVersion"
    assert m.group(1) == _pyproject_version(), (
        "psd1 is a format-required static copy — bump it with pyproject.toml"
    )


def test_pester_version_assertions_match_pyproject():
    expected = _pyproject_version()
    for rel in ("tests/powershell/VncRemote.Tests.ps1", "tests/windows/VncRemote.Tests.ps1"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        versions = set(re.findall(r"Should -Be '(\d+\.\d+\.\d+)'", text))
        assert versions <= {expected}, (
            f"{rel} asserts stale versions {versions - {expected}} — "
            "the release checklist requires bumping them with pyproject.toml"
        )
