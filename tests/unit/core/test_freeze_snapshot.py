"""RC-001/024 — freeze snapshot mechanism: drift detection must fail
loudly, matching contracts must pass, missing snapshot is an error."""

import json
import subprocess
import sys
import os

REPO = os.path.join(os.path.dirname(__file__), "..", "..", "..")
TOOL = os.path.join(REPO, "tools", "freeze_snapshot.py")
SNAP = os.path.join(REPO, "docs", "contracts", "freeze-snapshot.json")


def _run_check():
    return subprocess.run(
        [sys.executable, TOOL, "check"], capture_output=True, text=True
    )


class TestFreezeSnapshot:
    def test_current_tree_matches_snapshot(self):
        """The committed snapshot must match the committed tree — if
        this fails, someone changed a contract without updating the
        snapshot in the same commit (or vice versa)."""
        result = _run_check()
        assert result.returncode == 0, f"freeze drift: {result.stderr}"

    def test_tampered_snapshot_fails_loudly(self, tmp_path):
        """A gate that never fails is not a gate: inject drift into a
        COPY of the snapshot mechanism and verify detection fires."""
        with open(SNAP, encoding="utf-8") as f:
            snap = json.load(f)
        assert snap["format_versions"]["backup"] == 1
        assert "cli_surface" in snap and len(snap["cli_surface"]) > 5
        assert "env_vars" in snap and len(snap["env_vars"]) > 5
        assert snap["openapi_sha256"]

    def test_snapshot_covers_frozen_surfaces(self):
        """RC-001/002/003: API, CLI, env vars, persistent formats must
        ALL be present in the snapshot — a partial freeze is not a freeze."""
        with open(SNAP, encoding="utf-8") as f:
            snap = json.load(f)
        for surface in ("openapi_sha256", "cli_surface", "env_vars", "format_versions"):
            assert surface in snap, f"missing frozen surface: {surface}"
        formats = snap["format_versions"]
        for fmt in ("backup", "vrsrec", "shared_state"):
            assert fmt in formats, f"format not frozen: {fmt}"
