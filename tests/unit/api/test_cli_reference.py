"""DOC-027 — CLI reference is a generated artifact: it must never drift
from the argparse definitions it documents."""

import os
import subprocess
import sys

REPO = os.path.join(os.path.dirname(__file__), "..", "..", "..")
TOOL = os.path.join(REPO, "tools", "cli_reference.py")
DOC = os.path.join(REPO, "docs", "api", "cli-reference.md")


class TestCliReference:
    def test_reference_is_up_to_date(self):
        result = subprocess.run([sys.executable, TOOL, "--check"], capture_output=True, text=True)
        assert (
            result.returncode == 0
        ), "cli-reference.md is stale — regenerate with tools/cli_reference.py"

    def test_reference_covers_every_public_command(self):
        sys.path.insert(0, os.path.join(REPO, "src"))
        from vnc_remote_secure.cli._parser import create_parser

        parser = create_parser()
        doc = open(DOC, encoding="utf-8").read()
        for action in parser._actions:
            if hasattr(action, "choices") and action.choices:
                for cmd in action.choices:
                    assert f"`vnc-remote {cmd}`" in doc, f"{cmd} missing from reference"

    def test_exit_code_policy_is_linked(self):
        doc = open(DOC, encoding="utf-8").read()
        assert "cli-exit-codes.md" in doc
