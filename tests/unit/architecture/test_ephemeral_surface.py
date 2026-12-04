"""TD-09 gate: consumers import only the ephemeral_sessions public contract.

``ephemeral_sessions.__all__`` declares the narrow interface — session
lifecycle functions plus the re-exported model surface. The raw
``SessionStore``/``get_session_store`` accessor is reachable only by
the engine infrastructure seam and the session admin CLI. This test
statically scans the package so a new consumer cannot quietly
re-tighten the coupling TD-09 removed.
"""

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parents[3] / "src" / "vnc_remote_secure"
MODULE_SUFFIX = ".ephemeral_sessions"
MODULE_FILE = "ephemeral_sessions.py"

# Files allowed to reach the raw store (``SessionStore``/
# ``get_session_store``) — every other consumer stays on ``__all__``.
RAW_STORE_ALLOWLIST = {
    "engine/infrastructure/stores.py",  # sanctioned engine seam
    "cli/commands/session.py",  # session admin surface
}
RAW_STORE_ACCESSORS = {"SessionStore", "get_session_store"}


def _imported_names(path: Path) -> set:
    names = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if (
            isinstance(node, ast.ImportFrom)
            and node.module
            and node.module.endswith(MODULE_SUFFIX)
        ):
            names.update(a.name for a in node.names)
    return names


class TestEphemeralSessionsSurface:
    def test_consumers_stay_on_public_contract(self):
        from vnc_remote_secure.security import ephemeral_sessions as mod

        public = set(mod.__all__)
        violations = []
        for path in SRC.rglob("*.py"):
            rel = path.relative_to(SRC).as_posix()
            if path.name == MODULE_FILE:
                continue
            for name in _imported_names(path):
                if name in public:
                    continue
                if name in RAW_STORE_ACCESSORS and rel in RAW_STORE_ALLOWLIST:
                    continue
                violations.append(f"{rel}: {name}")
        assert not violations, (
            "consumers importing outside ephemeral_sessions.__all__ "
            f"(TD-09 narrow interface): {violations}"
        )
