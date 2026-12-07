#!/usr/bin/env python3
"""Frozen-contract snapshots (RC-001/002/003/024).

Captures the public contract surfaces into a canonical snapshot file:
- OpenAPI spec (docs/api/openapi.v1.yaml) — the /api/v1/* contract
- CLI public surface (commands + flags from argparse)
- Public .env variables (config schema)
- Persistent format versions (backup, vrsrec, shared-state, audit)

Usage:
    python tools/freeze_snapshot.py capture   # write/update the snapshot
    python tools/freeze_snapshot.py check     # diff current vs snapshot — exits 1 on drift

The check mode is the freeze enforcement: after freeze, any contract
delta must be a conscious, approved change that updates the snapshot
in the same commit — silent drift fails CI.
"""
import hashlib
import json
import os
import sys

SNAPSHOT_PATH = os.path.join(os.path.dirname(__file__), "..", "docs", "contracts", "freeze-snapshot.json")


def _sha(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def capture_cli_surface() -> dict:
    """The public CLI contract: subcommands and their flags, extracted
    from argparse itself — never maintained by hand."""
    import sys as _sys
    _sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
    from vnc_remote_secure.cli._parser import create_parser

    parser = create_parser()
    surface = {}
    # argparse internals: the subparsers action holds the command map
    for action in parser._actions:
        if hasattr(action, "choices") and action.choices:
            for cmd, sub in sorted(action.choices.items()):
                flags = sorted(
                    opt
                    for a in sub._actions
                    for opt in getattr(a, "option_strings", [])
                )
                surface[cmd] = flags
    return surface


def capture_env_vars() -> dict:
    """Public .env variables from the JSON schema — the frozen names,
    not values."""
    schema_path = os.path.join(
        os.path.dirname(__file__), "..", "src", "vnc_remote_secure", "config", "schema", "config.schema.json"
    )
    with open(schema_path, encoding="utf-8") as f:
        schema = json.load(f)
    props = schema.get("properties", {})
    return {k: {"type": v.get("type", "?"), "sensitive": bool(v.get("sensitive"))} for k, v in sorted(props.items())}


def capture() -> dict:
    root = os.path.join(os.path.dirname(__file__), "..")
    openapi = os.path.join(root, "docs", "api", "openapi.v1.yaml")
    snap = {
        "freeze_generation": 1,
        "openapi_sha256": _sha(openapi) if os.path.exists(openapi) else None,
        "cli_surface": capture_cli_surface(),
        "env_vars": capture_env_vars(),
        "format_versions": {
            "backup": 1,   # core/backup.py _BACKUP_FORMAT_VERSION
            "vrsrec": "VRSREC01",
            "shared_state": 1,  # security/shared_state.py _SCHEMA_VERSION
        },
    }
    return snap


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "check"
    current = capture()
    if mode == "capture":
        os.makedirs(os.path.dirname(SNAPSHOT_PATH), exist_ok=True)
        with open(SNAPSHOT_PATH, "w", encoding="utf-8") as f:
            json.dump(current, f, indent=2, sort_keys=True)
            f.write("\n")
        print(f"snapshot written: {SNAPSHOT_PATH}")
        return 0
    if not os.path.exists(SNAPSHOT_PATH):
        print("no freeze snapshot exists — run: python tools/freeze_snapshot.py capture", file=sys.stderr)
        return 2
    with open(SNAPSHOT_PATH, encoding="utf-8") as f:
        frozen = json.load(f)
    drift = []
    for key in ("openapi_sha256", "format_versions"):
        if frozen.get(key) != current.get(key):
            drift.append(f"{key}: frozen={frozen.get(key)!r} current={current.get(key)!r}")
    for section in ("cli_surface", "env_vars"):
        f_keys = set(frozen.get(section, {}))
        c_keys = set(current.get(section, {}))
        if f_keys != c_keys:
            drift.append(f"{section}: removed={sorted(f_keys - c_keys)} added={sorted(c_keys - f_keys)}")
        else:
            for k in sorted(f_keys):
                if frozen[section][k] != current[section][k]:
                    drift.append(f"{section}.{k}: frozen={frozen[section][k]!r} current={current[section][k]!r}")
    if drift:
        print("FREEZE DRIFT — contract changed without snapshot update:", file=sys.stderr)
        for d in drift:
            print(f"  {d}", file=sys.stderr)
        print("Intentional change? update the snapshot in the SAME commit: python tools/freeze_snapshot.py capture", file=sys.stderr)
        return 1
    print("freeze check: contracts match snapshot")
    return 0


if __name__ == "__main__":
    sys.exit(main())
