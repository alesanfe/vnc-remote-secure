#!/usr/bin/env python3
"""Coverage ratchet for critical paths (QA-001).

Not a global coverage gate — the project deliberately rejects coverage
theater (`pyproject.toml` coverage comment). This enforces minimums
ONLY on modules where untested code is a security/reliability defect
by definition: authorization, backup/restore, migrations/upgrade,
shared state, secret rotation.

Usage:
    pytest <suite> --cov=src/vnc_remote_secure --cov-report=json:/tmp/cov.json
    python tools/coverage_gate.py /tmp/cov.json

Exit 0 when every critical module meets its floor; exit 1 with a
per-module report otherwise. Floors are ratchets: they may be RAISED
as coverage improves, never lowered without a written justification
in docs/project/coverage-policy.md.
"""
import json
import sys

# module path fragment -> minimum total percent (lines+branches weighted
# as coverage.py reports "percent_covered" with branch=true)
FLOORS = {
    "security/auth_gateway.py": 75.0,
    "security/secret_rotation.py": 80.0,
    "security/shared_state.py": 85.0,
    "security/ephemeral_sessions.py": 75.0,
    "security/token_signing.py": 75.0,
    "core/backup.py": 65.0,
    "core/upgrader.py": 70.0,
    "core/config_migration.py": 65.0,
}


def main(path: str) -> int:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    files = data.get("files", {})
    failures = []
    report = []
    for fragment, floor in FLOORS.items():
        match = next((v for k, v in files.items() if k.endswith(fragment)), None)
        if match is None:
            failures.append((fragment, floor, 0.0, "not measured"))
            continue
        pct = match["summary"]["percent_covered"]
        report.append((fragment, floor, pct))
        if pct < floor:
            failures.append((fragment, floor, pct, "below floor"))
    for fragment, floor, pct in sorted(report, key=lambda r: r[2]):
        mark = "ok " if pct >= floor else "LOW"
        print(f"  [{mark}] {fragment}: {pct:.1f}% (floor {floor:.0f}%)")
    if failures:
        print(f"\ncoverage gate FAILED: {len(failures)} module(s) below floor or unmeasured")
        for frag, floor, pct, why in failures:
            print(f"  - {frag}: {pct:.1f}% < {floor:.0f}% ({why})")
        return 1
    print("coverage gate: all critical modules at or above floor")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "/tmp/cov.json"))
