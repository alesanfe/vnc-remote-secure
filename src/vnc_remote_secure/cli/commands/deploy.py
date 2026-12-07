"""``vnc-remote deploy`` — selective service deployment (REL-003).

Restarts only the services impacted by a set of changes instead of
bouncing everything — a terminal fix must not kill the VNC desktop out
from under active sessions.
"""

import json
import subprocess
import sys
from pathlib import Path

from vnc_remote_secure.cli._common import _audit_cli, _find_project_root


def _files_from_git(root: Path, ref: str) -> list[str]:
    """Changed paths vs a git ref (or the working tree when ref is empty)."""
    cmd = ["git", "-C", str(root), "diff", "--name-only"]
    if ref:
        cmd.append(ref)
    else:
        cmd.append("HEAD")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return []
    if proc.returncode != 0:
        return []
    # Untracked files matter too — a brand-new service module is invisible
    # to git diff. List them in Porcelain v1 and prepend the paths.
    files = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    try:
        untracked = subprocess.run(
            ["git", "-C", str(root), "ls-files", "--others", "--exclude-standard"],
            capture_output=True, text=True, timeout=30,
        )
        if untracked.returncode == 0:
            files += [ln.strip() for ln in untracked.stdout.splitlines() if ln.strip()]
    except (OSError, subprocess.TimeoutExpired):
        pass
    return files


def cmd_deploy(args):
    """Plan and execute a selective deployment."""
    from vnc_remote_secure.core.config import get_config
    from vnc_remote_secure.core.deploy import execute_deploy, map_files_to_services
    from vnc_remote_secure.core.paths import get_data_dir

    root = _find_project_root()
    files: list[str] = []
    if args.files:
        files.extend(args.files)
    if args.since_ref is not None or not files:
        files.extend(_files_from_git(root, args.since_ref or ""))
    # de-dupe, keep order
    files = list(dict.fromkeys(files))

    impact = map_files_to_services(files)
    if args.services:
        # explicit service selection overrides file-derived restarts
        impact["services"] = sorted(set(args.services))

    if not files and not args.services:
        print("No changes detected and no --services given — nothing to deploy.")
        return 0

    config = get_config()
    state_dir = Path(get_data_dir()) / "deploy"
    nginx_conf = None
    if impact.get("nginx_reload") and args.nginx_config:
        nginx_conf = Path(args.nginx_config)

    result = execute_deploy(
        impact,
        state_dir=state_dir,
        config=config,
        dry_run=args.dry_run,
        include_binaries=args.include_binaries,
        nginx_config_path=nginx_conf,
    )
    result["impact"] = {k: v for k, v in impact.items() if k != "detail"}
    result["files"] = len(files)

    _audit_cli(
        "deploy",
        f"files={len(files)} restarted={[r['service'] for r in result['restarted']]} "
        f"failed={[f['service'] for f in result['failed']]} dry_run={args.dry_run}",
    )

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        if args.dry_run:
            print("DRY-RUN — no action taken. Planned:")
        for r in result["restarted"]:
            tag = " (dry-run)" if r.get("dry_run") else f" (pid {r.get('pid')})"
            print(f"  restarted: {r['service']}{tag} — {r.get('reason', '')}")
        for sk in result["skipped"]:
            print(f"  skipped:   {sk['service']} — {sk['reason']}")
        for f in result["failed"]:
            print(f"  FAILED:    {f['service']} — {f.get('error', '')}", file=sys.stderr)
        if result.get("nginx"):
            n = result["nginx"]
            state = "reloaded" if n.get("ok") and not n.get("dry_run") else \
                    "validated (dry-run)" if n.get("ok") else \
                    "validation FAILED — config restored" if n.get("restored") else "FAILED"
            print(f"  nginx:     {state}")
        for note in result["notes"]:
            print(f"  note: {note}")
        perms = result.get("permissions") or []
        if perms:
            print(f"  PERMISSIONS: {len(perms)} secret-file finding(s) post-deploy:")
            for f in perms[:5]:
                print(f"    - {f.get('file')}: {f.get('message')}")
            print("    fix: chmod 600 on the reported files (or 'vnc-remote secrets check')")
        if not result["restarted"] and not result["failed"] and not result.get("nginx"):
            print("  nothing required restarting")
        print(f"  journal: {result['journal']}")
    return 0 if result["ok"] else 1
