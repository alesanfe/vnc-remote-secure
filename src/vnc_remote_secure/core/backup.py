"""Backup and restore for VNC Remote Secure.

Creates and restores ``.tar.zst`` (zstandard) backups of
configuration, SSL certificates, and runtime state. This is the
canonical Python implementation that replaces the legacy
``scripts/maintenance/backup.sh`` and ``restore.sh`` Bash scripts so
the CLI no longer delegates to Bash.

Legacy ``.tar.gz`` archives remain restorable forever — the codec is
detected by magic bytes, not by extension.

Backups can be encrypted using AES-128-CBC (Fernet) when the
``BACKUP_PASSWORD`` environment variable is set. Encrypted backups
use the ``.enc.tar.zst`` extension (``.enc.tar.gz`` for legacy) and
contain a Fernet token blob. When ``BACKUP_PASSWORD`` is unset,
backups remain plaintext (with a warning logged).
"""

import base64
import contextlib
import hashlib
import logging
import os
import secrets
import shutil
import tarfile
import time
from contextlib import suppress

from vnc_remote_secure.core.config import env_flag
from vnc_remote_secure.core.paths import (
    find_project_root,
    get_config_dir,
    get_data_dir,
    get_log_dir,
    get_run_dir,
    get_ssl_dir,
)

logger = logging.getLogger(__name__)

# Restore-time bounds: a tar-bomb would otherwise fill the disk
# during extraction. Generous ceilings — real backups contain config,
# certs and state files, far below these limits.
_MAX_BACKUP_MEMBERS = 10000
_MAX_BACKUP_FILE_SIZE = 512 * 1024 * 1024  # 512 MiB per member
_MAX_BACKUP_TOTAL_SIZE = 2 * 1024 * 1024 * 1024  # 2 GiB uncompressed

# Bumped when the archive layout changes incompatibly. Restore warns
# (but still attempts) when a backup reports a newer format.
_BACKUP_FORMAT_VERSION = 1

# Archive codec detection — magic bytes, not extensions (a renamed
# file must still restore correctly).
_GZIP_MAGIC = b"\x1f\x8b"
_ZST_MAGIC = b"\x28\xb5\x2f\xfd"


class BackupFormatError(RuntimeError):
    """Corrupt or unsupported backup container surfaced by the
    decompression/parse layer — always data, never a crash."""


def _decompress_to_tar(src: str, work_dir: str) -> str:
    """Decompress a backup archive into a plain ``.tar`` in work_dir.

    zstd (current) and gzip (legacy) streams are detected by magic
    bytes; anything else is treated as a plain tar and handed to
    tarfile, which produces the real error. The decompressed stream is
    capped at ``_MAX_BACKUP_TOTAL_SIZE`` so a compression bomb fails
    while decompressing — before tarfile ever sees it.
    """
    import gzip
    from typing import BinaryIO

    import zstandard

    raw = open(src, "rb")
    try:
        magic = raw.read(4)
        raw.seek(0)
        # Union: typeshed's GzipFile does not derive from BinaryIO.
        stream: gzip.GzipFile | zstandard.ZstdDecompressionReader | BinaryIO
        if magic[:2] == _GZIP_MAGIC:
            stream = gzip.GzipFile(fileobj=raw)
        elif magic[:4] == _ZST_MAGIC:
            stream = zstandard.ZstdDecompressor().stream_reader(raw)
        else:
            stream = raw
        out_path = os.path.join(work_dir, "_archive.tar")
        total = 0
        try:
            with open(out_path, "wb") as dst:
                while True:
                    chunk = stream.read(1 << 20)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > _MAX_BACKUP_TOTAL_SIZE:
                        raise BackupFormatError(
                            "Backup uncompressed size too large "
                            f"({total} > {_MAX_BACKUP_TOTAL_SIZE})"
                        )
                    dst.write(chunk)
        except zstandard.ZstdError as e:
            # Corrupt frames with valid magic reach here — a corrupt
            # backup is data, not a crash. Normalise at this layer so
            # every caller (verify/restore/deep-verify) is protected
            # without needing to know zstandard's exception types
            # (found by fuzzing: ZstdError escaped verify_backup).
            raise BackupFormatError(f"Archive decompression failed: {e}") from e
        if stream is not raw:
            stream.close()
        raw.close()
        return out_path
    except Exception:
        with contextlib.suppress(OSError):
            raw.close()
        raise


def _iter_backup_files(paths):
    """Yield (src_path, arcname) for every file that will be archived.

    Expands directories the same way ``tar.add(recursive=True)`` would,
    applying the same ``.log`` exclusion — but explicitly, so each
    file's content can be checksummed for the manifest.
    """
    for src, arcname in paths:
        if not os.path.exists(src):
            continue
        if os.path.isfile(src) or os.path.islink(src):
            if not arcname.endswith(".log"):
                yield src, arcname
            continue
        for root, dirs, files in os.walk(src):
            dirs.sort()
            for fname in sorted(files):
                full = os.path.join(root, fname)
                rel = os.path.relpath(full, src)
                arc = os.path.join(arcname, rel) if rel != "." else arcname
                arc = arc.replace(os.sep, "/")
                if arc.endswith(".log"):
                    continue
                yield full, arc


def _sha256_file(path: str) -> str:
    import hashlib

    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _write_backup_tar(tmp_tar: str, paths, manifest: dict, state: dict):
    """Write the tar.zst archive — zstd compression streamed under
    tarfile; ``dereference=True`` stores the CONTENT of symlinked
    files (e.g. Let's Encrypt links) instead of link members, which
    restore's ``filter='data'`` rejects anyway.

    REL-009: every file's sha256 goes into the manifest BEFORE the tar
    is written (the stream is write-once), so verify can detect missing,
    corrupted and unexpected members instead of trusting the archive
    shape. Note the inherent TOCTOU window: a file mutated mid-backup
    can mismatch its checksum — consistent backups need services
    quiesced (see docs/runbook/backup.md).
    """
    import io
    import json as _json

    import zstandard

    file_list = list(_iter_backup_files(paths))
    checksums = {}
    for src, arc in file_list:
        try:
            checksums[arc] = _sha256_file(src)
        except OSError:
            # Unreadable file: it would have been skipped silently by
            # tar before — keep it out of BOTH the checksum map and the
            # archive so verify stays consistent.
            continue
    manifest["files"] = checksums

    with open(tmp_tar, "wb") as fh:
        cctx = zstandard.ZstdCompressor(level=3)
        with cctx.stream_writer(fh) as zst:
            with tarfile.open(fileobj=zst, mode="w|", dereference=True) as tar:
                man_bytes = _json.dumps(manifest, indent=2).encode("utf-8")
                man_info = tarfile.TarInfo(name="backup-manifest.json")
                man_info.size = len(man_bytes)
                man_info.mtime = time.time()
                tar.addfile(man_info, io.BytesIO(man_bytes))
                # Include the service-manager state as a JSON file.
                state_bytes = _json.dumps(state, indent=2).encode("utf-8")
                state_info = tarfile.TarInfo(name="service_state.json")
                state_info.size = len(state_bytes)
                state_info.mtime = time.time()
                tar.addfile(state_info, io.BytesIO(state_bytes))
                for src, arc in file_list:
                    if arc not in checksums:
                        continue
                    # Directories are implicit in the file paths — adding
                    # files individually is exactly equivalent for the
                    # restore copy phase while giving per-file control.
                    tar.add(src, arcname=arc, recursive=False)


def _get_backup_key(salt: bytes | None = None, iterations: int = 600000):
    """Return a Fernet key derived from BACKUP_PASSWORD, or None.

    PBKDF2-HMAC-SHA256 with a random per-backup salt — a bare
    SHA-256(password) digest is a fast, salt-free brute-force target
    for anyone holding an encrypted backup. ``salt=None`` reproduces
    the legacy unsalted derivation so old backups still restore.
    """
    password = os.environ.get("BACKUP_PASSWORD", "")
    if not password:
        return None
    if salt is None:
        # Legacy format: SHA-256(password) — kept for restoring backups
        # created before PBKDF2 was introduced.
        digest = hashlib.sha256(password.encode("utf-8")).digest()
    else:
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return base64.urlsafe_b64encode(digest)


_PBKDF2_ITERATIONS = 600000
_SALT_LEN = 16


def _encrypt_file(source_path, dest_path):
    """Encrypt a file using Fernet (requires cryptography).

    The output format is ``salt(16B) || fernet_token`` so each backup
    derives its key under a different salt.
    """
    import secrets as _secrets

    from cryptography.fernet import Fernet

    salt = _secrets.token_bytes(_SALT_LEN)
    key = _get_backup_key(salt=salt, iterations=_PBKDF2_ITERATIONS)
    if key is None:
        raise ValueError("BACKUP_PASSWORD not set")
    fernet = Fernet(key)
    with open(source_path, "rb") as f:
        data = f.read()
    token = fernet.encrypt(data)
    with open(dest_path, "wb") as f:
        f.write(salt + token)


def _decrypt_file(source_path, dest_path):
    """Decrypt a Fernet-encrypted file.

    Tries the salted PBKDF2 format first (``salt || token``), then the
    legacy unsalted derivation for backups created by older versions.
    """
    from cryptography.fernet import Fernet, InvalidToken

    password = os.environ.get("BACKUP_PASSWORD", "")
    if not password:
        raise ValueError("BACKUP_PASSWORD not set")
    with open(source_path, "rb") as f:
        blob = f.read()
    # New format: first _SALT_LEN bytes are the PBKDF2 salt.
    if len(blob) > _SALT_LEN:
        salt, token = blob[:_SALT_LEN], blob[_SALT_LEN:]
        key = _get_backup_key(salt=salt, iterations=_PBKDF2_ITERATIONS)
        if key is None:  # unreachable: password validated non-empty above
            raise ValueError("BACKUP_PASSWORD not set")
        try:
            data = Fernet(key).decrypt(token)
            with open(dest_path, "wb") as f:
                f.write(data)
            return
        except InvalidToken:
            pass  # fall through to the legacy derivation
    key = _get_backup_key()
    if key is None:  # unreachable: password validated non-empty above
        raise ValueError("BACKUP_PASSWORD not set")
    data = Fernet(key).decrypt(blob)
    with open(dest_path, "wb") as f:
        f.write(data)


def _backup_dir() -> str:
    """Return the backups directory (under the project root)."""
    d = os.path.join(find_project_root(), "backups")
    os.makedirs(d, exist_ok=True)
    # Backups hold secrets (.env, SSL keys, signing secret) — the
    # directory must not be group/world-accessible on POSIX. On
    # Windows chmod only toggles the read-only flag, so this is a
    # no-op there and the dir inherits the project ACL.
    # nosemgrep: python.lang.security.insecure-file-permissions.insecure-file-permissions (0o700 hardens)
    with contextlib.suppress(OSError):
        os.chmod(d, 0o700)
    return d


def _collect_paths() -> list:
    """Return the list of (source, archive_name) pairs to back up."""
    paths = []
    project_root = find_project_root()

    # .env file
    env_file = os.path.join(project_root, ".env")
    if os.path.isfile(env_file):
        paths.append((env_file, ".env"))

    # System config.env seeded by the installer (Windows: ProgramData
    # root, Linux: /etc/vnc-remote-secure) — distinct from the project
    # .env and the config/ directory, and easy to miss.
    from vnc_remote_secure.platform.detection import is_windows

    sys_cfg = (
        os.path.join(
            os.environ.get("ProgramData", r"C:\ProgramData"), "VncRemoteSecure", "config.env"
        )
        if is_windows()
        else "/etc/vnc-remote-secure/config.env"
    )
    if os.path.isfile(sys_cfg):
        paths.append((sys_cfg, "system-config.env"))

    # SSL certificates (platform-aware)
    ssl_dir = get_ssl_dir()
    if os.path.isdir(ssl_dir):
        paths.append((ssl_dir, os.path.basename(ssl_dir)))

    # Config directory
    config_dir = get_config_dir()
    if os.path.isdir(config_dir):
        paths.append((config_dir, "config"))

    # Data directory (excluding logs)
    data_dir = get_data_dir()
    if os.path.isdir(data_dir):
        paths.append((data_dir, "data"))

    # Log directory: the tar filter drops *.log service output, but the
    # forensic audit chain (audit.jsonl + rotations) is durable state —
    # losing it on disk failure erases the record of who did what.
    log_dir = get_log_dir()
    if os.path.isdir(log_dir):
        paths.append((log_dir, "logs"))

    # Runtime secrets whose loss would silently invalidate every issued
    # token/session or regenerate credentials the operator never saw:
    # the signing secret, persisted auto-generated credentials, and the
    # ephemeral session store. shared_state.db is included too — it is
    # the durable record of consumed recovery codes, used TOTP
    # timesteps, and WebSocket revocations; restoring .env without it
    # would un-burn one-time credentials (replay). Only truly volatile
    # state (pids, sockets) is excluded.
    run_dir = get_run_dir()
    for name in (
        "auth_secret.key",
        "generated_credentials.env",
        "ephemeral_sessions.json",
        "instance.id",
        "shared_state.db",
    ):
        p = os.path.join(run_dir, name)
        if os.path.isfile(p):
            if name == "shared_state.db":
                # Copying a WAL-mode DB file mid-write can produce an
                # inconsistent archive (un-checkpointed WAL frames are
                # lost). Take a consistent snapshot through the SQLite
                # backup API instead; fall back to the raw file.
                snap = _snapshot_sqlite(p)
                if snap:
                    _TMP_SNAPSHOTS.append(snap)
                    paths.append((snap, f"run/{name}"))
                    continue
            paths.append((p, f"run/{name}"))

    return paths


# Snapshot temp files to delete after the archive is written.
_TMP_SNAPSHOTS: list = []


def _snapshot_sqlite(src: str) -> str | None:
    """Return a consistent copy of a WAL-mode SQLite file, or None.

    Uses the SQLite online backup API — a plain file copy of a
    WAL-mode database can miss un-checkpointed frames and archive a
    torn DB.
    """
    import sqlite3
    import tempfile

    try:
        fd, dst = tempfile.mkstemp(prefix="vnc-shared-state-", suffix=".db")
        os.close(fd)
        src_conn = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
        try:
            dst_conn = sqlite3.connect(dst)
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
        finally:
            src_conn.close()
        return dst
    except Exception:  # noqa: BLE001
        return None


def _cleanup_snapshots() -> None:
    """Remove temporary SQLite snapshots after archiving."""
    for p in _TMP_SNAPSHOTS:
        with contextlib.suppress(OSError):
            os.unlink(p)
    _TMP_SNAPSHOTS.clear()


def _canonical_backup_path(output: str, encrypted: bool) -> str:
    """Reconcile the output filename with the ACTUAL archive format.

    The extension is not cosmetic — it is part of the backup format
    contract: verify/restore decide whether to decrypt from it. An
    explicit output path like ``release-backup.tar.gz`` would otherwise
    receive encrypted zstd content while wearing a plaintext-gzip name,
    producing a backup no reader can open (the worst failure mode:
    silent until restore day). The canonical suffix is therefore
    enforced and the adjusted path returned to the caller.
    """
    for suffix in (".enc.tar.zst", ".enc.tar.gz", ".tar.zst", ".tar.gz", ".tar"):
        if output.endswith(suffix):
            output = output[: -len(suffix)]
            break
    return output + (".enc.tar.zst" if encrypted else ".tar.zst")


def create_backup(output: str | None = None) -> str:
    """Create a tar.zst backup of configuration and certificates.

    Also saves the current service-manager state (PIDs) so it can be
    restored later.

    Args:
        output: Optional output path. When ``None`` a timestamped
            filename is created in the ``backups/`` directory.

    Returns:
        The path to the created backup file.
    """
    # Load the effective env first: BACKUP_PASSWORD lives in
    # .env/config.env — without this an operator-configured password
    # would be invisible and the backup would be written UNENCRYPTED
    # (a silent security downgrade).
    from vnc_remote_secure.core.config import env_flag, load_env_file

    load_env_file()
    # Save service-manager state alongside the backup.
    try:
        from vnc_remote_secure.core.service_manager import save_state

        state = save_state()
    except Exception as e:
        logger.debug("Could not save service state: %s", e)
        state = {"pids": {}, "timestamp": time.time()}

    if output is None:
        timestamp = time.strftime("%Y%m%d_%H%M%S")
        ext = ".enc.tar.zst" if _get_backup_key() else ".tar.zst"
        # Second-resolution timestamps collide for concurrent invocations —
        # the entropy suffix keeps simultaneous backups distinct (RC-003).
        output = os.path.join(
            _backup_dir(), f"backup_{timestamp}_{secrets.token_hex(3)}{ext}"
        )
    else:
        output = _canonical_backup_path(output, bool(_get_backup_key()))
    from vnc_remote_secure.core.test_isolation import guard_write

    guard_write(output, "backup create")

    paths = _collect_paths()
    if not paths:
        # Fail loudly: returning a path to a file that was never
        # written makes callers report "Backup created: <nonexistent>".
        raise RuntimeError("No files to back up — nothing matched")

    # Create the tar.zst to a temporary path first, then encrypt.
    # The manifest lets restore warn on incompatible/newer backup
    # formats instead of guessing.
    try:
        from vnc_remote_secure import __version__ as _app_ver
    except Exception:  # noqa: BLE001
        _app_ver = "unknown"
    manifest = {
        "format_version": _BACKUP_FORMAT_VERSION,
        "created": time.time(),
        "app_version": _app_ver,
    }
    # Atomic publish (RC-003): final bytes are staged in a unique temp
    # sibling and os.replace()d into place — a concurrent reader never
    # sees a half-written backup, a host crash mid-write never leaves a
    # corrupt file behind a valid-looking name, and simultaneous backups
    # can never interleave bytes into the same file.
    entropy = secrets.token_hex(4)
    publish_tmp = output + f".tmp.{entropy}"
    stage = output + f".stage.{entropy}" if _get_backup_key() else publish_tmp
    try:
        _write_backup_tar(stage, paths, manifest, state)
    finally:
        # Snapshot temp files must not linger even when tarring fails.
        _cleanup_snapshots()

    # Encrypt if BACKUP_PASSWORD is set.
    if _get_backup_key():
        try:
            _encrypt_file(stage, publish_tmp)
        except Exception as e:
            # The operator asked for encryption by setting
            # BACKUP_PASSWORD — leaving a plaintext archive of secrets
            # behind would silently defeat that intent. Fail loudly
            # and remove the unencrypted intermediate instead.
            for leftover in (stage, publish_tmp):
                with contextlib.suppress(OSError):
                    os.unlink(leftover)
            raise RuntimeError(
                "Backup encryption failed — no plaintext backup was " f"kept: {e}"
            ) from e
        finally:
            with contextlib.suppress(OSError):
                os.unlink(stage)
        # The archive contains secrets even when encrypted —
        # owner-only read like every other credential file. chmod
        # BEFORE the atomic publish: no window with loose permissions.
        with contextlib.suppress(OSError):
            os.chmod(publish_tmp, 0o600)
        os.replace(publish_tmp, output)
        logger.info("Encrypted backup created: %s", output)
    else:
        # Hardened profiles refuse plaintext archives of secrets: the
        # bundle carries .env, TLS private keys and the signing secret
        # — a stolen archive is a full session-forgery kit. Operators
        # who genuinely want plaintext must say so explicitly.
        try:
            from vnc_remote_secure.security.profiles import resolve_profile

            profile = resolve_profile()
        except Exception:  # noqa: BLE001 - profiles missing → warn-only
            profile = ""
        if profile in ("public-hardened", "private-overlay", "trusted-lan") and not env_flag(
            "BACKUP_ALLOW_PLAINTEXT"
        ):
            with contextlib.suppress(OSError):
                os.unlink(publish_tmp)
            raise RuntimeError(
                f"Profile '{profile}' requires encrypted backups — "
                "set BACKUP_PASSWORD, or explicitly opt out with "
                "BACKUP_ALLOW_PLAINTEXT=true"
            )
        logger.warning(
            "BACKUP_PASSWORD not set — backup is unencrypted and contains "
            "secrets (.env, SSL keys). Store it securely."
        )
        # Owner-only: the plaintext archive holds .env, SSL keys and
        # the auth signing secret — the default umask would leave it
        # world-readable on Linux. chmod before the atomic publish.
        with contextlib.suppress(OSError):
            os.chmod(publish_tmp, 0o600)
        os.replace(publish_tmp, output)
        logger.info("Backup created: %s", output)
    # Retention runs only after a successful create — a failed backup
    # must never prune the surviving restore points. Best-effort:
    # pruning trouble must not fail the backup that just succeeded.
    try:
        report = prune_backups()
        if report["deleted"]:
            logger.info("Retention pruned %d old backup(s)", len(report["deleted"]))
    except Exception as e:  # noqa: BLE001 - retention is best-effort
        logger.warning("Backup retention pruning failed: %s", e)
    return output


def restore_backup(backup_file: str, dry_run: bool = False) -> bool:
    """Restore a backup archive (.tar.zst or legacy .tar.gz).

    Args:
        backup_file: Path to the backup tar.gz file.
        dry_run: When ``True``, fully decrypt, validate and extract the
            archive but skip the copy phase — nothing on disk is
            modified. Useful to verify a backup is restorable before
            committing to it.

    Returns:
        ``True`` if the restore (or the dry-run validation) completed
        successfully.
    """
    if not os.path.isfile(backup_file):
        raise FileNotFoundError(f"Backup file not found: {backup_file}")

    # Load the effective env first: BACKUP_PASSWORD lives in
    # .env/config.env — needed to decrypt .enc.tar.gz backups.
    from vnc_remote_secure.core.config import load_env_file

    load_env_file()

    project_root = find_project_root()
    temp_dir = os.path.join(project_root, "backups", "_restore_tmp")
    if os.path.exists(temp_dir):
        shutil.rmtree(temp_dir)
    os.makedirs(temp_dir, exist_ok=True)
    # nosemgrep: python.lang.security.insecure-file-permissions.insecure-file-permissions (0o700 hardens)
    with suppress(OSError):
        os.chmod(temp_dir, 0o700)  # POSIX; no-op semantics on Windows

    try:
        return _restore_from_temp(backup_file, temp_dir, project_root, dry_run)
    finally:
        # The extracted tree holds plaintext .env, SSL keys, the auth
        # signing secret and the session store — NEVER leave it on
        # disk, whether the restore succeeded, failed validation, or
        # raised mid-copy.
        shutil.rmtree(temp_dir, ignore_errors=True)


def _validate_tar_member(member, member_path, temp_dir):
    """Validate one archive member's path, link target, and size."""
    if member_path.startswith("..") or os.path.isabs(member_path):
        raise RuntimeError(f"Unsafe path in backup archive: {member.name}")
    # Resolve and ensure it stays within temp_dir.
    target = os.path.realpath(os.path.join(temp_dir, member_path))
    if not target.startswith(os.path.realpath(temp_dir) + os.sep):
        raise RuntimeError(f"Unsafe path in backup archive: {member.name}")
    # Link members: the name checks above only cover the member path —
    # a symlink/hardlink TARGET can still point outside temp_dir. On
    # interpreters where extractall(filter='data') is unavailable these
    # members extract as live links that the copy phase then follows
    # into the host filesystem. Validate the target the same way the
    # name is validated.
    if member.issym() or member.islnk():
        link_target = member.linkname or ""
        if os.path.isabs(link_target):
            raise RuntimeError(
                "Unsafe link target in backup archive: " f"{member.name} -> {link_target}"
            )
        # Hardlink targets are names in the archive root; symlink
        # targets are relative to the link's dir.
        base = os.path.dirname(member_path) if member.issym() else ""
        resolved = os.path.normpath(os.path.join(base, link_target))
        if resolved.startswith("..") or os.path.isabs(resolved):
            raise RuntimeError(
                "Unsafe link target in backup archive: " f"{member.name} -> {link_target}"
            )
    if member.size > _MAX_BACKUP_FILE_SIZE:
        raise RuntimeError(
            f"Backup member too large: {member.name} " f"({member.size} > {_MAX_BACKUP_FILE_SIZE})"
        )
    return member.size


def _extract_backup_tar(actual_tar, temp_dir):
    """Open, validate and extract the backup tarball into ``temp_dir``.

    The compressed archive is first decompressed to a plain tar via
    ``_decompress_to_tar`` (magic-byte codec detection + size cap), so
    the member scan + ``filter='data'`` extraction below operate on a
    seekable file regardless of the codec.
    """
    tar_path = _decompress_to_tar(actual_tar, temp_dir)
    try:
        with tarfile.open(tar_path, "r:") as tar:
            # Validate each member to prevent path traversal (absolute
            # paths, '..' components) before extracting. Also bound the
            # archive: member count, per-file size and total
            # uncompressed size — a tar-bomb would otherwise fill the
            # disk during extraction.
            members = tar.getmembers()
            if len(members) > _MAX_BACKUP_MEMBERS:
                raise RuntimeError(
                    "Backup has too many entries " f"({len(members)} > {_MAX_BACKUP_MEMBERS})"
                )
            total_size = sum(
                _validate_tar_member(m, os.path.normpath(m.name), temp_dir) for m in members
            )
            if total_size > _MAX_BACKUP_TOTAL_SIZE:
                raise RuntimeError(
                    "Backup uncompressed size too large "
                    f"({total_size} > {_MAX_BACKUP_TOTAL_SIZE})"
                )
            # 'data' filter additionally blocks symlink/hardlink members
            # whose targets escape temp_dir — the name checks above do
            # not cover link payloads. filter= exists on 3.12+ (and
            # backported 3.11.x); fall back to the manual checks.
            try:
                tar.extractall(temp_dir, filter="data")
            except TypeError:
                # Members were already validated above (names, links,
                # sizes) — the fallback exists only for old Pythons.
                tar.extractall(temp_dir)  # nosec B202
    except tarfile.TarError as e:
        raise RuntimeError(f"Failed to extract backup: {e}") from e


def _read_backup_manifest(temp_dir):
    """Log the backup format version; warn (not fail) on newer formats."""
    manifest_path = os.path.join(temp_dir, "backup-manifest.json")
    if not os.path.isfile(manifest_path):
        return
    try:
        import json as _json

        with open(manifest_path, encoding="utf-8") as f:
            manifest = _json.load(f)
        fmt = int(manifest.get("format_version", 0))
        if fmt > _BACKUP_FORMAT_VERSION:
            logger.warning(
                "Backup format v%s is newer than supported v%s — "
                "restoring anyway, some members may be ignored",
                fmt,
                _BACKUP_FORMAT_VERSION,
            )
        else:
            logger.info(
                "Backup format v%s (created by v%s)", fmt, manifest.get("app_version", "unknown")
            )
    except (ValueError, OSError) as e:
        logger.warning("Unreadable backup manifest: %s", e)


def _snapshot_env_history(temp_dir, project_root) -> None:
    """Snapshot the live .env before overwriting — a restore to the
    wrong backup stays recoverable via ``config rollback``."""
    try:
        from vnc_remote_secure.core import config_history

        env_dst = os.path.join(project_root, ".env")
        env_src = os.path.join(temp_dir, ".env")
        diff = None
        if os.path.isfile(env_src) and os.path.isfile(env_dst):
            # Which KEYS differ between the live file and the restored
            # one — names only, the sidecar never stores a value.
            diff = config_history._diff_keys(open(env_dst, "rb").read(), open(env_src, "rb").read())
        config_history.snapshot(env_dst, reason="backup restore", changed_keys=diff)
    except OSError:
        pass  # history is best-effort


def _restore_system_config(temp_dir) -> str | None:
    """Restore the system config.env captured as 'system-config.env'
    (Windows: ProgramData root; Linux: /etc/vnc-remote-secure).

    Returns the destination path when a captured file existed (even if
    the copy failed — the permission pass still needs to see it), else
    ``None``.
    """
    sys_cfg_src = os.path.join(temp_dir, "system-config.env")
    if not os.path.isfile(sys_cfg_src):
        return None
    from vnc_remote_secure.platform.detection import is_windows

    sys_cfg_dst = (
        os.path.join(
            os.environ.get("ProgramData", r"C:\ProgramData"), "VncRemoteSecure", "config.env"
        )
        if is_windows()
        else "/etc/vnc-remote-secure/config.env"
    )
    try:
        os.makedirs(os.path.dirname(sys_cfg_dst), exist_ok=True)
        shutil.copy2(sys_cfg_src, sys_cfg_dst)
    except OSError as e:
        logger.warning("Could not restore system config.env: %s", e)
    return sys_cfg_dst


def _restore_ssl_certs(temp_dir) -> str:
    """Restore SSL certs; returns the live SSL dir."""
    ssl_dir = get_ssl_dir()
    for name in ("ssl", os.path.basename(get_ssl_dir())):
        src = os.path.join(temp_dir, name)
        if os.path.isdir(src):
            os.makedirs(ssl_dir, exist_ok=True)
            for item in os.listdir(src):
                s = os.path.join(src, item)
                d = os.path.join(ssl_dir, item)
                if os.path.isfile(s):
                    shutil.copy2(s, d)
    return ssl_dir


def _restore_run_secrets(temp_dir) -> str:
    """Restore runtime secrets (auth secret, generated credentials,
    ephemeral session store) captured under 'run/'; returns the live
    run dir."""
    run_dst = get_run_dir()
    run_src = os.path.join(temp_dir, "run")
    if os.path.isdir(run_src):
        os.makedirs(run_dst, exist_ok=True)
        for item in os.listdir(run_src):
            s = os.path.join(run_src, item)
            if not os.path.isfile(s):
                continue
            if item == "ephemeral_sessions.json" and not env_flag("RESTORE_KEEP_SESSIONS"):
                # Stale-session rule: a share link revoked AFTER the
                # backup was taken would be resurrected by a blind
                # copy (revocations live in shared_state, but that
                # snapshot is also stale). Default: drop the session
                # store — RESTORE_KEEP_SESSIONS=1 opts back in for
                # machine-rebuild restores where links must survive.
                # Consumed single-use claims stay in shared_state.db,
                # so burned links cannot be re-activated anyway.
                logger.info(
                    "Skipping ephemeral_sessions.json — restored "
                    "sessions are expired by default "
                    "(RESTORE_KEEP_SESSIONS=1 to keep)"
                )
                continue
            shutil.copy2(s, os.path.join(run_dst, item))
    return run_dst


def _restore_service_state(temp_dir) -> None:
    """Restore service-manager state (PIDs) if available in the
    extracted archive."""
    try:
        from vnc_remote_secure.core.service_manager import restore_state

        state_file = os.path.join(temp_dir, "service_state.json")
        if os.path.isfile(state_file):
            import json

            with open(state_file, encoding="utf-8") as f:
                state = json.load(f)
            restore_state(state)
    except Exception as e:
        logger.debug("Could not restore service state: %s", e)


def _snapshot_pre_restore(temp_dir, project_root) -> str | None:
    """Copy every live file the restore is about to overwrite into
    ``backups/pre-restore-<ts>/`` — REL-009 interrupted/wrong-restore
    recovery for everything BEYOND .env (which the config-history
    sidecar already covers).

    Only files that actually exist at the destination are snapshotted,
    so the cost is bounded by what the backup would overwrite — never
    by the size of the live data dir. Returns the snapshot dir or None.
    """
    import time as _time

    dest_roots = {
        ".env": os.path.join(project_root, ".env"),
        "config": str(get_config_dir()),
        "data": str(get_data_dir()),
        "logs": str(get_log_dir()),
    }
    snap = os.path.join(project_root, "backups", f"pre-restore-{int(_time.time())}")
    copied = 0
    for arc_root, live_root in dest_roots.items():
        src_base = os.path.join(temp_dir, arc_root)
        if arc_root == ".env":
            if os.path.isfile(src_base) and os.path.isfile(live_root):
                os.makedirs(os.path.join(snap, ".env.d"), exist_ok=True)
                shutil.copy2(live_root, os.path.join(snap, ".env.d", ".env"))
                copied += 1
            continue
        if not os.path.isdir(src_base):
            continue
        for root, _dirs, files in os.walk(src_base):
            for item in files:
                rel = os.path.relpath(os.path.join(root, item), src_base)
                live_file = os.path.join(live_root, rel)
                if os.path.isfile(live_file):
                    dst = os.path.join(snap, arc_root, rel)
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    try:
                        shutil.copy2(live_file, dst)
                        copied += 1
                    except OSError:
                        pass
    if not copied:
        shutil.rmtree(snap, ignore_errors=True)
        return None
    with suppress(OSError):
        os.chmod(snap, 0o700)
    logger.info("Pre-restore snapshot of %d file(s) at %s", copied, snap)
    return snap


def _copy_restored_tree(temp_dir, project_root):
    """Copy the extracted backup tree into its live destinations."""
    from vnc_remote_secure.core.test_isolation import guard_write

    guard_write(os.path.join(project_root, ".env"), "backup restore")
    _snapshot_env_history(temp_dir, project_root)
    _snapshot_pre_restore(temp_dir, project_root)
    # Restore .env
    env_src = os.path.join(temp_dir, ".env")
    if os.path.isfile(env_src):
        shutil.copy2(env_src, os.path.join(project_root, ".env"))

    sys_cfg_dst = _restore_system_config(temp_dir)
    ssl_dir = _restore_ssl_certs(temp_dir)

    # Restore config (recursive — subdirectories are preserved)
    config_dst = get_config_dir()
    config_src = os.path.join(temp_dir, "config")
    if os.path.isdir(config_src):
        shutil.copytree(config_src, config_dst, dirs_exist_ok=True)

    # Restore data (recursive — the data dir can contain nested state
    # such as the ssl/ subdirectory on XDG layouts)
    data_dst = get_data_dir()
    data_src = os.path.join(temp_dir, "data")
    if os.path.isdir(data_src):
        shutil.copytree(data_src, data_dst, dirs_exist_ok=True)

    # Restore logs (audit chain continuity; *.log service output was
    # never archived). Absent in backups created before this entry.
    logs_dst = get_log_dir()
    logs_src = os.path.join(temp_dir, "logs")
    if os.path.isdir(logs_src):
        os.makedirs(logs_dst, exist_ok=True)
        shutil.copytree(logs_src, logs_dst, dirs_exist_ok=True)

    run_dst = _restore_run_secrets(temp_dir)
    _restore_service_state(temp_dir)

    return ssl_dir, config_dst, data_dst, run_dst, sys_cfg_dst


def _restrict_restored_secrets(ssl_dir, config_dst, data_dst, run_dst, project_root, sys_cfg_dst):
    """Re-apply restrictive permissions on restored secrets.

    On Windows tar member modes are meaningless, so restored
    keys/config would inherit the directory's default ACLs (readable
    by Users) and get flagged by validate_secret_files().
    """
    try:
        from vnc_remote_secure.security.certificates import (
            _restrict_key_permissions,
        )

        restored_secrets = [
            os.path.join(project_root, ".env"),
        ]
        if sys_cfg_dst is not None:
            restored_secrets.append(sys_cfg_dst)
        for base in (ssl_dir, config_dst, data_dst, run_dst):
            if not os.path.isdir(base):
                continue
            for root, _dirs, files in os.walk(base):
                for item in files:
                    if item.lower().endswith((".pem", ".key", ".env")) or item in (
                        "config.env",
                        "auth_secret.key",
                        "ephemeral_sessions.json",
                        "instance.id",
                        "shared_state.db",
                    ):
                        restored_secrets.append(os.path.join(root, item))
        for secret_path in restored_secrets:
            if os.path.isfile(secret_path):
                _restrict_key_permissions(secret_path, writable=True)
    except Exception as e:  # noqa: BLE001
        logger.debug("Could not restrict restored file permissions: %s", e)


def _restore_from_temp(backup_file: str, temp_dir: str, project_root: str, dry_run: bool) -> bool:
    """Decrypt, validate, extract and copy a backup from ``temp_dir``.

    Caller guarantees ``temp_dir`` exists and is removed afterwards.
    """
    # Determine if the backup is encrypted (.enc.tar.zst current,
    # .enc.tar.gz legacy — the inner codec is sniffed later anyway).
    actual_tar = backup_file
    if backup_file.endswith((".enc.tar.zst", ".enc.tar.gz")):
        if not _get_backup_key():
            raise RuntimeError(
                "Backup is encrypted but BACKUP_PASSWORD is not set. "
                "Set BACKUP_PASSWORD to restore this backup."
            )
        actual_tar = os.path.join(temp_dir, "_decrypted.tar")
        _decrypt_file(backup_file, actual_tar)

    _extract_backup_tar(actual_tar, temp_dir)
    _read_backup_manifest(temp_dir)

    if dry_run:
        logger.info("Dry run: backup validated and extracted; " "no files were modified")
        return True

    try:
        ssl_dir, config_dst, data_dst, run_dst, sys_cfg_dst = _copy_restored_tree(
            temp_dir, project_root
        )
        _restrict_restored_secrets(
            ssl_dir, config_dst, data_dst, run_dst, project_root, sys_cfg_dst
        )
    except OSError:
        logger.exception(
            "Restore failed — partial files may have been "
            "copied; check permissions on the target directories."
        )
        return False
    logger.info("Backup restored from: %s", backup_file)
    return True


def list_backups() -> list:
    """Return a list of available backup files (newest first).

    Includes plaintext and encrypted backups in both the current
    (``.tar.zst``/``.enc.tar.zst``) and legacy (``.tar.gz``/
    ``.enc.tar.gz``) codecs — ``.enc.*`` names already end in the
    generic suffixes.
    """
    d = _backup_dir()
    backups = [
        os.path.join(d, f)
        for f in os.listdir(d)
        if f.startswith("backup_") and f.endswith((".tar.zst", ".tar.gz"))
    ]
    backups.sort(key=os.path.getmtime, reverse=True)
    return backups


def prune_backups(keep_count: int | None = None, keep_days: float | None = None) -> dict:
    """Apply the backup retention policy (REL-020).

    Deletes the oldest backups beyond ``keep_count`` and older than
    ``keep_days`` — but NEVER the newest valid backup, even if the
    policy says otherwise: a retention rule that can delete the last
    restore point is a data-loss feature, not a convenience. Only
    files matching the ``backup_*`` naming are candidates; pre-restore
    snapshots and foreign files in the directory are never touched.

    Defaults come from BACKUP_KEEP_COUNT (10) / BACKUP_KEEP_DAYS (30)
    so unattended environments do not fill the disk. Returns a report
    with deleted/kept paths for the audit log.
    """
    import time as _time

    if keep_count is None:
        keep_count = int(os.environ.get("BACKUP_KEEP_COUNT", "10"))
    if keep_days is None:
        keep_days = float(os.environ.get("BACKUP_KEEP_DAYS", "30"))
    backups = list_backups()  # newest first
    now = _time.time()
    report = {"deleted": [], "kept": [], "policy": {"count": keep_count, "days": keep_days}}
    if not backups:
        return report
    newest = backups[0]
    for idx, path in enumerate(backups):
        age_days = (now - os.path.getmtime(path)) / 86400
        over_count = idx >= keep_count
        over_age = keep_days >= 0 and age_days > keep_days
        if (over_count or over_age) and path != newest:
            try:
                os.unlink(path)
                report["deleted"].append(path)
                logger.info("Retention: pruned old backup %s (age %.1fd)", path, age_days)
                continue
            except OSError as e:
                logger.warning("Retention: could not prune %s: %s", path, e)
        report["kept"].append(path)
    # Safety invariant: never leave zero backups when we started with some.
    if not report["kept"] and backups:
        report["kept"].append(newest)
    return report


def _deep_check_tree(temp_dir: str) -> tuple[bool, dict]:
    """Content-level validation of an extracted backup tree.

    Goes beyond archive integrity (``verify_backup`` CRC pass): the
    extracted files must actually be *usable* — manifest readable and
    format-compatible, ``.env`` parseable, certs/keys parseable PEM,
    JSON members parseable JSON. Mirrors the validation a real restore
    relies on, so a deep verify approximates a restore test.

    Returns ``(ok, checks)`` — ``checks`` names failing members only,
    never their contents.
    """
    import json as _json
    import re as _re

    checks: dict = {}
    ok = True

    manifest_path = os.path.join(temp_dir, "backup-manifest.json")
    if os.path.isfile(manifest_path):
        try:
            with open(manifest_path, encoding="utf-8") as f:
                manifest = _json.load(f)
            fmt = int(manifest.get("format_version", 0))
            compatible = fmt <= _BACKUP_FORMAT_VERSION
            checks["manifest"] = {"ok": compatible, "format_version": fmt}
            ok = ok and compatible
        except (ValueError, OSError) as e:
            checks["manifest"] = {"ok": False, "error": f"unreadable: {e}"}
            ok = False
    else:
        # Backups predating the manifest have nothing to validate —
        # note its absence without failing.
        checks["manifest"] = {"ok": True, "present": False}

    # REL-009 — per-file integrity: backups written with format v2+
    # carry sha256 per member in manifest["files"]. Missing members,
    # content mismatch (truncation/corruption) and unexpected extras
    # are all detected instead of trusted. Legacy backups without the
    # map skip cleanly.
    try:
        import json as _json2

        with open(manifest_path, encoding="utf-8") as mf:
            _man = _json2.load(mf)
        expected = _man.get("files") or {}
    except (ValueError, OSError):
        expected = {}
    if expected:
        missing, mismatch = [], []
        for arc, want in expected.items():
            fp = os.path.join(temp_dir, arc)
            if not os.path.isfile(fp):
                missing.append(arc)
                continue
            try:
                if _sha256_file(fp) != want:
                    mismatch.append(arc)
            except OSError:
                missing.append(arc)
        special = {"backup-manifest.json", "service_state.json"}
        extra = []
        for root, _dirs, files in os.walk(temp_dir):
            for item in files:
                rel = os.path.relpath(os.path.join(root, item), temp_dir).replace(os.sep, "/")
                if rel not in expected and rel not in special:
                    extra.append(rel)
        if missing or mismatch:
            ok = False
        checks["checksums"] = {
            "ok": not missing and not mismatch,
            "checked": len(expected),
            "missing": missing[:20],
            "mismatch": mismatch[:20],
            "extra": extra[:20],
        }
    else:
        checks["checksums"] = {"ok": True, "skipped": "no checksum map (legacy backup)"}

    env_re = _re.compile(r"^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*=")
    bad_env = []
    env_count = 0
    for name in (".env", "system-config.env"):
        path = os.path.join(temp_dir, name)
        if not os.path.isfile(path):
            continue
        env_count += 1
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                bad = [
                    n
                    for n, line in enumerate(f, 1)
                    if line.strip() and not line.lstrip().startswith("#") and not env_re.match(line)
                ]
        except OSError:
            bad = [-1]
        if bad:
            bad_env.append({"file": name, "lines": bad[:20]})
            ok = False
    checks["env"] = {"ok": not bad_env, "files": env_count, "bad_lines": bad_env}

    cert_fail = []
    cert_count = 0
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        for root, _dirs, files in os.walk(temp_dir):
            for item in files:
                low = item.lower()
                if not low.endswith((".pem", ".crt", ".cert", ".key")):
                    continue
                path = os.path.join(root, item)
                rel = os.path.relpath(path, temp_dir)
                try:
                    data = open(path, "rb").read()
                except OSError:
                    cert_fail.append(rel)
                    continue
                is_pem = data.startswith(b"-----BEGIN")
                # .key files that are NOT PEM are raw binary secrets
                # (auth_secret.key, signing keys) — not x509 material,
                # skip rather than flag them as corrupt.
                if low.endswith(".key") and not is_pem:
                    continue
                cert_count += 1
                try:
                    if low.endswith(".key"):
                        serialization.load_pem_private_key(data, password=None)
                    else:
                        x509.load_pem_x509_certificate(data)
                except Exception:  # noqa: BLE001 - report name only
                    cert_fail.append(rel)
    except ImportError:
        checks["certs"] = {"ok": True, "skipped": "cryptography unavailable"}
    else:
        if cert_fail:
            ok = False
        checks["certs"] = {"ok": not cert_fail, "checked": cert_count, "failed": cert_fail}

    json_fail = []
    json_count = 0
    for root, _dirs, files in os.walk(temp_dir):
        for item in files:
            if not item.lower().endswith(".json") or item == "backup-manifest.json":
                continue
            json_count += 1
            path = os.path.join(root, item)
            try:
                with open(path, encoding="utf-8") as f:
                    _json.load(f)
            except (ValueError, OSError):
                json_fail.append(os.path.relpath(path, temp_dir))
    if json_fail:
        ok = False
    checks["json"] = {"ok": not json_fail, "checked": json_count, "failed": json_fail}

    return ok, checks


def verify_backup_deep(backup_file: str) -> dict:
    """Verify a backup is *restorable*: integrity + content checks.

    Decrypts (if needed), extracts through the same validated path a
    real restore uses (member traversal/size caps), then runs
    ``_deep_check_tree`` on the result. Nothing on disk outside the
    temp dir is touched.

    Returns ``{"ok", "message", "members", "checks"}``.
    """
    if not os.path.isfile(backup_file):
        return {"ok": False, "message": f"Backup not found: {backup_file}", "members": -1, "checks": {}}

    import tempfile

    tar_path = backup_file
    try:
        with tempfile.TemporaryDirectory(prefix="vnc-deepverify-") as work_dir:
            if backup_file.endswith((".enc.tar.zst", ".enc.tar.gz")):
                if not _get_backup_key():
                    return {
                        "ok": False,
                        "message": "Backup is encrypted but BACKUP_PASSWORD is not set",
                        "members": -1,
                        "checks": {},
                    }
                tmp = os.path.join(work_dir, "_decrypted.tar")
                _decrypt_file(backup_file, tmp)
                tar_path = tmp
            extract_dir = os.path.join(work_dir, "tree")
            os.makedirs(extract_dir)
            _extract_backup_tar(tar_path, extract_dir)
            # _extract_backup_tar decompresses into "_archive.tar"
            # inside the same dir — an intermediate, not a member.
            with contextlib.suppress(OSError):
                os.unlink(os.path.join(extract_dir, "_archive.tar"))
            members = sum(len(files) for _r, _d, files in os.walk(extract_dir))
            ok, checks = _deep_check_tree(extract_dir)
            return {
                "ok": ok,
                "message": "Restore test passed" if ok else "Restore test found problems",
                "members": members,
                "checks": checks,
            }
    except (tarfile.TarError, OSError, EOFError, RuntimeError) as e:
        return {"ok": False, "message": f"Restore test failed: {e}", "members": -1, "checks": {}}


def verify_backup(backup_file: str) -> tuple:
    """Verify a backup archive's integrity without restoring it.

    Decrypts (when encrypted) into a temp file and iterates every tar
    member, reading each entry to force CRC/decompression errors to
    surface. Returns ``(ok, message, member_count)`` — ``member_count``
    is ``-1`` on failure.
    """
    if not os.path.isfile(backup_file):
        return False, f"Backup not found: {backup_file}", -1

    tar_path = backup_file
    tmp = None
    try:
        if backup_file.endswith((".enc.tar.zst", ".enc.tar.gz")):
            import tempfile

            fd, tmp = tempfile.mkstemp(suffix=".tar")
            os.close(fd)
            try:
                _decrypt_file(backup_file, tmp)
            except Exception as e:  # noqa: BLE001 - bad password/format
                return False, f"Decryption failed: {e}", -1
            tar_path = tmp

        import tempfile as _tmp

        with _tmp.TemporaryDirectory(prefix="vnc-verify-") as _wdir:
            plain_tar = _decompress_to_tar(tar_path, _wdir)
            count = 0
            with tarfile.open(plain_tar, "r:") as tar:
                for member in tar.getmembers():
                    count += 1
                    if member.isfile():
                        f = tar.extractfile(member)
                        if f is not None:
                            # Read fully — forces CRC/decompression
                            # errors in this member's data to surface.
                            while f.read(65536):
                                pass
        return True, f"Archive intact ({count} members)", count
    except (tarfile.TarError, OSError, EOFError, RuntimeError) as e:
        return False, f"Archive corrupt: {e}", -1
    finally:
        if tmp:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
