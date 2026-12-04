"""Scoped file-transfer service — the 'files' resource behind
``file_transfer`` permission.

The transfer surface is deliberately narrow: one operator-configured
root directory (``FILE_SHARE_ROOT``, default ``<data_dir>/shared``),
relative-path navigation inside it, capped uploads/downloads, and
in-place delete/rename — never a move across directories, never the
root itself. Both the API route and any future CLI front-end call
these use cases — the sandbox rules live here, not in the transport.

Security invariants:

* every resolved path must stay under ``root()`` after ``realpath``
  — symlinks, ``..`` and junctions cannot escape;
* uploads land via tmp+``os.replace`` so a torn write never leaves a
  half file, and never overwrite unless ``overwrite=True``;
* reads serve regular files only (no devices/FIFOs/pipes);
* listing/download/upload are auditable — every op writes an
  ``file_transfer_*`` event.
"""

from __future__ import annotations

import contextlib
import logging
import os
import shutil
import tempfile
import time
import urllib.parse
from dataclasses import dataclass

from vnc_remote_secure.engine.infrastructure import stores

# Single-file caps. Uploads arrive as base64 JSON (33% inflation), so
# the wire limit is set on the decoded payload here and on the request
# body at the transport layer.
logger = logging.getLogger(__name__)

MAX_FILE_BYTES = 32 * 1024 * 1024  # 32 MiB per request (chunk or whole file)
# Aggregate cap for chunked transfers — 16x the per-request cap so
# large files move in bounded slices instead of one giant body.
MAX_TOTAL_BYTES = 512 * 1024 * 1024  # 512 MiB per file
MAX_LIST_ENTRIES = 5000


@dataclass(frozen=True)
class FileEntry:
    name: str
    path: str  # relative POSIX-style path from the share root
    is_dir: bool
    size: int
    mtime: float

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "path": self.path,
            "is_dir": self.is_dir,
            "size": self.size,
            "mtime": self.mtime,
        }


def root() -> str:
    """The file-share root; created lazily.

    ``FILE_SHARE_ROOT`` overrides the default ``<data_dir>/shared``
    so an operator can point the share at an existing drop folder.
    """
    override = os.environ.get("FILE_SHARE_ROOT", "").strip()
    path = override or os.path.join(_data_dir(), "shared")
    path = os.path.realpath(path)
    os.makedirs(path, exist_ok=True)
    return path


def _data_dir() -> str:
    from vnc_remote_secure.core.paths import get_data_dir

    return get_data_dir()


def _resolve(rel: str | None) -> str:
    """Map a client-supplied relative path into the share root.

    Returns the real absolute path, or raises ``ValueError`` when the
    request would escape the root (``..``, absolute paths, symlinks
    pointing outside). ``rel`` uses POSIX separators in the API;
    backslashes are normalized so Windows clients behave identically.
    """
    rel = (rel or "").replace("\\", "/").strip("/")
    # URL-encoded separators or control chars must not smuggle a
    # different path past the containment check.
    rel = urllib.parse.unquote(rel)
    if "\x00" in rel:
        raise ValueError("invalid path")
    target = os.path.realpath(os.path.join(root(), rel))
    base = root()
    if target != base and not target.startswith(base + os.sep):
        raise ValueError("path escapes the share root")
    return target


def _rel_for(abs_path: str) -> str:
    return os.path.relpath(abs_path, root()).replace(os.sep, "/")


# Abandoned chunked-upload staging (``.upload-*.part``) is reaped by
# age — measured on mtime, so an upload merely progressing slowly
# (last append < TTL ago) is never swept mid-flight. The sweep runs
# lazily off list_dir at most once per _SWEEP_MIN_INTERVAL.
UPLOAD_PART_TTL_S = 24 * 3600
_SWEEP_MIN_INTERVAL = 3600
_last_sweep = 0.0


def sweep_stale_uploads(max_age_s: float = UPLOAD_PART_TTL_S) -> int:
    """Delete ``.upload-*.part`` staging files older than *max_age_s*.

    Returns the number reaped. Idempotent and multi-process safe —
    unlink failures (a racing finalize or sweeper) are swallowed.
    A user's real file matching the ``.upload-*.part`` prefix would
    be swept too; the prefix is the reserved namespace.
    """
    reaped = 0
    cutoff = time.time() - max_age_s
    for dirpath, _dirs, filenames in os.walk(root()):
        for name in filenames:
            if not (name.startswith(".upload-") and name.endswith(".part")):
                continue
            p = os.path.join(dirpath, name)
            try:
                if os.stat(p).st_mtime < cutoff:
                    os.unlink(p)
                    reaped += 1
            except OSError:
                continue
    if reaped:
        logger.info("Swept %d stale .part upload(s)", reaped)
    return reaped


def _maybe_sweep() -> None:
    """Throttle the staging sweep to once per interval per process."""
    global _last_sweep
    now = time.time()
    if now - _last_sweep < _SWEEP_MIN_INTERVAL:
        return
    _last_sweep = now
    try:
        sweep_stale_uploads()
    except Exception:  # noqa: BLE001 - a janitor must never break listing
        logger.debug("stale-upload sweep failed", exc_info=True)


def list_dir(rel: str | None, actor: str) -> dict:
    """List one directory. Returns ``{'path', 'entries', 'truncated'}``."""
    _maybe_sweep()
    target = _resolve(rel)
    if not os.path.isdir(target):
        raise ValueError("not a directory")
    entries: list[FileEntry] = []
    truncated = False
    with os.scandir(target) as it:
        for de in it:
            if len(entries) >= MAX_LIST_ENTRIES:
                truncated = True
                break
            try:
                st = de.stat(follow_symlinks=False)
            except OSError:
                continue
            entries.append(
                FileEntry(
                    name=de.name,
                    path=_rel_for(de.path),
                    is_dir=de.is_dir(follow_symlinks=False),
                    size=0 if de.is_dir(follow_symlinks=False) else st.st_size,
                    mtime=st.st_mtime,
                )
            )
    entries.sort(key=lambda e: (not e.is_dir, e.name.lower()))
    stores.audit("file_transfer_list", actor, f"path={_rel_for(target)} entries={len(entries)}")
    return {
        "path": _rel_for(target) if target != root() else "",
        "entries": [e.to_dict() for e in entries],
        "truncated": truncated,
    }


def read_file(rel: str, actor: str, offset: int = 0, length: int | None = None) -> tuple[bytes, str, int]:
    """Read a (slice of a) regular file; returns ``(data, name, total_size)``.

    ``offset``/``length`` implement range reads: each response stays
    under ``MAX_FILE_BYTES`` so large files download in bounded,
    resumable chunks instead of hitting the whole-file cap.
    """
    target = _resolve(rel)
    if not os.path.isfile(target) or os.path.islink(target):
        raise ValueError("not a regular file")
    size = os.path.getsize(target)
    offset = max(0, int(offset or 0))
    if offset > size:
        raise ValueError("offset beyond end of file")
    if length is None:
        length = min(MAX_FILE_BYTES, size - offset)
    else:
        length = max(0, min(int(length), MAX_FILE_BYTES, size - offset))
    with open(target, "rb") as f:
        f.seek(offset)
        data = f.read(length)
    stores.audit(
        "file_transfer_download",
        actor,
        f"path={_rel_for(target)} offset={offset} bytes={len(data)}",
    )
    return data, os.path.basename(target), size


def write_file(rel: str, data: bytes, actor: str, overwrite: bool = False) -> dict:
    """Write ``data`` to ``rel`` inside the share root.

    The filename component is sanitized to a basename — the parent
    directory must exist already (no implicit mkdir chains into
    attacker-chosen layouts). Atomic tmp+rename keeps partial uploads
    invisible.
    """
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"payload exceeds the {MAX_FILE_BYTES}-byte cap")
    rel = (rel or "").replace("\\", "/").strip("/")
    if not rel:
        raise ValueError("a target path is required")
    parent_rel, _, name = rel.rpartition("/")
    name = os.path.basename(name)
    if not name or name in (".", ".."):
        raise ValueError("invalid file name")
    parent = _resolve(parent_rel)
    if not os.path.isdir(parent):
        raise ValueError("parent directory does not exist")
    target = os.path.realpath(os.path.join(parent, name))
    if target != root() and not target.startswith(root() + os.sep):
        raise ValueError("path escapes the share root")
    if os.path.lexists(target) and not overwrite:
        raise FileExistsError("file exists")
    if os.path.lexists(target) and not os.path.isfile(target):
        raise ValueError("target is not a regular file")
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=".upload-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    stores.audit("file_transfer_upload", actor, f"path={_rel_for(target)} bytes={len(data)}")
    return {
        "path": _rel_for(target),
        "size": len(data),
        "mtime": os.path.getmtime(target),
    }


def write_file_chunk(
    rel: str,
    data: bytes,
    actor: str,
    offset: int = 0,
    finalize: bool = False,
    overwrite: bool = False,
) -> dict:
    """Write one chunk of a large upload through a ``.part`` staging file.

    ``offset == 0`` starts (or restarts) the staged upload; later
    chunks must carry ``offset`` equal to the staged size, keeping
    writes sequential and resumable. ``finalize`` promotes the staging
    file into place with the same overwrite checks as a single-shot
    write. The staged total is bounded by ``MAX_TOTAL_BYTES``; each
    chunk stays under ``MAX_FILE_BYTES``.
    """
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"chunk exceeds the {MAX_FILE_BYTES}-byte cap")
    rel = (rel or "").replace("\\", "/").strip("/")
    if not rel:
        raise ValueError("a target path is required")
    parent_rel, _, name = rel.rpartition("/")
    name = os.path.basename(name)
    if not name or name in (".", ".."):
        raise ValueError("invalid file name")
    parent = _resolve(parent_rel)
    if not os.path.isdir(parent):
        raise ValueError("parent directory does not exist")
    target = os.path.realpath(os.path.join(parent, name))
    if target != root() and not target.startswith(root() + os.sep):
        raise ValueError("path escapes the share root")
    staged = os.path.join(parent, f".upload-{name}.part")
    offset = int(offset or 0)
    if offset == 0:
        if os.path.lexists(target) and not overwrite:
            raise FileExistsError("file exists")
        if os.path.lexists(target) and not os.path.isfile(target):
            raise ValueError("target is not a regular file")
        cur = 0
    else:
        if not os.path.isfile(staged):
            raise ValueError("no staged upload open at that offset")
        cur = os.path.getsize(staged)
    if offset != cur:
        raise ValueError(f"offset mismatch: staged upload is at {cur} bytes")
    if cur + len(data) > MAX_TOTAL_BYTES:
        raise ValueError(f"file exceeds the {MAX_TOTAL_BYTES}-byte aggregate cap")
    with open(staged, "ab") as f:
        f.write(data)
    if not finalize:
        return {
            "path": _rel_for(target),
            "staged_bytes": cur + len(data),
            "complete": False,
        }
    if os.path.lexists(target) and not overwrite:
        raise FileExistsError("file exists")
    if os.path.lexists(target) and not os.path.isfile(target):
        raise ValueError("target is not a regular file")
    os.replace(staged, target)
    stores.audit(
        "file_transfer_upload",
        actor,
        f"path={_rel_for(target)} bytes={cur + len(data)} chunked=1",
    )
    return {
        "path": _rel_for(target),
        "size": cur + len(data),
        "mtime": os.path.getmtime(target),
        "complete": True,
    }


def mkdir(rel: str, actor: str) -> dict:
    """Create one directory inside the share root."""
    target = _resolve(rel)
    if os.path.lexists(target):
        raise ValueError("path already exists")
    parent = os.path.dirname(target)
    base = root()
    if parent != base and not parent.startswith(base + os.sep):
        raise ValueError("path escapes the share root")
    if not os.path.isdir(parent):
        raise ValueError("parent directory does not exist")
    os.mkdir(target)
    stores.audit("file_transfer_mkdir", actor, f"path={_rel_for(target)}")
    return {"path": _rel_for(target)}


def rename(rel: str, new_name: str, actor: str) -> dict:
    """Rename a file or directory in place (same parent).

    ``new_name`` is a basename, not a path — moves between
    directories are intentionally not part of the surface.
    """
    target = _resolve(rel)
    if target == root():
        raise ValueError("cannot rename the share root")
    if not os.path.lexists(target):
        raise ValueError("path does not exist")
    name = (new_name or "").strip()
    if not name or name in (".", "..") or "/" in name or "\\" in name:
        raise ValueError("invalid name")
    dest = os.path.realpath(os.path.join(os.path.dirname(target), name))
    base = root()
    if dest != base and not dest.startswith(base + os.sep):
        raise ValueError("path escapes the share root")
    if dest == target:
        return {"path": _rel_for(target)}
    if os.path.lexists(dest):
        raise FileExistsError("name already exists")
    os.rename(target, dest)
    stores.audit(
        "file_transfer_rename", actor, f"path={_rel_for(target)} name={name}"
    )
    return {"path": _rel_for(dest)}


def delete(rel: str, actor: str) -> dict:
    """Remove a file or symlink; directories are removed recursively.

    The share root itself is never a valid target — deleting ``/``
    must be an explicit filesystem act, not an API call.
    """
    target = _resolve(rel)
    if target == root():
        raise ValueError("cannot delete the share root")
    if os.path.islink(target) or os.path.isfile(target):
        os.unlink(target)
        stores.audit("file_transfer_delete", actor, f"path={_rel_for(target)}")
    elif os.path.isdir(target):
        shutil.rmtree(target)
        stores.audit(
            "file_transfer_delete", actor, f"path={_rel_for(target)} recursive=1"
        )
    else:
        raise ValueError("not a file or directory")
    return {"path": _rel_for(target)}


def share_info() -> dict:
    """Public shape for the frontend: root label + policy caps.

    The absolute root path is operator-local knowledge — the API
    emits only the cap values, never the resolved directory.
    """
    return {
        "max_file_bytes": MAX_FILE_BYTES,
        "max_total_bytes": MAX_TOTAL_BYTES,
        "chunked": True,
        "max_list_entries": MAX_LIST_ENTRIES,
        "generated_at": time.time(),
    }
