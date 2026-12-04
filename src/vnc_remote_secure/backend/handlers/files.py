"""File-share handlers: list, download, upload, mkdir, rename, delete."""

import base64
import logging

from vnc_remote_secure.backend.handlers.common import (
    _actor_name,
    _ephemeral_session,
    _err,
    _ok,
    _read_json_body,
)
from vnc_remote_secure.core.errors import log_exception

logger = logging.getLogger(__name__)


def _files_allowed(handler) -> bool:
    """file_transfer gate for 'session'-perm routes.

    Operators get the host file share outright; an ephemeral session
    must explicitly carry ``file_transfer`` AND either be unbound or
    bound to the 'files' resource — a desktop-scoped link must not
    reach the filesystem as a side channel.
    """
    if getattr(handler, "_api_operator", None) is not None:
        return True
    session = _ephemeral_session(handler)
    if session is None:
        _err(handler, "Not found", 404)
        return False
    bound = getattr(session, "resource", None)
    if bound not in (None, "files"):
        _err(handler, "Not found", 404)
        return False
    if not session.has_permission("file_transfer", resource="files"):
        _err(handler, "file_transfer permission required", 403)
        return False
    return True


def _files_delete_allowed(handler) -> bool:
    """Delete is operator-only.

    ``file_transfer`` grants transfer — upload, download, mkdir,
    rename — but destruction stays with the operator: one guest must
    not be able to wipe what the operator or other guests put in the
    share. Stays a 'session'-perm route so a guest gets a JSON 403
    instead of an operator Basic-auth challenge.
    """
    if getattr(handler, "_api_operator", None) is not None:
        return True
    if _ephemeral_session(handler) is None:
        _err(handler, "Not found", 404)
        return False
    _err(handler, "Deleting requires an operator session", 403)
    return False


def _get_files(handler, query):
    """GET /files?path= — list one directory inside the share root."""
    if not _files_allowed(handler):
        return
    from vnc_remote_secure.engine.application import files

    rel = (query.get("path") or [""])[0]
    try:
        data = files.list_dir(rel, _actor_name(handler))
        data.update(files.share_info())
        _ok(handler, data)
    except ValueError as exc:
        _err(handler, str(exc), 400)
    except Exception as e:  # noqa: BLE001
        log_exception(e, "api /files")
        _err(handler, "File listing failed", 500)


def _get_files_download(handler, query):
    """GET /files/download?path=&offset=&length= — raw bytes, ranged.

    ``offset``/``length`` make downloads resumable: each response is a
    bounded slice (≤32 MiB) answered as 206 Partial Content with
    Content-Range, so large files move in chunks rather than hitting
    the old whole-file cap.
    """
    if not _files_allowed(handler):
        return
    from vnc_remote_secure.engine.application import files

    rel = (query.get("path") or [""])[0]
    try:
        offset = int((query.get("offset") or ["0"])[0] or 0)
        length_q = (query.get("length") or [""])[0]
        length = int(length_q) if length_q else None
    except ValueError:
        _err(handler, "offset/length must be integers", 400)
        return
    try:
        data, name, total = files.read_file(rel, _actor_name(handler), offset, length)
    except ValueError as exc:
        _err(handler, str(exc), 400)
        return
    except Exception as e:  # noqa: BLE001
        log_exception(e, "api /files/download")
        _err(handler, "Download failed", 500)
        return
    safe_name = "".join(c for c in name if c.isalnum() or c in "._- ") or "download"
    end = offset + len(data) - 1
    handler.send_response(206 if offset or len(data) < total else 200)
    handler.send_header("Content-Type", "application/octet-stream")
    handler.send_header("Content-Disposition", f'attachment; filename="{safe_name}"')
    handler.send_header("Accept-Ranges", "bytes")
    if offset or len(data) < total:
        handler.send_header("Content-Range", f"bytes {offset}-{end}/{total}")
    handler.send_header("Content-Length", str(len(data)))
    handler.end_headers()
    handler.wfile.write(data)


def _post_files_upload(handler, query):
    """POST /files/upload — {path, content_b64, overwrite?, offset?, finalize?}.

    JSON+base64 keeps this inside the existing typed-body pipeline
    (the API surface is JSON-only; multipart would need a parser).
    Without ``offset``/``finalize`` this is the single-shot write; with
    them, chunks stage into a ``.part`` file — sequential, resumable,
    promoted on ``finalize`` (see files.write_file_chunk).
    """
    if not _files_allowed(handler):
        return
    from vnc_remote_secure.engine.application import files

    body, error = _read_json_body(handler, limit=int(files.MAX_FILE_BYTES * 4 / 3) + 4096)
    if error:
        _err(handler, *error)
        return
    import binascii

    rel = str(body.get("path") or "")
    try:
        data = base64.b64decode(str(body.get("content_b64") or ""), validate=True)
    except (binascii.Error, ValueError):
        _err(handler, "content_b64 must be base64", 400)
        return
    chunked = "offset" in body or "finalize" in body
    try:
        offset = int(body.get("offset") or 0)
    except (TypeError, ValueError):
        _err(handler, "offset must be an integer", 400)
        return
    try:
        if chunked:
            _ok(
                handler,
                files.write_file_chunk(
                    rel,
                    data,
                    _actor_name(handler),
                    offset=offset,
                    finalize=bool(body.get("finalize")),
                    overwrite=bool(body.get("overwrite")),
                ),
                status=201,
            )
        else:
            _ok(
                handler,
                files.write_file(
                    rel, data, _actor_name(handler), overwrite=bool(body.get("overwrite"))
                ),
                status=201,
            )
    except FileExistsError:
        _err(handler, "File already exists", 409)
    except ValueError as exc:
        _err(handler, str(exc), 400)
    except Exception as e:  # noqa: BLE001
        log_exception(e, "api /files/upload")
        _err(handler, "Upload failed", 500)


def _post_files_mkdir(handler, query):
    """POST /files/mkdir — {path} creates one directory."""
    if not _files_allowed(handler):
        return
    body, error = _read_json_body(handler)
    if error:
        _err(handler, *error)
        return
    from vnc_remote_secure.engine.application import files

    try:
        _ok(handler, files.mkdir(str(body.get("path") or ""), _actor_name(handler)), status=201)
    except ValueError as exc:
        _err(handler, str(exc), 400)
    except Exception as e:  # noqa: BLE001
        log_exception(e, "api /files/mkdir")
        _err(handler, "mkdir failed", 500)


def _post_files_rename(handler, query):
    """POST /files/rename — {path, name} renames in place."""
    if not _files_allowed(handler):
        return
    body, error = _read_json_body(handler)
    if error:
        _err(handler, *error)
        return
    from vnc_remote_secure.engine.application import files

    try:
        _ok(
            handler,
            files.rename(
                str(body.get("path") or ""),
                str(body.get("name") or ""),
                _actor_name(handler),
            ),
        )
    except FileExistsError:
        _err(handler, "Name already exists", 409)
    except ValueError as exc:
        _err(handler, str(exc), 400)
    except Exception as e:  # noqa: BLE001
        log_exception(e, "api /files/rename")
        _err(handler, "Rename failed", 500)


def _post_files_delete(handler, query):
    """POST /files/delete — {path} removes a file or directory.

    Operator-only: guests hold file_transfer (transfer in and out)
    but destruction requires an operator session — see
    _files_delete_allowed.
    """
    if not _files_delete_allowed(handler):
        return
    body, error = _read_json_body(handler)
    if error:
        _err(handler, *error)
        return
    from vnc_remote_secure.engine.application import files

    try:
        _ok(
            handler,
            files.delete(str(body.get("path") or ""), _actor_name(handler)),
        )
    except FileNotFoundError:
        _err(handler, "Path not found", 404)
    except ValueError as exc:
        _err(handler, str(exc), 400)
    except Exception as e:  # noqa: BLE001
        log_exception(e, "api /files/delete")
        _err(handler, "Delete failed", 500)
