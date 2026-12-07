"""TEST-004 — fuzz critical parsers: backup verify + .vrsrec header.

Invariants under arbitrary input:
- verify_backup NEVER propagates an exception outside its documented
  contract — it must return (ok, message, count). Corruption is data,
  not a crash.
- _parse_header returns None or a dict — never another JSON type,
  never a crash.
"""

import os
import tempfile

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

hypothesis = pytest.importorskip("hypothesis")

from vnc_remote_secure.core.backup import verify_backup  # noqa: E402
from vnc_remote_secure.core.rfb_capture import _parse_header  # noqa: E402


def _write_temp(data: bytes, suffix: str) -> str:
    fd, path = tempfile.mkstemp(suffix=suffix)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return path


@given(blob=st.binary(max_size=512))
@settings(max_examples=200, deadline=None)
def test_verify_backup_never_crashes_on_arbitrary_bytes(blob):
    path = _write_temp(blob, ".tar.zst")
    try:
        result = verify_backup(path)
    finally:
        os.unlink(path)
    assert isinstance(result, tuple) and len(result) == 3
    ok, msg, count = result
    assert isinstance(ok, bool)
    assert isinstance(msg, str)
    assert isinstance(count, int)


@given(blob=st.binary(max_size=512))
@settings(max_examples=200, deadline=None)
def test_verify_backup_encrypted_suffix_never_crashes(blob):
    path = _write_temp(blob, ".enc.tar.zst")
    try:
        result = verify_backup(path)
    finally:
        os.unlink(path)
    assert isinstance(result, tuple) and len(result) == 3


@given(blob=st.binary(max_size=256))
@settings(max_examples=200, deadline=None)
def test_vrsrec_header_never_crashes(blob):
    path = _write_temp(blob, ".vrsrec")
    try:
        result = _parse_header(path)
    finally:
        os.unlink(path)
    assert result is None or isinstance(result, dict)


@given(blob=st.binary(max_size=64), tail=st.binary(max_size=64))
@settings(max_examples=200, deadline=None)
def test_vrsrec_valid_magic_arbitrary_header(blob, tail):
    """Valid magic + arbitrary length+payload: the parser must still
    return None-or-dict, never crash, never a non-dict JSON type."""
    path = _write_temp(b"VRSREC01" + blob + tail, ".vrsrec")
    try:
        result = _parse_header(path)
    finally:
        os.unlink(path)
    assert result is None or isinstance(result, dict)


@given(blob=st.binary(max_size=256))
@settings(max_examples=100, deadline=None)
def test_verify_backup_valid_zstd_magic_corrupt_payload(blob):
    """Directed structure-aware case: valid zstd magic + arbitrary
    payload reaches the decompressor — corruption must surface as a
    failure tuple, never as an escaped exception (ZstdError escape
    found by fuzzing 2026-12-07)."""
    path = _write_temp(b"\x28\xb5\x2f\xfd" + blob, ".tar.zst")
    try:
        result = verify_backup(path)
    finally:
        os.unlink(path)
    assert isinstance(result, tuple) and len(result) == 3
    ok, msg, count = result
    assert ok is False  # corrupt streams never verify
    assert count == -1
