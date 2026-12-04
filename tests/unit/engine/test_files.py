"""Unit tests for engine.application.files — the scoped file share.

The share root is redirected to a tmp dir via ``FILE_SHARE_ROOT``; the
tests pin down the sandbox invariants (containment after realpath,
basename sanitization, caps, atomic-write policy) and the audit trail.
"""

import os

import pytest

from vnc_remote_secure.engine.application import files


@pytest.fixture
def share(tmp_path, monkeypatch):
    """Isolated share root + captured audit calls."""
    monkeypatch.setenv("FILE_SHARE_ROOT", str(tmp_path / "shared"))
    calls = []
    import vnc_remote_secure.engine.infrastructure.stores as s

    monkeypatch.setattr(s, "audit", lambda ev, user, detail="": calls.append((ev, detail)))
    files._audit_calls = calls  # test-side handle, not module state
    from pathlib import Path

    return Path(files.root())  # realpath'd + created lazily by the impl


def _audits():
    return files._audit_calls


# --- Path containment ---------------------------------------------------------


@pytest.mark.parametrize(
    "rel",
    [
        "..",
        "../outside.txt",
        "a/../../outside.txt",
        "%2e%2e/escape.txt",
    ],
)
def test_resolve_rejects_escape(share, rel):
    with pytest.raises(ValueError):
        files._resolve(rel)


def test_resolve_rejects_nul(share):
    with pytest.raises(ValueError):
        files._resolve("a\x00b")


def test_resolve_root_and_child(share):
    assert files._resolve("") == os.path.realpath(str(share))
    assert files._resolve("sub/ok.txt").startswith(os.path.realpath(str(share)) + os.sep)


# --- Listing ------------------------------------------------------------------


def test_list_dir_sorts_dirs_first(share):
    (share / "b.txt").write_text("x")
    (share / "a_dir").mkdir()
    (share / "c_dir").mkdir()
    (share / "a.txt").write_text("y")

    out = files.list_dir("", "op")
    names = [e["name"] for e in out["entries"]]
    assert names == ["a_dir", "c_dir", "a.txt", "b.txt"]
    assert out["path"] == "" and out["truncated"] is False
    assert ("file_transfer_list", "path=. entries=4") in _audits()


def test_list_dir_rejects_file_and_missing(share):
    (share / "f.txt").write_text("x")
    with pytest.raises(ValueError):
        files.list_dir("f.txt", "op")
    with pytest.raises(ValueError):
        files.list_dir("missing", "op")


# --- Download -----------------------------------------------------------------


def test_read_file_roundtrip(share):
    (share / "d").mkdir()
    (share / "d" / "note.txt").write_bytes(b"hello")
    data, name, total = files.read_file("d/note.txt", "guest")
    assert data == b"hello" and name == "note.txt" and total == 5
    assert _audits()[-1][0] == "file_transfer_download"


def test_read_file_rejects_dir_and_missing(share):
    (share / "dir").mkdir()
    with pytest.raises(ValueError):
        files.read_file("dir", "op")
    with pytest.raises(ValueError):
        files.read_file("missing.txt", "op")


def test_read_file_slices_to_cap(share, monkeypatch):
    """Files bigger than the per-request cap now return a bounded
    first slice (resumable via offset/length) instead of failing."""
    monkeypatch.setattr(files, "MAX_FILE_BYTES", 8)
    (share / "big.bin").write_bytes(b"0123456789")
    data, _, total = files.read_file("big.bin", "op")
    assert data == b"01234567" and total == 10


def test_read_file_range_slice(share):
    (share / "f.bin").write_bytes(b"0123456789")
    data, _, total = files.read_file("f.bin", "op", offset=4, length=3)
    assert data == b"456" and total == 10
    # length=None reads to end-of-cap-or-file
    data, _, _ = files.read_file("f.bin", "op", offset=8)
    assert data == b"89"


def test_read_file_rejects_offset_past_end(share):
    (share / "f.bin").write_bytes(b"abc")
    with pytest.raises(ValueError):
        files.read_file("f.bin", "op", offset=5)


# --- Chunked upload ------------------------------------------------------------


def test_write_file_chunk_stages_and_finalizes(share):
    out = files.write_file_chunk("big.bin", b"AAAA", "op", offset=0)
    assert out["complete"] is False and out["staged_bytes"] == 4
    assert not (share / "big.bin").exists()  # staged, not visible yet
    out = files.write_file_chunk("big.bin", b"BBBB", "op", offset=4, finalize=True)
    assert out["complete"] is True and out["size"] == 8
    assert (share / "big.bin").read_bytes() == b"AAAABBBB"
    assert not [p for p in share.iterdir() if p.name.startswith(".upload-")]


def test_write_file_chunk_enforces_sequential_offsets(share):
    files.write_file_chunk("s.bin", b"AAAA", "op", offset=0)
    with pytest.raises(ValueError):
        files.write_file_chunk("s.bin", b"BB", "op", offset=10)
    with pytest.raises(ValueError):
        files.write_file_chunk("other.bin", b"BB", "op", offset=4)  # no staging open


def test_write_file_chunk_existing_target_requires_overwrite(share):
    (share / "t.txt").write_bytes(b"old")
    with pytest.raises(FileExistsError):
        files.write_file_chunk("t.txt", b"n", "op", offset=0)
    out = files.write_file_chunk("t.txt", b"new!", "op", offset=0, finalize=True, overwrite=True)
    assert out["complete"] and (share / "t.txt").read_bytes() == b"new!"


def test_write_file_chunk_aggregate_cap(share, monkeypatch):
    monkeypatch.setattr(files, "MAX_TOTAL_BYTES", 8)
    files.write_file_chunk("agg.bin", b"AAAA", "op", offset=0)
    with pytest.raises(ValueError):
        files.write_file_chunk("agg.bin", b"BBBBB", "op", offset=4)


# --- Stale-upload sweeper ------------------------------------------------------


def test_sweep_reaps_old_part_keeps_fresh(share):
    stale = share / ".upload-old.bin.part"
    fresh = share / ".upload-new.bin.part"
    stale.write_bytes(b"xxxx")
    fresh.write_bytes(b"yy")
    old = files.time.time() - 90000  # past the 24h TTL
    os.utime(stale, (old, old))
    assert files.sweep_stale_uploads() == 1
    assert not stale.exists() and fresh.exists()


def test_sweep_ignores_non_staging_names(share):
    keep = share / "normal.part"
    keep.write_bytes(b"x")
    (share / ".hidden").write_bytes(b"x")
    assert files.sweep_stale_uploads() == 0
    assert keep.exists()


def test_sweep_reaches_nested_dirs(share):
    (share / "sub").mkdir()
    p = share / "sub" / ".upload-n.part"
    p.write_bytes(b"x")
    old = files.time.time() - 90000
    os.utime(p, (old, old))
    assert files.sweep_stale_uploads() == 1
    assert not p.exists()


def test_maybe_sweep_throttles(share, monkeypatch):
    calls = []
    monkeypatch.setattr(files, "sweep_stale_uploads", lambda *a, **k: calls.append(1) or 0)
    monkeypatch.setattr(files, "_last_sweep", 0.0)
    files._maybe_sweep()
    files._maybe_sweep()  # inside the interval — skipped
    assert len(calls) == 1


def test_list_dir_triggers_throttled_sweep(share, monkeypatch):
    calls = []
    monkeypatch.setattr(files, "sweep_stale_uploads", lambda *a, **k: calls.append(1) or 0)
    monkeypatch.setattr(files, "_last_sweep", 0.0)
    files.list_dir("", "op")
    assert calls == [1]


# --- Upload --------------------------------------------------------------------


def test_write_file_happy_and_audit(share):
    out = files.write_file("up.bin", b"data", "op")
    assert out["path"] == "up.bin" and out["size"] == 4
    assert (share / "up.bin").read_bytes() == b"data"
    assert _audits()[-1][0] == "file_transfer_upload"
    # tmp+rename leaves no .upload-* residue.
    assert not [p for p in share.iterdir() if p.name.startswith(".upload-")]


def test_write_file_no_overwrite_by_default(share):
    (share / "f.txt").write_text("old")
    with pytest.raises(FileExistsError):
        files.write_file("f.txt", b"new", "op")
    assert (share / "f.txt").read_text() == "old"
    assert files.write_file("f.txt", b"new", "op", overwrite=True)["size"] == 3
    assert (share / "f.txt").read_bytes() == b"new"


def test_write_file_requires_existing_parent(share):
    with pytest.raises(ValueError):
        files.write_file("missing/sub.txt", b"x", "op")


def test_write_file_sanitizes_and_validates(share):
    with pytest.raises(ValueError):
        files.write_file("", b"x", "op")
    with pytest.raises(ValueError):
        files.write_file("../evil.txt", b"x", "op")
    with pytest.raises(ValueError):
        files.write_file("sub/../..", b"x", "op")


def test_write_file_enforces_cap(share, monkeypatch):
    monkeypatch.setattr(files, "MAX_FILE_BYTES", 4)
    with pytest.raises(ValueError):
        files.write_file("big.bin", b"012345", "op")


def test_write_file_refuses_directory_target(share):
    (share / "adir").mkdir()
    with pytest.raises(ValueError):
        files.write_file("adir", b"x", "op", overwrite=True)


# --- mkdir ----------------------------------------------------------------------


def test_mkdir_creates_and_audits(share):
    out = files.mkdir("newdir", "op")
    assert (share / "newdir").is_dir() and out["path"] == "newdir"
    assert _audits()[-1] == ("file_transfer_mkdir", "path=newdir")


def test_mkdir_rejects_existing_and_missing_parent(share):
    (share / "exists").mkdir()
    with pytest.raises(ValueError):
        files.mkdir("exists", "op")
    with pytest.raises(ValueError):
        files.mkdir("gone/child", "op")
    with pytest.raises(ValueError):
        files.mkdir("../outside", "op")


# --- Rename ---------------------------------------------------------------------


def test_rename_file_and_audit(share):
    (share / "old.txt").write_text("x")
    out = files.rename("old.txt", "new.txt", "op")
    assert out["path"] == "new.txt"
    assert not (share / "old.txt").exists()
    assert (share / "new.txt").read_text() == "x"
    assert _audits()[-1] == ("file_transfer_rename", "path=old.txt name=new.txt")


def test_rename_same_name_is_noop(share):
    (share / "a.txt").write_text("a")
    out = files.rename("a.txt", "a.txt", "op")
    assert out["path"] == "a.txt"
    assert (share / "a.txt").read_text() == "a"


def test_rename_rejects_root_missing_and_collision(share):
    (share / "a.txt").write_text("a")
    (share / "b.txt").write_text("b")
    with pytest.raises(ValueError):
        files.rename("", "x", "op")
    with pytest.raises(ValueError):
        files.rename("missing.txt", "x", "op")
    with pytest.raises(FileExistsError):
        files.rename("a.txt", "b.txt", "op")


def test_rename_rejects_path_like_names(share):
    (share / "a.txt").write_text("a")
    (share / "sub").mkdir()
    for bad in ("sub/moved.txt", "../out.txt", "x/../y", "", ".", "..",
                "win\\path.txt"):
        with pytest.raises(ValueError):
            files.rename("a.txt", bad, "op")


def test_rename_dir_stays_in_parent(share):
    (share / "d1").mkdir()
    (share / "d1" / "f.txt").write_text("x")
    files.rename("d1", "d2", "op")
    assert (share / "d2" / "f.txt").read_text() == "x"


# --- Delete ---------------------------------------------------------------------


def test_delete_file_and_audit(share):
    (share / "gone.txt").write_text("x")
    out = files.delete("gone.txt", "op")
    assert out["path"] == "gone.txt"
    assert not (share / "gone.txt").exists()
    assert _audits()[-1] == ("file_transfer_delete", "path=gone.txt")


def test_delete_dir_recursive(share):
    (share / "tree" / "nested").mkdir(parents=True)
    (share / "tree" / "nested" / "f.txt").write_text("x")
    files.delete("tree", "op")
    assert not (share / "tree").exists()


def test_delete_rejects_root_and_missing(share):
    with pytest.raises(ValueError):
        files.delete("", "op")
    with pytest.raises(ValueError):
        files.delete("missing.txt", "op")
    with pytest.raises(ValueError):
        files.delete("../outside.txt", "op")


# --- Symlink escape -------------------------------------------------------------


def test_symlink_escape_rejected(share, tmp_path):
    """A symlink inside the share pointing outside must not resolve."""
    outside = tmp_path / "secret.txt"
    outside.write_text("leak")
    link = share / "link.txt"
    try:
        os.symlink(outside, link)
    except OSError:
        pytest.skip("symlink creation not permitted on this host")
    with pytest.raises(ValueError):
        files._resolve("link.txt")
    with pytest.raises(ValueError):
        files.read_file("link.txt", "op")
