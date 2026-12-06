"""REL-009 — backup integrity: per-file checksums, missing/extra
detection, pre-restore snapshot for rollback."""

import json
import os
import tarfile

import pytest

from vnc_remote_secure.core import backup


@pytest.fixture
def backup_tree(tmp_path):
    """A fake extracted backup tree with a v2 manifest."""
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "config").mkdir()
    (tree / "config" / "config.env").write_text("A=1\n")
    (tree / ".env").write_text("B=2\n")
    man = {
        "format_version": 2,
        "files": {
            ".env": backup._sha256_file(str(tree / ".env")),
            "config/config.env": backup._sha256_file(str(tree / "config" / "config.env")),
        },
    }
    (tree / "backup-manifest.json").write_text(json.dumps(man))
    return tree


class TestChecksumVerification:
    def test_clean_tree_passes(self, backup_tree):
        ok, checks = backup._deep_check_tree(str(backup_tree))
        assert checks["checksums"]["ok"] is True
        assert checks["checksums"]["checked"] == 2

    def test_missing_file_detected(self, backup_tree):
        os.unlink(backup_tree / ".env")
        ok, checks = backup._deep_check_tree(str(backup_tree))
        assert checks["checksums"]["ok"] is False
        assert ".env" in checks["checksums"]["missing"]
        assert ok is False

    def test_corrupted_file_detected(self, backup_tree):
        # truncation/tampering: content no longer matches the checksum
        (backup_tree / ".env").write_text("B=tampered\n")
        ok, checks = backup._deep_check_tree(str(backup_tree))
        assert checks["checksums"]["ok"] is False
        assert ".env" in checks["checksums"]["mismatch"]

    def test_unexpected_extra_detected(self, backup_tree):
        (backup_tree / "evil.sh").write_text("rm -rf /")
        ok, checks = backup._deep_check_tree(str(backup_tree))
        assert "evil.sh" in checks["checksums"]["extra"]

    def test_legacy_backup_without_checksums_skips(self, tmp_path):
        tree = tmp_path / "legacy"
        tree.mkdir()
        (tree / "backup-manifest.json").write_text(json.dumps({"format_version": 1}))
        ok, checks = backup._deep_check_tree(str(tree))
        assert checks["checksums"]["ok"] is True
        assert "skipped" in checks["checksums"]


class TestManifestWritten:
    def test_new_backups_carry_checksums(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "file.txt").write_text("content")
        out = str(tmp_path / "backup.tar.zst")
        backup._write_backup_tar(out, [(str(src), "data")], {"format_version": 2}, {})
        # reopen and inspect the manifest member
        plain = backup._decompress_to_tar(out, str(tmp_path))
        with tarfile.open(plain, "r:") as tar:
            man = json.loads(tar.extractfile("backup-manifest.json").read())
            names = tar.getnames()
        assert "files" in man
        assert "data/file.txt" in man["files"]
        assert len(man["files"]["data/file.txt"]) == 64  # sha256 hex
        assert "data/file.txt" in names

    def test_log_files_still_excluded(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "keep.txt").write_text("x")
        (src / "drop.log").write_text("noise")
        out = str(tmp_path / "backup.tar.zst")
        backup._write_backup_tar(out, [(str(src), "data")], {}, {})
        plain = backup._decompress_to_tar(out, str(tmp_path))
        with tarfile.open(plain, "r:") as tar:
            man = json.loads(tar.extractfile("backup-manifest.json").read())
        assert "data/keep.txt" in man["files"]
        assert "data/drop.log" not in man["files"]


class TestPreRestoreSnapshot:
    def test_snapshot_captures_only_overwritten(self, tmp_path, monkeypatch):
        tree = tmp_path / "tree"
        (tree / "config").mkdir(parents=True)
        (tree / "config" / "config.env").write_text("new\n")
        project = tmp_path / "project"
        project.mkdir()
        cfg_live = tmp_path / "livecfg"
        cfg_live.mkdir()
        (cfg_live / "config.env").write_text("old\n")
        (cfg_live / "untouched.txt").write_text("stays\n")  # not in backup — must NOT be snapshotted

        monkeypatch.setattr(backup, "get_config_dir", lambda: str(cfg_live))
        monkeypatch.setattr(backup, "get_data_dir", lambda: str(tmp_path / "nodata"))
        monkeypatch.setattr(backup, "get_log_dir", lambda: str(tmp_path / "nologs"))

        snap = backup._snapshot_pre_restore(str(tree), str(project))
        assert snap is not None
        snap_cfg = os.path.join(snap, "config", "config.env")
        assert os.path.isfile(snap_cfg)
        assert open(snap_cfg).read() == "old\n"
        # files not being overwritten are not copied
        assert not os.path.exists(os.path.join(snap, "config", "untouched.txt"))

    def test_no_snapshot_when_nothing_to_overwrite(self, tmp_path, monkeypatch):
        tree = tmp_path / "tree"
        (tree / "config").mkdir(parents=True)
        (tree / "config" / "config.env").write_text("new\n")
        project = tmp_path / "project"
        project.mkdir()
        empty = tmp_path / "empty"
        empty.mkdir()
        monkeypatch.setattr(backup, "get_config_dir", lambda: str(empty))
        monkeypatch.setattr(backup, "get_data_dir", lambda: str(tmp_path / "x"))
        monkeypatch.setattr(backup, "get_log_dir", lambda: str(tmp_path / "y"))
        assert backup._snapshot_pre_restore(str(tree), str(project)) is None
