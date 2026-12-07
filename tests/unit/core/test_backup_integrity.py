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


class TestCanonicalOutputPath:
    """REL-017 regression — explicit output paths must carry the
    extension of the format actually written, or verify/restore
    misdetect decryption and the backup is silently unrestorable."""

    def test_explicit_path_extension_matches_content(self, tmp_path, monkeypatch):
        from vnc_remote_secure.core import backup as backup_mod

        # Force the encrypted path: the production .env carries
        # BACKUP_PASSWORD and load_env_file would pick it up anyway —
        # pin it so the test is hermetic either way.
        monkeypatch.setenv("BACKUP_PASSWORD", "test-backup-key-123")
        import base64 as _b64
        monkeypatch.setattr(backup_mod, "_get_backup_key", lambda **kw: _b64.urlsafe_b64encode(b"k" * 32))
        requested = str(tmp_path / "operator-chosen-name.tar.gz")
        out = backup_mod.create_backup(output=requested)
        assert out.endswith(".enc.tar.zst"), (
            f"encrypted content must wear .enc.tar.zst, got {out}"
        )
        ok, msg, count = backup_mod.verify_backup(out)
        assert ok, f"round-trip must verify: {msg}"
        assert count > 0

    def test_plaintext_path_normalized_when_no_key(self, tmp_path, monkeypatch):
        from vnc_remote_secure.core import backup as backup_mod

        monkeypatch.setattr(backup_mod, "_get_backup_key", lambda: None)
        # Plaintext backups still normalize legacy gzip spelling.
        out = backup_mod.create_backup(output=str(tmp_path / "plain.tar.gz"))
        assert out.endswith(".tar.zst")
        assert not out.endswith(".enc.tar.zst")
        ok, msg, _c = backup_mod.verify_backup(out)
        assert ok, msg

    def test_canonical_suffix_not_doubled(self, tmp_path, monkeypatch):
        from vnc_remote_secure.core import backup as backup_mod

        monkeypatch.setattr(backup_mod, "_get_backup_key", lambda: None)
        out = backup_mod.create_backup(output=str(tmp_path / "fine.tar.zst"))
        assert out.count(".tar.zst") == 1


class TestRetentionPolicy:
    """REL-020 — retention prunes old backups but never the last
    restore point. A retention rule that can delete the only valid
    backup is a data-loss feature, not a convenience."""

    def _make_backups(self, d, count, ages_days):
        import os, time
        paths = []
        for i in range(count):
            p = os.path.join(d, f"backup_2026010{i}_120000.tar.zst")
            with open(p, "wb") as f:
                f.write(b"x" * 100)
            # setmtime: older backups first in list order
            age = ages_days[i] if i < len(ages_days) else 0
            t = time.time() - age * 86400
            os.utime(p, (t, t))
            paths.append(p)
        return paths

    def test_prunes_beyond_keep_count(self, tmp_path, monkeypatch):
        from vnc_remote_secure.core import backup as backup_mod

        monkeypatch.setattr(backup_mod, "_backup_dir", lambda: str(tmp_path))
        self._make_backups(str(tmp_path), 5, [0, 1, 2, 3, 4])
        report = backup_mod.prune_backups(keep_count=2, keep_days=-1)
        assert len(report["deleted"]) == 3
        assert len(report["kept"]) == 2

    def test_never_deletes_newest_even_if_policy_says_so(self, tmp_path, monkeypatch):
        from vnc_remote_secure.core import backup as backup_mod

        monkeypatch.setattr(backup_mod, "_backup_dir", lambda: str(tmp_path))
        # Single backup, very old — age policy alone would prune it.
        self._make_backups(str(tmp_path), 1, [400])
        report = backup_mod.prune_backups(keep_count=1, keep_days=30)
        assert report["deleted"] == []
        assert len(report["kept"]) == 1

    def test_age_based_pruning(self, tmp_path, monkeypatch):
        from vnc_remote_secure.core import backup as backup_mod

        monkeypatch.setattr(backup_mod, "_backup_dir", lambda: str(tmp_path))
        self._make_backups(str(tmp_path), 3, [1, 40, 50])
        report = backup_mod.prune_backups(keep_count=10, keep_days=30)
        # 40d and 50d old pruned; 1d kept
        assert len(report["deleted"]) == 2
        assert len(report["kept"]) == 1

    def test_foreign_files_untouched(self, tmp_path, monkeypatch):
        import os
        from vnc_remote_secure.core import backup as backup_mod

        monkeypatch.setattr(backup_mod, "_backup_dir", lambda: str(tmp_path))
        foreign = tmp_path / "pre-restore-2026" / "important.env"
        foreign.parent.mkdir()
        foreign.write_text("SECRET=x")
        self._make_backups(str(tmp_path), 3, [40, 50, 60])
        backup_mod.prune_backups(keep_count=1, keep_days=30)
        assert foreign.exists(), "pre-restore snapshots are not backups"

    def test_empty_dir_is_noop(self, tmp_path, monkeypatch):
        from vnc_remote_secure.core import backup as backup_mod

        monkeypatch.setattr(backup_mod, "_backup_dir", lambda: str(tmp_path))
        report = backup_mod.prune_backups()
        assert report == {
            "deleted": [],
            "kept": [],
            "policy": {"count": 10, "days": 30.0},
        }


class TestHotBackupConsistency:
    """REL-019 — backups taken during write activity must yield a
    consistent sqlite state, not a torn copy of the WAL."""

    def test_sqlite_snapshot_consistent_under_concurrent_writes(self, tmp_path):
        import sqlite3, threading, time
        from vnc_remote_secure.core.backup import _snapshot_sqlite, _cleanup_snapshots

        src = str(tmp_path / "shared_state.db")
        conn = sqlite3.connect(src)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT)")
        # Seed one committed row BEFORE the writer starts: every later
        # snapshot must contain it — that is the consistency invariant,
        # not whatever the racing writer has or has not committed yet.
        conn.execute("INSERT INTO kv VALUES ('seed', 'committed-before-snapshot')")
        conn.commit()
        conn.close()

        stop = threading.Event()
        errors = []

        def writer():
            i = 0
            while not stop.is_set():
                try:
                    c = sqlite3.connect(src)
                    c.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (f"k{i % 50}", f"v{i}"))
                    c.commit()
                    c.close()
                    i += 1
                except sqlite3.Error as e:
                    errors.append(str(e))

        t = threading.Thread(target=writer, daemon=True)
        t.start()
        snapshots = []
        try:
            for _ in range(5):
                snap = _snapshot_sqlite(src)
                assert snap is not None, "snapshot must succeed under load"
                snapshots.append(snap)
                # Every snapshot must be a valid, consistent database.
                check = sqlite3.connect(snap)
                integrity = check.execute("PRAGMA integrity_check").fetchone()[0]
                assert integrity == "ok", f"torn snapshot: {integrity}"
                seed = check.execute(
                    "SELECT v FROM kv WHERE k='seed'"
                ).fetchone()
                assert seed is not None, (
                    "snapshot lost data committed BEFORE it started — "
                    "that is the torn-copy failure REL-019 forbids"
                )
                check.close()
                time.sleep(0.01)
        finally:
            stop.set()
            t.join(timeout=5)
            for snap in snapshots:
                import os
                if os.path.exists(snap):
                    os.unlink(snap)
            _cleanup_snapshots()
        assert not errors, f"writer errors: {errors[:3]}"

    def test_snapshot_missing_db_returns_none(self, tmp_path):
        from vnc_remote_secure.core.backup import _snapshot_sqlite

        assert _snapshot_sqlite(str(tmp_path / "nonexistent.db")) is None


class TestIsolatedFullRestore:
    """REL-018 — a real restore into an isolated root must land the
    exact bytes the backup captured, with restrictive permissions
    re-applied to secrets."""

    def test_restore_overwrites_with_backup_content(self, tmp_path, monkeypatch):
        import os
        from vnc_remote_secure.core import backup as backup_mod

        monkeypatch.setattr(backup_mod, "_get_backup_key", lambda **kw: None)

        # 1. isolated "installation": .env at the project root, which
        #    is what _collect_paths picks up.
        root = tmp_path / "install"
        root.mkdir()
        env_orig = "VNC_PASSWORD=original-secret\nAUTH_SECRET=aaa\n"
        (root / ".env").write_text(env_orig)

        # 2. back it up — create reads the same root via find_project_root
        monkeypatch.setattr(backup_mod, "find_project_root", lambda: str(root))
        monkeypatch.setattr(
            backup_mod, "_backup_dir", lambda: str(tmp_path / "backups")
        )
        os.makedirs(tmp_path / "backups", exist_ok=True)
        archive = backup_mod.create_backup(output=str(tmp_path / "backups" / "backup_test.tar.zst"))
        assert os.path.isfile(archive)

        # 3. mutate the live file — the disaster being recovered from
        (root / ".env").write_text("VNC_PASSWORD=clobbered\n")

        # 4. real restore (not dry-run) into the same isolated root
        ok = backup_mod.restore_backup(archive)
        assert ok, "restore must succeed"
        assert (root / ".env").read_text() == env_orig, (
            "restore must land the exact bytes the backup captured"
        )

        # 5. secrets permissions re-applied (POSIX)
        if os.name != "nt":
            mode = (root / ".env").stat().st_mode & 0o777
            assert mode & 0o077 == 0, f".env too permissive after restore: {oct(mode)}"

    def test_restore_dry_run_modifies_nothing(self, tmp_path, monkeypatch):
        import os
        from vnc_remote_secure.core import backup as backup_mod

        monkeypatch.setattr(backup_mod, "_get_backup_key", lambda **kw: None)
        root = tmp_path / "install"
        root.mkdir()
        (root / ".env").write_text("ORIGINAL=1\n")
        monkeypatch.setattr(backup_mod, "find_project_root", lambda: str(root))
        monkeypatch.setattr(backup_mod, "_backup_dir", lambda: str(tmp_path / "backups"))
        os.makedirs(tmp_path / "backups", exist_ok=True)
        archive = backup_mod.create_backup(output=str(tmp_path / "backups" / "backup_t.tar.zst"))
        (root / ".env").write_text("CLOBBERED=1\n")

        assert backup_mod.restore_backup(archive, dry_run=True) is True
        assert (root / ".env").read_text() == "CLOBBERED=1\n", (
            "dry-run must validate without touching live files"
        )
