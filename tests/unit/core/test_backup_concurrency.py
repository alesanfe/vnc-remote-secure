"""RC-003 — concurrency invariants for backup creation and job claims.

Two simultaneous backups must never collide in name, never interleave
bytes, never publish a half-written archive. Concurrent job claims must
have exactly one winner."""

import os
import threading

from vnc_remote_secure.core.backup import create_backup, verify_backup


def _make_backup_env(tmp_path, monkeypatch):
    """Minimal backable tree: config + a secret-ish file."""
    monkeypatch.setenv("VRS_TEST_MODE", "1")
    data = tmp_path / "data"
    data.mkdir()
    (data / "config.env").write_text("VNC_PASSWORD=test-value\n")
    return data


def _wire_backup_env(tmp_path, monkeypatch):
    """Point backup creation at a sandboxed tree with real content —
    without this the test is vacuous (nothing to back up)."""
    from vnc_remote_secure.core import backup

    monkeypatch.delenv("BACKUP_PASSWORD", raising=False)
    monkeypatch.setenv("BACKUP_ALLOW_PLAINTEXT", "true")
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir()
    # conftest's _isolate_run_dir already creates tmp_path/config.
    cfg = tmp_path / "config"
    cfg.mkdir(exist_ok=True)
    (cfg / "config.env").write_text("VNC_PASSWORD=test-value\n")
    monkeypatch.setattr(backup, "_backup_dir", lambda: str(backup_dir))
    monkeypatch.setattr(backup, "get_config_dir", lambda: str(cfg))
    monkeypatch.setattr(backup, "get_data_dir", lambda: str(tmp_path / "nodata"))
    monkeypatch.setattr(backup, "get_log_dir", lambda: str(tmp_path / "nologs"))
    return backup_dir


class TestConcurrentBackups:
    def test_two_simultaneous_backups_both_valid(self, tmp_path, monkeypatch):
        """The race that mattered before atomic publish: same-second
        timestamps collided and both writers interleaved into one file.
        Now both must produce distinct, verifiable archives."""
        _wire_backup_env(tmp_path, monkeypatch)
        results, errors = [], []

        def worker():
            try:
                results.append(create_backup())
            except Exception as e:  # noqa: BLE001
                errors.append(e)

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)

        assert not errors, f"backup creation failed: {errors}"
        assert len(results) == 2, f"expected 2 backups, got {results}"
        assert len(set(results)) == 2, f"name collision: {results}"
        for path in results:
            ok, msg, count = verify_backup(path)
            assert ok, f"corrupt backup published: {msg}"
            assert count > 0

    def test_no_staging_files_left_behind(self, tmp_path, monkeypatch):
        """Staging/intermediate files must never survive a successful
        backup — a crash-littered backups dir confuses retention."""
        backup_dir = _wire_backup_env(tmp_path, monkeypatch)
        path = create_backup()
        assert os.path.isfile(path), "backup was not created — test would be vacuous"
        for name in os.listdir(backup_dir):
            assert ".tmp." not in name and ".stage." not in name


class TestJobClaimRace:
    def test_exactly_one_winner_under_thread_race(self, tmp_path, monkeypatch):
        """N threads race to claim the same queued job; the atomic
        set_if_absent must crown exactly one — a double-run of a
        destructive op is the worst outcome in the system."""
        monkeypatch.setenv("VRS_SHARED_STATE_DB_PATH", str(tmp_path / "state.db"))
        from vnc_remote_secure.security import jobs

        jobs._be.cache_clear() if hasattr(jobs._be, "cache_clear") else None
        jid = jobs.job_enqueue("restore", actor="test", target="b.tar.zst")
        assert jid, "enqueue failed"
        wins = []

        def racer(i):
            if jobs.job_claim(jid, worker_id=f"w{i}"):
                wins.append(i)

        threads = [threading.Thread(target=racer, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        assert len(wins) == 1, f"expected exactly 1 winner, got {wins}"
