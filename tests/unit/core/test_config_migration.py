"""config_migration — the module QA-001 flagged at 0% coverage.

Critical properties: exact-key renames (a variable merely CONTAINING
the legacy name must never be rewritten), profile value aliases,
dry-run purity, atomic write, missing-file error."""

import pytest

from vnc_remote_secure.core.config_migration import migrate_env


@pytest.fixture
def env(tmp_path, monkeypatch):
    # guard_write blocks repo-root writes in test mode — tmp_path is
    # outside the repo so writes pass naturally.
    p = tmp_path / ".env"
    return p


class TestKeyRenames:
    def test_legacy_key_renamed(self, env):
        env.write_text("CERT_FILE=/x.pem\nKEY_FILE=/x.key\n")
        result = migrate_env(env_path=str(env))
        assert result["applied"] is True
        content = env.read_text()
        assert "SSL_CERT=/x.pem" in content
        assert "SSL_KEY=/x.key" in content
        assert "CERT_FILE" not in content.replace("SSL_CERT", "")

    def test_containing_key_never_corrupted(self, env):
        """MY_CERT_FILE contains CERT_FILE — a substring migration
        would corrupt it; exact-key matching must not."""
        env.write_text("MY_CERT_FILE=/custom.pem\n")
        result = migrate_env(env_path=str(env))
        assert result["changes"] == []
        assert env.read_text() == "MY_CERT_FILE=/custom.pem\n"

    def test_comments_and_blanks_untouched(self, env):
        env.write_text("# CERT_FILE=commented\n\nCERT_FILE=/real.pem\n")
        migrate_env(env_path=str(env))
        lines = env.read_text().splitlines()
        assert lines[0] == "# CERT_FILE=commented"
        assert lines[1] == ""

    def test_profile_key_rename_chains_value_migration(self, env):
        """A renamed VNC_REMOTE_PROFILE line must still get its VALUE
        migrated in the same pass."""
        env.write_text("VNC_REMOTE_PROFILE=home-lan\n")
        result = migrate_env(env_path=str(env))
        content = env.read_text()
        assert "SECURITY_PROFILE=trusted-lan" in content
        kinds = {(c["old"], c["new"]) for c in result["changes"]}
        assert ("VNC_REMOTE_PROFILE", "SECURITY_PROFILE") in kinds
        assert ("home-lan", "trusted-lan") in kinds


class TestValueMigrations:
    @pytest.mark.parametrize(
        "old,new",
        [
            ("home-lan", "trusted-lan"),
            ("private-vpn", "private-overlay"),
            ("internet-hardened", "public-hardened"),
            ("local-only", "development"),
        ],
    )
    def test_profile_aliases(self, env, old, new):
        env.write_text(f"SECURITY_PROFILE={old}\n")
        migrate_env(env_path=str(env))
        assert f"SECURITY_PROFILE={new}" in env.read_text()

    def test_non_profile_value_untouched(self, env):
        """Value aliases rewrite ONLY the profile value — another var
        holding 'home-lan' text is not a profile."""
        env.write_text("VNC_PASSWORD=home-lan\n")
        result = migrate_env(env_path=str(env))
        assert result["changes"] == []


class TestDryRun:
    def test_dry_run_reports_without_writing(self, env):
        env.write_text("CERT_FILE=/x.pem\n")
        result = migrate_env(env_path=str(env), dry_run=True)
        assert result["applied"] is False
        assert len(result["changes"]) == 1
        assert env.read_text() == "CERT_FILE=/x.pem\n"  # byte-identical


class TestEdgeCases:
    def test_missing_env_raises(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            migrate_env(env_path=str(tmp_path / "nonexistent.env"))

    def test_no_changes_means_no_write(self, env):
        env.write_text("SECURITY_PROFILE=trusted-lan\n")
        before = env.read_text()
        result = migrate_env(env_path=str(env))
        assert result["applied"] is False
        assert env.read_text() == before

    def test_idempotent_second_run(self, env):
        env.write_text("CERT_FILE=/x.pem\n")
        migrate_env(env_path=str(env))
        second = migrate_env(env_path=str(env))
        assert second["changes"] == []
