"""Where the database and salt come from, including names from before the rename to SureOrNot."""
import pytest

from app import db, privacy


def test_database_url_prefers_sureornot_db(tmp_path):
    env = {"SUREORNOT_DB": "sqlite:///new.db", "SCAMSHIELD_DB": "sqlite:///old.db"}
    assert db.database_url(env, tmp_path) == "sqlite:///new.db"


def test_database_url_accepts_old_variable_name(tmp_path):
    assert db.database_url({"SCAMSHIELD_DB": "sqlite:///old.db"}, tmp_path) == "sqlite:///old.db"


def test_database_url_defaults_to_sureornot_db(tmp_path):
    assert db.database_url({}, tmp_path) == f"sqlite:///{tmp_path / 'sureornot.db'}"


def test_database_url_keeps_using_existing_scamshield_db(tmp_path):
    (tmp_path / "scamshield.db").write_bytes(b"")
    assert db.database_url({}, tmp_path) == f"sqlite:///{tmp_path / 'scamshield.db'}"
    (tmp_path / "sureornot.db").write_bytes(b"")          # once the new file exists, it wins
    assert db.database_url({}, tmp_path) == f"sqlite:///{tmp_path / 'sureornot.db'}"


def test_salt_file_defaults_to_sureornot(tmp_path):
    assert privacy.salt_file(tmp_path) == tmp_path / ".sureornot_salt"


def test_salt_file_keeps_existing_scamshield_salt(tmp_path):
    (tmp_path / ".scamshield_salt").write_text("old")
    assert privacy.salt_file(tmp_path) == tmp_path / ".scamshield_salt"


@pytest.mark.parametrize("name", ["SUREORNOT_SALT", "SCAMSHIELD_SALT"])
def test_salt_from_either_variable(monkeypatch, name):
    monkeypatch.delenv("SUREORNOT_SALT", raising=False)
    monkeypatch.delenv("SCAMSHIELD_SALT", raising=False)
    monkeypatch.setenv(name, "abc")
    assert privacy._salt() == b"abc"
