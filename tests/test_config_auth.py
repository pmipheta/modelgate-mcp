import pytest

from modelgate_mcp import __version__
from modelgate_mcp.auth import Principal, hash_token, role_at_least
from modelgate_mcp.config import Settings, parse_bool
from modelgate_mcp.db import Database
from modelgate_mcp.errors import AuthError, InvalidInputError, NotFoundError


def test_version():
    assert __version__ == "0.1.1"


def test_settings_defaults_and_env(tmp_path):
    s = Settings.from_env({"MODELGATE_DATA_DIR": str(tmp_path / "d"), "MODELGATE_PORT": "9001"})
    assert s.port == 9001
    assert s.db_path == tmp_path / "d" / "modelgate.db"
    assert s.artifact_dir == tmp_path / "d" / "artifacts"
    assert s.allowed_artifact_roots == (s.artifact_dir.resolve(),)
    assert s.host == "127.0.0.1"


def test_settings_roots_split_by_pathsep(tmp_path):
    a = tmp_path / "a"
    b = tmp_path / "b"
    import os

    raw = os.pathsep.join([str(a), str(b)])
    s = Settings.from_env({"MODELGATE_ARTIFACT_ROOTS": raw})
    assert set(s.allowed_artifact_roots) == {a.resolve(), b.resolve()}


def test_settings_rejects_invalid_port_and_bool():
    with pytest.raises(InvalidInputError):
        Settings.from_env({"MODELGATE_PORT": "0"})
    with pytest.raises(InvalidInputError):
        Settings.from_env({"MODELGATE_PORT": "abc"})
    with pytest.raises(InvalidInputError):
        parse_bool("maybe", "X")


def test_database_creates_schema_and_health(db: Database, settings: Settings):
    assert db.health() is True
    conn = db.connect()
    try:
        tables = {
            row["name"] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        assert {
            "api_tokens",
            "datasets",
            "runs",
            "models",
            "model_versions",
            "evaluations",
            "policies",
            "promotion_events",
            "audit_events",
            "repro_audits",
        } <= tables
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 1
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    finally:
        conn.close()


def test_tokens_are_hashed_and_authenticate(service):
    created = service.create_token("Alice", "operator")
    raw = created["token"]
    assert raw.startswith("mg_")
    assert created["role"] == "operator"
    assert "token_hash" not in created
    principal = service.authenticate(raw)
    assert isinstance(principal, Principal)
    assert principal.name == "Alice"
    assert principal.role == "operator"
    # raw token is not stored
    conn = service.db.connect()
    try:
        row = conn.execute("SELECT * FROM api_tokens WHERE id = ?", (created["id"],)).fetchone()
        assert row["token_hash"] == hash_token(raw)
        assert raw not in str(dict(row))
    finally:
        conn.close()
    listed = service.list_tokens()
    assert len(listed) == 1
    assert "token_hash" not in listed[0]
    service.revoke_token(created["id"])
    assert service.authenticate(raw) is None
    with pytest.raises(NotFoundError):
        service.revoke_token("tok_missing")


def test_token_role_validation_and_permissions():
    assert role_at_least("admin", "approver")
    assert role_at_least("operator", "viewer")
    assert not role_at_least("viewer", "operator")
    assert hash_token("abc") == hash_token("abc")
    assert len(hash_token("abc")) == 64


def test_service_requires_principal_for_reads(service):
    with pytest.raises(AuthError):
        service.list_datasets(None)
    with pytest.raises(InvalidInputError):
        service.create_token("x", "superuser")


def test_create_token_validation_errors(service):
    with pytest.raises(InvalidInputError):
        service.create_token("", "admin")
    with pytest.raises(InvalidInputError):
        service.create_token("x", "godmode")
