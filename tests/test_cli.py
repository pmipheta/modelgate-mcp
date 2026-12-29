import json
from pathlib import Path

from typer.testing import CliRunner

from modelgate_mcp.cli import app

runner = CliRunner()


def env_for(tmp_path: Path, **extra: str) -> dict[str, str]:
    data = tmp_path / "data"
    env = {
        "MODELGATE_DATA_DIR": str(data),
        "MODELGATE_DB_PATH": str(data / "modelgate.db"),
        "MODELGATE_ARTIFACT_DIR": str(data / "artifacts"),
        "MODELGATE_ARTIFACT_ROOTS": str(tmp_path),
        "MODELGATE_HOST": "127.0.0.1",
        "MODELGATE_PORT": "8791",
    }
    env.update(extra)
    return env


def test_version_and_demo(tmp_path):
    result = runner.invoke(app, ["version"], env=env_for(tmp_path))
    assert result.exit_code == 0 and "modelgate 0.1.1" in result.output
    demo = runner.invoke(app, ["demo"], env=env_for(tmp_path))
    assert demo.exit_code == 0 and "mcpServers" in demo.output and "modelgate" in demo.output
    bad_serve = runner.invoke(app, ["serve", "--transport", "ftp"], env=env_for(tmp_path))
    assert bad_serve.exit_code == 2


def test_init_doctor_tokens_export_flow(tmp_path):
    env = env_for(tmp_path)
    before = runner.invoke(app, ["doctor"], env=env)
    assert before.exit_code == 1
    assert jload(before.stdout)["initialized"] is False

    init = runner.invoke(app, ["init", "--admin-name", "alice"], env=env)
    assert init.exit_code == 0, init.output
    data = jload(init.stdout)
    admin_token = data["token"]["token"]
    assert admin_token.startswith("mg_")
    assert data["db_path"].endswith("modelgate.db")

    doctor = runner.invoke(app, ["doctor"], env=env)
    assert doctor.exit_code == 0, doctor.output
    info = jload(doctor.stdout)
    assert info["healthy"] is True and info["token_count"] == 1

    created = runner.invoke(
        app, ["token", "create", "--name", "bob", "--role", "operator"], env=env
    )
    assert created.exit_code == 0, created.output
    operator_token = jload(created.stdout)["token"]
    assert operator_token.startswith("mg_")

    listed = runner.invoke(app, ["token", "list"], env=env)
    assert listed.exit_code == 0
    tokens = jload(listed.stdout)
    assert {t["name"] for t in tokens} == {"alice", "bob"}
    assert all("token_hash" not in t for t in tokens)
    bob_id = next(t["id"] for t in tokens if t["name"] == "bob")
    revoked = runner.invoke(app, ["token", "revoke", bob_id], env=env)
    assert revoked.exit_code == 0 and jload(revoked.stdout)["revoked"] is True
    listed = jload(runner.invoke(app, ["token", "list"], env=env).stdout)
    assert next(t for t in listed if t["id"] == bob_id)["revoked_at"] is not None

    missing = runner.invoke(app, ["token", "revoke", "tok_missing"], env=env)
    assert missing.exit_code == 2

    no_token = runner.invoke(app, ["export"], env=env)
    assert no_token.exit_code == 2
    exported = runner.invoke(app, ["export"], env=env_for(tmp_path, MODELGATE_TOKEN=admin_token))
    assert exported.exit_code == 0, exported.output
    ledger = jload(exported.stdout)
    assert ledger["schema_version"] == 1 and "datasets" in ledger and "api_tokens" not in ledger
    out_file = tmp_path / "export.json"
    exported2 = runner.invoke(
        app, ["export", "-o", str(out_file)], env=env_for(tmp_path, MODELGATE_TOKEN=admin_token)
    )
    assert exported2.exit_code == 0 and out_file.exists()
    assert json.loads(out_file.read_text(encoding="utf-8"))["schema_version"] == 1

    # revoke admin token and confirm export is rejected
    admin_id = next(t["id"] for t in listed if t["name"] == "alice")
    assert runner.invoke(app, ["token", "revoke", admin_id], env=env).exit_code == 0
    rejected = runner.invoke(app, ["export"], env=env_for(tmp_path, MODELGATE_TOKEN=admin_token))
    assert rejected.exit_code == 2


def jload(text: str):
    return json.loads(text)
