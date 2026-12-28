from pathlib import Path

import pytest

from modelgate_mcp.config import Settings
from modelgate_mcp.db import Database
from modelgate_mcp.service import ModelGateService


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    data = tmp_path / "data"
    return Settings.from_env(
        {
            "MODELGATE_DATA_DIR": str(data),
            "MODELGATE_DB_PATH": str(data / "modelgate.db"),
            "MODELGATE_ARTIFACT_DIR": str(data / "artifacts"),
            "MODELGATE_ARTIFACT_ROOTS": str(tmp_path),
            "MODELGATE_HOST": "127.0.0.1",
            "MODELGATE_PORT": "8791",
        }
    )


@pytest.fixture
def db(settings: Settings) -> Database:
    database = Database(settings.db_path)
    database.initialize()
    return database


@pytest.fixture
def service(db: Database, settings: Settings) -> ModelGateService:
    return ModelGateService(db, settings)


@pytest.fixture
def admin_token(service: ModelGateService) -> str:
    return service.create_token("owner", "admin")["token"]


@pytest.fixture
def admin(service: ModelGateService, admin_token: str):
    principal = service.authenticate(admin_token)
    assert principal is not None
    return principal
