from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from modelgate_mcp.errors import InvalidInputError

DEFAULT_PORT = 8787
MAX_ARTIFACT_BYTES = 2 * 1024**3


def parse_bool(value: str, key: str) -> bool:
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise InvalidInputError(f"{key} must be a boolean (true/false), got {value!r}")


def _parse_int(value: str, key: str) -> int:
    try:
        return int(value)
    except ValueError as exc:
        raise InvalidInputError(f"{key} must be an integer, got {value!r}") from exc


def _split_csv(value: str, key: str) -> tuple[str, ...]:
    items = tuple(item.strip() for item in value.split(",") if item.strip())
    return items


@dataclass(frozen=True, slots=True)
class Settings:
    data_dir: Path = Path("data")
    db_path: Path = Path("data/modelgate.db")
    artifact_dir: Path = Path("data/artifacts")
    allowed_artifact_roots: tuple[Path, ...] = ()
    host: str = "127.0.0.1"
    port: int = DEFAULT_PORT
    allowed_hosts: tuple[str, ...] = ()
    allowed_origins: tuple[str, ...] = ()
    metrics_public: bool = False
    log_level: str = "INFO"
    max_page_size: int = 100
    default_page_size: int = 20
    max_artifact_bytes: int = MAX_ARTIFACT_BYTES

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        source = os.environ if env is None else env
        data_dir = Path(source.get("MODELGATE_DATA_DIR", "data")).expanduser().resolve()
        db_path = (
            Path(source.get("MODELGATE_DB_PATH", str(data_dir / "modelgate.db")))
            .expanduser()
            .resolve()
        )
        artifact_dir = (
            Path(source.get("MODELGATE_ARTIFACT_DIR", str(data_dir / "artifacts")))
            .expanduser()
            .resolve()
        )
        roots_raw = source.get("MODELGATE_ARTIFACT_ROOTS", "")
        roots = tuple(
            Path(item).expanduser().resolve()
            for item in roots_raw.split(os.pathsep)
            if item.strip()
        )
        if not roots:
            roots = (artifact_dir,)
        hosts = _split_csv(source.get("MODELGATE_ALLOWED_HOSTS", ""), "MODELGATE_ALLOWED_HOSTS")
        origins = _split_csv(
            source.get("MODELGATE_ALLOWED_ORIGINS", ""), "MODELGATE_ALLOWED_ORIGINS"
        )
        settings = cls(
            data_dir=data_dir,
            db_path=db_path,
            artifact_dir=artifact_dir,
            allowed_artifact_roots=roots,
            host=source.get("MODELGATE_HOST", "127.0.0.1"),
            port=_parse_int(source.get("MODELGATE_PORT", str(DEFAULT_PORT)), "MODELGATE_PORT"),
            allowed_hosts=hosts,
            allowed_origins=origins,
            metrics_public=parse_bool(
                source.get("MODELGATE_METRICS_PUBLIC", "false"), "MODELGATE_METRICS_PUBLIC"
            ),
            log_level=source.get("MODELGATE_LOG_LEVEL", "INFO").upper(),
            max_page_size=_parse_int(
                source.get("MODELGATE_MAX_PAGE_SIZE", "100"), "MODELGATE_MAX_PAGE_SIZE"
            ),
            default_page_size=_parse_int(
                source.get("MODELGATE_DEFAULT_PAGE_SIZE", "20"), "MODELGATE_DEFAULT_PAGE_SIZE"
            ),
            max_artifact_bytes=_parse_int(
                source.get("MODELGATE_MAX_ARTIFACT_BYTES", str(MAX_ARTIFACT_BYTES)),
                "MODELGATE_MAX_ARTIFACT_BYTES",
            ),
        )
        return settings.validate()

    def validate(self) -> Settings:
        if not 1 <= self.port <= 65535:
            raise InvalidInputError("MODELGATE_PORT must be between 1 and 65535")
        if not self.host.strip():
            raise InvalidInputError("MODELGATE_HOST must not be empty")
        if not 1 <= self.default_page_size <= self.max_page_size <= 500:
            raise InvalidInputError(
                "page sizes must satisfy 1 <= MODELGATE_DEFAULT_PAGE_SIZE <= "
                "MODELGATE_MAX_PAGE_SIZE <= 500"
            )
        if self.max_artifact_bytes < 1:
            raise InvalidInputError("MODELGATE_MAX_ARTIFACT_BYTES must be >= 1")
        if self.log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise InvalidInputError("MODELGATE_LOG_LEVEL must be DEBUG/INFO/WARNING/ERROR/CRITICAL")
        return self

    def ensure_directories(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.artifact_dir.mkdir(parents=True, exist_ok=True)
