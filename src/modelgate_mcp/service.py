from __future__ import annotations

import json
import math
import re
import secrets
import sqlite3
import time
from datetime import UTC, datetime
from typing import Any

from modelgate_mcp.artifacts import (
    canonical_json,
    fingerprint_file,
    normalize_sha256,
    sha256_hex,
)
from modelgate_mcp.auth import ROLES, Principal, generate_token, hash_token, require_principal
from modelgate_mcp.config import Settings
from modelgate_mcp.db import Database
from modelgate_mcp.errors import (
    ConflictError,
    GateFailedError,
    InvalidInputError,
    NotFoundError,
)

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
_EXPERIMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,99}$")
_POLICY_KEYS = {
    "required_metrics",
    "min_metrics",
    "max_metrics",
    "require_evaluation",
    "require_reproducibility",
    "require_artifact_sha256",
}
_MAX_JSON_BYTES = 256_000

_DATASET_SELECT = "SELECT * FROM datasets"
_RUN_SELECT = "SELECT * FROM runs"
_MODEL_SELECT = "SELECT * FROM models"
_MV_SELECT = (
    "SELECT mv.*, m.name AS model_name, m.task AS model_task "
    "FROM model_versions mv JOIN models m ON m.id = mv.model_id"
)
_EVAL_SELECT = (
    "SELECT e.*, mv.version AS model_version, m.name AS model_name "
    "FROM evaluations e JOIN model_versions mv ON mv.id = e.model_version_id "
    "JOIN models m ON m.id = mv.model_id"
)
_PROMO_SELECT = (
    "SELECT p.*, mv.version AS model_version, mv.model_id AS model_id, "
    "m.name AS model_name FROM promotion_events p "
    "JOIN model_versions mv ON mv.id = p.model_version_id "
    "JOIN models m ON m.id = mv.model_id"
)


def iso_utc(timestamp: float | None) -> str | None:
    if timestamp is None:
        return None
    return datetime.fromtimestamp(float(timestamp), tz=UTC).isoformat().replace("+00:00", "Z")


def _like_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _md(value: Any) -> str:
    """Escape untrusted metadata before inserting it into a Markdown card."""
    text = str(value).replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    return text.replace("|", "\\|").replace("`", "\\`").replace("<", "&lt;").replace(">", "&gt;")


def _load(text: str | None, default: Any = None) -> Any:
    if text is None or text == "":
        return default
    return json.loads(text)


def _dumps(value: Any) -> str:
    return canonical_json(value).decode("utf-8")


def _string(
    value: Any, name: str, *, max_len: int = 200, required: bool = False, strip: bool = True
) -> str:
    if value is None:
        if required:
            raise InvalidInputError(f"{name} is required")
        return ""
    if not isinstance(value, str):
        raise InvalidInputError(f"{name} must be a string")
    text = value.strip() if strip else value
    if required and not text:
        raise InvalidInputError(f"{name} must not be empty")
    if len(text) > max_len:
        raise InvalidInputError(f"{name} must be at most {max_len} characters")
    return text


def _name(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _NAME_RE.fullmatch(value.strip()):
        raise InvalidInputError(
            f"{label} must be 1-64 letters, digits, dots, underscores or hyphens "
            "and start with a letter or digit"
        )
    return value.strip()


def _version(value: Any, label: str = "version") -> str:
    if not isinstance(value, str) or not _VERSION_RE.fullmatch(value.strip()):
        raise InvalidInputError(
            f"{label} must be 1-64 letters, digits, dots, underscores, plus signs or hyphens"
        )
    return value.strip()


def _json_object(value: Any, name: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise InvalidInputError(f"{name} must be a JSON object")
    encoded = canonical_json(value)
    if len(encoded) > _MAX_JSON_BYTES:
        raise InvalidInputError(f"{name} is too large (max {_MAX_JSON_BYTES} bytes)")
    return value


def _metrics(value: Any) -> dict[str, int | float]:
    if not isinstance(value, dict) or not value:
        raise InvalidInputError("metrics must be a non-empty object of metric name to number")
    if len(value) > 100:
        raise InvalidInputError("metrics may contain at most 100 entries")
    result: dict[str, int | float] = {}
    for key, number in value.items():
        if not isinstance(key, str) or not key.strip() or len(key) > 100:
            raise InvalidInputError("metric names must be non-empty strings up to 100 characters")
        if isinstance(number, bool) or not isinstance(number, (int, float)):
            raise InvalidInputError(f"metric {key!r} must be a finite number")
        try:
            numeric = float(number)
        except (OverflowError, ValueError) as exc:
            raise InvalidInputError(f"metric {key!r} must be a finite number") from exc
        if not math.isfinite(numeric):
            raise InvalidInputError(f"metric {key!r} must be a finite number")
        result[key] = number
    return result


def _optional_int(value: Any, name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 2**63 - 1:
        raise InvalidInputError(f"{name} must be a non-negative 64-bit integer")
    return value


def _tags(value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > 20:
        raise InvalidInputError("tags must be a list of at most 20 strings")
    result: list[str] = []
    for tag in value:
        if not isinstance(tag, str) or not tag.strip() or len(tag.strip()) > 40:
            raise InvalidInputError("each tag must be a non-empty string up to 40 characters")
        result.append(tag.strip())
    return result


def _schema(value: Any) -> list[dict[str, Any]] | None:
    if value is None:
        return None
    if not isinstance(value, list) or len(value) > 500:
        raise InvalidInputError("schema must be a list of at most 500 column objects")
    result: list[dict[str, Any]] = []
    for column in value:
        if not isinstance(column, dict):
            raise InvalidInputError("each schema column must be an object")
        name = column.get("name")
        dtype = column.get("type")
        if not isinstance(name, str) or not name.strip():
            raise InvalidInputError("schema columns require a non-empty name")
        if not isinstance(dtype, str) or not dtype:
            raise InvalidInputError("schema columns require a type")
        nullable = column.get("nullable", True)
        if not isinstance(nullable, bool):
            raise InvalidInputError("schema column nullable must be a boolean")
        result.append({"name": name, "type": dtype, "nullable": nullable})
    canonical_json(result)
    return result


class ModelGateService:
    def __init__(self, db: Database, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self._db_initialized = False

    def ensure_initialized(self) -> None:
        if not self._db_initialized:
            self.settings.ensure_directories()
            self.db.initialize()
            self._db_initialized = True

    def _now(self) -> float:
        return time.time()

    def _page(self, limit: Any, offset: Any) -> tuple[int, int]:
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise InvalidInputError("limit must be an integer")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise InvalidInputError("offset must be a non-negative integer")
        if not 1 <= limit <= self.settings.max_page_size:
            raise InvalidInputError(f"limit must be between 1 and {self.settings.max_page_size}")
        return limit, offset

    def _audit(
        self,
        conn: sqlite3.Connection,
        principal: Principal,
        action: str,
        entity_type: str,
        entity_id: str,
        details: dict[str, Any] | None = None,
        now: float | None = None,
    ) -> None:
        conn.execute(
            "INSERT INTO audit_events(actor, role, action, entity_type, entity_id, "
            "details_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                principal.name,
                principal.role,
                action,
                entity_type,
                entity_id,
                _dumps(details or {}),
                self._now() if now is None else now,
            ),
        )

    # ------------------------------------------------------------------ tokens
    def create_token(self, name: str, role: str) -> dict[str, Any]:
        display = _string(name, "token name", max_len=80, required=True)
        if role not in ROLES:
            raise InvalidInputError(f"role must be one of {', '.join(ROLES)}")
        raw = generate_token()
        token_id = "tok_" + secrets.token_hex(6)
        now = self._now()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO api_tokens(id, name, role, token_hash, token_prefix, created_at, "
                "last_used_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)",
                (token_id, display, role, hash_token(raw), raw[:10], now),
            )
            self._audit(
                conn,
                Principal(token_id="cli", name="cli", role="admin"),
                "token.create",
                "api_token",
                token_id,
                {"name": display, "role": role, "token_prefix": raw[:10]},
                now,
            )
        return {
            "id": token_id,
            "name": display,
            "role": role,
            "token": raw,
            "token_prefix": raw[:10],
            "created_at": iso_utc(now),
        }

    def list_tokens(self) -> list[dict[str, Any]]:
        with self.db.snapshot() as conn:
            rows = conn.execute("SELECT * FROM api_tokens ORDER BY created_at ASC").fetchall()
            return [
                {
                    "id": row["id"],
                    "name": row["name"],
                    "role": row["role"],
                    "token_prefix": row["token_prefix"],
                    "created_at": iso_utc(row["created_at"]),
                    "last_used_at": iso_utc(row["last_used_at"]),
                    "revoked_at": iso_utc(row["revoked_at"]),
                }
                for row in rows
            ]

    def revoke_token(self, token_id: str) -> dict[str, Any]:
        if not isinstance(token_id, str) or not token_id:
            raise InvalidInputError("token id is required")
        now = self._now()
        with self.db.transaction() as conn:
            row = conn.execute("SELECT id FROM api_tokens WHERE id = ?", (token_id,)).fetchone()
            if row is None:
                raise NotFoundError(f"token {token_id!r} not found")
            conn.execute(
                "UPDATE api_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?",
                (now, token_id),
            )
            self._audit(
                conn,
                Principal(token_id="cli", name="cli", role="admin"),
                "token.revoke",
                "api_token",
                token_id,
                {},
                now,
            )
        return {"id": token_id, "revoked": True}

    def authenticate(self, raw_token: str | None) -> Principal | None:
        if not isinstance(raw_token, str) or not raw_token.startswith("mg_"):
            return None
        digest = hash_token(raw_token)
        with self.db.read() as conn:
            row = conn.execute(
                "SELECT id, name, role, last_used_at FROM api_tokens "
                "WHERE token_hash = ? AND revoked_at IS NULL",
                (digest,),
            ).fetchone()
        if row is None:
            return None
        now = self._now()
        last_used = row["last_used_at"]
        # Only valid requests touch the writer lock, at most once per minute; best effort.
        if last_used is None or now - float(last_used) >= 60.0:
            try:
                with self.db.transaction() as conn:
                    conn.execute(
                        "UPDATE api_tokens SET last_used_at = ? "
                        "WHERE id = ? AND revoked_at IS NULL",
                        (now, row["id"]),
                    )
            except sqlite3.Error:
                pass
        return Principal(token_id=row["id"], name=row["name"], role=row["role"])

    # ---------------------------------------------------------------- datasets
    def register_dataset(
        self,
        principal: Principal | None,
        name: str,
        version: str = "1.0.0",
        *,
        uri: str = "",
        description: str = "",
        sha256: str | None = None,
        bytes: int | None = None,
        row_count: int | None = None,
        schema: list[dict[str, Any]] | None = None,
        tags: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
        fingerprint_path: str | None = None,
        max_bytes: int | None = None,
    ) -> dict[str, Any]:
        actor = require_principal(principal, "operator")
        name = _name(name, "dataset name")
        version = _version(version, "dataset version")
        uri = _string(uri, "uri", max_len=2048)
        description = _string(description, "description", max_len=2000)
        tags = _tags(tags)
        metadata = _json_object(metadata, "metadata")
        if fingerprint_path is not None:
            fp = fingerprint_file(
                fingerprint_path,
                self.settings.allowed_artifact_roots,
                max_bytes=self.settings.max_artifact_bytes if max_bytes is None else max_bytes,
            )
            computed = fp["sha256"]
            if sha256 is not None and normalize_sha256(sha256) != computed:
                raise InvalidInputError("sha256 does not match the fingerprinted file")
            sha256 = computed
            if bytes is None:
                bytes = fp["bytes"]
            if row_count is None:
                row_count = fp["row_count"]
            if schema is None:
                schema = fp["schema"]
            if not uri:
                uri = fp["path"]
        if sha256 is None:
            raise InvalidInputError("sha256 is required unless fingerprint_path is provided")
        digest = normalize_sha256(sha256)
        bytes = _optional_int(bytes, "bytes")
        row_count = _optional_int(row_count, "row_count")
        schema = _schema(schema)
        now = self._now()
        dataset_id = "ds_" + secrets.token_hex(8)
        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT id FROM datasets WHERE name = ? AND version = ?", (name, version)
            ).fetchone()
            if existing is not None:
                raise ConflictError(f"dataset {name}@{version} already exists")
            conn.execute(
                "INSERT INTO datasets(id, name, version, description, uri, sha256, bytes, "
                "row_count, schema_json, tags_json, metadata_json, created_by, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    dataset_id,
                    name,
                    version,
                    description,
                    uri,
                    digest,
                    bytes,
                    row_count,
                    None if schema is None else _dumps(schema),
                    _dumps(tags),
                    _dumps(metadata),
                    actor.name,
                    now,
                ),
            )
            self._audit(
                conn,
                actor,
                "dataset.register",
                "dataset",
                dataset_id,
                {"name": name, "version": version, "sha256": digest},
                now,
            )
            row = conn.execute("SELECT * FROM datasets WHERE id = ?", (dataset_id,)).fetchone()
        assert row is not None
        return self._dataset_public(row)

    def _dataset_public(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "name": row["name"],
            "version": row["version"],
            "description": row["description"],
            "uri": row["uri"],
            "sha256": row["sha256"],
            "bytes": row["bytes"],
            "row_count": row["row_count"],
            "schema": _load(row["schema_json"], None),
            "tags": _load(row["tags_json"], []),
            "metadata": _load(row["metadata_json"], {}),
            "created_by": row["created_by"],
            "created_at": iso_utc(row["created_at"]),
        }

    def _lookup_dataset(self, conn: sqlite3.Connection, ref: Any) -> sqlite3.Row:
        if not isinstance(ref, str) or not ref.strip():
            raise InvalidInputError("dataset reference must be a non-empty string")
        ref = ref.strip()
        if "@" in ref:
            name, version = ref.rsplit("@", 1)
            row = conn.execute(
                "SELECT * FROM datasets WHERE name = ? AND version = ?", (name, version)
            ).fetchone()
        elif ref.startswith("ds_"):
            row = conn.execute("SELECT * FROM datasets WHERE id = ?", (ref,)).fetchone()
            if row is None:
                row = conn.execute(
                    "SELECT * FROM datasets WHERE name = ? "
                    "ORDER BY created_at DESC, rowid DESC LIMIT 1",
                    (ref,),
                ).fetchone()
        else:
            row = conn.execute(
                "SELECT * FROM datasets WHERE name = ? ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (ref,),
            ).fetchone()
        if row is None:
            raise NotFoundError(f"dataset {ref!r} not found")
        return row

    def get_dataset(self, principal: Principal | None, ref: str) -> dict[str, Any]:
        require_principal(principal, "viewer")
        with self.db.snapshot() as conn:
            return self._dataset_public(self._lookup_dataset(conn, ref))

    def list_datasets(
        self,
        principal: Principal | None,
        query: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        require_principal(principal, "viewer")
        limit, offset = self._page(limit, offset)
        params: list[Any] = []
        where = ""
        if query is not None:
            query = _string(query, "query", max_len=100)
            if query:
                like = f"%{_like_escape(query)}%"
                where = (
                    " WHERE name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\' "
                    "OR tags_json LIKE ? ESCAPE '\\'"
                )
                params.extend([like, like, like])
        with self.db.snapshot() as conn:
            total = conn.execute(f"SELECT COUNT(*) AS n FROM datasets{where}", params).fetchone()[
                "n"
            ]
            rows = conn.execute(
                f"{_DATASET_SELECT}{where} ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        return {
            "items": [self._dataset_public(row) for row in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    # -------------------------------------------------------------------- runs
    def _run_public(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "experiment": row["experiment"],
            "name": row["name"],
            "code_version": row["code_version"],
            "env_hash": row["env_hash"],
            "dataset_ids": _load(row["dataset_ids_json"], []),
            "params": _load(row["params_json"], {}),
            "metrics": _load(row["metrics_json"], {}),
            "manifest": _load(row["manifest_json"], {}),
            "manifest_sha256": row["manifest_sha256"],
            "notes": row["notes"],
            "created_by": row["created_by"],
            "created_at": iso_utc(row["created_at"]),
        }

    def log_run(
        self,
        principal: Principal | None,
        experiment: str,
        name: str,
        *,
        dataset_refs: list[str] | None = None,
        params: dict[str, Any] | None = None,
        metrics: dict[str, int | float] | None = None,
        code_version: str = "",
        env_hash: str = "",
        manifest: dict[str, Any] | None = None,
        notes: str = "",
    ) -> dict[str, Any]:
        actor = require_principal(principal, "operator")
        if not isinstance(experiment, str) or not _EXPERIMENT_RE.fullmatch(experiment.strip()):
            raise InvalidInputError(
                "experiment must be 1-100 characters of letters, digits, spaces, ., _, / or -"
            )
        experiment = experiment.strip()
        name = _name(name, "run name")
        code_version = _string(code_version, "code_version", max_len=128)
        env_hash = _string(env_hash, "env_hash", max_len=256)
        notes = _string(notes, "notes", max_len=4000)
        params = _json_object(params, "params")
        metrics = _metrics(metrics or {})
        manifest = _json_object(manifest, "manifest")
        if dataset_refs is None:
            dataset_refs = []
        if not isinstance(dataset_refs, list) or len(dataset_refs) > 100:
            raise InvalidInputError("dataset_refs must be a list of at most 100 references")
        now = self._now()
        run_id = "run_" + secrets.token_hex(8)
        with self.db.transaction() as conn:
            datasets: list[sqlite3.Row] = []
            seen: set[str] = set()
            for ref in dataset_refs:
                row = self._lookup_dataset(conn, ref)
                if row["id"] not in seen:
                    seen.add(row["id"])
                    datasets.append(row)
            dataset_meta = [
                {
                    "id": row["id"],
                    "name": row["name"],
                    "version": row["version"],
                    "sha256": row["sha256"],
                }
                for row in datasets
            ]
            core = {
                "code_version": code_version,
                "env_hash": env_hash,
                "datasets": dataset_meta,
                "params": params,
            }
            manifest_sha = sha256_hex(canonical_json(core))
            conn.execute(
                "INSERT INTO runs(id, experiment, name, code_version, env_hash, "
                "dataset_ids_json, params_json, metrics_json, manifest_json, manifest_sha256, "
                "notes, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    experiment,
                    name,
                    code_version,
                    env_hash,
                    _dumps([row["id"] for row in datasets]),
                    _dumps(params),
                    _dumps(metrics),
                    _dumps(manifest),
                    manifest_sha,
                    notes,
                    actor.name,
                    now,
                ),
            )
            self._audit(
                conn,
                actor,
                "run.log",
                "run",
                run_id,
                {
                    "experiment": experiment,
                    "name": name,
                    "manifest_sha256": manifest_sha,
                    "dataset_ids": [row["id"] for row in datasets],
                },
                now,
            )
            row = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        assert row is not None
        return self._run_public(row)

    def _lookup_run(self, conn: sqlite3.Connection, run_id: Any) -> sqlite3.Row:
        if not isinstance(run_id, str) or not run_id.strip():
            raise InvalidInputError("run id must be a non-empty string")
        row = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id.strip(),)).fetchone()
        if row is None:
            raise NotFoundError(f"run {run_id!r} not found")
        return row

    def get_run(self, principal: Principal | None, run_id: str) -> dict[str, Any]:
        require_principal(principal, "viewer")
        with self.db.snapshot() as conn:
            return self._run_public(self._lookup_run(conn, run_id))

    def list_runs(
        self,
        principal: Principal | None,
        experiment: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        require_principal(principal, "viewer")
        limit, offset = self._page(limit, offset)
        params: list[Any] = []
        where = ""
        if experiment is not None:
            experiment = _string(experiment, "experiment", max_len=100)
            where = " WHERE experiment = ?"
            params.append(experiment)
        with self.db.snapshot() as conn:
            total = conn.execute(f"SELECT COUNT(*) AS n FROM runs{where}", params).fetchone()["n"]
            rows = conn.execute(
                f"{_RUN_SELECT}{where} ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        return {
            "items": [self._run_public(row) for row in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def compare_runs(self, principal: Principal | None, run_a: str, run_b: str) -> dict[str, Any]:
        require_principal(principal, "viewer")
        with self.db.snapshot() as conn:
            a = self._run_public(self._lookup_run(conn, run_a))
            b = self._run_public(self._lookup_run(conn, run_b))
            hashes_a = {
                row["id"]: row["sha256"]
                for row in (
                    conn.execute(
                        "SELECT id, sha256 FROM datasets WHERE id = ?", (ds_id,)
                    ).fetchone()
                    for ds_id in a["dataset_ids"]
                )
                if row is not None
            }
            hashes_b = {
                row["id"]: row["sha256"]
                for row in (
                    conn.execute(
                        "SELECT id, sha256 FROM datasets WHERE id = ?", (ds_id,)
                    ).fetchone()
                    for ds_id in b["dataset_ids"]
                )
                if row is not None
            }
        params_diff = {
            "added": sorted(set(b["params"]) - set(a["params"])),
            "removed": sorted(set(a["params"]) - set(b["params"])),
            "changed": {
                key: {"a": a["params"][key], "b": b["params"][key]}
                for key in sorted(set(a["params"]) & set(b["params"]))
                if canonical_json(a["params"][key]) != canonical_json(b["params"][key])
            },
        }
        metrics_diff: dict[str, Any] = {
            "added": sorted(set(b["metrics"]) - set(a["metrics"])),
            "removed": sorted(set(a["metrics"]) - set(b["metrics"])),
            "changed": {},
        }
        for key in sorted(set(a["metrics"]) & set(b["metrics"])):
            av = a["metrics"][key]
            bv = b["metrics"][key]
            if av != bv:
                delta = bv - av
                pct = (delta / abs(av) * 100.0) if av != 0 else None
                metrics_diff["changed"][key] = {
                    "a": av,
                    "b": bv,
                    "delta": delta,
                    "pct": pct,
                }
        datasets_diff = {
            "added": sorted(set(hashes_b) - set(hashes_a)),
            "removed": sorted(set(hashes_a) - set(hashes_b)),
            "changed": {
                ds_id: {"a": hashes_a[ds_id], "b": hashes_b[ds_id]}
                for ds_id in sorted(set(hashes_a) & set(hashes_b))
                if hashes_a[ds_id] != hashes_b[ds_id]
            },
        }
        code_match = a["code_version"] == b["code_version"]
        env_match = a["env_hash"] == b["env_hash"]
        params_match = not (
            params_diff["added"] or params_diff["removed"] or params_diff["changed"]
        )
        datasets_match = not (
            datasets_diff["added"] or datasets_diff["removed"] or datasets_diff["changed"]
        )
        return {
            "run_a": a["id"],
            "run_b": b["id"],
            "params": params_diff,
            "metrics": metrics_diff,
            "datasets": datasets_diff,
            "code_version_match": code_match,
            "env_hash_match": env_match,
            "params_match": params_match,
            "datasets_match": datasets_match,
            "manifest_match": code_match and env_match and params_match and datasets_match,
        }

    def _dataset_hash_map(self, conn: sqlite3.Connection, run_row: sqlite3.Row) -> dict[str, str]:
        result: dict[str, str] = {}
        for ds_id in _load(run_row["dataset_ids_json"], []):
            row = conn.execute("SELECT id, sha256 FROM datasets WHERE id = ?", (ds_id,)).fetchone()
            if row is not None:
                result[row["id"]] = row["sha256"]
        return result

    def _candidate_dataset_hashes(self, candidate: dict[str, Any]) -> dict[str, str]:
        datasets = candidate.get("datasets")
        if isinstance(datasets, dict):
            result: dict[str, str] = {}
            for key, value in datasets.items():
                if not isinstance(key, str) or not key:
                    raise InvalidInputError("candidate dataset keys must be dataset IDs")
                result[key] = normalize_sha256(value)
            return result
        if isinstance(datasets, list):
            result = {}
            for item in datasets:
                if not isinstance(item, dict):
                    raise InvalidInputError("candidate datasets list items must be objects")
                ds_id = item.get("id") or item.get("dataset_id")
                if not isinstance(ds_id, str) or not ds_id:
                    raise InvalidInputError("candidate dataset items require id")
                digest = normalize_sha256(item.get("sha256"))
                if ds_id in result and result[ds_id] != digest:
                    raise InvalidInputError("candidate datasets contain conflicting hashes")
                result[ds_id] = digest
            return result
        raise InvalidInputError("candidate_manifest.datasets must be a mapping or a list")

    def _audit_public(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "run_id": row["run_id"],
            "candidate": _load(row["candidate_json"], {}),
            "passed": bool(row["passed"]),
            "checks": _load(row["checks_json"], []),
            "created_by": row["created_by"],
            "created_at": iso_utc(row["created_at"]),
        }

    def audit_reproducibility(
        self,
        principal: Principal | None,
        run_id: str,
        candidate_manifest: dict[str, Any],
    ) -> dict[str, Any]:
        actor = require_principal(principal, "operator")
        if not isinstance(candidate_manifest, dict):
            raise InvalidInputError("candidate_manifest must be a JSON object")
        candidate_manifest = _json_object(candidate_manifest, "candidate_manifest")
        now = self._now()
        audit_id = "rep_" + secrets.token_hex(8)
        with self.db.transaction() as conn:
            run = self._lookup_run(conn, run_id)
            expected_hashes = self._dataset_hash_map(conn, run)
            actual_hashes = self._candidate_dataset_hashes(candidate_manifest)
            expected_params = _load(run["params_json"], {})
            actual_params = candidate_manifest.get("params")
            actual_code = candidate_manifest.get("code_version")
            actual_env = candidate_manifest.get("env_hash")
            checks = [
                {
                    "name": "datasets",
                    "passed": actual_hashes == expected_hashes,
                    "expected": expected_hashes,
                    "actual": actual_hashes,
                },
                {
                    "name": "code_version",
                    "passed": actual_code == run["code_version"],
                    "expected": run["code_version"],
                    "actual": actual_code,
                },
                {
                    "name": "env_hash",
                    "passed": actual_env == run["env_hash"],
                    "expected": run["env_hash"],
                    "actual": actual_env,
                },
                {
                    "name": "params",
                    "passed": isinstance(actual_params, dict)
                    and canonical_json(actual_params) == canonical_json(expected_params),
                    "expected": expected_params,
                    "actual": actual_params,
                },
            ]
            passed = all(check["passed"] for check in checks)
            conn.execute(
                "INSERT INTO repro_audits(id, run_id, candidate_json, passed, checks_json, "
                "created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    audit_id,
                    run["id"],
                    _dumps(candidate_manifest),
                    int(passed),
                    _dumps(checks),
                    actor.name,
                    now,
                ),
            )
            self._audit(
                conn,
                actor,
                "run.audit_reproducibility",
                "run",
                run["id"],
                {"audit_id": audit_id, "passed": passed},
                now,
            )
            row = conn.execute("SELECT * FROM repro_audits WHERE id = ?", (audit_id,)).fetchone()
        assert row is not None
        return self._audit_public(row)

    def get_latest_reproducibility_audit(
        self, principal: Principal | None, run_id: str
    ) -> dict[str, Any]:
        require_principal(principal, "viewer")
        with self.db.snapshot() as conn:
            run = self._lookup_run(conn, run_id)
            row = conn.execute(
                "SELECT * FROM repro_audits WHERE run_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (run["id"],),
            ).fetchone()
        if row is None:
            raise NotFoundError(f"no reproducibility audit for run {run_id!r}")
        return self._audit_public(row)

    # ------------------------------------------------------------------ models
    def _mv_public(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "model": row["model_name"],
            "version": row["version"],
            "task": row["model_task"],
            "run_id": row["run_id"],
            "artifact_uri": row["artifact_uri"],
            "artifact_sha256": row["artifact_sha256"],
            "framework": row["framework"],
            "notes": row["notes"],
            "stage": row["stage"],
            "created_by": row["created_by"],
            "created_at": iso_utc(row["created_at"]),
        }

    def _lookup_model(self, conn: sqlite3.Connection, name: Any) -> sqlite3.Row:
        if not isinstance(name, str) or not name.strip():
            raise InvalidInputError("model name must be a non-empty string")
        row = conn.execute("SELECT * FROM models WHERE name = ?", (name.strip(),)).fetchone()
        if row is None:
            raise NotFoundError(f"model {name!r} not found")
        return row

    def _lookup_mv(
        self, conn: sqlite3.Connection, model: str, version: int | None = None
    ) -> sqlite3.Row:
        model_row = self._lookup_model(conn, model)
        if version is None:
            row = conn.execute(
                f"{_MV_SELECT} WHERE mv.model_id = ? ORDER BY mv.version DESC LIMIT 1",
                (model_row["id"],),
            ).fetchone()
        else:
            if isinstance(version, bool) or not isinstance(version, int) or version < 1:
                raise InvalidInputError("version must be a positive integer")
            row = conn.execute(
                f"{_MV_SELECT} WHERE mv.model_id = ? AND mv.version = ?",
                (model_row["id"], version),
            ).fetchone()
        if row is None:
            raise NotFoundError(f"model {model!r} version {version!r} not found")
        return row

    def register_model(
        self,
        principal: Principal | None,
        name: str,
        task: str,
        *,
        description: str = "",
        run_id: str | None = None,
        artifact_uri: str = "",
        artifact_sha256: str = "",
        framework: str = "",
        notes: str = "",
    ) -> dict[str, Any]:
        actor = require_principal(principal, "operator")
        if not isinstance(name, str) or not _NAME_RE.fullmatch(name.strip()):
            raise InvalidInputError(
                "model name must be 1-64 letters, digits, dots, underscores or hyphens"
            )
        name = name.strip()
        task = _string(task, "task", max_len=120, required=True)
        description = _string(description, "description", max_len=2000)
        artifact_uri = _string(artifact_uri, "artifact_uri", max_len=2048)
        artifact_sha = (
            normalize_sha256(artifact_sha256)
            if isinstance(artifact_sha256, str) and artifact_sha256.strip()
            else ""
        )
        if artifact_sha256 and not artifact_sha:
            raise InvalidInputError("artifact_sha256 must be a 64-character hex string")
        framework = _string(framework, "framework", max_len=80)
        notes = _string(notes, "notes", max_len=2000)
        now = self._now()
        new_model_id = "mdl_" + secrets.token_hex(8)
        mv_id = "mv_" + secrets.token_hex(8)
        with self.db.transaction() as conn:
            if run_id is not None:
                self._lookup_run(conn, run_id)
            model_row = conn.execute("SELECT * FROM models WHERE name = ?", (name,)).fetchone()
            if model_row is None:
                conn.execute(
                    "INSERT INTO models(id, name, task, description, created_at, created_by) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (new_model_id, name, task, description, now, actor.name),
                )
                model_id = new_model_id
            else:
                model_id = model_row["id"]
            next_version = conn.execute(
                "SELECT COALESCE(MAX(version), 0) + 1 AS v FROM model_versions WHERE model_id = ?",
                (model_id,),
            ).fetchone()["v"]
            conn.execute(
                "INSERT INTO model_versions(id, model_id, version, run_id, artifact_uri, "
                "artifact_sha256, framework, notes, stage, created_by, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'candidate', ?, ?)",
                (
                    mv_id,
                    model_id,
                    next_version,
                    run_id,
                    artifact_uri,
                    artifact_sha,
                    framework,
                    notes,
                    actor.name,
                    now,
                ),
            )
            self._audit(
                conn,
                actor,
                "model.register_version",
                "model_version",
                mv_id,
                {"model": name, "version": next_version, "run_id": run_id},
                now,
            )
            row = conn.execute(f"{_MV_SELECT} WHERE mv.id = ?", (mv_id,)).fetchone()
        assert row is not None
        return self._mv_public(row)

    def list_models(self, principal: Principal | None) -> dict[str, Any]:
        require_principal(principal, "viewer")
        with self.db.snapshot() as conn:
            models = conn.execute("SELECT * FROM models ORDER BY name ASC").fetchall()
            items = []
            for model in models:
                versions = conn.execute(
                    f"{_MV_SELECT} WHERE mv.model_id = ? ORDER BY mv.version DESC",
                    (model["id"],),
                ).fetchall()
                latest = self._mv_public(versions[0]) if versions else None
                items.append(
                    {
                        "name": model["name"],
                        "task": model["task"],
                        "description": model["description"],
                        "created_at": iso_utc(model["created_at"]),
                        "created_by": model["created_by"],
                        "version_count": len(versions),
                        "latest_version": latest,
                    }
                )
        return {"items": items, "total": len(items)}

    def get_model(
        self, principal: Principal | None, name: str, version: int | None = None
    ) -> dict[str, Any]:
        require_principal(principal, "viewer")
        with self.db.snapshot() as conn:
            model = self._lookup_model(conn, name)
            versions = conn.execute(
                f"{_MV_SELECT} WHERE mv.model_id = ? ORDER BY mv.version ASC", (model["id"],)
            ).fetchall()
            if not versions:
                raise NotFoundError(f"model {name!r} has no versions")
            selected = versions[-1]
            if version is not None:
                if isinstance(version, bool) or not isinstance(version, int):
                    raise InvalidInputError("version must be a positive integer")
                match = [row for row in versions if row["version"] == version]
                if not match:
                    raise NotFoundError(f"model {name!r} version {version} not found")
                selected = match[0]
            return {
                "name": model["name"],
                "task": model["task"],
                "description": model["description"],
                "created_at": iso_utc(model["created_at"]),
                "created_by": model["created_by"],
                "current_version": self._mv_public(selected),
                "versions": [self._mv_public(row) for row in versions],
            }

    # ------------------------------------------------------------- evaluations
    def _eval_public(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "model": row["model_name"],
            "version": row["model_version"],
            "model_version_id": row["model_version_id"],
            "dataset_id": row["dataset_id"],
            "metrics": _load(row["metrics_json"], {}),
            "evaluator": row["evaluator"],
            "report_uri": row["report_uri"],
            "report_sha256": row["report_sha256"],
            "report_text": row["report_text"],
            "notes": row["notes"],
            "created_by": row["created_by"],
            "created_at": iso_utc(row["created_at"]),
        }

    def record_evaluation(
        self,
        principal: Principal | None,
        model: str,
        version: int | None = None,
        *,
        dataset_ref: str | None = None,
        metrics: dict[str, int | float],
        evaluator: str = "",
        report_text: str = "",
        report_uri: str = "",
        report_sha256: str = "",
        notes: str = "",
    ) -> dict[str, Any]:
        actor = require_principal(principal, "operator")
        metrics = _metrics(metrics)
        evaluator = _string(evaluator, "evaluator", max_len=100)
        report_text = _string(report_text, "report_text", max_len=1_000_000, strip=False)
        report_uri = _string(report_uri, "report_uri", max_len=2048)
        notes = _string(notes, "notes", max_len=2000)
        computed_sha = ""
        if report_text:
            computed_sha = sha256_hex(report_text.encode("utf-8"))
        if report_sha256:
            provided = normalize_sha256(report_sha256)
            if computed_sha and provided != computed_sha:
                raise InvalidInputError("report_sha256 does not match report_text")
            report_sha = provided
        else:
            report_sha = computed_sha
        now = self._now()
        eval_id = "ev_" + secrets.token_hex(8)
        with self.db.transaction() as conn:
            mv = self._lookup_mv(conn, model, version)
            dataset_id = None
            if dataset_ref is not None:
                dataset_id = self._lookup_dataset(conn, dataset_ref)["id"]
            conn.execute(
                "INSERT INTO evaluations(id, model_version_id, dataset_id, metrics_json, "
                "evaluator, report_uri, report_sha256, report_text, notes, created_by, "
                "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    eval_id,
                    mv["id"],
                    dataset_id,
                    _dumps(metrics),
                    evaluator,
                    report_uri,
                    report_sha,
                    report_text,
                    notes,
                    actor.name,
                    now,
                ),
            )
            self._audit(
                conn,
                actor,
                "evaluation.record",
                "evaluation",
                eval_id,
                {"model": mv["model_name"], "version": mv["version"], "metrics": metrics},
                now,
            )
            row = conn.execute(f"{_EVAL_SELECT} WHERE e.id = ?", (eval_id,)).fetchone()
        assert row is not None
        return self._eval_public(row)

    def list_evaluations(
        self,
        principal: Principal | None,
        model: str | None = None,
        version: int | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        require_principal(principal, "viewer")
        limit, offset = self._page(limit, offset)
        where_parts: list[str] = []
        params: list[Any] = []
        if model is not None:
            where_parts.append("m.name = ?")
            params.append(_name(model, "model name"))
            if version is not None:
                if isinstance(version, bool) or not isinstance(version, int):
                    raise InvalidInputError("version must be a positive integer")
                where_parts.append("mv.version = ?")
                params.append(version)
        elif version is not None:
            raise InvalidInputError("version requires model")
        where = (" WHERE " + " AND ".join(where_parts)) if where_parts else ""
        with self.db.snapshot() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) AS n FROM evaluations e JOIN model_versions mv ON "
                f"mv.id = e.model_version_id JOIN models m ON m.id = mv.model_id{where}",
                params,
            ).fetchone()["n"]
            rows = conn.execute(
                f"{_EVAL_SELECT}{where} ORDER BY e.created_at DESC, e.rowid DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        return {
            "items": [self._eval_public(row) for row in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    # ----------------------------------------------------------------- policies
    def _policy_public(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "name": row["name"],
            "description": row["description"],
            "rules": _load(row["rules_json"], {}),
            "updated_by": row["updated_by"],
            "updated_at": iso_utc(row["updated_at"]),
        }

    def _validate_policy_rules(self, rules: Any) -> dict[str, Any]:
        if not isinstance(rules, dict):
            raise InvalidInputError("policy rules must be a JSON object")
        unknown = set(rules) - _POLICY_KEYS
        if unknown:
            raise InvalidInputError(f"unknown policy rule keys: {', '.join(sorted(unknown))}")
        normalized: dict[str, Any] = {}
        if "required_metrics" in rules:
            required = rules["required_metrics"]
            if not isinstance(required, list) or len(required) > 100:
                raise InvalidInputError("required_metrics must be a list of metric names")
            if any(not isinstance(item, str) or not item.strip() for item in required):
                raise InvalidInputError("required_metrics must contain non-empty strings")
            if len(set(required)) > 100:
                raise InvalidInputError("required_metrics may contain at most 100 entries")
            normalized["required_metrics"] = list(dict.fromkeys(item.strip() for item in required))
        for key in ("min_metrics", "max_metrics"):
            if key in rules:
                values = rules[key]
                if not isinstance(values, dict) or len(values) > 100:
                    raise InvalidInputError(
                        f"{key} must be an object of at most 100 metric thresholds"
                    )
                cleaned: dict[str, float] = {}
                for metric, threshold in values.items():
                    if not isinstance(metric, str) or not metric.strip() or len(metric) > 100:
                        raise InvalidInputError(f"{key} metric names must be non-empty strings")
                    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
                        raise InvalidInputError(f"{key} thresholds must be finite numbers")
                    try:
                        numeric = float(threshold)
                    except (OverflowError, ValueError) as exc:
                        raise InvalidInputError(f"{key} thresholds must be finite numbers") from exc
                    if not math.isfinite(numeric):
                        raise InvalidInputError(f"{key} thresholds must be finite numbers")
                    cleaned[metric] = threshold
                normalized[key] = cleaned
        for key in ("require_evaluation", "require_reproducibility", "require_artifact_sha256"):
            if key in rules:
                if not isinstance(rules[key], bool):
                    raise InvalidInputError(f"{key} must be a boolean")
                normalized[key] = rules[key]
        if len(canonical_json(normalized)) > _MAX_JSON_BYTES:
            raise InvalidInputError(f"policy rules exceed {_MAX_JSON_BYTES} bytes")
        return normalized

    def upsert_policy(
        self,
        principal: Principal | None,
        name: str,
        rules: dict[str, Any],
        description: str = "",
    ) -> dict[str, Any]:
        actor = require_principal(principal, "approver")
        name = _name(name, "policy name")
        rules = self._validate_policy_rules(rules)
        description = _string(description, "description", max_len=1000)
        now = self._now()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO policies(name, rules_json, description, updated_by, updated_at) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET rules_json = excluded.rules_json, "
                "description = excluded.description, updated_by = excluded.updated_by, "
                "updated_at = excluded.updated_at",
                (name, _dumps(rules), description, actor.name, now),
            )
            self._audit(conn, actor, "policy.upsert", "policy", name, {"rules": rules}, now)
            row = conn.execute("SELECT * FROM policies WHERE name = ?", (name,)).fetchone()
        assert row is not None
        return self._policy_public(row)

    def get_policy(self, principal: Principal | None, name: str) -> dict[str, Any]:
        require_principal(principal, "viewer")
        with self.db.snapshot() as conn:
            row = conn.execute("SELECT * FROM policies WHERE name = ?", (name,)).fetchone()
            if row is None:
                raise NotFoundError(f"policy {name!r} not found")
            return self._policy_public(row)

    def list_policies(self, principal: Principal | None) -> dict[str, Any]:
        require_principal(principal, "viewer")
        with self.db.snapshot() as conn:
            rows = conn.execute("SELECT * FROM policies ORDER BY name ASC").fetchall()
        return {"items": [self._policy_public(row) for row in rows], "total": len(rows)}

    def _get_policy_row(self, conn: sqlite3.Connection, name: Any) -> sqlite3.Row:
        if not isinstance(name, str) or not name.strip():
            raise InvalidInputError("policy name is required")
        row = conn.execute("SELECT * FROM policies WHERE name = ?", (name.strip(),)).fetchone()
        if row is None:
            raise NotFoundError(f"policy {name!r} not found")
        return row

    def _latest_eval(self, conn: sqlite3.Connection, mv_id: str) -> sqlite3.Row | None:
        return conn.execute(
            f"{_EVAL_SELECT} WHERE e.model_version_id = ? ORDER BY e.created_at DESC, e.rowid DESC LIMIT 1",
            (mv_id,),
        ).fetchone()

    def _latest_repro(self, conn: sqlite3.Connection, run_id: str | None) -> sqlite3.Row | None:
        if not run_id:
            return None
        return conn.execute(
            "SELECT * FROM repro_audits WHERE run_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1",
            (run_id,),
        ).fetchone()

    def _gate(
        self, conn: sqlite3.Connection, mv: sqlite3.Row, policy_row: sqlite3.Row
    ) -> dict[str, Any]:
        rules = self._validate_policy_rules(_load(policy_row["rules_json"], {}))
        latest_eval = self._latest_eval(conn, mv["id"])
        metrics = _load(latest_eval["metrics_json"], {}) if latest_eval is not None else {}
        checks: list[dict[str, Any]] = []

        def add(name: str, passed: bool, expected: Any = None, actual: Any = None) -> None:
            check: dict[str, Any] = {"name": name, "passed": bool(passed)}
            if expected is not None:
                check["expected"] = expected
            if actual is not None:
                check["actual"] = actual
            checks.append(check)

        need_eval = bool(
            rules.get("require_evaluation")
            or rules.get("required_metrics")
            or rules.get("min_metrics")
            or rules.get("max_metrics")
        )
        if need_eval:
            add(
                "evaluation_present",
                latest_eval is not None,
                True,
                latest_eval["id"] if latest_eval is not None else None,
            )
        for metric in rules.get("required_metrics", []):
            add(f"required_metric:{metric}", metric in metrics, True, metric in metrics)
        for metric, threshold in rules.get("min_metrics", {}).items():
            value = metrics.get(metric)
            add(
                f"min_metric:{metric}",
                value is not None and value >= threshold,
                threshold,
                value,
            )
        for metric, threshold in rules.get("max_metrics", {}).items():
            value = metrics.get(metric)
            add(
                f"max_metric:{metric}",
                value is not None and value <= threshold,
                threshold,
                value,
            )
        latest_audit = None
        if rules.get("require_reproducibility"):
            latest_audit = self._latest_repro(conn, mv["run_id"])
            add(
                "reproducibility_audit",
                latest_audit is not None and bool(latest_audit["passed"]),
                True,
                (
                    {"id": latest_audit["id"], "passed": bool(latest_audit["passed"])}
                    if latest_audit is not None
                    else None
                ),
            )
        if rules.get("require_artifact_sha256"):
            add("artifact_sha256", bool(mv["artifact_sha256"]), True, bool(mv["artifact_sha256"]))
        return {
            "model": mv["model_name"],
            "version": mv["version"],
            "model_version_id": mv["id"],
            "policy": policy_row["name"],
            "rules": rules,
            "passed": all(check["passed"] for check in checks),
            "checks": checks,
            "latest_evaluation": (
                self._eval_public(latest_eval) if latest_eval is not None else None
            ),
            "reproducibility_audit": (
                self._audit_public(latest_audit) if latest_audit is not None else None
            ),
        }

    def promotion_check(
        self,
        principal: Principal | None,
        model: str,
        version: int | None = None,
        policy_name: str = "default",
    ) -> dict[str, Any]:
        require_principal(principal, "viewer")
        with self.db.snapshot() as conn:
            policy_row = self._get_policy_row(conn, policy_name)
            mv = self._lookup_mv(conn, model, version)
            return self._gate(conn, mv, policy_row)

    def _promo_public(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "model": row["model_name"],
            "version": row["model_version"],
            "model_version_id": row["model_version_id"],
            "from_stage": row["from_stage"],
            "to_stage": row["to_stage"],
            "policy": row["policy_name"],
            "decision": row["decision"],
            "checks": _load(row["checks_json"], []),
            "approval_note": row["approval_note"],
            "approved_by": row["approved_by"],
            "created_at": iso_utc(row["created_at"]),
        }

    def promote_model(
        self,
        principal: Principal | None,
        model: str,
        version: int,
        policy_name: str = "default",
        approval_note: str = "",
    ) -> dict[str, Any]:
        actor = require_principal(principal, "approver")
        if version is None:
            raise InvalidInputError(
                "version is required for promotion; pass an explicit reviewed model version"
            )
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise InvalidInputError("version must be a positive integer")
        approval_note = _string(approval_note, "approval_note", max_len=1000)
        now = self._now()
        with self.db.transaction() as conn:
            policy_row = self._get_policy_row(conn, policy_name)
            mv = self._lookup_mv(conn, model, version)
            gate = self._gate(conn, mv, policy_row)
            event_id = "promo_" + secrets.token_hex(8)
            if not gate["passed"]:
                conn.execute(
                    "INSERT INTO promotion_events(id, model_version_id, from_stage, to_stage, "
                    "policy_name, decision, checks_json, approval_note, approved_by, created_at) "
                    "VALUES (?, ?, ?, 'production', ?, 'rejected', ?, ?, ?, ?)",
                    (
                        event_id,
                        mv["id"],
                        mv["stage"],
                        policy_row["name"],
                        _dumps(gate["checks"]),
                        approval_note,
                        actor.name,
                        now,
                    ),
                )
                self._audit(
                    conn,
                    actor,
                    "promotion.rejected",
                    "model_version",
                    mv["id"],
                    {"model": mv["model_name"], "version": mv["version"], "checks": gate["checks"]},
                    now,
                )
                row = conn.execute(f"{_PROMO_SELECT} WHERE p.id = ?", (event_id,)).fetchone()
                result = self._promo_public(row)
                failed = True
            else:
                failed = False
                previous = conn.execute(
                    "SELECT mv2.*, m.name AS model_name, m.task AS model_task "
                    "FROM model_versions mv2 JOIN models m ON m.id = mv2.model_id "
                    "WHERE mv2.model_id = ? AND mv2.stage = 'production' AND mv2.id != ?",
                    (mv["model_id"], mv["id"]),
                ).fetchall()
                for old in previous:
                    conn.execute(
                        "UPDATE model_versions SET stage = 'archived' WHERE id = ?", (old["id"],)
                    )
                    archive_id = "promo_" + secrets.token_hex(8)
                    conn.execute(
                        "INSERT INTO promotion_events(id, model_version_id, from_stage, to_stage, "
                        "policy_name, decision, checks_json, approval_note, approved_by, created_at) "
                        "VALUES (?, ?, 'production', 'archived', 'auto-archive', 'approved', '[]', ?, ?, ?)",
                        (
                            archive_id,
                            old["id"],
                            f"Superseded by version {mv['version']}",
                            actor.name,
                            now,
                        ),
                    )
                    self._audit(
                        conn,
                        actor,
                        "model.archive",
                        "model_version",
                        old["id"],
                        {"model": mv["model_name"], "version": old["version"]},
                        now,
                    )
                conn.execute(
                    "UPDATE model_versions SET stage = 'production' WHERE id = ?", (mv["id"],)
                )
                conn.execute(
                    "INSERT INTO promotion_events(id, model_version_id, from_stage, to_stage, "
                    "policy_name, decision, checks_json, approval_note, approved_by, created_at) "
                    "VALUES (?, ?, ?, 'production', ?, 'approved', ?, ?, ?, ?)",
                    (
                        event_id,
                        mv["id"],
                        mv["stage"],
                        policy_row["name"],
                        _dumps(gate["checks"]),
                        approval_note,
                        actor.name,
                        now,
                    ),
                )
                self._audit(
                    conn,
                    actor,
                    "promotion.approved",
                    "model_version",
                    mv["id"],
                    {
                        "model": mv["model_name"],
                        "version": mv["version"],
                        "policy": policy_row["name"],
                    },
                    now,
                )
                row = conn.execute(f"{_PROMO_SELECT} WHERE p.id = ?", (event_id,)).fetchone()
                result = self._promo_public(row)
                result["gate"] = gate
        if failed:
            raise GateFailedError(
                "Promotion gate failed: "
                + "; ".join(check["name"] for check in gate["checks"] if not check["passed"]),
                details=gate,
            )
        return result

    def list_promotions(
        self,
        principal: Principal | None,
        model: str | None = None,
        version: int | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        require_principal(principal, "viewer")
        limit, offset = self._page(limit, offset)
        where_parts: list[str] = []
        params: list[Any] = []
        if model is not None:
            where_parts.append("m.name = ?")
            params.append(_name(model, "model name"))
            if version is not None:
                where_parts.append("mv.version = ?")
                params.append(version)
        elif version is not None:
            raise InvalidInputError("version requires model")
        where = (" WHERE " + " AND ".join(where_parts)) if where_parts else ""
        with self.db.snapshot() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) AS n FROM promotion_events p JOIN model_versions mv ON "
                f"mv.id = p.model_version_id JOIN models m ON m.id = mv.model_id{where}",
                params,
            ).fetchone()["n"]
            rows = conn.execute(
                f"{_PROMO_SELECT}{where} ORDER BY p.created_at DESC, p.rowid DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        return {
            "items": [self._promo_public(row) for row in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    # ------------------------------------------------------- lineage and cards
    def get_lineage(
        self, principal: Principal | None, model: str, version: int | None = None
    ) -> dict[str, Any]:
        require_principal(principal, "viewer")
        with self.db.snapshot() as conn:
            model_row = self._lookup_model(conn, model)
            mv = self._lookup_mv(conn, model, version)
            run_row = None
            run_dataset_rows: list[sqlite3.Row] = []
            if mv["run_id"]:
                run_row = conn.execute(
                    "SELECT * FROM runs WHERE id = ?", (mv["run_id"],)
                ).fetchone()
                if run_row is not None:
                    for ds_id in _load(run_row["dataset_ids_json"], []):
                        row = conn.execute(
                            "SELECT * FROM datasets WHERE id = ?", (ds_id,)
                        ).fetchone()
                        if row is not None:
                            run_dataset_rows.append(row)
            evals = conn.execute(
                f"{_EVAL_SELECT} WHERE e.model_version_id = ? ORDER BY e.created_at ASC",
                (mv["id"],),
            ).fetchall()
            promos = conn.execute(
                f"{_PROMO_SELECT} WHERE p.model_version_id = ? ORDER BY p.created_at ASC",
                (mv["id"],),
            ).fetchall()
            eval_dataset_rows: list[sqlite3.Row] = []
            seen_eval_datasets: set[str] = set()
            for ev in evals:
                ds_id = ev["dataset_id"]
                if ds_id and ds_id not in seen_eval_datasets:
                    row = conn.execute("SELECT * FROM datasets WHERE id = ?", (ds_id,)).fetchone()
                    if row is not None:
                        eval_dataset_rows.append(row)
                        seen_eval_datasets.add(ds_id)
        datasets_by_id: dict[str, sqlite3.Row] = {}
        for ds in [*run_dataset_rows, *eval_dataset_rows]:
            datasets_by_id.setdefault(ds["id"], ds)
        nodes: list[dict[str, Any]] = [
            {
                "id": f"model:{model_row['name']}",
                "type": "model",
                "label": model_row["name"],
                "meta": {"task": model_row["task"]},
            },
            {
                "id": f"model_version:{mv['id']}",
                "type": "model_version",
                "label": f"{mv['model_name']} v{mv['version']}",
                "meta": {"stage": mv["stage"], "run_id": mv["run_id"]},
            },
        ]
        edges: list[dict[str, Any]] = [
            {
                "from": f"model:{model_row['name']}",
                "to": f"model_version:{mv['id']}",
                "type": "has_version",
            }
        ]
        for ds in datasets_by_id.values():
            nodes.append(
                {
                    "id": f"dataset:{ds['id']}",
                    "type": "dataset",
                    "label": f"{ds['name']}@{ds['version']}",
                    "meta": {"sha256": ds["sha256"], "row_count": ds["row_count"]},
                }
            )
        if run_row is not None:
            nodes.append(
                {
                    "id": f"run:{run_row['id']}",
                    "type": "run",
                    "label": f"{run_row['experiment']} / {run_row['name']}",
                    "meta": {
                        "metrics": _load(run_row["metrics_json"], {}),
                        "code_version": run_row["code_version"],
                    },
                }
            )
            edges.append(
                {
                    "from": f"run:{run_row['id']}",
                    "to": f"model_version:{mv['id']}",
                    "type": "trained_on",
                }
            )
            for ds in run_dataset_rows:
                edges.append(
                    {
                        "from": f"dataset:{ds['id']}",
                        "to": f"run:{run_row['id']}",
                        "type": "used_dataset",
                    }
                )
        for ev in evals:
            nodes.append(
                {
                    "id": f"evaluation:{ev['id']}",
                    "type": "evaluation",
                    "label": f"{ev['evaluator'] or 'evaluation'} ({ev['model_version']})",
                    "meta": {"metrics": _load(ev["metrics_json"], {})},
                }
            )
            edges.append(
                {
                    "from": f"model_version:{mv['id']}",
                    "to": f"evaluation:{ev['id']}",
                    "type": "evaluated_by",
                }
            )
            if ev["dataset_id"] and ev["dataset_id"] in datasets_by_id:
                edges.append(
                    {
                        "from": f"dataset:{ev['dataset_id']}",
                        "to": f"evaluation:{ev['id']}",
                        "type": "evaluated_on",
                    }
                )
        for promo in promos:
            nodes.append(
                {
                    "id": f"promotion:{promo['id']}",
                    "type": "promotion",
                    "label": f"{promo['from_stage']} -> {promo['to_stage']} ({promo['decision']})",
                    "meta": {"policy": promo["policy_name"], "approved_by": promo["approved_by"]},
                }
            )
            edges.append(
                {
                    "from": f"model_version:{mv['id']}",
                    "to": f"promotion:{promo['id']}",
                    "type": "promoted_by",
                }
            )
        return {
            "model": model_row["name"],
            "version": mv["version"],
            "nodes": nodes,
            "edges": edges,
        }

    def generate_model_card(
        self, principal: Principal | None, model: str, version: int | None = None
    ) -> str:
        require_principal(principal, "viewer")
        with self.db.snapshot() as conn:
            model_row = self._lookup_model(conn, model)
            mv = self._lookup_mv(conn, model, version)
            run_row = None
            dataset_rows: list[sqlite3.Row] = []
            if mv["run_id"]:
                run_row = conn.execute(
                    "SELECT * FROM runs WHERE id = ?", (mv["run_id"],)
                ).fetchone()
                if run_row is not None:
                    for ds_id in _load(run_row["dataset_ids_json"], []):
                        row = conn.execute(
                            "SELECT * FROM datasets WHERE id = ?", (ds_id,)
                        ).fetchone()
                        if row is not None:
                            dataset_rows.append(row)
            evals = conn.execute(
                f"{_EVAL_SELECT} WHERE e.model_version_id = ? "
                "ORDER BY e.created_at ASC, e.rowid ASC",
                (mv["id"],),
            ).fetchall()
            promos = conn.execute(
                f"{_PROMO_SELECT} WHERE p.model_version_id = ? "
                "ORDER BY p.created_at ASC, p.rowid ASC",
                (mv["id"],),
            ).fetchall()
            run_data = None
            if run_row is not None:
                run_data = {
                    "id": run_row["id"],
                    "experiment": run_row["experiment"],
                    "name": run_row["name"],
                    "code_version": run_row["code_version"],
                    "env_hash": run_row["env_hash"],
                    "manifest_sha256": run_row["manifest_sha256"],
                    "params": _load(run_row["params_json"], {}),
                    "metrics": _load(run_row["metrics_json"], {}),
                }
            eval_rows = [(ev, _load(ev["metrics_json"], {})) for ev in evals]
            promo_rows = [self._promo_public(p) for p in promos]
            dataset_data = [
                {
                    "id": ds["id"],
                    "name": ds["name"],
                    "version": ds["version"],
                    "sha256": ds["sha256"],
                    "row_count": ds["row_count"],
                }
                for ds in dataset_rows
            ]
        lines = [
            f"# Model Card — {mv['model_name']} v{mv['version']}",
            "",
            f"- **Stage:** {mv['stage']}",
            f"- **Task:** {_md(model_row['task'])}",
            f"- **Description:** {_md(model_row['description']) if model_row['description'] else '—'}",
            f"- **Framework:** {_md(mv['framework']) if mv['framework'] else '—'}",
            f"- **Created:** {iso_utc(mv['created_at'])} by {_md(mv['created_by'])}",
            f"- **Artifact:** {_md(mv['artifact_uri']) if mv['artifact_uri'] else '—'}",
            f"- **Artifact SHA-256:** {mv['artifact_sha256'] or '—'}",
            "",
            "## Training data",
            "",
        ]
        if dataset_data:
            lines.append("| Dataset | Version | SHA-256 | Rows |")
            lines.append("|---|---|---|---|")
            for ds in dataset_data:
                lines.append(
                    f"| {_md(ds['name'])} | {_md(ds['version'])} | `{ds['sha256']}` | "
                    f"{ds['row_count']} |"
                )
        else:
            lines.append("_No source run recorded._")
        lines += ["", "## Experiment", ""]
        if run_data is not None:
            lines += [
                f"- **Run:** {run_data['id']} "
                f"({_md(run_data['experiment'])} / {_md(run_data['name'])})",
                f"- **Code version:** {_md(run_data['code_version']) or '—'}",
                f"- **Environment hash:** {_md(run_data['env_hash']) or '—'}",
                f"- **Manifest SHA-256:** `{run_data['manifest_sha256']}`",
                "",
                "### Parameters",
                "",
            ]
            lines += [
                "    " + line
                for line in json.dumps(run_data["params"], indent=2, sort_keys=True).splitlines()
            ]
            lines += ["", "### Run metrics", ""]
            lines += [
                "    " + line
                for line in json.dumps(run_data["metrics"], indent=2, sort_keys=True).splitlines()
            ]
        else:
            lines.append("_No source run recorded._")
        lines += ["", "## Evaluations", ""]
        if eval_rows:
            lines.append("| Evaluation | Evaluator | Dataset | Metrics | Report SHA-256 |")
            lines.append("|---|---|---|---|---|")
            for ev, metrics in eval_rows:
                metric_text = ", ".join(
                    f"{_md(key)}={_md(value)}" for key, value in sorted(metrics.items())
                )
                lines.append(
                    f"| {ev['id']} | {_md(ev['evaluator']) or '—'} | "
                    f"{_md(ev['dataset_id']) or '—'} | {_md(metric_text)} | "
                    f"{ev['report_sha256'] or '—'} |"
                )
        else:
            lines.append("_No evaluations recorded._")
        lines += ["", "## Promotion history", ""]
        if promo_rows:
            lines.append("| When | From | To | Policy | Decision | Approved by | Note |")
            lines.append("|---|---|---|---|---|---|---|")
            for promo in reversed(promo_rows):
                lines.append(
                    f"| {promo['created_at']} | {_md(promo['from_stage'])} | "
                    f"{_md(promo['to_stage'])} | {_md(promo['policy'])} | "
                    f"{_md(promo['decision'])} | {_md(promo['approved_by'])} | "
                    f"{_md(promo['approval_note'])} |"
                )
        else:
            lines.append("_No promotion events recorded._")
        lines += [
            "",
            "## Limitations",
            "",
            "This card is generated from ledger metadata only. It does not assert statistical "
            "validity, fairness or production safety. Review the source datasets, evaluation "
            "protocols and approval history before deployment.",
            "",
            f"_Generated by ModelGate MCP at {iso_utc(self._now())}._",
            "",
        ]
        return "\n".join(lines)

    def search(
        self,
        principal: Principal | None,
        query: str,
        kind: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        require_principal(principal, "viewer")
        query = _string(query, "query", max_len=100, required=True)
        if kind not in (None, "dataset", "run", "model"):
            raise InvalidInputError("kind must be dataset, run, model or omitted")
        limit, _ = self._page(limit, 0)
        like = f"%{_like_escape(query)}%"
        items: list[dict[str, Any]] = []
        with self.db.snapshot() as conn:
            if kind in (None, "dataset"):
                rows = conn.execute(
                    "SELECT * FROM datasets WHERE name LIKE ? ESCAPE '\\' OR description LIKE ? "
                    "ESCAPE '\\' OR tags_json LIKE ? ESCAPE '\\' ORDER BY created_at DESC LIMIT ?",
                    (like, like, like, limit),
                ).fetchall()
                items += [
                    {
                        "type": "dataset",
                        "id": row["id"],
                        "title": f"{row['name']}@{row['version']}",
                        "subtitle": row["description"],
                        "created_at": iso_utc(row["created_at"]),
                    }
                    for row in rows
                ]
            if kind in (None, "run"):
                rows = conn.execute(
                    "SELECT * FROM runs WHERE experiment LIKE ? ESCAPE '\\' OR name LIKE ? "
                    "ESCAPE '\\' OR notes LIKE ? ESCAPE '\\' ORDER BY created_at DESC LIMIT ?",
                    (like, like, like, limit),
                ).fetchall()
                items += [
                    {
                        "type": "run",
                        "id": row["id"],
                        "title": f"{row['experiment']} / {row['name']}",
                        "subtitle": row["notes"],
                        "created_at": iso_utc(row["created_at"]),
                    }
                    for row in rows
                ]
            if kind in (None, "model"):
                rows = conn.execute(
                    "SELECT * FROM models WHERE name LIKE ? ESCAPE '\\' OR task LIKE ? "
                    "ESCAPE '\\' OR description LIKE ? ESCAPE '\\' ORDER BY created_at DESC LIMIT ?",
                    (like, like, like, limit),
                ).fetchall()
                items += [
                    {
                        "type": "model",
                        "id": row["id"],
                        "title": row["name"],
                        "subtitle": row["task"],
                        "created_at": iso_utc(row["created_at"]),
                    }
                    for row in rows
                ]
        return {"query": query, "items": items[:limit]}

    def get_audit_log(
        self,
        principal: Principal | None,
        action: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        require_principal(principal, "viewer")
        limit, offset = self._page(limit, offset)
        params: list[Any] = []
        where = ""
        if action is not None:
            action = _string(action, "action", max_len=100)
            where = " WHERE action = ?"
            params.append(action)
        with self.db.snapshot() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) AS n FROM audit_events{where}", params
            ).fetchone()["n"]
            rows = conn.execute(
                f"SELECT * FROM audit_events{where} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        return {
            "items": [
                {
                    "id": row["id"],
                    "actor": row["actor"],
                    "role": row["role"],
                    "action": row["action"],
                    "entity_type": row["entity_type"],
                    "entity_id": row["entity_id"],
                    "details": _load(row["details_json"], {}),
                    "created_at": iso_utc(row["created_at"]),
                }
                for row in rows
            ],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def get_overview(self, principal: Principal | None) -> dict[str, Any]:
        require_principal(principal, "viewer")
        counts: dict[str, int] = {}
        with self.db.snapshot() as conn:
            for table, key in (
                ("datasets", "datasets"),
                ("runs", "runs"),
                ("models", "models"),
                ("model_versions", "model_versions"),
                ("evaluations", "evaluations"),
                ("policies", "policies"),
                ("repro_audits", "repro_audits"),
                ("promotion_events", "promotion_events"),
            ):
                counts[key] = conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
            production = conn.execute(
                f"{_MV_SELECT} WHERE mv.stage = 'production' ORDER BY mv.created_at DESC"
            ).fetchall()
            recent_runs = conn.execute(
                "SELECT * FROM runs ORDER BY created_at DESC, rowid DESC LIMIT 5"
            ).fetchall()
            recent_promotions = conn.execute(
                f"{_PROMO_SELECT} ORDER BY p.created_at DESC, p.rowid DESC LIMIT 5"
            ).fetchall()
            recent_audit = conn.execute(
                "SELECT * FROM audit_events ORDER BY created_at DESC, id DESC LIMIT 10"
            ).fetchall()
        counts["production_models"] = len(production)
        return {
            "counts": counts,
            "production_models": [self._mv_public(row) for row in production],
            "recent_runs": [self._run_public(row) for row in recent_runs],
            "recent_promotions": [self._promo_public(row) for row in recent_promotions],
            "recent_audit": [
                {
                    "id": row["id"],
                    "actor": row["actor"],
                    "role": row["role"],
                    "action": row["action"],
                    "entity_type": row["entity_type"],
                    "entity_id": row["entity_id"],
                    "created_at": iso_utc(row["created_at"]),
                }
                for row in recent_audit
            ],
        }

    def export_ledger(self, principal: Principal | None) -> dict[str, Any]:
        require_principal(principal, "admin")
        tables = [
            "datasets",
            "runs",
            "repro_audits",
            "models",
            "model_versions",
            "evaluations",
            "policies",
            "promotion_events",
            "audit_events",
        ]
        exported: dict[str, Any] = {"schema_version": 1, "exported_at": iso_utc(self._now())}
        with self.db.snapshot() as conn:
            for table in tables:
                rows = conn.execute(f"SELECT * FROM {table} ORDER BY rowid ASC").fetchall()
                exported[table] = [dict(row) for row in rows]
        return exported

    def whoami(self, principal: Principal | None) -> dict[str, Any]:
        actor = require_principal(principal, "viewer")
        return {"name": actor.name, "role": actor.role, "token_id": actor.token_id}
