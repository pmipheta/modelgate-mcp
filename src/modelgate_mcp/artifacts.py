from __future__ import annotations

import csv
import hashlib
import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from modelgate_mcp.errors import InvalidInputError

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_INT_RE = re.compile(r"^[+-]?\d+$")
_CHUNK_SIZE = 1024 * 1024
_SAMPLE_ROWS = 200


def canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise InvalidInputError(f"value is not canonical JSON: {exc}") from exc


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_sha256(value: str) -> str:
    if not isinstance(value, str):
        raise InvalidInputError("sha256 must be a 64-character hex string")
    normalized = value.strip().lower()
    if not _SHA256_RE.fullmatch(normalized):
        raise InvalidInputError("sha256 must be a 64-character hex string")
    return normalized


def resolve_allowed_path(path: str | Path, roots: Sequence[Path]) -> Path:
    candidate = Path(path).expanduser().resolve()
    allowed = [Path(root).expanduser().resolve() for root in roots]
    if not any(candidate == root or root in candidate.parents for root in allowed):
        raise InvalidInputError("artifact path is outside the allowed artifact roots")
    if not candidate.is_file():
        raise InvalidInputError("artifact path must be an existing file")
    return candidate


def _infer_type(values: list[Any]) -> str:
    present = [value for value in values if value is not None and value != ""]
    if not present:
        return "string"
    if all(
        isinstance(value, bool) or str(value).strip().lower() in {"true", "false"}
        for value in present
    ):
        return "boolean"
    if all(isinstance(value, int) and not isinstance(value, bool) for value in present):
        return "integer"
    if all(
        (isinstance(value, int) and not isinstance(value, bool))
        or (isinstance(value, str) and _INT_RE.fullmatch(value.strip()))
        for value in present
    ):
        return "integer"
    try:
        for value in present:
            if isinstance(value, bool):
                raise ValueError
            float(value)
        return "number"
    except (TypeError, ValueError):
        return "string"


def _schema_from_csv(path: Path, delimiter: str) -> tuple[int | None, list[dict[str, Any]] | None]:
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.reader(handle, delimiter=delimiter)
            header = next(reader)
            header = [name.strip() for name in header]
            if not header or any(not name for name in header):
                return None, None
            samples: list[list[str]] = [[] for _ in header]
            row_count = 0
            for row in reader:
                row_count += 1
                if row_count <= _SAMPLE_ROWS:
                    for index in range(len(header)):
                        samples[index].append(row[index] if index < len(row) else "")
            schema = []
            for index, name in enumerate(header):
                values = samples[index]
                nullable = any(value == "" for value in values) or not values
                schema.append({"name": name, "type": _infer_type(values), "nullable": nullable})
            return row_count, schema
    except (OSError, UnicodeDecodeError, csv.Error, StopIteration):
        return None, None


def _schema_from_jsonl(path: Path) -> tuple[int | None, list[dict[str, Any]] | None]:
    keys: list[str] = []
    samples: dict[str, list[Any]] = {}
    row_count = 0
    try:
        with path.open("r", encoding="utf-8-sig") as handle:
            for line in handle:
                if not line.strip():
                    continue
                row = json.loads(line)
                if not isinstance(row, dict):
                    return None, None
                row_count += 1
                if row_count <= _SAMPLE_ROWS:
                    for key in row:
                        if key not in samples:
                            keys.append(key)
                            samples[key] = [None] * (row_count - 1)
                    for key in keys:
                        samples[key].append(row.get(key))
        schema = []
        for key in keys:
            values = [value for value in samples[key] if value is not None]
            if not values:
                dtype = "string"
            elif all(isinstance(value, bool) for value in values):
                dtype = "boolean"
            elif all(isinstance(value, int) and not isinstance(value, bool) for value in values):
                dtype = "integer"
            elif all(
                isinstance(value, (int, float)) and not isinstance(value, bool) for value in values
            ):
                dtype = "number"
            elif all(isinstance(value, dict) for value in values):
                dtype = "object"
            elif all(isinstance(value, list) for value in values):
                dtype = "array"
            else:
                dtype = "string"
            nullable = any(value is None for value in samples[key]) or not samples[key]
            schema.append({"name": key, "type": dtype, "nullable": nullable})
        return row_count, schema
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None, None


def fingerprint_file(
    path: str | Path, roots: Sequence[Path], *, max_bytes: int | None = None
) -> dict[str, Any]:
    resolved = resolve_allowed_path(path, roots)
    size = resolved.stat().st_size
    if max_bytes is not None and size > max_bytes:
        raise InvalidInputError(f"artifact is too large: {size} bytes exceeds limit {max_bytes}")
    digest = hashlib.sha256()
    with resolved.open("rb") as handle:
        while True:
            chunk = handle.read(_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    suffix = resolved.suffix.lower()
    row_count: int | None = None
    schema: list[dict[str, Any]] | None = None
    file_format = "binary"
    if suffix == ".csv":
        file_format = "csv"
        row_count, schema = _schema_from_csv(resolved, ",")
    elif suffix == ".tsv":
        file_format = "tsv"
        row_count, schema = _schema_from_csv(resolved, "\t")
    elif suffix == ".jsonl":
        file_format = "jsonl"
        row_count, schema = _schema_from_jsonl(resolved)
    return {
        "path": str(resolved),
        "sha256": digest.hexdigest(),
        "bytes": size,
        "row_count": row_count,
        "schema": schema,
        "format": file_format,
    }
