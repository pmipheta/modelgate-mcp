import hashlib

import pytest

from modelgate_mcp.artifacts import (
    canonical_json,
    fingerprint_file,
    normalize_sha256,
    resolve_allowed_path,
    sha256_hex,
)
from modelgate_mcp.errors import InvalidInputError


def test_canonical_json_and_hash():
    assert canonical_json({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    assert sha256_hex(b"abc") == hashlib.sha256(b"abc").hexdigest()
    assert normalize_sha256("A" * 64) == "a" * 64
    with pytest.raises(InvalidInputError):
        normalize_sha256("xyz")


def test_resolve_allowed_path_rejects_outside_and_directory(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    allowed = root / "data.csv"
    allowed.write_text("a\n1\n", encoding="utf-8")
    assert resolve_allowed_path(allowed, [root]) == allowed.resolve()
    outside = tmp_path / "outside.csv"
    outside.write_text("a\n1\n", encoding="utf-8")
    with pytest.raises(InvalidInputError):
        resolve_allowed_path(outside, [root])
    with pytest.raises(InvalidInputError):
        resolve_allowed_path(root, [root])
    # symlink escape
    link = root / "link.csv"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("symlinks unavailable")
    with pytest.raises(InvalidInputError):
        resolve_allowed_path(link, [root])


def test_fingerprint_csv_streams_hash_schema_and_rows(tmp_path):
    path = tmp_path / "train.csv"
    path.write_text("id,amount,flag\n1,2.5,true\n2,3.0,false\n3,,true\n", encoding="utf-8")
    result = fingerprint_file(path, [tmp_path])
    assert result["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert result["bytes"] == path.stat().st_size
    assert result["row_count"] == 3
    schema = {c["name"]: c for c in result["schema"]}
    assert schema["id"]["type"] == "integer"
    assert schema["amount"]["type"] == "number" and schema["amount"]["nullable"] is True
    assert schema["flag"]["type"] == "boolean" and schema["flag"]["nullable"] is False
    assert result["format"] == "csv"


def test_fingerprint_jsonl_and_unknown(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text('{"id": 1, "text": "a"}\n{"id": 2, "extra": true}\n', encoding="utf-8")
    result = fingerprint_file(path, [tmp_path])
    assert result["row_count"] == 2
    schema = {c["name"]: c for c in result["schema"]}
    assert schema["id"]["type"] == "integer"
    assert schema["text"]["type"] == "string" and schema["text"]["nullable"] is True
    assert schema["extra"]["type"] == "boolean" and schema["extra"]["nullable"] is True
    bin_path = tmp_path / "blob.bin"
    bin_path.write_bytes(b"\x00\x01")
    result = fingerprint_file(bin_path, [tmp_path])
    assert result["row_count"] is None and result["schema"] is None
    assert result["format"] == "binary"


def test_fingerprint_max_bytes(tmp_path):
    path = tmp_path / "big.csv"
    path.write_text("a\n" + "1\n" * 100, encoding="utf-8")
    with pytest.raises(InvalidInputError, match="too large"):
        fingerprint_file(path, [tmp_path], max_bytes=20)
