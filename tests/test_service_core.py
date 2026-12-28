import math

import pytest

from modelgate_mcp.artifacts import sha256_hex
from modelgate_mcp.errors import (
    AuthError,
    ConflictError,
    InvalidInputError,
    NotFoundError,
    PermissionDeniedError,
)
from tests.helpers import make_dataset, make_principal, make_run


def test_dataset_registration_lookup_listing_and_conflict(service):
    operator = make_principal(service, "operator", "op")
    dataset = make_dataset(service, operator)
    assert dataset["id"].startswith("ds_")
    assert dataset["name"] == "credit-card-fraud"
    assert dataset["version"] == "1.0.0"
    assert dataset["sha256"] == "a" * 64
    assert dataset["bytes"] == 123456
    assert dataset["row_count"] == 284807
    assert dataset["schema"] == [{"name": "amount", "type": "number", "nullable": False}]
    assert dataset["tags"] == ["risk", "training"]
    assert dataset["metadata"] == {"pii": False}
    assert dataset["created_by"] == "op"
    assert dataset["created_at"].endswith("Z")

    assert service.get_dataset(operator, dataset["id"])["id"] == dataset["id"]
    assert service.get_dataset(operator, "credit-card-fraud@1.0.0")["name"] == "credit-card-fraud"
    assert service.get_dataset(operator, "credit-card-fraud")["sha256"] == "a" * 64

    with pytest.raises(ConflictError):
        make_dataset(service, operator)
    listed = service.list_datasets(operator, query="fraud")
    assert listed["total"] == 1
    assert listed["items"][0]["id"] == dataset["id"]
    assert service.list_datasets(operator, query="nomatch")["items"] == []
    with pytest.raises(NotFoundError):
        service.get_dataset(operator, "missing")


def test_dataset_fingerprint_path_and_validation(service, tmp_path):
    operator = make_principal(service, "operator")
    csv_path = tmp_path / "train.csv"
    csv_path.write_text("id,amount\n1,2.5\n2,3.0\n", encoding="utf-8")
    dataset = service.register_dataset(
        operator, "fingerprinted", "v1", fingerprint_path=str(csv_path)
    )
    assert dataset["sha256"] == sha256_hex(csv_path.read_bytes())
    assert dataset["bytes"] == csv_path.stat().st_size
    assert dataset["row_count"] == 2
    assert dataset["uri"] == str(csv_path.resolve())
    assert {c["name"] for c in dataset["schema"]} == {"id", "amount"}
    with pytest.raises(InvalidInputError):
        service.register_dataset(
            operator, "mismatch", "v1", sha256="b" * 64, fingerprint_path=str(csv_path)
        )
    with pytest.raises(InvalidInputError):
        service.register_dataset(operator, "no-hash", "v1")
    with pytest.raises(InvalidInputError):
        service.register_dataset(operator, "bad name!", "v1", sha256="a" * 64)
    with pytest.raises(InvalidInputError):
        service.register_dataset(operator, "bad-tag", "v1", sha256="a" * 64, tags=["x", 2])


def test_roles_and_auth_enforced(service):
    operator = make_principal(service, "operator")
    viewer = make_principal(service, "viewer")
    approver = make_principal(service, "approver")
    dataset = make_dataset(service, operator)
    with pytest.raises(PermissionDeniedError):
        make_dataset(service, viewer, name="viewer-data", sha256="b" * 64)
    # approver includes operator capabilities (role rank order)
    approver_data = make_dataset(service, approver, name="approver-data", sha256="b" * 64)
    assert approver_data["name"] == "approver-data"
    assert service.get_dataset(viewer, dataset["id"])["id"] == dataset["id"]
    with pytest.raises(AuthError):
        service.get_dataset(None, dataset["id"])
    assert service.authenticate("mg_wrong") is None


def test_log_run_get_list_compare_and_reproducibility(service):
    operator = make_principal(service, "operator")
    ds1 = make_dataset(service, operator)
    ds2 = make_dataset(service, operator, name="holdout", version="1.0.0", sha256="c" * 64)
    run1 = make_run(service, operator, ds1)
    assert run1["id"].startswith("run_")
    assert run1["experiment"] == "fraud-detection"
    assert run1["dataset_ids"] == [ds1["id"]]
    assert run1["manifest_sha256"] == sha256_hex(
        __import__("modelgate_mcp.artifacts", fromlist=["canonical_json"]).canonical_json(
            {
                "code_version": "abc123",
                "env_hash": "sha256:env1",
                "datasets": [
                    {
                        "id": ds1["id"],
                        "name": ds1["name"],
                        "version": ds1["version"],
                        "sha256": ds1["sha256"],
                    }
                ],
                "params": {"n_estimators": 200, "max_depth": 5},
            }
        )
    )
    assert service.get_run(operator, run1["id"])["manifest"] == {"seed": 42}
    run2 = make_run(
        service,
        operator,
        ds2,
        name="rf-v2",
        params={"n_estimators": 300, "max_depth": 6},
        metrics={"pr_auc": 0.80, "latency_ms": 55.0},
        code_version="abc124",
        env_hash="sha256:env2",
        manifest={"seed": 7},
    )
    assert service.list_runs(operator, experiment="fraud-detection")["total"] == 2
    assert service.list_runs(operator, experiment="none")["items"] == []
    comparison = service.compare_runs(operator, run1["id"], run2["id"])
    assert comparison["params"]["changed"]["n_estimators"] == {"a": 200, "b": 300}
    assert comparison["params"]["added"] == []
    assert comparison["metrics"]["changed"]["pr_auc"]["b"] == 0.80
    assert comparison["metrics"]["changed"]["pr_auc"]["delta"] == pytest.approx(0.02)
    assert comparison["datasets"]["removed"] == [ds1["id"]]
    assert comparison["datasets"]["added"] == [ds2["id"]]
    assert comparison["code_version_match"] is False
    assert comparison["env_hash_match"] is False
    assert comparison["params_match"] is False
    assert comparison["datasets_match"] is False
    assert comparison["manifest_match"] is False

    candidate_ok = {
        "datasets": {ds1["id"]: ds1["sha256"]},
        "code_version": run1["code_version"],
        "env_hash": run1["env_hash"],
        "params": run1["params"],
    }
    audit = service.audit_reproducibility(operator, run1["id"], candidate_ok)
    assert audit["passed"] is True
    assert len(audit["checks"]) == 4
    assert service.get_latest_reproducibility_audit(operator, run1["id"])["id"] == audit["id"]
    bad = service.audit_reproducibility(
        operator,
        run1["id"],
        {"datasets": {ds1["id"]: "f" * 64}, "code_version": "other", "env_hash": "x", "params": {}},
    )
    assert bad["passed"] is False
    failed = {c["name"] for c in bad["checks"] if not c["passed"]}
    assert failed == {"datasets", "code_version", "env_hash", "params"}
    list_candidate = {
        "datasets": [{"id": ds1["id"], "sha256": ds1["sha256"]}],
        "code_version": run1["code_version"],
        "env_hash": run1["env_hash"],
        "params": run1["params"],
    }
    assert service.audit_reproducibility(operator, run1["id"], list_candidate)["passed"] is True
    with pytest.raises(NotFoundError):
        service.get_run(operator, "run_missing")
    with pytest.raises(InvalidInputError):
        make_run(service, operator, ds1, name="bad", metrics={"pr_auc": math.nan})
    with pytest.raises(NotFoundError):
        make_run(service, operator, ds1, name="bad", dataset_refs=["ds_missing"])
    with pytest.raises(PermissionDeniedError):
        make_run(service, make_principal(service, "viewer"), ds1, name="viewer-run")
