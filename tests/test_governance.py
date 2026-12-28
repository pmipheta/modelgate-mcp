import pytest

from modelgate_mcp.errors import (
    GateFailedError,
    InvalidInputError,
    NotFoundError,
    PermissionDeniedError,
)
from tests.helpers import make_dataset, make_principal, make_run

DEFAULT_RULES = {
    "required_metrics": ["pr_auc"],
    "min_metrics": {"pr_auc": 0.75},
    "max_metrics": {"latency_ms": 100},
    "require_evaluation": True,
    "require_reproducibility": True,
    "require_artifact_sha256": True,
}


def workflow(service, operator, approver, name="fraud-detector"):
    dataset = make_dataset(service, operator)
    run = make_run(service, operator, dataset)
    model = service.register_model(
        operator,
        name,
        "binary classification",
        description="Cost-aware fraud detector",
        run_id=run["id"],
        artifact_uri="s3://ml-artifacts/models/fraud.joblib",
        artifact_sha256="d" * 64,
        framework="scikit-learn",
        notes="candidate from Fraud Lens",
    )
    policy = service.upsert_policy(approver, "prod-gate", DEFAULT_RULES, "Production gate")
    return dataset, run, model, policy


def test_model_registration_versions_and_immutability(service):
    operator = make_principal(service, "operator")
    dataset = make_dataset(service, operator)
    run = make_run(service, operator, dataset)
    v1 = service.register_model(
        operator,
        "fraud-detector",
        "binary classification",
        run_id=run["id"],
        artifact_sha256="d" * 64,
    )
    assert v1["id"].startswith("mv_")
    assert v1["model"] == "fraud-detector"
    assert v1["version"] == 1
    assert v1["stage"] == "candidate"
    v2 = service.register_model(operator, "fraud-detector", "binary classification")
    assert v2["version"] == 2
    info = service.get_model(operator, "fraud-detector")
    assert info["current_version"]["version"] == 2
    assert [v["version"] for v in info["versions"]] == [1, 2]
    assert service.get_model(operator, "fraud-detector", 1)["current_version"]["version"] == 1
    models = service.list_models(operator)
    assert models["total"] == 1 and models["items"][0]["latest_version"]["version"] == 2
    with pytest.raises(InvalidInputError):
        service.register_model(operator, "Bad Name", "task")
    with pytest.raises(InvalidInputError):
        service.register_model(operator, "ok-name", "")
    with pytest.raises(InvalidInputError):
        service.register_model(operator, "ok-name", "task", artifact_sha256="nope")
    with pytest.raises(NotFoundError):
        service.register_model(operator, "ok-name", "task", run_id="run_missing")
    with pytest.raises(NotFoundError):
        service.get_model(operator, "missing-model")


def test_policy_validation_crud_and_permissions(service):
    operator = make_principal(service, "operator")
    approver = make_principal(service, "approver")
    viewer = make_principal(service, "viewer")
    with pytest.raises(PermissionDeniedError):
        service.upsert_policy(operator, "gate", DEFAULT_RULES)
    policy = service.upsert_policy(approver, "gate", DEFAULT_RULES, "desc")
    assert policy["name"] == "gate"
    assert policy["rules"]["min_metrics"] == {"pr_auc": 0.75}
    assert service.get_policy(viewer, "gate")["description"] == "desc"
    assert service.list_policies(viewer)["total"] == 1
    with pytest.raises(InvalidInputError):
        service.upsert_policy(approver, "bad", {"unknown": 1})
    with pytest.raises(InvalidInputError):
        service.upsert_policy(approver, "bad", {"min_metrics": {"x": True}})
    with pytest.raises(InvalidInputError):
        service.upsert_policy(approver, "bad", {"required_metrics": "pr_auc"})
    with pytest.raises(NotFoundError):
        service.get_policy(viewer, "missing")
    updated = service.upsert_policy(approver, "gate", {"require_evaluation": True})
    assert updated["rules"] == {"require_evaluation": True}


def test_promotion_checks_and_approval_lifecycle(service):
    operator = make_principal(service, "operator")
    approver = make_principal(service, "approver")
    viewer = make_principal(service, "viewer")
    dataset, run, model, policy = workflow(service, operator, approver)
    check = service.promotion_check(viewer, "fraud-detector", 1, "prod-gate")
    assert check["passed"] is False
    names = {c["name"]: c["passed"] for c in check["checks"]}
    assert names["evaluation_present"] is False
    assert names["required_metric:pr_auc"] is False
    assert names["reproducibility_audit"] is False
    assert names["artifact_sha256"] is True

    evaluation = service.record_evaluation(
        operator,
        "fraud-detector",
        1,
        dataset_ref=dataset["id"],
        metrics={"pr_auc": 0.78, "latency_ms": 45.0},
        evaluator="holdout-v1",
        report_text="# Evaluation\nPR-AUC 0.78",
        notes="test split",
    )
    assert evaluation["id"].startswith("ev_")
    assert evaluation["model"] == "fraud-detector"
    assert evaluation["version"] == 1
    assert (
        evaluation["report_sha256"]
        == __import__("hashlib").sha256(b"# Evaluation\nPR-AUC 0.78").hexdigest()
    )
    assert service.list_evaluations(operator, "fraud-detector", 1)["total"] == 1

    check = service.promotion_check(viewer, "fraud-detector", 1, "prod-gate")
    names = {c["name"]: c["passed"] for c in check["checks"]}
    assert names["evaluation_present"] is True
    assert names["required_metric:pr_auc"] is True
    assert names["min_metric:pr_auc"] is True
    assert names["max_metric:latency_ms"] is True
    assert names["reproducibility_audit"] is False

    candidate = {
        "datasets": {dataset["id"]: dataset["sha256"]},
        "code_version": run["code_version"],
        "env_hash": run["env_hash"],
        "params": run["params"],
    }
    audit = service.audit_reproducibility(operator, run["id"], candidate)
    assert audit["passed"] is True
    check = service.promotion_check(viewer, "fraud-detector", 1, "prod-gate")
    assert check["passed"] is True

    with pytest.raises(PermissionDeniedError):
        service.promote_model(operator, "fraud-detector", 1, "prod-gate")
    with pytest.raises(PermissionDeniedError):
        service.promote_model(viewer, "fraud-detector", 1, "prod-gate")

    promoted = service.promote_model(approver, "fraud-detector", 1, "prod-gate", "reviewed")
    assert promoted["decision"] == "approved"
    assert promoted["from_stage"] == "candidate"
    assert promoted["to_stage"] == "production"
    assert promoted["approved_by"] == "approver-user"
    assert service.get_model(operator, "fraud-detector")["current_version"]["stage"] == "production"

    # version 2 promotes and archives version 1 in the same transaction
    v2 = service.register_model(
        operator,
        "fraud-detector",
        "binary classification",
        run_id=run["id"],
        artifact_sha256="e" * 64,
    )
    service.record_evaluation(
        operator,
        "fraud-detector",
        2,
        dataset_ref=dataset["id"],
        metrics={"pr_auc": 0.81, "latency_ms": 50.0},
    )
    service.audit_reproducibility(operator, run["id"], candidate)
    promoted2 = service.promote_model(approver, "fraud-detector", v2["version"], "prod-gate")
    assert promoted2["decision"] == "approved"
    versions = {v["version"]: v for v in service.get_model(operator, "fraud-detector")["versions"]}
    assert versions[1]["stage"] == "archived"
    assert versions[2]["stage"] == "production"
    events = service.list_promotions(operator, "fraud-detector")["items"]
    assert [e["decision"] for e in events[:3]] == ["approved", "approved", "approved"]
    assert any(e["to_stage"] == "archived" for e in events)


def test_rejected_promotion_is_recorded_and_stage_stays(service):
    operator = make_principal(service, "operator")
    approver = make_principal(service, "approver")
    dataset, run, model, policy = workflow(service, operator, approver, name="weak-model")
    # make the model weak: override evaluation below threshold, no repro audit needed for this policy
    service.upsert_policy(
        approver, "metric-only", {"required_metrics": ["pr_auc"], "min_metrics": {"pr_auc": 0.75}}
    )
    service.record_evaluation(
        operator, "weak-model", 1, dataset_ref=dataset["id"], metrics={"pr_auc": 0.60}
    )
    with pytest.raises(GateFailedError) as exc:
        service.promote_model(approver, "weak-model", 1, "metric-only", "too weak")
    assert exc.value.details["passed"] is False
    assert any(
        c["name"] == "min_metric:pr_auc" and not c["passed"] for c in exc.value.details["checks"]
    )
    assert service.get_model(operator, "weak-model")["current_version"]["stage"] == "candidate"
    events = service.list_promotions(operator, "weak-model")["items"]
    assert len(events) == 1 and events[0]["decision"] == "rejected"
    with pytest.raises(NotFoundError):
        service.promotion_check(operator, "weak-model", 1, "missing-policy")


def test_artifact_hash_required_and_missing_run_blocks_reproducibility(service):
    operator = make_principal(service, "operator")
    approver = make_principal(service, "approver")
    make_dataset(service, operator)
    service.register_model(operator, "no-artifact", "regression", run_id=None)
    service.upsert_policy(
        approver,
        "strict",
        {"require_artifact_sha256": True, "require_reproducibility": True},
    )
    check = service.promotion_check(operator, "no-artifact", 1, "strict")
    names = {c["name"]: c["passed"] for c in check["checks"]}
    assert names["artifact_sha256"] is False and names["reproducibility_audit"] is False
    with pytest.raises(GateFailedError):
        service.promote_model(approver, "no-artifact", 1, "strict")


def test_lineage_model_card_search_overview_audit_export(service):
    operator = make_principal(service, "operator")
    approver = make_principal(service, "approver")
    admin = make_principal(service, "admin")
    dataset, run, model, policy = workflow(service, operator, approver, name="fraud-detector")
    service.record_evaluation(
        operator,
        "fraud-detector",
        1,
        dataset_ref=dataset["id"],
        metrics={"pr_auc": 0.78, "latency_ms": 45.0},
        evaluator="holdout-v1",
        report_text="report body",
    )
    candidate = {
        "datasets": {dataset["id"]: dataset["sha256"]},
        "code_version": run["code_version"],
        "env_hash": run["env_hash"],
        "params": run["params"],
    }
    service.audit_reproducibility(operator, run["id"], candidate)
    service.promote_model(approver, "fraud-detector", 1, "prod-gate")

    lineage = service.get_lineage(operator, "fraud-detector")
    types = {node["type"] for node in lineage["nodes"]}
    assert {"model", "model_version", "run", "dataset", "evaluation", "promotion"} <= types
    assert any(
        edge["type"] == "trained_on" and edge["from"] == f"run:{run['id']}"
        for edge in lineage["edges"]
    )
    assert any(
        edge["type"] == "used_dataset" and edge["from"] == f"dataset:{dataset['id']}"
        for edge in lineage["edges"]
    )

    card = service.generate_model_card(operator, "fraud-detector")
    assert "# Model Card" in card and "fraud-detector" in card and "v1" in card
    assert "credit-card-fraud" in card and "pr_auc" in card and "0.78" in card
    assert "production" in card and "Promotion history" in card
    assert "report body" not in card  # full report text is not leaked into the card
    assert "abc123" in card

    found = service.search(operator, "fraud")
    assert {item["type"] for item in found["items"]} >= {"dataset", "run", "model"}
    assert service.search(operator, "zzznomatch")["items"] == []
    with pytest.raises(InvalidInputError):
        service.search(operator, "")
    overview = service.get_overview(operator)
    assert overview["counts"]["datasets"] == 1
    assert overview["counts"]["runs"] == 1
    assert overview["counts"]["production_models"] == 1
    assert overview["production_models"][0]["model"] == "fraud-detector"

    audit = service.get_audit_log(operator, limit=100)
    actions = [item["action"] for item in audit["items"]]
    assert "dataset.register" in actions and "promotion.approved" in actions
    assert service.get_audit_log(operator, action="promotion.approved")["total"] == 1
    exported = service.export_ledger(admin)
    assert exported["datasets"][0]["name"] == "credit-card-fraud"
    assert "api_tokens" not in exported
    with pytest.raises(PermissionDeniedError):
        service.export_ledger(operator)
    assert service.whoami(operator)["role"] == "operator"
    assert service.whoami(operator)["name"] == "operator-user"


def test_policy_threshold_boundaries_and_empty_policy(service):
    operator = make_principal(service, "operator")
    approver = make_principal(service, "approver")
    dataset, run, model, policy = workflow(service, operator, approver, name="threshold-model")
    service.record_evaluation(
        operator,
        "threshold-model",
        1,
        dataset_ref=dataset["id"],
        metrics={"pr_auc": 0.75, "latency_ms": 100},
    )
    service.audit_reproducibility(
        operator,
        run["id"],
        {
            "datasets": {dataset["id"]: dataset["sha256"]},
            "code_version": "abc123",
            "env_hash": "sha256:env1",
            "params": run["params"],
        },
    )
    assert service.promotion_check(operator, "threshold-model", 1, "prod-gate")["passed"] is True
    service.upsert_policy(approver, "empty", {})
    assert service.promotion_check(operator, "threshold-model", 1, "empty")["passed"] is True
    with pytest.raises(InvalidInputError):
        service.record_evaluation(operator, "threshold-model", 1, metrics={})
    with pytest.raises(InvalidInputError):
        service.record_evaluation(operator, "threshold-model", 1, metrics={"x": float("inf")})
    with pytest.raises(InvalidInputError):
        service.get_audit_log(operator, limit=0)
    with pytest.raises(InvalidInputError):
        service.list_datasets(operator, limit=1000)


def test_missing_policy_and_version_errors(service):
    operator = make_principal(service, "operator")
    approver = make_principal(service, "approver")
    service.register_model(operator, "model-a", "task", artifact_sha256="a" * 64)
    with pytest.raises(NotFoundError):
        service.promotion_check(operator, "model-a", 1, "missing")
    with pytest.raises(NotFoundError):
        service.promote_model(approver, "model-a", 99, "missing")
    service.upsert_policy(approver, "ok", {})
    with pytest.raises(NotFoundError):
        service.promote_model(approver, "model-a", 99, "ok")
