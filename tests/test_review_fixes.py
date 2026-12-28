import dataclasses
import json

import pytest

from modelgate_mcp.errors import InvalidInputError
from modelgate_mcp.metrics import MetricsRegistry, escape_label, normalize_method, normalize_path
from modelgate_mcp.service import ModelGateService
from tests.helpers import make_dataset, make_principal, make_run

RULES = {
    "required_metrics": ["pr_auc"],
    "min_metrics": {"pr_auc": 0.75},
    "max_metrics": {"latency_ms": 100},
    "require_evaluation": True,
    "require_reproducibility": True,
    "require_artifact_sha256": True,
}


def test_invalid_token_does_not_open_writer_transaction(service, admin_token, monkeypatch):
    assert service.authenticate(admin_token) is not None  # first valid call records last_used

    def forbidden(*args, **kwargs):
        raise AssertionError("writer lock used for an invalid/recent token")

    monkeypatch.setattr(service.db, "transaction", forbidden)
    assert service.authenticate("mg_wrong_token") is None
    principal = service.authenticate(admin_token)
    assert principal is not None and principal.role == "admin"


def test_token_create_and_revoke_are_audited_without_secrets(service, admin_token):
    admin = service.authenticate(admin_token)
    created = service.create_token("audited-operator", "operator")
    service.revoke_token(created["id"])
    events = service.get_audit_log(admin, limit=100)["items"]
    creates = [e for e in events if e["action"] == "token.create"]
    revokes = [e for e in events if e["action"] == "token.revoke"]
    assert len(creates) >= 2 and len(revokes) == 1
    for event in [*creates, *revokes]:
        serialized = json.dumps(event)
        assert created["token"] not in serialized
        assert "token_hash" not in serialized
    assert any(e["entity_id"] == created["id"] for e in revokes)


def test_snapshot_isolation_for_reads(service):
    with service.db.snapshot() as conn:
        before = conn.execute("SELECT COUNT(*) AS n FROM audit_events").fetchone()["n"]
        other = service.db.connect()
        try:
            other.execute(
                "INSERT INTO audit_events(actor, role, action, entity_type, entity_id, details_json, created_at) "
                "VALUES ('test', 'admin', 'test.event', 'x', 'y', '{}', 1.0)"
            )
        finally:
            other.close()
        during = conn.execute("SELECT COUNT(*) AS n FROM audit_events").fetchone()["n"]
    assert during == before
    with service.db.read() as conn:
        after = conn.execute("SELECT COUNT(*) AS n FROM audit_events").fetchone()["n"]
    assert after == before + 1


def _approved_base(service, operator, approver):
    dataset = make_dataset(service, operator)
    run = make_run(service, operator, dataset)
    model = service.register_model(
        operator,
        "fraud-detector",
        "binary classification",
        run_id=run["id"],
        artifact_sha256="d" * 64,
    )
    service.upsert_policy(approver, "prod-gate", RULES)
    service.record_evaluation(
        operator,
        "fraud-detector",
        1,
        dataset_ref=dataset["id"],
        metrics={"pr_auc": 0.78, "latency_ms": 45.0},
    )
    service.audit_reproducibility(
        operator,
        run["id"],
        {
            "datasets": {dataset["id"]: dataset["sha256"]},
            "code_version": run["code_version"],
            "env_hash": run["env_hash"],
            "params": run["params"],
        },
    )
    service.promote_model(approver, "fraud-detector", 1, "prod-gate")
    return dataset, run, model


def test_model_card_is_complete_with_small_page_size_and_many_evaluations(service, settings, admin):
    operator = make_principal(service, "operator")
    approver = make_principal(service, "approver")
    dataset, run, model = _approved_base(service, operator, approver)
    small = ModelGateService(
        service.db, dataclasses.replace(settings, max_page_size=20, default_page_size=5)
    )
    for index in range(102):
        small.record_evaluation(
            operator,
            "fraud-detector",
            1,
            dataset_ref=dataset["id"],
            metrics={"pr_auc": 0.78 + index / 10000},
            evaluator=f"eval-{index}",
        )
    card = small.generate_model_card(admin, "fraud-detector", 1)
    assert card.count("| ev_") == 103
    assert "production" in card and "Promotion history" in card
    assert "| ev_" in card and "pr_auc=0.78" in card


def test_lineage_includes_evaluation_dataset_nodes(service):
    operator = make_principal(service, "operator")
    train = make_dataset(service, operator, name="train-set", sha256="a" * 64)
    evaluation_set = make_dataset(service, operator, name="holdout-set", sha256="b" * 64)
    run = make_run(service, operator, train)
    service.register_model(operator, "model-a", "classification", run_id=run["id"])
    evaluation = service.record_evaluation(
        operator, "model-a", 1, dataset_ref=evaluation_set["id"], metrics={"pr_auc": 0.7}
    )
    lineage = service.get_lineage(operator, "model-a", 1)
    node_ids = {node["id"] for node in lineage["nodes"]}
    assert f"dataset:{train['id']}" in node_ids
    assert f"dataset:{evaluation_set['id']}" in node_ids
    assert f"evaluation:{evaluation['id']}" in node_ids
    assert {
        "from": f"dataset:{evaluation_set['id']}",
        "to": f"evaluation:{evaluation['id']}",
        "type": "evaluated_on",
    } in lineage["edges"]
    assert all(edge["from"] in node_ids and edge["to"] in node_ids for edge in lineage["edges"])


def test_promotion_requires_an_explicit_reviewed_version(service):
    operator = make_principal(service, "operator")
    approver = make_principal(service, "approver")
    make_dataset(service, operator)
    service.register_model(operator, "model-a", "classification", artifact_sha256="a" * 64)
    service.register_model(operator, "model-a", "classification", artifact_sha256="b" * 64)
    service.upsert_policy(approver, "ok", {})
    with pytest.raises(InvalidInputError):
        service.promote_model(approver, "model-a", None, "ok")  # type: ignore[arg-type]
    assert service.get_model(operator, "model-a")["versions"][0]["stage"] == "candidate"
    assert service.get_model(operator, "model-a")["versions"][1]["stage"] == "candidate"
    assert service.list_promotions(operator, "model-a")["total"] == 0


def test_metrics_labels_are_bounded_and_escaped():
    assert normalize_path("/evil/whatever") == "/other"
    assert normalize_path("/api/secret") == "/api/*"
    assert normalize_path("/ui/anything") == "/ui/*"
    assert normalize_path("/mcp/abc") == "/mcp"
    assert normalize_method("what") == "OTHER"
    assert normalize_method("get") == "GET"
    assert escape_label('a"b\n') == 'a\\"b\\n'
    metrics = MetricsRegistry()
    metrics.inc_http("GET", '/evil";x', 401)
    metrics.inc_tool("whoami", "admin", True)
    text = metrics.render()
    assert 'path="/other"' in text and "evil" not in text
    assert 'version="0.1.0"' in text
    assert 'outcome="ok"' in text


def test_oversized_numeric_and_json_inputs_are_rejected(service):
    operator = make_principal(service, "operator")
    approver = make_principal(service, "approver")
    with pytest.raises(InvalidInputError):
        make_dataset(service, operator, name="huge", sha256="a" * 64, bytes=10**100)
    dataset = make_dataset(service, operator)
    with pytest.raises(InvalidInputError):
        make_run(service, operator, dataset, name="huge-metric", metrics={"pr_auc": 10**400})
    with pytest.raises(InvalidInputError):
        service.upsert_policy(approver, "huge-threshold", {"min_metrics": {"pr_auc": 10**400}})
    run = make_run(service, operator, dataset)
    with pytest.raises(InvalidInputError):
        service.audit_reproducibility(operator, run["id"], {"datasets": {}, "huge": "x" * 300000})
    with pytest.raises(InvalidInputError):
        service.upsert_policy(
            approver, "too-many", {"min_metrics": {f"m{i}": 1 for i in range(101)}}
        )


def test_dataset_name_starting_with_ds_resolves_by_name(service):
    operator = make_principal(service, "operator")
    created = make_dataset(service, operator, name="ds_custom", sha256="a" * 64)
    assert service.get_dataset(operator, "ds_custom")["id"] == created["id"]
    assert service.get_dataset(operator, "ds_custom@1.0.0")["id"] == created["id"]
