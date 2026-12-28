import json
from typing import Any


def _payload(result: Any) -> Any:
    if getattr(result, "is_error", False):
        text = ""
        for item in getattr(result, "content", []) or []:
            text += getattr(item, "text", "")
        raise AssertionError(f"tool returned error: {text}")
    structured = getattr(result, "structured_content", None)
    if (
        isinstance(structured, dict)
        and set(structured) == {"result"}
        and isinstance(structured["result"], str)
    ):
        return structured["result"]
    if structured is not None:
        return structured
    texts = [getattr(item, "text", "") for item in (getattr(result, "content", []) or [])]
    combined = "".join(texts)
    try:
        return json.loads(combined)
    except (TypeError, ValueError):
        return combined


async def call_tool(client: Any, name: str, arguments: dict[str, Any] | None = None) -> Any:
    return _payload(await client.call_tool(name, arguments or {}))


async def run_governance_workflow(client: Any, name: str = "fraud-detector") -> dict[str, Any]:
    dataset = await call_tool(
        client,
        "register_dataset",
        {
            "name": "credit-card-fraud",
            "version": "1.0.0",
            "uri": "s3://ml-artifacts/credit-card-fraud/v1.csv",
            "description": "Chronological card transaction snapshot",
            "sha256": "a" * 64,
            "bytes": 123456,
            "row_count": 284807,
            "tags": ["risk", "training"],
        },
    )
    run = await call_tool(
        client,
        "log_run",
        {
            "experiment": "fraud-detection",
            "name": "rf-v1",
            "dataset_refs": [dataset["id"]],
            "params": {"n_estimators": 200, "max_depth": 5},
            "metrics": {"pr_auc": 0.78, "latency_ms": 40.0},
            "code_version": "abc123",
            "env_hash": "sha256:env1",
            "manifest": {"seed": 42},
        },
    )
    model = await call_tool(
        client,
        "register_model",
        {
            "name": name,
            "task": "binary classification",
            "description": "Cost-aware fraud detector",
            "run_id": run["id"],
            "artifact_uri": "s3://ml-artifacts/models/fraud.joblib",
            "artifact_sha256": "d" * 64,
            "framework": "scikit-learn",
        },
    )
    evaluation = await call_tool(
        client,
        "record_evaluation",
        {
            "model": name,
            "version": 1,
            "dataset_ref": dataset["id"],
            "metrics": {"pr_auc": 0.78, "latency_ms": 45.0},
            "evaluator": "holdout-v1",
            "report_text": "# Evaluation\nPR-AUC 0.78",
        },
    )
    policy = await call_tool(
        client,
        "upsert_policy",
        {
            "name": "prod-gate",
            "rules": {
                "required_metrics": ["pr_auc"],
                "min_metrics": {"pr_auc": 0.75},
                "max_metrics": {"latency_ms": 100},
                "require_evaluation": True,
                "require_reproducibility": True,
                "require_artifact_sha256": True,
            },
        },
    )
    candidate = {
        "datasets": {dataset["id"]: dataset["sha256"]},
        "code_version": run["code_version"],
        "env_hash": run["env_hash"],
        "params": run["params"],
    }
    audit = await call_tool(
        client, "audit_reproducibility", {"run_id": run["id"], "candidate_manifest": candidate}
    )
    check = await call_tool(
        client, "promotion_check", {"model": name, "version": 1, "policy": "prod-gate"}
    )
    promoted = await call_tool(
        client,
        "promote_model",
        {"model": name, "version": 1, "policy": "prod-gate", "approval_note": "reviewed"},
    )
    return {
        "dataset": dataset,
        "run": run,
        "model": model,
        "evaluation": evaluation,
        "policy": policy,
        "audit": audit,
        "check": check,
        "promoted": promoted,
    }
