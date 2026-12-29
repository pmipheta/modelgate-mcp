"""Run a two-model ModelGate governance workflow through a real MCP client.

Start a server first:
    modelgate init
    modelgate serve --transport http --port 8787
Then:
    MODELGATE_TOKEN=<admin token> python examples/demo_workflow.py
Environment:
    MODELGATE_URL  default http://127.0.0.1:8787/mcp
    MODELGATE_TOKEN required bearer token (admin/approver for this full demo)

Models registered:
1. fraud-detector v1 - illustrative demo metadata for a cost-aware fraud model.
2. house-price-prediction v1 - published snapshot values from the
   house-price-prediction repo (Ames Housing 17-model bake-off, commit 4478db0).
"""

from __future__ import annotations

import asyncio
import json
import os
from typing import Any

import httpx2
from mcp.client import Client


class BearerAuth(httpx2.Auth):
    def __init__(self, token: str) -> None:
        self.token = token

    def auth_flow(self, request: httpx2.Request):
        request.headers["Authorization"] = f"Bearer {self.token}"
        yield request


def payload(result: Any) -> Any:
    if getattr(result, "is_error", False):
        raise RuntimeError("".join(getattr(item, "text", "") for item in result.content))
    structured = getattr(result, "structured_content", None)
    if isinstance(structured, dict) and set(structured) == {"result"}:
        return structured["result"]
    if structured is not None:
        return structured
    text = "".join(getattr(item, "text", "") for item in result.content)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return text


async def call(client: Any, name: str, arguments: dict[str, Any] | None = None) -> Any:
    return payload(await client.call_tool(name, arguments or {}))


async def run_fraud_workflow(client: Any) -> dict[str, Any]:
    """Illustrative synthetic metadata (not a measured fraud model result)."""
    dataset = await call(
        client,
        "register_dataset",
        {
            "name": "credit-card-fraud",
            "version": "1.0.0",
            "uri": "s3://ml-artifacts/credit-card-fraud/v1.csv",
            "description": "Chronological card transaction snapshot (demo metadata)",
            "sha256": "a" * 64,
            "bytes": 123456,
            "row_count": 284807,
            "tags": ["risk", "training", "demo"],
        },
    )
    run = await call(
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
    model = await call(
        client,
        "register_model",
        {
            "name": "fraud-detector",
            "task": "binary classification",
            "description": "Cost-aware fraud detector (illustrative demo metadata)",
            "run_id": run["id"],
            "artifact_uri": "s3://ml-artifacts/models/fraud.joblib",
            "artifact_sha256": "d" * 64,
            "framework": "scikit-learn",
        },
    )
    await call(
        client,
        "record_evaluation",
        {
            "model": "fraud-detector",
            "version": 1,
            "dataset_ref": dataset["id"],
            "metrics": {"pr_auc": 0.78, "latency_ms": 45.0},
            "evaluator": "holdout-v1",
            "report_text": "# Evaluation\nPR-AUC 0.78",
        },
    )
    await call(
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
    audit = await call(
        client,
        "audit_reproducibility",
        {
            "run_id": run["id"],
            "candidate_manifest": {
                "datasets": {dataset["id"]: dataset["sha256"]},
                "code_version": run["code_version"],
                "env_hash": run["env_hash"],
                "params": run["params"],
            },
        },
    )
    check = await call(
        client,
        "promotion_check",
        {"model": "fraud-detector", "version": 1, "policy": "prod-gate"},
    )
    promoted = await call(
        client,
        "promote_model",
        {
            "model": "fraud-detector",
            "version": 1,
            "policy": "prod-gate",
            "approval_note": "demo review",
        },
    )
    card = await call(client, "generate_model_card", {"model": "fraud-detector"})
    lineage = await call(client, "get_lineage", {"model": "fraud-detector"})
    return {
        "dataset": dataset["id"],
        "run": run["id"],
        "model": f"{model['model']} v{model['version']}",
        "policy": "prod-gate",
        "reproducibility_passed": audit["passed"],
        "gate_passed": check["passed"],
        "promotion": promoted["decision"] + " -> " + promoted["to_stage"],
        "lineage_nodes": len(lineage["nodes"]),
        "card_head": card.splitlines()[0] if isinstance(card, str) else card,
    }


async def run_house_price_workflow(client: Any) -> dict[str, Any]:
    """Published snapshot values from pmipheta/house-price-prediction at 4478db0.

    ModelGate records these numbers and hashes as supplied metadata; it does not
    retrain the model or independently re-score the holdout set.
    """
    dataset = await call(
        client,
        "register_dataset",
        {
            "name": "house-price-ames",
            "version": "1.0.0",
            "uri": "https://huggingface.co/datasets/michaelmallari/house-prices-advanced-regression-techniques",
            "description": (
                "Ames Housing training snapshot, 1,460 labelled rows x 81 columns "
                "(pinned HF revision 24c6e7b2e17dad427d71a9882bedd1448c81539c; "
                "source file train.csv)"
            ),
            "sha256": "1e18addf81e5e4d347cc17ee6075bbe4a42b7fa26b9e5b063e8f692a5f929d41",
            "bytes": 460676,
            "row_count": 1460,
            "tags": ["regression", "tabular", "ames-housing"],
        },
    )
    run = await call(
        client,
        "log_run",
        {
            "experiment": "house-price-prediction",
            "name": "gradient-boosting-selected",
            "dataset_refs": [dataset["id"]],
            "params": {
                "learning_rate": 0.05,
                "n_estimators": 250,
                "max_depth": 4,
                "max_features": 0.5,
                "min_samples_leaf": 4,
                "subsample": 0.7,
                "random_state": 42,
            },
            "metrics": {
                "cv_rmse": 25901.99,
                "cv_rmse_std": 3964.87,
                "holdout_rmse": 25282.46,
                "holdout_mae": 15194.02,
                "holdout_r2": 0.9003,
                "holdout_rmsle": 0.1172,
            },
            "code_version": "4478db0e306e036965bba6020887196f3fc441bc",
            "env_hash": ("sha256:4f822ce4a99134d40ad97881290e5bb3fb78d4a34a0e42c91ea2be6c6d279083"),
            "manifest": {
                "seed": 42,
                "split": "1168 fit / 292 holdout",
                "target": "SalePrice",
                "cv_folds": 5,
                "source_repo": "https://github.com/pmipheta/house-price-prediction",
            },
        },
    )
    model = await call(
        client,
        "register_model",
        {
            "name": "house-price-prediction",
            "task": "regression",
            "description": (
                "Ames Housing Gradient Boosting model selected by 5-fold CV RMSE "
                "in a 17-model bake-off (1,460 labelled house sales)"
            ),
            "run_id": run["id"],
            "artifact_uri": (
                "https://github.com/pmipheta/house-price-prediction/blob/main/models/best_model.joblib"
            ),
            "artifact_sha256": ("9e69905105d6ec173ca18dddeadce49dfc447a6f20619e1131ef8580718862c3"),
            "framework": "scikit-learn",
        },
    )
    await call(
        client,
        "record_evaluation",
        {
            "model": "house-price-prediction",
            "version": 1,
            "dataset_ref": dataset["id"],
            "metrics": {
                "rmse": 25282.46,
                "mae": 15194.02,
                "r2": 0.9003,
                "rmsle": 0.1172,
            },
            "evaluator": "holdout-80-20-seed42",
            "report_text": (
                "# Holdout evaluation - house-price-prediction v1\n\n"
                "Gradient Boosting selected on 5-fold CV; "
                "292 houses untouched until holdout scoring.\n\n"
                "| Metric | Value |\n|---|---|\n| RMSE | $25,282 |\n| MAE | $15,194 |\n"
                "| R2 | 0.900 |\n| RMSLE | 0.1172 |\n\n"
                "Source: house-price-prediction README/model_metadata.json at main 4478db0."
            ),
        },
    )
    await call(
        client,
        "upsert_policy",
        {
            "name": "house-prod-gate",
            "rules": {
                "required_metrics": ["rmse", "r2"],
                "min_metrics": {"r2": 0.85},
                "max_metrics": {"rmse": 30000, "mae": 20000},
                "require_evaluation": True,
                "require_reproducibility": True,
                "require_artifact_sha256": True,
            },
        },
    )
    audit = await call(
        client,
        "audit_reproducibility",
        {
            "run_id": run["id"],
            "candidate_manifest": {
                "datasets": {dataset["id"]: dataset["sha256"]},
                "code_version": run["code_version"],
                "env_hash": run["env_hash"],
                "params": run["params"],
            },
        },
    )
    check = await call(
        client,
        "promotion_check",
        {"model": "house-price-prediction", "version": 1, "policy": "house-prod-gate"},
    )
    promoted = await call(
        client,
        "promote_model",
        {
            "model": "house-price-prediction",
            "version": 1,
            "policy": "house-prod-gate",
            "approval_note": "demo review: holdout RMSE 25,282 / MAE 15,194 / R2 0.900",
        },
    )
    card = await call(client, "generate_model_card", {"model": "house-price-prediction"})
    lineage = await call(client, "get_lineage", {"model": "house-price-prediction"})
    return {
        "dataset": dataset["id"],
        "run": run["id"],
        "model": f"{model['model']} v{model['version']}",
        "policy": "house-prod-gate",
        "reproducibility_passed": audit["passed"],
        "gate_passed": check["passed"],
        "promotion": promoted["decision"] + " -> " + promoted["to_stage"],
        "lineage_nodes": len(lineage["nodes"]),
        "card_head": card.splitlines()[0] if isinstance(card, str) else card,
    }


async def main() -> None:
    token = os.environ.get("MODELGATE_TOKEN", "").strip()
    if not token:
        raise SystemExit("Set MODELGATE_TOKEN to a valid admin/approver token")
    url = os.environ.get("MODELGATE_URL", "http://127.0.0.1:8787/mcp")
    async with Client(url, auth=BearerAuth(token)) as client:
        print("whoami:", await call(client, "whoami"))
        fraud = await run_fraud_workflow(client)
        house = await run_house_price_workflow(client)
        print(
            json.dumps(
                {"models": [fraud, house], "model_count": 2},
                indent=2,
            )
        )


if __name__ == "__main__":
    asyncio.run(main())
