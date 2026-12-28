"""Run a complete ModelGate governance workflow through a real MCP client.

Start a server first:
    modelgate init
    modelgate serve --transport http --port 8787
Then:
    MODELGATE_TOKEN=<admin token> python examples/demo_workflow.py
Environment:
    MODELGATE_URL  default http://127.0.0.1:8787/mcp
    MODELGATE_TOKEN required bearer token (admin/approver for this full demo)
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


async def main() -> None:
    token = os.environ.get("MODELGATE_TOKEN", "").strip()
    if not token:
        raise SystemExit("Set MODELGATE_TOKEN to a valid admin/approver token")
    url = os.environ.get("MODELGATE_URL", "http://127.0.0.1:8787/mcp")
    async with Client(url, auth=BearerAuth(token)) as client:
        print("whoami:", await call(client, "whoami"))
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
                "tags": ["risk", "training"],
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
                "description": "Cost-aware fraud detector (demo metadata)",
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
        print(
            json.dumps(
                {
                    "dataset": dataset["id"],
                    "run": run["id"],
                    "model": f"{model['model']} v{model['version']}",
                    "reproducibility_passed": audit["passed"],
                    "gate_passed": check["passed"],
                    "promotion": promoted["decision"] + " -> " + promoted["to_stage"],
                    "lineage_nodes": len(lineage["nodes"]),
                    "card_head": card.splitlines()[0] if isinstance(card, str) else card,
                },
                indent=2,
            )
        )


if __name__ == "__main__":
    asyncio.run(main())
