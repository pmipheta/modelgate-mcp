import json
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from dataclasses import replace

import httpx2
import pytest
import uvicorn
from mcp.client import Client

from modelgate_mcp.http_app import build_http_app
from modelgate_mcp.mcp_server import build_mcp_server
from modelgate_mcp.metrics import MetricsRegistry
from tests.mcp_helpers import call_tool, run_governance_workflow


class BearerAuth(httpx2.Auth):
    def __init__(self, token: str) -> None:
        self.token = token

    def auth_flow(self, request):
        request.headers["Authorization"] = f"Bearer {self.token}"
        yield request


def raw(method: str, url: str, token: str | None = None, payload=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            return response.status, response.headers, response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read().decode("utf-8")


@contextmanager
def inprocess_http(settings, service, metrics):
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])
    app = build_http_app(replace(settings, port=port), service=service, metrics=metrics)
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="critical")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    try:
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                status, _, _ = raw("GET", f"{base}/healthz")
                if status == 200:
                    break
            except OSError:
                pass
            time.sleep(0.1)
        else:
            raise AssertionError("in-process server did not start")
        yield base
    finally:
        server.should_exit = True
        thread.join(timeout=10)


async def test_inprocess_mcp_tools_resources_prompts_and_errors(service, admin):
    metrics = MetricsRegistry()
    mcp = build_mcp_server(service, default_principal=admin, metrics=metrics)
    async with Client(mcp) as client:
        tool_names = {tool.name for tool in (await client.list_tools()).tools}
        assert len(tool_names) >= 26
        templates = {
            t.uri_template for t in (await client.list_resource_templates()).resource_templates
        }
        assert "modelgate://models/{name}/card" in templates
        prompts = {p.name for p in (await client.list_prompts()).prompts}
        assert prompts == {"promotion_review", "reproducibility_audit", "model_card_review"}

        result = await run_governance_workflow(client)
        run_id = result["run"]["id"]
        dataset_id = result["dataset"]["id"]
        assert result["promoted"]["decision"] == "approved"

        # exercise every read tool
        assert (await call_tool(client, "get_dataset", {"dataset": dataset_id}))[
            "name"
        ] == "credit-card-fraud"
        assert len((await call_tool(client, "list_datasets", {"query": "fraud"}))["items"]) == 1
        assert (await call_tool(client, "get_run", {"run_id": run_id}))["id"] == run_id
        assert (await call_tool(client, "list_runs", {"experiment": "fraud-detection"}))[
            "total"
        ] == 1
        comparison = await call_tool(client, "compare_runs", {"run_a": run_id, "run_b": run_id})
        assert comparison["manifest_match"] is True
        audit = await call_tool(client, "get_latest_reproducibility_audit", {"run_id": run_id})
        assert audit["passed"] is True
        assert (await call_tool(client, "get_model", {"model": "fraud-detector", "version": 1}))[
            "current_version"
        ]["stage"] == "production"
        assert (await call_tool(client, "list_models"))["total"] == 1
        evals = await call_tool(
            client, "list_evaluations", {"model": "fraud-detector", "version": 1}
        )
        assert evals["total"] == 1
        assert (await call_tool(client, "get_policy", {"name": "prod-gate"}))["rules"][
            "min_metrics"
        ] == {"pr_auc": 0.75}
        assert (await call_tool(client, "list_policies"))["total"] == 1
        promos = await call_tool(client, "list_promotions", {"model": "fraud-detector"})
        assert promos["total"] == 1
        assert (await call_tool(client, "search", {"query": "fraud"}))["items"]
        assert (await call_tool(client, "search", {"query": "fraud", "kind": "model"}))["items"][0][
            "type"
        ] == "model"
        assert (await call_tool(client, "get_audit_log", {"action": "promotion.approved"}))[
            "total"
        ] == 1
        assert (await call_tool(client, "get_overview"))["counts"]["production_models"] == 1
        lineage = await call_tool(client, "get_lineage", {"model": "fraud-detector"})
        assert any(node["type"] == "promotion" for node in lineage["nodes"])
        card = await call_tool(client, "generate_model_card", {"model": "fraud-detector"})
        assert "# Model Card" in card and "pr_auc" in card
        check = await call_tool(
            client, "promotion_check", {"model": "fraud-detector", "policy": "prod-gate"}
        )
        assert check["passed"] is True

        # every resource
        for uri, expected in (
            ("modelgate://models", "fraud-detector"),
            ("modelgate://models/fraud-detector", "fraud-detector"),
            ("modelgate://models/fraud-detector/card", "# Model Card"),
            (f"modelgate://runs/{run_id}", run_id),
            (f"modelgate://datasets/{dataset_id}", "credit-card-fraud"),
            ("modelgate://policies", "prod-gate"),
            ("modelgate://audit", "promotion.approved"),
        ):
            resource = await client.read_resource(uri)
            assert expected in resource.contents[0].text

        for prompt_name, args in (
            (
                "promotion_review",
                {"model": "fraud-detector", "version": "1", "policy": "prod-gate"},
            ),
            ("reproducibility_audit", {"run_id": run_id}),
            ("model_card_review", {"model": "fraud-detector", "version": "1"}),
        ):
            prompt = await client.get_prompt(prompt_name, args)
            assert prompt.messages

        # anticipated tool errors become is_error results (not crashes)
        missing = await client.call_tool("get_run", {"run_id": "run_missing"})
        assert missing.is_error is True and "not_found" in missing.content[0].text
        invalid = await client.call_tool(
            "register_dataset", {"name": "bad name!", "sha256": "a" * 64}
        )
        assert invalid.is_error is True and "invalid_input" in invalid.content[0].text
        missing_policy = await client.call_tool(
            "promotion_check", {"model": "fraud-detector", "policy": "missing"}
        )
        assert missing_policy.is_error is True and "not_found" in missing_policy.content[0].text

        with pytest.raises(Exception) as resource_error:  # noqa: B017 - SDK wraps resource errors
            await client.read_resource("modelgate://runs/run_missing")
        assert "run_missing" in str(resource_error.value) or "not_found" in str(
            resource_error.value
        )

        # Gate rejection carries structured details in the tool error and records the rejection.
        await call_tool(
            client,
            "register_model",
            {"name": "weak-model", "task": "binary classification", "artifact_sha256": "d" * 64},
        )
        await call_tool(
            client,
            "record_evaluation",
            {"model": "weak-model", "version": 1, "metrics": {"pr_auc": 0.60}},
        )
        await call_tool(
            client,
            "upsert_policy",
            {"name": "strict-metric", "rules": {"min_metrics": {"pr_auc": 0.75}}},
        )
        failed = await client.call_tool(
            "promote_model", {"model": "weak-model", "version": 1, "policy": "strict-metric"}
        )
        assert failed.is_error is True
        error_text = failed.content[0].text
        assert "gate_failed" in error_text and "min_metric:pr_auc" in error_text
        assert "expected" in error_text and "0.75" in error_text
        rejected = await call_tool(client, "get_audit_log", {"action": "promotion.rejected"})
        assert rejected["total"] == 1

    # A server with no default principal rejects calls when no middleware identity exists.
    bare = build_mcp_server(service)
    async with Client(bare) as client:
        denied = await client.call_tool("whoami", {})
        assert denied.is_error is True and "unauthorized" in denied.content[0].text
    rendered = metrics.render()
    assert "modelgate_tool_calls_total" in rendered and 'outcome="ok"' in rendered


async def test_inprocess_http_routes_auth_dashboard_and_metrics(settings, service, admin_token):
    metrics = MetricsRegistry()
    viewer_token = service.create_token("viewer-user", "viewer")["token"]
    with inprocess_http(settings, service, metrics) as base:
        for path, expected in (("/healthz", "ok"), ("/readyz", "ready"), ("/version", "0.1.0")):
            status, _, body = raw("GET", base + path)
            assert status == 200 and expected in body
        status, _, body = raw("GET", base + "/ui/")
        assert status == 200 and "ModelGate MCP" in body and "token-input" in body
        status, _, body = raw("GET", base + "/ui")
        assert status == 200 and "ModelGate MCP" in body
        status, _, body = raw("GET", base + "/favicon.ico")
        assert status == 204
        status, _, body = raw("GET", base + "/")
        assert status == 200 and "ModelGate MCP" in body
        status, _, body = raw("GET", base + "/metrics")
        assert status == 401
        status, _, body = raw("GET", base + "/api/overview")
        assert status == 401
        status, _, body = raw("GET", base + "/api/overview", token=viewer_token)
        assert status == 200 and json.loads(body)["counts"]["datasets"] == 0

        async with Client(f"{base}/mcp", auth=BearerAuth(admin_token)) as client:
            who = await call_tool(client, "whoami")
            assert who["role"] == "admin"
            result = await run_governance_workflow(client)
            assert result["promoted"]["decision"] == "approved"

        status, _, body = raw("GET", base + "/api/overview", token=viewer_token)
        overview = json.loads(body)
        assert status == 200 and overview["counts"]["production_models"] == 1
        assert (
            overview["recent_runs"] and overview["recent_promotions"] and overview["recent_audit"]
        )
        status, _, body = raw("GET", base + "/api/models", token=viewer_token)
        assert status == 200 and json.loads(body)["items"][0]["name"] == "fraud-detector"
        status, _, body = raw("GET", base + "/api/runs?limit=5", token=viewer_token)
        assert status == 200 and json.loads(body)["total"] == 1
        status, _, body = raw("GET", base + "/api/audit?limit=5", token=viewer_token)
        assert status == 200 and json.loads(body)["items"]
        status, _, body = raw("GET", base + "/api/policies", token=viewer_token)
        assert status == 200 and json.loads(body)["total"] == 1
        status, _, body = raw(
            "GET", base + "/api/card/fraud-detector?version=1", token=viewer_token
        )
        assert status == 200 and "# Model Card" in json.loads(body)["markdown"]
        status, _, body = raw(
            "GET", base + "/api/lineage/fraud-detector?version=1", token=viewer_token
        )
        assert status == 200 and any(node["type"] == "run" for node in json.loads(body)["nodes"])
        status, _, body = raw("GET", base + "/api/runs?limit=bad", token=viewer_token)
        assert status == 422
        status, _, body = raw("GET", base + "/api/card/unknown-model", token=viewer_token)
        assert status == 404 and json.loads(body)["code"] == "not_found"
        status, _, body = raw("GET", base + "/api/lineage/unknown-model", token=viewer_token)
        assert status == 404
        status, _, body = raw(
            "GET", base + "/api/card/fraud-detector?version=bad", token=viewer_token
        )
        assert status == 422
        status, _, body = raw("GET", base + "/api/overview", token="mg_invalid")
        assert status == 401
        status, _, _ = raw("GET", base + "/not-a-real-path-123")
        assert status == 401
        status, _, body = raw("GET", base + "/metrics", token=viewer_token)
        assert status == 200 and "modelgate_tool_calls_total" in body
        assert 'path="/other"' in body and "not-a-real-path-123" not in body

        async with Client(f"{base}/mcp", auth=BearerAuth(viewer_token)) as viewer_client:
            denied = await viewer_client.call_tool(
                "register_dataset", {"name": "denied", "sha256": "a" * 64}
            )
            assert denied.is_error is True and "forbidden" in denied.content[0].text
            assert (await call_tool(viewer_client, "list_runs"))["total"] == 1
