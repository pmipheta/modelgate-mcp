import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path

import httpx2
import pytest
from mcp.client import Client

from tests.mcp_helpers import call_tool, run_governance_workflow

pytestmark = pytest.mark.integration

REPO = Path(__file__).resolve().parents[1]


class BearerAuth(httpx2.Auth):
    def __init__(self, token: str) -> None:
        self.token = token

    def auth_flow(self, request):
        request.headers["Authorization"] = f"Bearer {self.token}"
        yield request


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def request(method: str, url: str, token: str | None = None, payload=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            return response.status, response.headers, response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read().decode("utf-8")


@contextmanager
def running_http_server(settings):
    port = free_port()
    env = {
        **os.environ,
        "MODELGATE_DATA_DIR": str(settings.data_dir),
        "MODELGATE_DB_PATH": str(settings.db_path),
        "MODELGATE_ARTIFACT_DIR": str(settings.artifact_dir),
        "MODELGATE_ARTIFACT_ROOTS": str(settings.allowed_artifact_roots[0]),
        "MODELGATE_HOST": "127.0.0.1",
        "MODELGATE_PORT": str(port),
        "MODELGATE_LOG_LEVEL": "WARNING",
        "PYTHONUTF8": "1",
    }
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "modelgate_mcp.cli",
            "serve",
            "--transport",
            "http",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ],
        cwd=str(REPO),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    base = f"http://127.0.0.1:{port}"
    try:
        deadline = time.time() + 20
        while time.time() < deadline:
            if process.poll() is not None:
                raise AssertionError(f"http server exited early with {process.returncode}")
            try:
                status, _, _ = request("GET", f"{base}/healthz")
                if status == 200:
                    break
            except OSError:
                pass
            time.sleep(0.15)
        else:
            raise AssertionError("http server did not become healthy")
        yield base
    finally:
        process.terminate()
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


async def test_http_health_auth_dashboard_api_and_mcp(settings, service, admin_token):
    viewer_token = service.create_token("viewer-user", "viewer")["token"]
    with running_http_server(settings) as base:
        status, _, body = request("GET", f"{base}/healthz")
        assert status == 200 and json.loads(body)["status"] == "ok"
        status, _, body = request("GET", f"{base}/version")
        assert status == 200 and json.loads(body)["version"] == "0.1.0"
        status, _, body = request("GET", f"{base}/ui/")
        assert status == 200 and "ModelGate MCP" in body and "token-input" in body
        status, _, _ = request("GET", f"{base}/api/overview")
        assert status == 401
        status, _, body = request("GET", f"{base}/api/overview", token=viewer_token)
        assert status == 200 and json.loads(body)["counts"]["models"] == 0
        status, _, _ = request("GET", f"{base}/metrics")
        assert status == 401
        status, _, _ = request(
            "POST", f"{base}/mcp", payload={"jsonrpc": "2.0", "id": 1, "method": "initialize"}
        )
        assert status == 401

        async with Client(f"{base}/mcp", auth=BearerAuth(admin_token)) as client:
            who = await call_tool(client, "whoami")
            assert who["role"] == "admin"
            result = await run_governance_workflow(client)
            assert result["promoted"]["decision"] == "approved"

        status, _, body = request("GET", f"{base}/api/overview", token=viewer_token)
        overview = json.loads(body)
        assert status == 200 and overview["counts"]["production_models"] == 1
        assert overview["production_models"][0]["model"] == "fraud-detector"
        status, _, body = request("GET", f"{base}/api/models", token=viewer_token)
        assert status == 200 and json.loads(body)["items"][0]["name"] == "fraud-detector"
        status, _, body = request("GET", f"{base}/api/runs", token=viewer_token)
        assert status == 200 and json.loads(body)["total"] == 1
        status, _, body = request("GET", f"{base}/api/audit?limit=5", token=viewer_token)
        assert status == 200 and json.loads(body)["items"]
        status, _, body = request("GET", f"{base}/api/card/fraud-detector", token=viewer_token)
        card = json.loads(body)["markdown"]
        assert status == 200 and "# Model Card" in card and "pr_auc" in card
        status, _, body = request("GET", f"{base}/api/lineage/fraud-detector", token=viewer_token)
        lineage = json.loads(body)
        assert status == 200 and any(node["type"] == "dataset" for node in lineage["nodes"])
        status, _, body = request("GET", f"{base}/metrics", token=viewer_token)
        assert (
            status == 200
            and "modelgate_tool_calls_total" in body
            and "modelgate_http_requests_total" in body
        )
        status, _, body = request("GET", f"{base}/api/runs?limit=bad", token=viewer_token)
        assert status == 422
        status, _, body = request("GET", f"{base}/api/card/unknown-model", token=viewer_token)
        assert status == 404 and json.loads(body)["code"] == "not_found"

        # Viewer role over MCP is rejected for mutations but can read.
        async with Client(f"{base}/mcp", auth=BearerAuth(viewer_token)) as viewer_client:
            denied = await viewer_client.call_tool(
                "register_dataset", {"name": "denied", "sha256": "a" * 64}
            )
            assert denied.is_error is True
            assert "forbidden" in "".join(item.text for item in denied.content)
            runs = await call_tool(viewer_client, "list_runs")
            assert runs["total"] == 1


async def test_http_rejects_invalid_bearer_for_mcp(settings, service, admin_token):
    with running_http_server(settings) as base:
        with pytest.raises(Exception):  # noqa: B017 - SDK wraps the handshake failure
            async with Client(f"{base}/mcp", auth=BearerAuth("mg_invalid_token_000")) as client:
                await client.list_tools()


async def test_demo_workflow_script_registers_two_models(settings, service, admin_token):
    with running_http_server(settings) as base:
        env = {
            **os.environ,
            "MODELGATE_URL": f"{base}/mcp",
            "MODELGATE_TOKEN": admin_token,
            "PYTHONUTF8": "1",
        }
        result = subprocess.run(
            [sys.executable, str(REPO / "examples" / "demo_workflow.py")],
            cwd=str(REPO),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert '"model_count": 2' in result.stdout
        assert "fraud-detector v1" in result.stdout
        assert "house-price-prediction v1" in result.stdout
        status, _, body = request("GET", f"{base}/api/models", token=admin_token)
        assert status == 200
        names = {item["name"] for item in json.loads(body)["items"]}
        assert names == {"fraud-detector", "house-price-prediction"}
        status, _, body = request("GET", f"{base}/api/overview", token=admin_token)
        overview = json.loads(body)
        assert status == 200
        assert overview["counts"]["models"] == 2
        assert overview["counts"]["production_models"] == 2
        assert overview["counts"]["datasets"] == 2
        assert overview["counts"]["runs"] == 2
        assert overview["counts"]["evaluations"] == 2
        assert overview["counts"]["policies"] == 2
        assert {item["model"] for item in overview["production_models"]} == {
            "fraud-detector",
            "house-price-prediction",
        }
        status, _, body = request(
            "GET", f"{base}/api/card/house-price-prediction", token=admin_token
        )
        card = json.loads(body)["markdown"]
        assert status == 200
        assert "# Model Card" in card and "house-price-prediction v1" in card
        assert "rmse" in card.lower() and "25,282" in card
        status, _, body = request(
            "GET", f"{base}/api/lineage/house-price-prediction", token=admin_token
        )
        lineage = json.loads(body)
        assert status == 200
        assert {node["type"] for node in lineage["nodes"]} >= {"dataset", "run", "model_version"}
        status, _, body = request("GET", f"{base}/api/policies", token=admin_token)
        policies = {item["name"] for item in json.loads(body)["items"]}
        assert status == 200 and {"prod-gate", "house-prod-gate"} <= policies
        status, _, body = request("GET", f"{base}/api/runs?limit=10", token=admin_token)
        runs = json.loads(body)
        assert status == 200 and runs["total"] == 2
        assert {run["experiment"] for run in runs["items"]} == {
            "fraud-detection",
            "house-price-prediction",
        }
