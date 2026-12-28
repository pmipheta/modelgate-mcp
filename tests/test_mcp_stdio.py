import sys
from pathlib import Path

import pytest
from mcp.client import Client
from mcp.client.stdio import StdioServerParameters

from tests.mcp_helpers import call_tool, run_governance_workflow

pytestmark = pytest.mark.integration

REPO = Path(__file__).resolve().parents[1]


def server_params(settings, token):
    env = {
        "MODELGATE_DATA_DIR": str(settings.data_dir),
        "MODELGATE_DB_PATH": str(settings.db_path),
        "MODELGATE_ARTIFACT_DIR": str(settings.artifact_dir),
        "MODELGATE_ARTIFACT_ROOTS": str(settings.allowed_artifact_roots[0]),
        "MODELGATE_HOST": "127.0.0.1",
        "MODELGATE_PORT": "8791",
        "MODELGATE_TOKEN": token,
        "PYTHONUTF8": "1",
    }
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "modelgate_mcp.cli", "serve", "--transport", "stdio"],
        env=env,
        cwd=str(REPO),
    )


async def test_stdio_end_to_end_workflow(settings, service, admin_token):
    async with Client(server_params(settings, admin_token)) as client:
        tools = {tool.name for tool in (await client.list_tools()).tools}
        for expected in (
            "register_dataset",
            "log_run",
            "audit_reproducibility",
            "register_model",
            "record_evaluation",
            "upsert_policy",
            "promotion_check",
            "promote_model",
            "get_lineage",
            "generate_model_card",
            "get_audit_log",
            "get_overview",
        ):
            assert expected in tools
        templates = await client.list_resource_templates()
        template_uris = {template.uri_template for template in templates.resource_templates}
        assert "modelgate://models/{name}/card" in template_uris
        prompts = {prompt.name for prompt in (await client.list_prompts()).prompts}
        assert {"promotion_review", "reproducibility_audit", "model_card_review"} <= prompts

        who = await call_tool(client, "whoami")
        assert who["name"] == "owner" and who["role"] == "admin"

        result = await run_governance_workflow(client)
        assert result["audit"]["passed"] is True
        assert result["check"]["passed"] is True
        assert result["promoted"]["decision"] == "approved"
        assert result["promoted"]["to_stage"] == "production"

        card_result = await client.call_tool(
            "generate_model_card", {"model": "fraud-detector", "version": 1}
        )
        card = (
            card_result.content[0].text
            if card_result.structured_content is None
            else str(card_result.structured_content)
        )
        assert "# Model Card" in card and "fraud-detector" in card

        resource = await client.read_resource("modelgate://models/fraud-detector/card")
        assert "# Model Card" in resource.contents[0].text
        run_resource = await client.read_resource(f"modelgate://runs/{result['run']['id']}")
        assert result["run"]["id"] in run_resource.contents[0].text

        prompt = await client.get_prompt(
            "promotion_review", {"model": "fraud-detector", "version": "1", "policy": "prod-gate"}
        )
        prompt_text = " ".join(getattr(message.content, "text", "") for message in prompt.messages)
        assert "promotion_check" in prompt_text and "fraud-detector" in prompt_text

        overview = await call_tool(client, "get_overview")
        assert overview["counts"]["production_models"] == 1
        audit = await call_tool(client, "get_audit_log", {"limit": 100})
        assert "promotion.approved" in [item["action"] for item in audit["items"]]

        missing = await client.call_tool("get_run", {"run_id": "run_missing"})
        assert missing.is_error is True
        assert "not_found" in "".join(getattr(item, "text", "") for item in missing.content)


async def test_stdio_viewer_is_denied_writes(settings, service, admin_token):
    raw = service.create_token("stdio-viewer-2", "viewer")["token"]
    async with Client(server_params(settings, raw)) as client:
        who = await call_tool(client, "whoami")
        assert who["role"] == "viewer"
        result = await client.call_tool(
            "register_dataset",
            {"name": "denied", "sha256": "a" * 64},
        )
        assert result.is_error is True
        text = "".join(getattr(item, "text", "") for item in result.content)
        assert "forbidden" in text
        datasets = await call_tool(client, "list_datasets")
        assert datasets["total"] == 0

    bad = service.create_token("bad", "operator")["token"]
    service.revoke_token(next(t["id"] for t in service.list_tokens() if t["name"] == "bad"))
    with pytest.raises(Exception):  # noqa: B017 - server rejects the revoked token at connect
        async with Client(server_params(settings, bad)) as client:
            await client.list_tools()
