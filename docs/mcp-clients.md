# Connecting MCP hosts to ModelGate

ModelGate supports **stdio** (local process) and **Streamable HTTP** (`/mcp`). Create tokens first:

```bash
modelgate init                         # bootstrap admin token (shown once)
modelgate token create --name agent --role operator
modelgate token create --name reviewer --role approver
```

## stdio (Claude Desktop / Cursor / Codex / custom agents)

Generic configuration:

```json
{
  "mcpServers": {
    "modelgate": {
      "command": "modelgate",
      "args": ["serve", "--transport", "stdio"],
      "env": {
        "MODELGATE_DATA_DIR": "/absolute/path/to/data",
        "MODELGATE_DB_PATH": "/absolute/path/to/data/modelgate.db",
        "MODELGATE_ARTIFACT_DIR": "/absolute/path/to/data/artifacts",
        "MODELGATE_TOKEN": "mg_operator_or_admin_token"
      }
    }
  }
}
```

- **Claude Desktop**: add the `modelgate` entry under `mcpServers` in the Claude Desktop developer/config file, then restart the app.
- **Cursor**: add the entry to `.cursor/mcp.json` in the project (or the Cursor MCP settings UI) and reload MCP servers.
- **Codex / other MCP hosts**: use the host's stdio MCP server configuration with the same command/args/env shape. If the host does not inherit your shell PATH, use the absolute path to the `modelgate` executable.
- On Windows use forward slashes or escaped backslashes in JSON paths.

With no `MODELGATE_TOKEN`, stdio uses a local admin identity (trusted local mode). For role testing, set an operator/approver/viewer token.

## Streamable HTTP

```bash
modelgate serve --transport http --host 127.0.0.1 --port 8787
```

```json
{
  "mcpServers": {
    "modelgate": {
      "url": "http://127.0.0.1:8787/mcp",
      "headers": {
        "Authorization": "Bearer mg_operator_or_approver_token"
      }
    }
  }
}
```

Hosts that support HTTP MCP use the `url`/`headers` shape (or the equivalent UI fields). The endpoint is Streamable HTTP at `/mcp`; the dashboard is at `/ui/`.

For a public deployment put TLS and authentication-aware proxying in front, set `MODELGATE_ALLOWED_HOSTS` and `MODELGATE_ALLOWED_ORIGINS` to the public hostname, and keep tokens out of URLs and logs.

## Calling through the official Python client

```python
import asyncio, os
import httpx2
from mcp.client import Client

class BearerAuth(httpx2.Auth):
    def __init__(self, token): self.token = token
    def auth_flow(self, request):
        request.headers["Authorization"] = f"Bearer {self.token}"
        yield request

async def main():
    async with Client("http://127.0.0.1:8787/mcp", auth=BearerAuth(os.environ["MODELGATE_TOKEN"])) as client:
        print([tool.name for tool in (await client.list_tools()).tools])
        print(await client.call_tool("whoami", {}))

asyncio.run(main())
```

See [examples/demo_workflow.py](../examples/demo_workflow.py) for a complete dataset → run → audit → model → evaluation → policy → promotion workflow and expected output in the README.

## Recommended role split

| MCP host | Token role | Why |
|---|---|---|
| Coding/training agent | operator | Can record datasets/runs/models/evals and audits but cannot approve production. |
| Reviewer / human-in-the-loop agent | approver | Can inspect, create policies and promote only after gate checks pass. |
| Read-only assistant | viewer | Search, inspect cards/lineage/audit only. |
| Operator bootstrap | admin | Create tokens/export; use sparingly. |
