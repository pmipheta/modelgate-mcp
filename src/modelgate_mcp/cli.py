from __future__ import annotations

import asyncio
import json
import os
from dataclasses import replace
from pathlib import Path
from typing import Any

import typer

from modelgate_mcp import __version__
from modelgate_mcp.auth import Principal
from modelgate_mcp.config import Settings
from modelgate_mcp.db import Database
from modelgate_mcp.errors import ModelGateError
from modelgate_mcp.http_app import build_http_app
from modelgate_mcp.mcp_server import build_mcp_server
from modelgate_mcp.service import ModelGateService

app = typer.Typer(
    add_completion=False, no_args_is_help=True, help="ModelGate MCP: ML governance & provenance."
)
token_app = typer.Typer(help="Create, list and revoke bearer tokens.", no_args_is_help=True)
app.add_typer(token_app, name="token")


def _settings() -> Settings:
    return Settings.from_env()


def _service(settings: Settings | None = None) -> ModelGateService:
    resolved = settings or _settings()
    resolved.ensure_directories()
    database = Database(resolved.db_path)
    database.initialize()
    service = ModelGateService(database, resolved)
    service.ensure_initialized()
    return service


def _emit(value: Any) -> None:
    typer.echo(json.dumps(value, indent=2, ensure_ascii=False, default=str))


def _fail(message: str) -> None:
    typer.echo(f"error: {message}", err=True)
    raise typer.Exit(2)


@app.command("version")
def version_command() -> None:
    """Print the ModelGate MCP version."""
    typer.echo(f"modelgate {__version__}")


@app.command("init")
def init_command(
    admin_name: str = typer.Option(
        "owner", "--admin-name", help="Name of the bootstrap admin token"
    ),
    role: str = typer.Option("admin", "--role", help="Role for the bootstrap token"),
    no_token: bool = typer.Option(
        False, "--no-token", help="Only create the database, do not create a token"
    ),
) -> None:
    """Initialize the ledger and (unless --no-token) create a bootstrap bearer token shown once."""
    settings = _settings()
    service = _service(settings)
    result: dict[str, Any] = {
        "db_path": str(settings.db_path),
        "artifact_dir": str(settings.artifact_dir),
        "allowed_artifact_roots": [str(path) for path in settings.allowed_artifact_roots],
    }
    if not no_token:
        try:
            token = service.create_token(admin_name, role)
        except ModelGateError as exc:
            _fail(f"{exc.code}: {exc.message}")
        result["token"] = token
        result["warning"] = "Store this token now; only its hash is kept in the ledger."
    _emit(result)


@token_app.command("create")
def token_create_command(
    name: str = typer.Option(..., "--name", help="Human-readable token name"),
    role: str = typer.Option("viewer", "--role", help="viewer | operator | approver | admin"),
) -> None:
    """Create a bearer token. The raw token is printed once."""
    service = _service()
    try:
        token = service.create_token(name, role)
    except ModelGateError as exc:
        _fail(f"{exc.code}: {exc.message}")
    typer.echo(json.dumps(token, indent=2, ensure_ascii=False))
    typer.echo("Store this token now; only its hash is kept in the ledger.", err=True)


@token_app.command("list")
def token_list_command() -> None:
    """List token metadata (hashes and raw tokens are never shown)."""
    _emit(_service().list_tokens())


@token_app.command("revoke")
def token_revoke_command(
    token_id: str = typer.Argument(..., help="Token id, e.g. tok_..."),
) -> None:
    """Revoke a bearer token."""
    service = _service()
    try:
        _emit(service.revoke_token(token_id))
    except ModelGateError as exc:
        _fail(f"{exc.code}: {exc.message}")


@app.command("serve")
def serve_command(
    transport: str = typer.Option("stdio", "--transport", help="stdio or http"),
    host: str | None = typer.Option(
        None, "--host", help="HTTP bind host (default from MODELGATE_HOST)"
    ),
    port: int | None = typer.Option(None, "--port", help="HTTP port (default from MODELGATE_PORT)"),
) -> None:
    """Run the MCP server over stdio or Streamable HTTP (/mcp)."""
    settings = _settings()
    if host is not None or port is not None:
        settings = replace(
            settings, host=host or settings.host, port=port or settings.port
        ).validate()
    service = _service(settings)
    if transport == "stdio":
        raw = os.environ.get("MODELGATE_TOKEN", "").strip()
        if raw:
            principal = service.authenticate(raw)
            if principal is None:
                _fail("MODELGATE_TOKEN is not a valid active token")
        else:
            principal = Principal(token_id="local", name="local-admin", role="admin")
        mcp = build_mcp_server(service, default_principal=principal)
        try:
            asyncio.run(mcp.run_stdio_async())
        except KeyboardInterrupt:
            return
        return
    if transport != "http":
        _fail("transport must be stdio or http")
    if not service.list_tokens():
        _fail(
            "no API tokens exist; run 'modelgate init' or 'modelgate token create --name owner --role admin' first"
        )
    import uvicorn

    http_app = build_http_app(settings=settings, service=service)
    uvicorn.run(
        http_app, host=settings.host, port=settings.port, log_level=settings.log_level.lower()
    )


@app.command("doctor")
def doctor_command() -> None:
    """Check ledger health, settings, token count and artifact roots."""
    settings = _settings()
    result: dict[str, Any] = {
        "db_path": str(settings.db_path),
        "artifact_dir": str(settings.artifact_dir),
        "allowed_artifact_roots": [str(path) for path in settings.allowed_artifact_roots],
        "host": settings.host,
        "port": settings.port,
        "mcp_url": f"http://{settings.host}:{settings.port}/mcp",
    }
    if not settings.db_path.exists():
        result["initialized"] = False
        result["hint"] = "Run 'modelgate init' first."
        _emit(result)
        raise typer.Exit(1)
    database = Database(settings.db_path)
    healthy = database.health()
    result["healthy"] = healthy
    service = _service(settings)
    result["token_count"] = len(service.list_tokens())
    with database.read() as connection:
        for table in (
            "datasets",
            "runs",
            "models",
            "model_versions",
            "evaluations",
            "policies",
            "promotion_events",
            "audit_events",
        ):
            result[table] = connection.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
    _emit(result)
    if not healthy:
        raise typer.Exit(1)


@app.command("export")
def export_command(
    output: Path | None = typer.Option(
        None, "--output", "-o", help="Write the JSON export to this file"
    ),
) -> None:
    """Export the ledger (admin token via MODELGATE_TOKEN)."""
    service = _service()
    raw = os.environ.get("MODELGATE_TOKEN", "").strip()
    principal = service.authenticate(raw) if raw else None
    if principal is None:
        _fail("a valid admin token is required in MODELGATE_TOKEN")
    try:
        data = service.export_ledger(principal)
    except ModelGateError as exc:
        _fail(f"{exc.code}: {exc.message}")
    text = json.dumps(data, indent=2, ensure_ascii=False, default=str)
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text, encoding="utf-8")
        typer.echo(f"exported ledger to {output}")
    else:
        typer.echo(text)


@app.command("demo")
def demo_command() -> None:
    """Print MCP client config snippets and the recommended workflow."""
    settings = _settings()
    env = {
        "MODELGATE_DB_PATH": str(settings.db_path),
        "MODELGATE_ARTIFACT_DIR": str(settings.artifact_dir),
        "MODELGATE_TOKEN": "<token from: modelgate token create --name <name> --role operator>",
    }
    stdio = {
        "mcpServers": {
            "modelgate": {
                "command": "modelgate",
                "args": ["serve", "--transport", "stdio"],
                "env": {
                    "MODELGATE_DB_PATH": env["MODELGATE_DB_PATH"],
                    "MODELGATE_TOKEN": env["MODELGATE_TOKEN"],
                },
            }
        }
    }
    remote = {
        "mcpServers": {
            "modelgate": {
                "url": f"http://{settings.host}:{settings.port}/mcp",
                "headers": {"Authorization": "Bearer <token>"},
            }
        }
    }
    typer.echo("1) modelgate init   (create ledger + admin token shown once)")
    typer.echo("2) modelgate token create --name agent --role operator")
    typer.echo("3) modelgate serve --transport stdio   (or --transport http)")
    typer.echo(
        "4) In an MCP host, use the config below. Workflow: register_dataset -> log_run -> register_model -> record_evaluation -> audit_reproducibility -> promotion_check -> promote_model (approver)."
    )
    typer.echo("")
    typer.echo("# stdio")
    _emit(stdio)
    typer.echo("# Streamable HTTP")
    _emit(remote)
    typer.echo("Environment for the stdio server:")
    _emit(env)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
