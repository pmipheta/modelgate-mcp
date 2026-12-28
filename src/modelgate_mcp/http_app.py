from __future__ import annotations

from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.datastructures import Headers
from starlette.requests import Request
from starlette.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)

from modelgate_mcp import __version__
from modelgate_mcp.auth import Principal, current_principal, principal_var
from modelgate_mcp.config import Settings
from modelgate_mcp.dashboard import DASHBOARD_HTML
from modelgate_mcp.db import Database
from modelgate_mcp.errors import ModelGateError
from modelgate_mcp.mcp_server import build_mcp_server
from modelgate_mcp.metrics import MetricsRegistry
from modelgate_mcp.service import ModelGateService

PUBLIC_PATHS = frozenset({"/", "/healthz", "/readyz", "/version", "/ui", "/ui/", "/favicon.ico"})


def _group_path(path: str) -> str:
    if path.startswith("/api/"):
        return "/api/*"
    if path == "/mcp" or path.startswith("/mcp/"):
        return "/mcp"
    return path


class BearerAuthMiddleware:
    """Pure ASGI bearer auth: validates tokens before MCP/API processing and sets the principal."""

    def __init__(
        self,
        app: Any,
        *,
        service: ModelGateService,
        metrics: MetricsRegistry,
        metrics_public: bool = False,
        public_paths: frozenset[str] = PUBLIC_PATHS,
    ) -> None:
        self.app = app
        self.service = service
        self.metrics = metrics
        self.metrics_public = metrics_public
        self.public_paths = public_paths

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "/") or "/"
        method = scope.get("method", "GET")
        public = (
            path in self.public_paths
            or path.startswith("/ui/")
            or (path == "/metrics" and self.metrics_public)
        )
        principal: Principal | None = None
        if not public:
            headers = Headers(scope=scope)
            authorization = headers.get("authorization", "")
            raw = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
            principal = self.service.authenticate(raw) if raw else None
            if principal is None:
                response = JSONResponse(
                    {"error": "unauthorized", "detail": "A valid bearer token is required"},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
                await response(scope, receive, send)
                self.metrics.inc_http(method, _group_path(path), 401)
                return
        token = principal_var.set(principal) if principal is not None else None
        status_code = 500

        async def send_wrapper(message: dict[str, Any]) -> None:
            nonlocal status_code
            if message.get("type") == "http.response.start":
                status_code = int(message.get("status", 500))
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            if token is not None:
                principal_var.reset(token)
            self.metrics.inc_http(method, _group_path(path), status_code)


def _transport_security(settings: Settings) -> TransportSecuritySettings:
    if "*" in settings.allowed_hosts:
        return TransportSecuritySettings(enable_dns_rebinding_protection=False)
    hosts = list(settings.allowed_hosts) or [
        f"{settings.host}:{settings.port}",
        f"127.0.0.1:{settings.port}",
        f"localhost:{settings.port}",
    ]
    origins = list(settings.allowed_origins) or [f"http://{host}" for host in hosts]
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=hosts,
        allowed_origins=origins,
    )


def _api_error(exc: ModelGateError) -> JSONResponse:
    return JSONResponse(exc.to_dict(), status_code=exc.status_code)


def build_http_app(
    settings: Settings | None = None,
    *,
    service: ModelGateService | None = None,
    metrics: MetricsRegistry | None = None,
    mcp: MCPServer | None = None,
) -> Any:
    resolved = settings or Settings.from_env()
    resolved.ensure_directories()
    if service is None:
        database = Database(resolved.db_path)
        database.initialize()
        service = ModelGateService(database, resolved)
        service.ensure_initialized()
    metrics = metrics or MetricsRegistry()
    if mcp is None:
        mcp = build_mcp_server(service, metrics=metrics, default_principal=None)

    @mcp.custom_route("/healthz", methods=["GET"], include_in_schema=False)
    async def healthz(request: Request) -> Response:
        return JSONResponse({"status": "ok"})

    @mcp.custom_route("/readyz", methods=["GET"], include_in_schema=False)
    async def readyz(request: Request) -> Response:
        if service.db.health():
            return JSONResponse({"status": "ready"})
        return JSONResponse({"status": "not_ready"}, status_code=503)

    @mcp.custom_route("/version", methods=["GET"], include_in_schema=False)
    async def version(request: Request) -> Response:
        return JSONResponse({"name": "modelgate-mcp", "version": __version__})

    @mcp.custom_route("/metrics", methods=["GET"], include_in_schema=False)
    async def metrics_route(request: Request) -> Response:
        return PlainTextResponse(
            metrics.render(), media_type="text/plain; version=0.0.4; charset=utf-8"
        )

    @mcp.custom_route("/", methods=["GET"], include_in_schema=False)
    async def root(request: Request) -> Response:
        return RedirectResponse("/ui/", status_code=307)

    @mcp.custom_route("/ui", methods=["GET"], include_in_schema=False)
    @mcp.custom_route("/ui/", methods=["GET"], include_in_schema=False)
    async def ui(request: Request) -> Response:
        return HTMLResponse(DASHBOARD_HTML)

    @mcp.custom_route("/favicon.ico", methods=["GET"], include_in_schema=False)
    async def favicon(request: Request) -> Response:
        return Response(status_code=204)

    @mcp.custom_route("/api/overview", methods=["GET"])
    async def api_overview(request: Request) -> Response:
        try:
            return JSONResponse(service.get_overview(current_principal()))
        except ModelGateError as exc:
            return _api_error(exc)

    @mcp.custom_route("/api/models", methods=["GET"])
    async def api_models(request: Request) -> Response:
        try:
            return JSONResponse(service.list_models(current_principal()))
        except ModelGateError as exc:
            return _api_error(exc)

    @mcp.custom_route("/api/runs", methods=["GET"])
    async def api_runs(request: Request) -> Response:
        try:
            limit = int(request.query_params.get("limit", "20"))
            return JSONResponse(service.list_runs(current_principal(), limit=limit))
        except ValueError:
            return JSONResponse({"error": "limit must be an integer"}, status_code=422)
        except ModelGateError as exc:
            return _api_error(exc)

    @mcp.custom_route("/api/audit", methods=["GET"])
    async def api_audit(request: Request) -> Response:
        try:
            limit = int(request.query_params.get("limit", "50"))
            return JSONResponse(service.get_audit_log(current_principal(), limit=limit))
        except ValueError:
            return JSONResponse({"error": "limit must be an integer"}, status_code=422)
        except ModelGateError as exc:
            return _api_error(exc)

    @mcp.custom_route("/api/policies", methods=["GET"])
    async def api_policies(request: Request) -> Response:
        try:
            return JSONResponse(service.list_policies(current_principal()))
        except ModelGateError as exc:
            return _api_error(exc)

    @mcp.custom_route("/api/card/{model}", methods=["GET"])
    async def api_card(request: Request) -> Response:
        try:
            raw_version = request.query_params.get("version")
            version = int(raw_version) if raw_version else None
            markdown = service.generate_model_card(
                current_principal(), request.path_params["model"], version
            )
            return JSONResponse({"markdown": markdown})
        except ValueError:
            return JSONResponse({"error": "version must be an integer"}, status_code=422)
        except ModelGateError as exc:
            return _api_error(exc)

    @mcp.custom_route("/api/lineage/{model}", methods=["GET"])
    async def api_lineage(request: Request) -> Response:
        try:
            raw_version = request.query_params.get("version")
            version = int(raw_version) if raw_version else None
            return JSONResponse(
                service.get_lineage(current_principal(), request.path_params["model"], version)
            )
        except ValueError:
            return JSONResponse({"error": "version must be an integer"}, status_code=422)
        except ModelGateError as exc:
            return _api_error(exc)

    app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        transport_security=_transport_security(resolved),
        host=resolved.host,
    )
    app.add_middleware(
        BearerAuthMiddleware,
        service=service,
        metrics=metrics,
        metrics_public=resolved.metrics_public,
    )
    return app
