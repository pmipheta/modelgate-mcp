from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ResourceError, ResourceNotFoundError, ToolError

from modelgate_mcp import __version__
from modelgate_mcp.auth import Principal, current_principal
from modelgate_mcp.errors import ModelGateError, NotFoundError
from modelgate_mcp.metrics import MetricsRegistry
from modelgate_mcp.service import ModelGateService

INSTRUCTIONS = """ModelGate is an auditable governance ledger for ML work.
Typical workflow:
1. register_dataset for each dataset snapshot (or let the server fingerprint an allowed local file).
2. log_run with the dataset refs, params, metrics, code_version, env_hash and manifest.
3. register_model for the candidate (optionally linked to a run and artifact SHA-256).
4. record_evaluation for a model version and dataset.
5. audit_reproducibility for the source run before trusting a rerun.
6. upsert_policy (approver role), promotion_check, then promote_model (approver role).
Reads are available to viewer+ roles; writes need operator+; gate policies and production
promotion need approver+; tokens are managed with the CLI. Never fabricate metric values:
record what an experiment or evaluation actually produced.
"""


def _json_text(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False, default=str)


def build_mcp_server(
    service: ModelGateService,
    *,
    default_principal: Principal | None = None,
    metrics: MetricsRegistry | None = None,
    register_http_routes: bool = False,
) -> MCPServer:
    metrics = metrics or MetricsRegistry()
    mcp = MCPServer(
        name="modelgate-mcp",
        title="ModelGate MCP",
        description="Governance and provenance control plane for AI/ML workflows",
        instructions=INSTRUCTIONS,
        version=__version__,
        website_url="https://github.com/pmipheta/modelgate-mcp",
    )

    def actor() -> Principal:
        principal = current_principal() or default_principal
        if principal is None:
            raise ToolError("unauthorized: a valid bearer token is required")
        return principal

    def role_label() -> str:
        principal = current_principal() or default_principal
        return principal.role if principal is not None else "none"

    def invoke(method: str, *args: Any, **kwargs: Any) -> Any:
        principal = actor()
        return getattr(service, method)(principal, *args, **kwargs)

    def call(name: str, method: str, *args: Any, **kwargs: Any) -> Any:
        try:
            result = invoke(method, *args, **kwargs)
        except ModelGateError as exc:
            metrics.inc_tool(name, role_label(), False)
            detail = f"{exc.code}: {exc.message}"
            if exc.details is not None:
                detail += " | details=" + json.dumps(
                    exc.details, ensure_ascii=False, default=str, sort_keys=True
                )
            raise ToolError(detail) from exc
        except ToolError:
            metrics.inc_tool(name, role_label(), False)
            raise
        except Exception:
            metrics.inc_tool(name, role_label(), False)
            raise
        metrics.inc_tool(name, role_label(), True)
        return result

    # ------------------------------------------------------------------ tools
    @mcp.tool()
    def whoami() -> dict[str, Any]:
        """Return the authenticated token name, role and token id."""
        return call("whoami", "whoami")

    @mcp.tool()
    def register_dataset(
        name: str,
        version: str = "1.0.0",
        uri: str = "",
        description: str = "",
        sha256: str | None = None,
        bytes: int | None = None,
        row_count: int | None = None,
        schema: list[dict[str, Any]] | None = None,
        tags: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
        fingerprint_path: str | None = None,
    ) -> dict[str, Any]:
        """Register an immutable dataset snapshot. Provide sha256 or an allowed local fingerprint_path (CSV/TSV/JSONL schema + row count are inferred). Requires operator role."""
        return call(
            "register_dataset",
            "register_dataset",
            name,
            version,
            uri=uri,
            description=description,
            sha256=sha256,
            bytes=bytes,
            row_count=row_count,
            schema=schema,
            tags=tags,
            metadata=metadata,
            fingerprint_path=fingerprint_path,
        )

    @mcp.tool()
    def list_datasets(query: str | None = None, limit: int = 20, offset: int = 0) -> dict[str, Any]:
        """List dataset snapshots, optionally filtered by name, description or tags."""
        return call("list_datasets", "list_datasets", query=query, limit=limit, offset=offset)

    @mcp.tool()
    def get_dataset(dataset: str) -> dict[str, Any]:
        """Get a dataset by id, name@version, or latest name."""
        return call("get_dataset", "get_dataset", dataset)

    @mcp.tool()
    def log_run(
        experiment: str,
        name: str,
        dataset_refs: list[str] | None = None,
        params: dict[str, Any] | None = None,
        metrics: dict[str, float] | None = None,
        code_version: str = "",
        env_hash: str = "",
        manifest: dict[str, Any] | None = None,
        notes: str = "",
    ) -> dict[str, Any]:
        """Log an experiment run with dataset refs, params, finite numeric metrics, code version, environment hash and a canonical manifest. Requires operator role."""
        return call(
            "log_run",
            "log_run",
            experiment,
            name,
            dataset_refs=dataset_refs,
            params=params,
            metrics=metrics,
            code_version=code_version,
            env_hash=env_hash,
            manifest=manifest,
            notes=notes,
        )

    @mcp.tool()
    def list_runs(
        experiment: str | None = None, limit: int = 20, offset: int = 0
    ) -> dict[str, Any]:
        """List logged runs (most recent first), optionally filtered by experiment."""
        return call("list_runs", "list_runs", experiment=experiment, limit=limit, offset=offset)

    @mcp.tool()
    def get_run(run_id: str) -> dict[str, Any]:
        """Get a run by id, including params, metrics and manifest."""
        return call("get_run", "get_run", run_id)

    @mcp.tool()
    def compare_runs(run_a: str, run_b: str) -> dict[str, Any]:
        """Compare two runs: param/metric deltas plus code, environment and dataset hash matches."""
        return call("compare_runs", "compare_runs", run_a, run_b)

    @mcp.tool()
    def audit_reproducibility(run_id: str, candidate_manifest: dict[str, Any]) -> dict[str, Any]:
        """Compare a candidate manifest (datasets mapping/list of id+sha256, code_version, env_hash, params) against a recorded run and persist a pass/fail audit. Requires operator role."""
        return call("audit_reproducibility", "audit_reproducibility", run_id, candidate_manifest)

    @mcp.tool()
    def get_latest_reproducibility_audit(run_id: str) -> dict[str, Any]:
        """Return the latest reproducibility audit for a run."""
        return call("get_latest_reproducibility_audit", "get_latest_reproducibility_audit", run_id)

    @mcp.tool()
    def register_model(
        name: str,
        task: str,
        description: str = "",
        run_id: str | None = None,
        artifact_uri: str = "",
        artifact_sha256: str = "",
        framework: str = "",
        notes: str = "",
    ) -> dict[str, Any]:
        """Register a new immutable candidate model version linked to a run/artifact. Requires operator role."""
        return call(
            "register_model",
            "register_model",
            name,
            task,
            description=description,
            run_id=run_id,
            artifact_uri=artifact_uri,
            artifact_sha256=artifact_sha256,
            framework=framework,
            notes=notes,
        )

    @mcp.tool()
    def list_models() -> dict[str, Any]:
        """List models with their latest version and promotion stage."""
        return call("list_models", "list_models")

    @mcp.tool()
    def get_model(model: str, version: int | None = None) -> dict[str, Any]:
        """Get a model and its versions (latest when version is omitted)."""
        return call("get_model", "get_model", model, version)

    @mcp.tool()
    def record_evaluation(
        model: str,
        metrics: dict[str, float],
        version: int | None = None,
        dataset_ref: str | None = None,
        evaluator: str = "",
        report_text: str = "",
        report_uri: str = "",
        report_sha256: str = "",
        notes: str = "",
    ) -> dict[str, Any]:
        """Record evaluation metrics and an optional report for a model version and dataset. Requires operator role."""
        return call(
            "record_evaluation",
            "record_evaluation",
            model,
            version,
            dataset_ref=dataset_ref,
            metrics=metrics,
            evaluator=evaluator,
            report_text=report_text,
            report_uri=report_uri,
            report_sha256=report_sha256,
            notes=notes,
        )

    @mcp.tool()
    def list_evaluations(
        model: str | None = None,
        version: int | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        """List evaluations, optionally for one model version."""
        return call(
            "list_evaluations",
            "list_evaluations",
            model=model,
            version=version,
            limit=limit,
            offset=offset,
        )

    @mcp.tool()
    def upsert_policy(name: str, rules: dict[str, Any], description: str = "") -> dict[str, Any]:
        """Create or replace a promotion policy. Rules: required_metrics, min_metrics, max_metrics, require_evaluation, require_reproducibility, require_artifact_sha256. Requires approver role."""
        return call("upsert_policy", "upsert_policy", name, rules, description)

    @mcp.tool()
    def get_policy(name: str) -> dict[str, Any]:
        """Get a promotion policy by name."""
        return call("get_policy", "get_policy", name)

    @mcp.tool()
    def list_policies() -> dict[str, Any]:
        """List all promotion policies."""
        return call("list_policies", "list_policies")

    @mcp.tool()
    def promotion_check(
        model: str, version: int | None = None, policy: str = "default"
    ) -> dict[str, Any]:
        """Evaluate all gate checks for a model version against a policy. Read-only; does not promote."""
        return call("promotion_check", "promotion_check", model, version, policy)

    @mcp.tool()
    def promote_model(
        model: str,
        version: int,
        policy: str = "default",
        approval_note: str = "",
    ) -> dict[str, Any]:
        """Promote an explicitly pinned model version to production if its policy gate passes. Records rejections too. Requires approver role."""
        return call("promote_model", "promote_model", model, version, policy, approval_note)

    @mcp.tool()
    def list_promotions(
        model: str | None = None,
        version: int | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        """List promotion and archival decisions, optionally filtered by model version."""
        return call(
            "list_promotions",
            "list_promotions",
            model=model,
            version=version,
            limit=limit,
            offset=offset,
        )

    @mcp.tool()
    def get_lineage(model: str, version: int | None = None) -> dict[str, Any]:
        """Return the lineage graph (nodes and edges) for a model version: datasets to runs to model version to evaluations and promotions."""
        return call("get_lineage", "get_lineage", model, version)

    @mcp.tool()
    def generate_model_card(model: str, version: int | None = None) -> str:
        """Generate a Markdown model card from ledger metadata (datasets, experiment, evaluations, promotions, limitations)."""
        return call("generate_model_card", "generate_model_card", model, version)

    @mcp.tool()
    def search(query: str, kind: str | None = None, limit: int = 20) -> dict[str, Any]:
        """Search datasets, runs and models by name, description, tags or notes. kind may be dataset, run or model."""
        return call("search", "search", query, kind, limit)

    @mcp.tool()
    def get_audit_log(
        action: str | None = None, limit: int = 50, offset: int = 0
    ) -> dict[str, Any]:
        """Read the append-only audit trail, optionally filtered by action name."""
        return call("get_audit_log", "get_audit_log", action=action, limit=limit, offset=offset)

    @mcp.tool()
    def get_overview() -> dict[str, Any]:
        """Return ledger counts, production models, recent runs, recent promotions and recent audit events."""
        return call("get_overview", "get_overview")

    # -------------------------------------------------------------- resources
    def resource(fn: Callable[[], Any], *, json_result: bool = True) -> str:
        try:
            value = fn()
        except NotFoundError as exc:
            raise ResourceNotFoundError(str(exc)) from exc
        except ModelGateError as exc:
            raise ResourceError(f"{exc.code}: {exc.message}") from exc
        if isinstance(value, str):
            return value
        if json_result:
            return _json_text(value)
        return str(value)

    @mcp.resource(
        "modelgate://models",
        name="models",
        description="Models with latest versions and stages",
        mime_type="application/json",
    )
    def models_resource() -> str:
        return resource(lambda: invoke("list_models"))

    @mcp.resource(
        "modelgate://models/{name}",
        name="model",
        description="A model and all of its versions",
        mime_type="application/json",
    )
    def model_resource(name: str) -> str:
        return resource(lambda: invoke("get_model", name))

    @mcp.resource(
        "modelgate://models/{name}/card",
        name="model-card",
        description="Markdown model card for the latest model version",
        mime_type="text/markdown",
    )
    def model_card_resource(name: str) -> str:
        return resource(lambda: invoke("generate_model_card", name), json_result=False)

    @mcp.resource(
        "modelgate://runs/{run_id}",
        name="run",
        description="A logged experiment run",
        mime_type="application/json",
    )
    def run_resource(run_id: str) -> str:
        return resource(lambda: invoke("get_run", run_id))

    @mcp.resource(
        "modelgate://datasets/{dataset_id}",
        name="dataset",
        description="A dataset snapshot",
        mime_type="application/json",
    )
    def dataset_resource(dataset_id: str) -> str:
        return resource(lambda: invoke("get_dataset", dataset_id))

    @mcp.resource(
        "modelgate://policies",
        name="policies",
        description="Promotion policies",
        mime_type="application/json",
    )
    def policies_resource() -> str:
        return resource(lambda: invoke("list_policies"))

    @mcp.resource(
        "modelgate://audit",
        name="audit",
        description="Recent audit trail entries",
        mime_type="application/json",
    )
    def audit_resource() -> str:
        return resource(lambda: invoke("get_audit_log", limit=50))

    # ---------------------------------------------------------------- prompts
    @mcp.prompt(
        name="promotion_review",
        description="Guide an agent through a policy-gated promotion review",
    )
    def promotion_review(model: str, version: str = "", policy: str = "default") -> str:
        version_arg = int(version) if version.strip().isdigit() else None
        return (
            f"You are reviewing whether to promote model '{model}'"
            + (f" v{version_arg}" if version_arg is not None else "")
            + f" to production using policy '{policy}'.\n"
            "Do not promote yet. Steps:\n"
            f"1. Call promotion_check(model='{model}', version={version_arg}, policy='{policy}') and list every failed check.\n"
            f"2. Read resource modelgate://models/{model}/card and call get_lineage('{model}', {version_arg}).\n"
            "3. Inspect list_evaluations and get_run for the source run; confirm the metrics are from a real held-out evaluation.\n"
            "4. If require_reproducibility is set, verify get_latest_reproducibility_audit(...).passed is true; otherwise ask for a rerun audit.\n"
            "5. Summarize evidence, risks, missing evidence and a clear approve/reject recommendation for an approver. "
            "Never tell the user to bypass the gate or invent metrics."
        )

    @mcp.prompt(
        name="reproducibility_audit",
        description="Guide an agent through a reproducibility audit for a run",
    )
    def reproducibility_audit(run_id: str) -> str:
        return (
            f"Audit reproducibility for run '{run_id}'.\n"
            f"1. Call get_run('{run_id}') and list its datasets, params, code_version, env_hash and manifest.\n"
            "2. Obtain the candidate rerun's dataset SHA-256 map, code_version, env_hash and params from the user/rerun.\n"
            "3. Call audit_reproducibility with candidate_manifest={'datasets': {id: sha256}, 'code_version': ..., 'env_hash': ..., 'params': ...}.\n"
            "4. Report each check and the overall passed flag; if it fails, list exact expected vs actual differences.\n"
            "Re-run with compare_runs if useful. Do not edit historical runs or relax the audit silently."
        )

    @mcp.prompt(
        name="model_card_review",
        description="Guide an agent through reviewing a generated model card",
    )
    def model_card_review(model: str, version: str = "") -> str:
        version_arg = int(version) if version.strip().isdigit() else None
        return (
            f"Review the model card for '{model}'"
            + (f" v{version_arg}" if version_arg is not None else "")
            + ".\n"
            f"Read resource modelgate://models/{model}/card, then call get_lineage('{model}', {version_arg}) and list_evaluations.\n"
            "Check that the card's datasets, metrics and promotion claims match the ledger. Flag missing intended-use "
            "details, missing limitations, stale evaluations, or unverified artifact hashes. Do not edit the ledger in this prompt."
        )

    return mcp
