# ModelGate MCP architecture

ModelGate separates **protocol**, **domain rules**, **persistence** and **presentation**. MCP tool/resource/prompt functions are thin adapters; every rule lives in `ModelGateService`; every durable fact lives in SQLite.

```mermaid
flowchart TB
    subgraph Hosts["MCP hosts / clients"]
      H1["stdio host<br/>Claude Desktop, Cursor, Codex, custom"]
      H2["Remote client<br/>Streamable HTTP + Bearer"]
    end
    subgraph Server["modelgate-mcp process"]
      MCP["MCPServer 2.x<br/>26 tools • 7 resources • 3 prompts"]
      HTTP["Streamable HTTP /mcp<br/>BearerAuthMiddleware"]
      API["/api read-only dashboard endpoints"]
      CLI["CLI: init / token / serve / doctor / export"]
      SVC["ModelGateService<br/>validation, RBAC, canonical JSON, gates, lineage, cards"]
      ARTS["artifacts.py<br/>safe roots, streaming SHA-256, CSV/TSV/JSONL profile"]
      MET["MetricsRegistry<br/>Prometheus text counters"]
    end
    DB[("SQLite WAL ledger<br/>schema v1")]
    FS["Configured artifact roots"]
    H1 <-->|"JSON-RPC over stdio"| MCP
    H2 <-->|"JSON-RPC over HTTP"| HTTP
    HTTP --> MCP
    HTTP --> API
    HTTP --> MET
    MCP --> SVC
    API --> SVC
    CLI --> SVC
    SVC --> DB
    SVC --> ARTS
    ARTS --> FS
```

## Request path

### Tools (MCP)

1. Host sends `tools/call` (stdio or HTTP `POST /mcp`).
2. HTTP: `BearerAuthMiddleware` validates `Authorization: Bearer mg_...` against the SHA-256 token hash in `api_tokens`, sets a request-scoped `Principal` contextvar, and rejects missing/invalid tokens with `401` plus `WWW-Authenticate: Bearer` before MCP processing.
3. The tool adapter resolves the actor (request principal, or `default_principal` for stdio), calls the matching `ModelGateService` method, and records `modelgate_tool_calls_total{tool,role,outcome}`.
4. Service validates inputs, enforces role rank (`viewer < operator < approver < admin`), executes one transaction/read and returns plain dicts/strings.
5. Anticipated domain errors (`ModelGateError` subclasses) become MCP tool errors (`is_error=true` with `code: message`) instead of crashes. Unexpected errors are surfaced by the SDK as generic tool failures and logged.

### Resources

Seven resources are registered: three static (`models`, `policies`, `audit`) and four URI templates (`models/{name}`, `models/{name}/card`, `runs/{run_id}`, `datasets/{dataset_id}`). Missing entities raise `ResourceNotFoundError`; other domain errors raise `ResourceError`. Resource reads use the same RBAC as tools (viewer+).

### Prompts

`promotion_review`, `reproducibility_audit` and `model_card_review` return instructions that make the model call the real read tools/resources, report failed checks, and never invent evidence or bypass a gate. They do not mutate the ledger.

### Dashboard

`/ui/` is a static, no-build HTML/CSS/JS page served by the same Starlette app. The entered token is kept in `sessionStorage` and sent as `Authorization: Bearer ...` to read-only JSON APIs (`/api/overview`, `/api/models`, `/api/runs`, `/api/audit?limit=...`, `/api/policies`, `/api/card/{model}`, `/api/lineage/{model}`). The HTML itself is public; API data is not. All DOM insertion uses `textContent`/DOM nodes (no backend `innerHTML`).

## Persistence

SQLite file at `MODELGATE_DB_PATH` (default `data/modelgate.db`), opened with WAL journal, `foreign_keys=ON`, `busy_timeout=30000` and `isolation_level=None`. Each connection is short-lived. Writes use `BEGIN IMMEDIATE` so check-then-insert invariants are atomic across threads/processes. Reads use a plain connection. Schema version is stored in `PRAGMA user_version` (currently 1); opening a newer schema raises a clear error.

Tables:

| Table | Purpose |
|---|---|
| `api_tokens` | id, name, role, SHA-256 token hash (unique), prefix, created/last-used/revoked timestamps |
| `datasets` | immutable `(name,version)` snapshots with URI, SHA-256, bytes, row count, schema, tags, metadata |
| `runs` | experiment/name, code version, env hash, dataset IDs, params, metrics, manifest, canonical manifest hash |
| `repro_audits` | run id, candidate manifest, pass/fail, per-check expected/actual values |
| `models` / `model_versions` | model identity and immutable versions linked to a run and artifact hash, current stage |
| `evaluations` | model version, dataset, metrics, evaluator, report text/URI/SHA-256, notes |
| `policies` | named JSON rules and description |
| `promotion_events` | every approved/rejected promotion and auto-archive, with checks, policy, approver and note |
| `audit_events` | append-only actor/role/action/entity/details/timestamp trail |

All timestamps are epoch seconds internally and ISO-8601 UTC strings in API output. JSON payloads are stored canonicalized with sorted keys and no NaN/Infinity; canonical size is bounded to 256,000 bytes; metrics are bounded to 100 finite numeric entries; pages are bounded by `MODELGATE_MAX_PAGE_SIZE`.

## Domain rules

### Datasets and artifacts

`register_dataset` requires either `sha256` or `fingerprint_path`. Fingerprinting resolves the path with symlink resolution and only accepts files under `MODELGATE_ARTIFACT_ROOTS`; it streams SHA-256 in 1 MiB chunks, enforces `MODELGATE_MAX_ARTIFACT_BYTES`, and infers schema + row count for CSV/TSV (header + up to 200 sample rows, nullable flags) and JSONL (keys union, types, nullable backfill for absent keys). Other suffixes are hashed as `binary`. `(name, version)` is unique; duplicates are `409 Conflict`.

### Runs and reproducibility

`log_run` resolves dataset refs (id, `name@version`, or latest name) and stores canonical params/metrics/manifest. The manifest hash is SHA-256 of canonical JSON over `{code_version, env_hash, datasets:[{id,name,version,sha256}], params}`.

`compare_runs` reports added/removed/changed params and metrics (delta + percent), dataset hash changes, and code/env/params/dataset/manifest equality flags.

`audit_reproducibility` accepts a candidate manifest with `datasets` as either `{dataset_id: sha256}` or `[{id, sha256}]`, plus `code_version`, `env_hash`, `params`. It compares all four against the recorded run, stores per-check expected/actual values, and persists a pass/fail audit. The check is metadata-based evidence, not a proof of statistical equivalence.

### Models, evaluations and gates

`register_model` creates the model on first use and assigns `version = max+1` inside the write transaction; versions are immutable. `record_evaluation` stores finite numeric metrics and an optional report; `report_sha256` is computed from `report_text` and must match if both are given.

A policy supports:
- `required_metrics`: list of metric names that must exist in the latest evaluation.
- `min_metrics` / `max_metrics`: thresholds evaluated against the latest evaluation metrics.
- `require_evaluation`: an evaluation must exist.
- `require_reproducibility`: the latest reproducibility audit for the source run must exist and have `passed=true`.
- `require_artifact_sha256`: the model version must have an artifact SHA-256.

`promotion_check` evaluates all applicable checks (read-only). `promote_model` requires `approver` or `admin` **and an explicit version** — there is no implicit promotion of the latest version, so a version registered after review cannot be promoted accidentally. If any check fails, a `promotion_events` row with `decision='rejected'` and `promotion.rejected` audit event are committed, the stage is unchanged, and a `GateFailedError` (MCP tool error) carries the full check details. On success, any other production version of the same model is archived (with an `auto-archive` event), the target moves to production, and an approved event + audit event are recorded atomically.

### Lineage and model cards

`get_lineage` returns nodes/edges: model → model_version, run → model_version (`trained_on`), dataset → run (`used_dataset`), model_version → evaluation (`evaluated_by`), dataset → evaluation (`evaluated_on`), model_version → promotion (`promoted_by`). `generate_model_card` renders Markdown from ledger data only: metadata, training datasets with SHA-256/rows, run params/metrics/code/env/manifest hash, evaluations, promotion history, and a limitations disclaimer. It never includes full evaluation report text.

## Observability

`MetricsRegistry` provides thread-safe Prometheus text counters: `modelgate_tool_calls_total{tool,role,outcome}`, `modelgate_http_requests_total{method,path,status}` (path groups `/mcp`, `/api/*`), `modelgate_uptime_seconds` and `modelgate_build_info`. `/healthz` is liveness, `/readyz` checks SQLite, `/version` returns name/version. HTTP logs go to stderr via uvicorn; the MCP SDK logs tool/resource errors with context.

## Transport and deployment

- **stdio**: `modelgate serve --transport stdio`; process stdin/stdout carry JSON-RPC, logs go to stderr. `MODELGATE_TOKEN` selects the role; otherwise local admin identity is assumed (process-level trust).
- **Streamable HTTP**: `modelgate serve --transport http` (uvicorn) serves `/mcp` plus health/metrics/dashboard routes. DNS-rebinding protection allows `MODELGATE_ALLOWED_HOSTS` / `ORIGINS` (defaults to host/port, 127.0.0.1 and localhost on the configured port).
- **Docker**: `python:3.12-slim`, non-root UID 10001, data volume at `/data`.

## Known limits

- Single SQLite writer; no controller HA, replication or distributed locks.
- Bearer tokens are long-lived until revoked; no OAuth/OIDC/SSO, no per-token scopes beyond four roles.
- Gate policies are JSON threshold/evidence checks; no statistical significance testing, no automatic drift detection.
- Server-side fingerprinting only within allowed roots; remote clients must send hashes/metadata themselves.
- Dashboard is read-only; token management and export stay in CLI.
- No real LLM/model training is performed. The `fraud-detector` demo uses illustrative synthetic metadata/metrics; the `house-price-prediction` demo records the published snapshot values and artifact/dataset hashes from the separate house-price-prediction repo at commit `4478db0`. ModelGate records those supplied metrics; it does not retrain the model or independently re-score the holdout set.
