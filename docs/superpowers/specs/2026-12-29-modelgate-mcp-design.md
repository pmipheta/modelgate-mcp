# ModelGate MCP — design

**Date:** 2026-12-29  
**Status:** approved for autonomous build by the project owner, who delegated all decisions.  
**Repository:** `pmipheta/modelgate-mcp`

## Intent

ModelGate MCP is an MCP (Model Context Protocol) server that gives AI coding agents and ML engineers a durable, auditable control plane for the parts of ML work that happen around training: dataset provenance, experiment records, model versions, evaluations, reproducibility audits, policy-based promotion gates, approval history and model cards.

The owner's existing AI/ML resume projects already cover:
- **Fraud Lens** — a calibrated, cost-aware fraud detection pipeline and API.
- **LLM Inference Gateway** — local LLM serving, routing, streaming, caching, RAG, evaluation.
- **AskData Local** — natural-language analytics over files with SQL guardrails and RAG.
- **Loan Repayment Prediction** — classical ML modelling.

None of them is an MCP server or a governance/registry system. ModelGate intentionally does **not** train models, serve inference, run RAG or analyse arbitrary datasets. It records and verifies evidence produced by other tools (including Fraud Lens, LLM Gateway and future training jobs) and lets an agent operate that evidence through MCP.

## Goals

1. A real MCP server using the official Python SDK (mcp 2.x) with tools, resources (including URI templates) and prompts.
2. Two transports: local **stdio** for Claude Desktop/Cursor/Codex-style hosts and **Streamable HTTP** at `/mcp` for remote/multi-user use.
3. SQLite WAL ledger with append-only audit events, foreign keys and migrations; content fingerprinting and a safe artifact store.
4. Track **datasets → runs → model versions → evaluations → policy gates → promotions**, with lineage and model-card generation.
5. Role-based bearer API tokens: viewer, operator, approver, admin. Tokens are stored hashed and shown once.
6. Policy-gated promotion: metric thresholds, required evaluations, reproducibility audit requirement, artifact hash requirement; rejected attempts are recorded.
7. Production hygiene: structured errors, input validation, bounded limits, streaming file hashing, Prometheus metrics with bounded labels, health endpoints, snapshot-consistent reads/exports, Docker image, CI, docs, tests, and an optional read-only dashboard.
8. Easy demo: seeded example workflow script and client configuration examples for MCP hosts.

## Non-goals

- Model training/inference, feature stores, experiment hyperparameter search, data labelling or full data profiling.
- Multi-tenant billing/quotas, SSO/OAuth, controller HA or distributed storage.
- Storing dataset bytes in the ledger (only metadata/fingerprints/URIs).
- Automatic approval: only an approver/admin role can promote, and only after a passing gate; the human decision is recorded.

## Architecture

```mermaid
flowchart LR
    A["MCP host / AI agent<br/>Claude, Cursor, Codex, custom client"] -->|"stdio JSON-RPC"| S["ModelGate MCP server"]
    A -->|"Streamable HTTP + Bearer token\n/mcp"| S
    S --> T["Tools<br/>register • log • audit • gate • promote"]
    S --> R["Resources<br/>modelgate://models/{name}/card ..."]
    S --> P["Prompts<br/>promotion review • reproducibility checklist"]
    T --> SVC["ModelGateService"]
    SVC --> DB[("SQLite WAL ledger<br/>tokens, datasets, runs, models,\nevaluations, policies, audit")]
    SVC --> ART["Artifact directory<br/>fingerprinting + generated reports"]
    H["Read-only dashboard /ui + /api"] --> SVC
    M["/metrics + /healthz + /readyz"] --> S
```

### Storage

SQLite file (default `data/modelgate.db`) with WAL, `foreign_keys=ON` and serialized write transactions (`BEGIN IMMEDIATE`) per service operation. The schema is versioned with `PRAGMA user_version`. Tables:

- `api_tokens`: hashed bearer tokens, name, role (`viewer`, `operator`, `approver`, `admin`), created/last-used/revoked.
- `datasets`: immutable `(name, version)` with URI, sha256, bytes, row_count, schema JSON, tags, metadata, creator, timestamp.
- `runs`: experiment/name, code_version, env_hash, dataset IDs, params, metrics, manifest, notes, creator, timestamp.
- `repro_audits`: run ID, candidate manifest, pass/fail, per-check results, creator, timestamp.
- `models` / `model_versions`: model identity and immutable versions linked to a run, artifact URI/sha256, framework, stage (`candidate`, `production`, `archived`), notes.
- `evaluations`: model version, dataset, metrics, evaluator, report text/URI/hash, notes.
- `policies`: named gate rules (JSON) and description.
- `promotion_events`: model version, from/to stage, policy, decision, checks, approver, note, timestamp.
- `audit_events`: append-only actor/role/action/entity/details/timestamp trail for every mutation and promotion decision.

### Reproducibility

A dataset fingerprint is either supplied (`sha256` + optional bytes/row count/schema) or computed server-side from a file under configured `MODELGATE_ARTIFACT_ROOTS` (streaming sha256; CSV/TSV/JSONL schema and row count when parseable). Arbitrary paths outside allowed roots are rejected.

`log_run` stores a canonical manifest and its hash. `audit_reproducibility` compares a candidate manifest's dataset hashes, code version, environment hash and params with the stored run and records a pass/fail audit. `compare_runs` reports parameter/metric/dataset/code/environment differences.

### Promotion gates

A policy is JSON:
```json
{
  "required_metrics": ["pr_auc", "latency_p95_ms"],
  "min_metrics": {"pr_auc": 0.75},
  "max_metrics": {"latency_p95_ms": 200},
  "require_evaluation": true,
  "require_reproducibility": true,
  "require_artifact_sha256": true
}
```
`promotion_check` evaluates the latest evaluation for the model version and the latest reproducibility audit of its source run. `promote_model` requires an approver/admin principal; it records rejected attempts, archives the previous production version of the same model on success, and records the promotion event + audit event.

### Auth and roles

- HTTP: every route except `/healthz`, `/readyz`, `/version` requires `Authorization: Bearer <token>` (metrics can be public when configured). Invalid/missing tokens return 401 before MCP processing.
- stdio: the process is the trust boundary; a local admin principal is used unless `MODELGATE_TOKEN` is set (then that token's role applies).
- Role order: viewer < operator < approver < admin. Operator can mutate experiments/evals/models/datasets and run audits; approver additionally manages policies and promotes; admin additionally manages tokens via CLI.
- Tokens: random `mg_` prefix + URL-safe secret, only SHA-256 hash stored; shown once at creation. Constant-time token lookup is not a meaningful concept over hashed index, but hash comparison is fixed-length; raw token never logged.
- Browser dashboard stores its entered token in `sessionStorage` only.

### MCP surface

**Tools** (26, names as registered by SDK; all return JSON-serializable dicts/text):
`whoami`, `register_dataset`, `list_datasets`, `get_dataset`, `log_run`, `list_runs`, `get_run`, `compare_runs`, `audit_reproducibility`, `get_latest_reproducibility_audit`, `register_model`, `list_models`, `get_model`, `record_evaluation`, `list_evaluations`, `upsert_policy`, `get_policy`, `list_policies`, `promotion_check`, `promote_model`, `list_promotions`, `get_lineage`, `generate_model_card`, `search`, `get_overview`, `get_audit_log`.

**Resources** (URI templates): `modelgate://models`, `modelgate://models/{name}`, `modelgate://models/{name}/card`, `modelgate://runs/{run_id}`, `modelgate://datasets/{dataset_id}`, `modelgate://policies`, `modelgate://audit`.

**Prompts**: `promotion_review`, `reproducibility_audit`, `model_card_review`.

**HTTP service routes**: `/mcp` (Streamable HTTP), `/healthz`, `/readyz`, `/version`, `/metrics`, `/ui/` read-only dashboard, `/api/overview`, `/api/models`, `/api/runs`, `/api/audit`, `/api/lineage/{model}`, `/api/card/{model}`.

### CLI

`modelgate init`, `modelgate serve --transport stdio|http`, `modelgate token create|list|revoke`, `modelgate doctor`, `modelgate export`, `modelgate version`, `modelgate demo` (prints client config/demo steps).

### Observability and operations

Request/tool counters in Prometheus text format (`modelgate_tool_calls_total{tool,role,outcome}`, `modelgate_http_requests_total{method,path,status}`, `modelgate_uptime_seconds`, `modelgate_build_info`), `/healthz`, `/readyz` checking DB, `/version`. Dockerfile (non-root), optional compose file, MIT license, GitHub Actions CI (ruff, pytest coverage gate, MCP stdio+HTTP integration, Docker build), README, docs/architecture.md, docs/security.md, docs/mcp-clients.md, docs/interview-guide.md.

## Approaches considered

1. **ML experiment tracker with HTTP REST only** — useful but not an MCP-native differentiator and overlaps common MLflow tutorials. Rejected.
2. **MCP server for model training/LLM serving** — would overlap LLM Inference Gateway/Fraud Lens and duplicate infrastructure; rejected.
3. **MCP-native ML governance/provenance control plane** (chosen) — complements existing projects, showcases protocol implementation, distributed-systems hygiene, security/RBAC, auditability and ML domain depth; buildable and fully testable locally with SQLite.

## Honest limits

- Single-node SQLite ledger (durable WAL, not HA); remote multi-user deployments should use a shared DB in a future version.
- Bearer API tokens, not OAuth/SSO; token management is CLI-only.
- Artifact bytes stay outside the ledger; only hashes/metadata and inline reports are stored. Server-side file fingerprinting is limited to configured roots.
- No automatic retraining or inference; gates are deterministic metadata checks, not statistical proof.
- Dashboard is read-only and token-protected; mutations go through MCP/CLI.
