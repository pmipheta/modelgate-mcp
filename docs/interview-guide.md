# ModelGate MCP interview guide

## 60-second pitch

> ModelGate MCP is a governance and provenance control plane for AI/ML workflows, exposed as a real Model Context Protocol server. AI agents and engineers connect over stdio or Streamable HTTP and use 26 tools, URI-template resources and prompts to register dataset snapshots, log experiments, audit reproducibility, register immutable model versions, record evaluations and enforce policy-gated production promotions. Every mutation and promotion decision is recorded in an append-only audit trail in a SQLite WAL ledger. It uses the official MCP Python SDK 2.x, hashed bearer tokens with four roles, safe artifact fingerprinting, a model-card generator, lineage graph, Prometheus metrics and a read-only dashboard. It complements my other AI/ML projects: Fraud Lens trains and scores a fraud model, the LLM Gateway serves LLMs, AskData Local answers data questions, and ModelGate is the auditable system of record and approval gate around those artifacts.

## Architecture in one minute

- **Protocol layer** (`mcp_server.py`, `http_app.py`): MCPServer 2.x tools/resources/prompts; Streamable HTTP endpoint `/mcp`; pure-ASGI bearer middleware sets a request-scoped principal and rejects unauthenticated requests with 401 before MCP processing.
- **Domain layer** (`service.py`): validation, role checks, canonical JSON manifests, dataset→run→audit→model→evaluation→policy→promotion rules, lineage and model cards.
- **Storage** (`db.py`): SQLite WAL, schema v1, short-lived connections, `BEGIN IMMEDIATE` transactions for atomic invariants (unique datasets, sequential model versions, gate + promotion + archive + audit all in one transaction).
- **Artifacts** (`artifacts.py`): resolved path allowlist, streaming SHA-256, CSV/TSV/JSONL schema/row profiling.
- **Operations**: CLI (`init/token/serve/doctor/export/demo`), Prometheus counters, health/readiness/version routes, read-only dashboard, Docker image, GitHub Actions CI.

## Walk through the demo

`modelgate init` creates the ledger and an admin token. Start `modelgate serve --transport http`. Then run `examples/demo_workflow.py` (or the equivalent MCP tool calls from a host):

1. `register_dataset` records a dataset snapshot with SHA-256 and metadata.
2. `log_run` stores params, finite metrics, code version, env hash, dataset ref and manifest hash.
3. `register_model` creates immutable model v1 linked to the run and artifact hash.
4. `record_evaluation` adds evaluation metrics and a hashed report.
5. `upsert_policy` (approver) defines metric thresholds, required evaluation, reproducibility audit and artifact hash.
6. `audit_reproducibility` compares a candidate manifest (dataset hashes, code, env, params) and records pass/fail checks.
7. `promotion_check` evaluates the gate read-only; `promote_model` (approver, explicit `version` required) either promotes, archives the previous production version and records events, or records a rejection with full check details and leaves the stage unchanged.
8. `get_lineage` / `generate_model_card` / `get_audit_log` / dashboard explain the result.

## Likely interview questions

**Why an MCP server instead of another REST app?**
MCP is the emerging standard for connecting AI agents to tools and context. ModelGate exposes typed tools, resources and prompts that Claude/Cursor/Codex-style hosts can discover and call, over stdio locally or Streamable HTTP remotely. The domain logic still lives in a service layer, so the MCP layer is a thin, testable adapter.

**Why a separate governance ledger? Does it duplicate MLflow?**
Existing projects produce models/evals; ModelGate is the auditable approval boundary across them: immutable versions, reproducibility checks and policy-gated promotion with role separation. It is also a portfolio-scale implementation of the MCP protocol and the same production behaviors (transactions, RBAC, hashing, audit, CI) rather than a wrapper around an off-the-shelf tracker.

**How is authorization enforced?**
Bearer tokens are random `mg_` secrets; only SHA-256 hashes are stored. Roles are checked in the service layer for every operation. HTTP middleware authenticates before MCP JSON-RPC is processed. stdio is trusted local mode unless `MODELGATE_TOKEN` is supplied. Dashboard APIs are protected; HTML has no data.

**How do you avoid unsafe promotion?**
`promote_model` requires an approver/admin principal and an explicit reviewed version (no implicit "latest" promotion). The gate evaluates latest evaluation metrics, required metric thresholds, artifact SHA-256 and the latest reproducibility audit. If any check fails, the rejection and checks are committed to `promotion_events` and the audit trail, the stage stays unchanged, and the tool returns a structured error. On success, the previous production version is archived in the same transaction.

**Why SQLite? What would you change at scale?**
Single-node WAL with `BEGIN IMMEDIATE` gives simple, atomic invariants with no extra infrastructure and is easy to run locally/in Docker. At team scale I would move to Postgres with row-level locking and migrations, add OAuth/OIDC and token expiry/rotation, and split artifact/object storage (S3/GCS) from metadata.

**How is reproducibility checked?**
`log_run` stores a canonical manifest over code version, environment hash, dataset hashes and params. `audit_reproducibility` compares a candidate manifest, persists each check (datasets, code_version, env_hash, params) with expected/actual values, and the gate can require a passed audit. This is metadata-level evidence, not a mathematical proof of statistical equivalence.

**What about prompt injection / untrusted agents?**
The model is untrusted: every tool argument is schema- and service-validated; prompts only guide tool use and cannot grant roles; the audit log is append-only; artifact paths are allowlisted and symlink-resolved; outputs use safe DOM insertion. A compromised operator token still cannot self-approve to production without an approver token. Remaining risk is token theft, which requires rotation/secret management.

**How is it tested?**
Unit tests for config, hashed tokens/roles, artifact fingerprinting (CSV/TSV/JSONL, path escape, size limit), ledger/service rules, gates and rejections, lineage, cards, search and audit. Real stdio integration spawns the CLI server and drives the full workflow with the official MCP client; real HTTP integration spawns uvicorn and verifies 401/auth/dashboard/metrics/MCP; in-process tests cover every MCP tool/resource/prompt and every HTTP route; a real Edge browser test verifies the dashboard. Coverage is 87%+ with a CI gate; Docker build is also CI-checked.

**How does it complement your other projects?**
Fraud Lens measures and serves fraud predictions; ModelGate can register its dataset, run, model artifact hash and evaluation metrics, then require reproducibility and an approver before production promotion. LLM Gateway/AskData can contribute evaluation results the same way. That turns individual ML demos into a governed lifecycle.

## Honest limits to state proactively

- Single-node SQLite ledger; no HA, no multi-tenant isolation, no OAuth/SSO, no token expiry, no rate limiting yet.
- Server-side file fingerprinting only within allowed roots; dataset bytes are not stored.
- Gates are deterministic metadata/threshold checks, not statistical or fairness proofs.
- The demo workflow now registers two models. `fraud-detector` uses illustrative synthetic metrics/metadata (not a measured result); `house-price-prediction v1` records the published snapshot metrics and hashes from the separate house-price-prediction repo because ModelGate does not retrain or rescore models.
- Dashboard is read-only; mutations and policy changes go through MCP tools/CLI.

## Resume bullets (for the AI/ML resume)

- Built **ModelGate MCP**, a Model Context Protocol governance server (Python, MCP SDK 2.x, SQLite WAL, Docker, GitHub Actions) exposing **26 tools, 7 resources and 3 prompts** over stdio and authenticated Streamable HTTP for dataset, experiment, model, evaluation and promotion workflows.
- Implemented a durable provenance ledger with canonical manifests, streaming artifact fingerprinting, reproducibility audits, lineage graphs and generated model cards; enforced **role-separated, policy-gated production promotion** with recorded rejections and automatic archival of superseded versions.
- Hardened with hashed bearer tokens (viewer/operator/approver/admin), pure-ASGI auth middleware, bounded inputs and artifact allowlisting; validated with **43 tests** including real stdio/HTTP MCP integration and **87%+ coverage**, a manually browser-checked read-only dashboard, Prometheus metrics and Docker/CI.
