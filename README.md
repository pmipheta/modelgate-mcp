# ModelGate MCP

[![CI](https://github.com/pmipheta/modelgate-mcp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/pmipheta/modelgate-mcp/actions/workflows/ci.yml)
&nbsp;·&nbsp; **Python 3.12** &nbsp;·&nbsp; **MCP SDK 2.x** &nbsp;·&nbsp; **SQLite WAL** &nbsp;·&nbsp; **MIT**

**MCP-native governance and provenance for AI/ML engineering workflows.**

ModelGate MCP is a production-oriented [Model Context Protocol](https://modelcontextprotocol.io/) server that gives AI agents and ML engineers an auditable control plane for the work around model training: dataset provenance, experiment records, reproducibility audits, immutable model versions, evaluations, policy-based promotion gates, approval history and generated model cards.

It complements model-training, LLM-serving and analytics projects (for example a fraud-detection pipeline, an LLM inference gateway or a local SQL-data analyst) by recording and verifying the evidence those projects produce — it does **not** train models, serve inference or analyse arbitrary datasets.

![ModelGate MCP control room](docs/images/control-room.png)

## Why it stands out

- **Real MCP, not a REST wrapper.** Built on the official MCP Python SDK 2.x with **26 tools**, **7 resources** (including URI templates) and **3 prompts** over both **stdio** and **Streamable HTTP** (`/mcp`).
- **End-to-end ML governance.** `dataset → run → reproducibility audit → model version → evaluation → policy gate → promotion → model card`, with a lineage graph and append-only audit trail.
- **Human-in-the-loop gates.** `promote_model` needs an `approver` bearer token and a passing policy (metric thresholds, required evaluations, reproducibility audit, artifact hash). Rejected attempts are recorded, not lost.
- **Security by design.** Bearer tokens stored only as SHA-256 hashes with `viewer / operator / approver / admin` roles, 401 before MCP processing, artifact-root allowlisting, bounded pages/JSON sizes, audited token lifecycle and an append-only audit trail.
- **Production hygiene.** SQLite WAL with serialized `BEGIN IMMEDIATE` transactions and schema versioning, snapshot-consistent reads/exports, canonical JSON manifests, streaming file hashing, Prometheus metrics with bounded labels, `/healthz`/`/readyz`, Docker image, non-root container and GitHub Actions CI.
- **Tested like a real service.** Unit + real subprocess stdio + real Streamable HTTP integration + in-process MCP/HTTP tests + a manual real-browser dashboard check; **44 tests**, **87%+ branch coverage**, ruff clean.

## Quickstart

Prerequisites: Python 3.11+ (3.12 recommended). Docker is optional (for the container image).

```bash
git clone https://github.com/pmipheta/modelgate-mcp.git
cd modelgate-mcp
python -m venv .venv
# Windows: .venv\Scripts\activate    PowerShell: .venv\Scripts\Activate.ps1
source .venv/bin/activate
pip install -e ".[dev]"

# 1. Create the ledger and the bootstrap admin token (printed once).
modelgate init

# 2. Create a token for an agent/host and another for the reviewer.
modelgate token create --name agent --role operator
modelgate token create --name reviewer --role approver
```

### Run over Streamable HTTP

```bash
modelgate serve --transport http --port 8787
# Dashboard: http://127.0.0.1:8787/ui/   (enter a bearer token)
# MCP endpoint: http://127.0.0.1:8787/mcp
```

Run the full **two-model** demo workflow through a real MCP client (`fraud-detector v1` and `house-price-prediction v1`):

```bash
# PowerShell: $env:MODELGATE_TOKEN="<admin or approver token>"
MODELGATE_TOKEN="<admin or approver token>" python examples/demo_workflow.py
```

Expected summary (abridged):

```json
{
  "models": [
    {
      "dataset": "ds_...",
      "run": "run_...",
      "model": "fraud-detector v1",
      "policy": "prod-gate",
      "reproducibility_passed": true,
      "gate_passed": true,
      "promotion": "approved -> production",
      "lineage_nodes": 6,
      "card_head": "# Model Card — fraud-detector v1"
    },
    {
      "dataset": "ds_...",
      "run": "run_...",
      "model": "house-price-prediction v1",
      "policy": "house-prod-gate",
      "reproducibility_passed": true,
      "gate_passed": true,
      "promotion": "approved -> production",
      "lineage_nodes": 6,
      "card_head": "# Model Card — house-price-prediction v1"
    }
  ],
  "model_count": 2
}
```

The fraud model uses illustrative synthetic metadata. The house-price model records the published snapshot values of [house-price-prediction](https://github.com/pmipheta/house-price-prediction) at commit `4478db0` (Ames Housing, 1,460 rows, Gradient Boosting holdout RMSE $25,282 / MAE $15,194 / R² 0.900) with a `house-prod-gate` policy (`rmse ≤ 30,000`, `mae ≤ 20,000`, `r2 ≥ 0.85`). ModelGate records the supplied metrics, dataset hash and artifact hash; it does not retrain the model or independently re-score the holdout set.

### Run over stdio (Claude Desktop, Cursor, Codex, custom agents)

```json
{
  "mcpServers": {
    "modelgate": {
      "command": "modelgate",
      "args": ["serve", "--transport", "stdio"],
      "env": {
        "MODELGATE_DATA_DIR": "C:/path/to/modelgate/data",
        "MODELGATE_TOKEN": "mg_...operator token..."
      }
    }
  }
}
```

Or test from the CLI:

```bash
MODELGATE_TOKEN="mg_...operator token..." modelgate serve --transport stdio
# or use the official MCP client:  python -m mcp.client modelgate serve --transport stdio -e MODELGATE_TOKEN mg_...
```

See [docs/mcp-clients.md](docs/mcp-clients.md) for host configuration and [docs/security.md](docs/security.md) for the token model.

## MCP surface

### Tools (26)

| Area | Tools |
|---|---|
| Identity | `whoami` |
| Datasets | `register_dataset`, `list_datasets`, `get_dataset` |
| Experiments | `log_run`, `list_runs`, `get_run`, `compare_runs` |
| Reproducibility | `audit_reproducibility`, `get_latest_reproducibility_audit` |
| Models | `register_model`, `list_models`, `get_model` |
| Evaluations | `record_evaluation`, `list_evaluations` |
| Policies | `upsert_policy`, `get_policy`, `list_policies` |
| Promotion | `promotion_check`, `promote_model`, `list_promotions` |
| Insight | `get_lineage`, `generate_model_card`, `search`, `get_audit_log`, `get_overview` |

**Resources:** `modelgate://models`, `modelgate://models/{name}`, `modelgate://models/{name}/card`, `modelgate://runs/{run_id}`, `modelgate://datasets/{dataset_id}`, `modelgate://policies`, `modelgate://audit`.

**Prompts:** `promotion_review`, `reproducibility_audit`, `model_card_review`.

### A typical agent workflow

1. `register_dataset` — provide a SHA-256 (and row count/schema) or an allowed local `fingerprint_path`; CSV/TSV/JSONL schema + rows are inferred with streaming hashing.
2. `log_run` — params, finite numeric metrics, code version, environment hash, dataset refs and manifest. The server stores a canonical manifest hash.
3. `audit_reproducibility` — compare a candidate rerun manifest (dataset hash map/list, code version, env hash, params) against the recorded run; a pass/fail audit is persisted.
4. `register_model` / `record_evaluation` — immutable versions linked to a run and artifact SHA-256, with evaluation metrics on a dataset.
5. `upsert_policy` (approver) → `promotion_check` → `promote_model` (approver, with an explicit reviewed `version`) — thresholds and evidence are checked; a failed gate records a rejection with full check details and leaves the stage unchanged; a successful promotion archives the previous production version of that model and appends an audit event.
6. `get_lineage`, `generate_model_card`, `search`, `get_audit_log` — explainability for reviewers and interviewers.

Example policy:

```json
{
  "required_metrics": ["pr_auc"],
  "min_metrics": {"pr_auc": 0.75},
  "max_metrics": {"latency_ms": 100},
  "require_evaluation": true,
  "require_reproducibility": true,
  "require_artifact_sha256": true
}
```

## Roles

| Role | Read | Log/register/audit/evaluate | Approve promotions & policies | Token/export admin |
|---|---|---|---|---|
| `viewer` | ✅ | ❌ | ❌ | ❌ |
| `operator` | ✅ | ✅ | ❌ | ❌ |
| `approver` | ✅ | ✅ | ✅ | ❌ |
| `admin` | ✅ | ✅ | ✅ | ✅ (`modelgate token ...`, `modelgate export`) |

Admin-disabled / authenticated-only: HTTP requires a bearer token for every route except `/healthz`, `/readyz`, `/version` and the dashboard HTML (the UI's API calls require a token). stdio is process-trusted and uses `MODELGATE_TOKEN` when set, otherwise a local admin identity.

## CLI

```text
modelgate init [--admin-name owner] [--no-token]
modelgate token create --name NAME --role viewer|operator|approver|admin
modelgate token list
modelgate token revoke TOKEN_ID
modelgate serve --transport stdio|http [--host HOST] [--port PORT]
modelgate doctor
modelgate export [--output file.json]      # requires admin MODELGATE_TOKEN
modelgate demo
modelgate version
```

## HTTP service routes

| Route | Auth | Purpose |
|---|---|---|
| `/mcp` | Bearer | Streamable HTTP MCP (tools/resources/prompts) |
| `/ui/`, `/` | public HTML; API calls need token | Read-only dashboard (overview, models, runs, audit, model-card modal) |
| `/api/overview`, `/api/models`, `/api/runs`, `/api/audit`, `/api/policies`, `/api/card/{model}`, `/api/lineage/{model}` | Bearer | Dashboard JSON API |
| `/metrics` | Bearer (or public with `MODELGATE_METRICS_PUBLIC=true`) | Prometheus text metrics |
| `/healthz`, `/readyz`, `/version` | public | Liveness, DB readiness, build version |

## Configuration

| Variable | Default | Description |
|---|---|---|
| `MODELGATE_DATA_DIR` | `data` | Base data directory |
| `MODELGATE_DB_PATH` | `<data>/modelgate.db` | SQLite ledger path |
| `MODELGATE_ARTIFACT_DIR` | `<data>/artifacts` | Artifact directory |
| `MODELGATE_ARTIFACT_ROOTS` | artifact dir | Path-separated allowlist for server-side fingerprinting |
| `MODELGATE_HOST` / `MODELGATE_PORT` | `127.0.0.1` / `8787` | HTTP bind address |
| `MODELGATE_ALLOWED_HOSTS` / `MODELGATE_ALLOWED_ORIGINS` | localhost defaults | DNS-rebinding protection allowlists (or `*` to disable for a trusted proxy) |
| `MODELGATE_MAX_ARTIFACT_BYTES` | `2147483648` | Max file size to fingerprint |
| `MODELGATE_METRICS_PUBLIC` | `false` | Expose `/metrics` without auth |
| `MODELGATE_MAX_PAGE_SIZE` / `MODELGATE_DEFAULT_PAGE_SIZE` | `100` / `20` | Bounded listing |
| `MODELGATE_TOKEN` | unset | Bearer token for stdio server / CLI `export` |

## Docker

```bash
docker build -t modelgate-mcp:local .
docker run --rm -v modelgate-data:/data -p 127.0.0.1:8787:8787 modelgate-mcp:local \
  init --admin-name owner
docker run --rm -v modelgate-data:/data -p 127.0.0.1:8787:8787 modelgate-mcp:local \
  serve --transport http
```

The image runs as non-root UID 10001 and stores everything under `/data`. For Compose, create a token first with `docker compose run --rm modelgate init`, then `docker compose up -d`.

## Architecture

```mermaid
flowchart LR
    A["MCP host / AI agent<br/>Claude, Cursor, Codex, custom"] -->|"stdio JSON-RPC"| S["ModelGate MCP server"]
    A -->|"Streamable HTTP + Bearer token<br/>/mcp"| S
    S --> T["26 tools<br/>datasets, runs, audits, models, policies, promotion"]
    S --> R["7 resources<br/>modelgate://models/{name}/card ..."]
    S --> P["3 prompts<br/>promotion_review, reproducibility_audit, model_card_review"]
    T --> SVC["ModelGateService<br/>validation • RBAC • gates • lineage"]
    SVC --> DB[("SQLite WAL ledger<br/>tokens, datasets, runs, models,<br/>evaluations, policies, audit")]
    SVC --> ART["Artifact roots<br/>streaming SHA-256 + CSV/TSV/JSONL profile"]
    H["Read-only dashboard /ui + /api"] --> SVC
    M["/metrics • /healthz • /readyz • /version"] --> S
```

Full details: [docs/architecture.md](docs/architecture.md), [docs/security.md](docs/security.md), [docs/interview-guide.md](docs/interview-guide.md).

## Testing

```bash
pip install -e ".[dev]"
ruff check src tests
ruff format --check src tests
pytest -q --cov=modelgate_mcp --cov-report=term-missing --cov-fail-under=80
```

- **Unit tests** for settings, hashed tokens/roles, artifact fingerprinting, ledger rules, lineage, model cards, gates, rejections, archival and search.
- **Real stdio integration**: spawns `modelgate serve --transport stdio` and drives the full workflow (including resources/prompts and viewer denial) using the official MCP SDK client.
- **Real Streamable HTTP integration**: spawns `modelgate serve --transport http`, verifies 401s, bearer auth, dashboard APIs, metrics and MCP over HTTP.
- **In-process SDK/uvicorn tests** cover every MCP tool/resource/prompt and every HTTP route; a manual Edge-browser check verifies the dashboard (token login, models, runs, audit, model-card modal, 0 overflow). Evidence is in `docs/evidence/dashboard-browser-check.txt`; it is not part of the automated CI suite.
- **CI** runs lint, all tests with coverage gate and a Docker image build on every push/PR.

Local run (Windows, Python 3.12): **43 passed, 1 skipped (symlink test), 87.49% coverage**; Linux CI runs the symlink test too (**44 tests**).

## Project layout

```text
src/modelgate_mcp/
  config.py          environment settings (DB, artifacts, host, limits)
  db.py              SQLite WAL schema v1 + transactions
  auth.py            roles, hashed bearer tokens, request principal context
  artifacts.py       safe path resolution, streaming SHA-256, CSV/TSV/JSONL profiling
  service.py         ledger rules: datasets, runs, audits, models, evals, policies, gates, lineage, cards
  mcp_server.py      MCPServer 2.x tools/resources/prompts + instructions
  http_app.py        Streamable HTTP app, bearer middleware, dashboard APIs, metrics, health
  dashboard.py       read-only dashboard HTML/CSS/JS (no build, no CDN)
  metrics.py         Prometheus text metrics
  cli.py             Typer CLI: init, token, serve, doctor, export, demo, version
tests/               unit + real stdio/HTTP integration + in-process coverage tests
examples/            demo_workflow.py (real MCP client end-to-end example)
docs/                architecture, security, MCP clients, interview guide, design/plan, evidence
Dockerfile, docker-compose.yml, .github/workflows/ci.yml
```

## Honest limits

- Single-node SQLite ledger (durable WAL, not HA); a future multi-user deployment should use a shared database.
- Bearer API tokens, not OAuth/SSO; token management is CLI-only.
- The server fingerprints files only under configured roots; artifact bytes stay outside the ledger (hashes/metadata + inline reports only).
- Gate checks are deterministic metadata checks, not statistical proof; the approver still owns the decision.
- GPU training/serving/active learning are out of scope; this is the governance layer around those systems.
- The dashboard is read-only; all mutations go through MCP tools or CLI. `modelgate export` is admin-only and omits token hashes.

## License

MIT
