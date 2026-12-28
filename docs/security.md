# ModelGate MCP security model

ModelGate treats MCP hosts and models as untrusted input sources and the server as the enforcement point. This page states the boundary and deployment expectations.

## Credentials and roles

- Bearer tokens have the form `mg_<random>`. Only a SHA-256 hash and a short prefix are stored in `api_tokens`; the raw token is shown once at creation. Tokens can be revoked (`modelgate token revoke`) and revocation takes effect immediately on the next request.
- Roles are ordered `viewer < operator < approver < admin`:
  - viewer: read tools/resources/dashboard APIs.
  - operator: viewer + register datasets, log runs, audit reproducibility, register models, record evaluations.
  - approver: operator + upsert policies, promote models.
  - admin: everything + CLI `export`.
- Role checks happen in `ModelGateService` for every operation; hiding a tool or dashboard button is never the security boundary. MCP clients that call a tool without sufficient role receive `is_error=true` with `forbidden: ...`.
- The raw token is never logged, returned in resource reads or stored in exports; `export_ledger` omits `api_tokens`.
- stdio mode runs in the host's process context: if `MODELGATE_TOKEN` is set the token's role applies; otherwise the process is treated as a trusted local admin. Do not expose a stdio-configured host to untrusted users.

## Transport

- HTTP: every route except `/healthz`, `/readyz`, `/version` and the static dashboard HTML requires `Authorization: Bearer <token>`. Missing/invalid/revoked tokens receive `401` with `WWW-Authenticate: Bearer` before the MCP endpoint processes JSON-RPC. `/metrics` is protected unless `MODELGATE_METRICS_PUBLIC=true`.
- The dashboard HTML contains no data and no token; its API calls need a token kept in `sessionStorage` for that tab. Sign out clears it. There is no `innerHTML` with backend data.
- DNS-rebinding protection is enabled by default using the configured host/port and localhost allowlist. For a reverse proxy or public domain, set `MODELGATE_ALLOWED_HOSTS` and `MODELGATE_ALLOWED_ORIGINS` explicitly (TLS must terminate at a trusted proxy); `*` disables the check and should only be used behind an equivalent control.
- Set `MODELGATE_HOST=0.0.0.0` only behind a proxy/firewall; default is `127.0.0.1`. Bind Docker Compose ports to loopback unless fronted by Traefik.

## Input and artifact safety

- Artifact fingerprinting only reads regular files resolved under `MODELGATE_ARTIFACT_ROOTS`; symlink escapes and directories are rejected. File size is bounded by `MODELGATE_MAX_ARTIFACT_BYTES`; hashing streams in 1 MiB chunks.
- JSON payloads are canonicalized with NaN/Infinity rejected. Metrics must be finite numbers; page sizes, JSON size (256 KB), dataset refs (100), tags (20), schema columns (500), metrics (100) and report text (1 MB) are bounded. `limit`/offset are validated against `MODELGATE_MAX_PAGE_SIZE`.
- SQL uses bound parameters everywhere; LIKE patterns escape `%`, `_` and backslash.
- The MCP server never executes code, shells out or fetches arbitrary URLs. Models are untrusted: tool inputs are validated by Pydantic from the SDK plus service validation; prompt text is guidance, not authority. An agent cannot promote without an approver token and a passing gate.
- MCP tool errors expose anticipated domain error messages (`not_found`, `invalid_input`, `forbidden`, `gate_failed`); unexpected exceptions become generic tool errors with server-side traceback logging only.

## Audit trail

Every mutation writes an `audit_events` row with actor, role, action, entity and a details JSON snapshot inside the same transaction as the mutation. Promotion attempts (approved or rejected), auto-archival, token-independent policy changes, dataset/run/model/evaluation/audit-registration events are all recorded. The trail is append-only through the API (no delete endpoint).

## Deployment hardening checklist

- Use a strong random admin token; store it in a secret manager, never in Git or shell history.
- HTTPS only (TLS at reverse proxy); restrict network access/VPN or IP allowlist if the server is remote.
- Rotate tokens after exposure; revoke old tokens with CLI.
- Keep `/metrics` protected unless the scrape network is trusted.
- Back up the SQLite file and artifact directory together; WAL mode supports online backup via SQLite backup API.
- Run in the non-root Docker image with a persistent data volume; do not mount the host Docker socket.
- Treat the gate policy as a process control, not as proof that a model is safe or unbiased.

## Known gaps

No OAuth/SSO, fine-grained per-resource ACLs, rate limiting, token expiry, encryption at rest, or multi-tenant isolation. SQLite is a single-node ledger; HA is a future step. These limits are explicit so the project is described honestly.
