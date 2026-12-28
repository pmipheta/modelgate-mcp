# ModelGate MCP implementation plan

**Spec:** `docs/superpowers/specs/2026-12-29-modelgate-mcp-design.md`

## Task list

1. **Scaffold + config + DB schema** — pyproject, package, config, SQLite WAL migrations, token hashing/auth roles. Tests first.
2. **Artifacts + fingerprints** — safe resolved roots, streaming sha256, CSV/TSV/JSONL schema/row-count sampling. Tests first.
3. **Service core** — datasets, runs, reproducibility audits, compare runs, lineage. Tests first.
4. **Models, evaluations, policies, gates, promotions, model cards, search, audit, export** — tests first.
5. **MCP server surface** — MCPServer 2.x tools/resources/prompts, stdio + Streamable HTTP auth middleware, health/metrics/API/UI routes, CLI. Tests first, including real SDK client over stdio and HTTP.
6. **Ops + docs** — Dockerfile, CI, README, architecture/security/MCP-client/interview docs, example client workflow, screenshots/evidence.
7. **Hardening** — edge cases (limits, invalid inputs, token revocation, gate rejection), coverage >=85%, ruff clean, fresh-subagent code review.
8. **Ship + triple verification** — PR, CI green, merge, 3 verification passes proving local main == remote main and docs/tests/runtime claims match.
9. **Next project** — brainstorm/design a complementary large-scale AI/ML interview project and start building it in a new repo.
