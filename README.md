# ModelGate MCP

**MCP-native governance and provenance for AI/ML engineering workflows.**

ModelGate MCP is a production-oriented Model Context Protocol server that lets AI agents and engineers register datasets, log experiments, track model versions and evaluations, audit reproducibility, enforce policy-based promotion gates, approve promotions, and generate model cards — all in an auditable SQLite ledger.

- Works over **stdio** (Claude Desktop, Cursor, Codex, custom agents) and **Streamable HTTP** (`/mcp`).
- Official **MCP Python SDK 2.x** with tools, resources/URI templates and prompts.
- Role-based bearer tokens (viewer / operator / approver / admin), hashed at rest.
- Promotion gates with metric thresholds, required evaluations, reproducibility audits, artifact hashes and recorded rejections.
- Read-only dashboard, Prometheus metrics, health endpoints, CLI, Docker image and GitHub Actions CI.

> Full documentation is completed in the implementation branch (README, docs/architecture.md, docs/security.md, docs/mcp-clients.md, docs/interview-guide.md).

## Design & plan

- [Design specification](docs/superpowers/specs/2026-12-29-modelgate-mcp-design.md)
- [Implementation plan](docs/superpowers/plans/2026-12-29-modelgate-mcp.md)

## License

MIT
