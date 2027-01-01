# RelayGate

[![buildstacklab/relaygate-app MCP server](https://glama.ai/mcp/servers/buildstacklab/relaygate-app/badges/score.svg)](https://glama.ai/mcp/servers/buildstacklab/relaygate-app)

**Unified Gateway & Security Firewall for MCP Servers.**

Use RelayGate as a single guarded proxy (`/mcp/<id>`), a **Unified MCP Hub** (`POST /mcp/hub`), **or** a least-privilege **Named Hub** (`POST /mcp/hub/<hub_id>`) that bundles only the exact MCP servers an agent needs behind one URL with prefixed tools (`<upstream>__<tool>`) — blocking destructive tools (`delete_*`), scanning SQL/shell arguments, scrubbing secrets, and logging every call.

- **Live hosted app:** https://relaygate.buildstacklab.space
- **Docs:** https://relaygate.buildstacklab.space/docs
- **License:** MIT

## Features

- **Named Hubs & Bulk URL Import** — bundle subsets of MCP servers into scoped Hub URLs (`POST /mcp/hub/{id}`) with least-privilege isolation, manage them in the dedicated **Hubs** tab (search, pagination, individual/bulk delete), and bulk-import URLs separated by newlines, commas, semicolons, or spaces (`POST /api/upstreams/bulk`).
- **Scoped argument rules (`arg_rules`)** — allow or deny calls by argument values (e.g. `allow delete_file path=/tmp/*`, `deny delete_* table=prod_*`), including nested dot paths like `filter.env=production`.
- **Tool-level allow/deny policies** — block destructive or sensitive tool calls (`delete_*`, `drop_*`, `exec_*`) with HTTP `403` before they reach upstream servers.
- **Always-on SQL/shell argument scanning** — automatically scans `params.arguments` for `DROP TABLE/DATABASE`, `TRUNCATE`, `DELETE FROM`, `ALTER`, `GRANT/REVOKE`, `rm -rf`, `sudo`, `mkfs.`, and `dd if=`.
- **Rate limiting & loop caps** — prevent runaway AI agents from flooding MCP endpoints with HTTP `429` enforcement (plus 100 upstreams per account cap).
- **Secret scrubbing & audit logging** — redacts leaked API keys/tokens from upstream responses and logs every proxied call, decision, and latency.
- **AI-agent self-setup (`/llms.txt`)** — create proxy endpoints programmatically via `POST /api/upstreams` or `POST /api/upstreams/bulk` using `Authorization: Bearer <tg_live_key>`, or click **Copy Prompt** on any Hub/upstream.
- **Streamable HTTP & SSE support** — enforces spec-compliant `Accept: application/json, text/event-stream`, forwards `Mcp-Session-Id`, and preserves upstream `Content-Type` (`text/event-stream`).
- **Tiny Go binary** — single static binary (`CGO_ENABLED=0`), minimal RAM/CPU footprint, easy to self-host inside your VPC.

## Quick Start (Self-Host with Docker)

```bash
git clone https://github.com/buildstacklab/relaygate-app.git
cd relaygate-app
cp .env.example .env   # configure auth/env vars if needed
docker compose up -d --build
```

By default, RelayGate runs on port `8094`.

## Quick Start (Hosted)

1. Sign in at [relaygate.buildstacklab.space](https://relaygate.buildstacklab.space/app)
2. Add your upstream MCP endpoint URL
3. Configure tool deny/allow rules and rate limits
4. Point your AI client (Cursor, Claude Code, Antigravity, Codex, etc.) at your RelayGate proxy URL

## License

[MIT](LICENSE) © 2026 BuildStack Lab
