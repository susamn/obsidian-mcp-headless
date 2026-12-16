# obsidian-mcp

Ultra-low-memory Go MCP server (Streamable HTTP) for a headless Obsidian Sync vault.

- **Memory footprint:** ~2–12 MiB RSS while active, **0 MiB RSS when idle** via `systemd --user` socket activation + 5-minute idle auto-shutdown.
- **Read-only vault access:** All notes across the vault are read-only; `.obsidian/` and hidden dotfiles are completely blocked.
- **Create-only `Inbox/` writes:** New notes only (atomic create, never overwrites/edits/deletes):
  - `clipping` → `Inbox/Clippings/`
  - `ingest` → `Inbox/Ingest/`
  - `article` → `Inbox/Ingest/Articles/`
  - `note` → `Inbox/Ingest/Notes/`
- **Attachments (`Inbox/attachments/` only):**
  - Photos (`png`, `jpg`, `webp`, `gif`, `avif`): **≤ 2 MiB**
  - Audio (`mp3`, `m4a`, `wav`, `ogg`, `opus`, `flac`, `aac`, `webm`): **≤ 10 MiB**
  - Validated by magic bytes; remote downloads use an SSRF-safe HTTP client.
  - Articles/clippings automatically localize remote image URLs into `Inbox/attachments/` and rewrite them to Obsidian `![[filename]]` wikilinks.
- **Dual Auth on one URL:**
  - **Bearer token** (`Authorization: Bearer <token>`) for CLI/IDE/Tailscale agents.
  - **OAuth 2.1** (RFC 9728/8414 discovery, DCR `/oauth/register`, PKCE `S256`, refresh rotation, password approval screen) for Claude.ai / ChatGPT web & mobile connectors.

## Build & Test

```bash
go test ./...
go build -trimpath -ldflags="-s -w" -o bin/obsidian-mcp ./cmd/obsidian-mcp
```

## Deploy (systemd socket activation + Tailscale Funnel)

```bash
mkdir -p ~/.config/obsidian-mcp ~/.config/systemd/user
cp deploy/obsidian-mcp.env.example ~/.config/obsidian-mcp/env
chmod 600 ~/.config/obsidian-mcp/env
# Edit ~/.config/obsidian-mcp/env with generated secrets

cp deploy/obsidian-mcp.socket deploy/obsidian-mcp.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now obsidian-mcp.socket

# Expose on both Tailscale LAN and public HTTPS
tailscale funnel --bg http://127.0.0.1:8765
```

## Connect Agents

- **Endpoint URL:** `https://northstar.tail5306d3.ts.net/mcp`
- **Claude.ai / ChatGPT Connectors:** Add custom MCP server URL `https://northstar.tail5306d3.ts.net/mcp` → complete browser OAuth approval with `OBSIDIAN_MCP_OAUTH_PASSWORD`.
- **CLI / IDE / Custom Agents (Bearer token):**
  ```json
  {
    "mcpServers": {
      "obsidian": {
        "url": "https://northstar.tail5306d3.ts.net/mcp",
        "headers": {
          "Authorization": "Bearer <OBSIDIAN_MCP_BEARER_TOKEN>"
        }
      }
    }
  }
  ```
