# obsidian-mcp

Ultra-low-memory Go MCP server (Streamable HTTP) for a headless Obsidian Sync vault.

- **Memory footprint:** ~2–12 MiB RSS while active, **0 MiB RSS when idle** via `systemd --user` socket activation + 5-minute idle auto-shutdown.
- **No semantic/embedding engine:** Pure lexical & structural Go parsing on-demand (zero vector DB, zero local LLM/embedding models, zero background indexer).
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
  - **Bearer token** (`Authorization: Bearer <token>`) for CLI/IDE/Tailscale agents, with optional flag-driven **auto-rotation** (default every 30 days, 7-day expiry warning, 48-hour grace period).
  - **OAuth 2.1** (RFC 9728/8414 discovery, DCR `/oauth/register`, PKCE `S256`, refresh rotation, password approval screen) for Claude.ai / ChatGPT web & mobile connectors.
- **Agent Broadcast & Expiry Notices:** Any active key expiry/rotation alert or custom broadcast (`~/.config/obsidian-mcp/broadcast.txt` or `OBSIDIAN_MCP_BROADCAST_NOTICE`) is attached under a top-level `"notice"` key in tool responses, and MCP `initialize` instructions direct agents to notify the user.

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

# Expose on both Tailscale LAN and public HTTPS (persists across reboots)
sudo tailscale funnel --bg http://127.0.0.1:8765

# Ensure user services start at boot without an active SSH session
sudo loginctl enable-linger "$USER"

# Verify
curl -sS https://northstar.tail5306d3.ts.net/health
curl -sS https://northstar.tail5306d3.ts.net/.well-known/oauth-protected-resource
```

## Service Management (Daemon & Boot Startup)

The daemon runs as a startup-enabled `systemd --user` socket-activated service: `obsidian-mcp.socket` listens continuously on `127.0.0.1:8765` (**0 MiB idle**), wakes `obsidian-mcp.service` on demand (**~2 MiB active**, `MemoryMax=48M`), and sleeps again after `OBSIDIAN_MCP_IDLE_TIMEOUT` (default `5m`).

```bash
# Start (arms the socket to auto-wake on incoming requests)
systemctl --user start obsidian-mcp.socket

# Stop completely (stop both socket and service so requests don't re-wake it)
systemctl --user stop obsidian-mcp.socket obsidian-mcp.service

# Restart (after rebuilding the binary or editing ~/.config/obsidian-mcp/env)
systemctl --user restart obsidian-mcp.service

# Check status and current memory usage
systemctl --user status obsidian-mcp.socket obsidian-mcp.service

# Follow live logs
journalctl --user -u obsidian-mcp.service -f

# Disable startup on boot and stop now
systemctl --user disable --now obsidian-mcp.socket obsidian-mcp.service

# Re-enable startup on boot
systemctl --user enable --now obsidian-mcp.socket
```

> **Optional always-on mode:** To keep the binary resident 24/7 instead of sleeping after 5 min idle, set `OBSIDIAN_MCP_IDLE_TIMEOUT=0` in `~/.config/obsidian-mcp/env`, change `Restart=on-failure` in `obsidian-mcp.service`, and run `systemctl --user enable --now obsidian-mcp.service`.

## API Key Rotation & Broadcast Notices

Configured in `~/.config/obsidian-mcp/env`:
- `OBSIDIAN_MCP_KEY_AUTO_ROTATE=true` — enable/disable automatic Bearer key rotation.
- `OBSIDIAN_MCP_KEY_ROTATION_DAYS=30` — rotate every N days (checked lazily on request; updates `OBSIDIAN_MCP_BEARER_TOKEN` in `OBSIDIAN_MCP_ENV_FILE` atomically before committing so lockout cannot happen).
- `OBSIDIAN_MCP_KEY_WARN_DAYS=7` — include a `warning` expiry countdown inside `"notice"` N days before rotation.
- `OBSIDIAN_MCP_KEY_GRACE_HOURS=48` — keep the previous key working for N hours after rotation while returning an `urgent` notice instructing the agent to tell you to update your key.
- **Custom broadcasts (no restart needed):**
  ```bash
  # Send a broadcast to all connected agents on their next tool call
  echo "Vault maintenance tonight at 23:00 UTC" > ~/.config/obsidian-mcp/broadcast.txt

  # Clear the broadcast
  rm -f ~/.config/obsidian-mcp/broadcast.txt
  ```

When any notice is active, MCP tool responses include a top-level `"notice"` object:
```json
{
  "notice": {
    "action_required": "notify_user",
    "instruction": "IMPORTANT: Read all items below and proactively inform the user in your reply.",
    "items": [
      {
        "level": "warning",
        "code": "api_key_expiring",
        "message": "Obsidian MCP Bearer API key will expire and auto-rotate in 5 days..."
      }
    ]
  }
}
```

## MCP Tools

- **Read-only (entire vault, `.obsidian/` blocked — 17 tools):**
  - Orientation & Browse: `get_vault_overview`, `list_folders`, `list_notes`, `list_tags`, `list_templates`, `list_attachments`
  - Reading (exact ID, token-efficient & multimodal): `read_note_by_id` *(exact frontmatter `id` lookup, zero fuzzy search)*, `read_note` *(auto-strips `.excalidraw.md` drawing JSON)*, `read_notes_batch`, `get_note_outline`, `read_section`, `read_image` *(native MCP image block, ≤ 2 MiB)*
  - Search & Graph: `search_notes`, `query_frontmatter`, `get_backlinks`, `get_note_graph`, `find_tasks`
- **Create-only (`Inbox/` only, never overwrites — 3 tools):**
  - `create_inbox_note` *(supports `Templates/` and auto-tags `#external` on `source_url`)*, `clip_url` *(SSRF-safe HTML→Markdown + image localization)*, `save_attachment`

## Connect Agents

Credentials are stored in `~/.config/obsidian-mcp/env` (`chmod 600`):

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
