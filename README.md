# Pi-hole v6 MCP Server (`pihole-mcp`)

A local Python **MCPServer** (`mcp` 2.x + `httpx`) for inspecting and managing a **Pi-hole v6** instance via its built-in `/api/*` REST interface.

## Features

- **Session-cached auth** (`POST /api/auth` + `X-FTL-SID` / `X-FTL-CSRF`, auto-reauth on `401`, `DELETE /api/auth` on shutdown) so it stays well under `webserver.api.max_sessions`.
- **Pre-flight validation** on `pihole_add_domain` and `pihole_add_adlist` to catch common Pi-hole mistakes (glob `*` wildcards in POSIX ERE regexes, double-escaped `\\.` / `$$`, `WHITELIST.txt` added as a blocklist, or HTML pages).
- **Tools included:**
  - `pihole_get_summary`, `pihole_get_blocking`, `pihole_set_blocking`, `pihole_get_queries`
  - `pihole_list_adlists`, `pihole_add_adlist`, `pihole_update_adlist`, `pihole_delete_adlist`
  - `pihole_list_domains`, `pihole_add_domain`, `pihole_delete_domain`
  - `pihole_list_groups`, `pihole_list_clients`
  - `pihole_get_config`, `pihole_update_config`
  - `pihole_run_gravity`, `pihole_export_teleporter`

## Setup

1. Create an **App Password** in Pi-hole Web UI (**Settings → Web interface / API**).
   - *(Optional)* Enable `webserver.api.app_sudo = true` if you want to modify Pi-hole config via `pihole_update_config`.
2. Add the `pihole` entry from `mcp_config.example.json` into your global Antigravity config at `~/.gemini/config/mcp_config.json` (on Windows: `%USERPROFILE%\.gemini\config\mcp_config.json`) and replace `YOUR_PIHOLE_APP_PASSWORD`.

## Running Tests

```powershell
.venv\Scripts\python.exe -m pytest -v
```
