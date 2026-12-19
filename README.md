# Pi-hole v6 MCP Server (`pihole-mcp`)

A local Python **MCPServer** (`mcp` 2.x + `httpx`) for inspecting and managing a **Pi-hole v6** instance via its built-in `/api/*` REST interface.

## Features

- **Session-cached auth** (`POST /api/auth` + `X-FTL-SID` / `X-FTL-CSRF`, auto-reauth on `401`, `DELETE /api/auth` on shutdown) so it stays well under `webserver.api.max_sessions`.
- **Pre-flight validation** on `pihole_add_domain` and `pihole_add_adlist` to catch common Pi-hole mistakes (glob `*` wildcards in POSIX ERE regexes, double-escaped `\\.` / `$$`, `WHITELIST.txt` added as a blocklist, or HTML pages).
- **Actionable MCP errors** surfacing HTTP status codes, network failures, and `app_sudo` hints directly via `ToolError`.

### Tools Included

| Category | Tools |
| --- | --- |
| **Status & Logs** | `pihole_get_summary`, `pihole_get_blocking`, `pihole_set_blocking`, `pihole_get_queries`, `pihole_get_database_summary`, `pihole_get_database_top_domains`, `pihole_get_database_top_clients`, `pihole_get_database_history` |
| **Adlists** | `pihole_list_adlists`, `pihole_add_adlist`, `pihole_update_adlist`, `pihole_delete_adlist` |
| **Domain Rules** | `pihole_list_domains`, `pihole_add_domain`, `pihole_delete_domain` |
| **Groups & Clients** | `pihole_list_groups`, `pihole_list_clients` |
| **Config & Actions** | `pihole_get_config`, `pihole_update_config`, `pihole_run_gravity`, `pihole_export_teleporter` |

## Prerequisites (Pi-hole Setup)

1. Ensure you are running **Pi-hole v6** (which serves the `/api/*` REST API natively).
2. Create an **App Password** in the Pi-hole Web UI (**Settings → Web interface / API**).
3. *(Optional, required for config writes and Teleporter backups)* Enable **`webserver.api.app_sudo`** under **Settings → All settings → Webserver and API** (*Expert* mode) if you want to modify Pi-hole config via `pihole_update_config` or export Teleporter `.zip` backups via `pihole_export_teleporter`:

   ![Enable webserver.api.app_sudo in Pi-hole Web UI](docs/sudo-api.png)

## Installation & Configuration

Add the `pihole` server entry to your MCP client configuration (for Antigravity: `~/.gemini/config/mcp_config.json`, or `%USERPROFILE%\.gemini\config\mcp_config.json` on Windows) and set `PIHOLE_URL` and `PIHOLE_PASSWORD`.

### Option 1: `uvx` (Recommended — Zero Clone, Cross-Platform)

Requires [`uv`](https://docs.astral.sh/uv/) (`uvx`). `uvx` automatically creates and caches an isolated virtual environment, fetches the package from GitHub, and runs `pihole-mcp` without needing a local clone or OS-specific Python paths.

Copy [mcp_config.example.json](mcp_config.example.json):

```json
{
  "mcpServers": {
    "pihole": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/tirthankarkundu17/pihole-mcp",
        "pihole-mcp"
      ],
      "env": {
        "PIHOLE_URL": "YOUR_PIHOLE_URL",
        "PIHOLE_PASSWORD": "YOUR_PIHOLE_APP_PASSWORD",
        "PIHOLE_VERIFY_TLS": "false"
      }
    }
  }
}
```

> **Tip:** To force `uvx` to pick up new commits immediately, run `uvx --refresh --from git+https://github.com/tirthankarkundu17/pihole-mcp pihole-mcp` or pin a branch/tag (e.g. `@main`).

### Option 2: `pipx` / `pip` Global Entry Point

If you prefer installing the `pihole-mcp` CLI globally:

```bash
pipx install git+https://github.com/tirthankarkundu17/pihole-mcp
```

Then configure your MCP client with `"command": "pihole-mcp"` and `"args": []`:

```json
{
  "mcpServers": {
    "pihole": {
      "command": "pihole-mcp",
      "args": [],
      "env": {
        "PIHOLE_URL": "YOUR_PIHOLE_URL",
        "PIHOLE_PASSWORD": "YOUR_PIHOLE_APP_PASSWORD",
        "PIHOLE_VERIFY_TLS": "false"
      }
    }
  }
}
```

### Option 3: Local Clone & Virtual Environment (Development)

Clone the repository and install in editable mode inside `.venv`:

```powershell
git clone https://github.com/tirthankarkundu17/pihole-mcp.git
cd pihole-mcp
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

*(On macOS/Linux, use `.venv/bin/python -m pip install -e ".[dev]"`.)*

Point your MCP client at the venv's Python executable (or use `uv --directory /path/to/pihole-mcp run pihole-mcp`):

```json
{
  "mcpServers": {
    "pihole": {
      "command": "/path/to/pihole-mcp/.venv/bin/python",
      "args": ["-m", "pihole_mcp.server"],
      "env": {
        "PIHOLE_URL": "YOUR_PIHOLE_URL",
        "PIHOLE_PASSWORD": "YOUR_PIHOLE_APP_PASSWORD",
        "PIHOLE_VERIFY_TLS": "false"
      }
    }
  }
}
```

*(On Windows, set `"command"` to `"C:\\path\\to\\pihole-mcp\\.venv\\Scripts\\python.exe"`.)*

## Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `PIHOLE_URL` | No | `http://pi.hole` | Base URL of your Pi-hole v6 instance (e.g., `https://pi.hole` or `https://192.168.1.2`). |
| `PIHOLE_PASSWORD` | **Yes** | — | Pi-hole App Password generated in the Web UI. |
| `PIHOLE_VERIFY_TLS` | No | `true` | Set to `false` if Pi-hole uses a self-signed HTTPS certificate. |
| `PIHOLE_TIMEOUT` | No | `30` | Default HTTP request timeout in seconds (`run_gravity` and `export_teleporter` use `120`s). |

## Example Prompts

Once connected in your MCP client, you can ask your assistant things like:

- *"Use `pihole` to analyze my current setup, adlists, groups, and recent query logs."*
- *"Export a Pi-hole Teleporter backup into `./tmp`."*
- *"Pause Pi-hole blocking for 5 minutes."*
- *"Check why `example.com` is being blocked and add an allow rule if needed."*
- *"Remove broken or redundant adlists and run Gravity."*

## Running Tests

```powershell
.venv\Scripts\python.exe -m pytest -v
```
