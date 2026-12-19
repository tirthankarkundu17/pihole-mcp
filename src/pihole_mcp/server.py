"""MCP server (mcp 2.x MCPServer) exposing Pi-hole v6 REST API tools."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from functools import wraps
import hashlib
from pathlib import Path
from typing import Any, Literal, ParamSpec, TypeVar

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from pihole_mcp.client import PiHoleAPIError, PiHoleClient, PiHoleConfig
from pihole_mcp.validators import (
    validate_adlist_url,
    validate_domain_rule,
    validate_time_range,
)

P = ParamSpec("P")
R = TypeVar("R")


@asynccontextmanager
async def app_lifespan(_server: MCPServer) -> AsyncIterator[dict[str, PiHoleClient]]:
    """Manage a single session-cached PiHoleClient across tool calls."""
    client = PiHoleClient(PiHoleConfig.from_env())
    try:
        yield {"client": client}
    finally:
        await client.close()


mcp = MCPServer("pihole", lifespan=app_lifespan)


def _client(ctx: Context) -> PiHoleClient:
    return ctx.request_context.lifespan_context["client"]


def _tool_errors(fn: Callable[P, Awaitable[R]]) -> Callable[P, Awaitable[R]]:
    """Surface API, validation, and filesystem errors as MCP ToolError."""

    @wraps(fn)
    async def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        try:
            return await fn(*args, **kwargs)
        except ToolError:
            raise
        except (PiHoleAPIError, ValueError, OSError) as exc:
            raise ToolError(str(exc)) from exc

    return wrapper


@mcp.tool()
@_tool_errors
async def pihole_get_summary(ctx: Context) -> Any:
    """Get Pi-hole DNS summary statistics (queries, blocked %, gravity count, clients)."""
    return await _client(ctx).get_summary()


@mcp.tool()
@_tool_errors
async def pihole_get_blocking(ctx: Context) -> Any:
    """Check whether Pi-hole DNS blocking is currently enabled or paused on a timer."""
    return await _client(ctx).get_blocking()


@mcp.tool()
@_tool_errors
async def pihole_set_blocking(
    ctx: Context,
    blocking: bool,
    timer_seconds: int | None = None,
) -> Any:
    """Enable or disable Pi-hole DNS blocking, optionally with an auto-restore timer in seconds."""
    if timer_seconds is not None and timer_seconds <= 0:
        raise ValueError("timer_seconds must be a positive integer.")
    return await _client(ctx).set_blocking(blocking=blocking, timer=timer_seconds)


def _resolve_time_window(
    from_time: int | float | str | None,
    until_time: int | float | str | None,
    days: int | None,
) -> tuple[int | None, int | None]:
    """Resolve either a rolling `days` window or explicit `from_time`/`until_time` bounds."""
    if days is not None:
        if isinstance(days, bool) or days <= 0:
            raise ValueError("days must be a positive integer.")
        if from_time is not None or until_time is not None:
            raise ValueError("Specify either 'days' or 'from_time'/'until_time', not both.")
        until_ts = int(datetime.now(timezone.utc).timestamp())
        return until_ts - days * 86400, until_ts
    return validate_time_range(from_time, until_time)


@mcp.tool()
@_tool_errors
async def pihole_get_queries(
    ctx: Context,
    length: int = 50,
    domain: str | None = None,
    client: str | None = None,
    status: str | None = None,
    from_time: int | float | str | None = None,
    until_time: int | float | str | None = None,
    days: int | None = None,
    cursor: int | None = None,
    disk: bool | None = None,
) -> Any:
    """Fetch DNS query logs from FTL with optional filters, pagination cursor, and historical DB lookup.

    Pass ``days`` (e.g. ``10``) or ``from_time``/``until_time`` (Unix epoch or ISO-8601)
    with ``disk=True`` to query beyond the default 24-hour in-memory window.
    """
    if length < 1 or length > 1000:
        raise ValueError("length must be between 1 and 1000.")
    if cursor is not None and cursor < 0:
        raise ValueError("cursor must be a non-negative query ID.")
    from_ts, until_ts = _resolve_time_window(from_time, until_time, days)
    return await _client(ctx).get_queries(
        length=length,
        domain=domain,
        client=client,
        status=status,
        from_ts=from_ts,
        until_ts=until_ts,
        cursor=cursor,
        disk=disk,
    )


@mcp.tool()
@_tool_errors
async def pihole_get_database_summary(
    ctx: Context,
    from_time: int | float | str | None = None,
    until_time: int | float | str | None = None,
    days: int | None = None,
) -> Any:
    """Get aggregate query/block totals from pihole-FTL.db over a historical time window."""
    from_ts, until_ts = _resolve_time_window(from_time, until_time, days)
    return await _client(ctx).get_database_summary(from_ts=from_ts, until_ts=until_ts)


@mcp.tool()
@_tool_errors
async def pihole_get_database_top_domains(
    ctx: Context,
    from_time: int | float | str | None = None,
    until_time: int | float | str | None = None,
    days: int | None = None,
    blocked: bool = False,
    count: int = 20,
) -> Any:
    """Get top requested or blocked domains from pihole-FTL.db over a historical time window."""
    if count < 1 or count > 500:
        raise ValueError("count must be between 1 and 500.")
    from_ts, until_ts = _resolve_time_window(from_time, until_time, days)
    return await _client(ctx).get_database_top_domains(
        from_ts=from_ts,
        until_ts=until_ts,
        blocked=blocked,
        count=count,
    )


@mcp.tool()
@_tool_errors
async def pihole_get_database_top_clients(
    ctx: Context,
    from_time: int | float | str | None = None,
    until_time: int | float | str | None = None,
    days: int | None = None,
    blocked: bool = False,
    count: int = 20,
) -> Any:
    """Get top clients (overall or blocked) from pihole-FTL.db over a historical time window."""
    if count < 1 or count > 500:
        raise ValueError("count must be between 1 and 500.")
    from_ts, until_ts = _resolve_time_window(from_time, until_time, days)
    return await _client(ctx).get_database_top_clients(
        from_ts=from_ts,
        until_ts=until_ts,
        blocked=blocked,
        count=count,
    )


@mcp.tool()
@_tool_errors
async def pihole_get_database_history(
    ctx: Context,
    from_time: int | float | str | None = None,
    until_time: int | float | str | None = None,
    days: int | None = None,
) -> Any:
    """Get time-bucketed DNS query history from pihole-FTL.db over a historical time window."""
    from_ts, until_ts = _resolve_time_window(from_time, until_time, days)
    return await _client(ctx).get_database_history(from_ts=from_ts, until_ts=until_ts)


@mcp.tool()
@_tool_errors
async def pihole_list_adlists(
    ctx: Context,
    list_type: Literal["block", "allow"] | None = None,
) -> Any:
    """List subscribed Pi-hole adlists with enabled state, status, domain counts, and invalid counts."""
    return await _client(ctx).get_lists(list_type=list_type)


@mcp.tool()
@_tool_errors
async def pihole_add_adlist(
    ctx: Context,
    address: str,
    list_type: Literal["block", "allow"] = "block",
    comment: str = "",
    groups: list[int] | None = None,
    enabled: bool = True,
) -> Any:
    """Subscribe to a new adlist URL after checking for common URL mistakes."""
    issues = validate_adlist_url(address)
    if issues and list_type == "block":
        raise ValueError("Adlist validation failed: " + " ".join(issues))
    return await _client(ctx).add_list(
        address,
        list_type=list_type,
        comment=comment,
        groups=groups,
        enabled=enabled,
    )


@mcp.tool()
@_tool_errors
async def pihole_update_adlist(
    ctx: Context,
    address: str,
    list_type: Literal["block", "allow"] = "block",
    enabled: bool | None = None,
    comment: str | None = None,
    groups: list[int] | None = None,
) -> Any:
    """Enable, disable, or update groups/comment on an existing adlist URL."""
    return await _client(ctx).update_list(
        address,
        list_type=list_type,
        enabled=enabled,
        comment=comment,
        groups=groups,
    )


@mcp.tool()
@_tool_errors
async def pihole_delete_adlist(
    ctx: Context,
    address: str,
    list_type: Literal["block", "allow"] = "block",
) -> Any:
    """Remove a subscribed adlist URL from Pi-hole."""
    return await _client(ctx).delete_list(address, list_type=list_type)


@mcp.tool()
@_tool_errors
async def pihole_list_domains(
    ctx: Context,
    rule_type: Literal["allow", "deny"] | None = None,
    kind: Literal["exact", "regex"] | None = None,
) -> Any:
    """List custom exact or regex allow/deny domain rules."""
    if kind and not rule_type:
        raise ValueError("rule_type ('allow' or 'deny') is required when filtering by kind.")
    return await _client(ctx).get_domains(rule_type=rule_type, kind=kind)


@mcp.tool()
@_tool_errors
async def pihole_add_domain(
    ctx: Context,
    domain: str,
    rule_type: Literal["allow", "deny"] = "deny",
    kind: Literal["exact", "regex"] = "exact",
    comment: str = "",
    groups: list[int] | None = None,
    enabled: bool = True,
) -> Any:
    """Add an exact or regex allow/deny domain rule after validating regex/domain syntax."""
    issues = validate_domain_rule(kind, domain)
    if issues:
        raise ValueError("Domain/regex validation failed: " + " ".join(issues))
    return await _client(ctx).add_domain(
        domain,
        rule_type=rule_type,
        kind=kind,
        comment=comment,
        groups=groups,
        enabled=enabled,
    )


@mcp.tool()
@_tool_errors
async def pihole_delete_domain(
    ctx: Context,
    domain: str,
    rule_type: Literal["allow", "deny"],
    kind: Literal["exact", "regex"],
) -> Any:
    """Delete a custom exact or regex allow/deny domain rule."""
    return await _client(ctx).delete_domain(domain, rule_type=rule_type, kind=kind)


@mcp.tool()
@_tool_errors
async def pihole_list_groups(ctx: Context) -> Any:
    """List all Pi-hole client/domain groups."""
    return await _client(ctx).get_groups()


@mcp.tool()
@_tool_errors
async def pihole_list_clients(ctx: Context) -> Any:
    """List configured Pi-hole clients and their group assignments."""
    return await _client(ctx).get_clients()


@mcp.tool()
@_tool_errors
async def pihole_get_config(ctx: Context, section: str | None = None) -> Any:
    """Inspect Pi-hole v6 configuration (optionally scoped to a section like 'dns' or 'database')."""
    return await _client(ctx).get_config(section=section)


@mcp.tool()
@_tool_errors
async def pihole_update_config(ctx: Context, config_patch: dict[str, Any]) -> Any:
    """Patch Pi-hole v6 configuration keys (requires webserver.api.app_sudo=true when using an App Password)."""
    if not config_patch:
        raise ValueError("config_patch must not be empty.")
    return await _client(ctx).update_config(config_patch)


@mcp.tool()
@_tool_errors
async def pihole_run_gravity(ctx: Context) -> Any:
    """Trigger a Pi-hole Gravity update (equivalent to 'pihole -g')."""
    return await _client(ctx).run_gravity()


@mcp.tool()
@_tool_errors
async def pihole_export_teleporter(
    ctx: Context,
    output_path: str,
    overwrite: bool = False,
) -> Any:
    """Export a Pi-hole Teleporter backup archive (.zip) to a local file or directory path."""
    if not output_path or not output_path.strip():
        raise ValueError("output_path must not be empty.")

    data, default_filename = await _client(ctx).export_teleporter()
    raw_path = output_path.strip()
    target = Path(raw_path).expanduser()

    if raw_path.endswith(("/", "\\")) or target.is_dir():
        target.mkdir(parents=True, exist_ok=True)
        dest = target / default_filename
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        dest = target

    if dest.exists() and not overwrite:
        raise ValueError(f"Destination file already exists: {dest}. Pass overwrite=True to replace it.")

    dest.write_bytes(data)
    return {
        "ok": True,
        "path": str(dest.resolve()),
        "filename": dest.name,
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def main() -> None:
    """Run the Pi-hole MCP server over stdio."""
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
