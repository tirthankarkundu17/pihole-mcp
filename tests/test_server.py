"""Tests for MCPServer tool registration and tool helpers."""

from pathlib import Path
from types import SimpleNamespace

from mcp.server.mcpserver.exceptions import ToolError
import pytest

from pihole_mcp.client import PiHoleAPIError
from pihole_mcp.server import (
    mcp,
    pihole_export_teleporter,
    pihole_get_database_history,
    pihole_get_database_summary,
    pihole_get_database_top_clients,
    pihole_get_database_top_domains,
    pihole_get_queries,
)


@pytest.mark.asyncio
async def test_all_pihole_tools_registered() -> None:
    tools = await mcp.list_tools()
    names = {tool.name for tool in tools}
    expected = {
        "pihole_get_summary",
        "pihole_get_blocking",
        "pihole_set_blocking",
        "pihole_get_queries",
        "pihole_get_database_summary",
        "pihole_get_database_top_domains",
        "pihole_get_database_top_clients",
        "pihole_get_database_history",
        "pihole_list_adlists",
        "pihole_add_adlist",
        "pihole_update_adlist",
        "pihole_delete_adlist",
        "pihole_list_domains",
        "pihole_add_domain",
        "pihole_delete_domain",
        "pihole_list_groups",
        "pihole_list_clients",
        "pihole_get_config",
        "pihole_update_config",
        "pihole_run_gravity",
        "pihole_export_teleporter",
    }
    assert expected == names


@pytest.mark.asyncio
async def test_export_teleporter_writes_to_directory_and_respects_overwrite(tmp_path: Path) -> None:
    payload = b"PK\x03\x04teleporter-archive"

    class FakeClient:
        async def export_teleporter(self) -> tuple[bytes, str]:
            return payload, "pi-hole-teleporter.zip"

    ctx = SimpleNamespace(
        request_context=SimpleNamespace(lifespan_context={"client": FakeClient()})
    )

    result = await pihole_export_teleporter(ctx, output_path=str(tmp_path))
    dest = tmp_path / "pi-hole-teleporter.zip"
    assert result["ok"] is True
    assert result["filename"] == "pi-hole-teleporter.zip"
    assert result["bytes"] == len(payload)
    assert Path(result["path"]) == dest.resolve()
    assert dest.read_bytes() == payload

    with pytest.raises(ToolError, match="already exists"):
        await pihole_export_teleporter(ctx, output_path=str(dest), overwrite=False)

    overwritten = await pihole_export_teleporter(ctx, output_path=str(dest), overwrite=True)
    assert overwritten["ok"] is True


@pytest.mark.asyncio
async def test_tool_surfaces_pihole_api_error_as_tool_error(tmp_path: Path) -> None:
    class FailingClient:
        async def export_teleporter(self) -> tuple[bytes, str]:
            raise PiHoleAPIError("GET /api/teleporter failed (403): Forbidden")

    ctx = SimpleNamespace(
        request_context=SimpleNamespace(lifespan_context={"client": FailingClient()})
    )

    with pytest.raises(ToolError, match="403"):
        await pihole_export_teleporter(ctx, output_path=str(tmp_path))


@pytest.mark.asyncio
async def test_historical_tools_resolve_days_and_iso_ranges() -> None:
    recorded: list[tuple[str, dict]] = []

    class FakeClient:
        async def get_queries(self, **kwargs: object) -> dict:
            recorded.append(("queries", dict(kwargs)))
            return {"queries": []}

        async def get_database_summary(self, **kwargs: object) -> dict:
            recorded.append(("summary", dict(kwargs)))
            return {"sum_queries": 100}

        async def get_database_top_domains(self, **kwargs: object) -> dict:
            recorded.append(("top_domains", dict(kwargs)))
            return {"domains": []}

        async def get_database_top_clients(self, **kwargs: object) -> dict:
            recorded.append(("top_clients", dict(kwargs)))
            return {"clients": []}

        async def get_database_history(self, **kwargs: object) -> dict:
            recorded.append(("history", dict(kwargs)))
            return {"history": []}

    ctx = SimpleNamespace(
        request_context=SimpleNamespace(lifespan_context={"client": FakeClient()})
    )

    await pihole_get_queries(ctx, length=100, days=10, cursor=500, disk=True)
    await pihole_get_database_summary(ctx, from_time="2026-12-10T00:00:00Z", until_time="2026-12-19T00:00:00Z")
    await pihole_get_database_top_domains(ctx, days=10, blocked=True, count=25)
    await pihole_get_database_top_clients(ctx, days=10, blocked=False, count=15)
    await pihole_get_database_history(ctx, days=10)

    assert recorded[0][0] == "queries"
    assert recorded[0][1]["until_ts"] - recorded[0][1]["from_ts"] == 10 * 86400
    assert recorded[0][1]["cursor"] == 500
    assert recorded[0][1]["disk"] is True

    assert recorded[1] == (
        "summary",
        {"from_ts": 1796860800, "until_ts": 1797638400},
    )
    assert recorded[2][1]["blocked"] is True
    assert recorded[2][1]["count"] == 25
    assert recorded[3][1]["blocked"] is False
    assert recorded[3][1]["count"] == 15
    assert recorded[4][1]["until_ts"] - recorded[4][1]["from_ts"] == 10 * 86400


@pytest.mark.asyncio
async def test_historical_tools_reject_ambiguous_or_invalid_inputs() -> None:
    class FakeClient:
        pass

    ctx = SimpleNamespace(
        request_context=SimpleNamespace(lifespan_context={"client": FakeClient()})
    )

    with pytest.raises(ToolError, match="not both"):
        await pihole_get_database_summary(ctx, from_time="2026-12-10", days=10)
    with pytest.raises(ToolError, match="positive integer"):
        await pihole_get_database_history(ctx, days=0)
    with pytest.raises(ToolError, match="between 1 and 500"):
        await pihole_get_database_top_domains(ctx, days=10, count=999)
    with pytest.raises(ToolError, match="between 1 and 1000"):
        await pihole_get_queries(ctx, length=2000)
