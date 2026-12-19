"""Tests for MCPServer tool registration and tool helpers."""

from pathlib import Path
from types import SimpleNamespace

from mcp.server.mcpserver.exceptions import ToolError
import pytest

from pihole_mcp.client import PiHoleAPIError
from pihole_mcp.server import mcp, pihole_export_teleporter


@pytest.mark.asyncio
async def test_all_pihole_tools_registered() -> None:
    tools = await mcp.list_tools()
    names = {tool.name for tool in tools}
    expected = {
        "pihole_get_summary",
        "pihole_get_blocking",
        "pihole_set_blocking",
        "pihole_get_queries",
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
