"""Tests for MCPServer tool registration."""

import pytest

from pihole_mcp.server import mcp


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
    }
    assert expected == names
