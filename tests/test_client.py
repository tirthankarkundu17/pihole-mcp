"""Unit tests for PiHoleClient using httpx.MockTransport."""

import json
import httpx
import pytest

from pihole_mcp.client import PiHoleAPIError, PiHoleClient, PiHoleConfig


@pytest.mark.asyncio
async def test_authenticates_and_reuses_session() -> None:
    calls: list[tuple[str, str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path, request.headers.get("X-FTL-SID")))
        if request.url.path == "/api/auth" and request.method == "POST":
            return httpx.Response(200, json={"session": {"valid": True, "sid": "sid-1", "csrf": "csrf-1"}})
        if request.url.path == "/api/auth" and request.method == "DELETE":
            return httpx.Response(204)
        if request.url.path == "/api/stats/summary":
            return httpx.Response(200, json={"queries": {"total": 100, "blocked": 25}})
        return httpx.Response(404)

    client = PiHoleClient(
        PiHoleConfig(base_url="https://pi.hole", password="secret", verify_tls=False),
        transport=httpx.MockTransport(handler),
    )

    first = await client.get_summary()
    second = await client.get_summary()
    await client.close()

    assert first["queries"]["total"] == 100
    assert second["queries"]["blocked"] == 25
    auth_posts = [c for c in calls if c[0] == "POST" and c[1] == "/api/auth"]
    assert len(auth_posts) == 1
    assert any(c[0] == "DELETE" and c[1] == "/api/auth" and c[2] == "sid-1" for c in calls)


@pytest.mark.asyncio
async def test_reauthenticates_once_on_401() -> None:
    sid_counter = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal sid_counter
        if request.url.path == "/api/auth" and request.method == "POST":
            sid_counter += 1
            return httpx.Response(200, json={"session": {"valid": True, "sid": f"sid-{sid_counter}"}})
        if request.url.path == "/api/dns/blocking":
            if request.headers.get("X-FTL-SID") == "sid-1":
                return httpx.Response(401, json={"error": {"message": "Session expired"}})
            return httpx.Response(200, json={"blocking": "enabled"})
        return httpx.Response(204)

    client = PiHoleClient(
        PiHoleConfig(base_url="https://pi.hole", password="secret"),
        transport=httpx.MockTransport(handler),
    )
    result = await client.get_blocking()
    await client.close()

    assert result == {"blocking": "enabled"}
    assert sid_counter == 2


@pytest.mark.asyncio
async def test_list_and_domain_url_encoding() -> None:
    seen: list[tuple[str, str, dict | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth":
            return httpx.Response(200, json={"session": {"valid": True, "sid": "sid-1"}})
        body = json.loads(request.content.decode()) if request.content else None
        seen.append((request.method, str(request.url), body))
        return httpx.Response(200, json={"ok": True})

    client = PiHoleClient(
        PiHoleConfig(base_url="https://pi.hole", password="secret"),
        transport=httpx.MockTransport(handler),
    )
    await client.delete_list("https://example.com/list.txt", list_type="block")
    await client.add_domain(r"(^|\.)facebook\.com$", rule_type="deny", kind="regex", groups=[3])
    await client.update_config({"dns": {"EDNS0ECS": False}})
    await client.close()

    assert seen[0][0] == "DELETE"
    assert "/api/lists/https%3A%2F%2Fexample.com%2Flist.txt?type=block" in seen[0][1]
    assert seen[1][0] == "POST"
    assert seen[1][1].endswith("/api/domains/deny/regex")
    assert seen[1][2]["groups"] == [3]
    assert seen[2][0] == "PATCH"
    assert seen[2][2] == {"config": {"dns": {"EDNS0ECS": False}}}


@pytest.mark.asyncio
async def test_missing_password_raises_clear_error() -> None:
    client = PiHoleClient(PiHoleConfig(base_url="https://pi.hole", password=""))
    with pytest.raises(PiHoleAPIError, match="PIHOLE_PASSWORD"):
        await client.get_summary()
    await client.close()


@pytest.mark.asyncio
async def test_export_teleporter_returns_binary_archive_and_filename() -> None:
    archive_bytes = b"PK\x03\x04fake-teleporter-zip-payload"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth":
            return httpx.Response(200, json={"session": {"valid": True, "sid": "sid-1"}})
        if request.url.path == "/api/teleporter" and request.method == "GET":
            return httpx.Response(
                200,
                content=archive_bytes,
                headers={
                    "Content-Type": "application/zip",
                    "Content-Disposition": 'attachment; filename="pi-hole_teleporter_test.zip"',
                },
            )
        return httpx.Response(204)

    client = PiHoleClient(
        PiHoleConfig(base_url="https://pi.hole", password="secret"),
        transport=httpx.MockTransport(handler),
    )
    data, filename = await client.export_teleporter()
    await client.close()

    assert data == archive_bytes
    assert filename == "pi-hole_teleporter_test.zip"


@pytest.mark.asyncio
async def test_export_teleporter_fallback_filename_and_empty_error() -> None:
    def handler_fallback(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth":
            return httpx.Response(200, json={"session": {"valid": True, "sid": "sid-1"}})
        if request.url.path == "/api/teleporter":
            return httpx.Response(200, content=b"PK\x03\x04data")
        return httpx.Response(204)

    client = PiHoleClient(
        PiHoleConfig(base_url="https://pi.hole", password="secret"),
        transport=httpx.MockTransport(handler_fallback),
    )
    data, filename = await client.export_teleporter()
    await client.close()

    assert data == b"PK\x03\x04data"
    assert filename.startswith("pi-hole-teleporter_") and filename.endswith(".zip")

    def handler_empty(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth":
            return httpx.Response(200, json={"session": {"valid": True, "sid": "sid-1"}})
        if request.url.path == "/api/teleporter":
            return httpx.Response(200, content=b"")
        return httpx.Response(204)

    empty_client = PiHoleClient(
        PiHoleConfig(base_url="https://pi.hole", password="secret"),
        transport=httpx.MockTransport(handler_empty),
    )
    with pytest.raises(PiHoleAPIError, match="empty archive"):
        await empty_client.export_teleporter()
    await empty_client.close()


@pytest.mark.asyncio
async def test_teleporter_403_includes_app_sudo_hint() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth":
            return httpx.Response(200, json={"session": {"valid": True, "sid": "sid-1"}})
        if request.url.path == "/api/teleporter":
            return httpx.Response(403, json={"error": {"message": "Forbidden"}})
        return httpx.Response(204)

    client = PiHoleClient(
        PiHoleConfig(base_url="https://pi.hole", password="secret"),
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(PiHoleAPIError, match="app_sudo"):
        await client.export_teleporter()
    await client.close()


@pytest.mark.asyncio
async def test_network_error_wraps_httpx_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    client = PiHoleClient(
        PiHoleConfig(base_url="https://pi.hole", password="secret"),
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(PiHoleAPIError, match="network error"):
        await client.get_blocking()
    await client.close()


@pytest.mark.asyncio
async def test_historical_queries_and_database_stats_endpoints() -> None:
    requests: list[tuple[str, dict[str, str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth":
            return httpx.Response(200, json={"session": {"valid": True, "sid": "sid-1"}})
        requests.append((request.url.path, dict(request.url.params)))
        return httpx.Response(200, json={"ok": True})

    client = PiHoleClient(
        PiHoleConfig(base_url="https://pi.hole", password="secret"),
        transport=httpx.MockTransport(handler),
    )
    await client.get_queries(
        length=250,
        from_ts=1796800000,
        until_ts=1797664000,
        cursor=15560000,
        disk=True,
        status="GRAVITY",
    )
    await client.get_database_summary(from_ts=1796800000, until_ts=1797664000)
    await client.get_database_top_domains(
        from_ts=1796800000, until_ts=1797664000, blocked=True, count=25
    )
    await client.get_database_top_clients(
        from_ts=1796800000, until_ts=1797664000, blocked=False, count=15
    )
    await client.get_database_history(from_ts=1796800000, until_ts=1797664000)
    await client.close()

    assert requests[0] == (
        "/api/queries",
        {
            "from": "1796800000",
            "until": "1797664000",
            "length": "250",
            "status": "GRAVITY",
            "cursor": "15560000",
            "disk": "true",
        },
    )
    assert requests[1] == (
        "/api/stats/database/summary",
        {"from": "1796800000", "until": "1797664000"},
    )
    assert requests[2] == (
        "/api/stats/database/top_domains",
        {"from": "1796800000", "until": "1797664000", "blocked": "true", "count": "25"},
    )
    assert requests[3] == (
        "/api/stats/database/top_clients",
        {"from": "1796800000", "until": "1797664000", "blocked": "false", "count": "15"},
    )
    assert requests[4] == (
        "/api/history/database",
        {"from": "1796800000", "until": "1797664000"},
    )


@pytest.mark.asyncio
async def test_add_list_sends_type_as_query_param() -> None:
    seen: list[tuple[str, str, dict[str, str], dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth":
            return httpx.Response(200, json={"session": {"valid": True, "sid": "sid-1"}})
        body = json.loads(request.content.decode()) if request.content else {}
        seen.append((request.method, request.url.path, dict(request.url.params), body))
        return httpx.Response(201, json={"lists": [{"address": body.get("address")}]})

    client = PiHoleClient(
        PiHoleConfig(base_url="https://pi.hole", password="secret"),
        transport=httpx.MockTransport(handler),
    )
    await client.add_list(
        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt",
        list_type="block",
        comment="HaGeZi Multi PRO",
        groups=[0],
        enabled=True,
    )
    await client.add_list(
        "https://example.com/allow.txt",
        list_type="allow",
        groups=[0, 1],
        enabled=False,
    )
    await client.close()

    assert seen[0] == (
        "POST",
        "/api/lists",
        {"type": "block"},
        {
            "address": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt",
            "comment": "HaGeZi Multi PRO",
            "enabled": True,
            "groups": [0],
        },
    )
    assert seen[1] == (
        "POST",
        "/api/lists",
        {"type": "allow"},
        {
            "address": "https://example.com/allow.txt",
            "comment": "",
            "enabled": False,
            "groups": [0, 1],
        },
    )
