"""Async REST client for Pi-hole v6 FTL API."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
import os
from pathlib import Path
import re
from typing import Any
from urllib.parse import quote, unquote

import httpx


class PiHoleAPIError(RuntimeError):
    """Raised when the Pi-hole v6 API returns an error or invalid response."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class PiHoleConfig:
    """Connection settings for the Pi-hole v6 API."""

    base_url: str
    password: str
    verify_tls: bool = True
    timeout: float = 30.0

    @classmethod
    def from_env(cls) -> "PiHoleConfig":
        """Build configuration from environment variables."""
        base_url = os.environ.get("PIHOLE_URL", "http://pi.hole").strip().rstrip("/")
        password = os.environ.get("PIHOLE_PASSWORD", "")
        verify_raw = os.environ.get("PIHOLE_VERIFY_TLS", "true").strip().lower()
        verify_tls = verify_raw not in {"0", "false", "no", "off"}
        timeout = float(os.environ.get("PIHOLE_TIMEOUT", "30"))
        return cls(
            base_url=base_url,
            password=password,
            verify_tls=verify_tls,
            timeout=timeout,
        )


class PiHoleClient:
    """Session-aware async client for Pi-hole v6 (/api/*)."""

    def __init__(
        self,
        config: PiHoleConfig,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.config = config
        self._http = httpx.AsyncClient(
            base_url=config.base_url,
            verify=config.verify_tls,
            timeout=config.timeout,
            transport=transport,
        )
        self._sid: str | None = None
        self._csrf: str | None = None
        self._auth_lock = asyncio.Lock()

    async def authenticate(self, force: bool = False) -> None:
        """Obtain and cache a Pi-hole v6 session ID (sid)."""
        async with self._auth_lock:
            if self._sid and not force:
                return
            if not self.config.password:
                raise PiHoleAPIError(
                    "PIHOLE_PASSWORD is not set. Configure a Pi-hole App Password in your MCP env."
                )

            try:
                response = await self._http.post(
                    "/api/auth",
                    json={"password": self.config.password},
                )
            except httpx.HTTPError as exc:
                raise PiHoleAPIError(
                    f"POST /api/auth network error ({self.config.base_url}): {exc}"
                ) from exc
            if response.status_code >= 400:
                raise PiHoleAPIError(
                    f"Authentication failed ({response.status_code}): {self._extract_error(response)}",
                    status_code=response.status_code,
                )

            payload = response.json()
            session = payload.get("session", {})
            if not session.get("valid") or not session.get("sid"):
                message = session.get("message") or "Invalid Pi-hole credentials."
                raise PiHoleAPIError(f"Authentication rejected: {message}", status_code=401)

            self._sid = session["sid"]
            self._csrf = session.get("csrf")

    async def close(self) -> None:
        """Terminate the cached session cleanly and close the HTTP client."""
        try:
            if self._sid:
                headers = {"X-FTL-SID": self._sid}
                if self._csrf:
                    headers["X-FTL-CSRF"] = self._csrf
                await self._http.delete("/api/auth", headers=headers)
        except httpx.HTTPError:
            pass
        finally:
            self._sid = None
            self._csrf = None
            await self._http.aclose()

    @staticmethod
    def _extract_error(response: httpx.Response) -> str:
        try:
            data = response.json()
            err = data.get("error")
            if isinstance(err, dict):
                parts = [err.get("key", ""), err.get("message", ""), err.get("hint", "")]
                joined = " - ".join(p for p in parts if p)
                if joined:
                    return joined
            if isinstance(data, dict) and data.get("message"):
                return str(data["message"])
        except ValueError:
            pass
        return response.text.strip() or f"HTTP {response.status_code}"

    async def _send(
        self,
        method: str,
        path: str,
        *,
        retry_on_401: bool = True,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> httpx.Response:
        if not self._sid:
            await self.authenticate()

        headers = dict(kwargs.pop("headers", {}))
        if self._sid:
            headers["X-FTL-SID"] = self._sid
        if self._csrf:
            headers["X-FTL-CSRF"] = self._csrf

        try:
            response = await self._http.request(
                method,
                path,
                headers=headers,
                timeout=timeout or self.config.timeout,
                **kwargs,
            )
        except httpx.HTTPError as exc:
            raise PiHoleAPIError(
                f"{method} {path} network error ({self.config.base_url}): {exc}"
            ) from exc

        if response.status_code == 401 and retry_on_401:
            await self.authenticate(force=True)
            return await self._send(
                method,
                path,
                retry_on_401=False,
                timeout=timeout,
                **kwargs,
            )

        if response.status_code >= 400:
            detail = self._extract_error(response)
            if response.status_code == 403 and (
                path.startswith("/api/config") or path.startswith("/api/teleporter")
            ):
                detail += " (Hint: this endpoint requires webserver.api.app_sudo = true when using an App Password)"
            raise PiHoleAPIError(
                f"{method} {path} failed ({response.status_code}): {detail}",
                status_code=response.status_code,
            )

        return response

    async def _request(
        self,
        method: str,
        path: str,
        *,
        retry_on_401: bool = True,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> Any:
        response = await self._send(
            method,
            path,
            retry_on_401=retry_on_401,
            timeout=timeout,
            **kwargs,
        )

        if response.status_code == 204 or not response.content:
            return {"ok": True}

        content_type = response.headers.get("content-type", "")
        if "application/json" in content_type:
            return response.json()
        return {"text": response.text}

    # --- Stats & Queries ---

    async def get_summary(self) -> Any:
        return await self._request("GET", "/api/stats/summary")

    async def get_blocking(self) -> Any:
        return await self._request("GET", "/api/dns/blocking")

    async def set_blocking(self, blocking: bool, timer: int | None = None) -> Any:
        body: dict[str, Any] = {"blocking": blocking}
        if timer is not None:
            body["timer"] = timer
        return await self._request("POST", "/api/dns/blocking", json=body)

    @staticmethod
    def _database_range_params(
        from_ts: int | None = None,
        until_ts: int | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if from_ts is not None:
            params["from"] = from_ts
        if until_ts is not None:
            params["until"] = until_ts
        for key, value in extra.items():
            if value is not None:
                params[key] = value
        return params

    async def get_queries(
        self,
        *,
        length: int = 50,
        domain: str | None = None,
        client: str | None = None,
        status: str | None = None,
        from_ts: int | None = None,
        until_ts: int | None = None,
        cursor: int | None = None,
        disk: bool | None = None,
    ) -> Any:
        params = self._database_range_params(
            from_ts=from_ts,
            until_ts=until_ts,
            length=length,
            domain=domain or None,
            client=client or None,
            status=status or None,
            cursor=cursor,
            disk=("true" if disk else "false") if disk is not None else None,
        )
        timeout = 60.0 if disk else None
        return await self._request("GET", "/api/queries", params=params, timeout=timeout)

    async def get_database_summary(
        self,
        *,
        from_ts: int | None = None,
        until_ts: int | None = None,
    ) -> Any:
        params = self._database_range_params(from_ts=from_ts, until_ts=until_ts)
        return await self._request("GET", "/api/stats/database/summary", params=params or None)

    async def get_database_top_domains(
        self,
        *,
        from_ts: int | None = None,
        until_ts: int | None = None,
        blocked: bool = False,
        count: int = 20,
    ) -> Any:
        params = self._database_range_params(
            from_ts=from_ts,
            until_ts=until_ts,
            blocked="true" if blocked else "false",
            count=count,
        )
        return await self._request("GET", "/api/stats/database/top_domains", params=params)

    async def get_database_top_clients(
        self,
        *,
        from_ts: int | None = None,
        until_ts: int | None = None,
        blocked: bool = False,
        count: int = 20,
    ) -> Any:
        params = self._database_range_params(
            from_ts=from_ts,
            until_ts=until_ts,
            blocked="true" if blocked else "false",
            count=count,
        )
        return await self._request("GET", "/api/stats/database/top_clients", params=params)

    async def get_database_history(
        self,
        *,
        from_ts: int | None = None,
        until_ts: int | None = None,
    ) -> Any:
        params = self._database_range_params(from_ts=from_ts, until_ts=until_ts)
        return await self._request("GET", "/api/history/database", params=params or None)

    # --- Lists (Adlists) ---

    async def get_lists(self, list_type: str | None = None) -> Any:
        params = {"type": list_type} if list_type else None
        return await self._request("GET", "/api/lists", params=params)

    async def add_list(
        self,
        address: str,
        *,
        list_type: str = "block",
        comment: str = "",
        groups: list[int] | None = None,
        enabled: bool = True,
    ) -> Any:
        body: dict[str, Any] = {
            "address": address,
            "comment": comment,
            "enabled": enabled,
            "groups": groups if groups is not None else [0],
        }
        return await self._request(
            "POST",
            "/api/lists",
            params={"type": list_type},
            json=body,
        )

    async def update_list(
        self,
        address: str,
        *,
        list_type: str = "block",
        enabled: bool | None = None,
        comment: str | None = None,
        groups: list[int] | None = None,
    ) -> Any:
        encoded = quote(address, safe="")
        body: dict[str, Any] = {}
        if enabled is not None:
            body["enabled"] = enabled
        if comment is not None:
            body["comment"] = comment
        if groups is not None:
            body["groups"] = groups
        return await self._request(
            "PUT",
            f"/api/lists/{encoded}",
            params={"type": list_type},
            json=body,
        )

    async def delete_list(self, address: str, *, list_type: str = "block") -> Any:
        encoded = quote(address, safe="")
        return await self._request(
            "DELETE",
            f"/api/lists/{encoded}",
            params={"type": list_type},
        )

    # --- Domains (Exact / Regex Allow & Deny) ---

    async def get_domains(
        self,
        *,
        rule_type: str | None = None,
        kind: str | None = None,
    ) -> Any:
        path = "/api/domains"
        if rule_type and kind:
            path = f"/api/domains/{rule_type}/{kind}"
        elif rule_type:
            path = f"/api/domains/{rule_type}"
        return await self._request("GET", path)

    async def add_domain(
        self,
        domain: str,
        *,
        rule_type: str = "deny",
        kind: str = "exact",
        comment: str = "",
        groups: list[int] | None = None,
        enabled: bool = True,
    ) -> Any:
        body: dict[str, Any] = {
            "domain": domain,
            "comment": comment,
            "enabled": enabled,
            "groups": groups if groups is not None else [0],
        }
        return await self._request("POST", f"/api/domains/{rule_type}/{kind}", json=body)

    async def delete_domain(
        self,
        domain: str,
        *,
        rule_type: str,
        kind: str,
    ) -> Any:
        encoded = quote(domain, safe="")
        return await self._request(
            "DELETE",
            f"/api/domains/{rule_type}/{kind}/{encoded}",
        )

    # --- Groups, Clients, Config, Gravity ---

    async def get_groups(self) -> Any:
        return await self._request("GET", "/api/groups")

    async def get_clients(self) -> Any:
        return await self._request("GET", "/api/clients")

    async def get_config(self, section: str | None = None) -> Any:
        path = f"/api/config/{section.lstrip('/')}" if section else "/api/config"
        return await self._request("GET", path)

    async def update_config(self, patch: dict[str, Any]) -> Any:
        return await self._request("PATCH", "/api/config", json={"config": patch})

    async def run_gravity(self) -> Any:
        return await self._request("POST", "/api/action/gravity", timeout=120.0)

    @staticmethod
    def _filename_from_disposition(header: str) -> str | None:
        match = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?', header, re.IGNORECASE)
        if not match:
            return None
        raw = unquote(match.group(1).strip()).replace("\\", "/")
        name = Path(raw).name
        if not name or name in {".", ".."}:
            return None
        return name

    async def export_teleporter(self) -> tuple[bytes, str]:
        """Download a Pi-hole Teleporter backup archive via GET /api/teleporter."""
        response = await self._send("GET", "/api/teleporter", timeout=120.0)
        if not response.content:
            raise PiHoleAPIError("GET /api/teleporter returned an empty archive.")

        filename = self._filename_from_disposition(
            response.headers.get("content-disposition", "")
        )
        if not filename:
            stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H-%M-%S_UTC")
            filename = f"pi-hole-teleporter_{stamp}.zip"
        return response.content, filename
