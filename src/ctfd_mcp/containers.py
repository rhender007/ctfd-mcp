"""
Instance backends: ctfd-whale (dynamic_docker), ctfd-owl (dynamic_check_docker)
and Kubernetes-style /api/v1/k8s endpoints.
"""

from __future__ import annotations

import datetime
from typing import Any

import httpx

from .errors import (
    AuthError,
    CTFdClientError,
    ForbiddenError,
    NoInstanceError,
    NotFoundError,
    RateLimitError,
)
from .responses import _raise_for_status, _redirected_to_login

# frankli0324/ctfd-whale (current) first, then the original glzjin/CTFd-Whale.
WHALE_PATHS = ("/api/v1/plugins/ctfd-whale/container", "/plugins/ctfd-whale/container")
OWL_PATH = "/plugins/ctfd-owl/container"


class _NoWhaleRoutes(Exception):
    """Neither ctfd-whale route exists on this CTFd."""


def _route_missing(exc: NotFoundError) -> bool:
    """A 404 because the route does not exist, not a plugin's own 'not found'."""
    return "CTFd said" not in str(exc)


def _plugin_message(payload: dict[str, Any]) -> str | None:
    message = payload.get("message") or payload.get("msg")
    return str(message) if message else None


def _instance_status(
    backend: str,
    challenge_id: Any,
    running: bool,
    connection_info: Any,
    remaining: Any,
    **extra: Any,
) -> dict[str, Any]:
    status: dict[str, Any] = {
        "challenge_id": challenge_id,
        "backend": backend,
        "running": running,
        "connection_info": connection_info if running else None,
    }
    if running and isinstance(remaining, (int, float)):
        seconds = max(int(remaining), 0)
        expires = datetime.datetime.now(datetime.UTC) + datetime.timedelta(
            seconds=seconds
        )
        status["remaining_seconds"] = seconds
        status["expires_at"] = (
            expires.replace(microsecond=0).isoformat().replace("+00:00", "Z")
        )
    status.update({k: v for k, v in extra.items() if v is not None})
    return status


class ContainerMixin:
    """
    Container start/stop for CTFdClient.

    Relies on CTFdClient for `config`, `_client`, `_request`, `get_challenge`,
    login and CSRF state.
    """

    _whale_path: str | None = None

    async def start_dynamic_container(self, challenge_id: int) -> dict[str, Any]:
        """Start a dynamic_docker instance (ctfd-whale)."""
        payload = await self._request(
            "POST",
            "/api/v1/containers",
            json={"challenge_id": challenge_id},
        )
        # Some ctfd-whale deployments return connection details at the top level; prefer data if present.
        data = payload.get("data") or payload or {}
        host = data.get("host") or data.get("docker_server")
        port = data.get("port")
        connection_info = data.get("connection_info")
        if not connection_info and host and port:
            connection_info = f"{host}:{port}"
        return self._trim_none(
            {
                "id": data.get("id"),
                "challenge_id": data.get("challenge_id"),
                "state": data.get("state"),
                "connection_info": connection_info,
                "ip": data.get("ip"),
                "port": port,
                "host": host,
                "container_id": data.get("container_id"),
                "created": data.get("created"),
                "raw": data,
            }
        )

    async def stop_dynamic_container(self, container_id: int) -> dict[str, Any]:
        """Stop a dynamic_docker instance."""
        payload = await self._request(
            "DELETE",
            f"/api/v1/containers/{container_id}",
        )
        data = payload.get("data") or payload or {}
        message = data.get("message") or data or "stopped"
        if isinstance(message, dict):
            message = message.get("message") or str(message)
        return self._trim_none(
            {
                "status": data.get("status") or payload.get("success"),
                "message": message,
                "raw": data,
            }
        )

    async def start_k8s_container(self, challenge_id: int) -> dict[str, Any]:
        """
        Start a Kubernetes-backed instance exposed via /api/v1/k8s endpoints.
        Uses multipart form with nonce/CSRF token when available, then polls the GET endpoint
        for connection details.
        """
        files = {"challenge_id": (None, str(challenge_id))}
        if self._csrf_token:
            files["nonce"] = (None, self._csrf_token)

        await self._k8s_request(
            "POST", "/api/v1/k8s/create", files=files, action="start"
        )
        status = await self._get_k8s_container(challenge_id)
        return self._trim_none(status)

    async def stop_k8s_container(self, challenge_id: int) -> dict[str, Any]:
        """
        Stop a Kubernetes-backed instance exposed via /api/v1/k8s endpoints.
        """
        files = {"challenge_id": (None, str(challenge_id))}
        if self._csrf_token:
            files["nonce"] = (None, self._csrf_token)

        await self._k8s_request(
            "POST", "/api/v1/k8s/delete", files=files, action="stop"
        )
        status = await self._get_k8s_container(challenge_id)
        status["status"] = (
            "stopped" if not status.get("instance_running") else "running"
        )
        return self._trim_none(status)

    async def _get_k8s_container(self, challenge_id: int) -> dict[str, Any]:
        resp = await self._k8s_request(
            "GET",
            "/api/v1/k8s/get",
            params={"challenge_id": challenge_id},
            action="get",
        )
        try:
            payload = resp.json()
        except ValueError as exc:  # noqa: BLE001
            snippet = resp.text[:500] if resp.text else "<empty>"
            raise CTFdClientError(
                f"CTFd returned non-JSON response from k8s get (status {resp.status_code}): {snippet}"
            ) from exc
        if not isinstance(payload, dict):
            raise CTFdClientError("Unexpected response shape from k8s get endpoint.")
        return self._parse_k8s_payload(payload, challenge_id)

    def _parse_k8s_payload(
        self, data: dict[str, Any], challenge_id: int
    ) -> dict[str, Any]:
        connection_url = data.get("ConnectionURL")
        port = data.get("ConnectionPort")
        connection_info = connection_url
        if not connection_info and port:
            host = data.get("ConnectionHost") or data.get("host")
            if host:
                connection_info = f"{host}:{port}"

        expires_at = data.get("ExpireTime")
        state = "running" if data.get("InstanceRunning") else "stopped"

        return {
            "challenge_id": challenge_id,
            "connection_info": connection_info,
            "connection_url": connection_url,
            "connection_port": port,
            "expires_at": expires_at,
            "instance_running": data.get("InstanceRunning"),
            "is_current_instance": data.get("ThisChallengeInstance"),
            "extend_available": data.get("ExtendAvailable"),
            "state": state,
            "raw": data,
        }

    def _raise_for_k8s_response(self, response: httpx.Response, action: str) -> None:
        """Shared error mapping, with k8s context added to the message."""
        try:
            _raise_for_status(response)
        except NotFoundError as exc:
            raise NotFoundError("K8s API not found on this CTFd instance.") from exc
        except AuthError as exc:
            raise AuthError(
                f"Unauthorized for k8s API ({action}): {exc} The k8s API needs a "
                "session cookie and CSRF token."
            ) from exc
        except RateLimitError:
            raise
        except CTFdClientError as exc:
            raise CTFdClientError(f"k8s {action} failed: {exc}") from exc

    async def _k8s_request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        files: dict[str, tuple[str | None, str]] | None = None,
        headers: dict[str, str] | None = None,
        action: str = "request",
        _retried: bool = False,
    ) -> httpx.Response:
        await self._ensure_login()
        login_generation = self._login_generation
        # Refresh CSRF each time to align with per-page nonce used by some k8s deployers.
        await self._refresh_csrf_token()
        request_headers = self._k8s_headers()
        if headers:
            request_headers.update(headers)
        files_with_nonce = files.copy() if files else None
        if files_with_nonce is not None and self._csrf_token:
            files_with_nonce.setdefault("nonce", (None, self._csrf_token))
        # Ensure Referer/Origin headers include /challenges to match browser flows.
        request_headers.setdefault("Referer", f"{self.config.base_url}/challenges")
        request_headers.setdefault("Origin", self.config.base_url)
        response = await self._send(
            method.upper(),
            path,
            params=params,
            files=files_with_nonce,
            headers=request_headers,
            follow_redirects=False,
        )
        if response.status_code in (401, 403) or _redirected_to_login(response):
            if _retried:
                self._raise_for_k8s_response(response, action=action)
            # refresh CSRF token and retry once (also re-login if credentials exist)
            if self._username and self._password:
                await self._login(seen_generation=login_generation)
            else:
                await self._refresh_csrf_token()
            if files_with_nonce is not None and self._csrf_token:
                files_with_nonce["nonce"] = (None, self._csrf_token)
            return await self._k8s_request(
                method,
                path,
                params=params,
                files=files_with_nonce,
                headers=headers,
                action=action,
                _retried=True,
            )
        # k8s create/delete endpoints respond with 302 back to /challenges; treat as
        # success. A redirect to /login is an expired session and raises below.
        if 300 <= response.status_code < 400 and not _redirected_to_login(response):
            return response
        self._raise_for_k8s_response(response, action=action)
        return response

    def _k8s_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {
            "Origin": self.config.base_url,
            "Referer": f"{self.config.base_url}/challenges",
        }
        if self._csrf_token:
            headers["CSRF-Token"] = self._csrf_token
        return headers

    async def start_owl_container(self, challenge_id: int) -> dict[str, Any]:
        """
        Start a dynamic_check_docker (ctfd-owl) instance.
        Requires session cookie; may require CSRF token depending on server config.
        """
        headers = self._owl_headers()

        initial_payload = await self._request(
            "POST",
            "/plugins/ctfd-owl/container",
            params={"challenge_id": challenge_id},
            json={},
            headers=headers,
        )
        data = initial_payload.get("data") or initial_payload or {}

        parsed = self._parse_owl_container(data, challenge_id)

        # Some ctfd-owl versions return only {"success": true} on POST; fetch details with GET.
        if not self._has_owl_details(parsed) and data.get("success"):
            poll_payload = await self._request(
                "GET",
                "/plugins/ctfd-owl/container",
                params={"challenge_id": challenge_id},
                headers=headers,
            )
            poll_data = poll_payload.get("data") or poll_payload or {}
            polled = self._parse_owl_container(poll_data, challenge_id)
            if self._has_owl_details(polled):
                polled["raw"] = poll_data
                return self._trim_none(polled)

        return self._trim_none(parsed)

    def _parse_owl_container(
        self, data: dict[str, Any], challenge_id: int
    ) -> dict[str, Any]:
        # ctfd-owl returns connection details inside containers_data.
        containers = data.get("containers_data") or data.get("containers") or []
        container_info = containers[0] if containers else {}

        host = container_info.get("lan_domain") or container_info.get("host")
        ip = data.get("ip") or container_info.get("ip") or host
        port = container_info.get("port") or data.get("port")
        conntype = container_info.get("conntype") or data.get("conntype")
        connect_host = data.get("ip") or container_info.get("ip") or host
        # Prefer the externally reachable IP/host over LAN domain in connection_info.
        connection_info = data.get("connection_info") or (
            f"{connect_host}:{port}" if connect_host and port else None
        )
        if not connection_info and conntype and host and port:
            connection_info = f"{conntype}://{host}:{port}"
        if not connection_info and data.get("domain"):
            connection_info = f"http://{data['domain']}"

        return {
            "id": data.get("id") or container_info.get("id"),
            "challenge_id": data.get("challenge_id") or challenge_id,
            "state": data.get("state") or container_info.get("state"),
            "connection_info": connection_info,
            "ip": ip,
            "port": port,
            "host": host,
            "conntype": conntype,
            "remaining_time": container_info.get("remaining_time")
            or data.get("remaining_time"),
            "container_id": container_info.get("container_id")
            or data.get("container_id"),
            "created": data.get("created") or container_info.get("created"),
            "raw": data,
        }

    @staticmethod
    def _has_owl_details(parsed: dict[str, Any]) -> bool:
        return any(
            parsed.get(key)
            for key in (
                "connection_info",
                "host",
                "ip",
                "port",
                "container_id",
                "remaining_time",
            )
        )

    @staticmethod
    def _is_k8s_type(ctype: str | None) -> bool:
        if not ctype:
            return False
        lowered = ctype.lower()
        return "k8s" in lowered or "kube" in lowered

    @staticmethod
    def _trim_none(values: dict[str, Any]) -> dict[str, Any]:
        """Drop keys with None to keep responses compact."""
        return {k: v for k, v in values.items() if v is not None}

    async def stop_owl_container(self, challenge_id: int) -> dict[str, Any]:
        """
        Stop a dynamic_check_docker (ctfd-owl) instance.
        Uses the same endpoint with DELETE and challenge_id.
        """
        headers = self._owl_headers()
        payload = await self._request(
            "DELETE",
            "/plugins/ctfd-owl/container",
            params={"challenge_id": challenge_id},
            headers=headers,
        )
        data = payload.get("data") or payload
        message = data.get("message") or data or "stopped"
        if isinstance(message, dict):
            message = message.get("message") or str(message)
        return self._trim_none(
            {
                "status": data.get("status") or payload.get("success"),
                "message": message,
                "raw": data,
            }
        )

    # --- unified instance API -------------------------------------------------

    @classmethod
    def _backend_for_type(cls, ctype: str | None) -> str | None:
        """Which plugin runs instances for a challenge type (None: no instance)."""
        ctype = (ctype or "").lower()
        if cls._is_k8s_type(ctype):
            return "k8s"
        return {"dynamic_docker": "ctfd-whale", "dynamic_check_docker": "ctfd-owl"}.get(
            ctype
        )

    async def _instance_backend(self, challenge_id: int) -> str:
        """Which plugin runs this challenge's instances, from its challenge type."""
        details = await self.get_challenge(challenge_id)
        ctype = (details.get("type") or "").lower()
        backend = self._backend_for_type(ctype)
        if backend:
            return backend
        name = details.get("name") or f"Challenge {challenge_id}"
        raise NoInstanceError(
            f"{name} (challenge {challenge_id}) has no per-player instance: it is a "
            f"'{ctype or 'unknown'}' challenge, and only dynamic_docker (ctfd-whale), "
            "dynamic_check_docker (ctfd-owl) and k8s challenges have one."
        )

    async def get_container_status(self, challenge_id: int) -> dict[str, Any]:
        """
        Whether your instance for a challenge is running, how to connect, and how
        long it has left (remaining_seconds / expires_at). A challenge without an
        instance is reported with has_instance=false rather than as an error.
        """
        try:
            backend = await self._instance_backend(challenge_id)
        except NoInstanceError as exc:
            return {
                "challenge_id": challenge_id,
                "has_instance": False,
                "running": False,
                "message": str(exc),
            }
        return await self._status_with_backend(challenge_id, backend)

    async def _status_with_backend(
        self, challenge_id: int, backend: str
    ) -> dict[str, Any]:
        if backend == "ctfd-owl":
            return await self._owl_status(challenge_id)
        if backend == "ctfd-whale":
            try:
                return await self._whale_status(challenge_id)
            except _NoWhaleRoutes:
                pass  # some events expose dynamic challenges via /api/v1/k8s
        return self._k8s_status(await self._get_k8s_container(challenge_id))

    async def get_active_instances(self) -> dict[str, Any]:
        """
        Your running instances: the status of every unlocked challenge that has a
        per-player instance. Plugins usually allow one at a time, so this finds
        the challenge holding it. Read-only: never starts, extends or stops one.
        """
        challenges = await self.get_challenge_list()
        candidates = [
            (c, backend)
            for c in challenges
            if not c.get("locked")
            and (backend := self._backend_for_type(c.get("type")))
        ]
        running, errors = [], []
        for c, backend in candidates:
            try:
                status = await self._status_with_backend(c["id"], backend)
            except CTFdClientError as exc:
                errors.append(
                    {"challenge_id": c["id"], "name": c.get("name"), "error": str(exc)}
                )
                continue
            if status.get("running"):
                status = {
                    k: v for k, v in status.items() if k not in ("raw", "message")
                }
                running.append(
                    {**status, "name": c.get("name"), "category": c.get("category")}
                )
        return {
            "running": running,
            "checked": len(candidates) - len(errors),
            "errors": errors,
        }

    async def start_container(self, challenge_id: int) -> dict[str, Any]:
        """
        Start your instance for a challenge, or reuse it if it is already running
        (no second start, which the plugins would refuse and count against their
        rate limit). Returns its status with `started`.
        """
        async with self._serial_lock():
            return await self._start_or_reuse(challenge_id)

    async def _start_or_reuse(self, challenge_id: int) -> dict[str, Any]:
        """Reuse a running instance for this challenge, else start one; never stop one."""
        backend = await self._instance_backend(challenge_id)  # NoInstanceError
        try:
            status = await self._status_with_backend(challenge_id, backend)
        except CTFdClientError:
            status = None  # no status route (legacy plugin): try starting anyway
        if status and (status.get("running") or status.get("message")):
            # Running for this challenge, or for another one: leave it alone.
            return {**status, "started": False}
        started = await self._start_container_unlocked(challenge_id, backend)
        running = started.get("running")
        if running is None:  # legacy/k8s start results have no "running" flag
            running = bool(started.get("connection_info"))
        return {**started, "running": running, "started": True}

    async def _start_container_unlocked(
        self, challenge_id: int, backend: str | None = None
    ) -> dict[str, Any]:
        """
        Start your instance for a challenge and return its status.
        - dynamic_docker -> ctfd-whale (current and original routes, then the
          legacy /api/v1/containers, then /api/v1/k8s)
        - dynamic_check_docker -> ctfd-owl /plugins/ctfd-owl/container
        - k8s-backed -> /api/v1/k8s (form-based)
        """
        backend = backend or await self._instance_backend(challenge_id)
        if backend == "k8s":
            return await self.start_k8s_container(challenge_id)
        if backend == "ctfd-owl":
            return await self.start_owl_container(challenge_id)
        try:
            payload = await self._whale_request("POST", challenge_id)
        except _NoWhaleRoutes:
            try:
                return await self.start_dynamic_container(challenge_id)
            except NotFoundError:
                # Some events expose dynamic challenges via /api/v1/k8s while keeping the same type.
                return await self.start_k8s_container(challenge_id)
        status = await self._whale_status(challenge_id)
        return self._trim_none({**status, "message": _plugin_message(payload)})

    async def extend_all_active_instances(self) -> dict[str, Any]:
        """
        Extend every running instance (see get_active_instances), one at a time.
        Never starts a stopped instance. Each extension is reported separately,
        including refusals (renewal cap, rate limit, k8s).
        """
        async with self._serial_lock():
            active = await self.get_active_instances()
            results = []
            for instance in active["running"]:
                entry = {
                    "challenge_id": instance["challenge_id"],
                    "name": instance.get("name"),
                }
                try:
                    status = await self._extend_container_unlocked(
                        instance["challenge_id"]
                    )
                except CTFdClientError as exc:
                    results.append({**entry, "extended": False, "error": str(exc)})
                    continue
                kept = ("remaining_seconds", "expires_at", "message")
                results.append(
                    {
                        **entry,
                        "extended": True,
                        **{k: status[k] for k in kept if k in status},
                    }
                )
            return {
                "extended": results,
                "checked": active["checked"],
                "errors": active["errors"],
            }

    async def extend_container(self, challenge_id: int) -> dict[str, Any]:
        """Extend your instance's time; see _extend_container_unlocked."""
        async with self._serial_lock():
            return await self._extend_container_unlocked(challenge_id)

    async def _extend_container_unlocked(self, challenge_id: int) -> dict[str, Any]:
        """
        Extend (renew) your instance's time and return its new status. The
        plugins cap how many times an instance can be renewed, and rate-limit
        requests (about one per minute).
        """
        backend = await self._instance_backend(challenge_id)
        if backend == "ctfd-owl":
            payload = await self._request(
                "PATCH",
                OWL_PATH,
                params={"challenge_id": challenge_id},
                json={},
                headers=self._owl_headers(),
            )
            status = await self._owl_status(challenge_id)
        elif backend == "ctfd-whale":
            try:
                payload = await self._whale_request("PATCH", challenge_id)
            except _NoWhaleRoutes:
                raise CTFdClientError(
                    "This event's dynamic_docker plugin has no ctfd-whale renew route; "
                    "extend the instance in the CTFd UI."
                ) from None
            status = await self._whale_status(challenge_id)
        else:
            raise CTFdClientError(
                "Extending k8s instances is not supported: the plugin's extend endpoint "
                "is not documented. Use the CTFd UI; get_container_status shows "
                "extend_available."
            )
        return self._trim_none({**status, "message": _plugin_message(payload)})

    async def stop_container(
        self, *, container_id: int | None = None, challenge_id: int | None = None
    ) -> dict[str, Any]:
        """Stop your instance; see _stop_container_unlocked."""
        async with self._serial_lock():
            return await self._stop_container_unlocked(
                container_id=container_id, challenge_id=challenge_id
            )

    async def _stop_container_unlocked(
        self, *, container_id: int | None = None, challenge_id: int | None = None
    ) -> dict[str, Any]:
        """
        Stop your instance.
        - ctfd-whale: by challenge_id (or container_id for the legacy
          /api/v1/containers API)
        - ctfd-owl and k8s: by challenge_id
        With only a container_id, uses the legacy /api/v1/containers API.
        """
        if container_id is None and challenge_id is None:
            raise CTFdClientError(
                "Provide challenge_id (or container_id) to stop a container."
            )
        if challenge_id is None:
            return await self.stop_dynamic_container(container_id)

        backend = await self._instance_backend(challenge_id)
        if backend == "k8s":
            return await self.stop_k8s_container(challenge_id)
        if backend == "ctfd-owl":
            return await self.stop_owl_container(challenge_id)
        try:
            payload = await self._whale_request("DELETE", challenge_id)
            return self._trim_none(
                {
                    "challenge_id": challenge_id,
                    "backend": "ctfd-whale",
                    "status": "stopped",
                    "message": _plugin_message(payload),
                }
            )
        except _NoWhaleRoutes:
            pass
        if container_id is not None:
            try:
                return await self.stop_dynamic_container(container_id)
            except NotFoundError:
                pass
        return await self.stop_k8s_container(challenge_id)

    # --- ctfd-whale ------------------------------------------------------------

    async def _whale_request(self, method: str, challenge_id: int) -> dict[str, Any]:
        """
        Call ctfd-whale's player route: frankli0324/ctfd-whale serves
        /api/v1/plugins/ctfd-whale/container, the original glzjin/CTFd-Whale
        /plugins/ctfd-whale/container. The route that answers is remembered.
        """
        kwargs: dict[str, Any] = {"params": {"challenge_id": challenge_id}}
        if method != "GET":
            # A JSON body lets CTFd check the CSRF header for session logins.
            kwargs["json"] = {}
        paths = [self._whale_path] if self._whale_path else list(WHALE_PATHS)
        for path in paths:
            try:
                payload = await self._request(method, path, **kwargs)
            except NotFoundError as exc:
                if _route_missing(exc):
                    continue
                raise
            self._whale_path = path
            return payload
        raise _NoWhaleRoutes()

    async def _whale_status(self, challenge_id: int) -> dict[str, Any]:
        try:
            payload = await self._whale_request("GET", challenge_id)
        except ForbiddenError as exc:
            # frankli0324: "Container already started but not from this challenge"
            return _instance_status(
                "ctfd-whale", challenge_id, False, None, None, message=str(exc)
            )
        data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
        access = data.get("user_access")  # frankli0324
        if (
            not access
        ):  # glzjin: {"type": "http", "domain"} or {"type": "redirect", "ip", "port"}
            if data.get("domain"):
                access = (
                    f"http://{data['domain']}"
                    if data.get("type") == "http"
                    else str(data["domain"])
                )
            elif data.get("ip") and data.get("port"):
                access = f"{data['ip']}:{data['port']}"
        remaining = data.get("remaining_time")
        running = bool(access) or isinstance(remaining, (int, float))
        message = None
        if not running and data == {} and payload == {}:
            message = "An instance is running for another challenge (get_active_instances shows which)."  # glzjin answers {}
        return _instance_status(
            "ctfd-whale",
            challenge_id,
            running,
            access,
            remaining,
            message=message,
            raw=data or None,
        )

    # --- ctfd-owl and k8s status -------------------------------------------------

    async def _owl_status(self, challenge_id: int) -> dict[str, Any]:
        payload = await self._request(
            "GET",
            OWL_PATH,
            params={"challenge_id": challenge_id},
            headers=self._owl_headers(),
        )
        data = payload.get("data") or payload or {}
        parsed = self._parse_owl_container(data, challenge_id)
        running = self._has_owl_details(parsed)
        return _instance_status(
            "ctfd-owl",
            challenge_id,
            running,
            parsed.get("connection_info"),
            parsed.get("remaining_time"),
            raw=data if running else None,
        )

    @staticmethod
    def _k8s_status(parsed: dict[str, Any]) -> dict[str, Any]:
        running = bool(parsed.get("instance_running"))
        message = None
        if running and parsed.get("is_current_instance") is False:
            running = False
            message = "An instance is running for another challenge (get_active_instances shows which)."
        return _instance_status(
            "k8s",
            parsed.get("challenge_id"),
            running,
            parsed.get("connection_info"),
            None,
            expires_at=parsed.get("expires_at"),
            extend_available=parsed.get("extend_available"),
            message=message,
            raw=parsed.get("raw"),
        )

    def _owl_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {
            "Origin": self.config.base_url,
            "Referer": f"{self.config.base_url}/challenges",
        }
        if self._csrf_token:
            headers["CSRF-Token"] = self._csrf_token
        return headers
