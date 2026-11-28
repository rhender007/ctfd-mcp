"""
Instance backends: ctfd-whale (dynamic_docker), ctfd-owl (dynamic_check_docker)
and Kubernetes-style /api/v1/k8s endpoints.
"""

from __future__ import annotations

from typing import Any

import httpx

from .errors import AuthError, CTFdClientError, NotFoundError, RateLimitError
from .responses import _raise_for_status, _redirected_to_login


class ContainerMixin:
    """
    Container start/stop for CTFdClient.

    Relies on CTFdClient for `config`, `_client`, `_request`, `get_challenge`,
    login and CSRF state.
    """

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

    async def start_container(self, challenge_id: int) -> dict[str, Any]:
        """
        Unified start: detects challenge type and calls the appropriate backend.
        - dynamic_docker -> ctfd-whale /api/v1/containers
        - dynamic_check_docker -> ctfd-owl /plugins/ctfd-owl/container
        - k8s-backed -> /api/v1/k8s (form-based)
        """
        details = await self.get_challenge(challenge_id)
        ctype = (details.get("type") or "").lower()
        if self._is_k8s_type(ctype):
            return await self.start_k8s_container(challenge_id)
        if ctype == "dynamic_docker":
            try:
                return await self.start_dynamic_container(challenge_id)
            except NotFoundError:
                # Some events expose dynamic challenges via /api/v1/k8s while keeping the same type.
                return await self.start_k8s_container(challenge_id)
        if ctype == "dynamic_check_docker":
            return await self.start_owl_container(challenge_id)
        raise CTFdClientError(
            f"Unsupported challenge type '{ctype}' for container start."
        )

    async def stop_container(
        self, *, container_id: int | None = None, challenge_id: int | None = None
    ) -> dict[str, Any]:
        """
        Unified stop:
        - dynamic_docker: requires container_id
        - dynamic_check_docker (owl): uses challenge_id
        - k8s-backed: uses challenge_id
        If no challenge_id is given, assumes dynamic_docker and stops by container_id.
        """
        if container_id is None and challenge_id is None:
            raise CTFdClientError(
                "Provide container_id or challenge_id to stop a container."
            )

        ctype: str | None = None
        if challenge_id is not None:
            details = await self.get_challenge(challenge_id)
            ctype = (details.get("type") or "").lower()

        if self._is_k8s_type(ctype):
            if challenge_id is None:
                raise CTFdClientError("k8s stop requires challenge_id.")
            return await self.stop_k8s_container(challenge_id)
        if ctype == "dynamic_docker":
            if container_id is None:
                raise CTFdClientError("dynamic_docker stop requires container_id.")
            try:
                return await self.stop_dynamic_container(container_id)
            except NotFoundError:
                if challenge_id is not None:
                    return await self.stop_k8s_container(challenge_id)
                raise
        if ctype == "dynamic_check_docker":
            if challenge_id is None:
                raise CTFdClientError("ctfd-owl stop requires challenge_id.")
            return await self.stop_owl_container(challenge_id)

        if ctype:
            raise CTFdClientError(
                f"Unsupported challenge type '{ctype}' for container stop."
            )

        # No challenge_id was provided; default to whale-style stop by container_id.
        if container_id is None:
            raise CTFdClientError("dynamic_docker stop requires container_id.")
        return await self.stop_dynamic_container(container_id)

    def _owl_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {
            "Origin": self.config.base_url,
            "Referer": f"{self.config.base_url}/challenges",
        }
        if self._csrf_token:
            headers["CSRF-Token"] = self._csrf_token
        return headers
