"""Instance backends: ctfd-whale, ctfd-owl and k8s."""

import httpx
import pytest
from support import run

from ctfd_mcp.config import Config
from ctfd_mcp.ctfd_client import AuthError, CTFdClientError


def test_dynamic_container_flow(make_client):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/challenges/1":
            return httpx.Response(
                200,
                json={"success": True, "data": {"id": 1, "type": "dynamic_docker"}},
            )
        if request.url.path == "/api/v1/containers":
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "data": {"id": 2, "challenge_id": 1, "host": "h", "port": 1337},
                },
            )
        if request.url.path == "/api/v1/containers/2":
            return httpx.Response(
                200,
                json={"success": True, "data": {"status": "stopped", "message": "ok"}},
            )
        return httpx.Response(404, json={"success": False})

    transport = httpx.MockTransport(handler)
    client = make_client(transport)
    try:
        result = run(client.start_challenge_instances(1))
        assert result["connection_info"] == "h:1337"
        stopped = run(client.stop_challenge_instances(container_id=2, challenge_id=1))
        assert stopped["message"] == "ok"
    finally:
        run(client.aclose())


def test_owl_container_flow(make_client):
    calls: list[tuple[str, str]] = []
    started = {"yes": False}  # no instance until the POST

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.url.path == "/api/v1/challenges/1":
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "data": {"id": 1, "type": "dynamic_check_docker"},
                },
            )
        if (
            request.url.path == "/plugins/ctfd-owl/container"
            and request.method == "POST"
        ):
            started["yes"] = True
            return httpx.Response(
                200, json={"success": True, "data": {"success": True}}
            )
        if (
            request.url.path == "/plugins/ctfd-owl/container"
            and request.method == "GET"
            and not started["yes"]
        ):
            return httpx.Response(200, json={"success": True})
        if (
            request.url.path == "/plugins/ctfd-owl/container"
            and request.method == "GET"
        ):
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "data": {
                        "containers_data": [
                            {"host": "owl", "port": 9000, "container_id": "c1"}
                        ],
                        "ip": "1.2.3.4",
                    },
                },
            )
        if (
            request.url.path == "/plugins/ctfd-owl/container"
            and request.method == "DELETE"
        ):
            return httpx.Response(
                200,
                json={"success": True, "data": {"status": "stopped", "message": "ok"}},
            )
        return httpx.Response(404, json={"success": False})

    transport = httpx.MockTransport(handler)
    client = make_client(transport)
    try:
        result = run(client.start_challenge_instances(1))
        assert result["connection_info"] == "1.2.3.4:9000"
        stopped = run(client.stop_challenge_instances(challenge_id=1))
        assert stopped["message"] == "ok"
    finally:
        run(client.aclose())

    assert ("POST", "/plugins/ctfd-owl/container") in calls
    assert ("GET", "/plugins/ctfd-owl/container") in calls
    assert ("DELETE", "/plugins/ctfd-owl/container") in calls


def test_k8s_container_flow(make_client):
    calls: list[tuple[str, str, dict[str, str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/challenges/1":
            return httpx.Response(
                200,
                json={"success": True, "data": {"id": 1, "type": "k8s"}},
            )
        if request.url.path == "/api/v1/k8s/create":
            calls.append(
                (
                    request.method,
                    request.url.path,
                    {k.lower(): v for k, v in request.headers.items()},
                )
            )
            return httpx.Response(302, headers={"Location": "/challenges"})
        if request.url.path == "/api/v1/k8s/delete":
            calls.append(
                (
                    request.method,
                    request.url.path,
                    {k.lower(): v for k, v in request.headers.items()},
                )
            )
            return httpx.Response(302, headers={"Location": "/challenges"})
        if request.url.path == "/api/v1/k8s/get":
            return httpx.Response(
                200,
                json={
                    "ConnectionHost": "k8s",
                    "ConnectionPort": 31337,
                    "InstanceRunning": True,
                    "ThisChallengeInstance": True,
                },
            )
        return httpx.Response(404, json={"success": False})

    transport = httpx.MockTransport(handler)
    client = make_client(transport)
    try:
        client._csrf_token = "csrf-token"
        result = run(client.start_challenge_instances(1))
        assert result["connection_info"] == "k8s:31337"
        stopped = run(client.stop_challenge_instances(challenge_id=1))
        assert stopped["status"] in {"stopped", "running"}
    finally:
        run(client.aclose())

    for _, path, headers in calls:
        assert headers.get("origin") == "https://ctfd.example.com"
        assert headers.get("referer") == "https://ctfd.example.com/challenges"


def _k8s_handler(k8s_responses: dict[str, list], calls: list):
    """k8s challenge 1; responses for /api/v1/k8s/<action> are served in order."""

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.url.path == "/api/v1/challenges/1":
            return httpx.Response(
                200, json={"success": True, "data": {"id": 1, "type": "k8s"}}
            )
        action = request.url.path.rsplit("/", 1)[-1]
        if request.url.path.startswith("/api/v1/k8s/") and k8s_responses.get(action):
            return k8s_responses[action].pop(0)
        return httpx.Response(200, text="<html></html>")

    return httpx.MockTransport(handler)


K8S_RUNNING = httpx.Response(
    200,
    json={"ConnectionHost": "k8s", "ConnectionPort": 31337, "InstanceRunning": True},
)


def test_k8s_expired_session_is_an_auth_error_not_success(make_client):
    calls: list = []
    to_login = httpx.Response(302, headers={"Location": "/login?next=/challenges"})
    transport = _k8s_handler({"create": [to_login, to_login]}, calls)
    cfg = Config(base_url="https://ctfd.example.com", session_cookie="stale")
    client = make_client(transport, config=cfg)
    try:
        with pytest.raises(AuthError, match=r"k8s API \(start\).*login page"):
            run(client.start_challenge_instances(1))
    finally:
        run(client.aclose())

    # One status check first; the create is retried once after refreshing CSRF,
    # then it gives up without polling /k8s/get for the new instance.
    assert calls.count(("POST", "/api/v1/k8s/create")) == 2
    assert calls.count(("GET", "/api/v1/k8s/get")) == 1
    assert calls.index(("GET", "/api/v1/k8s/get")) < calls.index(
        ("POST", "/api/v1/k8s/create")
    )


def test_k8s_server_error_is_trimmed(make_client):
    calls: list = []
    page = "<html>" + "<p>upstream exploded</p>" * 300 + "</html>"
    error = httpx.Response(500, text=page, headers={"Content-Type": "text/html"})
    transport = _k8s_handler({"get": [error]}, calls)
    client = make_client(transport)
    client._csrf_token = "csrf"
    try:
        with pytest.raises(
            CTFdClientError, match="k8s get failed: CTFd error 500"
        ) as exc:
            run(client._get_k8s_container(1))
    finally:
        run(client.aclose())

    assert len(str(exc.value)) < 600


def test_k8s_get_is_retried_but_create_is_not(make_client):
    calls: list = []
    transport = _k8s_handler(
        {
            "get": [httpx.Response(503), K8S_RUNNING],
            "create": [httpx.Response(503)],
        },
        calls,
    )
    client = make_client(transport)
    client._csrf_token = "csrf"
    try:
        status = run(client._get_k8s_container(1))
        assert status["connection_info"] == "k8s:31337"
        with pytest.raises(CTFdClientError, match="k8s start failed: CTFd error 503"):
            run(client.start_k8s_container(1))
    finally:
        run(client.aclose())

    assert calls.count(("GET", "/api/v1/k8s/get")) == 2
    assert calls.count(("POST", "/api/v1/k8s/create")) == 1
