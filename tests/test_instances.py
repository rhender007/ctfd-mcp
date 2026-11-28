"""
Instance status / start / extend / stop. Response shapes are taken from the
plugins' source: frankli0324/ctfd-whale (api.py), glzjin/CTFd-Whale and
BIT-NSC/CTFd-owl (__init__.py), plus the k8s shape the client already parsed.
"""

import httpx
import pytest
from support import run

from ctfd_mcp.config import Config
from ctfd_mcp.containers import instance_backend
from ctfd_mcp.ctfd_client import CTFdClientError, ForbiddenError
from ctfd_mcp.errors import NoInstanceError
from ctfd_mcp.server import (
    check_challenge_instances,
    extend_challenge_instances,
    stop_challenge_instances,
)

FRANKLI = "/api/v1/plugins/ctfd-whale/container"
GLZJIN = "/plugins/ctfd-whale/container"
OWL = "/plugins/ctfd-owl/container"
TYPES = {1: "dynamic_docker", 2: "dynamic_check_docker", 3: "k8s", 4: "standard"}
# What flask-restx sends for a route that does not exist under /api/v1.
NO_ROUTE = (
    404,
    {
        "message": "The requested URL was not found on the server. If you entered the "
        "URL manually please check your spelling and try again."
    },
)


class FakeInstances:
    """routes: (method, path) -> list of (status, json) served in order (last one repeats)."""

    def __init__(self, routes):
        self.routes = {k: list(v) for k, v in routes.items()}
        self.calls: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        path = request.url.path
        if path.startswith("/api/v1/challenges/"):
            cid = int(path.rsplit("/", 1)[-1])
            return httpx.Response(
                200, json={"success": True, "data": {"id": cid, "type": TYPES[cid]}}
            )
        queue = self.routes.get((request.method, path))
        if not queue:
            status, body = NO_ROUTE
            return httpx.Response(status, json=body)
        status, body = queue[0] if len(queue) == 1 else queue.pop(0)
        return httpx.Response(status, json=body)

    def requested(self, method, path):
        return [r for r in self.calls if r.method == method and r.url.path == path]


def _client(make_client, fake, **config):
    cfg = Config(
        base_url="https://ctfd.example.com", **({"token": "test-token"} | config)
    )
    return make_client(httpx.MockTransport(fake), config=cfg)


def _run(client, coro_fn):
    try:
        return run(coro_fn(client))
    finally:
        run(client.aclose())


IDLE = (200, {"success": True, "data": {}})
RUNNING = (
    200,
    {
        "success": True,
        "data": {
            "lan_domain": "2-abc",
            "user_access": "nc 10.0.0.5 31337",
            "remaining_time": 3500,
        },
    },
)


# --- ctfd-whale (frankli0324) -------------------------------------------------


def test_whale_status_running(make_client):
    fake = FakeInstances({("GET", FRANKLI): [RUNNING]})
    status = _run(_client(make_client, fake), lambda c: c.check_challenge_instances(1))

    assert status["running"] is True
    assert status["backend"] == "ctfd-whale"
    assert status["connection_info"] == "nc 10.0.0.5 31337"
    assert status["remaining_seconds"] == 3500
    assert status["expires_at"].endswith("Z")
    request = fake.requested("GET", FRANKLI)[0]
    assert request.url.params["challenge_id"] == "1"
    assert request.headers["Content-Type"] == "application/json"  # token auth needs it


def test_whale_status_not_running(make_client):
    fake = FakeInstances({("GET", FRANKLI): [(200, {"success": True, "data": {}})]})
    status = _run(_client(make_client, fake), lambda c: c.check_challenge_instances(1))

    assert status == {
        "challenge_id": 1,
        "backend": "ctfd-whale",
        "running": False,
        "connection_info": None,
    }


def test_whale_status_instance_of_another_challenge(make_client):
    body = {
        "message": "Container already started but not from this challenge (Other Chall)",
        "success": False,
    }
    fake = FakeInstances({("GET", FRANKLI): [(403, body)]})
    status = _run(_client(make_client, fake), lambda c: c.check_challenge_instances(1))

    assert status["running"] is False
    assert "not from this challenge" in status["message"]


def test_whale_start_returns_status_and_message(make_client):
    fake = FakeInstances(
        {
            ("POST", FRANKLI): [
                (200, {"success": True, "message": "Container created"})
            ],
            ("GET", FRANKLI): [IDLE, RUNNING],
        }
    )
    status = _run(_client(make_client, fake), lambda c: c.start_challenge_instances(1))

    assert status["running"] is True
    assert status["connection_info"] == "nc 10.0.0.5 31337"
    assert status["message"] == "Container created"
    post = fake.requested("POST", FRANKLI)[0]
    assert post.url.params["challenge_id"] == "1"
    assert post.content == b"{}"


def test_whale_extend_and_renewal_cap(make_client):
    fake = FakeInstances(
        {
            ("PATCH", FRANKLI): [
                (200, {"success": True, "message": "Renewed"}),
                (403, {"message": "Max renewal count exceed.", "success": False}),
            ],
            ("GET", FRANKLI): [RUNNING],
        }
    )
    client = _client(make_client, fake)
    try:
        renewed = run(client.extend_challenge_instances(1))
        with pytest.raises(ForbiddenError, match="Max renewal count exceed"):
            run(client.extend_challenge_instances(1))
    finally:
        run(client.aclose())

    assert renewed["message"] == "Renewed"
    assert renewed["remaining_seconds"] == 3500


def test_whale_rate_limit_is_reported(make_client):
    body = {"message": "Request Too Fast!", "success": False}
    fake = FakeInstances({("POST", FRANKLI): [(403, body)]})
    with pytest.raises(ForbiddenError, match="Request Too Fast"):
        _run(_client(make_client, fake), lambda c: c.start_challenge_instances(1))


def test_whale_stop_by_challenge_id(make_client):
    fake = FakeInstances(
        {
            ("DELETE", FRANKLI): [
                (200, {"success": True, "message": "Container destroyed"})
            ]
        }
    )
    result = _run(
        _client(make_client, fake), lambda c: c.stop_challenge_instances(challenge_id=1)
    )

    assert result == {
        "challenge_id": 1,
        "backend": "ctfd-whale",
        "status": "stopped",
        "message": "Container destroyed",
    }


def test_session_login_sends_csrf_with_json_body(make_client):
    fake = FakeInstances(
        {
            ("POST", FRANKLI): [(200, {"success": True})],
            ("GET", FRANKLI): [IDLE, RUNNING],
        }
    )
    client = _client(make_client, fake, token=None, session_cookie="s")
    client._csrf_token = "nonce-1"
    _run(client, lambda c: c.start_challenge_instances(1))

    post = fake.requested("POST", FRANKLI)[0]
    assert post.headers["CSRF-Token"] == "nonce-1"
    assert post.headers["Content-Type"] == "application/json"


# --- ctfd-whale (glzjin, original) ---------------------------------------------


def test_glzjin_whale_fallback_is_remembered(make_client):
    fake = FakeInstances(
        {
            ("GET", GLZJIN): [
                (
                    200,
                    {
                        "success": True,
                        "type": "redirect",
                        "ip": "1.2.3.4",
                        "port": 30001,
                        "remaining_time": 3000,
                    },
                )
            ]
        }
    )
    client = _client(make_client, fake)
    try:
        first = run(client.check_challenge_instances(1))
        second = run(client.check_challenge_instances(1))
    finally:
        run(client.aclose())

    assert first["connection_info"] == "1.2.3.4:30001"
    assert second["remaining_seconds"] == 3000
    assert len(fake.requested("GET", FRANKLI)) == 1  # tried once, then remembered
    assert len(fake.requested("GET", GLZJIN)) == 2


def test_glzjin_http_instance(make_client):
    body = {
        "success": True,
        "type": "http",
        "domain": "abc.ctf.example.com",
        "remaining_time": 60,
    }
    fake = FakeInstances({("GET", GLZJIN): [(200, body)]})
    status = _run(_client(make_client, fake), lambda c: c.check_challenge_instances(1))
    assert status["connection_info"] == "http://abc.ctf.example.com"


def test_glzjin_msg_errors_are_readable(make_client):
    body = {"success": False, "msg": "Frequency limit, You should wait at least 1 min."}
    fake = FakeInstances({("PATCH", GLZJIN): [(200, body)]})
    with pytest.raises(CTFdClientError, match="Frequency limit, You should wait"):
        _run(_client(make_client, fake), lambda c: c.extend_challenge_instances(1))


def test_dynamic_docker_without_whale_routes_reads_k8s_status(make_client):
    k8s = {
        "ConnectionURL": "https://inst.example.com",
        "InstanceRunning": True,
        "ThisChallengeInstance": True,
    }
    fake = FakeInstances({("GET", "/api/v1/k8s/get"): [(200, k8s)]})
    client = _client(make_client, fake)
    client._csrf_token = "csrf"
    status = _run(client, lambda c: c.check_challenge_instances(1))

    assert status["backend"] == "k8s"
    assert status["connection_info"] == "https://inst.example.com"


def test_extend_without_whale_routes(make_client):
    fake = FakeInstances({})
    with pytest.raises(CTFdClientError, match="no ctfd-whale renew route"):
        _run(_client(make_client, fake), lambda c: c.extend_challenge_instances(1))


# --- ctfd-owl (BIT-NSC) -----------------------------------------------------------


def test_owl_status_and_extend(make_client):
    running = {
        "success": True,
        "type": "http",
        "domain": "owl-1.ctf.example.com",
        "remaining_time": 1800,
        "lan_domain": "2-xyz",
    }
    fake = FakeInstances(
        {
            ("GET", OWL): [(200, running)],
            ("PATCH", OWL): [
                (200, {"success": True}),
                (200, {"success": False, "msg": "Max renewal times exceed."}),
            ],
        }
    )
    client = _client(make_client, fake)
    try:
        status = run(client.check_challenge_instances(2))
        renewed = run(client.extend_challenge_instances(2))
        with pytest.raises(CTFdClientError, match="Max renewal times exceed"):
            run(client.extend_challenge_instances(2))
    finally:
        run(client.aclose())

    assert status["backend"] == "ctfd-owl"
    assert status["running"] is True
    assert status["connection_info"] == "http://owl-1.ctf.example.com"
    assert status["remaining_seconds"] == 1800
    assert renewed["running"] is True
    assert fake.requested("PATCH", OWL)[0].url.params["challenge_id"] == "2"


def test_owl_not_running(make_client):
    fake = FakeInstances({("GET", OWL): [(200, {"success": True})]})
    status = _run(_client(make_client, fake), lambda c: c.check_challenge_instances(2))
    assert status["running"] is False
    assert status["connection_info"] is None


# --- k8s and other types ----------------------------------------------------------


def test_k8s_status(make_client):
    k8s = {
        "ConnectionURL": "https://inst.example.com",
        "InstanceRunning": True,
        "ThisChallengeInstance": True,
        "ExpireTime": "2026-11-28T13:00:00Z",
        "ExtendAvailable": True,
    }
    fake = FakeInstances({("GET", "/api/v1/k8s/get"): [(200, k8s)]})
    client = _client(make_client, fake)
    client._csrf_token = "csrf"
    status = _run(client, lambda c: c.check_challenge_instances(3))

    assert status["running"] is True
    assert status["expires_at"] == "2026-11-28T13:00:00Z"
    assert status["extend_available"] is True


def test_k8s_instance_of_another_challenge(make_client):
    k8s = {
        "ConnectionURL": "https://x",
        "InstanceRunning": True,
        "ThisChallengeInstance": False,
    }
    fake = FakeInstances({("GET", "/api/v1/k8s/get"): [(200, k8s)]})
    client = _client(make_client, fake)
    client._csrf_token = "csrf"
    status = _run(client, lambda c: c.check_challenge_instances(3))

    assert status["running"] is False
    assert "another challenge" in status["message"]


def test_k8s_extend_is_not_supported(make_client):
    with pytest.raises(
        CTFdClientError, match="Extending k8s instances is not supported"
    ):
        _run(
            _client(make_client, FakeInstances({})),
            lambda c: c.extend_challenge_instances(3),
        )


def test_standard_challenge_status_says_no_instance(make_client):
    status = _run(
        _client(make_client, FakeInstances({})),
        lambda c: c.check_challenge_instances(4),
    )
    assert status["has_instance"] is False and status["running"] is False
    assert "has no per-player instance" in status["message"]
    assert "'standard' challenge" in status["message"]


@pytest.mark.parametrize(
    "action",
    [
        "start_challenge_instances",
        "extend_challenge_instances",
        "stop_challenge_instances",
    ],
)
def test_standard_challenge_instance_actions_refuse(make_client, action):
    fake = FakeInstances({})
    with pytest.raises(NoInstanceError, match="has no per-player instance"):
        _run(_client(make_client, fake), lambda c: getattr(c, action)(challenge_id=4))
    assert [r.method for r in fake.calls] == ["GET"]  # only the challenge lookup


def test_no_instance_error_is_not_called_an_api_error():
    from ctfd_mcp.server import _format_error

    message = str(_format_error(NoInstanceError("Warmup has no per-player instance")))
    assert message == "Warmup has no per-player instance"


def test_instance_tools(monkeypatch: pytest.MonkeyPatch):
    seen: list = []

    class StubClient:
        async def check_challenge_instances(self, challenge_id):
            seen.append(("status", challenge_id))
            return {"running": False}

        async def extend_challenge_instances(self, challenge_id):
            raise ForbiddenError("CTFd refused the request: Max renewal count exceed.")

        async def stop_challenge_instances(self, **kwargs):
            seen.append(("stop", kwargs))
            return {"status": "stopped"}

    async def stub():
        return StubClient()

    monkeypatch.setattr("ctfd_mcp.server._get_client", stub)
    assert run(check_challenge_instances(1)) == {"running": False}
    with pytest.raises(RuntimeError, match="Forbidden: .*Max renewal"):
        run(extend_challenge_instances(1))
    assert run(stop_challenge_instances(challenge_id=1)) == {"status": "stopped"}
    assert seen == [("status", 1), ("stop", {"container_id": None, "challenge_id": 1})]


# --- list_active_instances --------------------------------------------------------


def test_active_instances_finds_the_one_running(make_client):
    listing = [
        {"id": 1, "name": "Pwn Box", "category": "Pwn", "type": "dynamic_docker"},
        {"id": 2, "name": "Owl Web", "category": "Web", "type": "dynamic_check_docker"},
        {"id": 3, "name": "Kube", "category": "Misc", "type": "k8s"},
        {"id": 4, "name": "Plain", "category": "Misc", "type": "standard"},
        {"id": 5, "name": "???", "category": "???", "type": "hidden"},
    ]
    busy = (
        403,
        {
            "message": "Container already started but not from this challenge",
            "success": False,
        },
    )
    owl_running = {
        "success": True,
        "type": "http",
        "domain": "owl.ctf.example.com",
        "remaining_time": 900,
    }
    fake = FakeInstances(
        {
            ("GET", "/api/v1/challenges"): [(200, {"success": True, "data": listing})],
            ("GET", FRANKLI): [busy],
            ("GET", OWL): [(200, owl_running)],
            ("GET", "/api/v1/k8s/get"): [(500, {"message": "k8s backend down"})],
        }
    )
    client = _client(make_client, fake)
    client._csrf_token = "csrf"
    result = _run(client, lambda c: c.list_active_instances())

    assert [r["challenge_id"] for r in result["running"]] == [2]
    running = result["running"][0]
    assert running["name"] == "Owl Web"
    assert running["connection_info"] == "http://owl.ctf.example.com"
    assert running["remaining_seconds"] == 900
    assert result["checked"] == 2  # whale and owl; k8s failed
    assert [e["challenge_id"] for e in result["errors"]] == [3]
    # The type came from the list: no per-challenge detail lookups, nothing changed.
    assert not [r for r in fake.calls if r.url.path.startswith("/api/v1/challenges/")]
    assert all(r.method == "GET" for r in fake.calls)


def test_active_instances_none(make_client):
    listing = [{"id": 4, "name": "Plain", "category": "Misc", "type": "standard"}]
    fake = FakeInstances(
        {("GET", "/api/v1/challenges"): [(200, {"success": True, "data": listing})]}
    )
    result = _run(_client(make_client, fake), lambda c: c.list_active_instances())
    assert result == {"running": [], "checked": 0, "errors": []}


# --- start reuses a running instance; instance actions queue behind downloads ---


def test_start_reuses_a_running_instance(make_client):
    fake = FakeInstances({("GET", FRANKLI): [RUNNING]})
    status = _run(_client(make_client, fake), lambda c: c.start_challenge_instances(1))

    assert status["running"] is True
    assert status["started"] is False
    assert not fake.requested("POST", FRANKLI)  # no second start


def test_start_does_not_fight_another_challenges_instance(make_client):
    busy = (
        403,
        {
            "message": "Container already started but not from this challenge",
            "success": False,
        },
    )
    fake = FakeInstances({("GET", FRANKLI): [busy]})
    status = _run(_client(make_client, fake), lambda c: c.start_challenge_instances(1))

    assert status["running"] is False
    assert "not from this challenge" in status["message"]
    assert not fake.requested("POST", FRANKLI)
    assert not fake.requested("DELETE", FRANKLI)


def test_instance_actions_wait_for_the_shared_lock(make_client):
    import asyncio as _asyncio

    fake = FakeInstances(
        {
            ("GET", FRANKLI): [IDLE, RUNNING],
            ("POST", FRANKLI): [(200, {"success": True})],
        }
    )
    client = _client(make_client, fake)

    async def scenario():
        async with client._serial_lock():  # e.g. a download in progress
            task = _asyncio.create_task(client.start_challenge_instances(1))
            await _asyncio.sleep(0.05)
            assert not task.done()
            assert not fake.calls  # nothing sent while the lock is held
        return await task

    status = _run(client, lambda c: scenario())
    assert status["started"] is True


# --- extend_all_active_instances ------------------------------------------------

LISTING = [
    {"id": 1, "name": "Pwn Box", "category": "Pwn", "type": "dynamic_docker"},
    {"id": 2, "name": "Owl Web", "category": "Web", "type": "dynamic_check_docker"},
    {"id": 3, "name": "Kube", "category": "Misc", "type": "k8s"},
    {"id": 4, "name": "Plain", "category": "Misc", "type": "standard"},
]
OWL_RUNNING = (
    200,
    {
        "success": True,
        "type": "http",
        "domain": "owl.example.com",
        "remaining_time": 600,
    },
)
K8S_RUNNING = (
    200,
    {
        "ConnectionURL": "https://k.example.com",
        "InstanceRunning": True,
        "ThisChallengeInstance": True,
    },
)


def test_extend_all_extends_each_running_instance(make_client):
    fake = FakeInstances(
        {
            ("GET", "/api/v1/challenges"): [(200, {"success": True, "data": LISTING})],
            ("GET", FRANKLI): [RUNNING],
            ("PATCH", FRANKLI): [(200, {"success": True, "message": "Renewed"})],
            ("GET", OWL): [OWL_RUNNING],
            ("PATCH", OWL): [
                (200, {"success": False, "msg": "Max renewal times exceed."})
            ],
            ("GET", "/api/v1/k8s/get"): [K8S_RUNNING],
        }
    )
    client = _client(make_client, fake)
    client._csrf_token = "csrf"
    result = _run(client, lambda c: c.extend_all_active_instances())

    by_id = {r["challenge_id"]: r for r in result["extended"]}
    assert by_id[1]["extended"] is True and by_id[1]["message"] == "Renewed"
    assert by_id[1]["remaining_seconds"] == 3500
    assert (
        by_id[2]["extended"] is False
        and "Max renewal times exceed" in by_id[2]["error"]
    )
    assert by_id[3]["extended"] is False and "not supported" in by_id[3]["error"]
    assert 4 not in by_id  # no instance
    assert not fake.requested("POST", FRANKLI) and not fake.requested(
        "POST", OWL
    )  # nothing started


def test_extend_all_with_nothing_running(make_client):
    fake = FakeInstances(
        {
            ("GET", "/api/v1/challenges"): [
                (200, {"success": True, "data": LISTING[:1]})
            ],
            ("GET", FRANKLI): [IDLE],
        }
    )
    result = _run(_client(make_client, fake), lambda c: c.extend_all_active_instances())
    assert result == {"extended": [], "checked": 1, "errors": []}
    assert not fake.requested("PATCH", FRANKLI)


@pytest.mark.parametrize(
    "ctype,backend",
    [
        ("dynamic_docker", "ctfd-whale"),
        ("DYNAMIC_DOCKER", "ctfd-whale"),
        ("dynamic_check_docker", "ctfd-owl"),
        ("k8s", "k8s"),
        ("kubernetes", "k8s"),
        ("standard", None),
        ("dynamic", None),  # CTFd's dynamic-value scoring, not an instance
        ("multiple_choice", None),
        ("dynamic_docker_v2", None),
        ("", None),
        (None, None),
    ],
)
def test_one_rule_for_instances(ctype, backend):
    from ctfd_mcp.downloads import _has_instance

    assert instance_backend(ctype) == backend
    # Downloads use the same rule, so they never start what the tools refuse.
    assert _has_instance({"type": ctype}) is (backend is not None)
