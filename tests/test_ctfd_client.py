import asyncio
import json

import httpx
import pytest

from ctfd_mcp.config import Config, ConfigError
from ctfd_mcp.ctfd_client import (
    AuthError,
    CTFdClient,
    CTFdClientError,
    NetworkError,
    NotFoundError,
    RateLimitError,
    _html_to_text,
)
from ctfd_mcp.server import (
    _challenge_markdown,
    _format_error,
    challenge_details,
    check_auth,
    list_challenges,
    my_progress,
    scoreboard,
    start_container,
    stop_container,
    submit_flag,
)


def run(coro):
    return asyncio.run(coro)


@pytest.fixture
def base_config():
    return Config(base_url="https://ctfd.example.com", token="test-token")


@pytest.fixture
def make_client(base_config):
    def _make(transport: httpx.MockTransport, config: Config | None = None):
        cfg = config or base_config
        client = CTFdClient(cfg, timeout=None)
        run(client._client.aclose())
        client._client = httpx.AsyncClient(
            base_url=cfg.base_url,
            headers=client._client.headers,
            cookies=client._client.cookies,
            transport=transport,
            follow_redirects=True,
            http2=False,
        )
        client._get_retry_delays = (0, 0)  # keep GET retries, skip the waiting
        return client

    return _make


def test_user_agent_header_custom(make_client):
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        assert request.headers.get("User-Agent") == "custom-agent/1.0"
        if request.url.path == "/api/v1/challenges/123":
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "data": {
                        "id": 123,
                        "name": "Example",
                        "category": "misc",
                        "value": 100,
                        "description": "<p>hi</p>",
                        "type": "standard",
                        "tags": [],
                        "files": [],
                    },
                },
            )
        return httpx.Response(404, json={"success": False, "message": "not found"})

    transport = httpx.MockTransport(handler)
    cfg = Config(
        base_url="https://ctfd.example.com",
        token="test-token",
        user_agent="custom-agent/1.0",
    )
    client = make_client(transport, config=cfg)
    try:
        detail = run(client.get_challenge(123))
        assert detail.get("id") == 123
    finally:
        run(client.aclose())

    assert calls == ["/api/v1/challenges/123"]


def test_token_auth_headers_and_no_csrf(make_client):
    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        assert request.headers.get("Authorization") == "Token test-token"
        assert request.headers.get("Content-Type") == "application/json"
        assert request.headers.get("CSRF-Token") is None

        if request.url.path == "/api/v1/challenges/123":
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "data": {
                        "id": 123,
                        "name": "Example",
                        "category": "misc",
                        "value": 100,
                        "description": "<p>hi</p>",
                        "type": "standard",
                        "tags": [],
                        "files": [],
                    },
                },
            )

        if request.url.path == "/api/v1/challenges/attempt":
            body = json.loads(request.content.decode("utf-8"))
            assert body["challenge_id"] == 123
            assert body["submission"] == "flag{test}"
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "data": {"status": "correct", "message": "ok"},
                },
            )

        return httpx.Response(404, json={"success": False, "message": "not found"})

    transport = httpx.MockTransport(handler)
    client = make_client(transport)
    try:
        detail = run(client.get_challenge(123))
        assert detail.get("id") == 123
        result = run(client.submit_flag(123, "flag{test}"))
        assert result.get("status") == "correct"
    finally:
        run(client.aclose())

    paths = [p for _, p in calls]
    assert paths == ["/api/v1/challenges/123", "/api/v1/challenges/attempt"]


def test_session_cookie_csrf_refresh_on_403(make_client):
    calls: list[tuple[str, str, str | None]] = []
    state = {"refreshed": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(
            (request.method, request.url.path, request.headers.get("CSRF-Token"))
        )
        if request.url.path == "/api/v1/csrf_token":
            state["refreshed"] += 1
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "data": {"csrf_token": f"api-token-{state['refreshed']}"},
                },
            )
        if request.url.path == "/challenges":
            html = (
                '<input type="hidden" name="nonce" '
                f'value="page-nonce-{state["refreshed"]}">'  # noqa: E501
            )
            return httpx.Response(200, text=html, headers={"Content-Type": "text/html"})
        if request.url.path == "/api/v1/challenges/attempt":
            if request.headers.get("CSRF-Token") != "page-nonce-1":
                return httpx.Response(403, json={"success": False, "message": "CSRF"})
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "data": {"status": "correct", "message": "ok"},
                },
            )
        return httpx.Response(404, json={"success": False, "message": "not found"})

    transport = httpx.MockTransport(handler)
    cfg = Config(base_url="https://ctfd.example.com", session_cookie="session")
    client = make_client(transport, config=cfg)
    client._csrf_token = "stale"
    try:
        result = run(client.submit_flag(1, "flag{test}"))
        assert result.get("status") == "correct"
    finally:
        run(client.aclose())

    post_tokens = [t for m, p, t in calls if m == "POST" and p.endswith("/attempt")]
    assert post_tokens[0] == "stale"
    assert post_tokens[-1] == "page-nonce-1"


def test_session_cookie_fetches_csrf_token(make_client):
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path == "/api/v1/csrf_token":
            return httpx.Response(
                200,
                json={"success": True, "data": {"csrf_token": "api-token"}},
            )
        if request.url.path == "/challenges":
            html = '<input type="hidden" name="nonce" value="page-nonce">'
            return httpx.Response(200, text=html, headers={"Content-Type": "text/html"})
        if request.url.path == "/api/v1/challenges/attempt":
            assert request.headers.get("CSRF-Token") == "page-nonce"
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "data": {"status": "correct", "message": "ok"},
                },
            )
        return httpx.Response(404, json={"success": False, "message": "not found"})

    transport = httpx.MockTransport(handler)
    cfg = Config(base_url="https://ctfd.example.com", session_cookie="session")
    client = make_client(transport, config=cfg)
    try:
        result = run(client.submit_flag(1, "flag{test}"))
        assert result.get("status") == "correct"
    finally:
        run(client.aclose())

    assert "/api/v1/csrf_token" in calls
    assert "/challenges" in calls
    assert calls[-1] == "/api/v1/challenges/attempt"


def test_html_to_text_and_nonce_parsing(base_config):
    assert _html_to_text("<p>Hello</p><div>World</div>") == "Hello\nWorld"
    client = CTFdClient(base_config, timeout=None)
    try:
        assert (
            client._extract_nonce('<input type="hidden" name="nonce" value="abc">')
            == "abc"
        )
        assert client._extract_nonce("var config = {'csrfNonce': \"def\"};") == "def"
    finally:
        run(client.aclose())


def test_full_url(base_config):
    client = CTFdClient(base_config, timeout=None)
    try:
        assert client._full_url("https://example.com/x") == "https://example.com/x"
        assert client._full_url("/files/x") == "https://ctfd.example.com/files/x"
    finally:
        run(client.aclose())


def test_list_challenges_filters(make_client):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/challenges":
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "data": [
                        {"id": 1, "name": "A", "category": "web", "solved": True},
                        {
                            "id": 2,
                            "name": "B",
                            "category": "pwn",
                            "solved_by_me": False,
                        },
                    ],
                },
            )
        return httpx.Response(404, json={"success": False})

    transport = httpx.MockTransport(handler)
    client = make_client(transport)
    try:
        results = run(client.list_challenges(category="pwn", only_unsolved=True))
        assert len(results) == 1
        assert results[0]["id"] == 2
    finally:
        run(client.aclose())


def test_error_status_mapping(make_client):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/challenges/404":
            return httpx.Response(404, json={"success": False})
        if request.url.path == "/api/v1/challenges/401":
            return httpx.Response(401, json={"success": False})
        if request.url.path == "/api/v1/challenges/429":
            return httpx.Response(
                429,
                json={"success": False},
                headers={"Retry-After": "120"},
            )
        return httpx.Response(500, json={"success": False, "message": "boom"})

    transport = httpx.MockTransport(handler)
    client = make_client(transport)
    try:
        with pytest.raises(NotFoundError):
            run(client.get_challenge(404))
        with pytest.raises(AuthError):
            run(client.get_challenge(401))
        with pytest.raises(RateLimitError) as exc:
            run(client.get_challenge(429))
        assert exc.value.retry_after == "120"
        with pytest.raises(CTFdClientError, match="CTFd error 500"):
            run(client.get_challenge(500))
    finally:
        run(client.aclose())


def test_redirect_error(make_client):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302)

    transport = httpx.MockTransport(handler)
    client = make_client(transport)
    try:
        with pytest.raises(AuthError, match="Unexpected redirect"):
            run(client.get_challenge(1))
    finally:
        run(client.aclose())


def test_non_json_response(make_client):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/challenges/123":
            return httpx.Response(
                200, text="<html>nope</html>", headers={"Content-Type": "text/html"}
            )
        return httpx.Response(404, json={"success": False})

    transport = httpx.MockTransport(handler)
    client = make_client(transport)
    try:
        with pytest.raises(CTFdClientError, match="non-JSON response"):
            run(client.get_challenge(123))
    finally:
        run(client.aclose())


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
        result = run(client.start_container(1))
        assert result["connection_info"] == "h:1337"
        stopped = run(client.stop_container(container_id=2, challenge_id=1))
        assert stopped["message"] == "ok"
    finally:
        run(client.aclose())


def test_owl_container_flow(make_client):
    calls: list[tuple[str, str]] = []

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
            return httpx.Response(
                200, json={"success": True, "data": {"success": True}}
            )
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
        result = run(client.start_container(1))
        assert result["connection_info"] == "1.2.3.4:9000"
        stopped = run(client.stop_container(challenge_id=1))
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
        result = run(client.start_container(1))
        assert result["connection_info"] == "k8s:31337"
        stopped = run(client.stop_container(challenge_id=1))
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
            run(client.start_container(1))
    finally:
        run(client.aclose())

    # Retried once after refreshing CSRF, then gave up; never reached /k8s/get.
    assert calls.count(("POST", "/api/v1/k8s/create")) == 2
    assert ("GET", "/api/v1/k8s/get") not in calls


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


SCOREBOARD_USERS = [
    {
        "pos": 1,
        "account_id": 10,
        "account_type": "user",
        "name": "alice",
        "score": 500,
        "bracket_name": "Students",
        "oauth_id": None,
    },
    {"pos": 2, "account_id": 11, "account_type": "user", "name": "bob", "score": 300},
    {"pos": 3, "account_id": 12, "account_type": "user", "name": "carol", "score": 100},
]


def _scoreboard_handler(standings, me, calls=None):
    """Serve /api/v1/scoreboard and /api/v1/users/me (me=None -> 401)."""

    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(request.url.path)
        if request.url.path == "/api/v1/scoreboard":
            return httpx.Response(200, json={"success": True, "data": standings})
        if request.url.path == "/api/v1/users/me":
            if me is None:
                return httpx.Response(401, json={"success": False})
            return httpx.Response(200, json={"success": True, "data": me})
        return httpx.Response(404, json={"success": False})

    return httpx.MockTransport(handler)


def _ranked(count: int):
    return [
        {
            "pos": i,
            "account_id": 100 + i,
            "account_type": "user",
            "name": f"player{i}",
            "score": 1000 - i * 10,
        }
        for i in range(1, count + 1)
    ]


def test_scoreboard_truncates_and_normalizes(make_client):
    calls: list[str] = []
    me = {"id": 99, "name": "nobody", "team_id": None}
    client = make_client(_scoreboard_handler(SCOREBOARD_USERS, me, calls))
    try:
        result = run(client.get_scoreboard(limit=2))
    finally:
        run(client.aclose())

    assert calls == ["/api/v1/scoreboard", "/api/v1/users/me"]
    assert result["total"] == 3
    assert result["me"] is None
    assert "not on the scoreboard" in result["me_note"]
    assert "around_me" not in result
    assert result["standings"] == [
        {
            "pos": 1,
            "name": "alice",
            "score": 500,
            "account_id": 10,
            "account_type": "user",
            "bracket": "Students",
        },
        {
            "pos": 2,
            "name": "bob",
            "score": 300,
            "account_id": 11,
            "account_type": "user",
        },
    ]


@pytest.mark.parametrize("limit", [None, 0])
def test_scoreboard_without_limit_returns_all(make_client, limit):
    me = {"id": 12, "name": "carol"}
    client = make_client(_scoreboard_handler(SCOREBOARD_USERS, me))
    try:
        result = run(client.get_scoreboard(limit=limit))
    finally:
        run(client.aclose())

    assert result["total"] == 3
    assert [e["name"] for e in result["standings"]] == ["alice", "bob", "carol"]
    assert result["standings"][2]["me"] is True
    assert "around_me" not in result


def test_scoreboard_marks_me_inside_top(make_client):
    me = {"id": 11, "name": "bob", "team_id": None}
    client = make_client(_scoreboard_handler(SCOREBOARD_USERS, me))
    try:
        result = run(client.get_scoreboard(limit=10))
    finally:
        run(client.aclose())

    assert [e.get("me", False) for e in result["standings"]] == [False, True, False]
    assert result["me"]["pos"] == 2
    assert result["me"]["name"] == "bob"
    assert result["me"]["me"] is True
    assert "around_me" not in result
    assert "me_note" not in result


def test_scoreboard_around_me_outside_top(make_client):
    me = {"id": 107, "name": "player7", "team_id": None}
    client = make_client(_scoreboard_handler(_ranked(12), me))
    try:
        result = run(client.get_scoreboard(limit=3, neighbors=2))
    finally:
        run(client.aclose())

    assert [e["pos"] for e in result["standings"]] == [1, 2, 3]
    assert not any(e.get("me") for e in result["standings"])
    assert result["me"]["pos"] == 7
    around = result["around_me"]
    assert [e["pos"] for e in around] == [5, 6, 7, 8, 9]
    assert [e.get("me", False) for e in around] == [False, False, True, False, False]


def test_scoreboard_around_me_does_not_repeat_top_rows(make_client):
    # Ranked 4th with limit 3: rows 2-3 are already in `standings`.
    me = {"id": 104, "name": "player4"}
    client = make_client(_scoreboard_handler(_ranked(12), me))
    try:
        result = run(client.get_scoreboard(limit=3, neighbors=2))
    finally:
        run(client.aclose())

    assert [e["pos"] for e in result["around_me"]] == [4, 5, 6]


def test_scoreboard_around_me_clipped_at_last_place(make_client):
    me = {"id": 112, "name": "player12"}
    client = make_client(_scoreboard_handler(_ranked(12), me))
    try:
        result = run(client.get_scoreboard(limit=3, neighbors=2))
    finally:
        run(client.aclose())

    assert [e["pos"] for e in result["around_me"]] == [10, 11, 12]


def test_scoreboard_neighbors_zero_shows_only_me(make_client):
    me = {"id": 107, "name": "player7"}
    client = make_client(_scoreboard_handler(_ranked(12), me))
    try:
        result = run(client.get_scoreboard(limit=3, neighbors=0))
    finally:
        run(client.aclose())

    assert [e["pos"] for e in result["around_me"]] == [7]


def test_scoreboard_team_mode_matches_team_not_user_id(make_client):
    standings = [
        {
            "pos": 1,
            "account_id": 1,  # same number as the user's id: must not match
            "account_type": "team",
            "name": "other-team",
            "score": 1200,
            "members": [{"id": 5, "name": "eve", "score": 1200}],
        },
        {
            "pos": 2,
            "account_id": 7,
            "account_type": "team",
            "name": "pwners",
            "score": 900,
            "members": [
                {"id": 1, "name": "alice", "score": 600},
                {"id": 2, "name": "bob", "score": 300},
            ],
        },
    ]
    me = {"id": 1, "name": "alice", "team_id": 7}
    client = make_client(_scoreboard_handler(standings, me))
    try:
        result = run(client.get_scoreboard())
    finally:
        run(client.aclose())

    assert "me" not in result["standings"][0]
    assert result["standings"][1]["me"] is True
    assert result["standings"][1]["members"] == ["alice", "bob"]
    assert result["me"]["name"] == "pwners"


def test_scoreboard_still_returned_when_me_lookup_fails(make_client):
    client = make_client(_scoreboard_handler(SCOREBOARD_USERS, me=None))
    try:
        result = run(client.get_scoreboard())
    finally:
        run(client.aclose())

    assert result["total"] == 3
    assert result["me"] is None
    assert result["me_note"].startswith("Could not look up your account")


def test_scoreboard_hidden_explains_auth_error(make_client):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"success": False})

    client = make_client(httpx.MockTransport(handler))
    try:
        with pytest.raises(AuthError, match="may have hidden scores"):
            run(client.get_scoreboard())
    finally:
        run(client.aclose())


def test_scoreboard_empty(make_client):
    me = {"id": 10, "name": "alice"}
    client = make_client(_scoreboard_handler([], me))
    try:
        result = run(client.get_scoreboard())
    finally:
        run(client.aclose())

    assert result["total"] == 0
    assert result["standings"] == []
    assert result["me"] is None
    assert "not on the scoreboard" in result["me_note"]


def _solve(challenge_id: int, name: str, category: str, value: int, date: str):
    return {
        "challenge_id": challenge_id,
        "challenge": {
            "id": challenge_id,
            "name": name,
            "category": category,
            "value": value,
        },
        "date": date,
        "type": "correct",
    }


def test_progress_user_mode(make_client):
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path == "/api/v1/users/me":
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "data": {
                        "id": 10,
                        "name": "alice",
                        "email": "alice@example.com",
                        "team_id": None,
                        "score": 300,
                        "place": "2nd",
                    },
                },
            )
        if request.url.path == "/api/v1/users/me/solves":
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "data": [
                        _solve(1, "Baby SQLi", "web", 100, "2026-11-01T10:00:00Z"),
                        _solve(2, "XSS", "web", 100, "2026-11-01T11:00:00Z"),
                        _solve(3, "ret2win", "pwn", 100, "2026-11-01T12:00:00Z"),
                    ],
                },
            )
        return httpx.Response(404, json={"success": False})

    client = make_client(httpx.MockTransport(handler))
    try:
        result = run(client.get_progress())
    finally:
        run(client.aclose())

    assert calls == ["/api/v1/users/me", "/api/v1/users/me/solves"]
    assert result["user"] == {"id": 10, "name": "alice", "score": 300, "place": "2nd"}
    assert "email" not in result["user"]
    assert result["team"] is None
    assert result["solves_scope"] == "user"
    assert result["solve_count"] == 3
    assert result["solves_by_category"] == {"web": 2, "pwn": 1}
    assert result["solves"][0] == {
        "challenge_id": 1,
        "name": "Baby SQLi",
        "category": "web",
        "value": 100,
        "date": "2026-11-01T10:00:00Z",
    }


def test_progress_team_mode_uses_team_score_and_solves(make_client):
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path == "/api/v1/users/me":
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "data": {
                        "id": 10,
                        "name": "alice",
                        "team_id": 7,
                        "score": 100,
                        "place": None,
                    },
                },
            )
        if request.url.path == "/api/v1/teams/me":
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "data": {"id": 7, "name": "pwners", "score": 900, "place": "1st"},
                },
            )
        if request.url.path == "/api/v1/teams/me/solves":
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "data": [
                        _solve(5, "RSA 101", "crypto", 200, "2026-11-02T09:00:00Z")
                    ],
                },
            )
        return httpx.Response(404, json={"success": False})

    client = make_client(httpx.MockTransport(handler))
    try:
        result = run(client.get_progress())
    finally:
        run(client.aclose())

    assert calls == ["/api/v1/users/me", "/api/v1/teams/me", "/api/v1/teams/me/solves"]
    assert "/api/v1/users/me/solves" not in calls
    assert result["user"]["name"] == "alice"
    assert result["team"] == {"id": 7, "name": "pwners", "score": 900, "place": "1st"}
    assert result["solves_scope"] == "team"
    assert result["solve_count"] == 1
    assert result["solves_by_category"] == {"crypto": 1}


def test_progress_no_solves(make_client):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/users/me":
            return httpx.Response(
                200,
                json={"success": True, "data": {"id": 10, "name": "alice", "score": 0}},
            )
        if request.url.path == "/api/v1/users/me/solves":
            return httpx.Response(200, json={"success": True, "data": []})
        return httpx.Response(404, json={"success": False})

    client = make_client(httpx.MockTransport(handler))
    try:
        result = run(client.get_progress())
    finally:
        run(client.aclose())

    assert result["solve_count"] == 0
    assert result["solves_by_category"] == {}
    assert result["solves"] == []


def test_progress_auth_error_propagates(make_client):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"success": False})

    client = make_client(httpx.MockTransport(handler))
    try:
        with pytest.raises(AuthError):
            run(client.get_progress())
    finally:
        run(client.aclose())


def test_server_scoreboard_and_progress_tools(monkeypatch: pytest.MonkeyPatch):
    seen: dict[str, object] = {}

    class StubClient:
        async def get_scoreboard(self, limit=10, neighbors=2):
            seen["limit"] = limit
            seen["neighbors"] = neighbors
            return {"total": 0, "standings": []}

        async def get_progress(self):
            return {"solve_count": 0}

    async def fake_get_client():
        return StubClient()

    monkeypatch.setattr("ctfd_mcp.server._get_client", fake_get_client)

    assert run(scoreboard(limit=5, neighbors=1)) == {"total": 0, "standings": []}
    assert seen == {"limit": 5, "neighbors": 1}
    assert run(my_progress()) == {"solve_count": 0}


def test_check_auth_ok_with_token(make_client):
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        assert request.headers.get("Authorization") == "Token test-token"
        # CTFd only honors token auth on requests with a JSON content type.
        assert request.headers.get("Content-Type") == "application/json"
        if request.url.path == "/api/v1/users/me":
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "data": {"id": 10, "name": "alice", "team_id": 7, "score": 100},
                },
            )
        return httpx.Response(404, json={"success": False})

    client = make_client(httpx.MockTransport(handler))
    try:
        result = run(client.check_auth())
    finally:
        run(client.aclose())

    assert calls == ["/api/v1/users/me"]
    assert result == {
        "ctfd_url": "https://ctfd.example.com",
        "auth_method": "token",
        "status": "ok",
        "user": {"id": 10, "name": "alice"},
        "team_id": 7,
    }
    assert "test-token" not in json.dumps(result)


def test_check_auth_invalid_token(make_client):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text="<h1>Unauthorized</h1>")

    client = make_client(httpx.MockTransport(handler))
    try:
        result = run(client.check_auth())
    finally:
        run(client.aclose())

    assert result["status"] == "auth_failed"
    assert "Unauthorized" in result["message"]
    assert "test-token" not in json.dumps(result)


def test_check_auth_expired_token(make_client):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401, text="<h1>Unauthorized</h1><p>Your access token has expired</p>"
        )

    client = make_client(httpx.MockTransport(handler))
    try:
        result = run(client.check_auth())
    finally:
        run(client.aclose())

    assert result["status"] == "auth_failed"
    assert "expired" in result["message"]
    assert "Access Tokens" in result["message"]


def test_expired_token_message_on_other_tools(make_client):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text="Your access token has expired")

    client = make_client(httpx.MockTransport(handler))
    try:
        with pytest.raises(AuthError, match="expired"):
            run(client.get_challenge(1))
    finally:
        run(client.aclose())


def test_check_auth_expired_session_does_not_follow_login_redirect(make_client):
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path == "/api/v1/users/me":
            return httpx.Response(
                302, headers={"Location": "/login?next=%2Fapi%2Fv1%2Fusers%2Fme"}
            )
        if request.url.path == "/login":
            return httpx.Response(200, text="<html>login</html>")
        return httpx.Response(404)

    cfg = Config(base_url="https://ctfd.example.com", session_cookie="stale-cookie")
    client = make_client(httpx.MockTransport(handler), config=cfg)
    try:
        result = run(client.check_auth())
    finally:
        run(client.aclose())

    assert calls == ["/api/v1/users/me"]
    assert result["auth_method"] == "session"
    assert result["status"] == "auth_failed"
    assert "/login" in result["message"]
    assert "stale-cookie" not in json.dumps(result)


def test_check_auth_wrong_password(make_client):
    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.url.path == "/login":
            # CTFd re-renders the login page with HTTP 200 on a bad password.
            return httpx.Response(
                200, text='<form><input name="nonce" value="n1"></form>'
            )
        if request.url.path == "/api/v1/users/me":
            return httpx.Response(302, headers={"Location": "/login"})
        return httpx.Response(200, json={"success": True, "data": {}})

    cfg = Config(
        base_url="https://ctfd.example.com", username="alice", password="hunter2"
    )
    client = make_client(httpx.MockTransport(handler), config=cfg)
    try:
        result = run(client.check_auth())
    finally:
        run(client.aclose())

    assert ("POST", "/login") in calls
    assert result["auth_method"] == "password"
    assert result["status"] == "auth_failed"
    assert "rejected the username or password" in result["message"]
    assert "hunter2" not in json.dumps(result)


def test_check_auth_unreachable(make_client):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    client = make_client(httpx.MockTransport(handler))
    try:
        result = run(client.check_auth())
    finally:
        run(client.aclose())

    assert result["status"] == "unreachable"
    assert "ConnectError" in result["message"]


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(
            200, text="<html>not ctfd</html>", headers={"Content-Type": "text/html"}
        ),
        httpx.Response(200, json={"success": True, "data": {}}),
        httpx.Response(404, json={"success": False}),
    ],
    ids=["html-page", "no-user-record", "not-found"],
)
def test_check_auth_wrong_url_reports_error(make_client, response):
    def handler(request: httpx.Request) -> httpx.Response:
        return response

    client = make_client(httpx.MockTransport(handler))
    try:
        result = run(client.check_auth())
    finally:
        run(client.aclose())

    assert result["status"] == "error"
    assert "CTFD_URL" in result["message"]


# --- submit_flag: CTFd answers some attempts with 403/429 and a normal body ---


def _attempt_handler(response: httpx.Response, calls: list | None = None):
    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append((request.method, request.url.path))
        if request.url.path == "/api/v1/challenges/attempt":
            return response
        if request.url.path == "/api/v1/csrf_token":
            return httpx.Response(
                200, json={"success": True, "data": {"csrf_token": "t"}}
            )
        return httpx.Response(200, text="<html></html>")

    return httpx.MockTransport(handler)


@pytest.mark.parametrize(
    "status_code,data",
    [
        (403, {"status": "paused", "message": "Example CTF is paused"}),
        (
            403,
            {
                "status": "ratelimited",
                "message": "Not accepted. You have 0 tries remaining",
            },
        ),
        (
            403,
            {
                "status": "ratelimited",
                "message": "Another submission is already being processed. Try again shortly.",
            },
        ),
    ],
    ids=["paused", "no-tries-left", "concurrent"],
)
def test_submit_flag_returns_ctfd_refusals(make_client, status_code, data):
    calls: list[tuple[str, str]] = []
    response = httpx.Response(status_code, json={"success": True, "data": data})
    # Session auth would normally refresh CSRF and resend on 403: it must not.
    cfg = Config(base_url="https://ctfd.example.com", session_cookie="s")
    client = make_client(_attempt_handler(response, calls), config=cfg)
    try:
        result = run(client.submit_flag(1, "flag{guess}"))
    finally:
        run(client.aclose())

    assert result == {"status": data["status"], "message": data["message"]}
    attempts = [c for c in calls if c == ("POST", "/api/v1/challenges/attempt")]
    assert len(attempts) == 1


def test_submit_flag_too_fast_includes_retry_after(make_client):
    response = httpx.Response(
        429,
        json={
            "success": True,
            "data": {
                "status": "ratelimited",
                "message": "You're submitting flags too fast. Try again in 30 seconds.",
            },
        },
        headers={"Retry-After": "30"},
    )
    client = make_client(_attempt_handler(response))
    try:
        result = run(client.submit_flag(1, "flag{guess}"))
    finally:
        run(client.aclose())

    assert result["status"] == "ratelimited"
    assert "30 seconds" in result["message"]
    assert result["retry_after"] == "30"


def test_submit_flag_ctf_ended_is_forbidden_not_auth_error(make_client):
    response = httpx.Response(403, json={"message": "Example CTF has ended"})
    client = make_client(_attempt_handler(response))
    try:
        result = run(client.submit_flag(1, "flag{late}"))
    finally:
        run(client.aclose())

    assert result == {"status": "forbidden", "message": "Example CTF has ended"}


def test_submit_flag_html_403_is_still_an_auth_error(make_client):
    response = httpx.Response(
        403, text="<html>Forbidden</html>", headers={"Content-Type": "text/html"}
    )
    client = make_client(_attempt_handler(response))
    try:
        with pytest.raises(AuthError, match="Unauthorized"):
            run(client.submit_flag(1, "flag{x}"))
    finally:
        run(client.aclose())


def test_submit_flag_passes_partial_status(make_client):
    response = httpx.Response(
        200,
        json={
            "success": True,
            "data": {"status": "partial", "message": "Partially correct"},
        },
    )
    client = make_client(_attempt_handler(response))
    try:
        result = run(client.submit_flag(1, "flag{half}"))
    finally:
        run(client.aclose())

    assert result == {"status": "partial", "message": "Partially correct"}


# --- challenge_details: attempts, max_attempts, hints, solves ---


def _challenge_handler(data: dict):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"success": True, "data": data})

    return httpx.MockTransport(handler)


def test_challenge_details_attempts_and_hints(make_client):
    data = {
        "id": 5,
        "name": "RSA 101",
        "category": "crypto",
        "value": 200,
        "description": "<p>hi</p>",
        "solves": 42,
        "attempts": 1,
        "max_attempts": 3,
        "hints": [
            {"id": 1, "cost": 0, "title": "Free hint", "content": "Look at e"},
            {"id": 2, "cost": 50, "title": "Big hint"},
        ],
    }
    client = make_client(_challenge_handler(data))
    try:
        detail = run(client.get_challenge(5))
    finally:
        run(client.aclose())

    assert detail["solves"] == 42
    assert detail["attempts"] == 1
    assert detail["max_attempts"] == 3
    assert detail["attempts_remaining"] == 2
    assert detail["hints"] == [
        {
            "id": 1,
            "title": "Free hint",
            "cost": 0,
            "unlocked": True,
            "content": "Look at e",
        },
        {"id": 2, "title": "Big hint", "cost": 50, "unlocked": False},
    ]


@pytest.mark.parametrize("max_attempts", [0, None])
def test_challenge_details_unlimited_attempts(make_client, max_attempts):
    data = {"id": 5, "name": "x", "attempts": 7, "max_attempts": max_attempts}
    client = make_client(_challenge_handler(data))
    try:
        detail = run(client.get_challenge(5))
    finally:
        run(client.aclose())

    assert detail["attempts"] == 7
    assert detail["max_attempts"] is None
    assert detail["attempts_remaining"] is None
    assert detail["hints"] == []


def test_challenge_details_no_attempts_left(make_client):
    data = {"id": 5, "name": "x", "attempts": 5, "max_attempts": 3}
    client = make_client(_challenge_handler(data))
    try:
        detail = run(client.get_challenge(5))
    finally:
        run(client.aclose())

    assert detail["attempts_remaining"] == 0


def test_challenge_markdown_attempts_and_hints():
    md = _challenge_markdown(
        {
            "id": 5,
            "name": "RSA 101",
            "attempts": 1,
            "max_attempts": 3,
            "hints": [
                {
                    "id": 1,
                    "title": "Free hint",
                    "cost": 0,
                    "unlocked": True,
                    "content": "Look at e",
                },
                {"id": 2, "title": None, "cost": 50, "unlocked": False},
            ],
        }
    )
    assert "Attempts: 1/3" in md
    assert "## Hints" in md
    assert "- Free hint: Look at e" in md
    assert "- Hint 2 (locked, costs 50)" in md


# --- username/password login ---


def _login_handler(calls: list, login_ok: bool, api_responses: list[httpx.Response]):
    """Fake CTFd login flow. api_responses are served in order for /api/v1/challenges."""

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        path = request.url.path
        if path == "/login" and request.method == "GET":
            return httpx.Response(200, text='<input name="nonce" value="n1">')
        if path == "/login" and request.method == "POST":
            if login_ok:
                return httpx.Response(302, headers={"Location": "/challenges"})
            return httpx.Response(200, text="Your username or password is incorrect")
        if path == "/challenges":
            return httpx.Response(200, text='<input name="nonce" value="n2">')
        if path == "/api/v1/csrf_token":
            return httpx.Response(
                200, json={"success": True, "data": {"csrf_token": "c1"}}
            )
        if path == "/api/v1/challenges":
            return api_responses.pop(0)
        return httpx.Response(404)

    return httpx.MockTransport(handler)


PASSWORD_CONFIG = Config(
    base_url="https://ctfd.example.com", username="alice", password="hunter2"
)
CHALLENGES_OK = httpx.Response(
    200, json={"success": True, "data": [{"id": 1, "name": "A", "category": "web"}]}
)


def test_password_login_success(make_client):
    calls: list = []
    transport = _login_handler(calls, login_ok=True, api_responses=[CHALLENGES_OK])
    client = make_client(transport, config=PASSWORD_CONFIG)
    try:
        result = run(client.list_challenges())
    finally:
        run(client.aclose())

    assert [c["id"] for c in result] == [1]
    assert calls.count(("POST", "/login")) == 1


def test_password_login_wrong_password_raises_clear_error(make_client):
    calls: list = []
    transport = _login_handler(calls, login_ok=False, api_responses=[])
    client = make_client(transport, config=PASSWORD_CONFIG)
    try:
        with pytest.raises(AuthError, match="rejected the username or password"):
            run(client.list_challenges())
    finally:
        run(client.aclose())

    assert ("GET", "/api/v1/challenges") not in calls


def test_password_mode_relogs_in_when_session_expires(make_client):
    calls: list = []
    expired = httpx.Response(
        302, headers={"Location": "/login?next=/api/v1/challenges"}
    )
    transport = _login_handler(
        calls, login_ok=True, api_responses=[expired, CHALLENGES_OK]
    )
    client = make_client(transport, config=PASSWORD_CONFIG)
    try:
        result = run(client.list_challenges())
    finally:
        run(client.aclose())

    assert [c["id"] for c in result] == [1]
    assert calls.count(("POST", "/login")) == 2


# --- expired session cookie on regular tools ---


def test_expired_session_reports_login_redirect(make_client):
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path == "/api/v1/challenges":
            return httpx.Response(
                302, headers={"Location": "/login?next=%2Fchallenges"}
            )
        if request.url.path == "/login":
            return httpx.Response(200, text="<html>login form</html>")
        return httpx.Response(404)

    cfg = Config(base_url="https://ctfd.example.com", session_cookie="stale")
    client = make_client(httpx.MockTransport(handler), config=cfg)
    try:
        with pytest.raises(AuthError, match="login page"):
            run(client.list_challenges())
    finally:
        run(client.aclose())


# --- error bodies are trimmed ---


def test_server_error_body_is_trimmed(make_client):
    page = "<html><body>" + "<p>Bad gateway noise</p>" * 400 + "</body></html>"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text=page, headers={"Content-Type": "text/html"})

    client = make_client(httpx.MockTransport(handler))
    try:
        with pytest.raises(CTFdClientError) as exc:
            run(client.get_challenge(1))
    finally:
        run(client.aclose())

    message = str(exc.value)
    assert message.startswith("CTFd error 500: Bad gateway noise")
    assert len(message) < 600
    assert "<p>" not in message


def test_auth_error_includes_ctfd_message(make_client):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"message": "Challenge is locked"})

    client = make_client(httpx.MockTransport(handler))
    try:
        with pytest.raises(AuthError, match="CTFd said: Challenge is locked"):
            run(client.get_challenge(1))
    finally:
        run(client.aclose())


# --- GET retries ---


def _sequence_transport(responses: list, calls: list):
    """Serve the given responses (or raise the given exceptions) in order."""

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        item = responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    return httpx.MockTransport(handler)


CHALLENGE_OK = httpx.Response(
    200, json={"success": True, "data": {"id": 1, "name": "A"}}
)


@pytest.mark.parametrize("status_code", [502, 503, 504])
def test_get_retries_gateway_errors(make_client, status_code):
    calls: list = []
    transport = _sequence_transport([httpx.Response(status_code), CHALLENGE_OK], calls)
    client = make_client(transport)
    try:
        detail = run(client.get_challenge(1))
    finally:
        run(client.aclose())

    assert detail["id"] == 1
    assert len(calls) == 2


def test_get_retries_connection_errors(make_client):
    calls: list = []
    refused = httpx.ConnectError("refused")
    transport = _sequence_transport([refused, refused, CHALLENGE_OK], calls)
    client = make_client(transport)
    try:
        detail = run(client.get_challenge(1))
    finally:
        run(client.aclose())

    assert detail["id"] == 1
    assert len(calls) == 3


def test_get_gives_up_after_two_retries(make_client):
    calls: list = []
    transport = _sequence_transport([httpx.Response(503)] * 3, calls)
    client = make_client(transport)
    try:
        with pytest.raises(CTFdClientError, match="CTFd error 503"):
            run(client.get_challenge(1))
    finally:
        run(client.aclose())

    assert len(calls) == 3


def test_get_does_not_retry_timeouts(make_client):
    calls: list = []
    transport = _sequence_transport([httpx.ReadTimeout("slow"), CHALLENGE_OK], calls)
    client = make_client(transport)
    try:
        with pytest.raises(NetworkError, match="ReadTimeout"):
            run(client.get_challenge(1))
    finally:
        run(client.aclose())

    assert len(calls) == 1


def test_flag_submission_is_never_retried(make_client):
    calls: list = []
    transport = _sequence_transport(
        [httpx.Response(503), httpx.Response(200, json={"success": True, "data": {}})],
        calls,
    )
    client = make_client(transport)
    try:
        with pytest.raises(CTFdClientError, match="CTFd error 503"):
            run(client.submit_flag(1, "flag{x}"))
    finally:
        run(client.aclose())

    assert calls == [("POST", "/api/v1/challenges/attempt")]


def test_server_tools_format_config_errors(monkeypatch: pytest.MonkeyPatch):
    async def missing_config():
        raise ConfigError("CTFD_URL is not set.")

    monkeypatch.setattr("ctfd_mcp.server._get_client", missing_config)
    with pytest.raises(RuntimeError, match="Configuration error: CTFD_URL is not set"):
        run(list_challenges())
    with pytest.raises(RuntimeError, match="Configuration error"):
        run(scoreboard())


def test_server_check_auth_tool(monkeypatch: pytest.MonkeyPatch):
    class StubClient:
        async def check_auth(self):
            return {"status": "ok"}

    async def ok_client():
        return StubClient()

    async def missing_config():
        raise ConfigError("CTFD_URL is not set.")

    monkeypatch.setattr("ctfd_mcp.server._get_client", ok_client)
    assert run(check_auth()) == {"status": "ok"}

    monkeypatch.setattr("ctfd_mcp.server._get_client", missing_config)
    assert run(check_auth()) == {
        "status": "config_error",
        "message": "CTFD_URL is not set.",
    }


def test_format_error_mapping():
    assert str(_format_error(ConfigError("bad"))) == "Configuration error: bad"
    assert str(_format_error(AuthError("no"))) == "Auth failed: no"
    assert str(_format_error(NotFoundError("no"))) == "Not found: no"
    err = _format_error(RateLimitError("no", retry_after="30"))
    assert str(err) == "Rate limited. Retry-After=30."
    assert str(_format_error(CTFdClientError("no"))) == "CTFd API error: no"
    assert str(_format_error(ValueError("nope"))) == "Unexpected error: nope"


def test_challenge_markdown_formatting():
    details = {
        "id": 1,
        "name": "Challenge",
        "category": "web",
        "value": 100,
        "solved": True,
        "description_text": "Hello",
        "connection_info": "host:1",
        "files": ["https://ctfd.example.com/files/a"],
    }
    md = _challenge_markdown(details)
    assert "# Challenge" in md
    assert "ID: 1 / Category: web / Points: 100 / Solved" in md
    assert "## Description" in md
    assert "Hello" in md
    assert "## Connection" in md
    assert "host:1" in md
    assert "## Files" in md
    assert "- https://ctfd.example.com/files/a" in md


def test_server_tools_map_errors(monkeypatch: pytest.MonkeyPatch):
    class StubClient:
        async def list_challenges(self, **_):
            raise AuthError("bad")

        async def get_challenge(self, *_):
            raise NotFoundError("missing")

        async def submit_flag(self, *_):
            raise CTFdClientError("boom")

        async def start_container(self, *_):
            raise RateLimitError("slow", retry_after="5")

        async def stop_container(self, *_, **__):
            raise CTFdClientError("stop")

        async def get_scoreboard(self, **_):
            raise AuthError("hidden")

        async def get_progress(self):
            raise CTFdClientError("progress")

    async def fake_get_client():
        return StubClient()

    monkeypatch.setattr("ctfd_mcp.server._get_client", fake_get_client)

    with pytest.raises(RuntimeError, match="Auth failed"):
        run(list_challenges())
    with pytest.raises(RuntimeError, match="Not found"):
        run(challenge_details(1))
    with pytest.raises(RuntimeError, match="CTFd API error: boom"):
        run(submit_flag(1, "flag"))
    with pytest.raises(RuntimeError, match="Rate limited"):
        run(start_container(1))
    with pytest.raises(RuntimeError, match="CTFd API error: stop"):
        run(stop_container(container_id=1))
    with pytest.raises(RuntimeError, match="Auth failed: hidden"):
        run(scoreboard())
    with pytest.raises(RuntimeError, match="CTFd API error: progress"):
        run(my_progress())
    with pytest.raises(RuntimeError, match="CTFd API error: boom"):
        run(submit_flag(1, "flag"))
