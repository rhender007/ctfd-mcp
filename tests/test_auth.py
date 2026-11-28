"""Auth flows: token/session/password, CSRF, login redirects and check_auth."""

import asyncio
import datetime
import json

import httpx
import pytest
from support import run

from ctfd_mcp.config import Config
from ctfd_mcp.ctfd_client import AuthError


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
        result = run(client.post_challenge_attempt(123, "flag{test}"))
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
        result = run(client.post_challenge_attempt(1, "flag{test}"))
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
        result = run(client.post_challenge_attempt(1, "flag{test}"))
        assert result.get("status") == "correct"
    finally:
        run(client.aclose())

    assert "/api/v1/csrf_token" in calls
    assert "/challenges" in calls
    assert calls[-1] == "/api/v1/challenges/attempt"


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
        if request.url.path == "/api/v1/tokens":
            return httpx.Response(200, json={"success": True, "data": []})
        return httpx.Response(404, json={"success": False})

    client = make_client(httpx.MockTransport(handler))
    try:
        result = run(client.check_auth())
    finally:
        run(client.aclose())

    assert calls == ["/api/v1/users/me", "/api/v1/tokens"]
    assert result == {
        "ctfd_url": "https://ctfd.example.com",
        "auth_method": "token",
        "status": "ok",
        "user": {"id": 10, "name": "alice"},
        "team_id": 7,
        "tokens": [],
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
    assert "CTFd URL" in result["message"]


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
        result = run(client.get_challenge_list())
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
            run(client.get_challenge_list())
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
        result = run(client.get_challenge_list())
    finally:
        run(client.aclose())

    assert [c["id"] for c in result] == [1]
    assert calls.count(("POST", "/login")) == 2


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
            run(client.get_challenge_list())
    finally:
        run(client.aclose())


# --- concurrent tool calls (Claude Code often runs tools in parallel) ---


def _racing_login_transport(state: dict):
    """
    Password-login CTFd where every handler yields to the event loop, so
    concurrent requests interleave. /api/v1/challenges answers with a login
    redirect while state["expired"] was set when the request arrived.
    """

    async def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/login" and request.method == "GET":
            await asyncio.sleep(0)
            return httpx.Response(200, text='<input name="nonce" value="n1">')
        if path == "/login" and request.method == "POST":
            await asyncio.sleep(0)
            state["logins"] += 1
            state["expired"] = False
            return httpx.Response(302, headers={"Location": "/challenges"})
        if path == "/challenges":
            return httpx.Response(200, text='<input name="nonce" value="n2">')
        if path == "/api/v1/csrf_token":
            return httpx.Response(
                200, json={"success": True, "data": {"csrf_token": "c1"}}
            )
        if path == "/api/v1/challenges":
            expired = state["expired"]
            await asyncio.sleep(0)
            if expired:
                return httpx.Response(302, headers={"Location": "/login"})
            return httpx.Response(200, json={"success": True, "data": []})
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def test_parallel_first_calls_log_in_once(make_client):
    state = {"logins": 0, "expired": False}
    client = make_client(_racing_login_transport(state), config=PASSWORD_CONFIG)

    async def three_calls():
        return await asyncio.gather(*(client.get_challenge_list() for _ in range(3)))

    try:
        results = run(three_calls())
    finally:
        run(client.aclose())

    assert results == [[], [], []]
    assert state["logins"] == 1


def test_parallel_expired_session_relogs_in_once(make_client):
    state = {"logins": 0, "expired": False}
    client = make_client(_racing_login_transport(state), config=PASSWORD_CONFIG)

    async def scenario():
        await client.get_challenge_list()  # initial login
        state["expired"] = True  # the session expires mid-event
        return await asyncio.gather(*(client.get_challenge_list() for _ in range(3)))

    try:
        results = run(scenario())
    finally:
        run(client.aclose())

    assert results == [[], [], []]
    assert state["logins"] == 2  # the initial login plus one re-login


def test_password_login_rejected_nonce_is_a_failure(make_client):
    # Real CTFd 3.8: a bad or missing login nonce -> 403 and NOT logged in.
    calls: list = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.url.path == "/login" and request.method == "GET":
            return httpx.Response(200, text='<input name="nonce" value="n1">')
        if request.url.path == "/login":
            return httpx.Response(403, text="<html>Forbidden</html>")
        return httpx.Response(200, json={"success": True, "data": []})

    client = make_client(httpx.MockTransport(handler), config=PASSWORD_CONFIG)
    try:
        with pytest.raises(AuthError, match="HTTP 403"):
            run(client.get_challenge_list())
    finally:
        run(client.aclose())

    assert ("GET", "/api/v1/challenges") not in calls


# --- token expiry in check_auth (GET /api/v1/tokens) ---

NOW = datetime.datetime(2026, 11, 28, 12, 0, tzinfo=datetime.UTC)


def _tokens_transport(tokens_response: httpx.Response, calls: list | None = None):
    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(request.url.path)
        if request.url.path == "/api/v1/users/me":
            return httpx.Response(
                200, json={"success": True, "data": {"id": 10, "name": "alice"}}
            )
        if request.url.path == "/api/v1/tokens":
            return tokens_response
        return httpx.Response(404, json={"success": False})

    return httpx.MockTransport(handler)


def _tokens(*expirations):
    # CTFd 3.8 list view: id, type, expiration (naive UTC ISO dates).
    data = [
        {"id": i, "type": "user", "expiration": exp}
        for i, exp in enumerate(expirations, start=1)
    ]
    return httpx.Response(200, json={"success": True, "data": data})


@pytest.fixture
def frozen_now(monkeypatch):
    monkeypatch.setattr("ctfd_mcp.ctfd_client._utcnow", lambda: NOW)


def test_check_auth_warns_when_the_token_expires_soon(make_client, frozen_now):
    client = make_client(_tokens_transport(_tokens("2026-11-30T12:00:00")))
    try:
        result = run(client.check_auth())
    finally:
        run(client.aclose())

    assert result["status"] == "ok"
    assert result["tokens"] == [
        {"id": 1, "expiration": "2026-11-30T12:00:00", "expires_in_days": 2.0}
    ]
    assert result["token_expires_in_days"] == 2.0
    assert result["token_warning"].startswith("Your token expires in 2.0 days")
    assert "Settings > Access Tokens" in result["token_warning"]


def test_check_auth_no_warning_for_a_distant_expiry(make_client, frozen_now):
    client = make_client(_tokens_transport(_tokens("2026-12-28T12:00:00")))
    try:
        result = run(client.check_auth())
    finally:
        run(client.aclose())

    assert result["token_expires_in_days"] == 30.0
    assert "token_warning" not in result


def test_check_auth_several_tokens_ignores_expired_ones(make_client, frozen_now):
    # One long-expired token, two unexpired: the one in use is one of those two.
    response = _tokens(
        "2026-01-01T00:00:00", "2026-11-29T00:00:00", "2027-01-01T00:00:00"
    )
    client = make_client(_tokens_transport(response))
    try:
        result = run(client.check_auth())
    finally:
        run(client.aclose())

    assert "token_expires_in_days" not in result
    assert result["token_warning"].startswith(
        "One of your 2 unexpired tokens expires in 0.5 days"
    )
    assert "does not say which one" in result["token_warning"]


def test_check_auth_token_without_expiry(make_client, frozen_now):
    client = make_client(_tokens_transport(_tokens(None)))
    try:
        result = run(client.check_auth())
    finally:
        run(client.aclose())

    assert result["tokens"][0]["expires_in_days"] is None
    assert "token_warning" not in result
    assert "token_expires_in_days" not in result


def test_check_auth_token_list_failure_keeps_status_ok(make_client, frozen_now):
    denied = httpx.Response(403, json={"success": False})
    client = make_client(_tokens_transport(denied))
    try:
        result = run(client.check_auth())
    finally:
        run(client.aclose())

    assert result["status"] == "ok"
    assert result["tokens_note"].startswith("Could not list your tokens")


def test_check_auth_password_mode_skips_token_list(make_client):
    calls: list = []
    transport = _login_handler(calls, login_ok=True, api_responses=[])

    def with_me(request):
        if request.url.path == "/api/v1/users/me":
            return httpx.Response(
                200, json={"success": True, "data": {"id": 10, "name": "alice"}}
            )
        return transport.handler(request)

    client = make_client(httpx.MockTransport(with_me), config=PASSWORD_CONFIG)
    try:
        result = run(client.check_auth())
    finally:
        run(client.aclose())

    assert result["status"] == "ok"
    assert "tokens" not in result
    assert ("GET", "/api/v1/tokens") not in calls
