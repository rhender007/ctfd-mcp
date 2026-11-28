"""Challenge activity: who solved it, your own submissions, and published solutions."""

import httpx
import pytest
from support import run

from ctfd_mcp.ctfd_client import AuthError, ForbiddenError, NotFoundError
from ctfd_mcp.server import (
    get_challenge_solution,
    get_challenge_solves,
    get_user_private_submissions,
)


def _transport(routes: dict, calls: list | None = None):
    """routes: path -> (status, json body)."""

    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append((request.method, request.url.path, dict(request.url.params)))
        status, body = routes.get(request.url.path, (404, {"success": False}))
        return httpx.Response(status, json=body)

    return httpx.MockTransport(handler)


# --- get_challenge_solves -------------------------------------------------

# CTFd 3.8 returns solves oldest first: account_id, name, date, account_url.
SOLVES = [
    {
        "account_id": 7,
        "name": "pwners",
        "date": "2026-11-01T10:00:00+00:00",
        "account_url": "/teams/7",
    },
    {
        "account_id": 9,
        "name": "rivals",
        "date": "2026-11-01T11:30:00+00:00",
        "account_url": "/teams/9",
    },
    {
        "account_id": 3,
        "name": "late",
        "date": "2026-11-02T09:00:00+00:00",
        "account_url": "/teams/3",
    },
]


def test_challenge_solves_first_blood_and_recent(make_client):
    calls: list = []
    routes = {"/api/v1/challenges/5/solves": (200, {"success": True, "data": SOLVES})}
    client = make_client(_transport(routes, calls))
    try:
        result = run(client.get_challenge_solves(5, limit=2))
    finally:
        run(client.aclose())

    assert calls == [("GET", "/api/v1/challenges/5/solves", {})]
    assert result["challenge_id"] == 5
    assert result["solve_count"] == 3
    assert result["first_blood"] == {
        "account_id": 7,
        "name": "pwners",
        "date": "2026-11-01T10:00:00+00:00",
    }
    assert [s["name"] for s in result["recent_solves"]] == ["late", "rivals"]


@pytest.mark.parametrize("limit", [0, None])
def test_challenge_solves_without_limit(make_client, limit):
    routes = {"/api/v1/challenges/5/solves": (200, {"success": True, "data": SOLVES})}
    client = make_client(_transport(routes))
    try:
        result = run(client.get_challenge_solves(5, limit=limit))
    finally:
        run(client.aclose())

    assert [s["name"] for s in result["recent_solves"]] == ["late", "rivals", "pwners"]


def test_challenge_solves_none_yet(make_client):
    routes = {"/api/v1/challenges/5/solves": (200, {"success": True, "data": []})}
    client = make_client(_transport(routes))
    try:
        result = run(client.get_challenge_solves(5))
    finally:
        run(client.aclose())

    assert result == {
        "challenge_id": 5,
        "solve_count": 0,
        "first_blood": None,
        "recent_solves": [],
    }


def test_challenge_solves_hidden_scores(make_client):
    # Hidden scores/accounts: CTFd answers with its generic 403.
    body = {
        "message": "You don't have the permission to access the requested resource."
    }
    routes = {"/api/v1/challenges/5/solves": (403, body)}
    client = make_client(_transport(routes))
    try:
        with pytest.raises(AuthError, match="organizers may have hidden scores") as exc:
            run(client.get_challenge_solves(5))
    finally:
        run(client.aclose())

    assert not isinstance(exc.value, ForbiddenError)


def test_challenge_solves_after_ctf_end_is_forbidden(make_client):
    routes = {"/api/v1/challenges/5/solves": (403, {"message": "Test CTF has ended"})}
    client = make_client(_transport(routes))
    try:
        with pytest.raises(ForbiddenError, match="has ended"):
            run(client.get_challenge_solves(5))
    finally:
        run(client.aclose())


def test_challenge_solves_tool(monkeypatch: pytest.MonkeyPatch):
    class StubClient:
        async def get_challenge_solves(self, challenge_id, limit=10):
            return {"challenge_id": challenge_id, "limit": limit}

    async def stub():
        return StubClient()

    monkeypatch.setattr("ctfd_mcp.server._get_client", stub)
    assert run(get_challenge_solves(5, limit=3)) == {"challenge_id": 5, "limit": 3}


# --- get_user_private_submissions ----------------------------------------

ME = (200, {"success": True, "data": {"id": 10, "name": "alice", "team_id": None}})
GENERIC_403 = (
    403,
    {"message": "You don't have the permission to access the requested resource."},
)


def _submission(provided, kind, date, user="alice"):
    # CTFd 3.8 "self" view, newest first.
    return {
        "id": 1,
        "challenge_id": 5,
        "challenge": {"id": 5, "name": "Limited"},
        "user": {"id": 10, "name": user},
        "team": None,
        "date": date,
        "type": kind,
        "provided": provided,
    }


def test_own_submissions_with_provided_flags(make_client):
    calls: list = []
    data = [
        _submission("flag{third}", "incorrect", "2026-11-01T10:02:00+00:00"),
        _submission(
            "flag{second}", "incorrect", "2026-11-01T10:01:00+00:00", user="bob"
        ),
        _submission("flag{first}", "incorrect", "2026-11-01T10:00:00+00:00"),
    ]
    routes = {
        "/api/v1/users/me/submissions": (
            200,
            {"success": True, "data": data, "meta": {"count": 3}},
        )
    }
    client = make_client(_transport(routes, calls))
    try:
        result = run(client.get_user_private_submissions(5, limit=2))
    finally:
        run(client.aclose())

    assert calls == [("GET", "/api/v1/users/me/submissions", {"challenge_id": "5"})]
    assert result == {
        "challenge_id": 5,
        "enabled": True,
        "count": 3,
        "submissions": [
            {
                "provided": "flag{third}",
                "type": "incorrect",
                "date": "2026-11-01T10:02:00+00:00",
                "user": "alice",
            },
            {
                "provided": "flag{second}",
                "type": "incorrect",
                "date": "2026-11-01T10:01:00+00:00",
                "user": "bob",
            },
        ],
    }


def test_own_submissions_disabled_by_organizers(make_client):
    calls: list = []
    routes = {"/api/v1/users/me/submissions": GENERIC_403, "/api/v1/users/me": ME}
    client = make_client(_transport(routes, calls))
    try:
        result = run(client.get_user_private_submissions(5))
    finally:
        run(client.aclose())

    assert result["enabled"] is False
    assert "view_self_submissions" in result["message"]
    assert [c[1] for c in calls] == ["/api/v1/users/me/submissions", "/api/v1/users/me"]


def test_own_submissions_not_logged_in_raises(make_client):
    routes = {
        "/api/v1/users/me/submissions": GENERIC_403,
        "/api/v1/users/me": (401, {"success": False}),
    }
    client = make_client(_transport(routes))
    try:
        with pytest.raises(AuthError):
            run(client.get_user_private_submissions(5))
    finally:
        run(client.aclose())


def test_own_submissions_after_ctf_end_is_forbidden(make_client):
    routes = {"/api/v1/users/me/submissions": (403, {"message": "Test CTF has ended"})}
    client = make_client(_transport(routes))
    try:
        with pytest.raises(ForbiddenError, match="has ended"):
            run(client.get_user_private_submissions(5))
    finally:
        run(client.aclose())


def test_own_submissions_tool(monkeypatch: pytest.MonkeyPatch):
    class StubClient:
        async def get_user_private_submissions(self, challenge_id, limit=20):
            return {"challenge_id": challenge_id, "limit": limit}

    async def stub():
        return StubClient()

    monkeypatch.setattr("ctfd_mcp.server._get_client", stub)
    assert run(get_user_private_submissions(5, limit=1)) == {
        "challenge_id": 5,
        "limit": 1,
    }


# --- get_challenge_solution ------------------------------------------------


def _solution_routes(state, solution_id, content=None):
    routes = {
        "/api/v1/challenges/5/solution": (
            200,
            {"success": True, "data": {"id": solution_id, "state": state}},
        )
    }
    if solution_id is not None:
        data = {"id": solution_id, "challenge_id": 5, "state": state}
        if content is not None:  # CTFd's "unlocked" view
            data.update(content=content, html=f"<p>{content}</p>")
        routes[f"/api/v1/solutions/{solution_id}"] = (
            200,
            {"success": True, "data": data},
        )
    return routes


def test_solution_visible(make_client):
    calls: list = []
    routes = _solution_routes("visible", 3, "Use the padding oracle.")
    client = make_client(_transport(routes, calls))
    try:
        result = run(client.get_challenge_solution(5))
    finally:
        run(client.aclose())

    assert result == {
        "challenge_id": 5,
        "state": "visible",
        "available": True,
        "unlocked": True,
        "content": "Use the padding oracle.",
    }
    assert [c[1] for c in calls] == [
        "/api/v1/challenges/5/solution",
        "/api/v1/solutions/3",
    ]


@pytest.mark.parametrize(
    "state,expected",
    [
        ("solved", "once you solve the challenge"),
        ("hidden", "No solution has been published"),
        (None, "No solution has been published"),
    ],
)
def test_solution_not_available(make_client, state, expected):
    calls: list = []
    client = make_client(_transport(_solution_routes(state, None), calls))
    try:
        result = run(client.get_challenge_solution(5))
    finally:
        run(client.aclose())

    assert result["available"] is False
    assert expected in result["message"]
    assert len(calls) == 1  # no request for the content


def test_solution_published_but_not_unlocked(make_client):
    # Real CTFd 3.8: until the user unlocks it, /solutions/{id} is the locked view.
    calls: list = []
    client = make_client(
        _transport(_solution_routes("visible", 3, content=None), calls)
    )
    try:
        result = run(client.get_challenge_solution(5))
    finally:
        run(client.aclose())

    assert result["available"] is True
    assert result["unlocked"] is False
    assert "Unlock it in the CTFd UI" in result["message"]
    assert "content" not in result
    assert all(method == "GET" for method, _, _ in calls)  # never unlocks


def test_solution_long_writeup_is_truncated(make_client, monkeypatch):
    monkeypatch.setattr("ctfd_mcp.ctfd_client.SOLUTION_MAX_CHARS", 10)
    client = make_client(_transport(_solution_routes("visible", 3, "x" * 25)))
    try:
        result = run(client.get_challenge_solution(5))
    finally:
        run(client.aclose())

    assert result["content"] == "x" * 10
    assert result["truncated"] is True
    assert result["length"] == 25


def test_solution_endpoint_missing(make_client):
    client = make_client(_transport({}))  # older CTFd: 404
    try:
        with pytest.raises(NotFoundError, match="predates solutions"):
            run(client.get_challenge_solution(5))
    finally:
        run(client.aclose())


def test_solution_tool(monkeypatch: pytest.MonkeyPatch):
    class StubClient:
        async def get_challenge_solution(self, challenge_id):
            return {"challenge_id": challenge_id, "available": False}

    async def stub():
        return StubClient()

    monkeypatch.setattr("ctfd_mcp.server._get_client", stub)
    assert run(get_challenge_solution(5))["challenge_id"] == 5
