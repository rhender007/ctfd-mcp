"""Challenge activity: who solved it, your own submissions, and published solutions."""

import httpx
import pytest
from support import run

from ctfd_mcp.ctfd_client import AuthError, ForbiddenError
from ctfd_mcp.server import get_challenge_solves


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
