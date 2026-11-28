"""Reading hints: get_challenge_hints(challenge_id) and get_hint(hint_id). Nothing is unlocked."""

import httpx
import pytest
from support import run

from ctfd_mcp.ctfd_client import NotFoundError
from ctfd_mcp.server import get_challenge_hints, get_hint


def _hint_transport(status_code: int, body: dict, calls: list | None = None):
    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append((request.method, request.url.path))
        if request.url.path == "/api/v1/hints/7":
            return httpx.Response(status_code, json=body)
        return httpx.Response(404, json={"success": False})

    return httpx.MockTransport(handler)


def test_get_hint_unlocked(make_client):
    body = {
        "success": True,
        "data": {
            "id": 7,
            "title": "Look closer",
            "type": "standard",
            "challenge": 5,
            "challenge_id": 5,
            "content": "Check the response headers",
            "html": "<p>Check the response headers</p>",
            "cost": 0,
        },
    }
    client = make_client(_hint_transport(200, body))
    try:
        hint = run(client.get_hint(7))
    finally:
        run(client.aclose())

    assert hint == {
        "id": 7,
        "title": "Look closer",
        "cost": 0,
        "unlocked": True,
        "content": "Check the response headers",
        "challenge_id": 5,
    }


def test_get_hint_locked_has_no_content(make_client):
    body = {
        "success": True,
        "data": {
            "id": 7,
            "title": "Big hint",
            "type": "standard",
            "challenge": 5,
            "challenge_id": 5,
            "cost": 50,
        },
    }
    client = make_client(_hint_transport(200, body))
    try:
        hint = run(client.get_hint(7))
    finally:
        run(client.aclose())

    assert hint["unlocked"] is False
    assert hint["cost"] == 50
    assert "content" not in hint


def test_get_hint_blocked_by_prerequisites_is_a_result(make_client):
    body = {
        "success": False,
        "errors": {
            "requirements": ["You must unlock other hints before accessing this hint"]
        },
    }
    calls: list = []
    client = make_client(_hint_transport(403, body, calls))
    try:
        hint = run(client.get_hint(7))
    finally:
        run(client.aclose())

    assert hint == {
        "id": 7,
        "unlocked": False,
        "message": "You must unlock other hints before accessing this hint",
    }
    assert calls == [("GET", "/api/v1/hints/7")]  # read-only: nothing was unlocked


def test_get_hint_missing(make_client):
    client = make_client(_hint_transport(404, {"message": "Not found"}))
    try:
        with pytest.raises(NotFoundError):
            run(client.get_hint(7))
    finally:
        run(client.aclose())


def test_unlocked_hints_splits_unlocked_and_locked(make_client):
    calls: list = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        return httpx.Response(
            200,
            json={
                "success": True,
                "data": {
                    "id": 5,
                    "name": "RSA 101",
                    "hints": [
                        {"id": 1, "title": "Free", "cost": 0, "content": "Look at e"},
                        {"id": 2, "title": "Bought", "cost": 25, "content": "e is 3"},
                        {"id": 3, "title": "Big hint", "cost": 50},
                    ],
                },
            },
        )

    client = make_client(httpx.MockTransport(handler))
    try:
        result = run(client.get_challenge_hints(5))
    finally:
        run(client.aclose())

    assert calls == [("GET", "/api/v1/challenges/5")]
    assert result == {
        "challenge_id": 5,
        "unlocked": [
            {"id": 1, "title": "Free", "cost": 0, "content": "Look at e"},
            {"id": 2, "title": "Bought", "cost": 25, "content": "e is 3"},
        ],
        "locked": [{"id": 3, "title": "Big hint", "cost": 50}],
    }


def test_unlocked_hints_none(make_client):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"success": True, "data": {"id": 5}})

    client = make_client(httpx.MockTransport(handler))
    try:
        result = run(client.get_challenge_hints(5))
    finally:
        run(client.aclose())

    assert result == {"challenge_id": 5, "unlocked": [], "locked": []}


def test_hint_tools(monkeypatch: pytest.MonkeyPatch):
    class StubClient:
        async def get_challenge_hints(self, challenge_id):
            return {"challenge_id": challenge_id}

        async def get_hint(self, hint_id):
            raise NotFoundError("missing")

    async def stub():
        return StubClient()

    monkeypatch.setattr("ctfd_mcp.server._get_client", stub)
    assert run(get_challenge_hints(5)) == {"challenge_id": 5}
    with pytest.raises(RuntimeError, match="Not found: missing"):
        run(get_hint(7))
