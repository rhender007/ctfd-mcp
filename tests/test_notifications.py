"""Organizer announcements (GET /api/v1/notifications)."""

import httpx
import pytest
from support import run

from ctfd_mcp.ctfd_client import AuthError
from ctfd_mcp.server import get_notification_list


def _notification(nid: int, title: str, content: str) -> dict:
    return {
        "id": nid,
        "title": title,
        "content": content,
        "html": f"<p>{content}</p>",
        "date": f"2026-11-0{nid}T10:00:00Z",
        "type": "toast",
        "sound": True,
        "user_id": None,
        "team_id": None,
    }


ANNOUNCEMENTS = [
    _notification(1, "Welcome", "The CTF has started"),
    _notification(3, "Fixed web100", "web100 was redeployed"),
    _notification(2, "Flag format", "Flags look like flag{...}"),
]


def _transport(data: list, calls: list):
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/notifications":
            return httpx.Response(200, json={"success": True, "data": data})
        return httpx.Response(404, json={"success": False})

    return httpx.MockTransport(handler)


def test_notifications_newest_first_with_cursor(make_client):
    calls: list = []
    client = make_client(_transport(ANNOUNCEMENTS, calls))
    try:
        result = run(client.get_notification_list(limit=2))
    finally:
        run(client.aclose())

    assert calls == [("/api/v1/notifications", {})]
    assert result["total"] == 3
    assert result["latest_id"] == 3
    assert result["notifications"] == [
        {
            "id": 3,
            "title": "Fixed web100",
            "content": "web100 was redeployed",
            "date": "2026-11-03T10:00:00Z",
        },
        {
            "id": 2,
            "title": "Flag format",
            "content": "Flags look like flag{...}",
            "date": "2026-11-02T10:00:00Z",
        },
    ]


def test_notifications_since_id_is_sent_and_kept_when_nothing_new(make_client):
    calls: list = []
    client = make_client(_transport([], calls))
    try:
        result = run(client.get_notification_list(since_id=3))
    finally:
        run(client.aclose())

    assert calls == [("/api/v1/notifications", {"since_id": "3"})]
    assert result == {"total": 0, "latest_id": 3, "notifications": []}


@pytest.mark.parametrize("limit", [0, None])
def test_notifications_without_limit_returns_all(make_client, limit):
    client = make_client(_transport(ANNOUNCEMENTS, []))
    try:
        result = run(client.get_notification_list(limit=limit))
    finally:
        run(client.aclose())

    assert [n["id"] for n in result["notifications"]] == [3, 2, 1]


def test_notifications_empty_board(make_client):
    client = make_client(_transport([], []))
    try:
        result = run(client.get_notification_list())
    finally:
        run(client.aclose())

    assert result == {"total": 0, "latest_id": None, "notifications": []}


def test_notifications_tool(monkeypatch: pytest.MonkeyPatch):
    seen: dict = {}

    class StubClient:
        async def get_notification_list(self, since_id=None, limit=20):
            seen.update(since_id=since_id, limit=limit)
            return {"total": 0, "latest_id": None, "notifications": []}

    async def stub():
        return StubClient()

    monkeypatch.setattr("ctfd_mcp.server._get_client", stub)
    assert run(get_notification_list(since_id=4, limit=5))["total"] == 0
    assert seen == {"since_id": 4, "limit": 5}


def test_notifications_tool_maps_errors(monkeypatch: pytest.MonkeyPatch):
    class StubClient:
        async def get_notification_list(self, **_):
            raise AuthError("bad")

    async def stub():
        return StubClient()

    monkeypatch.setattr("ctfd_mcp.server._get_client", stub)
    with pytest.raises(RuntimeError, match="Auth failed: bad"):
        run(get_notification_list())
