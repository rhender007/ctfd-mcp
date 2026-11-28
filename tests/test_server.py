"""MCP tool wrappers, error formatting and the challenge resource."""

import pytest
from support import run

from ctfd_mcp.config import ConfigError
from ctfd_mcp.ctfd_client import (
    AuthError,
    CTFdClientError,
    ForbiddenError,
    NotFoundError,
    RateLimitError,
)
from ctfd_mcp.server import (
    _challenge_markdown,
    _format_error,
    check_auth,
    get_challenge,
    get_challenge_list,
    get_scoreboard_list,
    my_progress,
    post_challenge_attempt,
    start_challenge_instances,
    stop_challenge_instances,
)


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


def test_server_tools_format_config_errors(monkeypatch: pytest.MonkeyPatch):
    async def missing_config():
        raise ConfigError("CTFD_URL is not set.")

    monkeypatch.setattr("ctfd_mcp.server._get_client", missing_config)
    with pytest.raises(RuntimeError, match="Configuration error: CTFD_URL is not set"):
        run(get_challenge_list())
    with pytest.raises(RuntimeError, match="Configuration error"):
        run(get_scoreboard_list())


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
    assert str(_format_error(ForbiddenError("ended"))) == "Forbidden: ended"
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
        async def get_challenge_list(self, **_):
            raise AuthError("bad")

        async def get_challenge(self, *_):
            raise NotFoundError("missing")

        async def post_challenge_attempt(self, *_):
            raise CTFdClientError("boom")

        async def start_challenge_instances(self, *_):
            raise RateLimitError("slow", retry_after="5")

        async def stop_challenge_instances(self, *_, **__):
            raise CTFdClientError("stop")

        async def get_scoreboard_list(self, **_):
            raise AuthError("hidden")

        async def get_progress(self):
            raise CTFdClientError("progress")

    async def fake_get_client():
        return StubClient()

    monkeypatch.setattr("ctfd_mcp.server._get_client", fake_get_client)

    with pytest.raises(RuntimeError, match="Auth failed"):
        run(get_challenge_list())
    with pytest.raises(RuntimeError, match="Not found"):
        run(get_challenge(1))
    with pytest.raises(RuntimeError, match="CTFd API error: boom"):
        run(post_challenge_attempt(1, "flag"))
    with pytest.raises(RuntimeError, match="Rate limited"):
        run(start_challenge_instances(1))
    with pytest.raises(RuntimeError, match="CTFd API error: stop"):
        run(stop_challenge_instances(container_id=1))
    with pytest.raises(RuntimeError, match="Auth failed: hidden"):
        run(get_scoreboard_list())
    with pytest.raises(RuntimeError, match="CTFd API error: progress"):
        run(my_progress())
    with pytest.raises(RuntimeError, match="CTFd API error: boom"):
        run(post_challenge_attempt(1, "flag"))


def test_tool_descriptions_say_whether_they_change_anything():
    import asyncio as _asyncio

    from ctfd_mcp.server import mcp

    tools = {t.name: t.description or "" for t in _asyncio.run(mcp.list_tools())}
    changes_things = {
        "post_challenge_attempt",
        "download_challenge",
        "download_all_challenges",
        "fetch_new_challenges",
        "fetch_challenge_hints",
        "start_challenge_instances",
        "extend_challenge_instances",
        "extend_all_active_instances",
        "stop_challenge_instances",
    }
    read_only = set(tools) - changes_things
    assert {n for n in tools if n.startswith("get_")} <= read_only
    for name in read_only:
        assert "Read-only" in tools[name], name
    for name in changes_things:
        assert "Read-only" not in tools[name], name
        assert "never" in tools[name].lower(), name  # says what it will not do
