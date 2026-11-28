"""Challenge listing, details (attempts, hints) and flag submission."""

import httpx
import pytest
from support import run

from ctfd_mcp.config import Config
from ctfd_mcp.ctfd_client import AuthError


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
        results = run(client.get_challenge_list(category="pwn", only_unsolved=True))
        assert len(results) == 1
        assert results[0]["id"] == 2
    finally:
        run(client.aclose())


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
        result = run(client.post_challenge_attempt(1, "flag{guess}"))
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
        result = run(client.post_challenge_attempt(1, "flag{guess}"))
    finally:
        run(client.aclose())

    assert result["status"] == "ratelimited"
    assert "30 seconds" in result["message"]
    assert result["retry_after"] == "30"


def test_submit_flag_ctf_ended_is_forbidden_not_auth_error(make_client):
    response = httpx.Response(403, json={"message": "Example CTF has ended"})
    client = make_client(_attempt_handler(response))
    try:
        result = run(client.post_challenge_attempt(1, "flag{late}"))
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
            run(client.post_challenge_attempt(1, "flag{x}"))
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
        result = run(client.post_challenge_attempt(1, "flag{half}"))
    finally:
        run(client.aclose())

    assert result == {"status": "partial", "message": "Partially correct"}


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


def test_challenge_list_includes_solves_and_locked(make_client):
    # Shapes from CTFd 3.8 GET /api/v1/challenges, including both kinds of
    # locked challenge (anonymize="preview" and fully anonymized).
    data = [
        {
            "id": 1,
            "type": "standard",
            "name": "Warmup",
            "value": 100,
            "solves": 42,
            "solved_by_me": True,
            "category": "web",
            "tags": [],
        },
        {
            "id": 2,
            "type": "standard",
            "name": "Hard",
            "value": 500,
            "solves": 0,
            "solved_by_me": False,
            "category": "pwn",
            "tags": [],
        },
        {
            "id": 3,
            "type": "hidden",
            "name": "Stage 2",
            "value": 300,
            "solves": None,
            "solved_by_me": False,
            "category": "web",
            "tags": [],
        },
        {
            "id": 4,
            "type": "hidden",
            "name": "???",
            "value": 0,
            "solves": None,
            "solved_by_me": False,
            "category": "???",
            "tags": [],
        },
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"success": True, "data": data})

    client = make_client(httpx.MockTransport(handler))
    try:
        result = run(client.get_challenge_list())
    finally:
        run(client.aclose())

    summary = [(c["id"], c["solves"], c["solved"], c["locked"]) for c in result]
    assert summary == [
        (1, 42, True, False),
        (2, 0, False, False),
        (3, None, False, True),
        (4, None, False, True),
    ]
    assert result[3]["name"] == "???"
