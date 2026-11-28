"""Scoreboard (including your own position) and my_progress."""

import httpx
import pytest
from support import run

from ctfd_mcp.ctfd_client import AuthError
from ctfd_mcp.server import get_scoreboard_detail, get_scoreboard_list, my_progress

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
        result = run(client.get_scoreboard_list(limit=2))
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
        result = run(client.get_scoreboard_list(limit=limit))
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
        result = run(client.get_scoreboard_list(limit=10))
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
        result = run(client.get_scoreboard_list(limit=3, neighbors=2))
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
        result = run(client.get_scoreboard_list(limit=3, neighbors=2))
    finally:
        run(client.aclose())

    assert [e["pos"] for e in result["around_me"]] == [4, 5, 6]


def test_scoreboard_around_me_clipped_at_last_place(make_client):
    me = {"id": 112, "name": "player12"}
    client = make_client(_scoreboard_handler(_ranked(12), me))
    try:
        result = run(client.get_scoreboard_list(limit=3, neighbors=2))
    finally:
        run(client.aclose())

    assert [e["pos"] for e in result["around_me"]] == [10, 11, 12]


def test_scoreboard_neighbors_zero_shows_only_me(make_client):
    me = {"id": 107, "name": "player7"}
    client = make_client(_scoreboard_handler(_ranked(12), me))
    try:
        result = run(client.get_scoreboard_list(limit=3, neighbors=0))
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
        result = run(client.get_scoreboard_list())
    finally:
        run(client.aclose())

    assert "me" not in result["standings"][0]
    assert result["standings"][1]["me"] is True
    assert result["standings"][1]["members"] == ["alice", "bob"]
    assert result["me"]["name"] == "pwners"


def test_scoreboard_still_returned_when_me_lookup_fails(make_client):
    client = make_client(_scoreboard_handler(SCOREBOARD_USERS, me=None))
    try:
        result = run(client.get_scoreboard_list())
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
            run(client.get_scoreboard_list())
    finally:
        run(client.aclose())


def test_scoreboard_empty(make_client):
    me = {"id": 10, "name": "alice"}
    client = make_client(_scoreboard_handler([], me))
    try:
        result = run(client.get_scoreboard_list())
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
        async def get_scoreboard_list(self, limit=10, neighbors=2):
            seen["limit"] = limit
            seen["neighbors"] = neighbors
            return {"total": 0, "standings": []}

        async def get_progress(self):
            return {"solve_count": 0}

    async def fake_get_client():
        return StubClient()

    monkeypatch.setattr("ctfd_mcp.server._get_client", fake_get_client)

    assert run(get_scoreboard_list(limit=5, neighbors=1)) == {
        "total": 0,
        "standings": [],
    }
    assert seen == {"limit": 5, "neighbors": 1}
    assert run(my_progress()) == {"solve_count": 0}


# --- get_scoreboard_detail (GET /api/v1/scoreboard/top/{count}) ---


def _solve_entry(challenge_id, value, date):
    return {
        "challenge_id": challenge_id,
        "account_id": 0,
        "team_id": None,
        "user_id": None,
        "value": value,
        "date": date,
    }


# CTFd 3.8 shape: keyed by position, solves and awards (challenge_id None) by date.
TOP = {
    "2": {
        "id": 11,
        "account_url": "/users/11",
        "name": "bob",
        "score": 300,
        "bracket_id": 1,
        "bracket_name": "Students",
        "solves": [_solve_entry(1, 100, "2026-11-01T09:00:00+00:00")],
    },
    "1": {
        "id": 10,
        "account_url": "/users/10",
        "name": "alice",
        "score": 650,
        "bracket_id": None,
        "bracket_name": None,
        "solves": [
            _solve_entry(1, 100, "2026-11-01T08:00:00+00:00"),
            _solve_entry(None, 50, "2026-11-01T08:30:00+00:00"),  # an award
            _solve_entry(2, 200, "2026-11-01T10:00:00+00:00"),
            _solve_entry(3, 300, "2026-11-01T12:00:00+00:00"),
        ],
    },
}
CHALLENGES = [
    {"id": 1, "name": "Warmup", "type": "standard", "category": "web"},
    {"id": 2, "name": "Crypto 200", "type": "standard", "category": "crypto"},
    {"id": 3, "name": "Pwn 300", "type": "standard", "category": "pwn"},
]


def _detail_transport(calls, me=None, challenges_status=200):
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.url.path, dict(request.url.params)))
        if request.url.path.startswith("/api/v1/scoreboard/top/"):
            return httpx.Response(200, json={"success": True, "data": TOP})
        if request.url.path == "/api/v1/challenges":
            return httpx.Response(
                challenges_status, json={"success": True, "data": CHALLENGES}
            )
        if request.url.path == "/api/v1/users/me" and me is not None:
            return httpx.Response(200, json={"success": True, "data": me})
        return httpx.Response(401, json={"success": False})

    return httpx.MockTransport(handler)


def test_scoreboard_detail_timelines(make_client):
    calls: list = []
    client = make_client(_detail_transport(calls, me={"id": 10, "team_id": None}))
    try:
        result = run(client.get_scoreboard_detail(count=2, recent=2))
    finally:
        run(client.aclose())

    assert ("/api/v1/scoreboard/top/2", {}) in calls
    assert result["count"] == 2
    alice, bob = result["standings"]
    assert (alice["pos"], alice["name"], alice["score"]) == (1, "alice", 650)
    assert alice["me"] is True
    assert alice["solve_count"] == 3  # the award is not a solve
    assert alice["last_solve"] == "2026-11-01T12:00:00+00:00"
    assert alice["recent_solves"] == [
        {
            "challenge_id": 3,
            "challenge": "Pwn 300",
            "value": 300,
            "date": "2026-11-01T12:00:00+00:00",
        },
        {
            "challenge_id": 2,
            "challenge": "Crypto 200",
            "value": 200,
            "date": "2026-11-01T10:00:00+00:00",
        },
    ]
    assert "bracket" not in alice
    assert bob["bracket"] == "Students"
    assert "me" not in bob


@pytest.mark.parametrize("asked,sent", [(0, 1), (10, 10), (99, 50)])
def test_scoreboard_detail_count_is_clamped(make_client, asked, sent):
    calls: list = []
    client = make_client(_detail_transport(calls))
    try:
        run(client.get_scoreboard_detail(count=asked))
    finally:
        run(client.aclose())

    assert calls[0][0] == f"/api/v1/scoreboard/top/{sent}"


def test_scoreboard_detail_bracket_filter(make_client):
    calls: list = []
    client = make_client(_detail_transport(calls))
    try:
        run(client.get_scoreboard_detail(count=5, bracket_id=1))
    finally:
        run(client.aclose())

    assert calls[0] == ("/api/v1/scoreboard/top/5", {"bracket_id": "1"})


def test_scoreboard_detail_lookups_are_best_effort(make_client):
    # Challenge list and /users/me both fail: names are None, no row is "me".
    calls: list = []
    client = make_client(_detail_transport(calls, me=None, challenges_status=500))
    try:
        result = run(client.get_scoreboard_detail(recent=1))
    finally:
        run(client.aclose())

    alice = result["standings"][0]
    assert alice["recent_solves"] == [
        {
            "challenge_id": 3,
            "challenge": None,
            "value": 300,
            "date": "2026-11-01T12:00:00+00:00",
        }
    ]
    assert not any(row.get("me") for row in result["standings"])


def test_scoreboard_detail_recent_zero(make_client):
    client = make_client(_detail_transport([]))
    try:
        result = run(client.get_scoreboard_detail(recent=0))
    finally:
        run(client.aclose())

    assert result["standings"][0]["recent_solves"] == []
    assert result["standings"][0]["solve_count"] == 3


def test_scoreboard_detail_team_mode_marks_team(make_client):
    # User id 11 must not match bob's row (account 11); the team id (10) does.
    client = make_client(_detail_transport([], me={"id": 11, "team_id": 10}))
    try:
        result = run(client.get_scoreboard_detail())
    finally:
        run(client.aclose())

    assert [row.get("me", False) for row in result["standings"]] == [True, False]


def test_scoreboard_detail_hidden(make_client):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"success": False})

    client = make_client(httpx.MockTransport(handler))
    try:
        with pytest.raises(AuthError, match="may have hidden scores"):
            run(client.get_scoreboard_detail())
    finally:
        run(client.aclose())


def test_scoreboard_detail_tool(monkeypatch: pytest.MonkeyPatch):
    seen: dict = {}

    class StubClient:
        async def get_scoreboard_detail(self, **kwargs):
            seen.update(kwargs)
            return {"count": 0, "standings": []}

    async def stub():
        return StubClient()

    monkeypatch.setattr("ctfd_mcp.server._get_client", stub)
    assert run(get_scoreboard_detail(count=5, recent=1, bracket_id=2))["count"] == 0
    assert seen == {"count": 5, "recent": 1, "bracket_id": 2}
