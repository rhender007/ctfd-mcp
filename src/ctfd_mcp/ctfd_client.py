from __future__ import annotations

import asyncio
import datetime
import re
from typing import Any

import httpx

from .config import DEFAULT_USER_AGENT, Config
from .containers import ContainerMixin
from .downloads import DownloadMixin
from .errors import (
    AuthError,
    CTFdClientError,
    ForbiddenError,
    NetworkError,
    NotFoundError,
    RateLimitError,
)
from .responses import (
    _body_message,
    _html_to_text,
    _is_login_url,
    _raise_for_status,
    _redirected_to_login,
    _soft_status_payload,
)

__all__ = [
    "AuthError",
    "CTFdClient",
    "CTFdClientError",
    "ForbiddenError",
    "NetworkError",
    "NotFoundError",
    "RateLimitError",
]


# Gateway errors CTFd instances throw under load (typically at event start).
_RETRYABLE_STATUSES = frozenset({502, 503, 504})

# Published write-ups longer than this are cut (and marked truncated).
SOLUTION_MAX_CHARS = 20_000

# check_auth warns when the API token expires within this many days.
TOKEN_WARNING_DAYS = 3


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


def _parse_datetime(value: Any) -> datetime.datetime | None:
    """Parse CTFd's ISO dates; naive values are UTC. None if missing or invalid."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.UTC)
    return parsed


class CTFdClient(ContainerMixin, DownloadMixin):
    """Thin async wrapper over the CTFd REST API for user-level actions."""

    def __init__(self, config: Config, timeout: float | httpx.Timeout | None = None):
        self.config = config
        if timeout is None:
            # generous defaults to avoid TLS stalls while still failing eventually
            timeout = httpx.Timeout(
                config.total_timeout if config.total_timeout is not None else 20.0,
                connect=config.connect_timeout
                if config.connect_timeout is not None
                else 10.0,
                read=config.read_timeout if config.read_timeout is not None else 15.0,
            )
        # Force h1 and send explicit Accept/UA to reduce chances of HTML/redirect responses.
        user_agent = (config.user_agent or "").strip() or DEFAULT_USER_AGENT
        headers = {
            "Accept": "application/json",
            "User-Agent": user_agent,
            "X-Requested-With": "XMLHttpRequest",
            **config.auth_header,
        }
        cookies = {}
        if config.session_cookie:
            cookies["session"] = config.session_cookie
        self._client = httpx.AsyncClient(
            base_url=config.base_url,
            headers=headers,
            timeout=timeout,
            http2=False,  # some CTFd deployments can stall on HTTP/2; force h1
            follow_redirects=True,
            cookies=cookies or None,
        )
        self._csrf_token = config.csrf_token
        self._username = config.username
        self._password = config.password
        self._has_logged_in = False
        # MCP clients run tool calls in parallel; serialize username/password logins
        # and count them so concurrent auth failures trigger one re-login, not many.
        self._login_lock = asyncio.Lock()
        self._login_generation = 0
        # Seconds to wait before each GET retry (see _send).
        self._get_retry_delays: tuple[float, ...] = (0.5, 1.5)

    def _serial_lock(self) -> asyncio.Lock:
        """
        Serializes downloads and instance start/extend/stop, so parallel tool
        calls queue instead of racing each other or the plugins' rate limits.
        """
        lock = self.__dict__.get("_serial_lock_obj")
        if lock is None:
            lock = self.__dict__["_serial_lock_obj"] = asyncio.Lock()
        return lock

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _refresh_csrf_token(self) -> None:
        """Fetch a fresh CSRF token after login; many CTFd installs require it for attempts."""
        try:
            resp = await self._client.get("/api/v1/csrf_token")
            resp.raise_for_status()
            data = resp.json()
            token = data.get("data", {}).get("csrf_token") or data.get("csrf_token")
            if token:
                self._csrf_token = token
        except Exception:
            pass
        # parse nonce from challenges page (some deployers use this specific nonce)
        try:
            resp = await self._client.get("/challenges")
            resp.raise_for_status()
            token = self._extract_nonce(resp.text)
            if token:
                self._csrf_token = token
        except Exception:
            return

    def _extract_nonce(self, html: str) -> str:
        for pat in [r'name="nonce" value="([^"]+)"', r"'csrfNonce': \"([^\"]+)\""]:
            m = re.search(pat, html)
            if m:
                return m.group(1)
        return ""

    async def _login(self, seen_generation: int | None = None) -> None:
        """
        Log in with username/password, one task at a time.

        `seen_generation` is the login generation a caller saw before its request
        failed with an auth error. If another task has logged in since, the new
        session is already in place and this call does nothing.
        """
        async with self._login_lock:
            if (
                seen_generation is not None
                and seen_generation != self._login_generation
            ):
                return
            await self._login_unlocked()

    async def _login_unlocked(self) -> None:
        """Perform the login. Callers must hold `_login_lock`."""
        if not (self._username and self._password):
            return
        try:
            # Fetch login page to grab nonce like a browser.
            page = await self._client.get("/login")
            nonce = self._extract_nonce(page.text)
            headers = {"Referer": f"{self.config.base_url}/login"}
            if nonce:
                headers["CSRF-Token"] = nonce
            resp = await self._client.post(
                "/login",
                data={
                    "name": self._username,
                    "password": self._password,
                    "nonce": nonce,
                },
                headers=headers,
                follow_redirects=True,
            )
            if resp.status_code == 403:
                # Verified against CTFd 3.8: a 403 here means the login form's CSRF
                # nonce was rejected, and the session is not logged in.
                raise AuthError(
                    "Login failed: CTFd refused the login form (HTTP 403), usually "
                    "because its CSRF nonce was rejected. Check the CTFd URL, then retry."
                )
            if resp.status_code not in (200, 302, 303):
                raise AuthError(
                    f"Login failed with provided credentials (code {resp.status_code})."
                )
            if _is_login_url(resp.url):
                # A successful login redirects away from /login. CTFd answers a bad
                # password by re-rendering the login form with HTTP 200.
                raise AuthError(
                    "Login failed: CTFd rejected the username or password "
                    "(run `ctfd-mcp login --username` again)."
                )
            if nonce:
                self._csrf_token = nonce
            await self._refresh_csrf_token()
            self._has_logged_in = True
            self._login_generation += 1
        except AuthError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise AuthError(f"Login failed: {exc}")

    async def _ensure_login(self) -> None:
        """
        Ensure username/password login is performed when no token/session is present.
        A no-op when token or session cookie is configured.
        """
        if (
            not self.config.token
            and not self.config.session_cookie
            and self._username
            and self._password
            and not self._has_logged_in
        ):
            async with self._login_lock:
                if not self._has_logged_in:  # another task may have logged in meanwhile
                    await self._login_unlocked()

    async def _ensure_csrf_token(self) -> None:
        """Refresh CSRF token if missing."""
        if not self._csrf_token:
            await self._refresh_csrf_token()

    def _csrf_required(self) -> bool:
        """
        CSRF is typically enforced for cookie-authenticated requests (session or browser login).
        API-token authenticated requests generally do not require CSRF.
        """
        return bool(self.config.session_cookie or self._has_logged_in)

    async def get_challenge_list(
        self,
        category: str | None = None,
        only_unsolved: bool = False,
        include_local: bool = False,
    ) -> list[dict[str, Any]]:
        """
        List challenges the user can see, optionally filtered by category and solve state.

        `solves` is how many accounts solved each challenge (a good guide to the
        easy points). CTFd lists challenges whose prerequisites you have not
        solved as type "hidden"; they come back as `locked: true` (with
        `solves: null`, and name/category "???" when the organizers anonymize them).
        """
        payload = await self._request("GET", "/api/v1/challenges")
        challenges = payload.get("data") or []

        normalized = []
        for item in challenges:
            if category and (item.get("category") or "").lower() != category.lower():
                continue

            solved = item.get("solved")
            if solved is None:
                solved = item.get("solved_by_me")
            if only_unsolved and solved:
                continue

            normalized.append(
                {
                    "id": item.get("id"),
                    "name": item.get("name"),
                    "category": item.get("category"),
                    "value": item.get("value"),
                    "solves": item.get("solves"),
                    "solved": solved if solved is not None else item.get("solved"),
                    "locked": item.get("type") == "hidden",
                    "type": item.get("type"),
                    "tags": item.get("tags") or [],
                }
            )
        if include_local:
            # Whether each one is in the local workspace (see download_challenge).
            _, event_dir, state = await self.local_download_status()
            for entry in normalized:
                local = state["challenges"].get(str(entry["id"]))
                entry["downloaded"] = bool(local)
                entry["folder"] = str(event_dir / local["folder"]) if local else None
        return normalized

    async def get_challenge(self, challenge_id: int) -> dict[str, Any]:
        """Get challenge details including description and attachment URLs."""
        payload = await self._request("GET", f"/api/v1/challenges/{challenge_id}")
        data = payload.get("data") or {}

        description = data.get("description")

        return {
            "id": data.get("id"),
            "name": data.get("name"),
            "category": data.get("category"),
            "value": data.get("value"),
            "solved": data.get("solved")
            if data.get("solved") is not None
            else data.get("solved_by_me"),
            "solved_by_me": data.get("solved_by_me"),
            "description": description,
            "description_text": _html_to_text(description) if description else None,
            "connection_info": data.get("connection_info"),
            "state": data.get("state"),
            "type": data.get("type"),
            "tags": data.get("tags") or [],
            "files": [self._full_url(f) for f in data.get("files") or []],
            "requirements": data.get("requirements"),
            "attribution": data.get("attribution"),
            "solves": data.get("solves"),
            **_attempt_counts(data.get("attempts"), data.get("max_attempts")),
            "hints": [_normalize_hint(h) for h in data.get("hints") or []],
        }

    async def post_challenge_attempt(
        self, challenge_id: int, flag: str
    ) -> dict[str, Any]:
        """
        Attempt a flag submission for a challenge.

        CTFd answers some outcomes with HTTP 403/429 but a normal JSON body
        (paused, "0 tries remaining", submitting too fast, CTF over). Those come
        back as a status/message instead of an error, so callers can tell
        "stop guessing" apart from broken credentials.
        """
        payload = await self._request(
            "POST",
            "/api/v1/challenges/attempt",
            json={"challenge_id": challenge_id, "submission": flag},
            _soft_statuses=True,
        )
        data = payload.get("data") or {}
        result = {
            "status": data.get("status"),
            "message": data.get("message"),
        }
        if payload.get("_retry_after"):
            result["retry_after"] = payload["_retry_after"]
        return result

    async def get_scoreboard_list(
        self, limit: int | None = 10, neighbors: int = 2
    ) -> dict[str, Any]:
        """
        Get scoreboard standings, truncated to the top `limit` (None or 0 = all).

        Your own row is marked `"me": true` and also returned as `me`. If you are
        outside the top `limit`, `around_me` lists you plus `neighbors` rows
        above and below.
        """
        try:
            payload = await self._request("GET", "/api/v1/scoreboard")
        except AuthError as exc:
            # CTFd answers 403 when organizers hide scores, which would otherwise
            # read as a credentials problem.
            raise AuthError(
                "Scoreboard is not accessible. The organizers may have hidden "
                f"scores, or the credentials were rejected ({exc})"
            ) from exc

        standings = payload.get("data") or []
        shown_count = (
            min(limit, len(standings))
            if limit is not None and limit > 0
            else len(standings)
        )

        # Find the caller's row by account id (the team's in team mode). Ids are
        # stable; names can be edited and a user and a team can share one.
        my_index = None
        me_problem = None
        try:
            me = await self._get_me()
        except CTFdClientError as exc:
            me_problem = f"Could not look up your account: {exc}"
        else:
            my_index = _find_account_index(
                standings, user_id=me.get("id"), team_id=me.get("team_id")
            )
            if not me.get("id"):
                me_problem = (
                    "Could not identify your account: CTFd returned no user id."
                )
            elif my_index is None:
                me_problem = (
                    "Your account is not on the scoreboard (no points yet, or "
                    "hidden from the scoreboard)."
                )

        result: dict[str, Any] = {
            "total": len(standings),
            "standings": [
                _scoreboard_entry(item, is_me=index == my_index)
                for index, item in enumerate(standings[:shown_count])
            ],
            "me": _scoreboard_entry(standings[my_index], is_me=True)
            if my_index is not None
            else None,
        }
        if me_problem:
            result["me_note"] = me_problem
        if my_index is not None and my_index >= shown_count:
            # Outside the top `limit`: add the rows around you, without repeating
            # rows already listed in `standings`.
            window = max(neighbors, 0)
            start = max(my_index - window, shown_count)
            result["around_me"] = [
                _scoreboard_entry(standings[index], is_me=index == my_index)
                for index in range(start, min(my_index + window + 1, len(standings)))
            ]
        return result

    async def get_challenge_solves(
        self, challenge_id: int, limit: int | None = 10
    ) -> dict[str, Any]:
        """
        Who solved a challenge and when (GET /api/v1/challenges/{id}/solves).

        Returns the solve count, the first blood, and the most recent solves
        (newest first, up to `limit`; None or 0 for all). CTFd hides this when
        organizers hide scores or accounts, and honors the scoreboard freeze.
        """
        try:
            payload = await self._request(
                "GET", f"/api/v1/challenges/{challenge_id}/solves"
            )
        except ForbiddenError:
            raise
        except AuthError as exc:
            raise AuthError(
                "Solves are not visible. The organizers may have hidden scores or "
                f"accounts, or the credentials were rejected ({exc})"
            ) from exc
        solves = [
            {
                "account_id": s.get("account_id"),
                "name": s.get("name"),
                "date": s.get("date"),
            }
            for s in payload.get("data") or []
            if isinstance(s, dict)
        ]
        solves.sort(key=lambda s: s.get("date") or "")
        newest_first = list(reversed(solves))
        shown = (
            newest_first[:limit] if limit is not None and limit > 0 else newest_first
        )
        return {
            "challenge_id": challenge_id,
            "solve_count": len(solves),
            "first_blood": solves[0] if solves else None,
            "recent_solves": shown,
        }

    async def get_user_private_submissions(
        self, challenge_id: int, limit: int | None = 20
    ) -> dict[str, Any]:
        """
        Your submissions for a challenge, newest first, including the flags you
        typed (GET /api/v1/users/me/submissions?challenge_id=...). In team mode
        this is the whole team's, with who submitted each.

        Organizers must enable CTFd's `view_self_submissions` setting; when it is
        off this returns `enabled: false` instead of raising. CTFd caches the list
        for up to 60 seconds.
        """
        try:
            payload = await self._request(
                "GET",
                "/api/v1/users/me/submissions",
                params={"challenge_id": challenge_id},
            )
        except ForbiddenError:
            raise
        except AuthError:
            # CTFd answers both "setting is off" and "not logged in" with a bare
            # 403. If /users/me works, the credentials are fine and the setting is off.
            if not await self._credentials_work():
                raise
            return {
                "challenge_id": challenge_id,
                "enabled": False,
                "message": "The organizers have not enabled viewing your own "
                "submissions (CTFd setting view_self_submissions).",
            }

        submissions = []
        for item in payload.get("data") or []:
            if not isinstance(item, dict):
                continue
            entry = {
                "provided": item.get("provided"),
                "type": item.get("type"),
                "date": item.get("date"),
            }
            user = item.get("user")
            if isinstance(user, dict) and user.get("name"):
                entry["user"] = user["name"]
            submissions.append(entry)
        shown = submissions[:limit] if limit is not None and limit > 0 else submissions
        return {
            "challenge_id": challenge_id,
            "enabled": True,
            "count": len(submissions),
            "submissions": shown,
        }

    async def get_challenge_solution(self, challenge_id: int) -> dict[str, Any]:
        """
        The organizers' published solution (write-up) for a challenge (CTFd 3.8+).

        GET /api/v1/challenges/{id}/solution says whether one is visible to you
        (state "visible", or "solved" once you solve it); the content comes from
        GET /api/v1/solutions/{solution_id}. CTFd only sends the content once you
        have unlocked the solution in its UI. That is free and does not affect
        scoring, but CTFd records it, so like hints it is left to the user. Long
        write-ups are cut at SOLUTION_MAX_CHARS characters.
        """
        try:
            payload = await self._request(
                "GET", f"/api/v1/challenges/{challenge_id}/solution"
            )
        except NotFoundError as exc:
            raise NotFoundError(
                "No solution endpoint for this challenge: it is hidden or does not "
                "exist, or this CTFd predates solutions (added in CTFd 3.8)."
            ) from exc
        data = payload.get("data") or {}
        state = data.get("state")
        result: dict[str, Any] = {"challenge_id": challenge_id, "state": state}
        solution_id = data.get("id")
        if solution_id is None:
            message = (
                "The organizers publish this solution once you solve the challenge."
                if state == "solved"
                else "No solution has been published for this challenge."
            )
            return {**result, "available": False, "message": message}

        solution = (await self._request("GET", f"/api/v1/solutions/{solution_id}")).get(
            "data"
        ) or {}
        content = solution.get("content")
        if content is None:  # CTFd's "locked" view
            return {
                **result,
                "available": True,
                "unlocked": False,
                "message": "The solution is published but not unlocked. Unlock it in "
                "the CTFd UI (free, and it does not affect scoring, but CTFd records "
                "that you viewed it), then ask again.",
            }
        result.update(
            available=True, unlocked=True, content=content[:SOLUTION_MAX_CHARS]
        )
        if len(content) > SOLUTION_MAX_CHARS:
            result.update(truncated=True, length=len(content))
        return result

    async def _credentials_work(self) -> bool:
        try:
            await self._get_me()
        except CTFdClientError:
            return False
        return True

    async def get_hint(self, hint_id: int) -> dict[str, Any]:
        """
        Get one hint (GET /api/v1/hints/{hint_id}); `content` only if unlocked.

        CTFd refuses hints whose prerequisite hints are still locked with a 403
        and an explanation; that comes back as `unlocked: false` plus `message`.
        Unlocking is left to the CTFd UI, since it can cost points.
        """
        payload = await self._request(
            "GET", f"/api/v1/hints/{hint_id}", _soft_statuses=True
        )
        data = payload.get("data") or {}
        if "id" not in data and data.get("status"):
            return {"id": hint_id, "unlocked": False, "message": data.get("message")}
        return {**_normalize_hint(data), "challenge_id": data.get("challenge_id")}

    async def get_challenge_hints(self, challenge_id: int) -> dict[str, Any]:
        """
        Unlocked hints of a challenge with their content, plus the locked ones
        (id, title, cost) so you can decide what to unlock in the CTFd UI.

        Reads the challenge itself: CTFd includes hint content there once a hint
        is unlocked, while /challenges/{id}/hints is admin-only.
        """
        details = await self.get_challenge(challenge_id)
        hints = details.get("hints") or []
        return {
            "challenge_id": challenge_id,
            "unlocked": [
                {key: h.get(key) for key in ("id", "title", "cost", "content")}
                for h in hints
                if h.get("unlocked")
            ],
            "locked": [
                {key: h.get(key) for key in ("id", "title", "cost")}
                for h in hints
                if not h.get("unlocked")
            ],
        }

    async def get_notification_list(
        self, since_id: int | None = None, limit: int | None = 20
    ) -> dict[str, Any]:
        """
        Get organizer announcements, newest first.

        CTFd returns them unsorted and unpaginated; `since_id` keeps only newer
        ones. `latest_id` is the cursor to pass as `since_id` next time (it stays
        at `since_id` when nothing is new).
        """
        params = {"since_id": since_id} if since_id is not None else None
        payload = await self._request("GET", "/api/v1/notifications", params=params)
        items = [n for n in payload.get("data") or [] if isinstance(n, dict)]
        items.sort(key=lambda n: n.get("id") or 0, reverse=True)
        ids = [n["id"] for n in items if isinstance(n.get("id"), int)]
        shown = items[:limit] if limit is not None and limit > 0 else items
        return {
            "total": len(items),
            "latest_id": max(ids) if ids else since_id,
            "notifications": [
                {
                    "id": n.get("id"),
                    "title": n.get("title"),
                    "content": n.get("content"),
                    "date": n.get("date"),
                }
                for n in shown
            ],
        }

    async def get_scoreboard_detail(
        self, count: int = 10, recent: int = 3, bracket_id: int | None = None
    ) -> dict[str, Any]:
        """
        The top `count` accounts (1-50) with their solve timelines
        (GET /api/v1/scoreboard/top/{count}).

        For each: solve_count, last_solve and the `recent` latest solves with
        challenge names, so you can see what the leaders are solving right now.
        Awards are left out of the solves. Your own row is marked `me: true`.
        """
        count = max(1, min(int(count), 50))
        params = {"bracket_id": bracket_id} if bracket_id is not None else None
        try:
            payload = await self._request(
                "GET", f"/api/v1/scoreboard/top/{count}", params=params
            )
        except ForbiddenError:
            raise
        except AuthError as exc:
            raise AuthError(
                "Scoreboard is not accessible. The organizers may have hidden "
                f"scores, or the credentials were rejected ({exc})"
            ) from exc

        # CTFd keys the response by position: {"1": {...}, "2": {...}}.
        data = payload.get("data") or {}
        ranked = sorted(
            (int(pos), entry)
            for pos, entry in data.items()
            if str(pos).isdigit() and isinstance(entry, dict)
        )
        names = await self._challenge_names()
        my_account_id = await self._my_account_id()

        standings = []
        for pos, entry in ranked:
            solves = sorted(
                (
                    s
                    for s in entry.get("solves") or []
                    if isinstance(s, dict) and s.get("challenge_id") is not None
                ),
                key=lambda s: s.get("date") or "",
            )
            row: dict[str, Any] = {
                "pos": pos,
                "name": entry.get("name"),
                "score": entry.get("score"),
                "account_id": entry.get("id"),
                "solve_count": len(solves),
                "last_solve": solves[-1].get("date") if solves else None,
                "recent_solves": [
                    {
                        "challenge_id": s.get("challenge_id"),
                        "challenge": names.get(s.get("challenge_id")),
                        "value": s.get("value"),
                        "date": s.get("date"),
                    }
                    for s in reversed(solves[-recent:] if recent > 0 else [])
                ],
            }
            if entry.get("bracket_name"):
                row["bracket"] = entry.get("bracket_name")
            if my_account_id is not None and entry.get("id") == my_account_id:
                row["me"] = True
            standings.append(row)
        return {"count": len(standings), "standings": standings}

    async def _challenge_names(self) -> dict[Any, str]:
        """Challenge id -> name, best effort (empty if the list is unavailable)."""
        try:
            challenges = await self.get_challenge_list()
        except CTFdClientError:
            return {}
        return {
            c["id"]: c["name"] for c in challenges if c.get("id") and not c["locked"]
        }

    async def _my_account_id(self) -> Any:
        """The scoreboard account id: your team's in team mode. None if unknown."""
        try:
            me = await self._get_me()
        except CTFdClientError:
            return None
        return me.get("team_id") or me.get("id")

    async def _get_me(self) -> dict[str, Any]:
        payload = await self._request("GET", "/api/v1/users/me")
        data = payload.get("data")
        return data if isinstance(data, dict) else {}

    async def get_progress(self) -> dict[str, Any]:
        """
        Get the current account's score, place and solves.

        In team mode (the user has a team_id), score, place and solves come from
        the team, since that is what the scoreboard ranks.
        """
        me = await self._get_me()
        user = {
            "id": me.get("id"),
            "name": me.get("name"),
            "score": me.get("score"),
            "place": me.get("place"),
        }

        team = None
        if me.get("team_id"):
            team_payload = await self._request("GET", "/api/v1/teams/me")
            team_data = team_payload.get("data") or {}
            team = {
                "id": team_data.get("id"),
                "name": team_data.get("name"),
                "score": team_data.get("score"),
                "place": team_data.get("place"),
            }
            solves_path = "/api/v1/teams/me/solves"
            scope = "team"
        else:
            solves_path = "/api/v1/users/me/solves"
            scope = "user"

        solves_payload = await self._request("GET", solves_path)
        solves = []
        by_category: dict[str, int] = {}
        for item in solves_payload.get("data") or []:
            challenge = item.get("challenge") or {}
            category = challenge.get("category")
            solves.append(
                {
                    "challenge_id": item.get("challenge_id") or challenge.get("id"),
                    "name": challenge.get("name"),
                    "category": category,
                    "value": challenge.get("value"),
                    "date": item.get("date"),
                }
            )
            if category:
                by_category[category] = by_category.get(category, 0) + 1

        return {
            "user": user,
            "team": team,
            "solves_scope": scope,
            "solve_count": len(solves),
            "solves_by_category": by_category,
            "solves": solves,
        }

    @property
    def auth_method(self) -> str:
        """Which credential is in use, following the config precedence."""
        if self.config.username and self.config.password:
            return "password"
        if self.config.token:
            return "token"
        if self.config.session_cookie:
            return "session"
        return "none"

    async def check_auth(self) -> dict[str, Any]:
        """
        Verify the configured credentials still work by calling /api/v1/users/me.

        Returns a status instead of raising, so callers can tell bad credentials
        ("auth_failed") from an unreachable host ("unreachable") or a CTFd URL
        that does not answer like CTFd ("error"). Never includes the secret.
        """
        result: dict[str, Any] = {
            "ctfd_url": self.config.base_url,
            "auth_method": self.auth_method,
        }
        try:
            # Do not follow redirects: CTFd sends expired sessions and rejected
            # logins to /login, which would otherwise come back as an HTML page.
            payload = await self._request(
                "GET", "/api/v1/users/me", follow_redirects=False
            )
        except AuthError as exc:
            return {**result, "status": "auth_failed", "message": str(exc)}
        except NetworkError as exc:
            return {**result, "status": "unreachable", "message": str(exc)}
        except CTFdClientError as exc:
            return {
                **result,
                "status": "error",
                "message": f"{exc} Check that the saved CTFd URL points at the CTFd instance (`ctfd-mcp login`).",
            }

        me = payload.get("data") or {}
        if not me.get("id"):
            return {
                **result,
                "status": "error",
                "message": "CTFd answered without a user record. Check the saved CTFd URL.",
            }
        ok = {
            **result,
            "status": "ok",
            "user": {"id": me.get("id"), "name": me.get("name")},
            "team_id": me.get("team_id"),
        }
        if self.auth_method == "token":
            ok.update(await self._token_expiry())
        return ok

    async def _token_expiry(self) -> dict[str, Any]:
        """
        Expiry of the account's API tokens (GET /api/v1/tokens), with a warning
        when the token in use expires within TOKEN_WARNING_DAYS.

        CTFd lists tokens without saying which one this server uses. The
        configured token just worked, so it is one of the unexpired ones: with a
        single unexpired token the warning is exact, otherwise it names the
        soonest expiry.
        """
        try:
            payload = await self._request("GET", "/api/v1/tokens")
        except CTFdClientError as exc:
            return {"tokens_note": f"Could not list your tokens: {exc}"}

        now = _utcnow()
        tokens = []
        for item in payload.get("data") or []:
            if not isinstance(item, dict):
                continue
            expires = _parse_datetime(item.get("expiration"))
            days = (
                round((expires - now).total_seconds() / 86400, 1) if expires else None
            )
            tokens.append(
                {
                    "id": item.get("id"),
                    "expiration": item.get("expiration"),
                    "expires_in_days": days,
                }
            )
        info: dict[str, Any] = {"tokens": tokens}

        unexpired = [
            t
            for t in tokens
            if t["expires_in_days"] is None or t["expires_in_days"] > 0
        ]
        dated = [t for t in unexpired if t["expires_in_days"] is not None]
        if len(unexpired) == 1 and dated:
            info["token_expires_in_days"] = dated[0]["expires_in_days"]
        soonest = min(dated, key=lambda t: t["expires_in_days"], default=None)
        if soonest and soonest["expires_in_days"] <= TOKEN_WARNING_DAYS:
            when = f"{soonest['expires_in_days']} days ({soonest['expiration']})"
            renew = "Generate a new one in CTFd under Settings > Access Tokens."
            if len(unexpired) == 1:
                info["token_warning"] = f"Your token expires in {when}. {renew}"
            else:
                info["token_warning"] = (
                    f"One of your {len(unexpired)} unexpired tokens expires in {when}; "
                    f"CTFd does not say which one this server uses. {renew}"
                )
        return info

    async def _send(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        """
        Send one request, retrying GETs on transient failures.

        Only GETs are retried: a retried POST could submit a flag or start an
        instance twice. Timeouts are not retried either, since the request has
        already waited the full timeout.
        """
        delays = self._get_retry_delays if method == "GET" else ()
        for attempt in range(len(delays) + 1):
            retries_left = attempt < len(delays)
            try:
                response = await self._client.request(method, path, **kwargs)
            except httpx.RequestError as exc:
                if retries_left and not isinstance(exc, httpx.TimeoutException):
                    await asyncio.sleep(delays[attempt])
                    continue
                raise NetworkError(
                    f"Network error talking to CTFd ({exc.__class__.__name__}): {exc}"
                ) from exc
            if response.status_code in _RETRYABLE_STATUSES and retries_left:
                await asyncio.sleep(delays[attempt])
                continue
            return response
        raise AssertionError("unreachable")  # pragma: no cover

    async def _request(
        self,
        method: str,
        path: str,
        _retried: bool = False,
        _soft_statuses: bool = False,
        **kwargs: Any,
    ) -> dict[str, Any]:
        # Lazy login if we only have username/password and no session/token.
        await self._ensure_login()
        login_generation = self._login_generation

        method_upper = method.upper()
        if method_upper in {"POST", "PUT", "PATCH", "DELETE"} and self._csrf_required():
            await self._ensure_csrf_token()

        headers = kwargs.setdefault("headers", {})
        if self.config.token:
            # CTFd only accepts token auth on JSON requests, on every route
            # (plugin routes such as /plugins/ctfd-owl/container included).
            headers.setdefault("Content-Type", "application/json")

        # Attach CSRF token to all requests when available (some CTFd deployments require it even for API).
        if self._csrf_token and "CSRF-Token" not in headers:
            headers["CSRF-Token"] = self._csrf_token
        if self._csrf_token and "Referer" not in headers:
            headers["Referer"] = f"{self.config.base_url}/challenges"

        response = await self._send(method_upper, path, **kwargs)

        if _soft_statuses and response.status_code in (403, 429):
            # CTFd attempt answers carry data.status ("paused", "ratelimited", ...).
            # Return them before the CSRF retry so they are not submitted twice.
            soft_payload = _soft_status_payload(response, allow_message_only=False)
            if soft_payload is not None:
                return soft_payload

        if (
            response.status_code == 403
            and self._csrf_required()
            and not _retried
            and method_upper in {"POST", "PUT", "PATCH", "DELETE"}
        ):
            # Cookie-authenticated flows can require a per-session/per-page CSRF token/nonce.
            # Refresh once and retry to avoid hard failures on CSRF-enforced deployments.
            await self._refresh_csrf_token()
            headers = kwargs.setdefault("headers", {})
            if self._csrf_token:
                headers["CSRF-Token"] = self._csrf_token
                headers.setdefault("Referer", f"{self.config.base_url}/challenges")
            response = await self._send(method_upper, path, **kwargs)

        if _soft_statuses and response.status_code in (403, 429):
            # A bare {"message": ...} 403 ("CTF has ended") looks like a CSRF
            # failure, so it only counts as a refusal once the CSRF retry is done.
            soft_payload = _soft_status_payload(response, allow_message_only=True)
            if soft_payload is not None:
                return soft_payload

        redirected_to_login = _redirected_to_login(response)
        if (
            (response.status_code == 401 or redirected_to_login)
            and self._username
            and self._password
        ):
            # For username/password flows, re-login and retry once to avoid infinite recursion.
            if _retried:
                raise AuthError("Unauthorized after re-login. Check credentials.")
            await self._login(seen_generation=login_generation)
            return await self._request(
                method,
                path,
                _retried=True,
                _soft_statuses=_soft_statuses,
                **kwargs,
            )

        if 300 <= response.status_code < 400 and not redirected_to_login:
            raise AuthError(
                f"Unexpected redirect ({response.status_code}) to {response.headers.get('Location')}. "
                "Check the saved token and CTFd URL (`ctfd-mcp login`)."
            )
        _raise_for_status(response)

        try:
            payload = response.json()
        except ValueError as exc:
            snippet = response.text[:500] if response.text else "<empty>"
            ctype = response.headers.get("Content-Type")
            raise CTFdClientError(
                f"CTFd returned non-JSON response (status {response.status_code}, "
                f"content-type={ctype}): {snippet}"
            ) from exc

        if isinstance(payload, dict) and payload.get("success") is False:
            message = (
                _body_message(payload)
                or payload.get("data")
                or "CTFd API reported failure"
            )
            raise CTFdClientError(str(message))

        if not isinstance(payload, dict):
            raise CTFdClientError("Unexpected response shape from CTFd.")

        return payload

    def _full_url(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return path
        return f"{self.config.base_url}/{path.lstrip('/')}"


def _attempt_counts(attempts: Any, max_attempts: Any) -> dict[str, Any]:
    """Attempts used, the cap (None = unlimited) and attempts remaining."""
    cap = max_attempts if isinstance(max_attempts, int) and max_attempts > 0 else None
    remaining = None
    if cap is not None and isinstance(attempts, int):
        remaining = max(cap - attempts, 0)
    return {
        "attempts": attempts,
        "max_attempts": cap,
        "attempts_remaining": remaining,
    }


def _normalize_hint(hint: dict[str, Any]) -> dict[str, Any]:
    """CTFd only includes `content` once a hint is unlocked (or the CTF is over)."""
    normalized = {
        "id": hint.get("id"),
        "title": hint.get("title"),
        "cost": hint.get("cost"),
        "unlocked": "content" in hint,
    }
    if "content" in hint:
        normalized["content"] = hint.get("content")
    return normalized


def _find_account_index(
    standings: list[dict[str, Any]], user_id: Any, team_id: Any
) -> int | None:
    """Index of the caller's row: their team in team mode, else their user."""
    for index, item in enumerate(standings):
        account_type = item.get("account_type") or ("team" if team_id else "user")
        wanted = team_id if account_type == "team" else user_id
        if wanted is not None and item.get("account_id") == wanted:
            return index
    return None


def _scoreboard_entry(item: dict[str, Any], is_me: bool = False) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "pos": item.get("pos"),
        "name": item.get("name"),
        "score": item.get("score"),
        "account_id": item.get("account_id"),
        "account_type": item.get("account_type"),
    }
    if item.get("bracket_name"):
        entry["bracket"] = item.get("bracket_name")
    members = item.get("members")
    if members:
        entry["members"] = [m.get("name") for m in members if m.get("name")]
    if is_me:
        entry["me"] = True
    return entry
