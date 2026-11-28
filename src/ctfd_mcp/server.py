from __future__ import annotations

import asyncio
import functools
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

import anyio
from mcp.server.fastmcp import FastMCP

from .config import ConfigError, load_config, store_stamp
from .ctfd_client import (
    AuthError,
    CTFdClient,
    CTFdClientError,
    ForbiddenError,
    NotFoundError,
    RateLimitError,
)
from .errors import NoInstanceError

_client: CTFdClient | None = None
_client_stamp: tuple[int | None, int | None] | None = None
_client_lock = asyncio.Lock()
# Clients replaced after a new login or setting. A tool call may still be using
# one (a long download), so they are closed when the server exits, not at once.
_retired_clients: list[CTFdClient] = []


def _format_error(exc: Exception) -> RuntimeError:
    if isinstance(exc, ConfigError):
        message = f"Configuration error: {exc}"
    elif isinstance(exc, ForbiddenError):
        message = f"Forbidden: {exc}"
    elif isinstance(exc, AuthError):
        message = f"Auth failed: {exc}"
    elif isinstance(exc, NotFoundError):
        message = f"Not found: {exc}"
    elif isinstance(exc, RateLimitError):
        retry = (
            f" Retry-After={exc.retry_after}."
            if getattr(exc, "retry_after", None)
            else ""
        )
        message = f"Rate limited.{retry}".strip()
    elif isinstance(exc, NoInstanceError):
        message = str(exc)  # checked locally: not an API error
    elif isinstance(exc, CTFdClientError):
        message = f"CTFd API error: {exc}"
    else:
        message = f"Unexpected error: {exc}"
    return RuntimeError(message)


async def _close_client() -> None:
    """Close the current client and every retired one (at server exit)."""
    global _client
    clients = [c for c in (_client, *_retired_clients) if c is not None]
    _client = None
    _retired_clients.clear()
    for client in clients:
        try:
            await client.aclose()
        except Exception:  # noqa: BLE001 - closing is best effort at shutdown
            pass


@asynccontextmanager
async def _lifespan(_: FastMCP):
    try:
        yield
    finally:
        await _close_client()


mcp = FastMCP("ctfd-mcp", lifespan=_lifespan)


async def _get_client() -> CTFdClient:
    """
    The client for the saved credentials. A new `ctfd-mcp login` (another event,
    a fresh token) or `ctfd-mcp config` change is picked up on the next call.
    """
    global _client, _client_stamp
    if _client is not None and store_stamp() == _client_stamp:
        return _client
    async with _client_lock:
        stamp = store_stamp()
        if _client is not None and stamp == _client_stamp:
            return _client
        config = load_config()
        old = _client
        # Share the old client's lock, so a download still running on it and new
        # downloads or instance actions queue behind each other as before.
        _client = CTFdClient(
            config, serial_lock=old._serial_lock() if old is not None else None
        )
        _client_stamp = stamp
        if old is not None:
            _retired_clients.append(old)
        return _client


# Appended to the description of every tool that changes nothing.
READ_ONLY = (
    " Read-only: never downloads or writes files, submits flags, unlocks hints, "
    "or starts, extends or stops instances."
)


def _map_errors(func: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
    """Turn any exception from a tool or resource into a readable MCP error."""

    @functools.wraps(func)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return await func(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001 - map to user-friendly MCP error
            raise _format_error(exc) from exc

    return wrapper


def _ctfd_tool(description: str):
    """Register an MCP tool with error mapping. The signature is kept for the schema."""

    def decorator(func: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
        wrapped = _map_errors(func)
        mcp.tool(description=description)(wrapped)
        return wrapped

    return decorator


@_ctfd_tool(
    "List visible challenges (id, name, category, value, solves, solved, locked). "
    "`solves` counts the accounts that solved each one: sort unsolved challenges by "
    "it to find the easiest points. `locked` challenges need prerequisite "
    "challenges solved first and cannot be opened yet. Optional filters: category, "
    "only_unsolved." + READ_ONLY
)
async def get_challenge_list(category: str | None = None, only_unsolved: bool = False):
    client = await _get_client()
    return await client.get_challenge_list(
        category=category, only_unsolved=only_unsolved, include_local=True
    )


@_ctfd_tool(
    "Get challenge details by ID: description, files, connection info, solves, "
    "attempts / max_attempts / attempts_remaining (null = unlimited) and hints "
    "(content only for unlocked hints)." + READ_ONLY
)
async def get_challenge(challenge_id: int):
    client = await _get_client()
    return await client.get_challenge(challenge_id)


@_ctfd_tool(
    "Who solved a challenge and when: solve_count, first_blood and recent_solves "
    "(newest first, up to `limit`, default 10; 0 or null for all). Useful to spot "
    "challenges others find solvable, or ones that were just fixed. Unavailable "
    "when the organizers hide scores or accounts." + READ_ONLY
)
async def get_challenge_solves(challenge_id: int, limit: int | None = 10):
    client = await _get_client()
    return await client.get_challenge_solves(challenge_id, limit=limit)


@_ctfd_tool(
    "Your past submissions for a challenge, newest first, with the flag you typed "
    "(`provided`), its result (`type`) and date; in team mode the team's, with who "
    "submitted. Check it before guessing on a challenge with limited attempts so a "
    "wrong flag is not sent twice. Returns enabled=false when the organizers have "
    "not enabled viewing your own submissions. CTFd caches it for up to 60 seconds."
    + READ_ONLY
)
async def get_user_private_submissions(challenge_id: int, limit: int | None = 20):
    client = await _get_client()
    return await client.get_user_private_submissions(challenge_id, limit=limit)


@_ctfd_tool(
    "The organizers' published solution (write-up) for a challenge, CTFd 3.8+: "
    "available, unlocked, state and content. Some events publish solutions to "
    "everyone, some only after you solve the challenge. CTFd sends the content only "
    "after the user unlocks the solution in the CTFd UI (free, but recorded); this "
    "tool never unlocks it." + READ_ONLY
)
async def get_challenge_solution(challenge_id: int):
    client = await _get_client()
    return await client.get_challenge_solution(challenge_id)


@_ctfd_tool(
    "Refresh the Hints section of a downloaded challenge's problem.md (by "
    "challenge_id or exact name) with the hints you can see now, e.g. after "
    "unlocking one in the CTFd UI. Only that section changes: notes, attachments "
    "and instance details are kept. Returns the unlocked and locked hints and whether "
    "problem.md changed. Never unlocks hints, re-downloads files or touches instances."
)
async def fetch_challenge_hints(
    challenge_id: int | None = None, name: str | None = None
):
    client = await _get_client()
    return await client.fetch_challenge_hints(challenge_id=challenge_id, name=name)


@_ctfd_tool(
    "Get the hints you have already unlocked for a challenge, with their content, "
    "plus the locked ones (id, title, cost). Never unlocks anything: unlocking can "
    "cost points, so the user does it in the CTFd UI." + READ_ONLY
)
async def get_challenge_hints(challenge_id: int):
    client = await _get_client()
    return await client.get_challenge_hints(challenge_id)


@_ctfd_tool(
    "Get one hint by hint ID: title, cost, challenge_id, unlocked, and content when "
    "unlocked. A hint that needs other hints unlocked first returns unlocked=false "
    "with CTFd's message. Never unlocks anything." + READ_ONLY
)
async def get_hint(hint_id: int):
    client = await _get_client()
    return await client.get_hint(hint_id)


@_ctfd_tool(
    "Submit a flag for a challenge ID. Returns CTFd's status and message: "
    "correct, incorrect, already_solved, partial, or a refusal such as paused, "
    "ratelimited (too fast, or no tries remaining: stop guessing) and forbidden "
    "(e.g. the CTF has ended). Check attempts_remaining in get_challenge first."
    " Submits the flag: every call counts as an attempt and is never retried."
    " When the challenge is solved and you downloaded it, its problem.md and the"
    " event README are marked solved (marked_solved_locally lists the files)."
)
async def post_challenge_attempt(challenge_id: int, flag: str):
    client = await _get_client()
    return await client.post_challenge_attempt(challenge_id, flag)


@_ctfd_tool(
    "Check that the configured CTFd credentials still work (token not expired, "
    "session still valid). Returns status ok / auth_failed / unreachable / error / "
    "config_error with the CTFd URL, auth method and username. With a token, also "
    "lists the account's token expiry dates and adds token_warning when the token "
    "expires within 3 days. Never returns secrets." + READ_ONLY
)
async def check_auth():
    try:
        client = await _get_client()
    except ConfigError as exc:
        return {"status": "config_error", "message": str(exc)}
    return await client.check_auth()


@_ctfd_tool(
    "Get scoreboard standings (pos, name, score; team members in team mode). "
    "Returns the top `limit` entries (default 10; 0 or null for all) plus the total count. "
    "Your own row (your team's in team mode) is marked me=true and returned as `me`; "
    "if you are outside the top `limit`, `around_me` lists you with `neighbors` rows "
    "above and below (default 2)." + READ_ONLY
)
async def get_scoreboard_list(limit: int | None = 10, neighbors: int = 2):
    client = await _get_client()
    return await client.get_scoreboard_list(limit=limit, neighbors=neighbors)


@_ctfd_tool(
    "The top `count` accounts (default 10, max 50) with their solve timelines: "
    "solve_count, last_solve and the `recent` latest solves (default 3) with "
    "challenge names, to see what the leaders are solving right now. Your own row "
    "is marked me=true. Optional bracket_id limits it to one bracket." + READ_ONLY
)
async def get_scoreboard_detail(
    count: int = 10, recent: int = 3, bracket_id: int | None = None
):
    client = await _get_client()
    return await client.get_scoreboard_detail(
        count=count, recent=recent, bracket_id=bracket_id
    )


@_ctfd_tool(
    "Get your own score, place and solved challenges with a per-category count. "
    "In team mode, score, place and solves are the team's." + READ_ONLY
)
async def my_progress():
    client = await _get_client()
    return await client.get_progress()


@_ctfd_tool(
    "Get organizer announcements (challenge fixes, flag-format changes, free hints), "
    "newest first, up to `limit` (default 20; 0 or null for all). Pass the returned "
    "`latest_id` as `since_id` next time to get only new ones." + READ_ONLY
)
async def get_notification_list(since_id: int | None = None, limit: int | None = 20):
    client = await _get_client()
    return await client.get_notification_list(since_id=since_id, limit=limit)


@_ctfd_tool(
    "List the unlocked challenges you have not downloaded yet (compared with the "
    "event's download state), each flagged new (appeared since the last download) "
    "and newly_unlocked, plus the still-locked ones. Read-only: never downloads, "
    "writes files, submits flags or starts/stops instances."
)
async def get_new_challenges():
    client = await _get_client()
    return await client.get_new_challenges()


@_ctfd_tool(
    "Download every unlocked challenge you have not downloaded yet, one at a time, "
    "exactly like download_challenge (problem.md, files/, README index), and start "
    "the instance for each unsolved one unless start_instance=false. Plugins usually "
    "allow one instance at a time, so later challenges report why theirs did not "
    "start. Never re-downloads, submits flags or stops instances."
)
async def fetch_new_challenges(start_instance: bool = True):
    client = await _get_client()
    return await client.fetch_new_challenges(start_instance=start_instance)


@_ctfd_tool(
    "Download every unlocked challenge, one at a time, exactly like "
    "download_challenge: new ones are downloaded and ones already downloaded are "
    "refreshed (notes kept, unchanged files left alone). Starts the instance for "
    "each unsolved one unless start_instance=false; plugins usually allow one at a "
    "time, so later ones report why theirs did not start. For only the challenges "
    "you do not have yet, use fetch_new_challenges. Never submits flags or stops "
    "instances."
)
async def download_all_challenges(start_instance: bool = True):
    client = await _get_client()
    return await client.download_all_challenges(start_instance=start_instance)


@_ctfd_tool(
    "Download a challenge, by challenge_id or by exact name (case-insensitive), into "
    "<download_dir>/<Event>/<Category>/<Challenge>/: problem.md (event name and "
    "ID, metadata, prompt, connection, attachment links with SHA-256, hints, how to "
    "submit) plus files/ with the attachments, and refresh the event's README.md "
    "index. Re-running refreshes problem.md and keeps unchanged files; a changed "
    "attachment is saved next to the old copy. By default it also starts the "
    "challenge's per-player instance (reusing one already running for it, never "
    "stopping one for another challenge) and puts the connection details in "
    "problem.md; pass start_instance=false to skip. Returns the local paths."
    " Writes only inside the download folder (download_dir setting, $HOME/GitHub by default); never submits flags or stops instances."
)
async def download_challenge(
    challenge_id: int | None = None,
    name: str | None = None,
    start_instance: bool = True,
):
    client = await _get_client()
    return await client.download_challenge(
        challenge_id=challenge_id, name=name, start_instance=start_instance
    )


@_ctfd_tool(
    "Start your per-player instance for a challenge (ctfd-whale, ctfd-owl or k8s, "
    "picked from the challenge type), or reuse it if it is already running "
    "(started=false), and return its status: running, "
    "connection_info, remaining_seconds / expires_at. Plugins usually allow one "
    "instance at a time and about one request per minute."
    " Starts an instance; this server never stops another one to make room."
)
async def start_challenge_instances(challenge_id: int):
    client = await _get_client()
    return await client.start_challenge_instances(challenge_id)


@_ctfd_tool(
    "Status of your instance for a challenge: running, connection_info, "
    "remaining_seconds and expires_at (k8s: expires_at and extend_available). Says "
    "so when your running instance belongs to another challenge, or when the "
    "challenge has no instance at all (has_instance=false)." + READ_ONLY
)
async def check_challenge_instances(challenge_id: int):
    client = await _get_client()
    return await client.check_challenge_instances(challenge_id)


@_ctfd_tool(
    "Your running instances: checks the status of every unlocked challenge that has a "
    "per-player instance and returns the running ones (challenge, connection_info, "
    "remaining_seconds), plus any it could not check. Use it to find which challenge "
    "holds your one instance. Read-only: never starts, extends or stops instances."
)
async def list_active_instances():
    client = await _get_client()
    return await client.list_active_instances()


@_ctfd_tool(
    "Extend (renew) your instance's time for a challenge and return its new status. "
    "Supported for ctfd-whale and ctfd-owl; the plugins cap the number of renewals. "
    "Not supported for k8s instances."
    " Changes only the instance's expiry; never starts or stops one."
)
async def extend_challenge_instances(challenge_id: int):
    client = await _get_client()
    return await client.extend_challenge_instances(challenge_id)


@_ctfd_tool(
    "Extend (renew) every instance that is running now, one at a time, and report "
    "each result (new remaining_seconds / expires_at, or why the plugin refused: "
    "renewal cap, rate limit, k8s). Never starts a stopped instance."
)
async def extend_all_active_instances():
    client = await _get_client()
    return await client.extend_all_active_instances()


@_ctfd_tool(
    "Stop your instance for a challenge (by challenge_id). container_id is only "
    "needed for the legacy /api/v1/containers plugin."
    " Stops (destroys) the instance, losing its state; never starts one."
)
async def stop_challenge_instances(
    challenge_id: int | None = None, container_id: int | None = None
):
    client = await _get_client()
    return await client.stop_challenge_instances(
        container_id=container_id, challenge_id=challenge_id
    )


@mcp.resource(
    "resource://ctfd/challenges/{challenge_id}",
    name="ctfd-challenge",
    title="CTFd challenge details",
    description="Challenge description plus attachment URLs.",
    mime_type="text/markdown",
)
@_map_errors
async def challenge_resource(challenge_id: int):
    client = await _get_client()
    return _challenge_markdown(await client.get_challenge(challenge_id))


def _challenge_markdown(details: dict[str, Any]) -> str:
    """Render a chat-friendly markdown snapshot of a challenge."""
    lines: list[str] = []
    title = details.get("name") or f"Challenge {details.get('id')}"
    lines.append(f"# {title}")
    subtitle: list[str] = []
    if details.get("id") is not None:
        subtitle.append(f"ID: {details['id']}")
    if details.get("category"):
        subtitle.append(f"Category: {details['category']}")
    if details.get("value") is not None:
        subtitle.append(f"Points: {details['value']}")
    if details.get("solved") is not None:
        subtitle.append("Solved" if details["solved"] else "Unsolved")
    if details.get("max_attempts"):
        subtitle.append(
            f"Attempts: {details.get('attempts') or 0}/{details['max_attempts']}"
        )
    if subtitle:
        lines.append(" / ".join(subtitle))

    desc = (details.get("description_text") or details.get("description") or "").strip()
    if desc:
        lines.append("")
        lines.append("## Description")
        lines.append(desc)

    conn = details.get("connection_info")
    if conn:
        lines.append("")
        lines.append("## Connection")
        lines.append(str(conn))

    files = details.get("files") or []
    if files:
        lines.append("")
        lines.append("## Files")
        lines.extend(f"- {url}" for url in files)

    hints = details.get("hints") or []
    if hints:
        lines.append("")
        lines.append("## Hints")
        for hint in hints:
            label = hint.get("title") or f"Hint {hint.get('id')}"
            if hint.get("unlocked"):
                lines.append(f"- {label}: {hint.get('content')}")
            else:
                lines.append(f"- {label} (locked, costs {hint.get('cost') or 0})")

    return "\n".join(lines).strip() or "No challenge details available."


def run(transport: str = "stdio") -> None:
    """Start the MCP server."""
    if transport == "stdio":
        anyio.run(_run_stdio_with_lifecycle)
        return
    mcp.run(transport=transport)


async def _run_stdio_with_lifecycle() -> None:
    async with _lifespan(mcp):
        await mcp.run_stdio_async()
