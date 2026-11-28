"""
Download a challenge into a local workspace, in the same shape as the
rangesio downloader:

    <download_dir>/<Event>/<Category>/<Challenge>/problem.md   ($HOME/GitHub by default)
                                                     /files/<attachments>
    <download_dir>/<Event>/README.md            (index of downloaded challenges)
    <download_dir>/<Event>/.ctfd-mcp-download.json

Paths are never taken from the caller: every component comes from CTFd data
and is sanitized for Windows and POSIX, so writes stay inside the event folder.
"""

from __future__ import annotations

import datetime
import difflib
import hashlib
import json
import os
import re
from dataclasses import dataclass
from html import unescape
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urlsplit

import httpx

from .containers import instance_backend
from .errors import CTFdClientError, NotFoundError

GENERATOR = "ctfd-mcp"
STATE_FILE = ".ctfd-mcp-download.json"
PROMPT_START = "<!-- ctfd-challenge:start -->"
PROMPT_END = "<!-- ctfd-challenge:end -->"
HINTS_START = "<!-- ctfd-hints:start -->"
HINTS_END = "<!-- ctfd-hints:end -->"
NOTES_START = "<!-- ctfd-notes:start -->"
NOTES_END = "<!-- ctfd-notes:end -->"

_WINDOWS_RESERVED = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


@dataclass(frozen=True)
class EventInfo:
    name: str
    id: str
    url: str


def safe_component(name: Any, fallback: str, max_len: int = 100) -> str:
    """
    One path component, readable like the existing workspaces ("Binary
    Exploitation", "ETCD Forensics_ Attacker's Trace"): case and spaces are
    kept, separators and Windows-illegal characters become "_".
    """
    text = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", str(name or ""))
    text = re.sub(r"\s+", " ", text).strip().rstrip(". ")
    if text.startswith("."):  # no hidden folders, no ".."
        text = "_" + text[1:]
    if not text.strip("_ "):
        text = fallback
    if text.split(".")[0].upper() in _WINDOWS_RESERVED:
        text = "_" + text
    return text[:max_len].rstrip(". ") or fallback


def event_id_from_url(url: str) -> str:
    """CTFd has no event id; derive a stable one from the instance URL."""
    parts = urlsplit(url)
    host = (parts.netloc or url).replace(":", "-")
    path = "-".join(p for p in parts.path.split("/") if p)
    return safe_component(f"{host}-{path}" if path else host, "ctfd")


def html_title(html: str) -> str | None:
    match = re.search(r"<title[^>]*>(.*?)</title>", html or "", re.I | re.S)
    title = unescape(match.group(1)).strip() if match else ""
    return re.sub(r"\s+", " ", title) or None


def yaml_str(value: Any) -> str:
    """A YAML double-quoted scalar (JSON strings are valid YAML)."""
    return json.dumps("" if value is None else str(value), ensure_ascii=False)


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def _human_size(size: int) -> str:
    if size < 1024:
        return f"{size} bytes"
    for unit in ("KB", "MB", "GB"):
        size /= 1024
        if size < 1024 or unit == "GB":
            return f"{size:.1f} {unit}"
    return f"{size} bytes"  # pragma: no cover


def _link_target(path: str) -> str:
    return quote(path, safe="/")


def _front_matter(fields: dict[str, Any]) -> str:
    lines = ["---"]
    for key, value in fields.items():
        if isinstance(value, bool):
            rendered = "true" if value else "false"
        elif isinstance(value, (int, float)):
            rendered = str(value)
        else:
            rendered = yaml_str(value)
        lines.append(f"{key}: {rendered}")
    lines.append("---")
    return "\n".join(lines) + "\n"


def _read_front_matter(path: Path) -> dict[str, str]:
    """The simple `key: value` front matter this module writes."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return {}
    match = re.match(r"\A---\s*\n(.*?)\n---\s*\n", text, re.S)
    if not match:
        return {}
    fields = {}
    for line in match.group(1).splitlines():
        key, sep, value = line.partition(":")
        if sep:
            value = value.strip()
            try:
                value = json.loads(value)
            except ValueError:
                pass
            fields[key.strip()] = value
    return fields


def _is_ours(path: Path) -> bool:
    return not path.exists() or _read_front_matter(path).get("generator") == GENERATOR


def _metadata_table(rows: list[tuple[str, Any]]) -> list[str]:
    lines = ["| Field | Value |", "| --- | --- |"]
    lines += [f"| {_cell(k)} | {_cell(v)} |" for k, v in rows if v not in (None, "")]
    return lines


def _event_rows(event: EventInfo) -> list[tuple[str, Any]]:
    return [
        ("Platform", "CTFd"),
        ("Event name", event.name),
        ("Event ID", event.id),
        ("Event URL", event.url),
    ]


def challenge_url(event: EventInfo, details: dict[str, Any]) -> str:
    # The CTFd themes open a challenge from the board via #<name>-<id>.
    return f"{event.url}/challenges#{quote(str(details.get('name') or ''))}-{details.get('id')}"


def render_problem_md(
    event: EventInfo,
    details: dict[str, Any],
    files: list[dict[str, Any]],
    downloaded_at: str,
    instance: dict[str, Any] | None = None,
    notes: str = "",
) -> str:
    """
    problem.md for one challenge, in the rangesio layout (one Q1 section).

    `instance` is the instance status captured during the download (None when
    no start was attempted). `notes` is carried over from the previous
    problem.md's Notes section, which is never regenerated. Each section has
    its own function below, in the order they appear in the file.
    """
    lines = [
        *_heading_lines(event, details, instance),
        *_prompt_lines(details),
        *_connection_lines(details, instance, downloaded_at),
        *_attachment_lines(files),
        *hints_block(details.get("hints") or []),
        PROMPT_END,
        "",
        *_submission_lines(details),
        *_notes_section(notes),
    ]
    front = _problem_front_matter(event, details, files, downloaded_at, instance)
    return front + "\n" + "\n".join(lines).rstrip() + "\n"


def _challenge_name(details: dict[str, Any]) -> str:
    return details.get("name") or f"Challenge {details.get('id')}"


def _category(details: dict[str, Any]) -> str:
    return details.get("category") or "Uncategorized"


def _attempts_text(details: dict[str, Any]) -> str:
    attempts, limit = details.get("attempts") or 0, details.get("max_attempts")
    return f"{attempts} of {limit} used" if limit else f"{attempts} used, no limit"


def _tags_text(details: dict[str, Any]) -> str:
    return ", ".join(
        str(t.get("value", t)) if isinstance(t, dict) else str(t)
        for t in details.get("tags") or []
    )


def _problem_front_matter(
    event: EventInfo,
    details: dict[str, Any],
    files: list[dict[str, Any]],
    downloaded_at: str,
    instance: dict[str, Any] | None,
) -> str:
    """YAML front matter: what tools (and ctf-writeup) read without the body."""
    has_instance = _has_instance(details)
    instance_fields: dict[str, Any] = {}
    if has_instance and instance is not None:
        instance_fields = {
            "instance_running": bool(instance.get("running")),
            "instance_connection": instance.get("connection_info") or "",
            "instance_expires_at": instance.get("expires_at") or "",
        }
    return _front_matter(
        {
            "event": event.name,
            "event_id": event.id,
            "category": _category(details),
            "challenge": _challenge_name(details),
            "challenge_id": details.get("id"),
            "points": details.get("value") or 0,
            "solved": bool(details.get("solved")),
            "has_local_files": bool(files),
            "local_file_count": len(files),
            "has_instance": has_instance,
            **instance_fields,
            "questions": 1,
            "generator": GENERATOR,
            "downloaded_at": downloaded_at,
        }
    )


def _heading_lines(
    event: EventInfo, details: dict[str, Any], instance: dict[str, Any] | None
) -> list[str]:
    """The title and event Metadata, then the Q1 heading and the challenge's own."""
    name, category = _challenge_name(details), _category(details)
    running = bool(instance and instance.get("running"))
    lines = [f"# {name}", "", "## Metadata", ""]
    lines += _metadata_table(
        [*_event_rows(event), ("Category", category), ("Challenges", 1)]
    )
    lines += ["", f"## Q1. {name}", "", "### Metadata", ""]
    lines += _metadata_table(
        [
            *_event_rows(event),
            ("Category", category),
            ("Challenge #", 1),
            ("Challenge ID", details.get("id")),
            ("Points", details.get("value") or 0),
            ("Solves", details.get("solves")),
            ("Solved", "Yes" if details.get("solved") else "No"),
            ("Attempts", _attempts_text(details)),
            ("Type", details.get("type")),
            ("Tags", _tags_text(details)),
            ("Author", details.get("attribution")),
            ("Instance", instance.get("connection_info") if running else None),
            ("Challenge URL", challenge_url(event, details)),
        ]
    )
    return lines


def _prompt_lines(details: dict[str, Any]) -> list[str]:
    """The start of the challenge block and the organizers' prompt."""
    description = str(details.get("description") or "").strip()
    # Organizer-written text must not close the prompt block early.
    for marker in (PROMPT_START, PROMPT_END):
        description = description.replace(marker, marker.replace("<!--", "&lt;!--"))
    return [
        "",
        PROMPT_START,
        "### Challenge Prompt",
        "",
        description or "_No description._",
        "",
    ]


def _connection_lines(
    details: dict[str, Any], instance: dict[str, Any] | None, downloaded_at: str
) -> list[str]:
    """The challenge's own connection info and its instance, if it has either."""
    connection = details.get("connection_info")
    has_instance = _has_instance(details)
    if not (connection or has_instance):
        return []
    lines = ["### Connection", ""]
    if connection:
        lines += [str(connection).strip(), ""]
    if has_instance:
        lines += _instance_lines(details.get("id"), instance, downloaded_at)
    return lines


def _attachment_lines(files: list[dict[str, Any]]) -> list[str]:
    """Local links with size and SHA-256, or why a file was not downloaded."""
    if not files:
        return []
    lines = [
        "### Attachments",
        "",
        "Downloaded locally. Open the listed paths directly.",
        "",
    ]
    for f in files:
        if f.get("path"):
            lines.append(
                f"- [{f['name']}](<{_link_target(f['path'])}>) — {_human_size(f['size'])}, "
                f"SHA-256 `{f['sha256']}`"
            )
        else:
            lines.append(
                f"- {f['name']} — not downloaded: {f.get('error', 'unknown error')}"
            )
    return lines + [""]


def _submission_lines(details: dict[str, Any]) -> list[str]:
    """How to submit, after the challenge block."""
    cid = details.get("id")
    limited = (
        " (this challenge limits attempts)." if details.get("max_attempts") else "."
    )
    return [
        "### Submission",
        "",
        f"Submit the flag with the ctfd MCP tool `post_challenge_attempt` (challenge_id `{cid}`).",
        "Check `get_challenge` for attempts remaining first" + limited,
        "",
    ]


def hints_block(hints: list[dict[str, Any]]) -> list[str]:
    """The Hints section, between markers so fetch_challenge_hints can replace it."""
    if not hints:
        return []
    lines = [HINTS_START, "### Hints", ""]
    for h in hints:
        title = h.get("title") or f"Hint {h.get('id')}"
        cost = h.get("cost") or 0
        price = "free" if not cost else f"costs {cost} points"
        if h.get("unlocked"):
            lines.append(f"- **{title}** ({price}): {h.get('content')}")
        else:
            lines.append(
                f"- **{title}**: locked, {price}. Unlock it in the CTFd UI, then run "
                "`fetch_challenge_hints` to add it here."
            )
    return lines + ["", HINTS_END, ""]


def replace_hints(text: str, hints: list[dict[str, Any]]) -> str:
    """
    problem.md with its Hints section replaced (or added before the end of the
    challenge block). Handles files written before the hint markers existed.
    """
    # Same layout as render_problem_md: a blank line between the block and what follows.
    lines = hints_block(hints)
    block = "\n".join(lines) + "\n" if lines else ""
    prompt_end = text.find(PROMPT_END)
    if prompt_end == -1:
        raise CTFdClientError(
            "problem.md has no challenge block to update; download it again."
        )
    start, end = text.find(HINTS_START), text.find(HINTS_END)
    if start != -1 and end > start:
        tail = text[end + len(HINTS_END) :].lstrip("\n")
        return text[:start] + block + tail
    legacy = text.find("### Hints")
    if legacy != -1 and legacy < prompt_end:
        return text[:legacy] + block + text[prompt_end:]
    return text[:prompt_end] + block + text[prompt_end:]


def mark_solved_text(text: str) -> str:
    """problem.md with `solved: true` in its front matter and Solved = Yes in Q1."""
    match = re.match(r"\A---\s*\n.*?\n---\s*\n", text, re.S)
    if match:
        front = re.sub(
            r"^solved: false$", "solved: true", match.group(0), count=1, flags=re.M
        )
        text = front + text[match.end() :]
    # The first Solved row is Q1's: the event table above it has none, and the
    # organizers' prompt comes after it.
    return text.replace("| Solved | No |", "| Solved | Yes |", 1)


def _notes_section(notes: str) -> list[str]:
    return [
        "## Notes",
        "",
        "<!-- Everything between the markers below is kept when this challenge is "
        "downloaded again. -->",
        NOTES_START,
        notes.strip("\n") if notes.strip() else "",
        NOTES_END,
    ]


def read_notes(path: Path) -> str:
    """The Notes section of an existing problem.md ("" if none)."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return ""
    start, end = text.find(NOTES_START), text.rfind(NOTES_END)
    if start == -1 or end == -1 or end < start:
        return ""
    return text[start + len(NOTES_START) : end].strip("\n")


def _has_instance(details: dict[str, Any]) -> bool:
    return instance_backend(details.get("type")) is not None


def _instance_lines(
    cid: Any, instance: dict[str, Any] | None, downloaded_at: str
) -> list[str]:
    """The Connection section's instance part, as captured at download time."""
    refresh = (
        f"Instances expire and can move when restarted: use `check_challenge_instances` "
        f"(challenge_id `{cid}`) for the current details, `extend_challenge_instances` for more time."
    )
    if instance is None:
        return [
            f"This challenge runs a per-player instance: start it with `start_challenge_instances` "
            f"(challenge_id `{cid}`), then use `check_challenge_instances` for the connection "
            "details and time left.",
            "",
        ]
    if instance.get("running"):
        how = (
            "Started by the download" if instance.get("started") else "Already running"
        )
        when = f"{how} at {downloaded_at}"
        if instance.get("expires_at"):
            when += f"; expires {instance['expires_at']}"
            if instance.get("remaining_seconds") is not None:
                minutes = round(instance["remaining_seconds"] / 60)
                when += f" (about {minutes} min left then)"
        access = instance.get("connection_info")
        return [
            f"**Instance:** `{access}`"
            if access
            else "**Instance:** running (no connection details reported)",
            "",
            when + ".",
            refresh,
            "",
        ]
    reason = instance.get("error") or instance.get("message") or "not running"
    if instance.get("message") and not instance.get("error"):
        advice = (
            "`list_active_instances` shows which challenge holds it. Stop that instance "
            "with `stop_challenge_instances` if you are done with it, then start this one with "
            f"`start_challenge_instances` (challenge_id `{cid}`)."
        )
    else:
        advice = f"Start it with `start_challenge_instances` (challenge_id `{cid}`)."
    return [f"**Instance not started:** {reason}", "", advice, ""]


def render_event_readme(event: EventInfo, state: dict[str, Any]) -> str:
    """README.md index of the downloaded challenges, grouped by category."""
    challenges = sorted(
        state.get("challenges", {}).values(),
        key=lambda c: (
            str(c.get("category") or "").lower(),
            str(c.get("name") or "").lower(),
        ),
    )
    categories = sorted(
        {str(c.get("category") or "Uncategorized") for c in challenges}, key=str.lower
    )
    front = _front_matter(
        {
            "event": event.name,
            "event_id": event.id,
            "categories": len(categories),
            "challenges": len(challenges),
            "generator": GENERATOR,
        }
    )
    lines = [f"# {event.name}", "", "## Metadata", ""]
    lines += _metadata_table(
        [
            *_event_rows(event),
            ("Categories", len(categories)),
            ("Challenges downloaded", len(challenges)),
        ]
    )
    lines += ["", "## Table of Contents", ""]
    for category in categories:
        lines += [f"### {category}", ""]
        for c in challenges:
            if str(c.get("category") or "Uncategorized") != category:
                continue
            status = "solved" if c.get("solved") else "unsolved"
            solves = c.get("solves")
            solves_text = f", {solves} solves" if solves is not None else ""
            lines.append(
                f"- [{c.get('name')}](<{_link_target(c.get('problem') or c['folder'] + '/problem.md')}>) — "
                f"{c.get('value') or 0} pts{solves_text}, {status}"
            )
        lines.append("")
    return front + "\n" + "\n".join(lines).rstrip() + "\n"


def _attachment_name(url: str, index: int) -> str:
    raw = unquote(urlsplit(url).path.rstrip("/").rsplit("/", 1)[-1])
    return safe_component(raw, f"attachment-{index}", max_len=150)


def _same_origin(a: str, b: str) -> bool:
    pa, pb = urlsplit(a), urlsplit(b)
    return (pa.scheme, pa.hostname, pa.port) == (pb.scheme, pb.hostname, pb.port)


class _TooLarge(Exception):
    pass


class DownloadMixin:
    """
    download_challenge for CTFdClient. Relies on CTFdClient for `config`,
    `_client`, `get_challenge`, `get_challenge_list`.
    """

    # Transport for attachment hosts other than CTFd itself (tests set this).
    _download_transport: httpx.AsyncBaseTransport | None = None
    _event_info: EventInfo | None = None

    async def get_event_info(self) -> EventInfo:
        """
        The event's name and id. CTFd keeps its name in an admin-only config, so
        it is read from the page title; it has no event id, so one is derived
        from the URL. The event_name / event_id settings override both.
        """
        if self._event_info is None:
            name = self.config.event_name
            if not name:
                try:
                    page = await self._client.get("/", headers={"Accept": "text/html"})
                    name = html_title(page.text)
                except (httpx.HTTPError, CTFdClientError):
                    name = None
            self._event_info = EventInfo(
                name=name or event_id_from_url(self.config.base_url),
                id=self.config.event_id or event_id_from_url(self.config.base_url),
                url=self.config.base_url,
            )
        return self._event_info

    async def _resolve_challenge_id(
        self, challenge_id: int | None, name: str | None
    ) -> int:
        if challenge_id is not None:
            return int(challenge_id)
        if not name or not name.strip():
            raise CTFdClientError("Pass challenge_id or name.")
        wanted = name.strip().casefold()
        challenges = await self.get_challenge_list()
        matches = [
            c
            for c in challenges
            if str(c.get("name") or "").strip().casefold() == wanted
        ]
        if len(matches) > 1:
            listed = ", ".join(f"id {c['id']} ({c.get('category')})" for c in matches)
            raise CTFdClientError(
                f"Several challenges are named {name!r}: {listed}. Pass challenge_id."
            )
        if not matches:
            names = [str(c.get("name")) for c in challenges if not c.get("locked")]
            close = difflib.get_close_matches(name.strip(), names, n=3, cutoff=0.5)
            hint = f" Did you mean: {', '.join(close)}?" if close else ""
            raise NotFoundError(f"No challenge named {name!r}.{hint}")
        if matches[0].get("locked"):
            raise CTFdClientError(
                f"{name!r} (id {matches[0]['id']}) is locked: solve its prerequisite challenges first."
            )
        return int(matches[0]["id"])

    async def _event_workspace(self) -> tuple[EventInfo, Path]:
        """The event and its folder: <download_dir setting or $HOME/GitHub>/<Event>."""
        event = await self.get_event_info()
        root = Path(self.config.download_dir or Path.home() / "GitHub").expanduser()
        return event, root / safe_component(
            event.name, safe_component(event.id, "ctfd")
        )

    async def _catalog_snapshot(self) -> dict[str, Any] | None:
        """The live challenge list as {id: {name, category, locked}}, best effort."""
        try:
            challenges = await self.get_challenge_list()
        except CTFdClientError:
            return None
        return {
            str(c["id"]): {
                "name": c.get("name"),
                "category": c.get("category"),
                "locked": bool(c.get("locked")),
            }
            for c in challenges
            if c.get("id") is not None
        }

    async def local_download_status(self) -> tuple[EventInfo, Path, dict[str, Any]]:
        """The event, its folder and the downloaded challenges ({id: entry}). Reads only."""
        event, event_dir = await self._event_workspace()
        state = _load_state(event_dir / STATE_FILE, event)
        return event, event_dir, state

    async def get_new_challenges(self) -> dict[str, Any]:
        """
        Unlocked challenges you have not downloaded yet, compared with the
        event's download state. Each is flagged `new` (not in the challenge list
        at the last download) and `newly_unlocked` (locked then). Read-only:
        never downloads, writes files or starts instances.
        """
        challenges = await self.get_challenge_list()
        event, event_dir, state = await self.local_download_status()
        downloaded = state["challenges"]
        seen = state.get("catalog")
        not_downloaded, locked = [], []
        for c in challenges:
            key = str(c.get("id"))
            if c.get("locked"):
                locked.append({k: c.get(k) for k in ("id", "name", "category")})
                continue
            if key in downloaded:
                continue
            entry = {
                k: c.get(k)
                for k in ("id", "name", "category", "value", "solves", "solved", "type")
            }
            if isinstance(seen, dict):
                previous = seen.get(key)
                entry["new"] = previous is None
                entry["newly_unlocked"] = bool(previous and previous.get("locked"))
            not_downloaded.append(entry)
        return {
            "event": {"name": event.name, "id": event.id, "url": event.url},
            "event_folder": str(event_dir),
            "downloaded": len(downloaded),
            "not_downloaded": not_downloaded,
            "locked": locked,
            "first_check": not isinstance(seen, dict),
        }

    async def fetch_new_challenges(self, start_instance: bool = True) -> dict[str, Any]:
        """
        Download every unlocked challenge not downloaded yet (see
        get_new_challenges), one at a time, like download_challenge. Instances
        are started for the unsolved ones unless start_instance is false;
        plugins usually allow one at a time, so later ones report why theirs did
        not start. Never re-downloads, submits flags or stops instances.
        """
        async with self._serial_lock():
            listing = await self.get_new_challenges()
            results = await self._download_each(
                listing["not_downloaded"], start_instance
            )
            return {
                "event": listing["event"],
                "event_folder": listing["event_folder"],
                "downloaded": results,
                "already_downloaded": listing["downloaded"],
                "locked": listing["locked"],
            }

    async def download_all_challenges(
        self, start_instance: bool = True
    ) -> dict[str, Any]:
        """
        Download every unlocked challenge, one at a time, like download_challenge:
        new ones are downloaded and ones already downloaded are refreshed (notes
        kept, unchanged files left alone). Instances are started for the unsolved
        ones unless start_instance is false. Never submits flags or stops instances.
        """
        async with self._serial_lock():
            challenges = await self.get_challenge_list()
            event, event_dir, state = await self.local_download_status()
            unlocked = [c for c in challenges if not c.get("locked")]
            results = await self._download_each(unlocked, start_instance)
            for entry in results:
                entry["refreshed"] = str(entry["id"]) in state["challenges"]
            return {
                "event": {"name": event.name, "id": event.id, "url": event.url},
                "event_folder": str(event_dir),
                "downloaded": results,
                "locked": [
                    {k: c.get(k) for k in ("id", "name", "category")}
                    for c in challenges
                    if c.get("locked")
                ],
            }

    async def _download_each(
        self, challenges: list[dict[str, Any]], start_instance: bool
    ) -> list[dict[str, Any]]:
        """Download challenges one by one (callers hold _serial_lock()); errors per challenge."""
        results = []
        for c in challenges:
            summary = {k: c.get(k) for k in ("id", "name", "category")}
            try:
                done = await self._download_one(
                    c["id"], None, start_instance and not c.get("solved")
                )
            except CTFdClientError as exc:
                results.append({**summary, "error": str(exc)})
                continue
            summary["folder"] = done["folder"]
            summary["files"] = len(done["files"])
            failed = [
                f["name"]
                for f in done["files"]
                if f.get("status") in ("failed", "skipped")
            ]
            if failed:
                summary["files_not_downloaded"] = failed
            if "instance" in done:
                summary["instance"] = done["instance"]
            results.append(summary)
        return results

    async def fetch_challenge_hints(
        self, challenge_id: int | None = None, name: str | None = None
    ) -> dict[str, Any]:
        """
        Refresh the Hints section of a downloaded challenge's problem.md with the
        hints CTFd shows you now (content for the ones you unlocked in the CTFd
        UI). Only that section changes: notes, attachments and instance details
        are kept. Never unlocks hints, re-downloads files or touches instances.
        """
        async with self._serial_lock():
            cid = await self._resolve_challenge_id(challenge_id, name)
            details = await self.get_challenge(cid)
            _, event_dir, state = await self.local_download_status()
            local = state["challenges"].get(str(cid))
            if not local:
                raise CTFdClientError(
                    f"Challenge {cid} is not downloaded yet: run download_challenge first."
                )
            path = event_dir / (local.get("problem") or f"{local['folder']}/problem.md")
            _ensure_inside(path, event_dir)
            try:
                text = path.read_text(encoding="utf-8")
            except OSError as exc:
                raise CTFdClientError(
                    f"{path} is missing: run download_challenge again."
                ) from exc
            hints = details.get("hints") or []
            updated_text = replace_hints(text, hints)
            if updated_text != text:
                path.write_text(updated_text, encoding="utf-8")
            return {
                "challenge_id": cid,
                "name": details.get("name"),
                "problem_md": str(path),
                "updated": updated_text != text,
                "unlocked": [
                    {k: h.get(k) for k in ("id", "title", "cost", "content")}
                    for h in hints
                    if h.get("unlocked")
                ],
                "locked": [
                    {k: h.get(k) for k in ("id", "title", "cost")}
                    for h in hints
                    if not h.get("unlocked")
                ],
            }

    def _downloaded_event_dir(self) -> Path | None:
        """
        This CTFd's event folder, found from the download state files under the
        download folder (matched by URL), so finding it never asks CTFd.
        """
        root = Path(self.config.download_dir or Path.home() / "GitHub").expanduser()
        found = []
        for state_path in root.glob(f"*/{STATE_FILE}"):
            try:
                state = json.loads(state_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if (state.get("event") or {}).get("url") == self.config.base_url:
                found.append(state_path)
        if not found:
            return None
        return max(found, key=lambda p: p.stat().st_mtime).parent

    def mark_solved_locally(self, challenge_id: int) -> dict[str, Any]:
        """
        After CTFd accepts a flag: mark the challenge solved in its downloaded
        problem.md, the event's state file and README index. Never asks CTFd,
        downloads or creates anything; a challenge that was never downloaded is
        left alone. Synchronous, so a download running at the same time cannot
        interleave with it. Never raises: the flag is already submitted, so a
        local problem is reported in `local_note` instead.
        """
        try:
            event_dir = self._downloaded_event_dir()
            if event_dir is None:
                return {}
            state_path = event_dir / STATE_FILE
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            event = EventInfo(**{k: saved["event"][k] for k in ("name", "id", "url")})
            state = _load_state(state_path, event)
            local = state["challenges"].get(str(challenge_id))
            if not local:
                return {}
            updated = []
            problem = event_dir / (
                local.get("problem") or f"{local['folder']}/problem.md"
            )
            _ensure_inside(problem, event_dir)
            if problem.exists() and _is_ours(problem):
                text = problem.read_text(encoding="utf-8")
                marked = mark_solved_text(text)
                if marked != text:
                    problem.write_text(marked, encoding="utf-8")
                    updated.append(str(problem))
            if not local.get("solved"):
                local["solved"] = True
                _write_json(state_path, state)
                index = event_dir / "README.md"
                if not _is_ours(index):
                    index = event_dir / "ctfd-index.md"
                if index.exists():
                    index.write_text(
                        render_event_readme(event, state), encoding="utf-8"
                    )
                    updated.append(str(index))
        except Exception as exc:  # noqa: BLE001 - must not turn a solve into an error
            return {
                "local_note": "Solved, but the downloaded problem.md could not be "
                f"marked solved: {exc}"
            }
        return {"marked_solved_locally": updated} if updated else {}

    async def download_challenge(
        self,
        challenge_id: int | None = None,
        name: str | None = None,
        start_instance: bool = True,
    ) -> dict[str, Any]:
        """
        Download a challenge (by id, or by exact name) into
        <download_dir>/<Event>/<Category>/<Challenge>/ with problem.md and
        files/, and refresh the event's README.md index. Safe to re-run: the
        problem.md is regenerated (new hints, solve counts), unchanged files are
        kept, and a changed attachment is saved next to the old one.

        With `start_instance` (the default), a challenge with a per-player
        instance gets it started after the attachments are downloaded, and its
        connection details go into problem.md. A running instance for this
        challenge is reused; one for another challenge is never stopped. Instance
        problems are reported, never fatal to the download. Downloads run one at
        a time.
        """
        async with self._serial_lock():
            return await self._download_one(challenge_id, name, start_instance)

    async def _download_one(
        self, challenge_id: int | None, name: str | None, start_instance: bool
    ) -> dict[str, Any]:
        """download_challenge's work. Callers hold _serial_lock()."""
        cid = await self._resolve_challenge_id(challenge_id, name)
        details = await self.get_challenge(cid)
        event, event_dir = await self._event_workspace()
        now = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
        downloaded_at = now.isoformat().replace("+00:00", "Z")

        state_path = event_dir / STATE_FILE
        state = _load_state(state_path, event)

        category = details.get("category") or "Uncategorized"
        chal_name = details.get("name") or f"Challenge {cid}"
        previous = state["challenges"].get(str(cid))
        if previous and previous.get("folder"):
            rel = Path(previous["folder"])
        else:
            rel = Path(safe_component(category, "Uncategorized")) / safe_component(
                chal_name, f"Challenge {cid}"
            )
            taken = {
                c.get("folder") for k, c in state["challenges"].items() if k != str(cid)
            }
            existing_id = _read_front_matter(event_dir / rel / "problem.md").get(
                "challenge_id"
            )
            if rel.as_posix() in taken or (existing_id not in (None, cid, str(cid))):
                rel = rel.with_name(f"{rel.name} ({cid})")
        chal_dir = event_dir / rel
        files_dir = chal_dir / "files"
        _ensure_inside(chal_dir, event_dir)
        chal_dir.mkdir(parents=True, exist_ok=True)

        known_hashes: dict[str, str] = dict((previous or {}).get("files") or {})
        results = []
        used_names: set[str] = set()
        for index, url in enumerate(details.get("files") or [], start=1):
            fname = _attachment_name(url, index)
            stem, dot, ext = fname.rpartition(".")
            base_stem, suffix = (stem, dot + ext) if dot and stem else (fname, "")
            n = 2
            while fname in used_names:
                fname = f"{base_stem} ({n}){suffix}"
                n += 1
            used_names.add(fname)
            results.append(
                await self._download_attachment(
                    url, files_dir, fname, chal_dir, known_hashes, now
                )
            )

        # After the attachments, so a slow download does not eat instance time.
        instance = None
        if start_instance and _has_instance(details):
            instance = await self._prepare_instance(cid)

        problem_path = chal_dir / "problem.md"
        warnings = []
        target = (
            problem_path if _is_ours(problem_path) else chal_dir / "problem.ctfd.md"
        )
        content = render_problem_md(
            event, details, results, downloaded_at, instance, notes=read_notes(target)
        )
        if _is_ours(problem_path):
            problem_path.write_text(content, encoding="utf-8")
        else:
            problem_path = chal_dir / "problem.ctfd.md"
            problem_path.write_text(content, encoding="utf-8")
            warnings.append(
                "problem.md exists and was not written by ctfd-mcp; wrote problem.ctfd.md instead."
            )

        catalog = await self._catalog_snapshot()
        # Re-read before writing: another agent's server may have saved meanwhile.
        # No await from here to the write, so a flag marked solved meanwhile
        # (mark_solved_locally) cannot be lost.
        state = _load_state(state_path, event)
        if catalog is not None:
            state["catalog"] = catalog
        state["challenges"][str(cid)] = {
            "name": chal_name,
            "category": category,
            "value": details.get("value"),
            "solves": details.get("solves"),
            "solved": bool(details.get("solved")),
            "folder": rel.as_posix(),
            "problem": (rel / problem_path.name).as_posix(),
            "downloaded_at": downloaded_at,
            "files": {r["name"]: r["sha256"] for r in results if r.get("sha256")},
        }
        _write_json(state_path, state)

        index_path = event_dir / "README.md"
        if not _is_ours(index_path):
            index_path = event_dir / "ctfd-index.md"
            warnings.append(
                "README.md exists and was not written by ctfd-mcp; wrote ctfd-index.md instead."
            )
        index_path.write_text(render_event_readme(event, state), encoding="utf-8")

        result: dict[str, Any] = {
            "event": {"name": event.name, "id": event.id, "url": event.url},
            "challenge": {"id": cid, "name": chal_name, "category": category},
            "folder": str(chal_dir),
            "problem_md": str(problem_path),
            "index": str(index_path),
            "files": [
                {
                    k: v
                    for k, v in r.items()
                    if k in ("name", "path", "size", "sha256", "status", "error")
                }
                for r in results
            ],
        }
        if instance is not None:
            result["instance"] = {
                k: v
                for k, v in instance.items()
                if k
                in (
                    "backend",
                    "running",
                    "started",
                    "connection_info",
                    "remaining_seconds",
                    "expires_at",
                    "message",
                    "error",
                )
                and v is not None
            }
        if warnings:
            result["warnings"] = warnings
        return result

    async def _prepare_instance(self, cid: int) -> dict[str, Any]:
        """Reuse or start the instance; problems are returned, never raised."""
        try:
            return await self._start_or_reuse(cid)
        except CTFdClientError as exc:
            return {"running": False, "started": False, "error": str(exc)}

    async def _download_attachment(
        self,
        url: str,
        files_dir: Path,
        fname: str,
        chal_dir: Path,
        known_hashes: dict[str, str],
        now: datetime.datetime,
    ) -> dict[str, Any]:
        """Stream one attachment to files/, never overwriting a different file."""
        limit = int(self.config.max_download_mb * 1024 * 1024)
        tmp = files_dir / f".{fname}.part"
        _ensure_inside(tmp, files_dir)
        files_dir.mkdir(parents=True, exist_ok=True)
        same_origin = _same_origin(url, self.config.base_url)
        try:
            if same_origin:
                size, digest = await _stream_to(self._client, url, tmp, limit)
            else:
                # Other hosts (S3, a CDN) never get CTFd credentials.
                async with httpx.AsyncClient(
                    transport=self._download_transport,
                    follow_redirects=True,
                    timeout=60,
                ) as plain:
                    size, digest = await _stream_to(plain, url, tmp, limit)
        except _TooLarge:
            tmp.unlink(missing_ok=True)
            return {
                "name": fname,
                "status": "skipped",
                "error": f"larger than the max_download_mb setting ({self.config.max_download_mb:g} MB)",
            }
        except (httpx.HTTPError, OSError, CTFdClientError) as exc:
            tmp.unlink(missing_ok=True)
            return {
                "name": fname,
                "status": "failed",
                "error": str(exc) or type(exc).__name__,
            }

        target = files_dir / fname
        status = "downloaded"
        already = next(
            (
                files_dir / name
                for name, sha in known_hashes.items()
                if sha == digest and (files_dir / name).is_file()
            ),
            None,
        )
        if already is not None:
            tmp.unlink(missing_ok=True)
            target, status = already, "unchanged"
        elif target.exists():
            if _sha256(target) == digest:
                tmp.unlink(missing_ok=True)
                status = "unchanged"
            else:
                # Organizers re-uploaded it: keep the old copy, save the new one beside it.
                stem, dot, ext = fname.rpartition(".")
                base_stem, suffix = (stem, dot + ext) if dot and stem else (fname, "")
                target = (
                    files_dir / f"{base_stem} (updated {now:%Y-%m-%d %H%M%S}){suffix}"
                )
                status = "updated"
        if status != "unchanged":
            os.replace(tmp, target)
        return {
            "name": target.name,
            "path": target.relative_to(chal_dir).as_posix(),
            "size": size,
            "sha256": digest,
            "status": status,
        }


async def _stream_to(
    client: httpx.AsyncClient, url: str, tmp: Path, limit: int
) -> tuple[int, str]:
    hasher = hashlib.sha256()
    size = 0
    async with client.stream("GET", url, follow_redirects=True) as response:
        if response.status_code != 200:
            raise CTFdClientError(f"HTTP {response.status_code} downloading attachment")
        declared = response.headers.get("Content-Length")
        if declared and declared.isdigit() and int(declared) > limit:
            raise _TooLarge()
        with tmp.open("wb") as handle:
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > limit:
                    raise _TooLarge()
                hasher.update(chunk)
                handle.write(chunk)
    return size, hasher.hexdigest()


def _sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _ensure_inside(path: Path, root: Path) -> None:
    if not path.resolve().is_relative_to(root.resolve()):
        raise CTFdClientError(f"Refusing to write outside {root}: {path}")


def _load_state(path: Path, event: EventInfo) -> dict[str, Any]:
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        state = {}
    if not isinstance(state.get("challenges"), dict):
        state["challenges"] = {}
    state.update(
        generator=GENERATOR,
        event={"name": event.name, "id": event.id, "url": event.url},
    )
    return state


def _write_json(path: Path, data: dict[str, Any]) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(
        json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    os.replace(tmp, path)
