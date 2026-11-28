"""Helpers for reading and classifying CTFd HTTP responses."""

from __future__ import annotations

from html import unescape
from html.parser import HTMLParser
from typing import Any

import httpx

from .errors import (
    AuthError,
    CTFdClientError,
    ForbiddenError,
    NotFoundError,
    RateLimitError,
)

# Default werkzeug/flask-restx descriptions for 401/403/404: they carry no
# information from CTFd itself, so they are left out of error messages.
_BOILERPLATE_PREFIXES = (
    "The server could not verify that you are authorized",
    "You don't have the permission to access the requested resource",
    "The requested URL was not found on the server",
)


class _HTMLToTextParser(HTMLParser):
    """Lightweight HTML -> text converter to keep responses chat-friendly."""

    def __init__(self):
        super().__init__()
        self._parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str]]):
        if tag in {"p", "div", "br", "li"}:
            self._parts.append("\n")

    def handle_endtag(self, tag: str):
        if tag in {"p", "div", "li"}:
            self._parts.append("\n")

    def handle_data(self, data: str):
        self._parts.append(data)

    def get_text(self) -> str:
        text = unescape("".join(self._parts))
        # Collapse excessive blank lines but keep intentional spacing.
        lines = [line.strip() for line in text.splitlines()]
        return "\n".join([line for line in lines if line])


def _html_to_text(value: str) -> str:
    parser = _HTMLToTextParser()
    parser.feed(value)
    return parser.get_text().strip()


def _truncate(text: str, limit: int) -> str:
    text = text.strip()
    return text if len(text) <= limit else text[:limit].rstrip() + "…"


def _is_login_url(url: httpx.URL | str) -> bool:
    return httpx.URL(str(url)).path.rstrip("/").endswith("/login")


def _redirected_to_login(response: httpx.Response) -> bool:
    """True when CTFd sent the request to its login page (expired/rejected auth)."""
    if 300 <= response.status_code < 400:
        location = response.headers.get("Location")
        return bool(location) and _is_login_url(location)
    return bool(response.history) and _is_login_url(response.url)


def _json_body(response: httpx.Response) -> dict[str, Any] | None:
    try:
        body = response.json()
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


def _body_message(body: dict[str, Any]) -> str | None:
    """
    CTFd's explanation inside a JSON body: data.message, message, or the first
    entry of an `errors` dict ({"errors": {"requirements": ["..."]}}).
    """
    data = body.get("data")
    if isinstance(data, dict) and data.get("message"):
        return str(data["message"])
    if body.get("message"):
        return str(body["message"])
    if body.get("msg"):  # ctfd-whale (glzjin) and ctfd-owl
        return str(body["msg"])
    errors = body.get("errors")
    if isinstance(errors, dict):
        for value in errors.values():
            if isinstance(value, list) and value:
                return str(value[0])
            if isinstance(value, str) and value:
                return value
    return None


def _json_message(response: httpx.Response) -> str | None:
    """CTFd's own explanation from a JSON error body, if it sent one."""
    body = _json_body(response)
    if body is None:
        return None
    message = _body_message(body)
    if not message or message.startswith(_BOILERPLATE_PREFIXES):
        return None
    return _truncate(message, 300)


def _said(message: str | None) -> str:
    return f" CTFd said: {message}" if message else ""


def _raise_for_status(response: httpx.Response) -> None:
    """
    Map a CTFd error response to a client exception; return for anything else.

    Shared by every request path (including the k8s backend), so expired
    tokens, login redirects and oversized error pages read the same everywhere.
    Other redirects are left to the caller, since some endpoints answer
    successful form posts with a redirect.
    """
    if _redirected_to_login(response):
        raise AuthError(
            "CTFd redirected to its login page (/login): the session has expired "
            "or the credentials were rejected. Log in again with `ctfd-mcp login`."
        )
    if response.status_code in (401, 403):
        if "expired" in (response.text or "").lower():
            # CTFd: abort(401, "Your access token has expired")
            raise AuthError(
                "CTFd reports the credentials have expired. Generate a new "
                "token in CTFd under Settings > Access Tokens and save it with "
                "`ctfd-mcp login`."
            )
        message = _json_message(response)
        if response.status_code == 403 and message:
            # A stated reason ("MCP CTF has ended", "Challenge is locked") means
            # CTFd understood who we are and refused anyway.
            raise ForbiddenError(f"CTFd refused the request: {message}")
        raise AuthError(
            "Unauthorized. Check the saved token (`ctfd-mcp login`)." + _said(message)
        )
    if response.status_code == 404:
        raise NotFoundError("Resource not found." + _said(_json_message(response)))
    if response.status_code == 429:
        raise RateLimitError(
            "Rate limit reached. Retry later." + _said(_json_message(response)),
            retry_after=response.headers.get("Retry-After"),
        )
    if response.status_code >= 400:
        raise CTFdClientError(
            f"CTFd error {response.status_code}: {_error_detail(response)}"
        )


def _error_detail(response: httpx.Response, limit: int = 500) -> str:
    """Short description of an error body: CTFd's message, or trimmed page text."""
    message = _json_message(response)
    if message:
        return message
    text = response.text or ""
    if "html" in (response.headers.get("Content-Type") or "").lower():
        text = _html_to_text(text)
    return _truncate(text, limit) if text.strip() else "<empty>"


def _soft_status_payload(
    response: httpx.Response, allow_message_only: bool
) -> dict[str, Any] | None:
    """
    Turn CTFd's 403/429 flag-attempt answers into a normal payload.

    CTFd returns {"data": {"status": "paused" | "ratelimited" | ...}} with 403
    or 429, flask-restx turns abort(403, "CTF has ended") into {"message": ...},
    and some endpoints send {"errors": {...}}. The bare-message forms are only
    accepted when
    `allow_message_only` is set, because a CSRF failure can look the same.
    Anything else (an HTML error page, say) returns None so the usual error
    handling applies.
    """
    body = _json_body(response)
    if body is None:
        return None
    data = body.get("data")
    if isinstance(data, dict) and data.get("status"):
        payload: dict[str, Any] = {
            "data": {"status": data["status"], "message": data.get("message")}
        }
    elif allow_message_only and _body_message(body):
        status = "ratelimited" if response.status_code == 429 else "forbidden"
        payload = {"data": {"status": status, "message": _body_message(body)}}
    else:
        return None
    retry_after = response.headers.get("Retry-After")
    if retry_after:
        payload["_retry_after"] = retry_after
    return payload
