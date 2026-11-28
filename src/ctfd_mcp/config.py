"""
Saved credentials and settings, kept in ~/.ctfd-mcp/ like the rangesio and
metactf toolkits keep theirs (~/.rangesio-mcp/, ~/.metactf-mcp/):

    ~/.ctfd-mcp/credentials.json   CTFd URL plus an API token or session cookie
                                   (owner-only, written by `ctfd-mcp login`)
    ~/.ctfd-mcp/config.json        optional settings (`ctfd-mcp config`)

Environment variables are not read. Passwords are never stored: a
username/password login is exchanged for a session cookie.
"""

from __future__ import annotations

import datetime
import json
import os
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _distribution_version
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


def _package_version() -> str:
    """The installed version (pyproject.toml's, as of the last install)."""
    try:
        return _distribution_version("ctfd-mcp")
    except PackageNotFoundError:
        return "0+unknown"


__version__ = _package_version()
DEFAULT_USER_AGENT = f"ctfd-mcp/{__version__}"
STORE_DIRNAME = ".ctfd-mcp"
CREDENTIALS_FILE = "credentials.json"
SETTINGS_FILE = "config.json"

# Settings `ctfd-mcp config` accepts, with their types.
SETTING_TYPES: dict[str, type] = {
    "download_dir": str,
    "event_name": str,
    "event_id": str,
    "max_download_mb": float,
    "timeout": float,
    "connect_timeout": float,
    "read_timeout": float,
    "user_agent": str,
}
NOT_LOGGED_IN = "Not logged in to a CTFd: run `ctfd-mcp login` in a terminal."


class ConfigError(Exception):
    """Raised when configuration is missing or invalid."""


@dataclass
class Config:
    base_url: str
    token: str | None = None
    session_cookie: str | None = None
    csrf_token: str | None = None
    total_timeout: float | None = None
    connect_timeout: float | None = None
    read_timeout: float | None = None
    user_agent: str | None = None
    # download_challenge: workspace root, event naming, per-file size cap.
    download_dir: Path | None = None
    event_name: str | None = None
    event_id: str | None = None
    max_download_mb: float = 500.0

    @property
    def auth_header(self) -> dict[str, str]:
        return {"Authorization": f"Token {self.token}"} if self.token else {}


def store_dir() -> Path:
    return Path.home() / STORE_DIRNAME


def credentials_path() -> Path:
    return store_dir() / CREDENTIALS_FILE


def settings_path() -> Path:
    return store_dir() / SETTINGS_FILE


def validate_url(url: str) -> str:
    url = (url or "").strip().rstrip("/")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ConfigError(
            f"Not a CTFd URL: {url!r} (expected e.g. https://ctf.example.com)."
        )
    return url


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ConfigError(f"Cannot read {path}: {exc}") from exc
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ConfigError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path} should hold a JSON object.")
    return data


def _write_private(path: Path, data: dict[str, Any]) -> None:
    """Atomically write owner-only JSON inside an owner-only ~/.ctfd-mcp/."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(path.parent, 0o700)
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(data, indent=2) + "\n")
    if os.name != "nt":
        os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def coerce_setting(key: str, value: Any) -> Any:
    kind = SETTING_TYPES.get(key)
    if kind is None:
        raise ConfigError(
            f"Unknown setting {key!r}; known: {', '.join(SETTING_TYPES)}."
        )
    if kind is float:
        try:
            number = float(value)
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"{key} must be a number.") from exc
        if number <= 0:
            raise ConfigError(f"{key} must be greater than 0.")
        return number
    text = str(value).strip()
    if not text:
        raise ConfigError(f"{key} must not be empty.")
    return text


def load_settings() -> dict[str, Any]:
    """Settings from ~/.ctfd-mcp/config.json, type-checked ({} if none)."""
    data = _read_json(settings_path()) or {}
    try:
        return {key: coerce_setting(key, value) for key, value in data.items()}
    except ConfigError as exc:
        raise ConfigError(f"{settings_path()}: {exc}") from exc


def save_setting(key: str, value: Any) -> dict[str, Any]:
    settings = load_settings()
    settings[key] = coerce_setting(key, value)
    _write_private(settings_path(), settings)
    return settings


def unset_setting(key: str) -> dict[str, Any]:
    if key not in SETTING_TYPES:
        raise ConfigError(
            f"Unknown setting {key!r}; known: {', '.join(SETTING_TYPES)}."
        )
    settings = load_settings()
    settings.pop(key, None)
    _write_private(settings_path(), settings)
    return settings


def save_credentials(
    url: str,
    *,
    token: str | None = None,
    session_cookie: str | None = None,
    csrf_token: str | None = None,
    user: dict[str, Any] | None = None,
) -> Path:
    """Save the credentials for one CTFd, replacing any previous ones."""
    if bool(token) == bool(session_cookie):
        raise ConfigError("Save exactly one of an API token or a session cookie.")
    data: dict[str, Any] = {"url": validate_url(url)}
    if token:
        data["token"] = token.strip()
    else:
        data["session"] = session_cookie.strip()
        if csrf_token:
            data["csrf_token"] = csrf_token.strip()
    if user:
        data["user"] = {
            k: user.get(k) for k in ("id", "name") if user.get(k) is not None
        }
    saved_at = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
    data["saved_at"] = saved_at.isoformat().replace("+00:00", "Z")
    path = credentials_path()
    _write_private(path, data)
    return path


def delete_credentials() -> bool:
    try:
        credentials_path().unlink()
    except FileNotFoundError:
        return False
    return True


def store_stamp() -> tuple[int | None, int | None]:
    """Modification times of the two files, to notice a new login or setting."""

    def mtime(path: Path) -> int | None:
        try:
            return path.stat().st_mtime_ns
        except OSError:
            return None

    return mtime(credentials_path()), mtime(settings_path())


def load_config() -> Config:
    """Config from ~/.ctfd-mcp/credentials.json and ~/.ctfd-mcp/config.json."""
    creds = _read_json(credentials_path())
    if creds is None:
        raise ConfigError(NOT_LOGGED_IN)
    url = validate_url(str(creds.get("url") or ""))
    token = (creds.get("token") or "").strip() or None
    session = (creds.get("session") or "").strip() or None
    if not token and not session:
        raise ConfigError(
            f"{credentials_path()} has no token or session. {NOT_LOGGED_IN}"
        )

    settings = load_settings()
    download_dir = settings.get("download_dir")
    return Config(
        url,
        token=token,
        session_cookie=None if token else session,
        csrf_token=None if token else ((creds.get("csrf_token") or "").strip() or None),
        total_timeout=settings.get("timeout"),
        connect_timeout=settings.get("connect_timeout"),
        read_timeout=settings.get("read_timeout"),
        user_agent=settings.get("user_agent") or DEFAULT_USER_AGENT,
        download_dir=Path(download_dir).expanduser()
        if download_dir
        else Path.home() / "GitHub",
        event_name=settings.get("event_name"),
        event_id=settings.get("event_id"),
        max_download_mb=settings.get("max_download_mb", 500.0),
    )
