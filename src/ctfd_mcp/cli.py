"""
The `ctfd-mcp` command.

    ctfd-mcp                 run the MCP server over stdio (what agents start)
    ctfd-mcp login           save credentials for a CTFd in ~/.ctfd-mcp/
    ctfd-mcp logout          delete them
    ctfd-mcp status          check them against CTFd
    ctfd-mcp config [k [v]]  show or change settings
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import logging
import os
import sys
from typing import Any

from .config import (
    SETTING_TYPES,
    Config,
    ConfigError,
    __version__,
    credentials_path,
    delete_credentials,
    load_config,
    load_settings,
    save_credentials,
    save_setting,
    settings_path,
    unset_setting,
    validate_url,
)
from .errors import CTFdClientError, NetworkError

# What `login --from-env` imports from the variables the server used to read.
ENV_SETTINGS = {
    "CTFD_DOWNLOAD_DIR": "download_dir",
    "CTFD_EVENT_NAME": "event_name",
    "CTFD_EVENT_ID": "event_id",
    "CTFD_MAX_DOWNLOAD_MB": "max_download_mb",
    "CTFD_TIMEOUT": "timeout",
    "CTFD_CONNECT_TIMEOUT": "connect_timeout",
    "CTFD_READ_TIMEOUT": "read_timeout",
    "CTFD_USER_AGENT": "user_agent",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ctfd-mcp",
        description="CTFd MCP server. With no command, runs the server over stdio.",
    )
    parser.add_argument(
        "--version", action="version", version=f"ctfd-mcp {__version__}"
    )
    sub = parser.add_subparsers(dest="command", metavar="command")
    sub.add_parser("serve", help="run the MCP server over stdio (the default)")

    login = sub.add_parser(
        "login",
        help="save credentials for a CTFd in ~/.ctfd-mcp/",
        description="Save credentials for one CTFd in ~/.ctfd-mcp/credentials.json "
        "(readable only by you), replacing any previous ones. Secrets are asked for "
        "privately and checked against CTFd before they are saved.",
    )
    login.add_argument("--url", help="the CTFd, e.g. https://ctf.example.com")
    method = login.add_mutually_exclusive_group()
    method.add_argument(
        "--token",
        action="store_true",
        help="log in with an API token from CTFd's Settings > Access Tokens (default)",
    )
    method.add_argument(
        "--session",
        action="store_true",
        help="use the `session` cookie from a browser login, for events without tokens",
    )
    method.add_argument(
        "--username",
        metavar="NAME",
        help="log in with a username; the password is asked for, exchanged for a "
        "session cookie and never saved",
    )
    method.add_argument(
        "--from-env",
        action="store_true",
        help="import CTFD_URL, CTFD_TOKEN / CTFD_SESSION / CTFD_USERNAME+CTFD_PASSWORD "
        "and the CTFD_* settings from the environment (one-time migration)",
    )
    login.add_argument(
        "--stdin",
        action="store_true",
        help="read the token, cookie or password from stdin instead of prompting",
    )
    login.add_argument(
        "--no-verify",
        action="store_true",
        help="save without checking the credentials against CTFd",
    )

    sub.add_parser("logout", help="delete the saved credentials")
    sub.add_parser("status", help="check the saved credentials against CTFd")

    config = sub.add_parser(
        "config",
        help="show or change settings (~/.ctfd-mcp/config.json)",
        description=f"Settings: {', '.join(SETTING_TYPES)}. With no arguments, "
        "shows them; with a key, shows one; with a key and a value, sets it.",
    )
    config.add_argument("key", nargs="?", choices=list(SETTING_TYPES))
    config.add_argument("value", nargs="?")
    config.add_argument("--unset", metavar="KEY", choices=list(SETTING_TYPES))
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command in (None, "serve"):
        from .server import run

        run()
        return 0
    # Importing the package sets up the MCP server's logging; keep httpx's
    # per-request INFO lines out of the command-line output.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    commands = {
        "login": cmd_login,
        "logout": cmd_logout,
        "status": cmd_status,
        "config": cmd_config,
    }
    try:
        return commands[args.command](args)
    except (ConfigError, CTFdClientError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def _ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except EOFError:
        return ""


def _secret(args: argparse.Namespace, prompt: str) -> str:
    value = sys.stdin.readline() if args.stdin else getpass.getpass(prompt)
    value = (value or "").strip()
    if not value:
        raise ConfigError("Nothing entered.")
    return value


async def verify(config: Config) -> dict[str, Any]:
    """check_auth with these credentials."""
    from .ctfd_client import CTFdClient

    client = CTFdClient(config)
    try:
        return await client.check_auth()
    finally:
        await client.aclose()


async def password_session(
    url: str, username: str, password: str
) -> tuple[str, str | None]:
    """Log in with a password once; return the session cookie and CSRF nonce."""
    from .ctfd_client import CTFdClient

    client = CTFdClient(Config(url))
    try:
        return await client.login_with_password(username, password)
    finally:
        await client.aclose()


def _sentence(text: str | None) -> str:
    """`text` ending with a full stop, so messages can be joined after it."""
    text = (text or "").strip()
    return text if text.endswith((".", "!", "?")) else f"{text}."


def _verify_failure(url: str, status: dict[str, Any]) -> str:
    """Why `login` saved nothing, worded for what check_auth found."""
    state, message = status.get("status"), _sentence(status.get("message"))
    if state == "auth_failed":
        return f"CTFd did not accept these credentials: {message} Nothing was saved."
    if state == "unreachable":
        what = f"Could not reach CTFd at {url}"
    elif state == "error":
        what = f"{url} did not answer like a CTFd"
    else:
        what = f"Could not check the credentials ({state})"
    return (
        f"{what}: {message} Nothing was saved. Check the URL, your network and "
        "VPN, or pass --no-verify to save the credentials without checking them."
    )


def cmd_login(args: argparse.Namespace) -> int:
    env = os.environ if args.from_env else {}
    url = validate_url(
        args.url
        or env.get("CTFD_URL")
        or _ask("CTFd URL (e.g. https://ctf.example.com): ")
    )

    if args.from_env:
        if env.get("CTFD_TOKEN"):
            method, secret, username = "token", env["CTFD_TOKEN"], None
        elif env.get("CTFD_SESSION"):
            method, secret, username = "session", env["CTFD_SESSION"], None
        elif env.get("CTFD_USERNAME") and env.get("CTFD_PASSWORD"):
            method, secret, username = (
                "password",
                env["CTFD_PASSWORD"],
                env["CTFD_USERNAME"],
            )
        else:
            raise ConfigError(
                "Nothing to import: set CTFD_TOKEN, CTFD_SESSION or "
                "CTFD_USERNAME and CTFD_PASSWORD."
            )
    elif args.session:
        method, username = "session", None
        secret = _secret(args, "Session cookie (hidden): ")
    elif args.username:
        method, username = "password", args.username
        secret = _secret(args, f"Password for {args.username} (hidden, not saved): ")
    else:
        method, username = "token", None
        secret = _secret(args, "API token from Settings > Access Tokens (hidden): ")

    token = cookie = csrf = None
    if method == "password":
        try:
            cookie, csrf = asyncio.run(password_session(url, username, secret))
        except NetworkError as exc:
            # A password login needs CTFd itself, so --no-verify cannot help here.
            print(
                f"error: Could not reach CTFd at {url}: {_sentence(str(exc))} "
                "Nothing was saved. Check the URL, your network and VPN.",
                file=sys.stderr,
            )
            return 1
    elif method == "session":
        cookie = secret
    else:
        token = secret

    user = None
    if not args.no_verify:
        status = asyncio.run(
            verify(Config(url, token=token, session_cookie=cookie, csrf_token=csrf))
        )
        if status.get("status") != "ok":
            print(f"error: {_verify_failure(url, status)}", file=sys.stderr)
            return 1
        user = status.get("user")

    path = save_credentials(
        url, token=token, session_cookie=cookie, csrf_token=csrf, user=user
    )
    kind = {"token": "API token", "session": "session cookie", "password": "session"}
    print(f"Saved the {kind[method]} for {url} to {path} (readable only by you).")
    if user:
        print(f"Logged in as {user.get('name')}.")
    if method == "password":
        print("Your password was used once and not saved.")
    if args.from_env:
        imported = [key for name, key in ENV_SETTINGS.items() if env.get(name)]
        for name, key in ENV_SETTINGS.items():
            if env.get(name):
                save_setting(key, env[name])
        if imported:
            print(f"Imported settings {', '.join(imported)} into {settings_path()}.")
        print(
            "ctfd-mcp no longer reads CTFD_* variables; you can remove them from your shell profile."
        )
    print("Running ctfd-mcp servers pick this up on their next tool call.")
    return 0


def cmd_logout(args: argparse.Namespace) -> int:
    if delete_credentials():
        print(f"Deleted {credentials_path()}.")
    else:
        print("Not logged in; nothing to delete.")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    config = load_config()
    status = asyncio.run(verify(config))
    shown = {
        k: status.get(k)
        for k in (
            "status",
            "ctfd_url",
            "auth_method",
            "user",
            "team_id",
            "token_expires_in_days",
            "token_warning",
            "message",
        )
        if status.get(k) is not None
    }
    shown["credentials"] = str(credentials_path())
    shown["settings"] = load_settings()
    print(json.dumps(shown, indent=2))
    return 0 if status.get("status") == "ok" else 1


def cmd_config(args: argparse.Namespace) -> int:
    if args.unset:
        unset_setting(args.unset)
        print(f"Unset {args.unset}.")
        return 0
    if args.key and args.value is not None:
        settings = save_setting(args.key, args.value)
        print(f"{args.key} = {settings[args.key]}  ({settings_path()})")
        return 0
    settings = load_settings()
    if args.key:
        print(settings.get(args.key, "(not set)"))
        return 0
    print(json.dumps({"file": str(settings_path()), "settings": settings}, indent=2))
    return 0
