# Contributing

## Setup

This repo uses `uv` and Python 3.13.

```bash
uv sync --group dev
```

## Lint / format

```bash
uv run ruff check .
uv run ruff format .
```

To auto-fix what Ruff can:

```bash
uv run ruff check --fix .
```

## Tests

```bash
uv run pytest
```

All tests are offline: CTFd responses are mocked with `httpx.MockTransport`, so no CTFd or saved credentials are needed. Tests that touch `~/.ctfd-mcp/` point `HOME` at a temporary folder. New tools should get tests in the same style, covering success, auth failures and error mapping in `ctfd_mcp.server`.

Tests are grouped by area:

| File | Covers |
|---|---|
| `tests/conftest.py` | `base_config` and `make_client` fixtures (a client on a mock transport, GET retries without delays) |
| `tests/support.py` | `run()` helper for calling async code |
| `tests/test_auth.py` | token/session auth, the one-time password login (`login_with_password`), CSRF, login redirects, `check_auth` |
| `tests/test_challenges.py` | challenge list/details (attempts, hints), flag submission |
| `tests/test_challenge_activity.py` | `get_challenge_solves`, `get_user_private_submissions`, `get_challenge_solution` |
| `tests/test_hints.py` | `get_challenge_hints`, `get_hint` |
| `tests/test_notifications.py` | `get_notification_list` |
| `tests/test_scoreboard.py` | `get_scoreboard_list` (your position), `get_scoreboard_detail`, `my_progress` |
| `tests/test_downloads.py` | `download_challenge` workspace, re-downloads, safe paths, the Notes section, instance start during download, one-at-a-time downloads, `get_new_challenges` / `fetch_new_challenges` / `download_all_challenges`, `fetch_challenge_hints`, download status in the challenge list |
| `tests/test_containers.py` | ctfd-whale (legacy API), ctfd-owl and k8s start/stop flows |
| `tests/test_instances.py` | instance status, start (reusing a running instance), extend and stop for each plugin, challenges without an instance, `list_active_instances`, `extend_all_active_instances` |
| `tests/test_http.py` | error mapping, trimmed error bodies, GET retries |
| `tests/test_server.py` | MCP tool wrappers, error formatting, the challenge resource, read-only / side-effect wording in tool descriptions |
| `tests/test_config.py` | credentials and settings in `~/.ctfd-mcp/` (permissions, validation, env vars ignored) |
| `tests/test_cli.py` | `ctfd-mcp login` / `logout` / `status` / `config` and their messages, and the server picking up a new login without cutting off a running download |
| `tests/test_docs.py` | README and CONTRIBUTING against the code: tools and parameters, read-only wording, settings, `login` options, section links, file tables |

## Code layout

| Module | Contents |
|---|---|
| `ctfd_mcp/server.py` | MCP tools and resources (FastMCP) |
| `ctfd_mcp/ctfd_client.py` | `CTFdClient`: auth, requests and the challenge/scoreboard API |
| `ctfd_mcp/containers.py` | instance backends, mixed into `CTFdClient` |
| `ctfd_mcp/downloads.py` | `download_challenge` and the problem.md / README.md rendering, mixed into `CTFdClient` |
| `ctfd_mcp/responses.py` | reading and classifying CTFd responses (`_raise_for_status`, ...) |
| `ctfd_mcp/errors.py` | exceptions |
| `ctfd_mcp/config.py` | credentials and settings in `~/.ctfd-mcp/` |
| `ctfd_mcp/cli.py` | the `ctfd-mcp` command: runs the server, `login`, `logout`, `status`, `config` |
| `ctfd_mcp/main.py`, `ctfd_mcp/__main__.py` | entry points (`ctfd-mcp`, `python -m ctfd_mcp`), both calling `cli.main` |

## Pre-commit

```bash
uv run pre-commit install
uv run pre-commit run --all-files
```
