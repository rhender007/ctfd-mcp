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

All tests are offline: CTFd responses are mocked with `httpx.MockTransport`, so no `CTFD_URL` or credentials are needed. New tools should get tests in the same style, covering success, auth failures and error mapping in `ctfd_mcp.server`.

## Pre-commit

```bash
uv run pre-commit install
uv run pre-commit run --all-files
```
