"""Shared fixtures: a CTFdClient wired to an httpx.MockTransport."""

import httpx
import pytest
from support import run

from ctfd_mcp.config import Config
from ctfd_mcp.ctfd_client import CTFdClient


@pytest.fixture(autouse=True)
def isolated_home(monkeypatch, tmp_path_factory):
    """No test reads or writes the real ~/.ctfd-mcp/ or ~/GitHub."""
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    return home


@pytest.fixture
def base_config():
    return Config(base_url="https://ctfd.example.com", token="test-token")


@pytest.fixture
def make_client(base_config):
    def _make(transport: httpx.MockTransport, config: Config | None = None):
        cfg = config or base_config
        client = CTFdClient(cfg, timeout=None)
        run(client._client.aclose())
        client._client = httpx.AsyncClient(
            base_url=cfg.base_url,
            headers=client._client.headers,
            cookies=client._client.cookies,
            transport=transport,
            follow_redirects=True,
            http2=False,
        )
        client._get_retry_delays = (0, 0)  # keep GET retries, skip the waiting
        return client

    return _make
