from pathlib import Path

import pytest

from ctfd_mcp.config import DEFAULT_USER_AGENT, ConfigError, _parse_timeout, load_config


def _load_with_env(monkeypatch: pytest.MonkeyPatch, env: dict[str, str]):
    monkeypatch.setattr("ctfd_mcp.config.load_dotenv", lambda: None)
    for key in (
        "CTFD_URL",
        "CTFD_TOKEN",
        "CTFD_SESSION",
        "CTFD_CSRF_TOKEN",
        "CTFD_USERNAME",
        "CTFD_PASSWORD",
        "CTFD_TIMEOUT",
        "CTFD_CONNECT_TIMEOUT",
        "CTFD_READ_TIMEOUT",
        "CTFD_USER_AGENT",
    ):
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    return load_config()


def test_username_password_take_priority(monkeypatch: pytest.MonkeyPatch):
    cfg = _load_with_env(
        monkeypatch,
        {
            "CTFD_URL": "https://ctfd.example.com",
            "CTFD_USERNAME": "user1",
            "CTFD_PASSWORD": "pw1",
            "CTFD_TOKEN": "token-should-be-ignored",
            "CTFD_SESSION": "session-should-be-ignored",
            "CTFD_CSRF_TOKEN": "csrf-should-be-ignored",
        },
    )
    assert cfg.username == "user1"
    assert cfg.password == "pw1"
    assert cfg.token is None
    assert cfg.session_cookie is None
    assert cfg.csrf_token is None


def test_token_beats_session_cookie(monkeypatch: pytest.MonkeyPatch):
    cfg = _load_with_env(
        monkeypatch,
        {
            "CTFD_URL": "https://ctfd.example.com",
            "CTFD_TOKEN": "use-this-token",
            "CTFD_SESSION": "drop-this-session",
            "CTFD_CSRF_TOKEN": "csrf-should-be-ignored",
        },
    )
    assert cfg.token == "use-this-token"
    assert cfg.session_cookie is None
    assert cfg.csrf_token is None


def test_session_cookie_when_no_other_creds(monkeypatch: pytest.MonkeyPatch):
    cfg = _load_with_env(
        monkeypatch,
        {
            "CTFD_URL": "https://ctfd.example.com",
            "CTFD_SESSION": "session-only",
        },
    )
    assert cfg.session_cookie == "session-only"
    assert cfg.token is None
    assert cfg.username is None
    assert cfg.password is None


def test_missing_base_url(monkeypatch: pytest.MonkeyPatch):
    with pytest.raises(ConfigError, match="CTFD_URL is not set"):
        _load_with_env(
            monkeypatch,
            {
                "CTFD_TOKEN": "token",
            },
        )


def test_missing_creds(monkeypatch: pytest.MonkeyPatch):
    with pytest.raises(ConfigError, match="Set CTFD_TOKEN"):
        _load_with_env(
            monkeypatch,
            {
                "CTFD_URL": "https://ctfd.example.com",
            },
        )


def test_invalid_url(monkeypatch: pytest.MonkeyPatch):
    with pytest.raises(ConfigError, match="CTFD_URL must be a full URL"):
        _load_with_env(
            monkeypatch,
            {
                "CTFD_URL": "ctfd.example.com",
                "CTFD_TOKEN": "token",
            },
        )


def test_parse_timeout_valid(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("CTFD_TIMEOUT", "12.5")
    assert _parse_timeout("CTFD_TIMEOUT") == 12.5


def test_parse_timeout_invalid(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("CTFD_TIMEOUT", "nope")
    with pytest.raises(ConfigError, match="CTFD_TIMEOUT must be a number"):
        _parse_timeout("CTFD_TIMEOUT")


def test_auth_header(monkeypatch: pytest.MonkeyPatch):
    cfg = _load_with_env(
        monkeypatch,
        {
            "CTFD_URL": "https://ctfd.example.com",
            "CTFD_TOKEN": "token",
        },
    )
    assert cfg.auth_header == {"Authorization": "Token token"}


def test_user_agent_default(monkeypatch: pytest.MonkeyPatch):
    cfg = _load_with_env(
        monkeypatch,
        {
            "CTFD_URL": "https://ctfd.example.com",
            "CTFD_TOKEN": "token",
        },
    )
    assert cfg.user_agent == DEFAULT_USER_AGENT


def test_user_agent_override(monkeypatch: pytest.MonkeyPatch):
    cfg = _load_with_env(
        monkeypatch,
        {
            "CTFD_URL": "https://ctfd.example.com",
            "CTFD_TOKEN": "token",
            "CTFD_USER_AGENT": " custom-agent/1.0 ",
        },
    )
    assert cfg.user_agent == "custom-agent/1.0"


def test_download_settings_defaults_and_overrides(monkeypatch, tmp_path):
    monkeypatch.setattr("ctfd_mcp.config.load_dotenv", lambda: None)
    for key in (
        "CTFD_DOWNLOAD_DIR",
        "CTFD_EVENT_NAME",
        "CTFD_EVENT_ID",
        "CTFD_MAX_DOWNLOAD_MB",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("CTFD_URL", "https://ctfd.example.com")
    monkeypatch.setenv("CTFD_TOKEN", "t")

    cfg = load_config()
    assert cfg.download_dir == Path.home() / "ctfd-downloads"
    assert cfg.event_name is None and cfg.event_id is None
    assert cfg.max_download_mb == 500.0

    monkeypatch.setenv("CTFD_DOWNLOAD_DIR", str(tmp_path))
    monkeypatch.setenv("CTFD_EVENT_NAME", " BSides 2026 ")
    monkeypatch.setenv("CTFD_EVENT_ID", "ctftime-1234")
    monkeypatch.setenv("CTFD_MAX_DOWNLOAD_MB", "50")
    cfg = load_config()
    assert cfg.download_dir == tmp_path
    assert (cfg.event_name, cfg.event_id, cfg.max_download_mb) == (
        "BSides 2026",
        "ctftime-1234",
        50.0,
    )


@pytest.mark.parametrize("value", ["lots", "0", "-5"])
def test_invalid_max_download_mb(monkeypatch, value):
    monkeypatch.setattr("ctfd_mcp.config.load_dotenv", lambda: None)
    monkeypatch.setenv("CTFD_URL", "https://ctfd.example.com")
    monkeypatch.setenv("CTFD_TOKEN", "t")
    monkeypatch.setenv("CTFD_MAX_DOWNLOAD_MB", value)
    with pytest.raises(ConfigError, match="CTFD_MAX_DOWNLOAD_MB"):
        load_config()
