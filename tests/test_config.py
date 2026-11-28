"""Saved credentials and settings in ~/.ctfd-mcp/ (no environment variables)."""

import json
import os
import stat
from pathlib import Path

import pytest

from ctfd_mcp.config import (
    NOT_LOGGED_IN,
    ConfigError,
    credentials_path,
    load_config,
    load_settings,
    save_credentials,
    save_setting,
    settings_path,
    store_stamp,
    unset_setting,
)


@pytest.fixture(autouse=True)
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    for name in [k for k in os.environ if k.startswith("CTFD_")]:
        monkeypatch.delenv(name)
    return tmp_path


def test_not_logged_in(home):
    with pytest.raises(ConfigError, match="run `ctfd-mcp login`"):
        load_config()
    assert NOT_LOGGED_IN.startswith("Not logged in")


def test_environment_variables_are_ignored(monkeypatch):
    monkeypatch.setenv("CTFD_URL", "https://ctf.example.com")
    monkeypatch.setenv("CTFD_TOKEN", "env-token")
    with pytest.raises(ConfigError, match="Not logged in"):
        load_config()


def test_token_credentials(home):
    path = save_credentials(
        "https://ctf.example.com/", token=" tok ", user={"id": 2, "name": "alice"}
    )
    assert path == home / ".ctfd-mcp" / "credentials.json"
    data = json.loads(path.read_text())
    assert data["url"] == "https://ctf.example.com"
    assert data["token"] == "tok"
    assert data["user"] == {"id": 2, "name": "alice"}
    assert data["saved_at"].endswith("Z")

    cfg = load_config()
    assert (cfg.base_url, cfg.token, cfg.session_cookie) == (
        "https://ctf.example.com",
        "tok",
        None,
    )
    assert cfg.auth_header == {"Authorization": "Token tok"}
    assert cfg.download_dir == home / "GitHub"
    assert cfg.max_download_mb == 500.0
    assert cfg.user_agent.startswith("ctfd-mcp/")


def test_session_credentials(home):
    save_credentials("https://ctf.example.com", session_cookie="sess", csrf_token="n1")
    cfg = load_config()
    assert (cfg.token, cfg.session_cookie, cfg.csrf_token) == (None, "sess", "n1")


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_credentials_are_owner_only(home):
    path = save_credentials("https://ctf.example.com", token="tok")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert not list(path.parent.glob(".*.tmp"))  # atomic write left nothing behind


def test_saving_replaces_the_previous_event(home):
    save_credentials("https://old.example.com", session_cookie="old", csrf_token="n")
    save_credentials("https://new.example.com", token="new")
    data = json.loads(credentials_path().read_text())
    assert data["url"] == "https://new.example.com"
    assert "session" not in data and "csrf_token" not in data


@pytest.mark.parametrize(
    "kwargs", [{}, {"token": "t", "session_cookie": "s"}], ids=["none", "both"]
)
def test_save_needs_exactly_one_secret(kwargs):
    with pytest.raises(ConfigError, match="exactly one"):
        save_credentials("https://ctf.example.com", **kwargs)


@pytest.mark.parametrize("url", ["ctf.example.com", "ftp://ctf.example.com", ""])
def test_bad_urls(url):
    with pytest.raises(ConfigError, match="Not a CTFd URL"):
        save_credentials(url, token="t")


def test_broken_credentials_file(home):
    credentials_path().parent.mkdir()
    credentials_path().write_text("{not json")
    with pytest.raises(ConfigError, match="not valid JSON"):
        load_config()
    credentials_path().write_text(json.dumps({"url": "https://ctf.example.com"}))
    with pytest.raises(ConfigError, match="no token or session"):
        load_config()


def test_settings(home):
    save_credentials("https://ctf.example.com", token="tok")
    save_setting("download_dir", "~/ctf")
    save_setting("max_download_mb", "50")
    save_setting("timeout", 30)
    save_setting("event_name", "BSides 2026")

    cfg = load_config()
    assert cfg.download_dir == home / "ctf"
    assert cfg.max_download_mb == 50.0
    assert cfg.total_timeout == 30.0
    assert cfg.event_name == "BSides 2026"
    assert load_settings()["max_download_mb"] == 50.0

    unset_setting("download_dir")
    assert load_config().download_dir == home / "GitHub"


@pytest.mark.parametrize(
    "key,value,message",
    [
        ("max_download_mb", "lots", "must be a number"),
        ("timeout", "0", "greater than 0"),
        ("event_name", "  ", "must not be empty"),
        ("colour", "blue", "Unknown setting"),
    ],
)
def test_invalid_settings(key, value, message):
    with pytest.raises(ConfigError, match=message):
        save_setting(key, value)


def test_bad_settings_file_names_the_file(home):
    settings_path().parent.mkdir()
    settings_path().write_text(json.dumps({"max_download_mb": -1}))
    save_credentials("https://ctf.example.com", token="tok")
    with pytest.raises(ConfigError, match="config.json"):
        load_config()


def test_store_stamp_changes_on_login(home):
    before = store_stamp()
    save_credentials("https://ctf.example.com", token="tok")
    after = store_stamp()
    assert before == (None, None)
    assert after[0] is not None and after != before
    assert isinstance(Path(credentials_path()), Path)
