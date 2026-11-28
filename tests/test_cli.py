"""The ctfd-mcp command: login / logout / status / config, and the server's reload."""

import io
import json
import os

import pytest
from support import run

from ctfd_mcp import cli, server
from ctfd_mcp.config import (
    ConfigError,
    credentials_path,
    load_config,
    save_credentials,
    settings_path,
)


@pytest.fixture(autouse=True)
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    for name in [k for k in os.environ if k.startswith("CTFD_")]:
        monkeypatch.delenv(name)
    return tmp_path


@pytest.fixture
def verify_ok(monkeypatch):
    seen = []

    async def fake_verify(config):
        seen.append(config)
        return {"status": "ok", "user": {"id": 2, "name": "alice"}}

    monkeypatch.setattr(cli, "verify", fake_verify)
    return seen


def _stdin(monkeypatch, text):
    monkeypatch.setattr("sys.stdin", io.StringIO(text))


def test_no_command_runs_the_server():
    assert cli.build_parser().parse_args([]).command is None


def test_login_with_a_token(monkeypatch, capsys, verify_ok):
    _stdin(monkeypatch, "secret-token\n")
    code = cli.main(["login", "--url", "https://ctf.example.com/", "--stdin"])

    out = capsys.readouterr().out
    assert code == 0
    assert "Logged in as alice" in out
    assert "secret-token" not in out
    assert verify_ok[0].token == "secret-token"
    saved = json.loads(credentials_path().read_text())
    assert saved["token"] == "secret-token"
    assert saved["user"] == {"id": 2, "name": "alice"}
    assert load_config().base_url == "https://ctf.example.com"


def test_login_prompts_privately(monkeypatch, verify_ok):
    asked = []
    monkeypatch.setattr(
        cli.getpass, "getpass", lambda prompt: asked.append(prompt) or "tok"
    )
    monkeypatch.setattr("builtins.input", lambda prompt: "https://ctf.example.com")
    assert cli.main(["login"]) == 0
    assert "API token" in asked[0]


def test_rejected_credentials_are_not_saved(monkeypatch, capsys):
    async def fake_verify(config):
        return {"status": "auth_failed", "message": "Your access token is invalid"}

    monkeypatch.setattr(cli, "verify", fake_verify)
    _stdin(monkeypatch, "bad\n")
    code = cli.main(["login", "--url", "https://ctf.example.com", "--stdin"])

    assert code == 1
    assert "Nothing was saved" in capsys.readouterr().err
    assert not credentials_path().exists()


def test_login_with_a_password_saves_only_a_session(monkeypatch, capsys, verify_ok):
    async def fake_session(url, username, password):
        assert (username, password) == ("alice", "hunter2")
        return "session-cookie", "nonce-1"

    monkeypatch.setattr(cli, "password_session", fake_session)
    _stdin(monkeypatch, "hunter2\n")
    code = cli.main(
        ["login", "--url", "https://ctf.example.com", "--username", "alice", "--stdin"]
    )

    assert code == 0
    text = credentials_path().read_text()
    assert "hunter2" not in text
    saved = json.loads(text)
    assert saved["session"] == "session-cookie" and saved["csrf_token"] == "nonce-1"
    assert "not saved" in capsys.readouterr().out


def test_login_from_env_imports_credentials_and_settings(
    monkeypatch, capsys, verify_ok
):
    monkeypatch.setenv("CTFD_URL", "https://ctf.example.com")
    monkeypatch.setenv("CTFD_TOKEN", "env-token")
    monkeypatch.setenv("CTFD_DOWNLOAD_DIR", "/tmp/ctf")
    monkeypatch.setenv("CTFD_MAX_DOWNLOAD_MB", "100")

    assert cli.main(["login", "--from-env"]) == 0
    assert json.loads(credentials_path().read_text())["token"] == "env-token"
    settings = json.loads(settings_path().read_text())
    assert settings == {"download_dir": "/tmp/ctf", "max_download_mb": 100.0}
    out = capsys.readouterr().out
    assert "remove them from your shell profile" in out
    assert "env-token" not in out


def test_login_from_env_with_nothing_set(capsys):
    assert cli.main(["login", "--from-env", "--url", "https://ctf.example.com"]) == 1
    assert "Nothing to import" in capsys.readouterr().err


def test_login_bad_url(capsys):
    assert cli.main(["login", "--url", "ctf.example.com", "--no-verify"]) == 1
    assert "Not a CTFd URL" in capsys.readouterr().err


def test_logout(capsys):
    save_credentials("https://ctf.example.com", token="tok")
    assert cli.main(["logout"]) == 0
    assert not credentials_path().exists()
    assert cli.main(["logout"]) == 0
    assert "nothing to delete" in capsys.readouterr().out


def test_status(monkeypatch, capsys):
    save_credentials("https://ctf.example.com", token="tok")

    async def fake_verify(config):
        return {"status": "ok", "ctfd_url": config.base_url, "user": {"name": "alice"}}

    monkeypatch.setattr(cli, "verify", fake_verify)
    assert cli.main(["status"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["status"] == "ok"
    assert shown["credentials"] == str(credentials_path())
    assert "tok" not in json.dumps(shown)


def test_status_not_logged_in(capsys):
    assert cli.main(["status"]) == 1
    assert "ctfd-mcp login" in capsys.readouterr().err


def test_config_set_show_unset(capsys):
    assert cli.main(["config", "download_dir", "~/ctf"]) == 0
    assert cli.main(["config", "download_dir"]) == 0
    assert cli.main(["config", "--unset", "download_dir"]) == 0
    assert cli.main(["config"]) == 0
    out = capsys.readouterr().out
    assert "download_dir = ~/ctf" in out
    assert json.loads(out[out.index("{") :])["settings"] == {}


def test_config_rejects_bad_values(capsys):
    assert cli.main(["config", "max_download_mb", "lots"]) == 1
    assert "must be a number" in capsys.readouterr().err


def test_server_picks_up_a_new_login(monkeypatch):
    monkeypatch.setattr(server, "_client", None)
    monkeypatch.setattr(server, "_client_stamp", None)
    save_credentials("https://first.example.com", token="one")
    first = run(server._get_client())
    assert run(server._get_client()) is first  # unchanged: same client

    save_credentials("https://second.example.com", token="two")
    path = credentials_path()
    os.utime(path, ns=(path.stat().st_atime_ns, path.stat().st_mtime_ns + 10_000_000))
    second = run(server._get_client())

    assert second is not first
    assert second.config.base_url == "https://second.example.com"
    # The old client may still be mid-download: kept open, sharing its lock.
    assert not first._client.is_closed
    assert second._serial_lock() is first._serial_lock()
    run(server._close_client())
    assert first._client.is_closed and second._client.is_closed


def test_logout_while_running_reports_not_logged_in(monkeypatch):
    monkeypatch.setattr(server, "_client", None)
    monkeypatch.setattr(server, "_client_stamp", None)
    save_credentials("https://first.example.com", token="one")
    run(server._get_client())
    credentials_path().unlink()
    with pytest.raises(ConfigError, match="Not logged in"):
        run(server._get_client())
    run(server._close_client())


@pytest.mark.parametrize(
    "status,expected",
    [
        ("unreachable", "Could not reach CTFd at https://ctf.example.com"),
        ("error", "https://ctf.example.com did not answer like a CTFd"),
    ],
)
def test_login_explains_why_it_could_not_verify(monkeypatch, capsys, status, expected):
    async def fake_verify(config):
        return {"status": status, "message": "Network error talking to CTFd."}

    monkeypatch.setattr(cli, "verify", fake_verify)
    _stdin(monkeypatch, "tok\n")
    assert cli.main(["login", "--url", "https://ctf.example.com", "--stdin"]) == 1
    err = capsys.readouterr().err
    assert expected in err and "--no-verify" in err and "Nothing was saved" in err
    assert "did not accept" not in err
    assert not credentials_path().exists()


def test_password_login_unreachable_explains(monkeypatch, capsys):
    from ctfd_mcp.errors import NetworkError

    async def unreachable(url, username, password):
        raise NetworkError("Network error talking to CTFd (ConnectTimeout).")

    monkeypatch.setattr(cli, "password_session", unreachable)
    _stdin(monkeypatch, "hunter2\n")
    code = cli.main(
        ["login", "--url", "https://ctf.example.com", "--username", "bob", "--stdin"]
    )
    err = capsys.readouterr().err
    assert code == 1
    assert "Could not reach CTFd at https://ctf.example.com" in err
    assert "(ConnectTimeout). Nothing was saved." in err
    assert "--no-verify" not in err  # a password login cannot skip CTFd
    assert not credentials_path().exists()


def test_network_error_without_detail_reads_cleanly():
    import httpx

    from ctfd_mcp.ctfd_client import _network_error

    assert str(_network_error(httpx.ConnectTimeout(""))) == (
        "Network error talking to CTFd (ConnectTimeout)."
    )
    assert str(_network_error(httpx.ConnectError("refused"))).endswith(
        "(ConnectError): refused"
    )


def test_version_flag(capsys):
    from ctfd_mcp import __version__

    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--version"])
    assert exit_info.value.code == 0
    assert capsys.readouterr().out.strip() == f"ctfd-mcp {__version__}"


def test_version_matches_pyproject_and_user_agent():
    import tomllib
    from pathlib import Path

    from ctfd_mcp import __version__
    from ctfd_mcp.config import DEFAULT_USER_AGENT

    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    assert __version__ == tomllib.loads(pyproject.read_text())["project"]["version"]
    assert DEFAULT_USER_AGENT == f"ctfd-mcp/{__version__}"
