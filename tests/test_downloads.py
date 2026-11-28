"""download_challenge: rangesio-style workspace with problem.md, files/ and an index."""

import asyncio
import json

import httpx
import pytest
from support import run

from ctfd_mcp.config import Config
from ctfd_mcp.ctfd_client import CTFdClientError, NotFoundError
from ctfd_mcp.downloads import safe_component
from ctfd_mcp.server import download_challenge

BASE = "https://ctfd.example.com"

WARMUP = {
    "id": 1,
    "name": "Warm Up",
    "category": "Web",
    "value": 100,
    "solves": 42,
    "solved_by_me": False,
    "description": "Find the flag in **the page**. See [docs](https://example.org/docs).",
    "connection_info": "http://warmup.ctfd.example.com",
    "type": "standard",
    "tags": [{"value": "easy"}],
    "attribution": "alice",
    "attempts": 1,
    "max_attempts": 3,
    "files": ["/files/abc123/notes.txt?token=SIGNED"],
    "hints": [
        {"id": 1, "title": "Free", "cost": 0, "content": "Look closer"},
        {"id": 2, "title": "Paid", "cost": 25},
    ],
}
LIST = [
    {"id": 1, "name": "Warm Up", "category": "Web", "type": "standard", "solves": 42},
    {"id": 2, "name": "Twin", "category": "Misc", "type": "standard", "solves": 0},
    {"id": 3, "name": "twin", "category": "Crypto", "type": "standard", "solves": 0},
    {"id": 4, "name": "Stage 2", "category": "Web", "type": "hidden", "solves": None},
]


class FakeCTFd:
    """Serves the page title, the challenge list/details and attachment bytes."""

    def __init__(self, challenges=None, files=None, title="MCP Test CTF", plugin=None):
        # plugin: (method, path) -> list of (status, json), served in order.
        self.plugin = {k: list(v) for k, v in (plugin or {}).items()}
        self.challenges = {c["id"]: c for c in (challenges or [WARMUP])}
        self.files = (
            files if files is not None else {"/files/abc123/notes.txt": b"hello\n"}
        )
        self.title = title
        self.calls: list[tuple[str, str]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append((request.method, path))
        if path == "/":
            if self.title is None:
                return httpx.Response(500, text="boom")
            return httpx.Response(200, text=f"<html><title>{self.title}</title></html>")
        if path == "/api/v1/challenges":
            return httpx.Response(200, json={"success": True, "data": LIST})
        if path.startswith("/api/v1/challenges/"):
            cid = int(path.rsplit("/", 1)[-1])
            if cid in self.challenges:
                return httpx.Response(
                    200, json={"success": True, "data": self.challenges[cid]}
                )
            return httpx.Response(404, json={"success": False})
        if path in self.files:
            return httpx.Response(200, content=self.files[path])
        queue = self.plugin.get((request.method, path))
        if queue:
            status, body = queue[0] if len(queue) == 1 else queue.pop(0)
            return httpx.Response(status, json=body)
        return httpx.Response(404)


@pytest.fixture
def make_downloader(make_client, tmp_path):
    def _make(fake: FakeCTFd, **config):
        cfg = Config(base_url=BASE, token="test-token", download_dir=tmp_path, **config)
        return make_client(httpx.MockTransport(fake), config=cfg)

    return _make


def _download(client, **kwargs):
    try:
        return run(client.download_challenge(**kwargs))
    finally:
        run(client.aclose())


def test_download_by_id_builds_the_workspace(make_downloader, tmp_path):
    fake = FakeCTFd()
    result = _download(make_downloader(fake), challenge_id=1)

    folder = tmp_path / "MCP Test CTF" / "Web" / "Warm Up"
    assert result["folder"] == str(folder)
    assert result["event"] == {
        "name": "MCP Test CTF",
        "id": "ctfd.example.com",
        "url": BASE,
    }
    assert result["challenge"] == {"id": 1, "name": "Warm Up", "category": "Web"}
    assert (folder / "files" / "notes.txt").read_bytes() == b"hello\n"
    assert result["files"] == [
        {
            "name": "notes.txt",
            "path": "files/notes.txt",
            "size": 6,
            "sha256": "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03",
            "status": "downloaded",
        }
    ]

    md = (folder / "problem.md").read_text()
    # rangesio-style front matter and sections
    assert md.startswith('---\nevent: "MCP Test CTF"\nevent_id: "ctfd.example.com"\n')
    for line in (
        'category: "Web"',
        "challenge_id: 1",
        "points: 100",
        "solved: false",
        "has_local_files: true",
        "questions: 1",
        'generator: "ctfd-mcp"',
    ):
        assert line in md
    for text in (
        "# Warm Up\n",
        "| Platform | CTFd |",
        "| Event name | MCP Test CTF |",
        "| Event ID | ctfd.example.com |",
        "## Q1. Warm Up",
        "| Challenge ID | 1 |",
        "| Points | 100 |",
        "| Solves | 42 |",
        "| Attempts | 1 / 3 |",
        "| Tags | easy |",
        "| Author | alice |",
        "| Challenge URL | https://ctfd.example.com/challenges#Warm%20Up-1 |",
        "<!-- ctfd-challenge:start -->\n### Challenge Prompt\n",
        "See [docs](https://example.org/docs).",  # links in the prompt are kept
        "### Connection\n\nhttp://warmup.ctfd.example.com",
        "- [notes.txt](<files/notes.txt>) — 6 bytes, SHA-256 `5891b5b5",
        "- **Free** (free): Look closer",
        "- **Paid**: locked, costs 25 points. Unlock it in the CTFd UI",
        "<!-- ctfd-challenge:end -->",
        "`post_challenge_attempt` (challenge_id `1`)",
    ):
        assert text in md, text
    assert "SIGNED" not in md  # signed download URLs are credentials

    readme = (tmp_path / "MCP Test CTF" / "README.md").read_text()
    assert "# MCP Test CTF" in readme
    assert "### Web" in readme
    assert (
        "- [Warm Up](<Web/Warm%20Up/problem.md>) — 100 pts, 42 solves, unsolved"
        in readme
    )
    state = json.loads(
        (tmp_path / "MCP Test CTF" / ".ctfd-mcp-download.json").read_text()
    )
    assert state["challenges"]["1"]["folder"] == "Web/Warm Up"


def test_problem_md_is_readable_by_question_parsers(make_downloader, tmp_path):
    # Same markers ctf-writeup reads: "## Q<n>." heading, Points row, Challenge Prompt.
    _download(make_downloader(FakeCTFd()), challenge_id=1)
    md = (tmp_path / "MCP Test CTF" / "Web" / "Warm Up" / "problem.md").read_text()
    lines = md.splitlines()
    assert any(line.startswith("## Q1. ") for line in lines)
    assert "| Points | 100 |" in lines
    assert "### Challenge Prompt" in lines


def test_download_by_name_is_case_insensitive(make_downloader):
    result = _download(make_downloader(FakeCTFd()), name="  warm up ")
    assert result["challenge"]["id"] == 1


def test_download_by_ambiguous_name(make_downloader):
    with pytest.raises(
        CTFdClientError, match=r"Several challenges.*id 2 \(Misc\).*id 3"
    ):
        _download(make_downloader(FakeCTFd()), name="Twin")


def test_download_by_unknown_name_suggests(make_downloader):
    with pytest.raises(NotFoundError, match="Did you mean: Warm Up"):
        _download(make_downloader(FakeCTFd()), name="Warm Upp")


def test_download_locked_challenge(make_downloader):
    with pytest.raises(CTFdClientError, match="locked: solve its prerequisite"):
        _download(make_downloader(FakeCTFd()), name="Stage 2")


def test_download_needs_id_or_name(make_downloader):
    with pytest.raises(CTFdClientError, match="Pass challenge_id or name"):
        _download(make_downloader(FakeCTFd()))


def test_redownload_keeps_files_and_saves_changed_ones_beside(
    make_downloader, tmp_path
):
    fake = FakeCTFd()
    files_dir = tmp_path / "MCP Test CTF" / "Web" / "Warm Up" / "files"

    first = _download(make_downloader(fake), challenge_id=1)
    assert first["files"][0]["status"] == "downloaded"
    second = _download(make_downloader(fake), challenge_id=1)
    assert second["files"][0]["status"] == "unchanged"

    fake.files["/files/abc123/notes.txt"] = b"fixed by organizers\n"
    third = _download(make_downloader(fake), challenge_id=1)
    assert third["files"][0]["status"] == "updated"
    assert third["files"][0]["name"].startswith("notes (updated ")
    assert (files_dir / "notes.txt").read_bytes() == b"hello\n"  # old copy kept

    fourth = _download(make_downloader(fake), challenge_id=1)
    assert fourth["files"][0]["status"] == "unchanged"  # no new copy each run
    assert len(list(files_dir.iterdir())) == 2


def test_oversized_attachment_is_skipped(make_downloader, tmp_path):
    fake = FakeCTFd(files={"/files/abc123/notes.txt": b"x" * 64})
    result = _download(make_downloader(fake, max_download_mb=0.00001), challenge_id=1)

    assert result["files"][0]["status"] == "skipped"
    assert "CTFD_MAX_DOWNLOAD_MB" in result["files"][0]["error"]
    files_dir = tmp_path / "MCP Test CTF" / "Web" / "Warm Up" / "files"
    assert list(files_dir.iterdir()) == []  # no partial file left
    md = (files_dir.parent / "problem.md").read_text()
    assert "- notes.txt — not downloaded: larger than CTFD_MAX_DOWNLOAD_MB" in md


def test_unsafe_names_stay_inside_the_event_folder(make_downloader, tmp_path):
    evil = {
        **WARMUP,
        "id": 7,
        "name": "CON",
        "category": "../../etc",
        "files": ["/files/zz/..%2F..%2Fevil:name?.sh"],
    }
    fake = FakeCTFd(
        challenges=[evil], files={"/files/zz/../../evil:name?.sh": b"#!/bin/sh\n"}
    )
    fake.files["/files/zz/..%2F..%2Fevil:name"] = b"#!/bin/sh\n"
    result = _download(
        make_downloader(fake, event_name='Bad: "Event"/2026'), challenge_id=7
    )

    event_dir = tmp_path / "Bad_ _Event__2026"
    folder = event_dir / "_._.._etc" / "_CON"
    assert result["folder"] == str(folder)
    assert folder.is_dir()
    assert all(
        p.resolve().is_relative_to(tmp_path.resolve()) for p in tmp_path.rglob("*")
    )


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("Binary Exploitation", "Binary Exploitation"),
        ("ETCD Forensics: Attacker's Trace", "ETCD Forensics_ Attacker's Trace"),
        ("..", "fallback"),
        ("a/b\\c", "a_b_c"),
        ("nul.txt", "_nul.txt"),
        ("trailing dots...", "trailing dots"),
        ("", "fallback"),
    ],
)
def test_safe_component(raw, expected):
    assert safe_component(raw, "fallback") == expected


def test_user_readme_is_never_overwritten(make_downloader, tmp_path):
    event_dir = tmp_path / "MCP Test CTF"
    event_dir.mkdir()
    (event_dir / "README.md").write_text("# My notes\n")
    result = _download(make_downloader(FakeCTFd()), challenge_id=1)

    assert (event_dir / "README.md").read_text() == "# My notes\n"
    assert result["index"] == str(event_dir / "ctfd-index.md")
    assert "Warm Up" in (event_dir / "ctfd-index.md").read_text()
    assert any("README.md exists" in w for w in result["warnings"])


def test_other_hosts_never_get_ctfd_credentials(make_downloader, tmp_path):
    seen: list[httpx.Request] = []

    def cdn(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, content=b"payload")

    chall = {**WARMUP, "files": ["https://cdn.example.net/bucket/data.bin?sig=abc"]}
    client = make_downloader(FakeCTFd(challenges=[chall]))
    client._download_transport = httpx.MockTransport(cdn)
    result = _download(client, challenge_id=1)

    assert result["files"][0]["status"] == "downloaded"
    assert seen and seen[0].headers.get("Authorization") is None
    assert "cookie" not in {k.lower() for k in seen[0].headers}


def test_event_name_and_id_overrides(make_downloader):
    fake = FakeCTFd()
    result = _download(
        make_downloader(fake, event_name="BSides 2026", event_id="ctftime-1234"),
        challenge_id=1,
    )

    assert result["event"]["name"] == "BSides 2026"
    assert result["event"]["id"] == "ctftime-1234"
    assert ("GET", "/") not in fake.calls  # no title lookup needed


def test_event_name_falls_back_to_the_url(make_downloader, tmp_path):
    result = _download(make_downloader(FakeCTFd(title=None)), challenge_id=1)
    assert result["event"]["name"] == "ctfd.example.com"
    assert (tmp_path / "ctfd.example.com" / "Web" / "Warm Up").is_dir()


def test_same_name_in_same_category_gets_its_own_folder(make_downloader, tmp_path):
    other = {**WARMUP, "id": 9, "files": []}
    fake = FakeCTFd(challenges=[WARMUP, other])
    _download(make_downloader(fake), challenge_id=1)
    result = _download(make_downloader(fake), challenge_id=9)

    assert result["folder"] == str(tmp_path / "MCP Test CTF" / "Web" / "Warm Up (9)")
    assert not (tmp_path / "MCP Test CTF" / "Web" / "Warm Up (9)" / "files").exists()


def test_download_tool(monkeypatch: pytest.MonkeyPatch):
    seen: dict = {}

    class StubClient:
        async def download_challenge(self, **kwargs):
            seen.update(kwargs)
            return {"folder": "/x"}

    async def stub():
        return StubClient()

    monkeypatch.setattr("ctfd_mcp.server._get_client", stub)
    assert run(download_challenge(name="Warm Up")) == {"folder": "/x"}
    assert seen == {"challenge_id": None, "name": "Warm Up", "start_instance": True}


# --- starting the instance during a download ---------------------------------

WHALE = "/api/v1/plugins/ctfd-whale/container"
DOCKER = {
    **WARMUP,
    "id": 20,
    "name": "Pwn Box",
    "category": "Pwn",
    "type": "dynamic_docker",
    "files": [],
}
IDLE = (200, {"success": True, "data": {}})
RUNNING = (
    200,
    {
        "success": True,
        "data": {"user_access": "nc 10.0.0.5 31337", "remaining_time": 3600},
    },
)


def _problem(tmp_path):
    return (tmp_path / "MCP Test CTF" / "Pwn" / "Pwn Box" / "problem.md").read_text()


def test_download_starts_the_instance_and_records_it(make_downloader, tmp_path):
    fake = FakeCTFd(
        challenges=[DOCKER],
        plugin={
            ("GET", WHALE): [IDLE, RUNNING],  # idle before the start, running after
            ("POST", WHALE): [(200, {"success": True, "message": "Container created"})],
        },
    )
    result = _download(make_downloader(fake), challenge_id=20)

    assert result["instance"]["started"] is True
    assert result["instance"]["running"] is True
    assert result["instance"]["connection_info"] == "nc 10.0.0.5 31337"
    assert fake.calls.count(("POST", WHALE)) == 1
    md = _problem(tmp_path)
    assert "instance_running: true" in md
    assert 'instance_connection: "nc 10.0.0.5 31337"' in md
    assert "| Instance | nc 10.0.0.5 31337 |" in md
    assert "**Instance:** `nc 10.0.0.5 31337`" in md
    assert "Started by the download at" in md
    assert "(about 60 min left then)" in md
    assert "`get_container_status` (challenge_id `20`)" in md


def test_download_reuses_a_running_instance(make_downloader, tmp_path):
    fake = FakeCTFd(challenges=[DOCKER], plugin={("GET", WHALE): [RUNNING]})
    result = _download(make_downloader(fake), challenge_id=20)

    assert result["instance"]["started"] is False
    assert ("POST", WHALE) not in fake.calls
    assert "Already running at" in _problem(tmp_path)


def test_download_leaves_another_challenges_instance_alone(make_downloader, tmp_path):
    busy = (
        403,
        {
            "message": "Container already started but not from this challenge (Web 1)",
            "success": False,
        },
    )
    fake = FakeCTFd(challenges=[DOCKER], plugin={("GET", WHALE): [busy]})
    result = _download(make_downloader(fake), challenge_id=20)

    assert result["instance"]["running"] is False
    assert "not from this challenge" in result["instance"]["message"]
    assert not [
        c for c in fake.calls if c[0] in ("POST", "DELETE")
    ]  # nothing started or stopped
    md = _problem(tmp_path)
    assert "**Instance not started:**" in md
    assert "Stop that instance with `stop_container`" in md


def test_download_survives_a_failed_start(make_downloader, tmp_path):
    fake = FakeCTFd(
        challenges=[DOCKER],
        plugin={
            ("GET", WHALE): [IDLE],
            ("POST", WHALE): [
                (403, {"message": "Request Too Fast!", "success": False})
            ],
        },
    )
    result = _download(make_downloader(fake), challenge_id=20)

    assert result["instance"]["started"] is False
    assert "Request Too Fast" in result["instance"]["error"]
    assert (tmp_path / "MCP Test CTF" / "Pwn" / "Pwn Box" / "problem.md").exists()
    assert (
        "**Instance not started:** CTFd refused the request: Request Too Fast!"
        in _problem(tmp_path)
    )


def test_download_without_starting_the_instance(make_downloader, tmp_path):
    fake = FakeCTFd(challenges=[DOCKER], plugin={("GET", WHALE): [IDLE]})
    result = _download(make_downloader(fake), challenge_id=20, start_instance=False)

    assert "instance" not in result
    assert not [c for c in fake.calls if "ctfd-whale" in c[1]]
    md = _problem(tmp_path)
    assert "instance_running" not in md
    assert "start it with `start_container` (challenge_id `20`)" in md


def test_download_of_a_standard_challenge_touches_no_instance(make_downloader):
    fake = FakeCTFd()
    result = _download(make_downloader(fake), challenge_id=1)

    assert "instance" not in result
    assert not [c for c in fake.calls if "container" in c[1]]


def test_default_workspace_is_home_github_event_name(
    make_client, monkeypatch, tmp_path
):
    monkeypatch.setenv("HOME", str(tmp_path))
    cfg = Config(base_url=BASE, token="test-token")  # no download_dir
    client = make_client(httpx.MockTransport(FakeCTFd()), config=cfg)
    result = _download(client, challenge_id=1)

    assert result["folder"] == str(
        tmp_path / "GitHub" / "MCP Test CTF" / "Web" / "Warm Up"
    )


def test_event_name_is_read_after_logging_in(make_client):
    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.url.path == "/login" and request.method == "GET":
            return httpx.Response(200, text='<input name="nonce" value="n1">')
        if request.url.path == "/login":
            return httpx.Response(302, headers={"Location": "/challenges"})
        if request.url.path == "/challenges":
            return httpx.Response(200, text='<input name="nonce" value="n2">')
        if request.url.path == "/":
            return httpx.Response(200, text="<title>Private CTF 2026</title>")
        return httpx.Response(404, json={"success": False})

    cfg = Config(base_url=BASE, username="alice", password="hunter2")
    client = make_client(httpx.MockTransport(handler), config=cfg)
    try:
        event = run(client.get_event_info())
    finally:
        run(client.aclose())

    assert event.name == "Private CTF 2026"
    assert calls.index(("POST", "/login")) < calls.index(("GET", "/"))


# --- concurrent downloads (agents often call tools in parallel) ---------------


def test_parallel_downloads_keep_every_index_entry(make_client, tmp_path):
    second = {**WARMUP, "id": 9, "name": "Second", "category": "Misc", "files": []}
    fake = FakeCTFd(challenges=[WARMUP, second])

    async def yielding(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0)  # let the other download interleave
        return fake(request)

    cfg = Config(base_url=BASE, token="test-token", download_dir=tmp_path)
    client = make_client(httpx.MockTransport(yielding), config=cfg)

    async def both():
        return await asyncio.gather(
            client.download_challenge(challenge_id=1, start_instance=False),
            client.download_challenge(challenge_id=9, start_instance=False),
        )

    try:
        run(both())
    finally:
        run(client.aclose())

    event_dir = tmp_path / "MCP Test CTF"
    state = json.loads((event_dir / ".ctfd-mcp-download.json").read_text())
    assert set(state["challenges"]) == {"1", "9"}
    readme = (event_dir / "README.md").read_text()
    assert "[Warm Up]" in readme and "[Second]" in readme
