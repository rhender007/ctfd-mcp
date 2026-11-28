"""download_challenge: rangesio-style workspace with problem.md, files/ and an index."""

import asyncio
import json

import httpx
import pytest
from support import run

from ctfd_mcp.config import Config
from ctfd_mcp.ctfd_client import CTFdClientError, NotFoundError
from ctfd_mcp.downloads import safe_component
from ctfd_mcp.server import (
    download_challenge,
    fetch_new_challenges,
    get_new_challenges,
)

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

    def __init__(
        self,
        challenges=None,
        files=None,
        title="MCP Test CTF",
        plugin=None,
        listing=None,
    ):
        self.listing = listing if listing is not None else LIST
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
            return httpx.Response(200, json={"success": True, "data": self.listing})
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
        "| Attempts | 1 of 3 used |",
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
    assert "max_download_mb" in result["files"][0]["error"]
    files_dir = tmp_path / "MCP Test CTF" / "Web" / "Warm Up" / "files"
    assert list(files_dir.iterdir()) == []  # no partial file left
    md = (files_dir.parent / "problem.md").read_text()
    assert "- notes.txt — not downloaded: larger than the max_download_mb setting" in md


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
    assert "`check_challenge_instances` (challenge_id `20`)" in md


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
    assert "Stop that instance with `stop_challenge_instances`" in md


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
    assert "start it with `start_challenge_instances` (challenge_id `20`)" in md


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


# --- get_new_challenges / fetch_new_challenges / download status ----------------

SOLVED_BOX = {**DOCKER, "id": 21, "name": "Old Box", "solved_by_me": True}
LOCKED = {"id": 4, "name": "???", "category": "???", "type": "hidden", "solves": None}


def _list_entry(c):
    return {
        "id": c["id"],
        "name": c["name"],
        "category": c["category"],
        "type": c["type"],
        "value": c["value"],
        "solves": c["solves"],
        "solved_by_me": c.get("solved_by_me", False),
    }


def test_new_challenges_first_check_is_read_only(make_downloader, tmp_path):
    fake = FakeCTFd(listing=[_list_entry(WARMUP), LOCKED])
    client = make_downloader(fake)
    try:
        result = run(client.get_new_challenges())
    finally:
        run(client.aclose())

    assert result["first_check"] is True
    assert result["downloaded"] == 0
    assert [c["id"] for c in result["not_downloaded"]] == [1]
    assert "new" not in result["not_downloaded"][0]  # nothing to compare with yet
    assert result["locked"] == [{"id": 4, "name": "???", "category": "???"}]
    assert list(tmp_path.iterdir()) == []  # nothing written
    assert not [c for c in fake.calls if c[0] != "GET"]


def test_new_challenges_flags_new_and_newly_unlocked(make_downloader):
    stage2 = {**WARMUP, "id": 4, "name": "Stage 2", "files": []}
    fake = FakeCTFd(challenges=[WARMUP, stage2], listing=[_list_entry(WARMUP), LOCKED])
    _download(make_downloader(fake), challenge_id=1, start_instance=False)

    # Later: Stage 2 unlocks and a brand-new challenge is released.
    fresh = {**WARMUP, "id": 30, "name": "Fresh", "files": []}
    fake.listing = [_list_entry(WARMUP), _list_entry(stage2), _list_entry(fresh)]
    client = make_downloader(fake)
    try:
        result = run(client.get_new_challenges())
    finally:
        run(client.aclose())

    assert result["first_check"] is False
    assert result["downloaded"] == 1
    flags = {c["id"]: (c["new"], c["newly_unlocked"]) for c in result["not_downloaded"]}
    assert flags == {4: (False, True), 30: (True, False)}
    assert result["locked"] == []


def test_fetch_new_downloads_all_and_starts_unsolved_instances(
    make_downloader, tmp_path
):
    fake = FakeCTFd(
        challenges=[WARMUP, DOCKER, SOLVED_BOX],
        listing=[
            _list_entry(WARMUP),
            _list_entry(DOCKER),
            _list_entry(SOLVED_BOX),
            LOCKED,
        ],
        plugin={
            ("GET", WHALE): [IDLE, RUNNING],
            ("POST", WHALE): [(200, {"success": True, "message": "Container created"})],
        },
    )
    client = make_downloader(fake)
    try:
        result = run(client.fetch_new_challenges())
        again = run(client.fetch_new_challenges())
    finally:
        run(client.aclose())

    by_id = {r["id"]: r for r in result["downloaded"]}
    assert set(by_id) == {1, 20, 21}
    assert by_id[20]["instance"]["started"] is True  # unsolved: started
    assert "instance" not in by_id[21]  # solved: left alone
    assert "instance" not in by_id[1]  # no instance
    assert fake.calls.count(("POST", WHALE)) == 1
    assert result["locked"] == [{"id": 4, "name": "???", "category": "???"}]
    assert (tmp_path / "MCP Test CTF" / "Pwn" / "Pwn Box" / "problem.md").exists()
    assert again["downloaded"] == []  # nothing new the second time
    assert again["already_downloaded"] == 3


def test_fetch_new_without_starting_instances(make_downloader):
    fake = FakeCTFd(
        challenges=[DOCKER],
        listing=[_list_entry(DOCKER)],
        plugin={("GET", WHALE): [IDLE]},
    )
    client = make_downloader(fake)
    try:
        result = run(client.fetch_new_challenges(start_instance=False))
    finally:
        run(client.aclose())

    assert "instance" not in result["downloaded"][0]
    assert not [c for c in fake.calls if "ctfd-whale" in c[1]]


def test_fetch_new_reports_a_failed_challenge_and_continues(make_downloader):
    missing = {**WARMUP, "id": 40, "name": "Gone"}
    fake = FakeCTFd(
        challenges=[WARMUP], listing=[_list_entry(missing), _list_entry(WARMUP)]
    )
    client = make_downloader(fake)
    try:
        result = run(client.fetch_new_challenges(start_instance=False))
    finally:
        run(client.aclose())

    by_id = {r["id"]: r for r in result["downloaded"]}
    assert "error" in by_id[40]
    assert by_id[1]["folder"].endswith("Warm Up")


def test_challenge_list_shows_download_status(make_downloader, tmp_path):
    fake = FakeCTFd(
        challenges=[WARMUP], listing=[_list_entry(WARMUP), _list_entry(DOCKER)]
    )
    _download(make_downloader(fake), challenge_id=1, start_instance=False)
    client = make_downloader(fake)
    try:
        listed = run(client.get_challenge_list(include_local=True))
        plain = run(client.get_challenge_list())
    finally:
        run(client.aclose())

    status = {c["id"]: (c["downloaded"], c["folder"]) for c in listed}
    assert status == {
        1: (True, str(tmp_path / "MCP Test CTF" / "Web" / "Warm Up")),
        20: (False, None),
    }
    assert "downloaded" not in plain[0]


def test_new_challenge_tools(monkeypatch: pytest.MonkeyPatch):
    seen: list = []

    class StubClient:
        async def get_new_challenges(self):
            return {"not_downloaded": []}

        async def fetch_new_challenges(self, start_instance=True):
            seen.append(start_instance)
            return {"downloaded": []}

    async def stub():
        return StubClient()

    monkeypatch.setattr("ctfd_mcp.server._get_client", stub)
    assert run(get_new_challenges()) == {"not_downloaded": []}
    assert run(fetch_new_challenges(start_instance=False)) == {"downloaded": []}
    assert seen == [False]


# --- notes survive re-downloads -------------------------------------------------


def test_problem_md_has_a_notes_section(make_downloader, tmp_path):
    _download(make_downloader(FakeCTFd()), challenge_id=1, start_instance=False)
    md = (tmp_path / "MCP Test CTF" / "Web" / "Warm Up" / "problem.md").read_text()

    assert "## Notes" in md
    assert md.index("<!-- ctfd-challenge:end -->") < md.index("## Notes")
    assert md.rstrip().endswith("<!-- ctfd-notes:start -->\n\n<!-- ctfd-notes:end -->")


def test_notes_are_kept_when_downloading_again(make_downloader, tmp_path):
    fake = FakeCTFd()
    _download(make_downloader(fake), challenge_id=1, start_instance=False)
    path = tmp_path / "MCP Test CTF" / "Web" / "Warm Up" / "problem.md"
    notes = "### Tried\n\n- SQLi on /login: blocked\n- the flag is in a cookie?"
    path.write_text(
        path.read_text().replace(
            "<!-- ctfd-notes:start -->\n\n", f"<!-- ctfd-notes:start -->\n{notes}\n"
        )
    )

    fake.challenges[1] = {**WARMUP, "solves": 99}  # something else changed upstream
    _download(make_downloader(fake), challenge_id=1, start_instance=False)
    md = path.read_text()

    assert f"<!-- ctfd-notes:start -->\n{notes}\n<!-- ctfd-notes:end -->" in md
    assert "| Solves | 99 |" in md  # the rest was regenerated
    assert md.count("## Notes") == 1


# --- fetch_challenge_hints -------------------------------------------------------


def _unlock_paid(fake):
    fake.challenges[1] = {
        **WARMUP,
        "hints": [
            {"id": 1, "title": "Free", "cost": 0, "content": "Look closer"},
            {"id": 2, "title": "Paid", "cost": 25, "content": "It is in the cookie"},
        ],
    }


def test_fetch_hints_updates_only_the_hints_section(make_downloader, tmp_path):
    fake = FakeCTFd()
    _download(make_downloader(fake), challenge_id=1, start_instance=False)
    path = tmp_path / "MCP Test CTF" / "Web" / "Warm Up" / "problem.md"
    path.write_text(
        path.read_text().replace(
            "<!-- ctfd-notes:start -->\n\n", "<!-- ctfd-notes:start -->\nmy notes\n"
        )
    )
    before = path.read_text()

    _unlock_paid(fake)  # the user unlocked the paid hint in the CTFd UI
    client = make_downloader(fake)
    try:
        result = run(client.fetch_challenge_hints(name="warm up"))
        again = run(client.fetch_challenge_hints(challenge_id=1))
    finally:
        run(client.aclose())

    after = path.read_text()
    assert result["updated"] is True and again["updated"] is False
    assert [h["title"] for h in result["unlocked"]] == ["Free", "Paid"]
    assert result["locked"] == []
    assert "- **Paid** (costs 25 points): It is in the cookie" in after
    assert "locked, costs 25 points" not in after
    assert "<!-- ctfd-notes:start -->\nmy notes\n" in after

    # Only the hints changed: the rest of the file is byte-for-byte the same.
    def outside_hints(s):
        start, end = (
            s.index("<!-- ctfd-hints:start -->"),
            s.index("<!-- ctfd-hints:end -->"),
        )
        return s[:start] + s[end:]

    assert outside_hints(before) == outside_hints(after)
    assert not [c for c in fake.calls if c[0] != "GET"]  # nothing unlocked or started
    assert not [c for c in fake.calls if c[1].startswith("/files/")][
        1:
    ]  # no re-download


def test_fetch_hints_needs_a_downloaded_challenge(make_downloader):
    client = make_downloader(FakeCTFd())
    try:
        with pytest.raises(CTFdClientError, match="not downloaded yet"):
            run(client.fetch_challenge_hints(challenge_id=1))
    finally:
        run(client.aclose())


def test_fetch_hints_on_a_problem_md_without_hint_markers(make_downloader, tmp_path):
    fake = FakeCTFd()
    _download(make_downloader(fake), challenge_id=1, start_instance=False)
    path = tmp_path / "MCP Test CTF" / "Web" / "Warm Up" / "problem.md"
    legacy = (
        path.read_text()
        .replace("<!-- ctfd-hints:start -->\n", "")
        .replace("<!-- ctfd-hints:end -->\n", "")
    )
    path.write_text(legacy)  # as written before the markers existed

    _unlock_paid(fake)
    client = make_downloader(fake)
    try:
        run(client.fetch_challenge_hints(challenge_id=1))
    finally:
        run(client.aclose())

    md = path.read_text()
    assert md.count("### Hints") == 1
    assert "It is in the cookie" in md
    assert md.index("<!-- ctfd-hints:end -->") < md.index("<!-- ctfd-challenge:end -->")


def test_fetch_hints_adds_a_section_when_there_was_none(make_downloader, tmp_path):
    fake = FakeCTFd(challenges=[{**WARMUP, "hints": []}])
    _download(make_downloader(fake), challenge_id=1, start_instance=False)
    path = tmp_path / "MCP Test CTF" / "Web" / "Warm Up" / "problem.md"
    assert "### Hints" not in path.read_text()

    _unlock_paid(fake)  # hints were added to the challenge later
    client = make_downloader(fake)
    try:
        result = run(client.fetch_challenge_hints(challenge_id=1))
    finally:
        run(client.aclose())

    md = path.read_text()
    assert result["updated"] is True
    assert md.index("### Hints") < md.index("<!-- ctfd-challenge:end -->")


def test_fetch_hints_gives_the_same_file_as_a_fresh_download(make_downloader, tmp_path):
    fake = FakeCTFd()
    _download(make_downloader(fake), challenge_id=1, start_instance=False)
    _unlock_paid(fake)
    client = make_downloader(fake)
    try:
        run(client.fetch_challenge_hints(challenge_id=1))
    finally:
        run(client.aclose())
    path = tmp_path / "MCP Test CTF" / "Web" / "Warm Up" / "problem.md"
    refreshed = path.read_text()

    _download(make_downloader(fake), challenge_id=1, start_instance=False)  # regenerate
    fresh = path.read_text()

    def without_timestamp(s):
        return [line for line in s.splitlines() if not line.startswith("downloaded_at")]

    assert without_timestamp(refreshed) == without_timestamp(fresh)


# --- download_all_challenges -----------------------------------------------------


def test_download_all_downloads_new_and_refreshes_existing(make_downloader, tmp_path):
    fake = FakeCTFd(
        challenges=[WARMUP, DOCKER, SOLVED_BOX],
        listing=[
            _list_entry(WARMUP),
            _list_entry(DOCKER),
            _list_entry(SOLVED_BOX),
            LOCKED,
        ],
        plugin={
            ("GET", WHALE): [IDLE, RUNNING],
            ("POST", WHALE): [(200, {"success": True, "message": "Container created"})],
        },
    )
    _download(make_downloader(fake), challenge_id=1, start_instance=False)
    path = tmp_path / "MCP Test CTF" / "Web" / "Warm Up" / "problem.md"
    path.write_text(
        path.read_text().replace(
            "<!-- ctfd-notes:start -->\n\n", "<!-- ctfd-notes:start -->\nkeep me\n"
        )
    )

    client = make_downloader(fake)
    try:
        result = run(client.download_all_challenges())
    finally:
        run(client.aclose())

    by_id = {r["id"]: r for r in result["downloaded"]}
    assert set(by_id) == {1, 20, 21}  # locked one skipped
    assert by_id[1]["refreshed"] is True and by_id[20]["refreshed"] is False
    assert by_id[20]["instance"]["started"] is True  # unsolved instance started
    assert "instance" not in by_id[21]  # solved: no instance
    assert result["locked"] == [{"id": 4, "name": "???", "category": "???"}]
    assert "keep me" in path.read_text()  # notes survive the refresh
    assert fake.calls.count(("POST", WHALE)) == 1


def test_download_all_without_instances(make_downloader):
    fake = FakeCTFd(
        challenges=[DOCKER],
        listing=[_list_entry(DOCKER)],
        plugin={("GET", WHALE): [IDLE]},
    )
    client = make_downloader(fake)
    try:
        result = run(client.download_all_challenges(start_instance=False))
    finally:
        run(client.aclose())

    assert "instance" not in result["downloaded"][0]
    assert not [c for c in fake.calls if "ctfd-whale" in c[1]]


# --- a correct flag marks the downloaded challenge solved ---------------------


def _with_attempts(fake, status="correct", before_answer=None):
    """FakeCTFd plus the attempt endpoint, answering `status`."""

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/challenges/attempt":
            fake.calls.append((request.method, request.url.path))
            if before_answer is not None:
                await before_answer()
            return httpx.Response(
                200, json={"success": True, "data": {"status": status, "message": "ok"}}
            )
        return fake(request)

    return httpx.MockTransport(handler)


def _submit_after_download(make_client, tmp_path, fake, status="correct"):
    cfg = Config(base_url=BASE, token="test-token", download_dir=tmp_path)
    client = make_client(_with_attempts(fake, status), config=cfg)
    try:
        run(client.download_challenge(challenge_id=1, start_instance=False))
        before = len(fake.calls)
        result = run(client.post_challenge_attempt(1, "flag{x}"))
    finally:
        run(client.aclose())
    return result, fake.calls[before:]


EVENT_DIR = ("MCP Test CTF",)
PROBLEM = ("MCP Test CTF", "Web", "Warm Up", "problem.md")


def test_correct_flag_marks_the_download_solved(make_client, tmp_path):
    result, calls = _submit_after_download(make_client, tmp_path, FakeCTFd())

    problem = tmp_path.joinpath(*PROBLEM)
    readme = tmp_path.joinpath(*EVENT_DIR, "README.md")
    state = json.loads(
        tmp_path.joinpath(*EVENT_DIR, ".ctfd-mcp-download.json").read_text()
    )
    text = problem.read_text()
    assert result["status"] == "correct"
    assert result["marked_solved_locally"] == [str(problem), str(readme)]
    assert "\nsolved: true\n" in text and "| Solved | Yes |" in text
    assert "| Solved | No |" not in text and "solved: false" not in text
    assert state["challenges"]["1"]["solved"] is True
    assert "unsolved" not in readme.read_text()
    assert calls == [("POST", "/api/v1/challenges/attempt")]  # nothing else asked


def test_marked_problem_md_matches_a_fresh_download(make_client, tmp_path):
    fake = FakeCTFd(challenges=[{**WARMUP, "attempts": 0}])
    _submit_after_download(make_client, tmp_path, fake)
    marked = tmp_path.joinpath(*PROBLEM).read_text()

    fake.challenges[1]["solved_by_me"] = True
    cfg = Config(base_url=BASE, token="test-token", download_dir=tmp_path)
    _download(
        make_client(httpx.MockTransport(fake), config=cfg),
        challenge_id=1,
        start_instance=False,
    )
    fresh = tmp_path.joinpath(*PROBLEM).read_text()

    def strip(text):
        return [
            line for line in text.splitlines() if not line.startswith("downloaded_at:")
        ]

    assert strip(marked) == strip(fresh)


def test_already_solved_also_marks_it(make_client, tmp_path):
    result, _ = _submit_after_download(
        make_client, tmp_path, FakeCTFd(), "already_solved"
    )
    assert "marked_solved_locally" in result
    assert "| Solved | Yes |" in tmp_path.joinpath(*PROBLEM).read_text()


@pytest.mark.parametrize("status", ["incorrect", "partial", "ratelimited", "paused"])
def test_other_results_change_nothing(make_client, tmp_path, status):
    result, _ = _submit_after_download(make_client, tmp_path, FakeCTFd(), status)
    assert set(result) == {"status", "message"}
    assert "| Solved | No |" in tmp_path.joinpath(*PROBLEM).read_text()


def test_solving_a_challenge_never_downloaded_writes_nothing(make_client, tmp_path):
    cfg = Config(base_url=BASE, token="test-token", download_dir=tmp_path)
    client = make_client(_with_attempts(FakeCTFd()), config=cfg)
    try:
        result = run(client.post_challenge_attempt(1, "flag{x}"))
    finally:
        run(client.aclose())
    assert result == {"status": "correct", "message": "ok"}
    assert list(tmp_path.iterdir()) == []


def test_another_ctfds_download_is_left_alone(make_client, tmp_path):
    _submit_after_download(make_client, tmp_path, FakeCTFd(), "incorrect")
    other = Config(
        base_url="https://other.example.com", token="t", download_dir=tmp_path
    )
    client = make_client(_with_attempts(FakeCTFd()), config=other)
    try:
        result = run(client.post_challenge_attempt(1, "flag{x}"))
    finally:
        run(client.aclose())
    assert "marked_solved_locally" not in result
    assert "| Solved | No |" in tmp_path.joinpath(*PROBLEM).read_text()


def test_local_failure_never_spoils_a_correct_flag(make_client, tmp_path, monkeypatch):
    from ctfd_mcp import downloads

    def broken(text):
        raise RuntimeError("disk full")

    monkeypatch.setattr(downloads, "mark_solved_text", broken)
    result, _ = _submit_after_download(make_client, tmp_path, FakeCTFd())
    assert result["status"] == "correct"
    assert "disk full" in result["local_note"]


def test_solve_during_a_download_is_not_lost(make_client, tmp_path):
    # Warm Up is solved while another challenge is downloading. The download
    # saves the state file afterwards and must keep Warm Up solved.
    second = {**WARMUP, "id": 9, "name": "Second", "category": "Misc", "files": []}
    fake = FakeCTFd(challenges=[WARMUP, second])
    armed = {"on": False}
    listing = asyncio.Event()

    async def wait_for_listing():
        await listing.wait()  # answer while the download is fetching the list

    attempt_transport = _with_attempts(fake, before_answer=wait_for_listing)

    async def handler(request: httpx.Request) -> httpx.Response:
        if armed["on"] and request.url.path == "/api/v1/challenges":
            listing.set()
            for _ in range(5):
                await asyncio.sleep(0)
        return await attempt_transport.handler(request)

    cfg = Config(base_url=BASE, token="test-token", download_dir=tmp_path)
    client = make_client(httpx.MockTransport(handler), config=cfg)

    async def scenario():
        await client.download_challenge(challenge_id=1, start_instance=False)
        armed["on"] = True
        return await asyncio.gather(
            client.download_challenge(challenge_id=9, start_instance=False),
            client.post_challenge_attempt(1, "flag{x}"),
        )

    try:
        _, result = run(scenario())
    finally:
        run(client.aclose())

    state = json.loads(
        tmp_path.joinpath(*EVENT_DIR, ".ctfd-mcp-download.json").read_text()
    )
    assert result["status"] == "correct" and "marked_solved_locally" in result
    assert state["challenges"]["1"]["solved"] is True
    assert set(state["challenges"]) == {"1", "9"}
