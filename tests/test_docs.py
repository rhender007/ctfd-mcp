"""README.md and CONTRIBUTING.md checked against the code, so the docs cannot drift."""

import re
from pathlib import Path

import pytest
from support import run

from ctfd_mcp import cli
from ctfd_mcp.config import SETTING_TYPES
from ctfd_mcp.server import mcp

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")
CONTRIBUTING = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")


def _section(text: str, heading: str) -> str:
    start = text.index(f"\n{heading}\n")
    level = heading.split(" ", 1)[0]
    following = re.search(rf"\n#{{1,{len(level)}}} ", text[start + 1 :])
    return text[start : start + 1 + following.start()] if following else text[start:]


def _tools() -> dict:
    return {tool.name: tool for tool in run(mcp.list_tools())}


def _documented_tools() -> dict[str, str]:
    """name -> parameter text, from the `- `name(params)` — ...` bullets."""
    section = _section(README, "## Exposed tools")
    return dict(re.findall(r"^- `(\w+)\(([^)]*)\)`", section, re.M))


def test_every_tool_is_documented_and_nothing_else():
    assert set(_documented_tools()) == set(_tools())


def test_documented_parameters_match_the_tools():
    tools = _tools()
    for name, params in _documented_tools().items():
        schema = tools[name].inputSchema
        required = set(schema.get("required", []))
        expected = {
            p + ("" if p in required else "?") for p in schema.get("properties", {})
        }
        documented = {p.strip() for p in params.split(",") if p.strip()}
        assert documented == expected, name


def test_install_check_counts_the_documented_tools():
    # "Updating and checking your install" says the count should match this list.
    assert 'Should match the number of tools under "Exposed tools"' in README
    assert len(_documented_tools()) == len(_tools())


def test_tools_that_change_things_are_listed():
    tools = _tools()
    changing = {n for n, t in tools.items() if "Read-only" not in t.description}
    sentence = re.search(r"Only (.+?) change anything;", README).group(1)
    assert set(re.findall(r"`(\w+)`", sentence)) == changing


def test_every_tool_appears_in_the_api_table():
    table = _section(README, "## Tool names and the CTFd API")
    listed = set(re.findall(r"^\| ([^|]+) \|", table, re.M))
    names = {n for row in listed for n in re.findall(r"`(\w+)`", row)}
    assert set(_tools()) <= names


def test_settings_table_matches_the_settings():
    table = _section(README, "### Settings")
    documented = {
        name
        for row in re.findall(r"^\| (`[^|]+`) \|", table, re.M)
        for name in re.findall(r"`(\w+)`", row)
    }
    assert documented == set(SETTING_TYPES)


def test_login_options_are_real():
    login = _section(README, "## Log in")
    documented = set(re.findall(r"`ctfd-mcp login[^`]*?(--[\w-]+)", login))
    parser = cli.build_parser()
    login_parser = parser._subparsers._group_actions[0].choices["login"]
    real = {o for a in login_parser._actions for o in a.option_strings}
    assert documented and documented <= real
    assert real - {"-h", "--help", "--token"} <= documented  # every option documented


@pytest.mark.parametrize("text", [README, CONTRIBUTING], ids=["README", "CONTRIBUTING"])
def test_section_links_resolve(text):
    def slug(heading: str) -> str:
        return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")

    anchors = {slug(h) for h in re.findall(r"^#{1,6} (.+)$", text, re.M)}
    links = set(re.findall(r"\]\(#([^)]+)\)", text))
    assert links <= anchors


def test_environment_variables_only_appear_as_migration_notes():
    # CTFD_* variables are no longer read; the README only mentions them for
    # `login --from-env` and to say they are ignored.
    for line in README.splitlines():
        if "CTFD_" in line:
            assert "--from-env" in line or "no longer read" in line, line


def test_contributing_lists_every_module_and_test_file():
    modules = {
        p.name
        for p in (ROOT / "src" / "ctfd_mcp").glob("*.py")
        if p.name != "__init__.py"
    }
    tests = {p.name for p in (ROOT / "tests").glob("*.py")}
    for name in modules:
        assert f"ctfd_mcp/{name}`" in CONTRIBUTING, name
    for name in tests:
        assert f"tests/{name}`" in CONTRIBUTING, name


def test_read_only_sentence_names_every_read_only_tool_without_get():
    tools = _tools()
    read_only = {n for n, t in tools.items() if "Read-only" in t.description}
    sentence = re.search(
        r"Every `get_\*` tool, plus (.+?), is read-only", README
    ).group(1)
    named = set(re.findall(r"`(\w+)`", sentence))
    assert named == {n for n in read_only if not n.startswith("get_")}
