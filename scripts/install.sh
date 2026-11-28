#!/usr/bin/env bash
# Install ctfd-mcp from this checkout as an editable pipx install, and add it
# to every coding agent found on this machine (Claude Code, Codex, Gemini CLI,
# Cursor). Safe to re-run.
#
#   bash scripts/install.sh
#
# - Removes an old `uv tool` install of ctfd-mcp, if any.
# - Reinstalls cleanly with pipx (uninstall + install, so no stale dependencies).
# - Makes sure you are logged in: credentials live in ~/.ctfd-mcp/ (see
#   `ctfd-mcp login`). If you are not logged in yet, they are imported from the
#   CTFD_URL / CTFD_TOKEN variables ctfd-mcp used to read, or asked for.
# - Adds a `ctfd` MCP server to each agent that is installed. Config files are
#   backed up first (<file>.bak-<timestamp>). Agent configs only hold the
#   command: no credentials, no environment variables.
#
# Settings: PYTHON (default: python3.13, else the first of python3.14 / python3
# that is 3.13 or newer).
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${PYTHON:-}"
STAMP="$(date +%Y%m%d-%H%M%S)"

say() { printf '\n==> %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

command -v pipx >/dev/null || die "pipx is not installed (https://pipx.pypa.io/)."

new_enough() {  # new_enough <python>: true for Python 3.13 or newer
    command -v "$1" >/dev/null && "$1" -c 'import sys; sys.exit(sys.version_info < (3, 13))' 2>/dev/null
}
if [ -n "$PYTHON" ]; then
    new_enough "$PYTHON" || die "PYTHON=$PYTHON is not Python 3.13 or newer."
else
    for candidate in python3.13 python3.14 python3; do
        if new_enough "$candidate"; then PYTHON="$candidate"; break; fi
    done
    [ -n "$PYTHON" ] || die "Python 3.13 or newer is required; install it or set PYTHON=/path/to/python."
fi
[ -f "$REPO/pyproject.toml" ] || die "run this from a ctfd-mcp checkout ($REPO has no pyproject.toml)."

# --- 1. remove old installs ------------------------------------------------------
say "Removing old installs"
if command -v uv >/dev/null && uv tool list 2>/dev/null | grep -q '^ctfd-mcp '; then
    uv tool uninstall ctfd-mcp
    note "removed the uv tool install"
else
    note "no uv tool install"
fi
if pipx list --short 2>/dev/null | grep -q '^ctfd-mcp '; then
    pipx uninstall ctfd-mcp >/dev/null
    note "removed the previous pipx install"
fi

# --- 2. install, editable ----------------------------------------------------------
say "Installing $REPO with pipx (editable, $PYTHON)"
pipx install --python "$PYTHON" --editable "$REPO"

BIN_DIR="$(pipx environment --value PIPX_BIN_DIR)"
VENVS="$(pipx environment --value PIPX_LOCAL_VENVS)"
CMD="$BIN_DIR/ctfd-mcp"
VENV_PY="$VENVS/ctfd-mcp/bin/python"
[ -x "$CMD" ] || die "pipx did not create $CMD"
# Catches broken or conflicting dependencies (e.g. a major version the code does not support).
pipx runpip ctfd-mcp check >/dev/null || die "dependency check failed: run 'pipx runpip ctfd-mcp check' for details."

# --- 3. check it loads ---------------------------------------------------------------
say "Checking the install"
"$VENV_PY" - "$REPO" <<'PY'
import asyncio, os, sys
import ctfd_mcp
from ctfd_mcp.server import mcp
src = os.path.realpath(os.path.dirname(ctfd_mcp.__file__))
repo = os.path.realpath(sys.argv[1])
assert src.startswith(repo + os.sep), f"not editable: imports from {src}"
tools = asyncio.run(mcp.list_tools())
print(f"    editable: runs from {src} (Python {sys.version.split()[0]})")
print(f"    serves {len(tools)} tools")
PY

# --- 4. log in ----------------------------------------------------------------------------
say "Credentials (~/.ctfd-mcp/)"
# Logged in means saved credentials exist. Whether CTFd answers right now (it can be
# offline, behind a VPN, or the event over) is only reported, never a reason to log in again.
CREDS="$HOME/.ctfd-mcp/credentials.json"
if [ -f "$CREDS" ]; then
    note "logged in: $("$PYTHON" -c 'import json, sys
d = json.load(open(sys.argv[1]))
print(d.get("url"), "as", (d.get("user") or {}).get("name") or "?")' "$CREDS" 2>/dev/null || echo "$CREDS")"
    if "$CMD" status >/dev/null 2>&1; then
        note "CTFd accepts them"
    else
        note "could not confirm them with CTFd right now (offline, VPN, or the event is over?)"
        note "check later with: ctfd-mcp status   (log in again with: ctfd-mcp login)"
    fi
elif [ -n "${CTFD_URL:-}" ]; then
    note "importing CTFD_URL and its credentials from your environment"
    "$CMD" login --from-env || note "import failed; run: ctfd-mcp login"
elif [ -t 0 ]; then
    note "not logged in yet"
    "$CMD" login || note "login failed; run it again later: ctfd-mcp login"
else
    note "not logged in yet: run  ctfd-mcp login"
fi

# --- 5. add to agents ---------------------------------------------------------------------
say "Adding the ctfd server to your agents"
added=()

backup() {  # backup <file>
    if [ -f "$1" ]; then cp -p "$1" "$1.bak-$STAMP"; note "backup: $1.bak-$STAMP"; fi
}

# Claude Code: its own CLI (it manages ~/.claude.json).
if command -v claude >/dev/null; then
    claude mcp remove --scope user ctfd >/dev/null 2>&1 || true
    claude mcp add --scope user ctfd -- "$CMD" >/dev/null
    added+=("Claude Code (user scope)")
fi

# Codex: ~/.codex/config.toml. Codex gives MCP tools 60 seconds by default; downloading
# a whole event one challenge at a time can take minutes, so allow 10.
if command -v codex >/dev/null || [ -d "$HOME/.codex" ]; then
    mkdir -p "$HOME/.codex"
    backup "$HOME/.codex/config.toml"
    "$PYTHON" - "$HOME/.codex/config.toml" "$CMD" <<'PY'
import re, sys
from pathlib import Path
path, cmd = Path(sys.argv[1]), sys.argv[2]
lines = path.read_text().splitlines() if path.exists() else []
out, skipping = [], False
for line in lines:
    header = re.match(r"\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*(#.*)?$", line)
    if header:  # drop [mcp_servers.ctfd] and its subtables, keep everything else
        skipping = re.fullmatch(r'mcp_servers\.("?)ctfd\1(\..+)?', header.group(1)) is not None
    if not skipping:
        out.append(line)
while out and not out[-1].strip():
    out.pop()
block = ["", "[mcp_servers.ctfd]", f'command = "{cmd}"', "tool_timeout_sec = 600"]
path.write_text("\n".join(out + block) + "\n")
PY
    added+=("Codex (~/.codex/config.toml)")
fi

# JSON configs (Gemini CLI, Cursor): set mcpServers.ctfd, keep everything else.
json_upsert() {  # json_upsert <file> <entry-json>
    "$PYTHON" - "$1" "$2" <<'PY'
import json, sys
from pathlib import Path
path, entry = Path(sys.argv[1]), json.loads(sys.argv[2])
try:
    data = json.loads(path.read_text()) if path.exists() and path.read_text().strip() else {}
except ValueError as exc:
    sys.exit(f"    skipped {path}: not plain JSON ({exc}); add the ctfd entry by hand")
data.setdefault("mcpServers", {})["ctfd"] = entry
path.write_text(json.dumps(data, indent=2) + "\n")
PY
}

# Gemini CLI: ~/.gemini/settings.json.
if command -v gemini >/dev/null || [ -d "$HOME/.gemini" ]; then
    mkdir -p "$HOME/.gemini"
    backup "$HOME/.gemini/settings.json"
    if json_upsert "$HOME/.gemini/settings.json" "{\"command\": \"$CMD\", \"args\": []}"; then
        added+=("Gemini CLI (~/.gemini/settings.json)")
    fi
fi

# Cursor: ~/.cursor/mcp.json.
if command -v cursor-agent >/dev/null || command -v cursor >/dev/null || [ -d "$HOME/.cursor" ]; then
    mkdir -p "$HOME/.cursor"
    backup "$HOME/.cursor/mcp.json"
    if json_upsert "$HOME/.cursor/mcp.json" "{\"command\": \"$CMD\", \"args\": []}"; then
        added+=("Cursor (~/.cursor/mcp.json)")
    fi
fi

if [ ${#added[@]} -eq 0 ]; then
    note "no agents found (looked for Claude Code, Codex, Gemini CLI, Cursor)"
else
    for a in "${added[@]}"; do note "added: $a"; done
fi

say "Done. Restart your agents (Claude Code: /mcp, reconnect ctfd), then ask one to run check_auth."
