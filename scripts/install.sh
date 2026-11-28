#!/usr/bin/env bash
# Install ctfd-mcp from this checkout as an editable pipx install, and add it
# to every coding agent found on this machine (Claude Code, Codex, Gemini CLI,
# Cursor). Safe to re-run.
#
#   bash scripts/install.sh
#
# - Removes an old `uv tool` install of ctfd-mcp, if any.
# - Reinstalls cleanly with pipx (uninstall + install, so no stale dependencies).
# - Adds a `ctfd` MCP server to each agent that is installed. Config files are
#   backed up first (<file>.bak-<timestamp>). Credentials are never written into
#   agent configs: agents read CTFD_URL / CTFD_TOKEN / ... from your environment
#   (or this checkout's .env).
#
# Settings: PYTHON (default: python3.13, else the first of python3.14 / python3
# that is 3.13 or newer).
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${PYTHON:-}"
STAMP="$(date +%Y%m%d-%H%M%S)"
CTFD_VARS=(CTFD_URL CTFD_TOKEN CTFD_SESSION CTFD_CSRF_TOKEN CTFD_USERNAME CTFD_PASSWORD
           CTFD_USER_AGENT CTFD_TIMEOUT CTFD_CONNECT_TIMEOUT CTFD_READ_TIMEOUT
           CTFD_DOWNLOAD_DIR CTFD_EVENT_NAME CTFD_EVENT_ID CTFD_MAX_DOWNLOAD_MB)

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

# --- 4. add to agents ---------------------------------------------------------------------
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

# Codex: ~/.codex/config.toml, with env_vars so Codex passes the CTFD_* variables through.
if command -v codex >/dev/null || [ -d "$HOME/.codex" ]; then
    mkdir -p "$HOME/.codex"
    backup "$HOME/.codex/config.toml"
    "$PYTHON" - "$HOME/.codex/config.toml" "$CMD" "${CTFD_VARS[@]}" <<'PY'
import re, sys
from pathlib import Path
path, cmd, names = Path(sys.argv[1]), sys.argv[2], sys.argv[3:]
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
block = ["", "[mcp_servers.ctfd]", f'command = "{cmd}"', "env_vars = ["]
block += [f'  "{n}",' for n in names] + ["]"]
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

# Gemini CLI: map the variables that are set now as "$VAR" (Gemini expands them at
# start-up), so the values never land in the file. Re-run after adding new CTFD_* variables.
if command -v gemini >/dev/null || [ -d "$HOME/.gemini" ]; then
    mkdir -p "$HOME/.gemini"
    backup "$HOME/.gemini/settings.json"
    env_json="$("$PYTHON" - "${CTFD_VARS[@]}" <<'PY'
import json, os, sys
names = [n for n in sys.argv[1:] if os.environ.get(n)] or ["CTFD_URL", "CTFD_TOKEN"]
print(json.dumps({n: f"${n}" for n in names}))
PY
)"
    if json_upsert "$HOME/.gemini/settings.json" "{\"command\": \"$CMD\", \"args\": [], \"env\": $env_json}"; then
        added+=("Gemini CLI (~/.gemini/settings.json: $(printf '%s' "$env_json" | tr -d '{}"' | sed 's/: \$[A-Z_]*//g'))")
    fi
fi

# Cursor: inherits your environment.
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

# --- 5. credentials -------------------------------------------------------------------------
say "Credentials"
if [ -n "${CTFD_URL:-}" ]; then
    note "CTFD_URL is set in this shell; agents started from it inherit it"
elif [ -f "$REPO/.env" ]; then
    note "using $REPO/.env"
else
    note "CTFD_URL is not set and there is no $REPO/.env"
    note "export CTFD_URL and CTFD_TOKEN in ~/.zshrc / ~/.bashrc, or copy .env.example to .env"
fi

say "Done. Restart your agents (Claude Code: /mcp, reconnect ctfd), then ask one to run check_auth."
