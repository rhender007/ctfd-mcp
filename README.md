# CTFd MCP server (user scope)

![](https://badge.mcpx.dev?type=server 'MCP Server')
[![GitHub Release](https://img.shields.io/github/v/release/umbra2728/ctfd-mcp?sort=semver)](https://github.com/umbra2728/ctfd-mcp/releases)
[![License](https://img.shields.io/github/license/umbra2728/ctfd-mcp)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.13%2B-blue)](https://www.python.org/downloads/)
[![Issues](https://img.shields.io/github/issues/umbra2728/ctfd-mcp)](https://github.com/umbra2728/ctfd-mcp/issues)

MCP server that lets a regular CTFd user list challenges and read their details and unlocked hints, download them into a local workspace (`problem.md` plus attachments), start, extend and stop per-player instances, submit flags, follow the scoreboard, their own progress and organizer announcements, and check that their credentials still work. Credentials are saved once with `ctfd-mcp login`.

## Install

You need Python 3.13 and [pipx](https://pipx.pypa.io/). The `ctfd-mcp` package on PyPI is the upstream 0.1.x release, without the tools added in 0.2.0, so install from this checkout, as an editable pipx install:

The quickest way, which also adds it to every coding agent on the machine:

```bash
git clone https://github.com/rhender007/ctfd-mcp.git
cd ctfd-mcp
bash scripts/install.sh
```

`scripts/install.sh` removes an old `uv tool` install, does a clean editable pipx install, checks that the server loads, makes sure you are logged in (see [Log in](#log-in)), and adds a `ctfd` server to each agent it finds (Claude Code, Codex, Gemini CLI, Cursor) without you listing them. If you have no saved credentials it imports the old `CTFD_*` variables when they are set (`ctfd-mcp login --from-env`), or asks for a token; if you have some but CTFd cannot be reached right now, it says so instead of asking again. It backs up every config file it changes (`<file>.bak-<timestamp>`), keeps the other servers in them, and never writes your credentials into them. Re-run it any time. It uses `python3.13`, or the first newer Python it finds; set `PYTHON=` to choose one. After installing it runs `pipx runpip ctfd-mcp check` to catch broken dependencies. The sections below show what it does by hand.

To install without touching any agent:

```bash
pipx install --python python3.13 --editable .
```

This puts `ctfd-mcp` in `~/.local/bin` (`pipx list` shows it). Your agents start it as a stdio MCP server; you don't run it yourself.

The install is editable: it runs the code in this checkout, so `git pull` and a restart of the agent pick up changes. After a pull that changes dependencies or the version, run `pipx reinstall --python python3.13 ctfd-mcp`. It rebuilds the environment and keeps the editable link. (`pipx install --force` reuses the old environment and can leave outdated dependencies behind.) See [Updating and checking your install](#updating-and-checking-your-install).

If you installed it with `uv tool` before, remove that first: `uv tool uninstall ctfd-mcp`. Both put the `ctfd-mcp` command in `~/.local/bin`, so agent configs keep working after the switch.

## Log in

Credentials live in `~/.ctfd-mcp/`, the way the rangesio and metactf toolkits keep theirs (`~/.rangesio-mcp/`, `~/.metactf-mcp/`). Save them once with `ctfd-mcp login`: the token is asked for privately, so it never passes through an agent, and it is checked against CTFd before it is saved.

```bash
ctfd-mcp login     # asks for the CTFd URL and an API token (CTFd: Settings > Access Tokens)
ctfd-mcp status    # checks them: the logged-in user, and when the token expires
```

| Command | What it does |
|---|---|
| `ctfd-mcp login [--url URL]` | Save an API token (the default) |
| `ctfd-mcp login --session` | Save the `session` cookie from a browser login, for events without tokens |
| `ctfd-mcp login --username NAME` | Log in with your password once and save the resulting session; the password is never stored |
| `ctfd-mcp login --from-env` | Import `CTFD_URL` with `CTFD_TOKEN`, `CTFD_SESSION` or `CTFD_USERNAME` + `CTFD_PASSWORD`, plus the old `CTFD_*` settings, from your environment (one-time migration) |
| `ctfd-mcp login ... --stdin` | Read the token, cookie or password from stdin instead of prompting, e.g. from a password manager |
| `ctfd-mcp login ... --no-verify` | Save without checking with CTFd first, e.g. while the event's site is not up yet (a `--username` login still needs CTFd) |
| `ctfd-mcp status` | Check the saved credentials against CTFd |
| `ctfd-mcp logout` | Delete them |

- `~/.ctfd-mcp/credentials.json` holds the URL and the token or session cookie. The file and its folder are readable only by you (`600` / `700`), and it is written atomically.
- One CTFd at a time: logging in to another event replaces the previous one. Running servers pick up a new login (or a settings change) on their next tool call, so there is no need to restart your agents; a download already in progress finishes first.
- If CTFd cannot be reached, or the URL does not answer like a CTFd, `login` says so and saves nothing ("Could not reach CTFd at ..."); a rejected token or password reads "CTFd did not accept these credentials".
- Environment variables (`CTFD_URL`, `CTFD_TOKEN`, ...) and `.env` files are no longer read. After `ctfd-mcp login --from-env`, remove the `export CTFD_...` lines from your shell profile.
- A session from `--session` or `--username` eventually expires; `check_auth` then reports `auth_failed`, and `ctfd-mcp login` saves a fresh one. The server never logs in again by itself, since it does not keep your password.

### Settings

Optional settings live in `~/.ctfd-mcp/config.json`. Change them with `ctfd-mcp config`:

```bash
ctfd-mcp config                                                    # show them
ctfd-mcp config download_dir /mnt/c/Users/<you>/Documents/GitHub   # set one
ctfd-mcp config --unset download_dir                               # back to the default
```

| Setting | Default | Purpose |
|---|---|---|
| `download_dir` | `$HOME/GitHub` | Where downloads go; each event gets a folder in it |
| `event_name` / `event_id` | page title / from the URL | Event name and ID used for downloads |
| `max_download_mb` | `500` | Attachments larger than this are skipped and reported |
| `timeout` / `connect_timeout` / `read_timeout` | `20` / `10` / `15` | HTTP timeouts in seconds |
| `user_agent` | `ctfd-mcp/<version>` | HTTP User-Agent |

## Add it to your agents

`scripts/install.sh` does this for every agent it finds; the entries below are what it writes. Each agent starts `~/.local/bin/ctfd-mcp` over stdio, and its config holds only that command: no credentials, no environment variables, since the server reads `~/.ctfd-mcp/`. The examples use the `/home/kali` home directory; use your own. Restart the agent after changing its config.

### Claude Code

```bash
claude mcp add --scope user ctfd -- /home/kali/.local/bin/ctfd-mcp
```

`--scope user` makes it available in every project (it is saved in `~/.claude.json`); `claude mcp list` shows it.

### Codex

`~/.codex/config.toml`:

```toml
[mcp_servers.ctfd]
command = "/home/kali/.local/bin/ctfd-mcp"
tool_timeout_sec = 600
```

Codex gives MCP tools 60 seconds by default; `download_all_challenges` and `fetch_new_challenges` download one challenge at a time and can take minutes on a large event.

### Gemini CLI

`~/.gemini/settings.json`, under `mcpServers`:

```json
"ctfd": {
  "command": "/home/kali/.local/bin/ctfd-mcp",
  "args": []
}
```

### Cursor

`~/.cursor/mcp.json`, under `mcpServers`:

```json
"ctfd": {
  "command": "/home/kali/.local/bin/ctfd-mcp",
  "args": []
}
```

### Windows agents, through WSL

Codex, Cursor and Gemini CLI on Windows can run the Linux install through `wsl.exe`. Replace `kali-linux` and `kali` with your distribution (`wsl --list`) and Linux user.

Cursor (`%USERPROFILE%\.cursor\mcp.json`) and Gemini CLI (`%USERPROFILE%\.gemini\settings.json`), under `mcpServers`:

```json
"ctfd": {
  "command": "C:\\Windows\\System32\\wsl.exe",
  "args": ["--distribution", "kali-linux", "--user", "kali", "--cd", "/home/kali",
           "--exec", "/home/kali/.local/bin/ctfd-mcp"]
}
```

Codex (`%USERPROFILE%\.codex\config.toml`):

```toml
[mcp_servers.ctfd]
command = "C:\\Windows\\System32\\wsl.exe"
args = ["--distribution", "kali-linux", "--user", "kali", "--cd", "/home/kali", "--exec", "/home/kali/.local/bin/ctfd-mcp"]
tool_timeout_sec = 600
```

They run as your Linux user, so they share the `~/.ctfd-mcp/` you log in to on the Linux side: nothing else to set up on Windows.

### Check that it works

Run `ctfd-mcp status` in a terminal, or ask an agent to run `check_auth`. Both should report `status: ok` with your username (and, with a token, when the token expires). `config_error` means you are not logged in yet: run `ctfd-mcp login`.

## Updating and checking your install

The install is editable, so updating is a pull and a restart:

```bash
cd ~/GitHub/ctfd-mcp                         # your checkout
git pull
pipx reinstall --python python3.13 ctfd-mcp  # only after dependency or version changes
```

Then restart your agents (in Claude Code, reconnect `ctfd` in `/mcp`): a running agent keeps the code it started with. Re-run `scripts/install.sh` when an update changes how agents are set up (for example the Codex `tool_timeout_sec`); it is safe to run again.

To check that you have the latest, from the checkout:

```bash
# 1. Is the checkout at the newest main?  "## main...origin/main" means yes; "[behind N]" means git pull.
git fetch -q && git status -sb | head -1

# 2. Does the installed version match the code?  If not: pipx reinstall --python python3.13 ctfd-mcp
ctfd-mcp --version
grep '^version' pyproject.toml

# 3. Is it editable, running from this checkout?  Should print the checkout's path.
pipx runpip ctfd-mcp show ctfd-mcp | grep -i 'editable project location'

# 4. Does it load?  Should match the number of tools under "Exposed tools".
"$(pipx environment --value PIPX_LOCAL_VENVS)/ctfd-mcp/bin/python" -c \
  "import asyncio; from ctfd_mcp.server import mcp; print(len(asyncio.run(mcp.list_tools())), 'tools')"
```

These ask pipx for its own paths, which differ between pipx versions (`~/.local/pipx` or `~/.local/share/pipx`).

## What changed in 0.3.0

Updating from 0.2.0? Run `git pull && scripts/install.sh`: it reinstalls, imports your old `CTFD_*` variables once (`ctfd-mcp login --from-env`) and updates the agent configs. Then remove the `export CTFD_...` lines from your shell profile.

- **Credentials** are saved in `~/.ctfd-mcp/` with `ctfd-mcp login` (see [Log in](#log-in)); `CTFD_*` environment variables and `.env` files are no longer read, and agent configs no longer pass them. A password is used once, for a session, and never stored, so an expired session needs a new `ctfd-mcp login`.
- **Settings** (`download_dir`, timeouts, ...) moved to `ctfd-mcp config`.
- **New tools:** `download_all_challenges`, `fetch_challenge_hints` and `extend_all_active_instances`.
- **Instance tools renamed** to match the rangesio and metactf toolkits: `start_container` -> `start_challenge_instances`, `get_container_status` -> `check_challenge_instances`, `extend_container` -> `extend_challenge_instances`, `stop_container` -> `stop_challenge_instances`, `get_active_instances` -> `list_active_instances`. Update any permission rules that name the old ones.
- **Solved status:** a correct flag (or `already_solved`) marks the challenge solved in its downloaded `problem.md` and the event README.
- **Downloads** keep your notes in `problem.md`, and `start_challenge_instances` reuses an instance that is already running.
- **Instances:** `check_challenge_instances` answers `has_instance: false` for a challenge without one.
- **Codex** gets `tool_timeout_sec = 600`, since whole-event downloads take longer than its 60-second default.
- `ctfd-mcp --version` shows the installed version.

## Exposed tools

- `check_auth()` — verify the configured credentials against CTFd (see [Checking your credentials](#checking-your-credentials)). Returns `status`, `ctfd_url`, `auth_method` and, when valid, `user` and `team_id`; with token auth, also token expiry dates and a `token_warning` when the token expires within 3 days. Never returns the token or cookie.
- `get_challenge_list(category?, only_unsolved?)` — list visible challenges, optional category/unsolved filter. Each entry has `solves` (how many accounts solved it: sort unsolved challenges by it to find the easiest points) and `locked` (`true` when prerequisite challenges must be solved first; CTFd then hides `solves`, and may show the name and category as `???`). Also `downloaded` and `folder`: whether, and where, you have downloaded it (see [Downloading challenges](#downloading-challenges)).
- `get_challenge(challenge_id)` — description (HTML + `description_text`), metadata, attachment URLs, solved status, `solves`, `attempts` / `max_attempts` / `attempts_remaining` (`null` when attempts are unlimited) and `hints` (`id`, `title`, `cost`, `unlocked`, plus `content` for unlocked hints). Hints are never unlocked by this server, since unlocking can cost points: unlock them in the CTFd UI, then read them with `get_challenge_hints` or `get_hint`, or update a downloaded `problem.md` with `fetch_challenge_hints`.
- `get_challenge_hints(challenge_id)` — the hints you have already unlocked for a challenge, with `content`, plus the `locked` ones (`id`, `title`, `cost`) so you can decide what to unlock in the CTFd UI.
- `fetch_challenge_hints(challenge_id?, name?)` — after unlocking a hint in the CTFd UI, refresh the Hints section of the challenge's downloaded `problem.md`. Only that section changes (notes, attachments and instance details are kept); never unlocks anything or touches instances.
- `get_hint(hint_id)` — one hint: `title`, `cost`, `challenge_id`, `unlocked`, and `content` when unlocked. A hint that requires other hints first returns `unlocked: false` with CTFd's `message`.
- `get_challenge_solves(challenge_id, limit?)` — who solved a challenge and when: `solve_count`, `first_blood` and `recent_solves` (newest first, up to `limit`, default 10; `0` or `null` for all), each with `account_id`, `name` and `date`. Useful to spot challenges others find solvable, or ones that were just fixed. Unavailable when the organizers hide scores or accounts; it honors the scoreboard freeze.
- `post_challenge_attempt(challenge_id, flag)` — attempt a flag; returns CTFd's `status` and `message` (see [Flag submission results](#flag-submission-results)). When the challenge is solved and you downloaded it, its `problem.md` and the event README are marked solved.
- `get_user_private_submissions(challenge_id, limit?)` — your past submissions for a challenge, newest first: the flag you typed (`provided`), its result (`type`) and `date`; in team mode the team's, with the submitting `user`. Check it before guessing on a challenge with limited attempts, so a wrong flag is not sent twice. Organizers must enable CTFd's `view_self_submissions` setting (off by default); otherwise it returns `enabled: false`. CTFd caches the list for up to 60 seconds.
- `get_challenge_solution(challenge_id)` — the organizers' published solution (write-up) for a challenge, CTFd 3.8+: `available`, `unlocked`, `state` and `content` (cut at 20,000 characters, with `truncated` and `length` when longer). Some events publish solutions to everyone (`state: "visible"`), some only after you solve the challenge (`state: "solved"`). CTFd only sends the content after you unlock the solution in its UI: that is free and does not affect scoring, but CTFd records it, so like hints this server never unlocks it. Until then `unlocked` is `false` with a `message`.
- `get_new_challenges()` — the unlocked challenges you have not downloaded yet, each flagged `new` (appeared since your last download) and `newly_unlocked`, plus the still-locked ones. Read-only.
- `fetch_new_challenges(start_instance?)` — download all of those, one at a time, exactly like `download_challenge`, starting instances for the unsolved ones (see [Downloading challenges](#downloading-challenges)).
- `download_all_challenges(start_instance?)` — download every unlocked challenge, one at a time, like `download_challenge`: new ones are downloaded and ones you already have are refreshed (notes kept, unchanged files left alone), starting instances for the unsolved ones.
- `download_challenge(challenge_id?, name?, start_instance?)` — download a challenge, by id or by exact name (case-insensitive), into a local workspace with `problem.md` and its attachments, and by default start its instance (see [Downloading challenges](#downloading-challenges)). Returns the local paths, each file's status and the instance status.
- `start_challenge_instances(challenge_id)` — start your per-player instance, or reuse it if it is already running, and return its status with `started` (see [Challenge instances](#challenge-instances)).
- `check_challenge_instances(challenge_id)` — whether your instance is running, how to connect (`connection_info`) and how long it has left (`remaining_seconds`, `expires_at`). For a challenge without an instance (any type other than ctfd-whale, ctfd-owl or k8s) it answers `has_instance: false` instead of an error; `start_challenge_instances`, `extend_challenge_instances` and `stop_challenge_instances` refuse such challenges with the same plain message.
- `list_active_instances()` — your running instances: checks every unlocked challenge that has one and returns the running ones, so you can find which challenge holds your one instance. Read-only.
- `extend_challenge_instances(challenge_id)` — extend (renew) your instance's time and return its new status. ctfd-whale and ctfd-owl only.
- `extend_all_active_instances()` — extend every instance that is running now, one at a time, reporting each result or refusal. Never starts a stopped instance.
- `stop_challenge_instances(challenge_id?, container_id?)` — stop your instance, by `challenge_id`. `container_id` is only needed for the legacy `/api/v1/containers` plugin.
- `get_scoreboard_list(limit?, neighbors?)` — standings (`pos`, `name`, `score`, `account_id`, `account_type`, plus `bracket` and team `members` when present). Returns the top `limit` entries (default 10; `0` or `null` for all), `total` (the full number of ranked accounts) and your own position (see [Your position on the scoreboard](#your-position-on-the-scoreboard)).
- `get_scoreboard_detail(count?, recent?, bracket_id?)` — the top `count` accounts (default 10, max 50) with their solve timelines: `solve_count`, `last_solve` and the `recent` latest solves (default 3) with challenge names, to see what the leaders are solving right now. Awards are not counted as solves. Your own row is marked `"me": true` (your team's in team mode). `bracket_id` limits it to one bracket.
- `my_progress()` — your `user` (id, name, score, place), your `team` in team mode, and your solves (`challenge_id`, `name`, `category`, `value`, `date`) with `solve_count` and `solves_by_category`. `solves_scope` says whether the solves are the user's or the team's.
- `get_notification_list(since_id?, limit?)` — organizer announcements (challenge fixes, flag-format changes, free hints), newest first: `id`, `title`, `content`, `date`. Returns up to `limit` (default 20; `0` or `null` for all), `total`, and `latest_id`: pass it as `since_id` next time to get only new announcements (it stays at `since_id` when nothing is new).

`get_challenge` returns attachments as absolute URLs in `files`. CTFd signs them for your account, so treat them like download links; `download_challenge` saves the files without writing the links to disk.

To see what is left to solve, combine `my_progress()` with `get_challenge_list(only_unsolved=true)`.

## Downloading challenges

`download_challenge` builds the same workspace layout as the rangesio downloader, from what CTFd exposes:

```
<download_dir>/<Event>/README.md                  index of downloaded challenges, by category
<download_dir>/<Event>/<Category>/<Challenge>/problem.md
<download_dir>/<Event>/<Category>/<Challenge>/files/<attachments>
```

- `problem.md` has YAML front matter (`event`, `event_id`, `category`, `challenge`, `challenge_id`, `points`, `solved`, ...), a Metadata table, and one `## Q1.` section with the challenge's own Metadata (event name, ID and URL, points, solves, attempts, type, tags, author, challenge URL), the prompt between `<!-- ctfd-challenge:start -->` / `<!-- ctfd-challenge:end -->`, connection info, attachments (local link, size, SHA-256), hints (unlocked ones with their content, locked ones with their cost) and how to submit. ctf-writeup reads it as question 1.
- Signed attachment URLs are not written to disk: anyone holding one can download the file.
- Challenges with a per-player instance get it started by default, after the attachments are downloaded, and `problem.md` records it: the `instance_running` / `instance_connection` / `instance_expires_at` front matter, an `Instance` metadata row, and the connection details and expiry under Connection. An instance already running for the challenge is reused. One running for another challenge is left alone (`problem.md` says so); nothing is ever stopped. A failed start (for example the plugins' one-request-a-minute limit) is recorded, and the download still completes. These details are a snapshot: instances expire and can move, so `check_challenge_instances` has the current ones. Pass `start_instance: false` to download without starting anything.
- `problem.md` ends with a `## Notes` section: anything between its `<!-- ctfd-notes:start -->` / `<!-- ctfd-notes:end -->` markers is kept when the challenge is downloaded again or its hints are refreshed. Everything else in `problem.md` is regenerated.
- Solving a challenge marks its `problem.md` and the index solved straight away (see [Flag submission results](#flag-submission-results)); the other details in `problem.md` (solve counts, attempts) are as of the last download.
- Re-running is safe. `problem.md` and the index are regenerated (new hints, solve counts), unchanged attachments are kept, and an attachment the organizers changed is saved next to the old copy as `<name> (updated <date>)`. A `problem.md` or `README.md` you wrote yourself is never overwritten: the tool writes `problem.ctfd.md` / `ctfd-index.md` instead.
- Folder names keep their case and spaces; characters Windows does not allow become `_`. Paths always come from CTFd data, never from the caller, so nothing is written outside the event folder.
- Attachments on other hosts (S3, a CDN) are downloaded without CTFd credentials.

To keep up as an event releases challenges, `get_new_challenges` lists what you have not downloaded yet, flagging what is `new` since your last download and what is `newly_unlocked`; it writes nothing. `fetch_new_challenges` downloads all of them (`download_all_challenges` also refreshes the ones you already have), starting instances for the unsolved ones (plugins usually allow one at a time, so the rest record why theirs did not start). Downloads run one at a time, even when an agent calls several in parallel.

CTFd has no event ID and keeps its name in an admin-only setting, so the event name is read from the site's page title, and the ID is derived from the CTFd URL (`ctf.example.com`). The `download_dir`, `event_name`, `event_id` and `max_download_mb` settings change where downloads go and how the event is named (see [Settings](#settings)); `download_dir` defaults to `$HOME/GitHub`, so challenges land in `$HOME/GitHub/<Event>/...`.

## Challenge instances

Challenges with a per-player instance are served by a plugin, chosen from the challenge type:

| Type | Plugin | Routes used | Status | Start / stop | Extend |
|---|---|---|---|---|---|
| `dynamic_docker` | ctfd-whale ([frankli0324](https://github.com/frankli0324/ctfd-whale)) | `/api/v1/plugins/ctfd-whale/container?challenge_id=` | yes | yes | yes |
| `dynamic_docker` | ctfd-whale ([glzjin](https://github.com/glzjin/CTFd-Whale), original) | `/plugins/ctfd-whale/container?challenge_id=` | yes | yes | yes |
| `dynamic_docker` | legacy containers API | `POST /api/v1/containers`, `DELETE /api/v1/containers/{container_id}` | no | yes | no |
| `dynamic_check_docker` | ctfd-owl | `/plugins/ctfd-owl/container?challenge_id=` | yes | yes | yes |
| type containing `k8s` | Kubernetes-style | `/api/v1/k8s/{create,get,delete}` (multipart form) | yes | yes | no |

For `dynamic_docker`, the whale routes are tried in the order above (the one that answers is remembered), then the legacy API, then `/api/v1/k8s`, since some events keep the type while serving instances from k8s.

- Status is normalized: `running`, `connection_info` (`nc host port`, `host:port` or a URL), and `remaining_seconds` / `expires_at` (k8s: `expires_at` and `extend_available`). When your one running instance belongs to another challenge, `running` is `false` with a `message` saying so; `list_active_instances` finds which challenge holds it.
- `start_challenge_instances` checks first: an instance already running for the challenge is reused, and one running for another challenge is left alone, so no start is sent that the plugin would refuse. Instance start/extend/stop and downloads run one at a time, so parallel tool calls queue instead of racing.
- The plugins usually allow one instance per player, about one start/extend/stop request per minute, and a limited number of renewals; their refusals come back as errors with the plugin's message (`Request Too Fast!`, `Max renewal count exceed.`).
- Extending k8s instances is not supported: the plugin's extend endpoint is not documented, and this server does not guess endpoints that change state. Use the CTFd UI.
- The whale and owl request and response formats come from the plugins' source; none of these plugins run in the stock CTFd image, so they are tested against those formats rather than a live plugin.

## Tool names and the CTFd API

Tools that wrap one CTFd endpoint are named after its operation ID in the [CTFd API docs](https://docs.ctfd.io/docs/api/redoc/). The others combine several endpoints or call plugin endpoints, so they keep descriptive names.

Every `get_*` tool, plus `check_auth`, `my_progress`, `check_challenge_instances` and `list_active_instances`, is read-only: it never downloads or writes files, submits flags, unlocks hints, or starts, extends or stops instances, and its description says so. Only `post_challenge_attempt`, `download_challenge`, `download_all_challenges`, `fetch_new_challenges`, `fetch_challenge_hints`, `start_challenge_instances`, `extend_challenge_instances`, `extend_all_active_instances` and `stop_challenge_instances` change anything; their descriptions say what they change and what they never do.

| Tool | CTFd API |
|---|---|
| `get_challenge_list` | `GET /api/v1/challenges` |
| `get_challenge` | `GET /api/v1/challenges/{challenge_id}` |
| `get_challenge_hints` | Named after `GET /api/v1/challenges/{challenge_id}/hints`. That endpoint is admin-only, so the hints are read from `GET /api/v1/challenges/{challenge_id}` |
| `fetch_challenge_hints` | `GET /api/v1/challenges/{challenge_id}`, then rewrites the Hints section of the local `problem.md` |
| `get_hint` | `GET /api/v1/hints/{hint_id}` |
| `get_challenge_solves` | `GET /api/v1/challenges/{challenge_id}/solves` |
| `post_challenge_attempt` | `POST /api/v1/challenges/attempt` |
| `get_user_private_submissions` | `GET /api/v1/users/me/submissions?challenge_id=...` (on a 403, `GET /api/v1/users/me` tells a disabled setting from bad credentials) |
| `get_challenge_solution` | `GET /api/v1/challenges/{challenge_id}/solution`, then `GET /api/v1/solutions/{solution_id}` for the content |
| `get_scoreboard_list` | `GET /api/v1/scoreboard`, plus `GET /api/v1/users/me` to find your row |
| `get_scoreboard_detail` | `GET /api/v1/scoreboard/top/{count}`, plus `GET /api/v1/challenges` for challenge names and `GET /api/v1/users/me` to mark your row |
| `get_notification_list` | `GET /api/v1/notifications` (the spec misspells the operation ID as `get_notificantion_list`) |
| `check_auth` | `GET /api/v1/users/me`, reported as a status; with token auth also `GET /api/v1/tokens` |
| `my_progress` | `GET /api/v1/users/me` and `/users/me/solves`, or `/teams/me` and `/teams/me/solves` in team mode |
| `get_new_challenges` / `fetch_new_challenges` / `download_all_challenges` | `GET /api/v1/challenges` compared with the event's `.ctfd-mcp-download.json`; `fetch_new_challenges` and `download_all_challenges` then download each like `download_challenge` |
| `download_challenge` | `GET /api/v1/challenges` (to find a name), `GET /api/v1/challenges/{challenge_id}`, the signed attachment URLs, and the site's page title for the event name |
| `start_challenge_instances` / `check_challenge_instances` / `list_active_instances` / `extend_challenge_instances` / `extend_all_active_instances` / `stop_challenge_instances` | Plugin endpoints, by challenge type: ctfd-whale `/api/v1/plugins/ctfd-whale/container` or `/plugins/ctfd-whale/container`, ctfd-owl `/plugins/ctfd-owl/container`, k8s `/api/v1/k8s/{create,get,delete}` (see [Challenge instances](#challenge-instances)) |

Renamed in 0.2.0: `list_challenges` -> `get_challenge_list`, `challenge_details` -> `get_challenge`, `submit_flag` -> `post_challenge_attempt`. Update any permission rules that name them, for example `mcp__ctfd__submit_flag`.

Renamed in 0.3.0, to match the instance tools of the rangesio and metactf toolkits (`*_challenge_instances`, `list_active_instances`, `extend_all_active_instances`): `start_container` -> `start_challenge_instances`, `get_container_status` -> `check_challenge_instances`, `extend_container` -> `extend_challenge_instances`, `stop_container` -> `stop_challenge_instances`, `get_active_instances` -> `list_active_instances`. CTFd gives one instance per challenge; the plural keeps the names the same across the three servers.

## Flag submission results

`post_challenge_attempt` returns CTFd's verdict as `status` and `message` instead of raising, including the refusals CTFd sends with HTTP 403/429:

| `status` | Meaning |
|---|---|
| `correct` / `incorrect` / `partial` | CTFd's verdict. An `incorrect` message usually says how many tries remain. |
| `already_solved` | You (or your team) solved it before. |
| `ratelimited` | Not accepted: no tries remaining (`"You have 0 tries remaining"`), submitting too fast (`retry_after` gives the seconds when CTFd sends it), or another submission still being processed. Stop guessing. |
| `paused` | The organizers paused the CTF. |
| `forbidden` | CTFd refused with its own message, e.g. the CTF has ended or has not started, or you need to join a team first. |
| `authentication_required` | CTFd does not see you as logged in: run `check_auth()`, and `ctfd-mcp login` if the token or session has expired. |

When the result is `correct` or `already_solved` and you downloaded the challenge, its `problem.md` (front matter `solved: true` and the Solved row) and the event README are marked solved at once, without asking CTFd anything else; `marked_solved_locally` lists the files changed. A problem with those files never fails the submission: it is reported in `local_note`. Challenges you have not downloaded are left alone.

Check `attempts_remaining` in `get_challenge` before guessing on challenges with limited attempts. Submissions are never retried automatically, so a flaky connection cannot use up attempts.

## Your position on the scoreboard

`get_scoreboard_list` looks up your account with the same `GET /api/v1/users/me` request `check_auth` uses, and matches it by account id (your team's id in team mode). Ids are stable; names can be edited, and a user and a team can share a name.

- Your row is marked `"me": true` in `standings` and also returned as `me`.
- If you are outside the top `limit`, `around_me` lists your row with `neighbors` rows above and below (default 2), so you can see who you are racing. Rows already in `standings` are not repeated.
- If you are not on the board (no points yet, or hidden from the scoreboard), or your account cannot be looked up, `me` is `null` and `me_note` explains why. The standings are still returned.

## Checking your credentials

Call `check_auth()` before an event starts, or whenever other tools fail with auth errors. It makes one real request (`GET /api/v1/users/me`) with the configured credentials, so it catches expired tokens and sessions, not just missing ones. Unlike the other tools it returns a status instead of raising:

| `status` | Meaning | What to do |
|---|---|---|
| `ok` | Credentials work. `user` and `team_id` say who you are logged in as. | Nothing. |
| `auth_failed` | CTFd rejected the credentials: an invalid or expired token, or an expired session cookie. `message` says which when CTFd reports it (for example, an expired token). | Generate a new token in CTFd under Settings > Access Tokens and save it with `ctfd-mcp login` (or log in again with `--session` / `--username`). |
| `unreachable` | No connection to the CTFd URL (DNS, refused connection, TLS error, timeout). | Check the URL, VPN and network. |
| `error` | Something answered, but not like CTFd (an HTML page, a 404, or no user record). | Check that the saved CTFd URL points at the CTFd instance itself (`ctfd-mcp login`). |
| `config_error` | Not logged in, or `~/.ctfd-mcp/` holds something invalid. | Run `ctfd-mcp login` (see [Log in](#log-in)). |

`auth_method` reports which saved credential was used: `token`, or `session` (a browser cookie, or the session `ctfd-mcp login --username` saved).

With token auth, `check_auth` also reads `GET /api/v1/tokens` so a token cannot expire unnoticed mid-event:

- `tokens`: every API token on the account, with `expiration` and `expires_in_days`.
- `token_expires_in_days`: the token in use, when it can be identified. CTFd does not say which token is in use, but it must be an unexpired one, so this is set when the account has exactly one.
- `token_warning`: added when that token (or, with several unexpired tokens, the soonest one) expires within 3 days.
- `tokens_note`: set instead of the above when the list could not be read; `status` is unaffected.

CTFd sends expired sessions and rejected logins to `/login` with a redirect. `check_auth` does not follow that redirect, so these show up as `auth_failed` instead of a confusing HTML response.

## MCP resources

- `resource://ctfd/challenges/{challenge_id}` — markdown snapshot of a challenge (metadata, attempts used when attempts are limited, description, attachment URLs, connection info and hints if present; locked hints show only their cost).

## Error handling

- Not logged in, or invalid settings in `~/.ctfd-mcp/` -> `Configuration error: ...`, naming `ctfd-mcp login` or the file to fix.
- 401/403 -> auth failed, check token or session cookie. When CTFd says the token has expired, the error says so and points to Settings > Access Tokens. When CTFd gives a reason for a 403 (the CTF has ended, a challenge is locked), the error reads `Forbidden: CTFd refused the request: <reason>` instead, since the credentials themselves are fine. Flask's generic 401/403/404 texts are left out of messages.
- Redirect to `/login` -> the session expired or the credentials were rejected. It is reported as an auth error naming the login redirect, instead of returning the login page's HTML; run `ctfd-mcp login` again.
- Wrong username or password -> `ctfd-mcp login --username` reports "CTFd rejected the username or password" and saves nothing. A 403 on the login form means CTFd rejected its CSRF nonce, and is reported as a login failure too.
- Unsure whether credentials are the problem? Run `check_auth()` (see [Checking your credentials](#checking-your-credentials)).
- 404 -> not found (or the event's instance plugin is missing).
- An instance tool on a challenge that has no instance -> a plain message naming the challenge and its type (checked locally, so not an API error); `check_challenge_instances` answers `has_instance: false`.
- No connection -> `Network error talking to CTFd (<error type>)`, after the retries below for read-only requests.
- 429 -> rate limited (Retry-After and CTFd's message if present). For `post_challenge_attempt`, 403/429 refusals are results, not errors (see [Flag submission results](#flag-submission-results)).
- Other HTTP/API errors -> surfaced as MCP errors with CTFd's message, or the page text trimmed to 500 characters (so a proxy error page does not flood the conversation).

### Retries

CTFd instances often struggle in the first minutes of an event. Read-only requests (GET) are retried up to twice, after 0.5s and 1.5s, on HTTP 502/503/504 and on connection errors (DNS failure, refused or reset connection).

- Timeouts are not retried: the request already waited the full timeout (the `timeout` / `read_timeout` settings).
- Requests that change state (`post_challenge_attempt`, starting/stopping instances) are never retried, so a retry cannot spend an attempt or start a second instance.

## Notes and troubleshooting

- Instance tools need the event's instance plugin; see [Challenge instances](#challenge-instances). With a token, requests to plugin routes (`/plugins/...`) are sent as JSON, since CTFd only accepts token auth on JSON requests. Some owl setups only accept a browser session: log in with `ctfd-mcp login --session` (the CSRF token is fetched automatically).
- If the server redirects you to `/login` (302) when using a token, switch to a browser session cookie: `ctfd-mcp login --session`, with the `session` cookie from logging in in a browser. `check_auth()` reports this case as `auth_failed` with the redirect target in `message`.
- `ctfd-mcp login --username` logs in once with your password and saves the resulting session cookie (the password is not stored). When the session expires, run it again.
- Organizers can hide the scoreboard (common during the final hour of an event). CTFd then answers `/api/v1/scoreboard` with 403, and `get_scoreboard_list` reports that scores may be hidden instead of a generic auth error. `place` in `my_progress` can be `null` for the same reason.
- In team mode, `my_progress` reads `/api/v1/teams/me` and `/api/v1/teams/me/solves`, so the score, place and solves are the team's (what the scoreboard ranks). In user mode it reads `/api/v1/users/me/solves`.

## Support / feedback

If something breaks or you have questions, reach out:
- Telegram: @ismailgaleev
- Jabber: ismailgaleev@chat.merlok.ru
- Email: umbra2728@gmail.com

## Testing

Run `uv run pytest`. The tests are offline: CTFd is mocked, and tests that touch `~/.ctfd-mcp/` use a temporary home folder, so your saved login is never read or changed. `tests/test_docs.py` checks this README against the code: the tool list and parameters, which tools change things, the settings, the `login` options and the section links. See `CONTRIBUTING.md` for what each test file covers.

## Development

Development uses [uv](https://docs.astral.sh/uv/) for a separate environment with the test and lint tools; the pipx install above is what your agents run.

- Dev dependencies: `uv sync --group dev`
- Lint/format: `uv run ruff check .` and `uv run ruff format .`
- Tests: `uv run pytest`
- Pre-commit: `uv run pre-commit install` (see `CONTRIBUTING.md`)

## License

Apache-2.0. See `LICENSE`.
