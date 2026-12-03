# `agent-runner`

**Zero-dependency, split-privilege handoff suite + phone-friendly ncurses TUI for AI coding agents on Linux.**

Let an unprivileged AI agent (Antigravity, Claude Code, Codex, Gemini CLI, etc.) work autonomously on code, tests, and read-only diagnostics—while keeping production deploys, restarts, git pushes to `main`, and release signing strictly behind **1-click, SHA-256-pinned human approvals** you can run from a desktop or phone SSH session.

---

## Why This Exists

Running AI coding agents directly as `root` or in the `docker` group means a single prompt injection or bad edit can tamper with live services, credentials, or public releases. On the other hand, manually copy-pasting 150-line bash scripts back and forth kills velocity.

`agent-runner` solves both with a **two-tier split-privilege model**:

```mermaid
flowchart LR
    A["Unprivileged AI Agent\n(no sudo ALL, no docker group)"] -->|"Tier 1: safe read-only / sandbox\n(sudo -n /usr/local/bin/agent-*)"| B["Unit tests, lint, logs,\nisolated emulators"]
    A -->|"Tier 2: privileged action\n2-line script -> agent-queue"| C["SHA-256-pinned Queue\n~/.agent-run/queue/*.json"]
    C --> D["Human Operator in agent-runner\n(desktop or phone SSH TUI)"]
    D -->|"Preview script + Enter\n(TOCTOU SHA-256 check)"| E["Root-only audited helper\n/usr/local/sbin/act-*"]
    E -->|"Auto-piped via to-agent\n(atomic + flock)"| F["Agent Inbox\n~/.agent-inbox/conv-*.txt"]
    F -->|"watch-agent-inbox --label"| A
```

---

## Components (100% Python 3 Stdlib — Zero External Dependencies)

| Tool | Role |
|---|---|
| [`bin/agent-runner`](bin/agent-runner) | Phone-friendly ncurses TUI (`>= 40x12` cols). Shows left-aligned queue stats, previews scripts, enforces path/owner/perm/SHA-256 TOCTOU checks, runs jobs in parallel, renders ANSI colors, and auto-pipes output to `to-agent`. |
| [`bin/agent-queue`](bin/agent-queue) | Enqueues a `0750` script into `<run-dir>/queue/` with an atomic SHA-256-pinned JSON manifest (blocks symlinks, path traversal, and world-writable scripts). |
| [`bin/to-agent`](bin/to-agent) | Atomic inbox writer with per-label `fcntl.flock` locking (fail-fast exit `75` on duplicate labels, `--wait`, `--status`), `.started` markers, and exec mode (`to-agent -c <id> <label> -- <cmd>`). |
| [`bin/watch-agent-inbox`](bin/watch-agent-inbox) | Race-free inbox watcher (`--label` returns in `<10ms` if already finished or waits cleanly if still running; supports 2-phase `--wait-start` / `--after-mtime`). |
| [`skill/agent-runner/SKILL.md`](skill/agent-runner/SKILL.md) | Drop-in agent skill teaching your AI agent the full split-privilege + 1-click handoff workflow. |
| [`templates/`](templates/) | Reference templates for Tier 1 Python `-I` sudoers wrappers, root-only `/usr/local/sbin/act-*` helpers, `sudoers.d`, and `/etc/agent-runner.json`. |

---

## Quickstart

### 1. Create a dedicated unprivileged user for your AI agent (recommended)
```bash
sudo useradd -m -s /bin/bash agent
```

### 2. Install the binaries & directories (or point your AI agent at this README)
```bash
sudo install -m 0755 -o root -g root bin/to-agent bin/agent-queue bin/agent-runner bin/watch-agent-inbox /usr/local/bin/
sudo install -d -m 0750 -o agent -g agent /home/agent/.agent-run /home/agent/.agent-run/queue
sudo install -d -m 0700 -o agent -g agent /home/agent/.agent-inbox
sudo cp templates/config.example.json /etc/agent-runner.json   # edit agent_user / operator_user
```

### 3. Start the operator TUI (desktop or phone SSH)
```bash
sudo agent-runner
```
**Phone-friendly layout:**
- Top bar starts with colored queue counts at column 1 (`1 WAIT  1 RUN  3 PASS  0 FAIL`)—no wasted hostname clutter.
- Bottom bar puts essential actions on the left (`[Enter]Run [x]Kill [d]Dismiss [c]Clear [q]Quit`), fitting comfortably on portrait mobile SSH screens (`>= 40` columns).
- Hidden power keys still work: `v` (toggle script/output), `f` (toggle auto-follow), `↑`/`↓` or `j`/`k` (select), `PgUp`/`PgDn` or `[`/`]` (scroll).

### 4. Install the Agent Skill
Copy [`skill/agent-runner/SKILL.md`](skill/agent-runner/SKILL.md) into your AI agent's skills directory (e.g., `~/.gemini/config/skills/agent-runner/SKILL.md` or `.claude/skills/agent-runner/SKILL.md`).

---

## Configuration

All four tools share the same precedence:
**CLI flags > environment variables > `/etc/agent-runner.json` (or `$AGENT_RUNNER_CONFIG`) > defaults**

| Env Var | JSON Key | Purpose |
|---|---|---|
| `AGENT_USER` | `agent_user` | Expected Linux owner of queued scripts & inbox |
| `AGENT_OPERATOR_USER` | `operator_user` | Optional non-root user allowed for `--as` |
| `AGENT_RUN_DIR` | `run_dir` | Base directory for scripts and `queue/` |
| `AGENT_INBOX_DIR` | `inbox_dir` | Inbox directory for `conv-*.txt` and `.locks/` |
| `AGENT_TO_BIN` | `to_agent_bin` | Path to `to-agent` binary |

---

## Running Tests

```bash
pytest -q
```

Includes unit tests for `to-agent`, `agent-queue`, `agent-runner`, `watch-agent-inbox`, and an automated `test_no_private_leaks.py` guard.

## Security

See [`SECURITY.md`](SECURITY.md) for the full threat model and hardening checklist.

## License

MIT — see [`LICENSE`](LICENSE).
