---
name: agent-runner
description: >
  Split-privilege handoff workflow for Linux hosts using agent-queue,
  agent-runner, to-agent, and watch-agent-inbox. Enables an unprivileged AI
  agent to run safe sandboxed tasks autonomously while handing off privileged
  actions as tiny, SHA-256-pinned 1-click approvals.
---

# `agent-runner` Split-Privilege Handoff Skill

Use this skill whenever an unprivileged AI agent needs a human operator to approve and execute a privileged command (service deploy, production git promotion, release signing, or root maintenance) on a Linux host.

## Core Privilege Model

1. **Tier 1 (Autonomous, zero-prompt):** Run pre-approved read-only or isolated sandbox wrappers (`sudo -n /usr/local/bin/agent-*`) directly without bothering the operator.
2. **Tier 2 (Human-approved, 1-click):** For any action that deploys new code, restarts production services, promotes commits to `main`/production, or publishes signed artifacts:
   - Prefer a **2-line script** calling a root-owned audited helper in `/usr/local/sbin/act-*` (never sudo-allowlisted to the agent) instead of writing a 150-line custom bash script.
   - Enqueue it with `agent-queue` so the operator inspects the 2-line script in `agent-runner`, presses `Enter`, and `to-agent` atomically pipes output back.
3. **Post-action verification (Autonomous):** Immediately after the operator runs the job, resume read-only log/HTTP/status checks autonomously.

## 1. Script & Queue Rules

- **Write an `0750` script** inside `$AGENT_RUN_DIR` (default `~/.agent-run/<label>-rN.sh`) with an `EXIT` trap:
  ```bash
  #!/usr/bin/env bash
  set -euo pipefail
  LABEL="deploy-myapp-r1"
  trap 'rc=$?; if [ "$rc" -eq 0 ]; then echo "Done with ${LABEL}"; else echo "Done with ${LABEL} (exit ${rc})"; fi' EXIT
  /usr/local/sbin/act-deploy myapp --build
  ```
- **Enqueue via `agent-queue` (SHA-256 pinned):**
  ```bash
  agent-queue -c <conv-id> -l <label>-rN -s "<short 1-line summary>" ~/.agent-run/<label>-rN.sh
  ```
  The operator sees `[WAIT]` pop up in `agent-runner`, previews the script, and presses `Enter` (which verifies path, owner, permissions, and SHA-256 against TOCTOU before running and auto-piping to `to-agent`).
- **Fallback one-liner** (if `agent-runner` is not open):
  ```bash
  bash ~/.agent-run/<label>-rN.sh 2>&1 | tee /dev/tty | to-agent -c <conv-id> <label>-rN
  ```

## 2. Race-Free Wakeup (`watch-agent-inbox`)

Do **not** launch `watch-agent-inbox` before the operator starts the job if your UI shows a busy indicator while waiting for user input. Instead:

1. Present the 1-line summary, script path, and fallback command, and ask the operator to start the job in `agent-runner` and click **Started / Done** (immediately — no need to wait for completion).
2. As soon as the operator confirms, run:
   ```bash
   watch-agent-inbox --label <label>-rN <conv-id> 7200
   ```
   - **Already finished:** Matches `# label: <label>-rN` in `conv-<conv-id>.txt` and returns the full output synchronously in `< 10ms`.
   - **Still running:** Waits cleanly until `to-agent` atomically writes `# label: <label>-rN`, then returns the full output.

## 3. Optional Two-Phase Auto-Wakeup (Long Unattended Jobs)

When the operator explicitly asks for hands-free auto-wakeup:
1. Run `watch-agent-inbox --wait-start <conv-id> 7200`.
2. When `[watch-agent-inbox] STARTED` fires, immediately start Phase 2 using the printed `# next_watch_cmd:` (`watch-agent-inbox --after-mtime <ns> <conv-id> 7200`).

## 4. `to-agent` Locking & CLI Reference

`to-agent` acquires an exclusive `flock` at `$AGENT_INBOX_DIR/.locks/<label>.lock`:
- **Fail-fast default:** Duplicate concurrent `<label>` runs exit `75` (`EX_TEMPFAIL`) and report holder PID, user, and start time. Different labels run in parallel.
- **Useful flags:** `--status`, `--wait`, `--lock-timeout SECONDS`, `--no-lock`, `-q`, and exec mode `to-agent -c <conv-id> <label> -- <cmd> [args...]`.
