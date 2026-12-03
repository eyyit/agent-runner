# Security Model

`agent-runner` is designed around **least privilege** for autonomous AI coding agents running on Linux hosts.

## Threat Model

Assume an AI agent session could be misled by prompt injection (e.g., from untrusted web pages, issues, logs, or dependencies) or produce a buggy command. The system prevents the agent from:

1. **Executing unreviewed code as `root` or inside production containers.**
2. **Reading production credentials or signing keys.**
3. **Mutating a queued script after the human operator previews it (TOCTOU).**
4. **Escaping the queue directory via symlinks or path traversal.**

## Security Controls

| Control | Mechanism |
|---|---|
| **Unprivileged agent account** | Agent runs as a dedicated Linux user with NO `sudo ALL` and NO `docker` group membership. |
| **Tier 1 safe wrappers** | Only narrow, isolated Python (`#!/usr/bin/python3 -I`, `shell=False`, hardcoded `SAFE_ENV`, syslog `LOG_AUTHPRIV` audit) wrappers are allowlisted in `/etc/sudoers.d/`. |
| **Root-only audited helpers** | Production actions (`/usr/local/sbin/act-*`) are `0755 root:root` and **never** added to `sudoers`. The agent queues a 2-line script calling the helper; the human approves it with `Enter` in `agent-runner`. |
| **SHA-256 TOCTOU pinning** | `agent-queue` hashes the script at enqueue time; `agent-runner` re-verifies path containment, non-symlink, owner UID, non-world-writable mode, and exact SHA-256 immediately before `exec`. |
| **Per-label locking** | `to-agent` acquires an exclusive `fcntl.flock` lock per label so duplicate concurrent runs fail fast (`exit 75`) instead of racing. |
| **Atomic inbox writes** | Output and `.started` markers are written to `0600` temp files and atomically moved via `os.replace()`. |

## What NOT to Allowlist

- **Never** add `agent-runner`, `/usr/local/sbin/act-*`, or `/home/agent/.agent-run/*.sh` to `sudoers` for the agent user.
- **Never** mount signing keys or production secrets into a container running agent-editable build scripts (e.g., Gradle/npm/Makefile). If local test signing is needed, split into two containers: build unsigned first, then sign only the output artifact in a `--network=none` container with no workspace mount.
