#!/usr/bin/python3 -I
"""Example Tier 1 zero-prompt wrapper for an unprivileged AI agent.

Install to /usr/local/bin/agent-sandbox-test (0755 root:root) and allowlist ONLY
this binary in /etc/sudoers.d/agent-tier1.

Security invariants:
- Python isolated mode (-I) prevents PYTHONPATH / user-site hijacking.
- shell=False everywhere; absolute binary paths only.
- Hardcoded SAFE_ENV strips DOCKER_HOST, LD_PRELOAD, and proxy/secret vars.
- Strict regex + realpath + uid ownership validation on every input.
- Container runs strictly unprivileged (--cap-drop=ALL, --no-new-privileges)
  with zero secret or production mounts.
- Every ALLOW/DENY decision is audited to syslog LOG_AUTHPRIV.
"""

from __future__ import annotations

import argparse
import os
import pwd
import re
import subprocess
import sys
import syslog
from pathlib import Path

DOCKER_BIN = "/usr/bin/docker"
IMAGE = "my-project-ci:local"
AGENT_USER = os.environ.get("AGENT_USER", "agent")
WORKSPACES_ROOT = Path(f"/home/{AGENT_USER}/workspaces")
WORKSPACE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")

SAFE_ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
}


def audit(status: str, detail: str) -> None:
    try:
        syslog.openlog("agent-sandbox-test", syslog.LOG_PID, syslog.LOG_AUTHPRIV)
        syslog.syslog(
            syslog.LOG_INFO if status == "ALLOW" else syslog.LOG_WARNING,
            f"{status} {detail}",
        )
        syslog.closelog()
    except Exception:
        pass


def validate_workspace(name: str, expected_uid: int) -> Path:
    clean = name.strip()
    if not WORKSPACE_RE.fullmatch(clean):
        raise ValueError(f"invalid workspace name: {name!r}")
    target = WORKSPACES_ROOT / clean
    if target.is_symlink():
        raise ValueError(f"workspace cannot be a symlink: {target}")
    resolved = Path(os.path.realpath(target))
    if resolved != target or not resolved.is_dir():
        raise ValueError(f"workspace missing or invalid: {target}")
    if os.lstat(resolved).st_uid != expected_uid:
        raise ValueError(f"workspace must be owned by uid {expected_uid}")
    return resolved


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="agent-sandbox-test")
    p.add_argument("--workspace", required=True, help="Workspace name under ~/workspaces/")
    p.add_argument("--offline", action="store_true", help="Disable container network")
    ns = p.parse_args(argv)

    try:
        pw = pwd.getpwnam(AGENT_USER)
        ws = validate_workspace(ns.workspace, pw.pw_uid)
    except (KeyError, ValueError) as exc:
        audit("DENY", f"workspace={ns.workspace!r} err={exc}")
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    cmd = [
        DOCKER_BIN, "run", "--rm",
        "--user", f"{pw.pw_uid}:{pw.pw_gid}",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--pids-limit=256",
        "--memory=4g",
        "--cpus=2",
    ]
    if ns.offline:
        cmd.append("--network=none")
    cmd.extend([
        "--mount", f"type=bind,src={ws},dst=/workspace,readonly",
        "-w", "/workspace",
        IMAGE,
        "pytest", "-q",
    ])
    audit("ALLOW", f"workspace={ws.name} offline={ns.offline}")
    return subprocess.run(cmd, env=SAFE_ENV, shell=False, timeout=600).returncode


if __name__ == "__main__":
    raise SystemExit(main())
