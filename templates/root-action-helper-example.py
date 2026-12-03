#!/usr/bin/python3 -I
"""Example root-only audited action helper (NOT sudo-allowlisted to the agent).

Install to /usr/local/sbin/act-deploy (0755 root:root).
Instead of asking a human operator to review a 150-line custom bash script every
time an AI agent wants to deploy a service, the agent queues a 2-line script:

    #!/usr/bin/env bash
    exec /usr/local/sbin/act-deploy myapp --build

The operator sees 2 lines in agent-runner, verifies the service name and flags,
presses Enter, and the agent immediately resumes read-only log/HTTP verification.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import syslog
from pathlib import Path

COMPOSE_FILE = Path("/opt/stacks/docker-compose.yml")
DOCKER_BIN = "/usr/bin/docker"
SERVICE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


def validate_compose_file(path: Path = COMPOSE_FILE) -> Path:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"compose file missing or symlink: {path}")
    if os.lstat(path).st_uid != 0:
        raise ValueError(f"compose file must be owned by root: {path}")
    return path


def audit(status: str, detail: str) -> None:
    try:
        syslog.openlog("act-deploy", syslog.LOG_PID, syslog.LOG_AUTHPRIV)
        syslog.syslog(
            syslog.LOG_INFO if status == "ALLOW" else syslog.LOG_WARNING,
            f"{status} {detail}",
        )
        syslog.closelog()
    except Exception:
        pass


def validate_service(name: str) -> str:
    clean = name.strip()
    if not SERVICE_RE.fullmatch(clean):
        raise ValueError(f"invalid service name: {name!r}")
    return clean


def main(argv: list[str] | None = None) -> int:
    if os.geteuid() != 0:
        print("ERROR: act-deploy must be run as root (via agent-runner)", file=sys.stderr)
        return 1

    p = argparse.ArgumentParser(prog="act-deploy")
    p.add_argument("service", help="Compose service name")
    p.add_argument("--build", action="store_true", help="Rebuild image before starting")
    p.add_argument("--restart-only", action="store_true", help="Restart without recreating")
    ns = p.parse_args(argv)

    try:
        service = validate_service(ns.service)
        compose_file = validate_compose_file()
    except ValueError as exc:
        audit("DENY", f"service={ns.service!r} err={exc}")
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    base = [DOCKER_BIN, "compose", "-f", str(compose_file)]
    if ns.restart_only:
        cmd = [*base, "restart", service]
    else:
        cmd = [*base, "up", "-d", *(["--build"] if ns.build else []), service]

    audit("ALLOW", f"service={service} build={ns.build} restart_only={ns.restart_only}")
    subprocess.run(cmd, shell=False, check=True)
    subprocess.run([DOCKER_BIN, "ps", "--filter", f"name={service}"], shell=False)
    subprocess.run([DOCKER_BIN, "logs", "--tail", "20", service], shell=False)
    print(f"DEPLOYED {service}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
