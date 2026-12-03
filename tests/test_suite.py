"""End-to-end and unit tests for agent-runner, agent-queue, to-agent, and watch-agent-inbox."""

from __future__ import annotations

import getpass
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
import pytest

REPO = Path(__file__).resolve().parent.parent
BIN = REPO / "bin"


def load_bin(name: str):
    path = BIN / name
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = mod
    loader.exec_module(mod)
    return mod


def test_to_agent_exec_and_label_lock(tmp_path: Path):
    inbox = tmp_path / "inbox"
    env = {**os.environ, "AGENT_INBOX_DIR": str(inbox), "AGENT_USER": getpass.getuser()}

    # Exec mode writes conv file with header & exit code
    res = subprocess.run(
        [sys.executable, str(BIN / "to-agent"), "-c", "conv1", "job-a", "--", "echo", "hello-agent"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    conv_file = inbox / "conv-conv1.txt"
    assert conv_file.is_file()
    txt = conv_file.read_text(encoding="utf-8")
    assert "# label: job-a" in txt
    assert "# exit_code: 0" in txt
    assert "hello-agent" in txt

    # Per-label flock fail-fast (exit 75) on duplicate label
    holder = subprocess.Popen(
        [sys.executable, str(BIN / "to-agent"), "-c", "conv1", "dup-lock", "--", "sleep", "2"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        time.sleep(0.35)
        dup = subprocess.run(
            [sys.executable, str(BIN / "to-agent"), "-c", "conv1", "dup-lock", "--", "echo", "nope"],
            env=env,
            capture_output=True,
            text=True,
        )
        assert dup.returncode == 75
    finally:
        holder.wait(timeout=10)


def test_agent_queue_security_and_manifest(tmp_path: Path):
    mod = load_bin("agent-queue")
    run_dir = tmp_path / "run"
    run_dir.mkdir()

    ok_script = run_dir / "deploy-r1.sh"
    ok_script.write_text("#!/usr/bin/env bash\necho ok\n", encoding="utf-8")
    ok_script.chmod(0o750)

    manifest = mod.enqueue_job(
        script_path=ok_script,
        conv_id="sess-42",
        label="deploy-r1",
        summary="Deploy myapp",
        run_as="root",
        run_dir=run_dir,
        allowed_users={"root"},
    )
    data = json.loads(manifest.read_text(encoding="utf-8"))
    assert data["label"] == "deploy-r1"
    assert data["sha256"] == mod.sha256_file(ok_script)

    # Reject symlink, outside path, world-writable, and disallowed run_as
    sym = run_dir / "sym.sh"
    sym.symlink_to(ok_script)
    with pytest.raises(ValueError):
        mod.enqueue_job(sym, "sess-42", "sym", "bad", "root", run_dir, {"root"})

    outside = tmp_path / "outside.sh"
    outside.write_text("#!/bin/bash\necho no\n", encoding="utf-8")
    with pytest.raises(ValueError):
        mod.enqueue_job(outside, "sess-42", "out", "bad", "root", run_dir, {"root"})

    ww = run_dir / "ww.sh"
    ww.write_text("#!/bin/bash\necho no\n", encoding="utf-8")
    ww.chmod(0o777)
    with pytest.raises(ValueError):
        mod.enqueue_job(ww, "sess-42", "ww", "bad", "root", run_dir, {"root"})

    with pytest.raises(ValueError):
        mod.enqueue_job(ok_script, "sess-42", "baduser", "bad", "nobody", run_dir, {"root"})


def test_agent_runner_toctou_and_execution(tmp_path: Path):
    q_mod = load_bin("agent-queue")
    r_mod = load_bin("agent-runner")
    run_dir = tmp_path / "run"
    inbox = tmp_path / "inbox"
    run_dir.mkdir()
    script = run_dir / "hello-r1.sh"
    script.write_text("#!/usr/bin/env bash\necho RUNNER_OK\n", encoding="utf-8")
    script.chmod(0o750)

    manifest = q_mod.enqueue_job(script, "c1", "hello-r1", "Test run", "root", run_dir, {"root"})
    sha = json.loads(manifest.read_text())["sha256"]

    ok, msg = r_mod.verify_script_security(script, sha, run_dir, expected_owner=getpass.getuser())
    assert ok, msg

    # Tamper with script -> TOCTOU SHA-256 check must fail
    script.write_text("#!/usr/bin/env bash\necho TAMPERED\n", encoding="utf-8")
    ok2, msg2 = r_mod.verify_script_security(script, sha, run_dir, expected_owner=getpass.getuser())
    assert not ok2
    assert "SHA-256 mismatch" in msg2

    # ANSI parser preserves plain text cleanly
    assert r_mod.strip_ansi("\x1b[32mPASS\x1b[0m ok") == "PASS ok"


def test_watch_agent_inbox_label_immediate_and_async(tmp_path: Path):
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    target = inbox / "conv-c99.txt"
    target.write_text("# label: job-done\n---\nRESULT_1\n", encoding="utf-8")

    # Immediate match when already finished
    res = subprocess.run(
        [sys.executable, str(BIN / "watch-agent-inbox"), "--inbox", str(inbox), "--label", "job-done", "c99", "5"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "RESULT_1" in res.stdout

    # Async match when written while watching
    def writer():
        time.sleep(0.3)
        target.write_text("# label: job-next\n---\nRESULT_2\n", encoding="utf-8")

    t = threading.Thread(target=writer)
    t.start()
    try:
        res2 = subprocess.run(
            [sys.executable, str(BIN / "watch-agent-inbox"), "--inbox", str(inbox), "--label", "job-next", "c99", "5"],
            capture_output=True,
            text=True,
            check=True,
        )
        assert "RESULT_2" in res2.stdout
    finally:
        t.join(timeout=5)
