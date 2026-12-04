"""End-to-end, security, and regression tests for agent-runner suite."""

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


def test_to_agent_exec_pipe_lock_status_and_symlink_protection(tmp_path: Path):
    inbox = tmp_path / "inbox"
    env = {**os.environ, "AGENT_INBOX_DIR": str(inbox), "AGENT_USER": getpass.getuser()}

    # 1. Exec mode
    subprocess.run(
        [sys.executable, str(BIN / "to-agent"), "-c", "conv1", "job-a", "--", "echo", "hello-agent"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    txt = (inbox / "conv-conv1.txt").read_text(encoding="utf-8")
    assert "# label: job-a" in txt
    assert "# exit_code: 0" in txt
    assert "hello-agent" in txt

    # 2. Pipe mode
    subprocess.run(
        [sys.executable, str(BIN / "to-agent"), "-c", "conv1", "job-pipe"],
        input="piped-line\n",
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    txt2 = (inbox / "conv-conv1.txt").read_text(encoding="utf-8")
    assert "# label: job-pipe" in txt2
    assert "piped-line" in txt2

    # 3. Symlink attack on .locks/<label>.lock must fail and leave victim intact
    victim = tmp_path / "victim.txt"
    victim.write_text("DO_NOT_TOUCH", encoding="utf-8")
    lock_dir = inbox / ".locks"
    lock_dir.mkdir(parents=True, exist_ok=True)
    (lock_dir / "evil-sym.lock").symlink_to(victim)
    sym_res = subprocess.run(
        [sys.executable, str(BIN / "to-agent"), "-c", "conv1", "evil-sym", "--", "echo", "hi"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert sym_res.returncode != 0
    assert victim.read_text(encoding="utf-8") == "DO_NOT_TOUCH"

    # 4. Symlink attack on inbox dir must fail
    sym_inbox = tmp_path / "sym-inbox"
    sym_inbox.symlink_to(inbox)
    sym_dir_res = subprocess.run(
        [sys.executable, str(BIN / "to-agent"), "-c", "conv1", "job-b", "--", "echo", "hi"],
        env={**env, "AGENT_INBOX_DIR": str(sym_inbox)},
        capture_output=True,
        text=True,
    )
    assert sym_dir_res.returncode != 0

    # 5. Per-label flock fail-fast (exit 75), --status, and --lock-timeout
    holder = subprocess.Popen(
        [sys.executable, str(BIN / "to-agent"), "-c", "conv1", "dup-lock", "--", "sleep", "1.5"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        time.sleep(0.35)
        st = subprocess.run(
            [sys.executable, str(BIN / "to-agent"), "--status"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert "dup-lock:" in st.stdout

        dup = subprocess.run(
            [sys.executable, str(BIN / "to-agent"), "-c", "conv1", "dup-lock", "--", "echo", "nope"],
            env=env,
            capture_output=True,
            text=True,
        )
        assert dup.returncode == 75

        to_res = subprocess.run(
            [sys.executable, str(BIN / "to-agent"), "-c", "conv1", "--lock-timeout", "0.3", "dup-lock", "--", "echo", "nope"],
            env=env,
            capture_output=True,
            text=True,
        )
        assert to_res.returncode == 75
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

    # Reject symlink, outside path, group-writable, world-writable, disallowed run_as
    sym = run_dir / "sym.sh"
    sym.symlink_to(ok_script)
    with pytest.raises(ValueError):
        mod.enqueue_job(sym, "sess-42", "sym", "bad", "root", run_dir, {"root"})

    outside = tmp_path / "outside.sh"
    outside.write_text("#!/bin/bash\necho no\n", encoding="utf-8")
    with pytest.raises(ValueError):
        mod.enqueue_job(outside, "sess-42", "out", "bad", "root", run_dir, {"root"})

    gw = run_dir / "gw.sh"
    gw.write_text("#!/bin/bash\necho no\n", encoding="utf-8")
    gw.chmod(0o770)
    with pytest.raises(ValueError):
        mod.enqueue_job(gw, "sess-42", "gw", "bad", "root", run_dir, {"root"})

    ww = run_dir / "ww.sh"
    ww.write_text("#!/bin/bash\necho no\n", encoding="utf-8")
    ww.chmod(0o777)
    with pytest.raises(ValueError):
        mod.enqueue_job(ww, "sess-42", "ww", "bad", "root", run_dir, {"root"})

    with pytest.raises(ValueError):
        mod.enqueue_job(ok_script, "sess-42", "baduser", "bad", "nobody", run_dir, {"root"})


def test_agent_runner_security_preview_ansi_and_e2e_exit75(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    q_mod = load_bin("agent-queue")
    r_mod = load_bin("agent-runner")
    run_dir = tmp_path / "run"
    inbox = tmp_path / "inbox"
    run_dir.mkdir()
    monkeypatch.setenv("AGENT_INBOX_DIR", str(inbox))
    monkeypatch.setenv("AGENT_USER", getpass.getuser())

    # 1. Verified preview + tamper warning
    script = run_dir / "hello-r1.sh"
    script.write_text("#!/usr/bin/env bash\necho RUNNER_OK\n", encoding="utf-8")
    script.chmod(0o750)
    manifest = q_mod.enqueue_job(script, "c1", "hello-r1", "Test run", "root", run_dir, {"root"})
    sha = json.loads(manifest.read_text())["sha256"]

    ok, msg = r_mod.verify_script_security(script, sha, run_dir, expected_owner=getpass.getuser())
    assert ok, msg

    # Group-writable rejected
    script.chmod(0o770)
    ok_gw, _ = r_mod.verify_script_security(script, sha, run_dir, expected_owner=getpass.getuser())
    assert not ok_gw
    script.chmod(0o750)

    # Tampered script preview shows security warning
    tampered = run_dir / "tamper-r1.sh"
    tampered.write_text("#!/usr/bin/env bash\necho orig\n", encoding="utf-8")
    tampered.chmod(0o750)
    m_t = q_mod.enqueue_job(tampered, "c1", "tamper-r1", "Tamper", "root", run_dir, {"root"})
    tampered.write_text("#!/usr/bin/env bash\necho EVIL\n", encoding="utf-8")
    mgr = r_mod.JobManager(
        run_dir=run_dir,
        to_agent_bin=BIN / "to-agent",
        expected_owner=getpass.getuser(),
        allowed_run_as={"root"},
    )
    assert mgr.poll_queue() == 2
    t_job = next(j for j in mgr.snapshot_jobs() if j.label == "tamper-r1")
    prev = "\n".join(t_job.read_script_preview(run_dir, expected_owner=getpass.getuser()))
    assert "SECURITY WARNING: SHA-256 mismatch" in prev
    assert "EVIL" not in prev

    # 2. Manifest sanitization & disallowed run_as rejected in start_job
    evil_manifest = run_dir / "queue" / "20261203T000000-evil.json"
    evil_manifest.write_text(json.dumps({
        "job_id": "evil-1",
        "conv_id": "c1",
        "label": "\x1b[31mevil-label\x1b[0m",
        "script": str(script),
        "sha256": sha,
        "run_as": "nobody",
        "summary": "\x1b[32msneaky\x1b[0m",
        "queued_at": "2026-12-03T00:00:00Z",
    }), encoding="utf-8")
    mgr.poll_queue()
    e_job = next(j for j in mgr.snapshot_jobs() if j.job_id == "evil-1")
    assert e_job.label == "evil-label"
    assert e_job.summary == "sneaky"
    ok_evil, err_evil = mgr.start_job(e_job)
    assert not ok_evil
    assert "Disallowed run_as" in err_evil

    # 3. End-to-end start_job runs verified bytes AND captures to-agent exit 75 (not masked by BrokenPipeError)
    holder = subprocess.Popen(
        [sys.executable, str(BIN / "to-agent"), "-c", "c1", "hello-r1", "--", "sleep", "1.5"],
        env={**os.environ, "AGENT_INBOX_DIR": str(inbox), "AGENT_USER": getpass.getuser()},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        time.sleep(0.35)
        h_job = next(j for j in mgr.snapshot_jobs() if j.label == "hello-r1")
        ok_start, _ = mgr.start_job(h_job)
        assert ok_start
        # Wait for worker thread to complete
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and h_job.status == r_mod.STATUS_RUN:
            time.sleep(0.05)
        assert h_job.status == r_mod.STATUS_PASS
        assert h_job.rc == 0
        assert h_job.to_agent_rc == 75
        out_text = "\n".join(h_job.get_output_lines())
        assert "RUNNER_OK" in out_text
        assert "[to-agent exit 75]" in out_text
    finally:
        holder.wait(timeout=10)

    # 4. ANSI SGR / 256-color / RGB / CR parser coverage
    segs, _ = r_mod.parse_ansi_line("old\r\x1b[1;38;5;208morange\x1b[0m \x1b[38;2;255;0;0mred\x1b[0m")
    assert "".join(t for t, _ in segs) == "orange red"
    assert segs[0][1].bold is True
    assert segs[0][1].fg == 208
    assert segs[2][1].fg == r_mod.rgb_to_xterm256(255, 0, 0)


def test_watch_agent_inbox_label_timeout0_and_wait_start(tmp_path: Path):
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    target = inbox / "conv-c99.txt"
    target.write_text("# label: job-done\n---\nRESULT_1\n", encoding="utf-8")

    # timeout=0 still performs immediate --label check
    res = subprocess.run(
        [sys.executable, str(BIN / "watch-agent-inbox"), "--inbox", str(inbox), "--label", "job-done", "c99", "0"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "RESULT_1" in res.stdout

    # --wait-start catches already-started job (started newer than txt)
    time.sleep(0.05)
    started = inbox / "conv-c99.started"
    started.write_text("# status: started\n# label: job-running\n", encoding="utf-8")
    ws = subprocess.run(
        [sys.executable, str(BIN / "watch-agent-inbox"), "--inbox", str(inbox), "--wait-start", "c99", "2"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "[watch-agent-inbox] STARTED" in ws.stdout
    assert "# next_watch_cmd:" in ws.stdout

    # Async --label wakeup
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


def test_pass2_preview_spoofing_fifo_size_cap_and_stale_started(tmp_path: Path):
    q_mod = load_bin("agent-queue")
    r_mod = load_bin("agent-runner")
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    user = getpass.getuser()

    # 1. Preview spoofing with \r, \x1b, and Unicode bidi override is visibly escaped + flagged
    spoof = run_dir / "spoof-r1.sh"
    spoof.write_text("#!/usr/bin/env bash\nrm -rf / # \recho safe\x1b[2K\u202e\n", encoding="utf-8")
    spoof.chmod(0o750)
    q_mod.enqueue_job(spoof, "c2", "spoof-r1", "Spoof test", "root", run_dir, {"root"})

    # 2. FIFO in run_dir must NOT hang preview or verification
    fifo = run_dir / "hang.sh"
    os.mkfifo(fifo)
    mgr = r_mod.JobManager(
        run_dir=run_dir,
        to_agent_bin=BIN / "to-agent",
        expected_owner=user,
        allowed_run_as={"root"},
    )
    mgr.poll_queue()
    s_job = next(j for j in mgr.snapshot_jobs() if j.label == "spoof-r1")
    preview = "\n".join(s_job.read_script_preview(run_dir, expected_owner=user))
    assert "SECURITY WARNING: Script contains hidden control/escape/bidi characters" in preview
    assert "\\r" in preview
    assert "\\x1b" in preview
    assert "\\u202e" in preview
    assert "\x1b" not in preview
    assert "\r" not in preview

    ok_fifo, msg_fifo, _ = r_mod.load_and_verify_script(fifo, "0" * 64, run_dir, expected_owner=user)
    assert not ok_fifo
    assert "Not a regular file" in msg_fifo

    # 3. Oversized script rejected by MAX_SCRIPT_BYTES
    big = run_dir / "big.sh"
    big.write_bytes(b"a" * (r_mod.MAX_SCRIPT_BYTES + 1))
    big.chmod(0o750)
    ok_big, msg_big, _ = r_mod.load_and_verify_script(big, "0" * 64, run_dir, expected_owner=user)
    assert not ok_big
    assert "exceeds max size" in msg_big

    # 4. to-agent symlink error returns clean stderr (no Python Traceback)
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    sym_inbox = tmp_path / "sym-inbox"
    sym_inbox.symlink_to(inbox)
    res_sym = subprocess.run(
        [sys.executable, str(BIN / "to-agent"), "-c", "c2", "lbl", "--", "echo", "x"],
        env={**os.environ, "AGENT_INBOX_DIR": str(sym_inbox), "AGENT_USER": user},
        capture_output=True,
        text=True,
    )
    assert res_sym.returncode == 1
    assert "Traceback" not in res_sym.stderr
    assert "to-agent:" in res_sym.stderr

    # 5. watch-agent-inbox --wait-start ignores stale .started from dead PID
    stale_inbox = tmp_path / "stale-inbox"
    stale_inbox.mkdir()
    (stale_inbox / "conv-c3.started").write_text("# status: started\n# pid: 99999999\n", encoding="utf-8")
    res_stale = subprocess.run(
        [sys.executable, str(BIN / "watch-agent-inbox"), "--inbox", str(stale_inbox), "--wait-start", "c3", "0"],
        capture_output=True,
        text=True,
    )
    assert res_stale.returncode == 124
