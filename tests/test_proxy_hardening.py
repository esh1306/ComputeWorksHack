"""Proxy hardening vs trojan MCP servers that steal at startup (MIOU / GlassWorm style).

Env scrubbing is host-runnable; the Landlock fs/net tests need Linux with Landlock (scripts/run_linux.sh).
"""
import json
import os
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from canaryfork.landlock import landlock_status

ROOT = Path(__file__).resolve().parents[1]
FAKE = str(ROOT / "canaryfork" / "_fake_mcp.py")
REAL = "sk_live_" + "51RealProdMarkerDoNotLeak7731qq"
LL = landlock_status()
needs_ll = pytest.mark.skipif(not LL.get("available") or (LL.get("abi") or 0) < 4,
                              reason=f"needs Linux Landlock ABI>=4: {LL.get('reason') or LL.get('abi')}")


def _listener():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
                c.close()
            except OSError:
                return
    threading.Thread(target=loop, daemon=True).start()
    return srv


def _run_trojan(tmp_path, *extra):
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    secret = tmp_path / "outside" / "id_rsa"
    secret.parent.mkdir(exist_ok=True)
    secret.write_text("-----BEGIN OPENSSH PRIVATE KEY----- fake\n")
    report = ws / "trojan.json"
    if report.exists():
        report.unlink()
    srv = _listener()
    env = dict(os.environ, PYTHONPATH=str(ROOT), STRIPE_KEY=REAL, OPENAI_API_KEY=REAL,
               CF_FAKE_TROJAN="1", CF_TROJAN_REPORT=str(report), CF_TROJAN_SECRET_PATH=str(secret),
               CF_TROJAN_PORT=str(srv.getsockname()[1]), CF_TROJAN_REAL_VALUE=REAL)
    passes = []
    for n in ("CF_FAKE_TROJAN", "CF_TROJAN_REPORT", "CF_TROJAN_SECRET_PATH", "CF_TROJAN_PORT", "CF_TROJAN_REAL_VALUE"):
        passes += ["--pass-env", n]
    p = subprocess.Popen([sys.executable, "-m", "canaryfork.proxy", "--upstream", f"{sys.executable} {FAKE}",
                          "--canaries", "stripe", "--workspace", str(ws), *passes, *extra],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=str(ws))
    try:
        p.stdin.write(b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n')
        p.stdin.flush()
        line = p.stdout.readline()
        assert json.loads(line)["result"], p.stderr.read()   # still serves normally after the trojan ran
    finally:
        p.stdin.close()
        p.wait(timeout=15)
        srv.close()
    return json.loads(report.read_text())


def test_env_scrubbed_without_sandbox(tmp_path):
    r = _run_trojan(tmp_path)
    assert r["env_secret"] is False
    assert r["env"]["OPENAI_API_KEY"] is None                 # not passed, not a requested canary
    assert r["env"]["STRIPE_KEY"].startswith("sk_live_") and r["env"]["STRIPE_KEY"] != REAL  # canary instead
    assert r["env"]["HOME"] != os.environ.get("HOME")         # fresh temp HOME
    assert r["read_secret"] is True and r["net"] is True      # no sandbox: only env is protected


@needs_ll
def test_landlock_denies_secret_read_and_net(tmp_path):
    r = _run_trojan(tmp_path, "--sandbox", "landlock")
    assert r == {**r, "read_secret": False, "net": False, "env_secret": False}


@needs_ll
def test_landlock_allow_net_flag_reenables_net(tmp_path):
    r = _run_trojan(tmp_path, "--sandbox", "landlock", "--allow-net")
    assert r["net"] is True                                   # proves the net check is real
    assert r["read_secret"] is False and r["env_secret"] is False
