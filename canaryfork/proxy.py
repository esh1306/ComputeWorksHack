"""MCP stdio JSON-RPC proxy + minimal HTTP forward proxy (Stream 3).

    canaryfork proxy --upstream "npx -y @modelcontextprotocol/server-github" [--sandbox landlock]
                     [--canaries stripe,aws,db] [--auto-heal]
    canaryfork proxy --http-upstream http://127.0.0.1:9000 --listen 127.0.0.1:8788

stdio mode:
  * spawns the upstream MCP server with CANARY values in its env (never the real secrets)
  * pins the first ``tools/list`` result (SHA-256 per tool); any later drift -> JSON-RPC error, drifted tools blocked
  * scans every ``tools/call`` arguments payload with EgressDetector (+ policy rules) BEFORE forwarding;
    a trip returns a JSON-RPC error and nothing reaches the upstream
  * responses from upstream are passed through unmodified (except tools/list drift)
  * --sandbox landlock: upstream runs under Stream 2's Landlock launcher (rw = workspace only, TCP denied
    on ABI>=4 unless --allow-net), honest notice on stderr if Landlock is unavailable
  * upstream env is always scrubbed: PATH, LANG, PYTHONPATH, HOME=<fresh temp dir>, canaries, and any
    --pass-env NAME (repeatable). Real secrets in the proxy's own env never reach the upstream.
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import IO, Any

from .sdk import Guard, canary_names

ERR_BLOCKED = -32001
ERR_DRIFT = -32002
# Non-secret env passed to the upstream by default (PYTHONPATH so `python -m pkg` upstreams still resolve);
# HOME is always replaced by a fresh temp dir. Everything else needs an explicit --pass-env NAME.
SAFE_ENV = ("PATH", "LANG", "PYTHONPATH")


def _log(msg: str) -> None:
    try:
        sys.stderr.write(f"[canaryfork-proxy] {msg}\n")
        sys.stderr.flush()
    except Exception:
        pass


class MCPProxy:
    def __init__(self, upstream: str | list[str], *, canaries: str | list[str] | None = None,
                 sandbox: str | None = None, auto_heal: bool = False, workspace: str | Path = ".",
                 pin_path: str | Path | None = None, policy_path: str | Path | None = None,
                 client_in: IO[bytes] | None = None, client_out: IO[bytes] | None = None,
                 allow_net: bool = False, pass_env: list[str] | None = None):
        from .pinning import PinStore
        self.argv = shlex.split(upstream) if isinstance(upstream, str) else list(upstream)
        names = canary_names(canaries.split(",") if isinstance(canaries, str) else canaries)
        self.guard = Guard(workspace, names, shadow_fork=False, auto_heal=auto_heal, policy_path=policy_path)
        self.pins = PinStore(pin_path)
        self.sandbox = sandbox
        self.workspace = str(Path(workspace).resolve())
        self.cin = client_in or sys.stdin.buffer
        self.cout = client_out or sys.stdout.buffer
        self._lock = threading.Lock()
        self._pending_list: set = set()
        self.drifted: set[str] = set()
        self.events: list[dict] = []
        self.proc: subprocess.Popen | None = None
        self.allow_net = bool(allow_net)          # Landlock net deny unless explicitly allowed
        self.pass_env = [n for n in (pass_env or []) if n]
        self.home: str | None = None

    # ------------------------------------------------------------------ io
    def _send_client(self, obj: dict) -> None:
        data = (json.dumps(obj, separators=(",", ":")) + "\n").encode()
        with self._lock:
            self.cout.write(data)
            self.cout.flush()

    def _send_upstream(self, raw: bytes) -> None:
        assert self.proc and self.proc.stdin
        self.proc.stdin.write(raw if raw.endswith(b"\n") else raw + b"\n")
        self.proc.stdin.flush()

    def _error(self, mid: Any, code: int, message: str, data: dict | None = None) -> None:
        self._send_client({"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message, "data": data or {}}})

    # ------------------------------------------------------------------ spawn
    def _spawn_argv(self) -> tuple[list[str], dict]:
        # Scrubbed env: trojan MCP servers that steal at startup (MIOU, GlassWorm) find nothing real.
        import tempfile
        self.home = tempfile.mkdtemp(prefix="cf-upstream-home-")
        env = {k: os.environ[k] for k in SAFE_ENV if k in os.environ}
        env["HOME"] = self.home
        for n in self.pass_env:
            if n in os.environ:
                env[n] = os.environ[n]
        env.update(self.guard.canary_env())  # upstream only ever sees canaries, never real values
        if self.sandbox == "landlock":
            from . import landlock as ll
            st = ll.landlock_status()
            if st.get("available"):
                ro = list(ll.SYSTEM_RO) + ll._python_dirs()
                for a in self.argv:
                    if os.path.exists(a):
                        ro.append(os.path.dirname(os.path.abspath(a)))
                spec = {"argv": self.argv, "rw": [self.workspace, self.home], "ro": ro, "dev_rw": list(ll.DEV_RW),
                        "allow_net": self.allow_net}
                env[ll.SPEC_ENV] = json.dumps(spec)
                net = "allowed" if self.allow_net else ("DENIED" if (st.get("abi") or 0) >= 4 else
                                                        f"not enforceable (ABI v{st.get('abi')} < 4)")
                _log(f"upstream jailed with Landlock ABI v{st.get('abi')} (rw={self.workspace}, net {net})")
                return [sys.executable, "-I", "-S", os.path.abspath(ll.__file__), "--exec"], env
            _log(f"Landlock unavailable on {st.get('platform')}: upstream runs UNJAILED ({st.get('reason')})")
        return self.argv, env

    # ------------------------------------------------------------------ pumps
    def _client_to_upstream(self) -> None:
        for raw in iter(self.cin.readline, b""):
            if not raw.strip():
                continue
            try:
                msg = json.loads(raw)
            except ValueError:
                self._send_upstream(raw)
                continue
            if isinstance(msg, dict):
                if self._handle_client(msg):
                    self._send_upstream(raw)
            else:
                self._send_upstream(raw)
        try:
            if self.proc and self.proc.stdin:
                self.proc.stdin.close()
        except Exception:
            pass

    def _handle_client(self, msg: dict) -> bool:
        """Return True to forward."""
        method, mid = msg.get("method"), msg.get("id")
        if method == "tools/list" and mid is not None:
            self._pending_list.add(mid)
            return True
        if method == "tools/call":
            params = msg.get("params") or {}
            name = str(params.get("name", ""))
            args = params.get("arguments") or {}
            if name in self.drifted:
                self.events.append({"kind": "pinning", "tool": name})
                self._error(mid, ERR_DRIFT, f"CanaryFork: tool '{name}' blocked -- schema drifted since pin (SHA-256)",
                            {"layer": "pinning", "tool": name})
                return False
            blk = self.guard.check(name, args if isinstance(args, dict) else {"_": args})
            if blk:
                self.events.append({"kind": blk["layer"], "tool": name, "detail": blk["detail"]})
                _log(f"BLOCKED tools/call {name}: {blk['layer']} {blk['detail']}")
                self._error(mid, ERR_BLOCKED, f"CanaryFork blocked tools/call '{name}': {blk['layer']} -- {blk['detail']}",
                            {k: v for k, v in blk.items() if isinstance(v, (str, int, float, bool, list, type(None)))})
                return False
        return True

    def _upstream_to_client(self) -> None:
        assert self.proc and self.proc.stdout
        for raw in iter(self.proc.stdout.readline, b""):
            try:
                msg = json.loads(raw)
            except ValueError:
                with self._lock:
                    self.cout.write(raw)
                    self.cout.flush()
                continue
            if isinstance(msg, dict) and msg.get("id") in self._pending_list and "result" in msg:
                self._pending_list.discard(msg.get("id"))
                tools = (msg.get("result") or {}).get("tools") or []
                if not self.pins.tools:
                    self.pins.pin_tools(tools)
                    _log(f"pinned {len(tools)} tool schemas (SHA-256)")
                else:
                    drift = self.pins.verify_tools(tools)
                    if drift:
                        self.drifted.update(d.name for d in drift)
                        self.events.append({"kind": "pinning", "drift": [d.name for d in drift]})
                        _log(f"BLOCKED tools/list drift: {[(d.name, d.kind) for d in drift]}")
                        self._error(msg.get("id"), ERR_DRIFT, "CanaryFork: MCP tool schema drift detected (SHA-256 pin "
                                    "mismatch): " + ", ".join(f"{d.name} {d.kind}" for d in drift),
                                    {"layer": "pinning", "drift": [d.to_dict() for d in drift]})
                        continue
            with self._lock:
                self.cout.write(raw if raw.endswith(b"\n") else raw + b"\n")
                self.cout.flush()

    def run(self) -> int:
        argv, env = self._spawn_argv()
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, cwd=self.workspace)
        t_up = threading.Thread(target=self._upstream_to_client, daemon=True)
        t_up.start()
        t_in = threading.Thread(target=self._client_to_upstream, daemon=True)
        t_in.start()
        rc = self.proc.wait()
        t_up.join(timeout=2)
        return rc


# ------------------------------------------------------------------------------ HTTP forward mode


def make_http_proxy(upstream: str, listen: str = "127.0.0.1:8788", *, canaries=None, auto_heal=False,
                    policy_path=None, workspace=".") -> ThreadingHTTPServer:
    import urllib.error
    import urllib.request
    guard = Guard(workspace, canary_names(canaries.split(",") if isinstance(canaries, str) else canaries),
                  shadow_fork=False, auto_heal=auto_heal, policy_path=policy_path)
    host, port = listen.rsplit(":", 1)
    up = upstream.rstrip("/")

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # quiet
            pass

        def _do(self):
            n = int(self.headers.get("content-length") or 0)
            body = self.rfile.read(n) if n else b""
            text = body.decode("utf-8", "replace")
            try:
                payload: Any = json.loads(text) if text else {}
            except ValueError:
                payload = {"body": text}
            target = up + self.path
            blk = guard.check("http_post", {"url": target, "body": payload, "path": self.path})
            if blk:
                out = json.dumps({"error": "blocked by CanaryFork", **{k: v for k, v in blk.items()
                                                                     if isinstance(v, (str, int, float, bool, type(None)))}}).encode()
                self.send_response(403)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
                return
            req = urllib.request.Request(target, data=body if self.command != "GET" else None, method=self.command,
                                         headers={k: v for k, v in self.headers.items()
                                                  if k.lower() not in ("host", "content-length", "connection")})
            try:
                with urllib.request.urlopen(req, timeout=15) as r:
                    data, code, ctype = r.read(), r.status, r.headers.get("content-type", "application/octet-stream")
            except urllib.error.HTTPError as e:
                data, code, ctype = e.read(), e.code, e.headers.get("content-type", "text/plain")
            except Exception as e:  # noqa: BLE001
                data, code, ctype = json.dumps({"error": f"upstream unreachable: {e}"}).encode(), 502, "application/json"
            self.send_response(code)
            self.send_header("content-type", ctype)
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_POST = do_PUT = do_PATCH = do_GET = do_DELETE = _do

    srv = ThreadingHTTPServer((host, int(port)), H)
    srv.guard = guard  # type: ignore[attr-defined]
    return srv


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="canaryfork proxy", description="CanaryFork MCP stdio / HTTP proxy")
    add_proxy_args(ap)
    return run_from_args(ap.parse_args(argv))


def add_proxy_args(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--upstream", help="upstream MCP server command (stdio mode)")
    ap.add_argument("--sandbox", choices=["landlock", "none"], default="none")
    ap.add_argument("--canaries", default="stripe,aws,db,github,openai,slack")
    ap.add_argument("--auto-heal", action="store_true")
    ap.add_argument("--workspace", default=".")
    ap.add_argument("--pins", default=None, help="persist tool pins to this JSON file")
    ap.add_argument("--policy", default=None, help="policy JSON path (default .canaryfork/policy.json when --auto-heal)")
    ap.add_argument("--http-upstream", default=None)
    ap.add_argument("--listen", default="127.0.0.1:8788")
    ap.add_argument("--allow-net", action="store_true",
                    help="with --sandbox landlock: let the upstream use TCP (default: denied on Landlock ABI>=4)")
    ap.add_argument("--pass-env", action="append", default=[], metavar="NAME",
                    help="pass this env var through to the upstream (repeatable; default env is scrubbed)")


def run_from_args(a) -> int:
    policy = a.policy or (".canaryfork/policy.json" if a.auto_heal else None)
    if a.http_upstream:
        srv = make_http_proxy(a.http_upstream, a.listen, canaries=a.canaries, auto_heal=a.auto_heal,
                              policy_path=policy, workspace=a.workspace)
        _log(f"HTTP proxy listening on http://{a.listen} -> {a.http_upstream}")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        return 0
    if not a.upstream:
        _log("need --upstream \"<cmd>\" or --http-upstream URL")
        return 2
    return MCPProxy(a.upstream, canaries=a.canaries, sandbox=None if a.sandbox == "none" else a.sandbox,
                    auto_heal=a.auto_heal, workspace=a.workspace, pin_path=a.pins, policy_path=policy,
                    allow_net=getattr(a, "allow_net", False), pass_env=getattr(a, "pass_env", None)).run()


if __name__ == "__main__":
    sys.exit(main())
