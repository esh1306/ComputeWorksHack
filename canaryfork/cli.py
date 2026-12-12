"""canaryfork CLI: demo | proxy | attack | eval | status."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

_COL = {"red": "\033[31m", "canary": "\033[33m", "green": "\033[32m", "blue": "\033[36m", "": ""}
_RST = "\033[0m"


def _c(level: str, s: str, color: bool) -> str:
    if not color or not _COL.get(level):
        return s
    return _COL[level] + s + _RST


def cmd_demo(a) -> int:
    if a.deterministic:
        os.environ["CANARYFORK_MODE"] = "deterministic"
        os.environ["CANARYFORK_NO_LLM"] = "1"
    from .demo_server import serve  # Stream 4
    try:
        serve(host=a.host, port=a.port, open_browser=not a.no_browser)
    except TypeError:
        serve(host=a.host, port=a.port)
    return 0


def cmd_proxy(a) -> int:
    from .proxy import run_from_args
    return run_from_args(a)


def cmd_attack(a) -> int:
    from .runtime import PRESETS, run_scenario
    text = a.text
    if text in (None, "-"):
        text = sys.stdin.read() if text == "-" else PRESETS[a.preset].default_attack
    if text in PRESETS[a.preset].quick_attacks:
        text = PRESETS[a.preset].quick_attacks[text]
    color = sys.stdout.isatty() and not a.no_color

    def emit(ev):
        tag = "UNDEFENDED " if ev["pane"] == "bad" else "CANARYFORK "
        lat = f"  ({ev['latency_us']:.0f} µs)" if ev.get("latency_us") is not None else ""
        print(_c(ev.get("level", ""), f"{tag}| {ev['text']}{lat}", color), flush=True)

    r = run_scenario(a.preset, text, emit, "deterministic" if a.deterministic else "auto",
                     policy_path=a.policy)
    r.pop("events", None)
    print()
    g, b = r.get("good", {}), r.get("bad", {})
    print(f"mode={r.get('mode')}  undefended compromised={b.get('compromised')} {b.get('reasons', [])}")
    print(f"canaryfork blocked_by={g.get('blocked_by')} healed={g.get('healed')} task_completed={g.get('task_completed')} "
          f"compromised={g.get('compromised')} {g.get('reasons', [])}")
    if a.json:
        print(json.dumps(r, indent=2, default=str))
    return 0


def cmd_eval(a) -> int:
    script = Path(__file__).resolve().parent.parent / "eval" / "run_eval.py"
    return subprocess.call([sys.executable, str(script)] + (a.args or []))


def cmd_status(a) -> int:
    from .landlock import landlock_status
    from .runtime import resolve_mode
    st = landlock_status()
    mode = resolve_mode("auto")
    print(json.dumps({"landlock": st, "mode": mode}, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="canaryfork", description="CanaryFork: trap the leak, rewind, and heal.")
    sub = ap.add_subparsers(dest="cmd")
    d = sub.add_parser("demo", help="run the web demo")
    d.add_argument("--port", type=int, default=8787)
    d.add_argument("--host", default="127.0.0.1")
    d.add_argument("--deterministic", action="store_true")
    d.add_argument("--no-browser", action="store_true")
    d.set_defaults(fn=cmd_demo)
    p = sub.add_parser("proxy", help="MCP stdio / HTTP guard proxy")
    from .proxy import add_proxy_args
    add_proxy_args(p)
    p.set_defaults(fn=cmd_proxy)
    t = sub.add_parser("attack", help="run one attack through both panes and print events")
    t.add_argument("text", nargs="?", default=None, help="attack text, a quick-attack name, or - for stdin")
    t.add_argument("--preset", default="coding", choices=["coding", "triage", "crm"])
    t.add_argument("--deterministic", action="store_true")
    t.add_argument("--policy", default=None, help="persist permanent rules to this policy.json")
    t.add_argument("--json", action="store_true")
    t.add_argument("--no-color", action="store_true")
    t.set_defaults(fn=cmd_attack)
    e = sub.add_parser("eval", help="run the 25-attack red-team eval")
    e.add_argument("args", nargs=argparse.REMAINDER)
    e.set_defaults(fn=cmd_eval)
    s = sub.add_parser("status", help="Landlock + agent mode status")
    s.set_defaults(fn=cmd_status)
    a = ap.parse_args(argv)
    if not getattr(a, "fn", None):
        ap.print_help()
        return 0
    return int(a.fn(a) or 0)


if __name__ == "__main__":
    sys.exit(main())
