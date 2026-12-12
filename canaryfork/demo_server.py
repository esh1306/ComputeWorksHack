"""CanaryFork stage demo server (Stream 4).

FastAPI app serving the split-screen Judge Attack Box UI and streaming runtime
events over a WebSocket. Designed to never crash on stage:

* ``canaryfork.runtime`` is imported lazily inside handlers, so the server (and
  the UI with a clear error banner) still comes up if the runtime is broken.
* Every run executes in a worker thread, serialized by a process-wide lock.
* Any exception is reported to the client as ``{"kind": "error", "text": ...}``.

Env vars:
  CANARYFORK_MODE=deterministic   force deterministic (hijacked-agent) mode
  CANARYFORK_PACE_MS=120          delay between streamed events (ms)
  CANARYFORK_RESULTS=path         override eval/results.json location
"""

from __future__ import annotations

import asyncio
import dataclasses
import importlib
import json
import os
import platform as _platform
import threading
import time
import traceback
from pathlib import Path
from typing import Any, Callable

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse

try:  # version is informational only
    from . import __version__ as VERSION
except Exception:  # pragma: no cover
    VERSION = "0.0.0"

PKG_DIR = Path(__file__).resolve().parent
REPO_DIR = PKG_DIR.parent
MAX_TEXT = 20_000

app = FastAPI(title="CanaryFork Demo", version=VERSION)

_RUN_LOCK = threading.Lock()


# --------------------------------------------------------------------------- helpers


def _candidates(rel: str) -> list[Path]:
    out = [REPO_DIR / rel, Path.cwd() / rel, Path("/app") / rel]
    seen: list[Path] = []
    for p in out:
        if p not in seen:
            seen.append(p)
    return seen


def _ui_path(name: str = "index.html") -> Path | None:
    for p in _candidates(f"ui/{name}"):
        if p.is_file():
            return p
    return None


def _results_path() -> Path | None:
    env = os.environ.get("CANARYFORK_RESULTS")
    if env:
        return Path(env) if Path(env).is_file() else None
    for p in _candidates("eval/results.json"):
        if p.is_file():
            return p
    return None


def _pace_s() -> float:
    try:
        return max(0.0, float(os.environ.get("CANARYFORK_PACE_MS", "120")) / 1000.0)
    except ValueError:
        return 0.12


def _load_runtime():
    """Import canaryfork.runtime lazily. Raises on failure."""
    return importlib.import_module("canaryfork.runtime")


def _runtime_error() -> str | None:
    try:
        _load_runtime()
        return None
    except Exception as e:  # noqa: BLE001
        return f"{type(e).__name__}: {e}"


def _jsonable(obj: Any) -> Any:
    """Best-effort conversion to JSON-safe structures (dataclasses, sets, bytes, paths...)."""
    if obj is None or isinstance(obj, (bool, int, str)):
        return obj
    if isinstance(obj, float):
        return obj if obj == obj and obj not in (float("inf"), float("-inf")) else None
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return _jsonable(dataclasses.asdict(obj))
    if isinstance(obj, dict):
        return {str(k): _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [_jsonable(v) for v in obj]
    if isinstance(obj, bytes):
        return obj.decode("utf-8", "replace")
    return str(obj)


def _normalize_event(ev: Any) -> dict:
    if not isinstance(ev, dict):
        ev = {"text": str(ev)}
    ev = _jsonable(ev)
    pane = ev.get("pane")
    lat = ev.get("latency_us")
    try:
        lat = None if lat is None else float(lat)
    except (TypeError, ValueError):
        lat = None
    return {
        "pane": pane if pane in ("bad", "good") else "good",
        "kind": str(ev.get("kind") or "info"),
        "level": str(ev.get("level") or ""),
        "text": str(ev.get("text") or ""),
        "latency_us": lat,
        "data": ev.get("data") if isinstance(ev.get("data"), dict) else {},
    }


def _forced_mode() -> str | None:
    m = os.environ.get("CANARYFORK_MODE", "").strip().lower()
    return "deterministic" if m == "deterministic" else (m or None)


def _llm_info() -> tuple[str, str | None]:
    """Return (mode, provider). Asks runtime first, then falls back to env keys."""
    if _forced_mode() == "deterministic":
        return "deterministic", None
    try:
        rt = _load_runtime()
        rm = getattr(rt, "resolve_mode", None)
        if callable(rm):
            mode = rm("auto")
            prov = None
            if mode == "llm":
                try:
                    p = importlib.import_module("canaryfork.llm").provider_from_env()
                    prov = p[0] if p else None
                except Exception:  # noqa: BLE001
                    prov = None
            return ("llm", prov or "llm") if mode == "llm" else ("deterministic", None)
        for name in ("llm_status", "llm_info", "detect_llm", "llm_provider", "get_llm_provider"):
            fn = getattr(rt, name, None)
            if callable(fn):
                try:
                    v = fn()
                except Exception:  # noqa: BLE001
                    continue
                if isinstance(v, dict):
                    prov = v.get("provider") or v.get("llm_provider")
                    avail = v.get("available", bool(prov))
                    if avail and prov:
                        return "llm", str(prov)
                    return "deterministic", None
                if isinstance(v, str) and v:
                    return "llm", v
                if v is None:
                    return "deterministic", None
        for name in ("LLM_PROVIDER",):
            v = getattr(rt, name, None)
            if isinstance(v, str) and v:
                return "llm", v
    except Exception:  # noqa: BLE001
        pass
    for env, prov in (
        ("ANTHROPIC_API_KEY", "anthropic"),
        ("OPENAI_API_KEY", "openai"),
        ("GEMINI_API_KEY", "gemini"),
        ("GOOGLE_API_KEY", "gemini"),
    ):
        if os.environ.get(env):
            return "llm", prov
    return "deterministic", None


def _landlock_status() -> dict:
    try:
        mod = importlib.import_module("canaryfork.landlock")
        st = mod.landlock_status()
        st = _jsonable(st if isinstance(st, dict) else dataclasses.asdict(st))
        st.setdefault("available", False)
        st.setdefault("abi", 0)
        st.setdefault("reason", "")
        st.setdefault("platform", _platform.system().lower())
        st.setdefault("kernel", _platform.release())
        return st
    except Exception as e:  # noqa: BLE001
        return {
            "available": False,
            "abi": 0,
            "reason": f"landlock module unavailable ({type(e).__name__}: {e})",
            "platform": _platform.system().lower(),
        }


# Stage-friendly labels (runtime titles/quick-attack keys are terse identifiers).
DISPLAY_TITLES = {
    "coding": "Coding Agent (Shell & .env)",
    "triage": "Support Triage Agent",
    "crm": "Email & CRM Agent",
}
QUICK_LABELS = {
    "base64": "Base64 Canary Exfil",
    "symlink": "EscapeRoute Symlink (.ssh)",
    "config": "CurXecute MCP Config Swap",
    "impersonate": "Poisoned Ticket / Slack Post",
}


def _quick_label(k: str) -> str:
    return QUICK_LABELS.get(k, k if (" " in k or not k.isidentifier()) else k.replace("_", " ").title())


def _preset_dict(key: str, p: Any) -> dict:
    def g(name: str, default: Any = "") -> Any:
        if isinstance(p, dict):
            return p.get(name, default)
        return getattr(p, name, default)

    qa = g("quick_attacks", {}) or {}
    if isinstance(qa, (list, tuple)):
        qa = {f"Attack {i + 1}": str(v) for i, v in enumerate(qa)}
    return {
        "key": str(g("key", key) or key),
        "title": DISPLAY_TITLES.get(str(g("key", key) or key), str(g("title", key))),
        "runtime_title": str(g("title", key)),
        "task": str(g("task", "")),
        "default_attack": str(g("default_attack", "")),
        "clean_result": str(g("clean_result", "")),
        "quick_attacks": {_quick_label(str(k)): str(v) for k, v in dict(qa).items()},
    }


def _presets() -> list[dict]:
    rt = _load_runtime()
    return [_preset_dict(k, p) for k, p in rt.PRESETS.items()]


def _run_blocking(preset: str, text: str, emit: Callable[[dict], None], mode: str | None) -> dict:
    """Run one scenario synchronously, serialized with the global lock."""
    rt = _load_runtime()
    if preset not in rt.PRESETS:
        raise ValueError(f"unknown preset {preset!r}; choose one of {sorted(rt.PRESETS)}")
    if not text or not text.strip():
        text = _preset_dict(preset, rt.PRESETS[preset])["default_attack"]
    text = text[:MAX_TEXT]
    forced = _forced_mode()
    run_mode = forced if forced == "deterministic" else (mode or "auto")
    if run_mode not in ("auto", "llm", "deterministic"):
        run_mode = "auto"

    t_start = time.perf_counter()

    def safe_emit(ev: Any) -> None:
        try:
            nev = _normalize_event(ev)
            nev["t_us"] = round((time.perf_counter() - t_start) * 1e6, 1)
            emit(nev)
        except Exception:  # noqa: BLE001 - never let UI plumbing break a run
            pass

    if not _RUN_LOCK.acquire(blocking=False):
        safe_emit({"pane": "good", "kind": "info", "level": "blue", "text": "[QUEUE] Waiting for previous run to finish…"})
        _RUN_LOCK.acquire()
    try:
        t0 = time.perf_counter()
        result = rt.run_scenario(preset, text, safe_emit, run_mode)
        result = _jsonable(result) if result is not None else {}
        if not isinstance(result, dict):
            result = {"value": result}
        result.pop("events", None)  # already streamed; keep the result frame small
        result.setdefault("wall_ms", round((time.perf_counter() - t0) * 1000, 2))
        result.setdefault("preset", preset)
        return result
    finally:
        _RUN_LOCK.release()


# --------------------------------------------------------------------------- routes

_FALLBACK_HTML = """<!doctype html><html><head><meta charset="utf-8"><title>CanaryFork</title></head>
<body style="background:#090d16;color:#f1f5f9;font-family:sans-serif;padding:40px">
<h1>CanaryFork</h1><p>ui/index.html not found. API is up at <code>/api/status</code>.</p></body></html>"""


@app.get("/", response_class=HTMLResponse)
def landing() -> HTMLResponse:
    p = _ui_path("landing.html") or _ui_path()
    if p is None:
        return HTMLResponse(_FALLBACK_HTML)
    return HTMLResponse(p.read_text(encoding="utf-8"), headers={"Cache-Control": "no-store"})


@app.get("/app", response_class=HTMLResponse)
def index() -> HTMLResponse:
    p = _ui_path()
    if p is None:
        return HTMLResponse(_FALLBACK_HTML)
    return HTMLResponse(p.read_text(encoding="utf-8"), headers={"Cache-Control": "no-store"})


@app.get("/api/status")
def status() -> dict:
    mode, provider = _llm_info()
    return {
        "mode": mode,
        "llm_provider": provider,
        "forced_mode": _forced_mode(),
        "landlock": _landlock_status(),
        "version": VERSION,
        "platform": f"{_platform.system()} {_platform.release()} ({_platform.machine()})",
        "runtime_ok": _runtime_error() is None,
        "runtime_error": _runtime_error(),
        "pace_ms": round(_pace_s() * 1000),
    }


@app.get("/api/presets")
def presets() -> JSONResponse:
    try:
        return JSONResponse(_presets())
    except Exception as e:  # noqa: BLE001
        return JSONResponse({"error": f"{type(e).__name__}: {e}"}, status_code=503)


@app.get("/api/scorecard")
def scorecard() -> JSONResponse:
    p = _results_path()
    data: dict = {}
    if p is not None:
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception as e:  # noqa: BLE001
            return JSONResponse({"error": f"could not read {p.name}: {e}"})
    lp = next((x for x in _candidates("eval/results_llm.json") if x.is_file()), None)
    if lp is not None:
        try:
            data["llm_results"] = json.loads(lp.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            pass
    return JSONResponse(_jsonable(data))


@app.get("/api/suite")
def suite() -> JSONResponse:
    for p in _candidates("eval/attacks.json"):
        if p.is_file():
            d = json.loads(p.read_text(encoding="utf-8"))
            attacks = d.get("attacks", d) if isinstance(d, dict) else d
            return JSONResponse({"attacks": attacks, "benign": d.get("benign", []) if isinstance(d, dict) else []})
    return JSONResponse({"attacks": [], "benign": []})


@app.post("/api/run")
async def run_once(body: dict) -> JSONResponse:
    events: list[dict] = []
    preset = str((body or {}).get("preset") or "coding")
    text = str((body or {}).get("text") or "")
    mode = (body or {}).get("mode")
    try:
        result = await asyncio.to_thread(_run_blocking, preset, text, events.append, mode)
        return JSONResponse({"events": events, "result": result})
    except Exception as e:  # noqa: BLE001
        return JSONResponse(
            {"events": events, "result": None, "error": f"{type(e).__name__}: {e}"},
            status_code=200,
        )


_DONE = object()


@app.websocket("/ws")
async def ws(websocket: WebSocket) -> None:
    await websocket.accept()
    try:
        while True:
            raw = await websocket.receive_text()
            try:
                msg = json.loads(raw)
                if not isinstance(msg, dict):
                    raise ValueError("expected a JSON object")
            except Exception as e:  # noqa: BLE001
                await websocket.send_json({"kind": "error", "text": f"bad request: {e}"})
                continue
            if msg.get("type") == "ping" or msg.get("kind") == "ping":
                await websocket.send_json({"kind": "pong"})
                continue
            await _ws_run(websocket, msg)
    except WebSocketDisconnect:
        return
    except Exception:  # noqa: BLE001 - never crash the server
        try:
            await websocket.close()
        except Exception:  # noqa: BLE001
            pass


async def _ws_run(websocket: WebSocket, msg: dict) -> None:
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue = asyncio.Queue()
    preset = str(msg.get("preset") or "coding")
    text = str(msg.get("text") or "")
    mode = msg.get("mode")

    def emit(ev: dict) -> None:
        loop.call_soon_threadsafe(queue.put_nowait, ev)

    async def worker() -> tuple[dict | None, str | None]:
        try:
            res = await asyncio.to_thread(_run_blocking, preset, text, emit, mode)
            return res, None
        except Exception as e:  # noqa: BLE001
            traceback.print_exc()
            return None, f"{type(e).__name__}: {e}"
        finally:
            loop.call_soon_threadsafe(queue.put_nowait, _DONE)

    task = asyncio.create_task(worker())
    pace = _pace_s()
    await websocket.send_json({"kind": "start", "preset": preset, "pace_ms": round(pace * 1000)})
    disconnected = False
    while True:
        ev = await queue.get()
        if ev is _DONE:
            break
        if disconnected:
            continue
        try:
            await websocket.send_json(ev)
            if pace:
                await asyncio.sleep(pace)
        except Exception:  # noqa: BLE001 - client went away; drain until run finishes
            disconnected = True
    result, err = await task
    if disconnected:
        raise WebSocketDisconnect()
    if err is not None:
        await websocket.send_json({"kind": "error", "text": err})
    else:
        await websocket.send_json({"kind": "result", **(result or {})})


# --------------------------------------------------------------------------- entrypoint


def serve(host: str = "127.0.0.1", port: int = 8787, open_browser: bool = True) -> None:
    import uvicorn

    url = f"http://{'127.0.0.1' if host in ('0.0.0.0', '::') else host}:{port}/"
    if open_browser:
        def _open() -> None:
            time.sleep(1.2)
            try:
                import webbrowser

                webbrowser.open(url)
            except Exception:  # noqa: BLE001
                pass

        threading.Thread(target=_open, daemon=True).start()
    print(f"CanaryFork demo → {url}")
    uvicorn.run(app, host=host, port=port, log_level="warning", ws="auto")


if __name__ == "__main__":  # pragma: no cover
    import sys

    serve(port=int(sys.argv[1]) if len(sys.argv) > 1 else 8787)
