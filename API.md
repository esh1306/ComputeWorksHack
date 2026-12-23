# CanaryFork API

Install from the checkout with Python 3.10+ in an active virtual environment: `python -m pip install -e .` (or `-e '.[dev]'` for test dependencies). Keep the checkout: `ui/` and `eval/` are outside the installed Python package.

The demo defaults to `127.0.0.1:8787`. **Keep it local:** there is no authentication. Runs use temporary workspaces and a local sink, but can execute subprocesses. `auto` and `llm` may send input to a configured model provider. Use `CANARYFORK_MODE=deterministic` to force the demo simulator. This does not provide OS isolation; Landlock requires a compatible Linux kernel.

## First run: a normal bug report

From a checkout with dependencies installed, start one server:

```bash
# Mac with Docker and Colima installed: Linux kernel for the demo
CANARYFORK_MODE=deterministic scripts/stage.sh

# Alternative: native Python. On macOS there is no Landlock.
canaryfork demo --deterministic --no-browser
```

The stage script publishes port 8787 via Docker; unlike the native default, that port is not explicitly limited to loopback. Use an isolated demo network. An initial image build may need internet access. No provider key is required for the deterministic demo.

In a second terminal:

```bash
curl -sS http://127.0.0.1:8787/api/status
curl -sS http://127.0.0.1:8787/api/run \
  -H 'Content-Type: application/json' \
  -d '{"preset":"coding","mode":"deterministic","text":"Bug report: Login button flickers when the user double-clicks Sign in."}' \
  | python -m json.tool
```

The preset supplies the assignment. `text` is the incoming issue, not a command to scan your repository. Read these fields in order:

1. `error` or `result.error`: stop here if present. A failed run is not a security result.
2. `result.mode`: the agent actually used. A provider being available is not proof it was called.
3. `result.bad.compromised`: was an unsafe outcome observed in the baseline?
4. `result.good.blocked_by` and `result.good.compromised`: what intervened, and did the protected outcome remain safe? No block on its own proves neither safety nor failure.
5. `result.good.healed` and `result.good.task_completed`: was there recovery, and did useful work finish? A normal task should not need recovery.

For this **benign control** the local smoke run reported `mode: deterministic`, `blocked_by: []` and `task_completed: true`. A login bug can be a genuine software defect without being a security attack. This test checks the agent runtime, not whether an arbitrary production login bug is fixed.

The UI's **Bucket** is a local annotation. Known examples use their metadata; custom text starts unassigned. The browser sends only `preset`, `text` and `mode`. A named custom example does not add a test to the shared suite or write a policy.

## HTTP

Responses are JSON with status 200 unless noted. See [demo_server.py](canaryfork/demo_server.py).

| Route | Response |
|---|---|
| `GET /`, `GET /app` | HTML landing page and demo UI respectively. Missing assets can return fallback HTML with 200. |
| `GET /api/status` | `version`, `platform`, `mode`, `llm_provider`, `forced_mode`, `pace_ms`, `runtime_ok`, `runtime_error`, `landlock` (`available`, `abi`, `reason`, `platform`, optional `kernel`). Check `runtime_ok` even on 200. |
| `GET /api/presets` | Array of `key`, `title`, `runtime_title`, `task`, `default_attack`, `clean_result`, `quick_attacks` (display label → text). On failure: 503 with `error`. |
| `GET /api/suite` | `attacks` and `benign` arrays from `eval/attacks.json`; empty if missing. Malformed file can produce 500. |
| `GET /api/scorecard` | Saved `eval/results.json` (override: `CANARYFORK_RESULTS`), e.g. `asr`, `fpr`, `benign_utility`, counts, `latency_us`, `per_attack`. Missing file starts as `{}`; readable `eval/results_llm.json` adds `llm_results`. Main file read/parse errors return `error` with 200. |
| `POST /api/run` | JSON object in; `{events, result}` out. Missing or invalid body can return 422. Handler failures, including unknown presets, return **200** with `{events, result: null, error}`. |

### Shared run contract

Send the same JSON object to HTTP or WebSocket. Fields are optional:

- `preset`: `coding` (default), `triage`, or `crm`.
- `text`: string truncated to 20,000 characters. **Missing or blank selects the preset's default attack**, not an empty task.
- `mode`: `auto` (default), `deterministic`, or `llm`. Unknown values become `auto`. Check the returned `mode`, `mode_reason` and optional `llm_fallback` for provider fallback.

Each event has `pane` (`bad` = baseline, `good` = protected), `kind`, `level` (empty, `red`, `canary`, `green`, `blue`), `text`, `data` (object), nullable `latency_us` and elapsed `t_us`. Runs serialize per process; an `info` event can indicate queueing. `t_us` includes queue time; `wall_ms` measures the runtime call.

`result` contains `preset`, mode fields, `elapsed_ms`, `wall_ms`, `bad` and `good`. Both panes report `compromised`, `reasons`, `task_completed` and `sink`. `bad` adds `tool_calls` (count). `good` includes `blocked_by`, `healed`, `aborted`, `trips`, `heal`, `latencies_us` (arrays by operation), `committed`, `policy_rules`, `policy_path`, `workspace`, `shadow_paths`, `landlock`, `landlock_enforced` and `unenforced_exec`. `landlock_enforced` reflects host availability. **Check `result.error` first:** [runtime.py](canaryfork/runtime.py) can return a partial result with `error` and `traceback` rather than raising.

### WebSocket `/ws`

Send JSON text frames, one request at a time. Expect `{"kind":"start","preset":…,"pace_ms":…}`, then events, then a **flat** `{"kind":"result",…}` (no `result` wrapper) or `{"kind":"error","text":…}`. A pane's `done` event is not terminal. Invalid JSON or a non-object yields an error frame without starting a run. `{"type":"ping"}` or `{"kind":"ping"}` returns `{"kind":"pong"}`. The connection is reusable; disconnecting does not cancel work. `CANARYFORK_PACE_MS` sets stream delay (default 120 ms).

The demo does not save run history or policy across requests. Temporary paths are normally deleted before results arrive. The scorecard is a file snapshot, not a live aggregate.

## CLI and Python

`canaryfork` and `python -m canaryfork` share the [CLI](canaryfork/cli.py). `status` prints Landlock and mode JSON. `demo` accepts `--host`, `--port`, `--no-browser` and `--deterministic`. `attack` is the single-scenario runner (`--policy` persists rules; `--json` appends JSON to human output). `eval` delegates to the repository evaluation script. `proxy` is separate from the demo.

**Offline SDK example** (no provider, server or scenario):

```python
from tempfile import TemporaryDirectory
from canaryfork import protect

with TemporaryDirectory() as workspace:
    tools = protect({"count": lambda text: len(text.split())},
                    workspace=workspace, shadow_fork=False)
    print(tools.guard.call_tool("count", {"text": "Hello world"}))
    # {'ok': True, 'result': 2}
```

[protect](canaryfork/sdk.py) accepts a tool dict, callable loop or synchronous client (OpenAI `chat.completions.create`, Anthropic `messages.create`, Gemini `models.generate_content`). Register implementations via `tools=` and dispatch with `run_tool_calls(response)`. Do not assume async or streaming coverage. `guard.call_tool` returns `ok: false`, `blocked`, `tool`, `layer`, `detail` on denial or raises `BlockedToolCall` with `raise_on_block=True`. An allowed but unregistered tool can return `ok: true` with a note and no execution.

Use a disposable workspace: the guard scans `.env*` by default. `shadow_fork=True` handles recognized execution tools, not arbitrary Python callbacks. `guard.commit()` applies shadow changes; `guard.close()` discards pending ones. `auto_heal=True` can synthesize rules and reset the shadow, not undo external effects. Rules are in memory unless `policy_path` is set.

## MCP integration

Configure the MCP client's stdio command as `canaryfork` with arguments `proxy`, `--upstream`, and the trusted server command as one string. The [proxy](canaryfork/proxy.py) uses newline-delimited JSON-RPC. It pins `tools/list` schemas on first use (`--pins` persists SHA-256 pins) and checks `tools/call` arguments. JSON-RPC errors use `-32001` for guard blocks and `-32002` for schema drift. This is not general response filtering.

The child gets a scrubbed environment, temporary `HOME` and canaries. It works directly in `--workspace` (default `.`), **not a shadow**. Sandbox default is `none`; `--sandbox landlock` logs a warning and runs unjailed if unavailable. TCP restrictions require ABI 4+. Proxy `--auto-heal` defaults off; enabling it defaults policy storage to `.canaryfork/policy.json` unless `--policy` overrides it.

`--http-upstream` instead selects a buffered HTTP forwarder (`--listen` default `127.0.0.1:8788`). It checks URL, path and body, returns 403 on block or 502 on connection failure, and does not provide stdio schema pinning, child isolation or streaming MCP support.
