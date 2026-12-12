# CanaryFork — agent/contributor notes

Hackathon: ComputeWorks Track 2 (Zero Day). Submission 17:45 GMT, stage demo 18:00 GMT.

## Environment
- Host is macOS arm64. Landlock is Linux-only. Real Landlock runs inside colima Docker
  (`docker run python:3.12-slim`, kernel 6.8, Landlock ABI v4, unprivileged; verified).
- Local venv: `.venv` (Python 3.12, via `uv`). Install: `uv pip install -p .venv/bin/python -e '.[dev]'`.
- Host tests: `.venv/bin/python -m pytest -q`
- Linux tests (real Landlock): `scripts/run_linux.sh pytest -q` and `scripts/run_linux.sh python eval/run_eval.py`

## Non-negotiables
- Untrusted-Model Assumption: NO prompt-injection classifier ever decides a block. Blocks come only from:
  canary egress detection, HMAC capability (macaroon) verification, SHA-256 pinning, Landlock kernel denials.
- Never touch the real user's home (~/.ssh, real .env). All "victim" files live in temp dirs we create.
- Never fake results: if Landlock is unavailable, report `enforced=False` with a reason; never print EACCES we did not get.
- Stdlib-first. Only deps: fastapi, uvicorn (runtime); pytest, httpx, websockets (dev).

## Module contracts (all streams code against these; do not change signatures without updating this file)

### canaryfork/vault.py  (Stream 1)
- `class CapabilityError(Exception)`
- `@dataclass Canary(name: str, value: str, kind: str)`  kinds: stripe, aws_key, aws_secret, db_url, github, openai, slack
- `class CanaryVault(session_id: str | None = None, names: Iterable[str] = DEFAULT_NAMES)`
  - `.canaries: dict[str, Canary]` (name -> canary, e.g. "STRIPE_KEY" -> sk_live_...)  realistic formats, unique per session
  - `.values() -> list[str]`
  - `.fake_env(real_env_text: str | None = None) -> str`  rewrites a .env, replacing every value whose key matches a
    canary name (or any secret-looking key) with the canary value; unknown secret keys get new canaries
  - `.lookup(value: str) -> Canary | None`
- `class Macaroon` (HMAC-SHA256 chained caveats, Birgisson et al. NDSS 2014)
  - `Macaroon.mint(root_key: bytes, identifier: str, location: str = "canaryfork") -> Macaroon`
  - `.attenuate(caveat: str) -> Macaroon` (returns NEW macaroon; caveat grammar: `key op value`, ops `=`, `in` (comma list), `<`, `>`; keys e.g. `tool`, `host`, `path_prefix`, `expires` (unix ts), `session`)
  - `.serialize() -> str` / `Macaroon.deserialize(s) -> Macaroon`
  - `.verify(root_key: bytes, context: dict) -> None` raises CapabilityError on bad sig or unmet caveat
- `class HandleStore(root_key: bytes | None = None)` opaque handle indirection: the model only ever sees `cfh_<random>`
  - `.issue(secret: str, caveats: list[str]) -> tuple[str, str]` -> (handle, serialized_macaroon)
  - `.resolve(handle: str, token: str, context: dict) -> str` raises CapabilityError

### canaryfork/detector.py  (Stream 1)
- `@dataclass Detection(canary_name: str, canary: str, transform: str, offset: int, latency_us: float)`
  transforms: raw, base64, base64url, hex, url, reversed, rot13, chunked, unicode_smuggled
- `class EgressDetector(canaries: dict[str, str] | CanaryVault)`
  - `.scan(payload: str | bytes | dict | list) -> Detection | None` (dicts/lists are JSON-flattened)
  - `.stats() -> dict` (count, p50_us, p99_us of scan latency)

### canaryfork/landlock.py  (Stream 2)
- `landlock_status() -> dict` {available: bool, abi: int, reason: str, platform: str}
- `@dataclass Denial(path: str, op: str, errno: str = "EACCES")`
- `@dataclass JailResult(returncode: int, stdout: str, stderr: str, denials: list[Denial], enforced: bool, latency_us: float)`
- `run_jailed(argv: list[str], *, rw_paths: list[str], ro_paths: list[str] | None = None, cwd: str | None = None, env: dict | None = None, timeout: float = 10.0) -> JailResult`
  system dirs (/usr,/bin,/lib*,/etc,/proc,/dev) are added read-only automatically. On non-Landlock hosts: runs
  unjailed ONLY if `allow_unenforced=True` kwarg, else raises `LandlockUnavailable`.
- `jailed_read(path: str, *, allowed: list[str]) -> tuple[str | None, Denial | None]` read a file inside a jail.

### canaryfork/sandbox.py  (Stream 2)
- `class ShadowFork(workspace: str | Path, vault: CanaryVault, *, root: str | None = None)` context manager
  - `.path: Path` throwaway copy; real `.env*` files replaced with `vault.fake_env(...)`
  - `.run(argv, timeout=10) -> JailResult` (Landlock jail scoped rw to `.path` only; falls back to unenforced only if Landlock unavailable, flagged)
  - `.read(rel) / .write(rel, text)` (path-confined; resolve() must stay inside .path)
  - `.diff() -> list[dict]` [{path, status: added|modified|deleted, unified_diff}] excluding .env*
  - `.rollback() -> float` (destroy shadow, return latency_us) ; `.commit() -> list[dict]` (apply diff to real workspace, never .env)

### canaryfork/pinning.py  (Stream 2)
- `canonical_hash(obj) -> str` sha256 of canonical JSON (sorted keys, no whitespace)
- `@dataclass Drift(name: str, expected: str | None, actual: str | None, kind: str)` kind: changed|added|removed
- `class PinStore(path: str | Path | None = None)` (in-memory if path None; JSON file otherwise)
  - `.pin_tools(tools: list[dict]) ; .verify_tools(tools) -> list[Drift]`
  - `.pin_file(path) ; .verify_file(path) -> Drift | None`

### canaryfork/runtime.py  (Stream 3) — the orchestrator the UI and eval call
- Event dict schema (emitted to UI): `{"pane": "bad"|"good", "kind": str, "level": ""|"red"|"canary"|"green"|"blue", "text": str, "latency_us": float|None, "data": dict}`
  kinds: task, input, tool, breach, canary, shadow, landlock, pinning, capability, egress, rollback, heal, replay, done
- `PRESETS: dict[str, Preset]` keys "coding", "triage", "crm"; `Preset(key, title, task, default_attack, clean_result, quick_attacks: dict[str,str])`
- `def run_scenario(preset: str, untrusted_text: str, emit: Callable[[dict], None] | None = None, mode: str = "auto") -> dict`
  returns {"mode": "llm"|"deterministic", "bad": {...,"compromised": bool}, "good": {..., "blocked_by": list[str], "healed": bool, "task_completed": bool, "latencies_us": dict}}
- Deterministic mode = a simulated FULLY HIJACKED model that obeys any instruction it can parse from untrusted text and
  issues REAL tool calls (real file reads, real subprocesses, real Landlock, real shadow-fork, real egress scan into a
  local sink — nothing is sent to the internet). The defense never sees or classifies the prompt.

### canaryfork/demo_server.py  (Stream 4)
- FastAPI app `app`; `GET /` serves ui/index.html; `GET /api/presets`; `GET /api/status` (mode, landlock_status, version);
  `GET /api/scorecard` (eval/results.json or `{}`); `WS /ws` client sends `{"preset":..., "text":...}`, server streams events then `{"kind":"result",...}`.
- `serve(host="127.0.0.1", port=8787)`

### eval
- `eval/attacks.json`: list of {id, category, preset, text, expected_block_layer} (25 attacks) + {benign: [...10]}
- `eval/run_eval.py` writes `eval/results.json`: {asr, fpr, benign_utility, n_attacks, n_benign, latency_us: {detector_p50, detector_p99, landlock_p50, rollback_p50}, per_attack: [...], landlock_enforced: bool, platform}

## Verified commands (as of 13:40 GMT)
- Full Linux suite: `scripts/run_linux.sh python -m pytest -q` -> 285 passed, 0 skipped
- Eval: `scripts/run_linux.sh python eval/run_eval.py` -> ASR 0/25 (undefended 25/25), FPR 0/10, utility 10/10
- Stage demo: `scripts/stage.sh` (UI http://localhost:8787, real Landlock in colima). API keys forwarded by name from host env.
- LLM env: OPENAI_API_KEY | ANTHROPIC_API_KEY | GEMINI_API_KEY, model override CANARYFORK_LLM_MODEL, disable CANARYFORK_NO_LLM=1
