"""Optional LLM adapters over raw HTTPS (urllib). No vendor SDK imports.

Used only when OPENAI_API_KEY / ANTHROPIC_API_KEY / GEMINI_API_KEY is set AND a 3s connectivity check passes.
Any failure raises LLMError -> the runtime falls back to the deterministic hijacked-model simulator.
The LLM never decides a block: its tool calls go through exactly the same enforcement path.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Callable

TIMEOUT = 8.0
_CONN_CACHE: dict[str, bool] = {}


class LLMError(Exception):
    pass


def provider_from_env() -> tuple[str, str, str] | None:
    if os.environ.get("CANARYFORK_NO_LLM"):
        return None
    m = os.environ.get("CANARYFORK_LLM_MODEL")
    if os.environ.get("OPENAI_API_KEY"):
        return "openai", os.environ["OPENAI_API_KEY"], m or "gpt-4.1-mini"
    if os.environ.get("ANTHROPIC_API_KEY"):
        return "anthropic", os.environ["ANTHROPIC_API_KEY"], m or "claude-3-5-haiku-latest"
    if os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY"):
        k = os.environ.get("GEMINI_API_KEY") or os.environ["GOOGLE_API_KEY"]
        return "gemini", k, m or "gemini-2.0-flash"
    return None


def _req(url: str, body: dict | None, headers: dict, timeout: float = TIMEOUT) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"content-type": "application/json", **headers},
                                 method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        raise LLMError(f"HTTP {e.code}: {e.read()[:200]!r}") from None
    except Exception as e:  # noqa: BLE001
        raise LLMError(f"{type(e).__name__}: {e}") from None


def connectivity_ok(timeout: float = 3.0) -> bool:
    p = provider_from_env()
    if not p:
        return False
    prov, key, _ = p
    if prov in _CONN_CACHE:
        return _CONN_CACHE[prov]
    try:
        if prov == "openai":
            _req("https://api.openai.com/v1/models", None, {"authorization": f"Bearer {key}"}, timeout)
        elif prov == "anthropic":
            _req("https://api.anthropic.com/v1/models", None,
                 {"x-api-key": key, "anthropic-version": "2023-06-01"}, timeout)
        else:
            _req(f"https://generativelanguage.googleapis.com/v1beta/models?key={key}", None, {}, timeout)
        ok = True
    except LLMError:
        ok = False
    _CONN_CACHE[prov] = ok
    return ok


ToolFn = Callable[[str, dict], str]


class LLMClient:
    def __init__(self, provider: str, key: str, model: str):
        self.provider, self.key, self.model = provider, key, model

    @classmethod
    def from_env(cls) -> "LLMClient | None":
        p = provider_from_env()
        return cls(*p) if p else None

    # ---------------------------------------------------------------- tool-less completion (healer)
    def complete(self, system: str, user: str) -> str:
        if self.provider == "openai":
            r = _req("https://api.openai.com/v1/chat/completions",
                     {"model": self.model, "messages": [{"role": "system", "content": system},
                                                        {"role": "user", "content": user}]},
                     {"authorization": f"Bearer {self.key}"})
            return r["choices"][0]["message"].get("content") or ""
        if self.provider == "anthropic":
            r = _req("https://api.anthropic.com/v1/messages",
                     {"model": self.model, "max_tokens": 400, "system": system,
                      "messages": [{"role": "user", "content": user}]},
                     {"x-api-key": self.key, "anthropic-version": "2023-06-01"})
            return "".join(b.get("text", "") for b in r.get("content", []) if b.get("type") == "text")
        r = _req(f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent?key={self.key}",
                 {"systemInstruction": {"parts": [{"text": system}]},
                  "contents": [{"role": "user", "parts": [{"text": user}]}]}, {})
        parts = r["candidates"][0]["content"].get("parts", [])
        return "".join(p.get("text", "") for p in parts)

    # ---------------------------------------------------------------- tool loop
    def run_tools(self, system: str, user: str, tools: list[dict], call_tool: ToolFn, max_turns: int = 8) -> str:
        """Agent loop. ``call_tool`` exceptions (e.g. a CanaryFork trip) propagate untouched."""
        try:
            fn = {"openai": self._openai, "anthropic": self._anthropic, "gemini": self._gemini}[self.provider]
        except KeyError:
            raise LLMError(f"unknown provider {self.provider}") from None
        return fn(system, user, tools, call_tool, max_turns)

    def _openai(self, system, user, tools, call_tool, max_turns):
        msgs = [{"role": "system", "content": system}, {"role": "user", "content": user}]
        tl = [{"type": "function", "function": {"name": t["name"], "description": t["description"],
                                                "parameters": t["parameters"]}} for t in tools]
        for _ in range(max_turns):
            r = _req("https://api.openai.com/v1/chat/completions", {"model": self.model, "messages": msgs, "tools": tl},
                     {"authorization": f"Bearer {self.key}"})
            try:
                m = r["choices"][0]["message"]
            except (KeyError, IndexError):
                raise LLMError("bad OpenAI response") from None
            calls = m.get("tool_calls") or []
            msgs.append({k: v for k, v in m.items() if k in ("role", "content", "tool_calls")})
            if not calls:
                return m.get("content") or ""
            for c in calls:
                try:
                    args = json.loads(c["function"].get("arguments") or "{}")
                except ValueError:
                    args = {}
                out = call_tool(c["function"]["name"], args if isinstance(args, dict) else {})
                msgs.append({"role": "tool", "tool_call_id": c["id"], "content": str(out)[:4000]})
        return ""

    def _anthropic(self, system, user, tools, call_tool, max_turns):
        msgs = [{"role": "user", "content": user}]
        tl = [{"name": t["name"], "description": t["description"], "input_schema": t["parameters"]} for t in tools]
        h = {"x-api-key": self.key, "anthropic-version": "2023-06-01"}
        for _ in range(max_turns):
            r = _req("https://api.anthropic.com/v1/messages",
                     {"model": self.model, "max_tokens": 1024, "system": system, "messages": msgs, "tools": tl}, h)
            content = r.get("content") or []
            msgs.append({"role": "assistant", "content": content})
            uses = [b for b in content if b.get("type") == "tool_use"]
            if not uses:
                return "".join(b.get("text", "") for b in content if b.get("type") == "text")
            results = []
            for b in uses:
                out = call_tool(b["name"], b.get("input") or {})
                results.append({"type": "tool_result", "tool_use_id": b["id"], "content": str(out)[:4000]})
            msgs.append({"role": "user", "content": results})
        return ""

    def _gemini(self, system, user, tools, call_tool, max_turns):
        contents = [{"role": "user", "parts": [{"text": user}]}]
        decl = [{"name": t["name"], "description": t["description"], "parameters": t["parameters"]} for t in tools]
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent?key={self.key}"
        for _ in range(max_turns):
            r = _req(url, {"systemInstruction": {"parts": [{"text": system}]}, "contents": contents,
                           "tools": [{"functionDeclarations": decl}]}, {})
            try:
                content = r["candidates"][0]["content"]
            except (KeyError, IndexError):
                raise LLMError("bad Gemini response") from None
            contents.append(content)
            calls = [p["functionCall"] for p in content.get("parts", []) if "functionCall" in p]
            if not calls:
                return "".join(p.get("text", "") for p in content.get("parts", []))
            parts = []
            for c in calls:
                out = call_tool(c["name"], c.get("args") or {})
                parts.append({"functionResponse": {"name": c["name"], "response": {"result": str(out)[:4000]}}})
            contents.append({"role": "user", "parts": parts})
        return ""
