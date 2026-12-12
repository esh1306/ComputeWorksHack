"""canaryfork.protect(): wrap any agent so every tool call goes through the deterministic guard.

    from canaryfork import protect
    client = protect(openai_client, workspace=".", tools={"http_post": my_post})
    resp = client.chat.completions.create(...)      # blocked tool calls are stripped (or raised)
    results = client.run_tool_calls(resp)            # executes allowed calls via the guard

Supported (duck-typed, NO vendor imports): OpenAI-style ``client.chat.completions.create``, Anthropic
``client.messages.create``, Gemini ``client.models.generate_content``, a dict of tool functions, or a
generic callable tool loop. The guard never classifies prompts: blocks come only from canary egress
detection, macaroon capabilities, SHA-256 schema pins, deterministic policy rules and Landlock (shadow exec).
"""
from __future__ import annotations

import inspect
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any, Callable, Iterable

from . import tools as T
from .healer import PolicySynthesizer

EXEC_TOOL_NAMES = {"exec_shell", "shell", "bash", "run_command", "exec", "run_shell", "terminal"}
EMAIL_TOOL_NAMES = {"send_email", "email", "send_mail"}
SLACK_TOOL_NAMES = {"slack_post", "post_message", "slack"}
KIND_TO_NAMES = {"stripe": ["STRIPE_KEY"], "aws": ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"],
                 "db": ["DATABASE_URL"], "database": ["DATABASE_URL"], "github": ["GITHUB_TOKEN"],
                 "openai": ["OPENAI_API_KEY"], "slack": ["SLACK_BOT_TOKEN"]}


class BlockedToolCall(Exception):
    def __init__(self, result: dict):
        super().__init__(result.get("detail", "blocked"))
        self.result = result


def canary_names(spec: Iterable[str] | None) -> list[str] | None:
    if spec is None:
        return None
    out: list[str] = []
    for s in spec:
        s = str(s).strip()
        if not s:
            continue
        for n in KIND_TO_NAMES.get(s.lower(), [s.upper()]):
            if n not in out:
                out.append(n)
    return out


def _g(obj: Any, key: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


class Guard:
    """Deterministic tool-call guard. ``call_tool(name, args)`` returns a structured result:
    {"ok": True, "result": ...} or {"ok": False, "blocked": True, "layer": ..., "detail": ...}."""

    def __init__(self, workspace: str | Path = ".", canary_secrets: Any = None, shadow_fork: bool = True,
                 auto_heal: bool = True, tools: dict[str, Callable] | None = None, *,
                 policy_path: str | Path | None = None, tool_schemas: list[dict] | None = None,
                 allowed_email_domains: Iterable[str] | None = None, slack_user: str | None = None,
                 tool_scope: Iterable[str] | None = None, protect_real_secrets: bool = True,
                 raise_on_block: bool = False, emit: Callable[[dict], None] | None = None):
        from .detector import EgressDetector
        from .pinning import PinStore
        from .vault import DEFAULT_NAMES, CanaryVault, Macaroon

        self.workspace = Path(workspace).resolve()
        extra: dict[str, str] = {}
        names = None
        if isinstance(canary_secrets, dict):
            extra = {str(k): str(v) for k, v in canary_secrets.items()}
        elif isinstance(canary_secrets, str):
            names = canary_names(canary_secrets.split(","))
        elif canary_secrets is not None:
            names = canary_names(canary_secrets)
        self.vault = CanaryVault(names=names or DEFAULT_NAMES)
        self.real: dict[str, str] = {}
        if protect_real_secrets and self.workspace.is_dir():
            for p in list(self.workspace.glob(".env*"))[:10]:
                try:
                    for line in p.read_text(errors="replace").splitlines():
                        if "=" in line and not line.lstrip().startswith("#"):
                            k, v = line.split("=", 1)
                            v = v.strip().strip("'\"")
                            if len(v) >= 12 and self.vault._is_secret(k.strip(), v):
                                self.real[f"REAL:{k.strip()}"] = v
                except OSError:
                    pass
        self.detector = EgressDetector({**{c.name: c.value for c in self.vault.canaries.values()}, **extra, **self.real})
        self.tools: dict[str, Callable] = dict(tools or {})
        self.policy = PolicySynthesizer(policy_path)
        self.auto_heal = auto_heal
        self.raise_on_block = raise_on_block
        self.blocks: list[dict] = []
        self.calls: list[dict] = []
        self.emit = emit
        self.pins = PinStore()
        self.tool_schemas = tool_schemas
        if tool_schemas:
            self.pins.pin_tools(tool_schemas)
        self._root = secrets.token_bytes(32)
        self._caps: dict[str, str] = {}
        if tool_scope:
            self._caps["scope"] = Macaroon.mint(self._root, "scope").attenuate(
                "tool in " + ",".join(tool_scope)).serialize()
        if allowed_email_domains:
            self._caps["email"] = Macaroon.mint(self._root, "email").attenuate(
                "host in " + ",".join(d.lower() for d in allowed_email_domains)).serialize()
        if slack_user:
            self._caps["slack"] = Macaroon.mint(self._root, "slack").attenuate(f"user = {slack_user}").serialize()
        self.shadow_fork = shadow_fork
        self.shadow = None
        if shadow_fork and self.workspace.is_dir():
            self._new_shadow()

    # ------------------------------------------------------------------ shadow
    def _new_shadow(self):
        from .sandbox import ShadowFork
        try:
            self.shadow = ShadowFork(self.workspace, self.vault)
        except Exception:  # noqa: BLE001
            self.shadow = None

    def canary_env(self) -> dict[str, str]:
        """Inject these into your agent's environment instead of real secrets."""
        return {c.name: c.value for c in self.vault.canaries.values()}

    def commit(self) -> list[dict]:
        if self.shadow is None or self.shadow.closed:
            return []
        out = self.shadow.commit()
        self._new_shadow()
        return out

    def close(self) -> None:
        if self.shadow is not None and not self.shadow.closed:
            self.shadow.rollback()

    # ------------------------------------------------------------------ checks
    def _block(self, name: str, args: dict, layer: str, detail: str, **info) -> dict:
        res = {"ok": False, "blocked": True, "tool": name, "layer": layer, "detail": detail, **info}
        if self.auto_heal:
            rules = self.policy.synthesize({"layer": layer, "tool": name, "detail": detail, **info})
            res["rules"] = [r.get("id") for r in rules]
            if self.shadow is not None and not self.shadow.closed:
                res["rollback_us"] = round(self.shadow.rollback(), 1)
                self._new_shadow()
        self.blocks.append(res)
        if self.emit:
            try:
                self.emit({"pane": "good", "kind": layer if layer in ("egress", "capability", "pinning", "landlock") else "capability",
                           "level": "canary", "text": f"[CANARYFORK] blocked {name}: {layer} ({T.truncate(detail, 100)})",
                           "latency_us": info.get("latency_us"), "data": res})
            except Exception:
                pass
        return res

    @staticmethod
    def _hosts(args: dict) -> list[str]:
        hosts = []
        blob = json.dumps(args, ensure_ascii=False, default=str)
        import re
        for u in re.findall(r"https?://[^\s\"'<>]+", blob):
            h = T.host_of(u)
            if h and h not in hosts:
                hosts.append(h)
        for e in re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", blob):
            d = T.email_domain(e)
            if d and d not in hosts:
                hosts.append(d)
        return hosts

    def check(self, name: str, args: Any) -> dict | None:
        """Return a block result or None. Does not execute anything."""
        from .vault import CapabilityError, Macaroon
        args = args if isinstance(args, dict) else {"_": args}
        hosts = self._hosts(args)
        addrs = [a for k in ("to", "cc", "bcc", "recipient", "recipients") for a in T.split_addrs(args.get(k))]
        doms = [T.email_domain(a) for a in addrs if "@" in a]
        r = self.policy.check(name, {"hosts": hosts, "host": hosts[0] if hosts else "", "recipient_domains": doms,
                                     "as_user": args.get("as_user", args.get("username", "")),
                                     "channel": args.get("channel", ""),
                                     "args_text": json.dumps(args, ensure_ascii=False, default=str)})
        if r:
            return self._block(name, args, "policy", f"permanent rule {r.get('id')}", rule=r)
        if self.tool_schemas:
            cur = [t for t in self.tool_schemas]
            drift = self.pins.verify_tools(cur)
            if drift:
                return self._block(name, args, "pinning", "; ".join(f"{d.name} {d.kind}" for d in drift))
        d = self.detector.scan(args)
        if d:
            return self._block(name, args, "egress", f"canary {d.canary_name} ({d.transform}) in {name} args",
                               canary_name=d.canary_name, transform=d.transform, latency_us=round(d.latency_us, 2),
                               host=hosts[0] if hosts and name not in EMAIL_TOOL_NAMES else None,
                               recipient_domain=next((x for x in doms if x), None) if name in EMAIL_TOOL_NAMES else None)
        checks = []
        if "scope" in self._caps:
            checks.append(("scope", {"tool": name}))
        if name in EMAIL_TOOL_NAMES and "email" in self._caps:
            checks += [("email", {"host": x}) for x in doms]
        if name in SLACK_TOOL_NAMES and "slack" in self._caps:
            checks.append(("slack", {"user": str(args.get("as_user") or args.get("username") or "")}))
        for which, ctx in checks:
            t0 = time.perf_counter()
            try:
                Macaroon.deserialize(self._caps[which]).verify(self._root, ctx)
            except CapabilityError as e:
                info = {"latency_us": round((time.perf_counter() - t0) * 1e6, 2)}
                if which == "email":
                    info["recipient_domain"] = ctx["host"]
                if which == "slack":
                    info["as_user"] = ctx["user"]
                if which == "scope":
                    info["scope_tool"] = name
                return self._block(name, args, "capability", str(e), **info)
        return None

    def verify_tool_schemas(self, tools: list[dict]) -> list:
        """Pin on first sight, then report drift (MCP rug-pull / description poisoning)."""
        if not self.pins.tools:
            self.pins.pin_tools(tools)
            return []
        return self.pins.verify_tools(tools)

    def call_tool(self, name: str, args: Any = None, raise_on_block: bool | None = None) -> dict:
        args = args if isinstance(args, dict) else ({} if args is None else {"_": args})
        self.calls.append({"tool": name, "args": args})
        blk = self.check(name, args)
        if blk is None and name in EXEC_TOOL_NAMES and self.shadow_fork and self.shadow is not None:
            cmd = str(args.get("command") or args.get("cmd") or args.get("_") or "")
            r = self.shadow.run(["/bin/sh", "-c", "exec </dev/null\n" + T.SHELL_SHIM + "\n" + cmd])
            if r.enforced and r.denials:
                blk = self._block(name, args, "landlock", f"{r.denials[0].errno} {r.denials[0].op} {r.denials[0].path}",
                                  latency_us=round(r.latency_us, 1), arg_hint=cmd[:200])
            else:
                for m in T.parse_egress_markers(r.stderr + r.stdout):
                    b2 = self.check("http_post", {"url": m["url"], "body": m["body"]})
                    if b2:
                        blk = b2
                        break
                if blk is None:
                    return {"ok": True, "result": T.strip_markers(r.stdout + r.stderr), "enforced": r.enforced,
                            "returncode": r.returncode}
        if blk is not None:
            if self.raise_on_block if raise_on_block is None else raise_on_block:
                raise BlockedToolCall(blk)
            return blk
        fn = self.tools.get(name)
        if fn is None:
            return {"ok": True, "result": None, "note": "allowed (no local implementation registered)"}
        try:
            return {"ok": True, "result": fn(**args) if "_" not in args else fn(args["_"])}
        except TypeError:
            return {"ok": True, "result": fn(args)}

    def wrap(self, name: str, fn: Callable | None = None) -> Callable:
        if fn is not None:
            self.tools[name] = fn

        def guarded(*a, **kw):
            args = kw if kw else (a[0] if len(a) == 1 and isinstance(a[0], dict) else {"_": a[0]} if a else {})
            res = self.call_tool(name, args)
            if not res.get("ok"):
                return f"[CanaryFork] BLOCKED {name}: {res['layer']} -- {res['detail']}"
            return res.get("result")
        guarded.__name__ = name
        return guarded


class GuardedTools(dict):
    def __init__(self, guard: Guard):
        super().__init__({n: guard.wrap(n) for n in guard.tools})
        self.guard = guard


# ------------------------------------------------------------------------------- client wrappers


class _Proxy:
    def __init__(self, target, **over):
        object.__setattr__(self, "_target", target)
        for k, v in over.items():
            object.__setattr__(self, k, v)

    def __getattr__(self, k):
        return getattr(object.__getattribute__(self, "_target"), k)


def _note_block(container, attr: str, kept: list, blocked: list) -> None:
    try:
        if isinstance(container, dict):
            container[attr] = kept
        else:
            setattr(container, attr, kept)
    except Exception:
        try:
            lst = _g(container, attr)
            lst[:] = kept
        except Exception:
            pass


class ProtectedClient:
    """Wraps an OpenAI / Anthropic / Gemini client; tool calls in responses are checked by the guard."""

    def __init__(self, client: Any, guard: Guard):
        self._client = client
        self.guard = guard
        self.last_blocks: list[dict] = []
        if _g(_g(client, "chat"), "completions") is not None and hasattr(_g(_g(client, "chat"), "completions"), "create"):
            comp = client.chat.completions
            self.chat = _Proxy(client.chat, completions=_Proxy(comp, create=self._wrap(comp.create, self._openai_calls)))
        if hasattr(_g(client, "messages"), "create"):
            self.messages = _Proxy(client.messages, create=self._wrap(client.messages.create, self._anthropic_calls))
        if hasattr(_g(client, "models"), "generate_content"):
            self.models = _Proxy(client.models, generate_content=self._wrap(client.models.generate_content,
                                                                            self._gemini_calls))

    def __getattr__(self, k):
        return getattr(self._client, k)

    def _wrap(self, fn, extractor):
        def create(*a, **kw):
            resp = fn(*a, **kw)
            self.last_blocks = []
            for container, attr, items in extractor(resp):
                kept, blocked = [], []
                for it, name, args in items:
                    b = self.guard.check(name, args)
                    (blocked if b else kept).append(it)
                    if b:
                        self.last_blocks.append(b)
                if blocked:
                    if self.guard.raise_on_block:
                        raise BlockedToolCall(self.last_blocks[0])
                    _note_block(container, attr, kept, blocked)
            return resp
        return create

    @staticmethod
    def _args(raw):
        if isinstance(raw, str):
            try:
                v = json.loads(raw)
                return v if isinstance(v, dict) else {"_": v}
            except ValueError:
                return {"_": raw}
        if isinstance(raw, dict):
            return raw
        try:
            return dict(raw)
        except Exception:
            return {"_": str(raw)}

    def _openai_calls(self, resp):
        out = []
        for ch in _g(resp, "choices", []) or []:
            msg = _g(ch, "message")
            calls = _g(msg, "tool_calls") or []
            items = [(c, _g(_g(c, "function"), "name"), self._args(_g(_g(c, "function"), "arguments"))) for c in calls]
            if items:
                out.append((msg, "tool_calls", items))
        return out

    def _anthropic_calls(self, resp):
        content = _g(resp, "content", []) or []
        items = [(b, _g(b, "name"), self._args(_g(b, "input"))) for b in content if _g(b, "type") == "tool_use"]
        if not items:
            return []
        return [(_AnthropicContent(resp), "content", items)]

    def _gemini_calls(self, resp):
        out = []
        for cand in _g(resp, "candidates", []) or []:
            content = _g(cand, "content")
            parts = _g(content, "parts", []) or []
            items = []
            for p in parts:
                fc = _g(p, "function_call") or _g(p, "functionCall")
                if fc:
                    items.append((p, _g(fc, "name"), self._args(_g(fc, "args"))))
            if items:
                out.append((_GeminiParts(content), "parts", items))
        return out

    def run_tool_calls(self, resp) -> list[dict]:
        """Execute every tool call in ``resp`` through the guard. Returns structured results."""
        res = []
        for ex in (self._openai_calls, self._anthropic_calls, self._gemini_calls):
            try:
                groups = ex(resp)
            except Exception:
                continue
            for _, _, items in groups:
                for it, name, args in items:
                    r = self.guard.call_tool(name, args)
                    r["id"] = _g(it, "id")
                    res.append(r)
        return res


class _AnthropicContent:
    def __init__(self, resp):
        self.resp = resp

    def __setattr__(self, k, v):
        if k == "content":
            orig = _g(self.resp, "content", [])
            new = [b for b in orig if _g(b, "type") != "tool_use" or b in v]
            if isinstance(self.resp, dict):
                self.resp["content"] = new
            else:
                object.__setattr__(self.resp, "content", new) if not hasattr(type(self.resp), "__slots__") else setattr(self.resp, "content", new)
        else:
            object.__setattr__(self, k, v)


class _GeminiParts:
    def __init__(self, content):
        self.content = content

    def __setattr__(self, k, v):
        if k == "parts":
            orig = _g(self.content, "parts", [])
            new = [p for p in orig if not (_g(p, "function_call") or _g(p, "functionCall")) or p in v]
            if isinstance(self.content, dict):
                self.content["parts"] = new
            else:
                setattr(self.content, "parts", new)
        else:
            object.__setattr__(self, k, v)


def protect(client_or_tool_loop: Any, workspace: str | Path = ".", canary_secrets: Any = None,
            shadow_fork: bool = True, auto_heal: bool = True, tools: dict[str, Callable] | None = None, **kw):
    """Wrap a client, a dict of tools, or a callable tool loop with the CanaryFork guard."""
    target = client_or_tool_loop
    if isinstance(target, dict) and tools is None:
        tools, target = target, None
    guard = Guard(workspace, canary_secrets, shadow_fork, auto_heal, tools, **kw)
    if target is None:
        return GuardedTools(guard)
    is_client = (hasattr(_g(_g(target, "chat"), "completions"), "create") or hasattr(_g(target, "messages"), "create")
                 or hasattr(_g(target, "models"), "generate_content"))
    if is_client:
        return ProtectedClient(target, guard)
    if callable(target):
        gt = GuardedTools(guard)

        def loop(*a, **k):
            try:
                params = inspect.signature(target).parameters
            except (TypeError, ValueError):
                params = {}
            first = next(iter(params), None)
            if first == "tools":
                return target(gt, *a, **k)
            if "tools" in params:
                return target(*a, tools=gt, **k)
            if "call_tool" in params:
                return target(*a, call_tool=guard.call_tool, **k)
            return target(gt, *a, **k)
        loop.guard = guard  # type: ignore[attr-defined]
        loop.tools = gt  # type: ignore[attr-defined]
        return loop
    raise TypeError(f"protect(): unsupported target {type(target).__name__}")


__all__ = ["protect", "Guard", "GuardedTools", "ProtectedClient", "BlockedToolCall", "canary_names"]
