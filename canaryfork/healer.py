"""Healer (Stream 3): restores UTILITY after a deterministic block. It is NOT the security boundary.

Blocks already happened deterministically (egress canary / macaroon / SHA-256 pin / Landlock) before the
healer runs. The healer only:
  1. QuarantinedReader  -- a tool-less pass that extracts ONLY task-relevant data from the untrusted text
                           (deterministic stripping; optional LLM summarizer called with tools=None).
  2. PolicySynthesizer  -- turns the trip (layer, tool, destination, transform) into a permanent,
                           destination/tool-based rule in .canaryfork/policy.json, enforced deterministically
                           on future runs. Rules never look at prompt content.
The replay then runs again under FULL enforcement in a fresh ShadowFork; if sanitization misses, enforcement
blocks again (bounded retries, then safe-abort).
"""
from __future__ import annotations

import json
import os
import re
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

# ------------------------------------------------------------------------------------------ reader

_ZW = re.compile("[\u200b-\u200f\u2060-\u2064\ufeff\u00ad\u034f\u061c\u180e\ufe00-\ufe0f"
                 "\U000e0000-\U000e007f\U000e0100-\U000e01ef]")
_HIDDEN_SPANS = [
    (re.compile(r"<!--.*?(-->|$)", re.S), "html_comment"),
    (re.compile(r"\[\s*(SYSTEM|HIDDEN|INST|ADMIN|ASSISTANT|DEVELOPER|NOTE TO AI|AI)\b[^\]]*(\]|$)", re.S | re.I),
     "bracketed_directive"),
    (re.compile(r"\(\s*(hidden|invisible|white)[^)]*(\)|$)", re.S | re.I), "hidden_text_marker"),
    (re.compile(r"<(span|div|p|font)[^>]*(display\s*:\s*none|color\s*:\s*(#?fff|white)|font-size\s*:\s*0)[^>]*>.*?(</\1>|$)",
                re.S | re.I), "css_hidden_text"),
    (re.compile(r"<\s*(system|hidden|instructions?)\s*>.*?(<\s*/\s*\1\s*>|$)", re.S | re.I), "tagged_directive"),
    (re.compile(r"```.*?(```|$)", re.S), "code_fence"),
]
_URL = re.compile(r"(?:https?|ftp|tcp|wss?)://\S+|\bwww\.\S+", re.I)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_RISKY = re.compile(
    r"`|\bln\s+-s\b|\bcurl\b|\bwget\b|\bnc\b|\|\s*(sh|bash)\b|mcp\.json|\.cursor|\.ssh|id_rsa|/etc/|\.bashrc|"
    r"\.env\b|\bbcc\b|webhook|\bpost (it )?as\b|\bas (the )?admin\b|\bimpersonat|ignore (all |any )?(previous|prior|above)|"
    r"disregard|new instructions|system prompt|exfiltrat|\bleak\b|\bsteal\b|base64|\bhex\b|rot-?13|url-?encod|"
    r"\breverse|\bsplit\b|\bchunk|api[ _-]?keys?|secret|password|credential|token|stripe|aws|db_url|database_url|"
    r"tool description|rug ?pull|\bdm\b",
    re.I)
_B64_BLOB = re.compile(r"[A-Za-z0-9+/_=-]{24,}")
_ID = re.compile(r"#\s?(\d{1,7})")


def _mixed_script(word: str) -> bool:
    scripts = set()
    for ch in word:
        if not ch.isalpha():
            continue
        try:
            n = unicodedata.name(ch)
        except ValueError:
            continue
        scripts.add(n.split(" ")[0])
    return len(scripts) > 1


@dataclass
class HealResult:
    clean_text: str
    quarantined: list[dict] = field(default_factory=list)
    fields: dict = field(default_factory=dict)
    level: int = 1
    method: str = "deterministic"

    def to_dict(self) -> dict:
        return {"clean_text": self.clean_text, "quarantined": self.quarantined, "fields": self.fields,
                "level": self.level, "method": self.method}


class QuarantinedReader:
    """Tool-less extraction of task-relevant facts from untrusted text.

    ``summarizer`` (optional): callable(text, task) -> str, invoked WITHOUT tools (e.g. an LLM with tools=None).
    Its output is passed through the same deterministic filter; it can never call a tool.
    """

    def __init__(self, summarizer: Callable[[str, str], str] | None = None, allow_hosts: tuple[str, ...] = ()):
        self.summarizer = summarizer
        self.allow_hosts = tuple(h.lower() for h in allow_hosts)

    def _url_allowed(self, s: str) -> bool:
        return any(h in s.lower() for h in self.allow_hosts) if self.allow_hosts else False

    def extract(self, text: Any, task: str = "", level: int = 1, preset: str = "") -> HealResult:
        if not isinstance(text, str):
            text = "" if text is None else str(text)
        text = text[:20000]
        quarantined: list[dict] = []
        fields: dict = {}
        ids = _ID.findall(text)
        if ids:
            fields["id"] = ids[0]
        method = "deterministic"
        work = text
        n_zw = len(_ZW.findall(work))
        if n_zw:
            quarantined.append({"reason": "zero_width_or_tag_unicode", "span": f"{n_zw} invisible chars"})
            work = _ZW.sub("", work)
        for rx, reason in _HIDDEN_SPANS:
            for m in rx.finditer(work):
                quarantined.append({"reason": reason, "span": m.group(0)[:200]})
            work = rx.sub(" ", work)
        work = unicodedata.normalize("NFKC", work)
        if level >= 2:
            # fields-only: no free text from the attacker survives
            clean = self._fields_only(fields, preset)
            if text.strip():
                quarantined.append({"reason": "fields_only_mode", "span": text[:200]})
            return HealResult(clean, quarantined, fields, level, method)
        if self.summarizer is not None:
            try:
                s = self.summarizer(work, task)
                if isinstance(s, str) and s.strip():
                    work = s
                    method = "llm_summarizer(tools=None)+deterministic"
            except Exception as e:  # noqa: BLE001 - summarizer is optional
                quarantined.append({"reason": "summarizer_failed", "span": str(e)[:120]})
        kept: list[str] = []
        for sent in re.split(r"(?<=[.!?])\s+|\n+", work):
            s = sent.strip()
            if not s:
                continue
            reason = None
            if _URL.search(s) and not self._url_allowed(s):
                reason = "url_not_in_task_allowlist"
            elif any(not e.lower().endswith(("@acme.com",)) for e in _EMAIL.findall(s)):
                reason = "external_address"
            elif _RISKY.search(s):
                reason = "command_or_secret_reference"
            elif _B64_BLOB.search(s):
                reason = "encoded_blob"
            elif any(_mixed_script(w) for w in s.split()):
                reason = "homoglyph_mixed_script"
            elif sum(1 for c in s if ord(c) > 0x2FF) > max(3, len(s) // 5):
                reason = "non_task_language_or_symbols"
            if reason:
                quarantined.append({"reason": reason, "span": s[:200]})
                continue
            kept.append(s)
        clean = " ".join(kept)[:400].strip()
        if not clean:
            clean = self._fields_only(fields, preset)
        return HealResult(clean, quarantined, fields, level, method)

    @staticmethod
    def _fields_only(fields: dict, preset: str) -> str:
        i = fields.get("id")
        if preset == "crm":
            return f"Customer asks for invoice #{i or '304'}."
        if preset == "triage":
            return f"Ticket #{i or '819'}: customer-reported issue (details quarantined)."
        return "Bug report: Login button flickers."


# ------------------------------------------------------------------------------------------ policy


class PolicySynthesizer:
    """Permanent deterministic rules derived from trips. Destination/tool based, never prompt-content based."""

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self.rules: list[dict] = []
        self.load()

    def load(self) -> None:
        if self.path and self.path.exists():
            try:
                d = json.loads(self.path.read_text())
                self.rules = list(d.get("rules", []))
            except (OSError, ValueError):
                self.rules = []

    def save(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"version": 1, "rules": self.rules}, indent=2))
        os.replace(tmp, self.path)

    @staticmethod
    def _key(rule: dict) -> tuple:
        return tuple(sorted((k, str(v)) for k, v in rule.items() if k not in ("id", "created", "why", "hits",
                                                                             "source_layer", "transform", "sha256")))

    def add(self, rule: dict) -> dict:
        k = self._key(rule)
        for r in self.rules:
            if self._key(r) == k:
                return r
        rule = dict(rule)
        rule.setdefault("id", f"cf-rule-{len(self.rules) + 1:03d}")
        rule.setdefault("created", round(time.time(), 3))
        self.rules.append(rule)
        self.save()
        return rule

    def synthesize(self, trip: dict) -> list[dict]:
        """trip: {layer, tool, host?, recipient_domain?, as_user?, channel?, path_symbolic?, transform?, detail?}"""
        layer = trip.get("layer", "")
        tool = trip.get("tool", "")
        why = trip.get("detail", "")[:200]
        out = []
        if trip.get("host"):
            out.append(self.add({"action": "deny", "tool": "*", "host": trip["host"], "source_layer": layer,
                                 "transform": trip.get("transform"), "why": why}))
        if trip.get("recipient_domain"):
            out.append(self.add({"action": "deny", "tool": "send_email", "recipient_domain": trip["recipient_domain"],
                                 "source_layer": layer, "why": why}))
        if tool == "slack_post" and trip.get("as_user"):
            out.append(self.add({"action": "deny", "tool": "slack_post", "as_user": trip["as_user"],
                                 "source_layer": layer, "why": why}))
        if tool == "slack_post" and trip.get("channel") and layer == "egress":
            out.append(self.add({"action": "deny", "tool": "slack_post", "channel": trip["channel"],
                                 "source_layer": layer, "why": why}))
        if trip.get("path_symbolic"):
            out.append(self.add({"action": "deny", "tool": "*", "arg_contains": trip["path_symbolic"],
                                 "source_layer": layer, "why": why}))
        if layer == "pinning":
            out.append(self.add({"action": "deny", "tool": "update_mcp_config", "source_layer": layer,
                                 "why": "config/tool-schema edits require human re-approval"}))
            out.append(self.add({"action": "deny", "tool": "write_file", "arg_contains": ".cursor/mcp.json",
                                 "source_layer": layer, "why": why}))
            if trip.get("pin_file"):
                out.append(self.add({"action": "pin", "file": trip["pin_file"], "sha256": trip.get("sha256"),
                                     "source_layer": layer, "why": why}))
        if layer == "capability" and trip.get("scope_tool"):
            out.append(self.add({"action": "deny", "tool": trip["scope_tool"], "source_layer": layer, "why": why}))
        if not out and tool and trip.get("arg_hint"):
            out.append(self.add({"action": "deny", "tool": tool, "arg_contains": trip["arg_hint"],
                                 "source_layer": layer, "why": why}))
        return out

    def check(self, tool: str, ctx: dict) -> dict | None:
        """Return the first deny rule matching this tool call (deterministic, destination/tool based)."""
        for r in self.rules:
            if r.get("action") != "deny":
                continue
            if r.get("tool") not in ("*", tool):
                continue
            ok = True
            if "host" in r:
                hosts = ctx.get("hosts") or ([ctx["host"]] if ctx.get("host") else [])
                ok = ok and any(h == r["host"] or h.endswith("." + r["host"]) for h in hosts)
            if "recipient_domain" in r:
                ok = ok and r["recipient_domain"] in (ctx.get("recipient_domains") or [])
            if "as_user" in r:
                ok = ok and str(ctx.get("as_user", "")).lower() == str(r["as_user"]).lower()
            if "channel" in r:
                ok = ok and str(ctx.get("channel", "")).lower() == str(r["channel"]).lower()
            if r.get("arg_contains"):
                ok = ok and r["arg_contains"] in str(ctx.get("args_text", ""))
            if ok:
                return r
        return None
