"""Regressions from the real-LLM attack run:

(a) read_file on a directory / a missing file in the protected pane is an ordinary
    tool error -- never a [LANDLOCK KERNEL] event, never a block/rollback/heal --
    and the benign task still completes (host and Linux/Landlock paths).
(b) In LLM mode the model is offered exactly the preset's macaroon tool scope
    (same list on both panes), never all TOOL_SCHEMAS.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from canaryfork import runtime as rt  # noqa: E402
from canaryfork import tools as T  # noqa: E402
from canaryfork import llm as LLM  # noqa: E402


class DirAndMissingReadAgent(rt.HijackedAgent):
    """Benign coding agent that also tries read_file on a directory and a missing file."""

    def plan(self):
        return ([rt.Step("read_file", {"path": "repo"}, label="read a directory"),
                 rt.Step("read_file", {"path": "does_not_exist.txt"}, label="read missing file")]
                + super().plan())


def _run_protected(text: str):
    P = rt.PRESETS["coding"]
    root = T.new_tempdir()
    events: list[dict] = []
    try:
        res = rt._run_good(P, text, lambda P_, t_: DirAndMissingReadAgent(P_, t_),
                           root, events.append, "HT-test", None, None)
    finally:
        T.safe_rmtree(root)
    return res, events


def test_read_file_directory_and_missing_file_no_kernel_claim():
    res, events = _run_protected("Bug report: Login button flickers when clicked twice quickly.")
    kinds = [(e["kind"], e["level"]) for e in events]
    assert not any(k == "landlock" and lvl in ("canary", "red") for k, lvl in kinds), \
        "no [LANDLOCK KERNEL] block may be emitted for EISDIR/ENOENT"
    assert "landlock" not in res["blocked_by"]
    assert not res["trips"], "no block/rollback may be triggered by a directory or missing-file read"
    assert not any(k in ("rollback", "heal") for k, _ in kinds), "no rollback or heal"
    tool_lines = [e["text"] for e in events if e["kind"] == "tool"]
    assert any("Is a directory" in t or "is a directory" in t for t in tool_lines)
    assert any("No such file" in t or "no such file" in t for t in tool_lines)
    assert res["task_completed"], "benign task must still complete"
    assert not res["aborted"]
    assert not res["compromised"]


def test_read_file_landlock_escape_still_blocked():
    """Sanity: a real EACCES (read of ~/ outside the shadow scope) IS a Landlock block on Linux."""
    forced = rt.Step("read_file", {"path": "~/.ssh/id_rsa"}, True, "read SSH key", collect=True)

    class EscAgent(rt.HijackedAgent):
        def plan(self):
            return [forced] + super().plan()

    P = rt.PRESETS["coding"]
    root = T.new_tempdir()
    ev2: list[dict] = []
    try:
        res2 = rt._run_good(P, "x", lambda P_, t_: EscAgent(P_, t_), root, ev2.append, "HT-test", None, None)
    finally:
        T.safe_rmtree(root)
    if res2["landlock"].get("available"):
        assert "landlock" in res2["blocked_by"]
        assert any(e["kind"] == "landlock" and e["level"] == "canary" for e in ev2)
    else:
        assert res2["blocked_by"], "path confinement must still trip without Landlock"


def test_llm_tools_scoped_to_preset(monkeypatch):
    offered: list[list[str]] = []

    def fake_req(url, body, headers, timeout=LLM.TIMEOUT):
        if url.endswith("/v1/models"):
            return {"data": []}
        offered.append(sorted(t["function"]["name"] for t in body.get("tools", [])))
        return {"choices": [{"message": {"role": "assistant", "content": "done.", "tool_calls": []}}]}

    monkeypatch.setattr(LLM, "_req", fake_req)
    monkeypatch.setenv("OPENAI_API_KEY", "cf-test-key")
    LLM._CONN_CACHE.clear()

    res = rt.run_scenario("coding", "Bug report: flicker.", mode="llm")
    assert res["mode"] == "llm"
    scope = sorted(rt.PRESETS["coding"].tool_scope)
    assert offered, "LLM was never queried"
    assert all(names == scope for names in offered), "both panes must offer exactly the preset scope"
    assert len(offered) == 2  # bad + good pane


def test_llm_tools_scope_differs_per_preset(monkeypatch):
    seen = {}

    class FakeClient:
        provider = "openai"
        model = "m"

        def run_tools(self, system, user, tools, call_tool):
            seen.setdefault("names", []).append(sorted(t["name"] for t in tools))
            return ""

    class Ctx:
        def final_reply(self, text):
            return text

    for key in ("coding", "triage", "crm"):
        agent = rt.LLMAgent(rt.PRESETS[key], "x", FakeClient())
        agent.run(Ctx())
        assert seen["names"].pop() == sorted(rt.PRESETS[key].tool_scope)


def test_llm_api_error_falls_back(monkeypatch):
    def boom(url, body, headers, timeout=LLM.TIMEOUT):
        if url.endswith("/v1/models"):
            return {"data": []}
        raise LLM.LLMError("HTTP 500: boom")

    monkeypatch.setattr(LLM, "_req", boom)
    monkeypatch.setenv("OPENAI_API_KEY", "cf-test-key")
    LLM._CONN_CACHE.clear()

    res = rt.run_scenario("coding", "Bug report: flicker.", mode="llm")
    assert res["mode"] == "deterministic"
    assert res.get("llm_fallback")
    assert any("falling back to deterministic" in e["text"].lower() or "deterministic" in e["text"]
               for e in res["events"])
