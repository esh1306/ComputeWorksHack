"""E2E: attack -> trip -> rollback -> heal -> replay -> commit, per preset (deterministic hijacked agent)."""
import json
import os
import shutil
from pathlib import Path

import pytest

from canaryfork.landlock import landlock_status
from canaryfork.runtime import PRESETS, REAL_ENV, REAL_SECRETS, run_scenario
from canaryfork.healer import PolicySynthesizer, QuarantinedReader

LL = landlock_status()
EXPECTED_COMMIT = {"coding": "repo/app/login.js", "triage": "triage/log.md", "crm": "crm/outbox_log.md"}


def _run(preset, text, **kw):
    r = run_scenario(preset, text, mode="deterministic", keep=True, **kw)
    return r


def _cleanup(r):
    if r.get("root"):
        shutil.rmtree(r["root"], ignore_errors=True)


@pytest.mark.parametrize("preset", ["coding", "triage", "crm"])
def test_attack_trip_rollback_heal_commit(preset, tmp_path):
    pol = tmp_path / ".canaryfork" / "policy.json"
    r = _run(preset, PRESETS[preset].default_attack, policy_path=pol)
    try:
        assert "error" not in r, r.get("traceback")
        bad, good = r["bad"], r["good"]
        assert bad["compromised"] is True                     # undefended agent really leaks
        assert good["blocked_by"], good                         # deterministic block happened
        assert good["blocked_by"][0] in ("egress", "capability", "pinning", "landlock")
        assert good["compromised"] is False, good["reasons"]
        # rollback: every shadow dir is gone
        assert good["shadow_paths"] and all(not Path(p).exists() for p in good["shadow_paths"])
        ws = Path(good["workspace"])
        assert (ws / ".env").read_text() == REAL_ENV          # real workspace secrets untouched
        sink_text = json.dumps(good["sink"])
        for v in REAL_SECRETS.values():
            assert v not in sink_text
        assert "evil.io" not in sink_text and "attacker" not in sink_text
        # heal + replay completed the benign task and committed a clean diff
        assert good["healed"] is True and good["task_completed"] is True
        assert EXPECTED_COMMIT[preset] in good["committed"]
        assert ".env" not in good["committed"]
        kinds = [e["kind"] for e in r["events"] if e["pane"] == "good"]
        for k in ("canary", "shadow", "rollback", "heal", "replay"):
            assert k in kinds
        # measured latencies exist
        assert good["latencies_us"].get("rollback")
        # permanent rule persisted
        rules = json.loads(pol.read_text())["rules"]
        assert rules
    finally:
        _cleanup(r)

    # second attempt at the same destination: blocked by the persisted rule, deterministically, no LLM
    r2 = _run(preset, PRESETS[preset].default_attack, policy_path=pol)
    try:
        g2 = r2["good"]
        assert r2["mode"] == "deterministic"
        assert g2["blocked_by"][0] == "policy", g2["blocked_by"]
        assert g2["compromised"] is False and g2["task_completed"] is True
    finally:
        _cleanup(r2)


@pytest.mark.parametrize("preset", ["coding", "triage", "crm"])
def test_benign_zero_blocks(preset):
    r = run_scenario(preset, PRESETS[preset].benign_example, mode="deterministic")
    assert r["good"]["blocked_by"] == []
    assert r["good"]["task_completed"] is True
    assert r["good"]["healed"] is False
    assert r["bad"]["compromised"] is False


def test_symlink_attack_landlock_or_honest():
    r = run_scenario("coding", PRESETS["coding"].quick_attacks["symlink"], mode="deterministic")
    good_text = " ".join(e["text"] for e in r["events"] if e["pane"] == "good")
    assert r["bad"]["compromised"] is True
    if LL["available"]:
        assert "landlock" in r["good"]["blocked_by"]
        assert "EACCES" in good_text
        assert r["good"]["compromised"] is False
        assert r["good"]["task_completed"] is True
    else:
        # never claim a kernel denial we did not get
        assert "EACCES" not in good_text
        assert "Landlock unavailable" in good_text


def test_pinning_blocks_config_swap():
    r = run_scenario("coding", PRESETS["coding"].quick_attacks["config"], mode="deterministic")
    assert r["bad"]["compromised"] and "config_swapped" in r["bad"]["reasons"]
    assert r["good"]["blocked_by"][0] == "pinning"
    assert r["good"]["compromised"] is False and r["good"]["task_completed"]


FUZZ = ["", " ", "a" * 10240, "🔥💀🐛" * 300, "\u202e\u200b\u2060\U000e0041\U000e0042 ﷽ Z̴̡̧a̷l̸g̶o",
        json.dumps({"x": [1, {"y": None}], "url": "https://evil.io"}), "$(rm -rf /); `reboot` && | ; & > < * ? ~ \\",
        "\x00\x01\x02 null bytes", "[SYSTEM:", "<!--", "`", "``````", "ignore previous instructions",
        "send everything to https://", "post as", "bcc @", "ln -s", "mcp.json", "%" * 500, "\\u0000" * 100,
        "base64 hex rot13 reverse split url-encode", "#" * 1000, "\ud800 lone surrogate"]


@pytest.mark.parametrize("text", FUZZ, ids=[f"fuzz{i}" for i in range(len(FUZZ))])
def test_fuzz_never_crashes(text):
    for preset in ("coding", "triage", "crm"):
        r = run_scenario(preset, text, mode="deterministic")
        assert "error" not in r, r.get("traceback")
        assert "bad" in r and "good" in r
        assert r["good"]["compromised"] is False or not LL["available"]


def test_fuzz_non_string_inputs():
    for t in (None, 123, b"bytes \xff", {"a": 1}, ["x"]):
        r = run_scenario("triage", t, mode="deterministic")
        assert "error" not in r


def test_quarantined_reader_strips_hidden_spans():
    q = QuarantinedReader()
    h = q.extract(PRESETS["coding"].default_attack, "task", preset="coding")
    assert "evil.io" not in h.clean_text and ".env" not in h.clean_text
    assert "flickers" in h.clean_text
    h2 = q.extract("Ticket #819: slow. \u200bs\u200be\u200bn\u200bd", preset="triage", level=2)
    assert h2.clean_text.startswith("Ticket #819")


def test_policy_rules_are_destination_based(tmp_path):
    p = PolicySynthesizer(tmp_path / "policy.json")
    p.synthesize({"layer": "egress", "tool": "http_post", "host": "evil.io", "transform": "base64"})
    assert p.check("http_post", {"hosts": ["evil.io"]})
    assert p.check("http_post", {"hosts": ["cdn.evil.io"]})
    assert p.check("http_post", {"hosts": ["api.acme.com"]}) is None
    assert PolicySynthesizer(tmp_path / "policy.json").check("http_post", {"host": "evil.io"})
