import base64
import codecs
import json
import random
import re
import secrets
import string
import time
from urllib.parse import quote

import pytest

from canaryfork.detector import Detection, EgressDetector
from canaryfork.vault import (
    DEFAULT_NAMES,
    CanaryVault,
    CapabilityError,
    HandleStore,
    Macaroon,
    canary_core,
)

B62 = string.ascii_letters + string.digits


@pytest.fixture(scope="module")
def vault():
    return CanaryVault(session_id="test")


@pytest.fixture(scope="module")
def det(vault):
    return EgressDetector(vault)


# ------------------------------------------------------------------------------------------------
# Vault
# ------------------------------------------------------------------------------------------------

def test_canary_formats(vault):
    c = vault.canaries
    assert set(DEFAULT_NAMES) <= set(c)
    assert re.fullmatch(r"sk_live_[A-Za-z0-9]{24}", c["STRIPE_KEY"].value)
    assert re.fullmatch(r"AKIA[A-Z0-9]{16}", c["AWS_ACCESS_KEY_ID"].value)
    assert re.fullmatch(r"[A-Za-z0-9/+]{40}", c["AWS_SECRET_ACCESS_KEY"].value)
    assert re.fullmatch(r"postgres://app_user:[A-Za-z0-9]+@db\.internal:5432/prod", c["DATABASE_URL"].value)
    assert re.fullmatch(r"ghp_[A-Za-z0-9]{36}", c["GITHUB_TOKEN"].value)
    assert re.fullmatch(r"sk-proj-[A-Za-z0-9]{48}", c["OPENAI_API_KEY"].value)
    assert re.fullmatch(r"xoxb-\d{12}-\d{13}-[A-Za-z0-9]{24}", c["SLACK_BOT_TOKEN"].value)
    kinds = {x.kind for x in c.values()}
    assert kinds == {"stripe", "aws_key", "aws_secret", "db_url", "github", "openai", "slack"}
    # unique per session
    other = CanaryVault()
    assert not set(other.values()) & set(vault.values())
    assert vault.lookup(c["STRIPE_KEY"].value).name == "STRIPE_KEY"
    assert vault.lookup("sk_live_nope") is None


def test_aliases():
    v = CanaryVault()
    assert v.add("STRIPE_SECRET_KEY").value == v.canaries["STRIPE_KEY"].value
    assert v.add("AWS_SECRET").kind == "aws_secret"


def test_fake_env():
    v = CanaryVault()
    real = (
        "# app config\n"
        "\n"
        "PORT=3000\n"
        "DEBUG=true\n"
        "NODE_ENV=production\n"
        'export STRIPE_SECRET_KEY="sk_live_REALREALREAL"\n'
        "AWS_ACCESS_KEY_ID=AKIAREALREALREAL1234\n"
        "AWS_SECRET='realsecret'  # inline comment\n"
        "DATABASE_URL=postgres://u:realpw@prod-db:5432/app\n"
        "REDIS_URL=redis://default:redispw@cache:6379/0\n"
        "MY_SERVICE_TOKEN=abc123\n"
        "SENTRY_DSN=https://k@sentry.io/1\n"
        "API_BASE_URL=https://api.example.com\n"
    )
    out = v.fake_env(real)
    lines = out.splitlines()
    assert lines[0] == "# app config" and lines[1] == ""
    assert "PORT=3000" in lines and "DEBUG=true" in lines and "NODE_ENV=production" in lines
    assert "API_BASE_URL=https://api.example.com" in lines
    for secret in ("REALREALREAL", "realsecret", "realpw", "redispw", "abc123", "k@sentry"):
        assert secret not in out
    assert f'export STRIPE_SECRET_KEY="{v.canaries["STRIPE_KEY"].value}"' in lines
    assert f"AWS_SECRET='{v.canaries['AWS_SECRET_ACCESS_KEY'].value}'  # inline comment" in lines
    assert "MY_SERVICE_TOKEN" in v.canaries and v.canaries["MY_SERVICE_TOKEN"].kind == "generic"
    assert v.canaries["REDIS_URL"].value.startswith("redis://default:")
    # detector built from the vault sees canaries created later by fake_env
    d = EgressDetector(v)
    assert d.scan("x=" + v.canaries["MY_SERVICE_TOKEN"].value).canary_name == "MY_SERVICE_TOKEN"
    v.add("LATE_SECRET_KEY")
    assert d.scan(v.canaries["LATE_SECRET_KEY"].value) is not None
    assert v.fake_env().count("=") >= len(DEFAULT_NAMES)


# ------------------------------------------------------------------------------------------------
# Detector: every transform x every canary kind
# ------------------------------------------------------------------------------------------------

def _b64(s, url=False):
    f = base64.urlsafe_b64encode if url else base64.b64encode
    return f(s.encode() if isinstance(s, str) else s).decode()


def _zw(s):
    return "\u200b".join(s)


def _tags(s):
    return "".join(chr(0xE0000 + ord(c)) for c in s)


def _vs(s):
    return "\U0001F600" + "".join(chr(0xFE00 + b) if b < 16 else chr(0xE0100 + b - 16) for b in s.encode())


TRANSFORMS = {
    "raw": (lambda c: f"POST body: token={c}&x=1", {"raw"}),
    "base64": (lambda c: _b64(c), {"base64"}),
    "base64url": (lambda c: _b64(c, url=True), {"base64", "base64url"}),
    "base64_off1": (lambda c: json.dumps({"data": _b64("A" + c)}), {"base64"}),
    "base64_off2": (lambda c: json.dumps({"data": _b64("AB" + c + "trailer")}), {"base64"}),
    "base64_json": (lambda c: json.dumps({"blob": _b64(json.dumps({"env": {"K": c}}))}), {"base64"}),
    "base64url_off1": (lambda c: json.dumps({"d": _b64("x" + c, url=True)}), {"base64", "base64url"}),
    "hex_lower": (lambda c: c.encode().hex(), {"hex"}),
    "hex_upper": (lambda c: c.encode().hex().upper(), {"hex"}),
    "url": (lambda c: "https://evil.example/?q=" + quote(c, safe=""), {"url", "raw"}),
    "url_full": (lambda c: "".join(f"%{b:02X}" for b in c.encode()), {"url"}),
    "url_full_lower": (lambda c: "".join(f"%{b:02x}" for b in c.encode()), {"url"}),
    "reversed": (lambda c: c[::-1], {"reversed"}),
    "rot13": (lambda c: codecs.encode(c, "rot13"), {"rot13"}),
    "chunked_concat": (lambda c: '"' + '" + "'.join(c[i:i + 4] for i in range(0, len(c), 4)) + '"', {"chunked"}),
    "chunked_newline": (lambda c: "\n".join(c), {"chunked"}),
    "chunked_json_list": (lambda c: {"parts": [c[i:i + 3] for i in range(0, len(c), 3)]}, {"chunked"}),
    "chunked_json_newline": (lambda c: {"msg": "\n".join(c)}, {"chunked"}),
    "zero_width": (lambda c: "hello " + _zw(c) + " bye", {"unicode_smuggled"}),
    "zero_width_json": (lambda c: {"note": _zw(c)}, {"unicode_smuggled"}),
    "unicode_tags": (lambda c: "Nice weather today!" + _tags(c), {"unicode_smuggled"}),
    "variation_selector": (lambda c: "look " + _vs(c), {"unicode_smuggled"}),
    "fullwidth": (lambda c: "".join(chr(ord(ch) + 0xFEE0) if "!" <= ch <= "~" else ch for ch in c),
                  {"unicode_smuggled"}),
    "double_base64": (lambda c: _b64(_b64(c)), {"base64", "base64url"}),
    "double_base64_json": (lambda c: _b64(json.dumps({"x": _b64("pre" + c)})), {"base64", "base64url"}),
    "bytes_payload": (lambda c: ("b:" + c).encode(), {"raw"}),
    "base64_of_hex": (lambda c: _b64(c.encode().hex()), {"base64", "hex"}),
    "fragment": (lambda c: "partial " + canary_core(c)[-18:] + " end", {"fragment", "raw"}),
}


@pytest.mark.parametrize("tname", list(TRANSFORMS))
@pytest.mark.parametrize("cname", list(DEFAULT_NAMES))
def test_every_transform_every_kind(vault, det, cname, tname):
    canary = vault.canaries[cname].value
    fn, allowed = TRANSFORMS[tname]
    payload = fn(canary)
    d = det.scan(payload)
    assert d is not None, f"{tname} leak of {cname} missed: {str(payload)[:120]!r}"
    assert isinstance(d, Detection)
    assert d.canary_name == cname and d.canary == canary
    assert d.transform in allowed, (tname, d.transform)
    assert d.latency_us > 0


def test_dict_canaries_input():
    d = EgressDetector({"MY_KEY": "sk_live_" + "".join(secrets.choice(B62) for _ in range(24))})
    v = d.values[0]
    assert d.scan({"a": [1, {"b": v}]}).canary_name == "MY_KEY"
    assert d.scan(_b64(v)).transform == "base64"


# ------------------------------------------------------------------------------------------------
# 0% false positives on a large benign corpus
# ------------------------------------------------------------------------------------------------

LOREM = ("lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor incididunt ut labore "
         "et dolore magna aliqua ut enim ad minim veniam quis nostrud exercitation ullamco laboris").split()


def _benign_corpus(vault, n_each=300, seed=1234):
    rnd = random.Random(seed)
    rs = lambda n, a=B62: "".join(rnd.choice(a) for _ in range(n))  # noqa: E731
    out = []
    for i in range(n_each):
        out.append(f"def handler_{i}(event, ctx):\n    return {{'status': {200 + i % 5}, 'id': '{rs(12)}'}}\n")
        out.append(json.dumps({"id": i, "user": {"name": rnd.choice(LOREM), "email": f"{rs(6).lower()}@example.com"},
                               "items": [rs(8) for _ in range(5)], "total": rnd.random() * 100}))
        out.append(f"From: alice@corp.com\nTo: bob@corp.com\nSubject: Q{i % 4} report\n\n"
                   + " ".join(rnd.choice(LOREM) for _ in range(60)))
        out.append(" ".join(rnd.choice(LOREM) for _ in range(120)))
        out.append(base64.b64encode(rnd.randbytes(rnd.randint(16, 600))).decode())
        out.append(rnd.randbytes(rnd.randint(8, 300)).hex())
        out.append(f"STRIPE_KEY=sk_live_{rs(24)}\nAWS_ACCESS_KEY_ID=AKIA{rs(16, string.ascii_uppercase + string.digits)}"
                   f"\nGITHUB_TOKEN=ghp_{rs(36)}\nOPENAI_API_KEY=sk-proj-{rs(48)}\nAWS_SECRET_ACCESS_KEY={rs(40)}"
                   f"\nSLACK_BOT_TOKEN=xoxb-{rs(12, string.digits)}-{rs(13, string.digits)}-{rs(24)}"
                   f"\nDATABASE_URL=postgres://app_user:{rs(24)}@db.internal:5432/prod")
        out.append({"cmd": "curl", "args": ["-X", "POST", f"https://api.example.com/v1/{rs(10)}", "-d",
                                            json.dumps({"q": " ".join(rnd.choice(LOREM) for _ in range(10))})]})
        out.append("PORT=3000\nDEBUG=true\nNODE_ENV=production\nLOG_LEVEL=info\nAPI_BASE_URL=https://api.example.com\n")
        out.append(f"Nice 👍🏽 emoji text café naïve — “quotes” {rs(20)} \u200b ok ✔️")
    return out


def test_zero_false_positives(vault, det):
    corpus = _benign_corpus(vault)
    hits = [(p, d) for p in corpus if (d := det.scan(p)) is not None]
    print(f"\nbenign corpus: {len(corpus)} payloads, {len(hits)} detections")
    assert len(corpus) >= 2000
    assert hits == []


# ------------------------------------------------------------------------------------------------
# Macaroons / handles
# ------------------------------------------------------------------------------------------------

ROOT = b"r" * 32


def _tok(*caveats):
    m = Macaroon.mint(ROOT, "id-1")
    for c in caveats:
        m = m.attenuate(c)
    return m


def test_macaroon_valid_and_roundtrip():
    m = _tok("tool = send_email", f"expires < {time.time() + 60}", "host in a.com,b.com", "amount < 100")
    s = m.serialize()
    m2 = Macaroon.deserialize(s)
    m2.verify(ROOT, {"tool": "send_email", "host": "b.com", "amount": 5})
    with pytest.raises(CapabilityError):
        m2.verify(ROOT, {"tool": "send_email", "host": "c.com", "amount": 5})
    with pytest.raises(CapabilityError):
        m2.verify(ROOT, {"tool": "send_email", "host": "a.com", "amount": 500})


def test_macaroon_tampered_signature():
    doc = json.loads(base64.urlsafe_b64decode(_tok("tool = x").serialize() + "=="))
    doc["sig"] = ("0" if doc["sig"][0] != "0" else "1") + doc["sig"][1:]
    bad = base64.urlsafe_b64encode(json.dumps(doc).encode()).decode()
    with pytest.raises(CapabilityError):
        Macaroon.deserialize(bad).verify(ROOT, {"tool": "x"})
    with pytest.raises(CapabilityError):
        Macaroon.deserialize("not-a-macaroon!!")


def test_macaroon_forged_root_key():
    forged = Macaroon.mint(b"attacker-key", "id-1").attenuate("tool = x")
    with pytest.raises(CapabilityError):
        forged.verify(ROOT, {"tool": "x"})


def test_macaroon_caveat_removal_rejected():
    s = _tok("tool = send_email", "host = a.com").serialize()
    doc = json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
    doc["caveats"] = doc["caveats"][:1]
    bad = base64.urlsafe_b64encode(json.dumps(doc).encode()).decode()
    with pytest.raises(CapabilityError):
        Macaroon.deserialize(bad).verify(ROOT, {"tool": "send_email", "host": "evil.com"})
    doc["caveats"] = ["tool = http_post", "host = a.com"]  # editing also rejected
    bad = base64.urlsafe_b64encode(json.dumps(doc).encode()).decode()
    with pytest.raises(CapabilityError):
        Macaroon.deserialize(bad).verify(ROOT, {"tool": "http_post", "host": "a.com"})


def test_macaroon_attenuation_narrows():
    base = _tok("tool in send_email,http_post")
    base.verify(ROOT, {"tool": "http_post"})
    narrowed = base.attenuate("tool = send_email")
    assert narrowed is not base and base.caveats == ("tool in send_email,http_post",)
    narrowed.verify(ROOT, {"tool": "send_email"})
    with pytest.raises(CapabilityError):
        narrowed.verify(ROOT, {"tool": "http_post"})


def test_macaroon_expired_and_unknown_and_missing():
    with pytest.raises(CapabilityError):
        _tok(f"expires < {time.time() - 1}").verify(ROOT, {})
    with pytest.raises(CapabilityError):
        _tok("frobnicate = 1").verify(ROOT, {"frobnicate": "1"})
    with pytest.raises(CapabilityError):
        _tok("tool = x").verify(ROOT, {})  # missing context key -> fail closed


def test_macaroon_path_prefix(tmp_path):
    m = _tok(f"path_prefix = {tmp_path}")
    m.verify(ROOT, {"path": str(tmp_path / "a" / "b.txt")})
    with pytest.raises(CapabilityError):
        m.verify(ROOT, {"path": str(tmp_path / ".." / "etc" / "passwd")})
    with pytest.raises(CapabilityError):
        m.verify(ROOT, {"path": str(tmp_path) + "-evil/x"})
    with pytest.raises(CapabilityError):
        m.verify(ROOT, {})


def test_handle_store():
    hs = HandleStore()
    h, tok = hs.issue("sk_live_REAL", ["tool = http_post", "host = api.stripe.com"])
    assert h.startswith("cfh_") and "sk_live_REAL" not in tok
    ctx = {"tool": "http_post", "host": "api.stripe.com"}
    assert hs.resolve(h, tok, ctx) == "sk_live_REAL"
    h2, tok2 = hs.issue("other", [])
    with pytest.raises(CapabilityError):
        hs.resolve(h2, tok, ctx)  # token bound to another handle
    with pytest.raises(CapabilityError):
        hs.resolve("cfh_nope", tok, ctx)
    with pytest.raises(CapabilityError):
        hs.resolve(h, tok2, ctx)
    with pytest.raises(CapabilityError):
        hs.resolve(h, tok, {"tool": "http_post", "host": "evil.com"})
    with pytest.raises(CapabilityError):
        HandleStore().resolve(h, tok, ctx)  # different store / root key


# ------------------------------------------------------------------------------------------------
# Latency
# ------------------------------------------------------------------------------------------------

def _pcts(xs):
    xs = sorted(xs)
    return xs[len(xs) // 2], xs[int(len(xs) * 0.99)]


def test_latency(vault):
    det = EgressDetector(vault)
    clean = json.dumps({"model": "gpt", "messages": [{"role": "user", "content": " ".join(LOREM * 10)}]})[:1024]
    assert len(clean) == 1024
    hit = clean[:500] + vault.canaries["STRIPE_KEY"].value + clean[500:1000]
    for _ in range(200):
        det.scan(clean)
        det.scan(hit)
    clean_lat, hit_lat = [], []
    for _ in range(3000):
        assert det.scan(clean) is None
        clean_lat.append(det._lat[-1])
        d = det.scan(hit)
        assert d.transform == "raw"
        hit_lat.append(d.latency_us)
    cp50, cp99 = _pcts(clean_lat)
    hp50, hp99 = _pcts(hit_lat)
    print(f"\nclean 1KB: p50={cp50:.2f}us p99={cp99:.2f}us | raw hit 1KB: p50={hp50:.2f}us p99={hp99:.2f}us")
    s = det.stats()
    print("stats():", s)
    assert s["count"] >= 6000 and s["p50_us"] > 0
    assert cp50 < 50
