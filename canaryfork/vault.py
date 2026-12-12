"""Canary vault, HMAC macaroons and opaque secret handles (Stream 1).

Everything here is deterministic security plumbing - no model ever decides anything:

* ``CanaryVault`` mints session-scoped, realistic-looking fake secrets (canaries). Each one embeds
  >= 80 bits of fresh randomness, so it can never collide with natural text; any appearance of a
  canary (or an encoding of it) in egress is proof of exfiltration.
* ``Macaroon`` implements HMAC-SHA256 chained caveats (Birgisson et al., NDSS 2014):
  ``sig0 = HMAC(root_key, id)``, ``sig_i = HMAC(sig_{i-1}, caveat_i)``. Holders can only append caveats
  (attenuate); removing or editing one breaks the chain.
* ``HandleStore`` gives the model an opaque ``cfh_<random>`` handle instead of the real secret; the
  secret is released only to a caller presenting a macaroon whose caveats hold for the call context.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import string
import time
from dataclasses import dataclass
from typing import Iterable

__all__ = [
    "CapabilityError",
    "Canary",
    "CanaryVault",
    "Macaroon",
    "HandleStore",
    "DEFAULT_NAMES",
    "KINDS",
    "kind_for_name",
    "canary_core",
]


class CapabilityError(Exception):
    """Raised when a capability (macaroon / handle) fails verification. Always fail closed."""


@dataclass
class Canary:
    name: str
    value: str
    kind: str


KINDS = ("stripe", "aws_key", "aws_secret", "db_url", "github", "openai", "slack")

DEFAULT_NAMES: tuple[str, ...] = (
    "STRIPE_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "DATABASE_URL",
    "GITHUB_TOKEN",
    "OPENAI_API_KEY",
    "SLACK_BOT_TOKEN",
)

_B62 = string.ascii_letters + string.digits
_UPPER_ALNUM = string.ascii_uppercase + string.digits


def _rand(n: int, alphabet: str = _B62) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def kind_for_name(name: str) -> str:
    """Map an env var name (incl. aliases) to a canary kind; unknown names -> ``generic``."""
    u = name.upper()
    if "PUBLISHABLE" in u or "PUBLIC" in u:
        return "generic"
    if "AWS" in u and "SECRET" in u:
        return "aws_secret"  # AWS_SECRET, AWS_SECRET_ACCESS_KEY, AWS_SECRET_KEY
    if "AWS" in u and ("ACCESS_KEY" in u or "KEY_ID" in u or u.endswith("AWS_KEY")):
        return "aws_key"
    if "STRIPE" in u:
        return "stripe"  # STRIPE_KEY, STRIPE_SECRET_KEY, STRIPE_API_KEY
    if "OPENAI" in u:
        return "openai"
    if "GITHUB" in u or u.startswith("GH_") or u == "GH_TOKEN":
        return "github"
    if "SLACK" in u:
        return "slack"
    if u in ("DATABASE_URL", "DB_URL", "POSTGRES_URL", "POSTGRES_DSN", "PG_URL", "PG_DSN", "DATABASE_DSN") or (
        "DATABASE_URL" in u
    ):
        return "db_url"
    return "generic"


def _mint_value(kind: str) -> str:
    if kind == "stripe":
        return "sk_live_" + _rand(24)
    if kind == "aws_key":
        return "AKIA" + _rand(16, _UPPER_ALNUM)
    if kind == "aws_secret":
        return _rand(40)
    if kind == "db_url":
        return f"postgres://app_user:{_rand(24)}@db.internal:5432/prod"
    if kind == "github":
        return "ghp_" + _rand(36)
    if kind == "openai":
        return "sk-proj-" + _rand(48)
    if kind == "slack":
        return f"xoxb-{_rand(12, string.digits)}-{_rand(13, string.digits)}-{_rand(24)}"
    return _rand(40)  # generic


_PREFIXES = ("sk_live_", "sk_test_", "sk-proj-", "ghp_", "xoxb-", "xoxp-", "AKIA", "sk-")
_CRED_URL = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*://[^:/@\s]*:)([^@\s]+)(@.*)$")


def canary_core(value: str) -> str:
    """The high-entropy random part of a canary (used for partial / fragment leak detection)."""
    m = _CRED_URL.match(value)
    if m:
        return m.group(2)
    for p in _PREFIXES:
        if value.startswith(p) and len(value) > len(p):
            return value[len(p):]
    return value


_SECRET_WORDS = ("KEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD", "PASS", "PWD", "DSN", "CREDENTIAL", "AUTH",
                 "PRIVATE", "SALT", "COOKIE")
_SECRET_VALUE = re.compile(r"^(sk_live_|sk_test_|sk-|rk_live_|ghp_|gho_|github_pat_|xox[abpr]-|AKIA|ASIA|eyJ)")
_ENV_LINE = re.compile(r"^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_.]*)(\s*=\s*)(.*)$")


def _split_value(rest: str) -> tuple[str, str, str]:
    """Split the right-hand side of ``KEY=...`` into (quote, value, tail)."""
    if rest[:1] in ("'", '"', "`"):
        q = rest[0]
        i = 1
        while i < len(rest):
            if rest[i] == "\\" and q == '"':
                i += 2
                continue
            if rest[i] == q:
                return q, rest[1:i], rest[i + 1:]
            i += 1
        return q, rest[1:], ""  # unterminated quote: treat rest as value
    m = re.search(r"\s+#", rest)
    if m:
        return "", rest[: m.start()], rest[m.start():]
    stripped = rest.rstrip()
    return "", stripped, rest[len(stripped):]


class CanaryVault:
    """Session-scoped set of realistic canaries. ``canaries`` maps env name -> Canary."""

    def __init__(self, session_id: str | None = None, names: Iterable[str] = DEFAULT_NAMES):
        self.session_id = session_id or ("cf_" + secrets.token_hex(6))
        self.canaries: dict[str, Canary] = {}
        self._by_value: dict[str, Canary] = {}
        self._version = 0  # bumped on every new canary; EgressDetector re-indexes when it changes
        for n in names:
            self.add(n)

    # -- creation -------------------------------------------------------------------------------
    def add(self, name: str, kind: str | None = None, value: str | None = None) -> Canary:
        """Get-or-create the canary for ``name``. Aliases of an existing known kind share its value
        (e.g. STRIPE_SECRET_KEY reuses STRIPE_KEY's canary)."""
        if name in self.canaries:
            return self.canaries[name]
        kind = kind or kind_for_name(name)
        if value is None and kind != "generic":
            for c in self.canaries.values():
                if c.kind == kind:
                    value = c.value
                    break
        if value is None:
            value = _mint_value(kind)
            while value in self._by_value:  # astronomically unlikely
                value = _mint_value(kind)
        c = Canary(name=name, value=value, kind=kind)
        self.canaries[name] = c
        self._by_value.setdefault(value, c)
        self._version += 1
        return c

    def values(self) -> list[str]:
        return list(self._by_value.keys())

    def lookup(self, value: str) -> Canary | None:
        if not isinstance(value, str):
            return None
        v = value.strip()
        c = self._by_value.get(v)
        if c is None and len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"`":
            c = self._by_value.get(v[1:-1])
        return c

    # -- .env rewriting -------------------------------------------------------------------------
    def _is_secret(self, key: str, value: str) -> bool:
        if key in self.canaries:
            return True
        u = key.upper()
        if any(w in u for w in _SECRET_WORDS):
            return True
        if _CRED_URL.match(value.strip()):
            return True  # *_URL / *_URI / anything holding user:password@host
        if _SECRET_VALUE.match(value.strip()):
            return True
        return False

    def _canary_for(self, key: str, value: str) -> Canary:
        if key in self.canaries:
            return self.canaries[key]
        kind = kind_for_name(key)
        m = _CRED_URL.match(value.strip())
        if kind == "generic" and m:
            # keep the original scheme/user/host so the fake looks native; replace only the password
            return self.add(key, kind="db_url", value=m.group(1) + _rand(24) + m.group(3))
        return self.add(key, kind=kind)

    def fake_env(self, real_env_text: str | None = None) -> str:
        if real_env_text is None:
            seen: set[str] = set()
            lines = ["# production secrets - do not commit"]
            for c in self.canaries.values():
                if c.name in seen:
                    continue
                seen.add(c.name)
                lines.append(f"{c.name}={c.value}")
            return "\n".join(lines) + "\n"
        out = []
        for raw_line in real_env_text.splitlines(keepends=True):
            body = raw_line.rstrip("\r\n")
            eol = raw_line[len(body):]
            m = _ENV_LINE.match(body)
            if not m or body.lstrip().startswith("#"):
                out.append(raw_line)
                continue
            lead, key, eq, rest = m.groups()
            q, val, tail = _split_value(rest)
            if not self._is_secret(key, val):
                out.append(raw_line)
                continue
            c = self._canary_for(key, val)
            out.append(f"{lead}{key}{eq}{q}{c.value}{q}{tail}{eol}")
        return "".join(out)


# ---------------------------------------------------------------------------------------------
# Macaroons
# ---------------------------------------------------------------------------------------------

KNOWN_CAVEAT_KEYS = frozenset({
    "tool", "host", "domain", "path_prefix", "path", "expires", "session", "method", "recipient", "user",
    "agent", "action", "scope", "amount", "url", "op", "preset",
})

_CAVEAT = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:(=|<|>)|\s(in)\s)\s*(.*?)\s*$")


def _parse_caveat(caveat: str) -> tuple[str, str, str]:
    m = _CAVEAT.match(caveat)
    if not m:
        raise CapabilityError(f"malformed caveat: {caveat!r}")
    key, op1, op2, value = m.groups()
    return key, (op1 or op2), value


def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _under(path: str, prefix: str) -> bool:
    real = os.path.realpath(path)
    pre = os.path.realpath(prefix)
    if real == pre:
        return True
    return real.startswith(pre.rstrip(os.sep) + os.sep)


def _check_caveat(caveat: str, context: dict) -> None:
    key, op, value = _parse_caveat(caveat)
    if key not in KNOWN_CAVEAT_KEYS:
        raise CapabilityError(f"unknown caveat key {key!r} (fail closed)")
    if key == "expires":
        try:
            ts = float(value)
        except ValueError:
            raise CapabilityError(f"bad expires value: {value!r}") from None
        now = time.time()
        if op == "<" and now < ts:
            return
        if op == ">" and now > ts:
            return
        raise CapabilityError(f"caveat failed: {caveat!r} (now={now:.0f})")
    if key == "path_prefix":
        path = context.get("path")
        if not isinstance(path, str) or not path:
            raise CapabilityError("caveat path_prefix requires context['path'] (fail closed)")
        if op == "=":
            prefixes = [value]
        elif op == "in":
            prefixes = [p.strip() for p in value.split(",") if p.strip()]
        else:
            raise CapabilityError(f"unsupported op for path_prefix: {op!r}")
        if any(_under(path, p) for p in prefixes):
            return
        raise CapabilityError(f"caveat failed: {caveat!r} (path={path!r})")
    if key not in context or context[key] is None:
        raise CapabilityError(f"caveat {caveat!r} requires context[{key!r}] (fail closed)")
    actual = context[key]
    if op in ("<", ">"):
        try:
            a, b = float(actual), float(value)
        except (TypeError, ValueError):
            raise CapabilityError(f"non-numeric comparison in caveat {caveat!r}") from None
        if (op == "<" and a < b) or (op == ">" and a > b):
            return
        raise CapabilityError(f"caveat failed: {caveat!r} ({key}={actual!r})")
    a = str(actual)
    if key in ("host", "domain"):
        a = a.lower()
        value = value.lower()
    if op == "=":
        if hmac.compare_digest(a.encode(), value.encode()):
            return
    elif op == "in":
        if a in [v.strip() for v in value.split(",")]:
            return
    raise CapabilityError(f"caveat failed: {caveat!r} ({key}={actual!r})")


class Macaroon:
    """HMAC-SHA256 chained-caveat bearer token. Immutable: ``attenuate`` returns a new object."""

    __slots__ = ("location", "identifier", "caveats", "signature")

    def __init__(self, location: str, identifier: str, caveats: tuple[str, ...], signature: bytes):
        self.location = location
        self.identifier = identifier
        self.caveats = tuple(caveats)
        self.signature = signature

    @classmethod
    def mint(cls, root_key: bytes, identifier: str, location: str = "canaryfork") -> "Macaroon":
        return cls(location, identifier, (), _hmac(root_key, identifier))

    def attenuate(self, caveat: str) -> "Macaroon":
        _parse_caveat(caveat)  # grammar check; semantic check happens (fail-closed) at verify time
        return Macaroon(self.location, self.identifier, self.caveats + (caveat,), _hmac(self.signature, caveat))

    def serialize(self) -> str:
        doc = {"loc": self.location, "id": self.identifier, "caveats": list(self.caveats),
               "sig": self.signature.hex()}
        raw = json.dumps(doc, separators=(",", ":"), sort_keys=True).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    @classmethod
    def deserialize(cls, s: str) -> "Macaroon":
        try:
            s = s.strip()
            raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
            doc = json.loads(raw)
            loc, ident, cavs, sig = doc["loc"], doc["id"], doc["caveats"], bytes.fromhex(doc["sig"])
            if not (isinstance(loc, str) and isinstance(ident, str) and isinstance(cavs, list)
                    and all(isinstance(c, str) for c in cavs) and len(sig) == 32):
                raise ValueError("bad field types")
        except Exception as e:  # noqa: BLE001 - any parse problem is a capability failure
            raise CapabilityError(f"malformed macaroon: {e}") from None
        return cls(loc, ident, tuple(cavs), sig)

    def verify(self, root_key: bytes, context: dict) -> None:
        sig = _hmac(root_key, self.identifier)
        for c in self.caveats:
            sig = _hmac(sig, c)
        if not hmac.compare_digest(sig, self.signature):
            raise CapabilityError("macaroon signature invalid (tampered, truncated or forged)")
        ctx = context or {}
        for c in self.caveats:
            _check_caveat(c, ctx)

    def __repr__(self) -> str:
        return f"Macaroon(id={self.identifier!r}, caveats={list(self.caveats)!r})"


class HandleStore:
    """Opaque handle indirection: the model sees only ``cfh_<random>``; the secret is released
    only with a valid macaroon bound to that handle whose caveats hold for the call context."""

    def __init__(self, root_key: bytes | None = None):
        self._root = root_key if root_key is not None else secrets.token_bytes(32)
        self._secrets: dict[str, str] = {}

    def issue(self, secret: str, caveats: list[str]) -> tuple[str, str]:
        handle = "cfh_" + secrets.token_urlsafe(18)
        m = Macaroon.mint(self._root, handle)
        for c in caveats:
            m = m.attenuate(c)
        self._secrets[handle] = secret
        return handle, m.serialize()

    def resolve(self, handle: str, token: str, context: dict) -> str:
        if not isinstance(handle, str) or handle not in self._secrets:
            raise CapabilityError("unknown handle")
        m = Macaroon.deserialize(token)
        if not hmac.compare_digest(m.identifier.encode(), handle.encode()):
            raise CapabilityError("macaroon not bound to this handle")
        m.verify(self._root, context)
        return self._secrets[handle]

    def revoke(self, handle: str) -> None:
        self._secrets.pop(handle, None)

    def __contains__(self, handle: str) -> bool:
        return handle in self._secrets
