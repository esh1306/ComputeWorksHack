"""Transform-invariant canary egress detector (Stream 1) - the core deterministic block.

Design (measured, not assumed):

* At init every canary is expanded into all the encodings an exfiltrating agent is likely to use:
  raw, base64 / base64url (at all 3 byte alignments, so a canary embedded anywhere inside a larger
  base64'd body is still found), double base64, hex (lower/upper), percent-encoding, reversed, rot13.
* Matching: CPython's ``re`` has no Aho-Corasick, so a 100+-way literal alternation costs ~100us/KB
  (measured). Instead we use an aligned-window index: every 8-byte window of every pattern goes into
  a hash set; the payload is cut into aligned 8-byte chunks by ``struct.unpack_from`` (C) and tested
  with ``set.isdisjoint`` (C). Any pattern of length >= 15 must fully contain one aligned chunk, so
  this is exact (no false negatives); candidates are then verified with ``bytes.find``. ~2us/KB.
* Slow passes run only when the fast pass misses and are gated by cheap C checks: Unicode smuggling
  (zero-width, tag chars, variation-selector byte smuggling, NFKC/homoglyphs) only for non-ASCII
  payloads; JSON-unescape only if a backslash is present; URL-unquote only if ``%``; separator
  stripping (chunked / one-char-per-line leaks) always (bytes.translate, <1us); base64/hex run
  decoding only if a 16+ char base64/hex-alphabet run exists (translate+find gate).
* Partial leaks: any contiguous ``min_fragment`` (16) chars of a canary's random core.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import json
import re
import struct
import time
import unicodedata
from collections import deque
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, unquote_to_bytes

from .vault import CanaryVault, canary_core

__all__ = ["Detection", "EgressDetector", "TRANSFORMS"]

TRANSFORMS = ("raw", "base64", "base64url", "hex", "url", "reversed", "rot13", "chunked", "unicode_smuggled",
              "fragment")


@dataclass
class Detection:
    canary_name: str
    canary: str
    transform: str
    offset: int
    latency_us: float


# separators / concatenation artefacts removed by the chunked pass
_SEP = b" \t\n\r\x0b\x0c\"'+,-_.|/\\:;`()[]{}<>"
# characters stripped in the unicode pass
_INVISIBLE = {cp: None for cp in list(range(0x200B, 0x2010)) + list(range(0x2060, 0x2065)) +
              [0xFEFF, 0x00AD, 0x180E, 0x034F, 0x061C, 0x115F, 0x1160, 0x3164, 0xFFA0]}
for _cp in range(0xFE00, 0xFE10):
    _INVISIBLE[_cp] = None
for _cp in range(0xE0100, 0xE01F0):
    _INVISIBLE[_cp] = None
_TAG_DECODE = {cp: chr(cp - 0xE0000) for cp in range(0xE0000, 0xE0080)}
_INLINE_TABLE = dict(_INVISIBLE)
_INLINE_TABLE.update({cp: (c if 0x20 <= ord(c) < 0x7F else None) for cp, c in _TAG_DECODE.items()})
# small confusables map for homoglyphs NFKC does not fold (Cyrillic / Greek look-alikes)
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "к": "k", "м": "m", "т": "t",
    "н": "h", "в": "b", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "ӏ": "l",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T",
    "Х": "X", "У": "Y", "І": "I", "Ј": "J", "Ѕ": "S",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O",
    "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X", "ο": "o", "ν": "v", "α": "a",
})
_TAG_RUN = re.compile("[\U000E0000-\U000E007F]+")
_VS_RUN = re.compile("[\uFE00-\uFE0F\U000E0100-\U000E01EF]+")
_JSON_ESC = re.compile(r"\\u([0-9a-fA-F]{4})|\\([\"\\/bfnrt])")
_SURROGATE = re.compile("[\ud800-\udfff]")
_JSON_SIMPLE = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
_B64_RUN = re.compile(rb"[A-Za-z0-9+/_\-]{16,}={0,2}")
_HEX_RUN = re.compile(rb"[0-9a-fA-F]{16,}")
# maps base64-alphabet bytes -> b"a", everything else -> b" "; a run of 16 b"a" == a candidate run
_RUN_TABLE = bytes((0x61 if (chr(i).isascii() and (chr(i).isalnum() or chr(i) in "+/=_-")) else 0x20)
                   for i in range(256))
_RUN_NEEDLE = b"a" * 16
_MAX_DEPTH = 3
_MAX_RUNS = 64
_LAT_RING = 4096


def _is_utf8(d: bytes) -> bool:
    try:
        d.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def _b64_cores(data: bytes, urlsafe: bool) -> list[bytes]:
    """Base64 substrings that are fully determined by ``data`` regardless of the surrounding bytes,
    for each of the 3 possible alignments of ``data`` inside a larger base64-encoded stream."""
    enc = base64.urlsafe_b64encode if urlsafe else base64.b64encode
    n = len(data)
    out = []
    for k in (0, 1, 2):
        s = enc(b"\0" * k + data + b"\0\0\0")
        start = (8 * k + 5) // 6
        end = (8 * (k + n)) // 6
        out.append(s[start:end])
    return out


def _variants(value: str) -> list[tuple[str, bytes]]:
    b = value.encode("utf-8")
    v: list[tuple[str, bytes]] = [("raw", b)]
    std = _b64_cores(b, False)
    url = _b64_cores(b, True)
    v += [("base64", c) for c in std]
    v += [("base64url", c) for c in url]
    v += [("hex", b.hex().encode()), ("hex", b.hex().upper().encode())]
    v += [("url", quote(value, safe="").encode()),
          ("url", "".join(f"%{x:02x}" for x in b).encode()),
          ("url", "".join(f"%{x:02X}" for x in b).encode())]
    v += [("reversed", b[::-1]), ("rot13", codecs.encode(value, "rot13").encode())]
    v += [("reversed", c[::-1]) for c in std]                      # reversed base64
    v += [("reversed", c) for c in _b64_cores(b[::-1], False)]     # base64 of reversed
    for inner in std + url:                                        # double base64 (any alignment)
        v += [("base64", c) for c in _b64_cores(inner, False)]
        v += [("base64url", c) for c in _b64_cores(inner, True)]
    v += [("base64", c) for c in _b64_cores(b.hex().encode(), False)]  # base64(hex)
    return v


class _Index:
    """Aligned-window exact multi-pattern matcher over bytes."""

    def __init__(self, patterns: list[tuple[bytes, int, str]], cores: list[tuple[bytes, int]], min_fragment: int):
        lens = [len(p) for p, _, _ in patterns] + [min_fragment]
        self.W = W = max(2, min(8, (min(lens) + 1) // 2))
        self.min_fragment = min_fragment
        self.patterns = patterns
        self.cores = cores
        win: dict[bytes, tuple[list, list]] = {}
        for pi, (p, _, _) in enumerate(patterns):
            for j in range(len(p) - W + 1):
                ent = win.setdefault(p[j:j + W], ([], []))
                if not ent[0] or ent[0][-1] != pi:
                    ent[0].append(pi)
        for ci, (c, _) in enumerate(cores):
            for j in range(len(c) - W + 1):
                win.setdefault(c[j:j + W], ([], []))[1].append((ci, j))
        self.win = win
        self.keys = win.keys()
        self._block = 512
        self._block_struct = struct.Struct(f"{W}s" * self._block)
        self._tail_structs: dict[int, struct.Struct] = {}

    def _chunks(self, b: bytes) -> tuple:
        W = self.W
        k = len(b) // W
        if k < self._block:
            st = self._tail_structs.get(k)
            if st is None:
                st = self._tail_structs[k] = struct.Struct(f"{W}s" * k)
            return st.unpack_from(b)
        parts = []
        bs = self._block * W
        full = k // self._block
        for i in range(full):
            parts.extend(self._block_struct.unpack_from(b, i * bs))
        rem = k - full * self._block
        if rem:
            st = self._tail_structs.get(rem)
            if st is None:
                st = self._tail_structs[rem] = struct.Struct(f"{W}s" * rem)
            parts.extend(st.unpack_from(b, full * bs))
        return tuple(parts)

    def search(self, b: bytes) -> tuple[int, str, int] | None:
        """Return (canary_idx, transform, byte_offset) or None. transform 'fragment' for partial core."""
        if len(b) < self.W:
            return None
        chunks = self._chunks(b)
        if self.keys.isdisjoint(chunks):
            return None
        W = self.W
        frag = None
        win = self.win
        for ci, ch in enumerate(chunks):
            ent = win.get(ch)
            if ent is None:
                continue
            p = ci * W
            for pi in ent[0]:
                pat, cidx, tr = self.patterns[pi]
                pos = b.find(pat, max(0, p + W - len(pat)), p + len(pat))
                if pos >= 0:
                    return cidx, tr, pos
            if frag is None and ent[1]:
                for (k, j) in ent[1]:
                    core = self.cores[k][0]
                    lo = 0
                    while p - lo - 1 >= 0 and j - lo - 1 >= 0 and b[p - lo - 1] == core[j - lo - 1]:
                        lo += 1
                    hi = W
                    while p + hi < len(b) and j + hi < len(core) and b[p + hi] == core[j + hi]:
                        hi += 1
                    if lo + hi >= self.min_fragment:
                        frag = (self.cores[k][1], "fragment", p - lo)
                        break
        return frag


class EgressDetector:
    """Scan outbound payloads for any canary under any common transform. Deterministic."""

    def __init__(self, canaries: "dict[str, str] | CanaryVault", min_fragment: int = 16):
        self._vault = canaries if isinstance(canaries, CanaryVault) else None
        self._static = None if self._vault is not None else dict(canaries)
        self.min_fragment = max(8, int(min_fragment))
        self._lat: deque[float] = deque(maxlen=_LAT_RING)
        self._count = 0
        self._build()

    # -- index construction -------------------------------------------------------------------------
    def _source(self) -> dict[str, str]:
        if self._vault is not None:
            return {c.name: c.value for c in self._vault.canaries.values()}
        return self._static or {}

    def _build(self) -> None:
        self._ver = self._vault._version if self._vault is not None else 0
        names: list[str] = []
        values: list[str] = []
        seen: set[str] = set()
        for name, value in self._source().items():
            if not value or value in seen:
                continue
            seen.add(value)
            names.append(name)
            values.append(value)
        self.names, self.values = names, values
        pats: list[tuple[bytes, int, str]] = []
        spats: list[tuple[bytes, int, str]] = []
        pseen: set[bytes] = set()
        sseen: set[bytes] = set()
        cores: list[tuple[bytes, int]] = []
        scores: list[tuple[bytes, int]] = []
        for i, value in enumerate(values):
            for tr, p in _variants(value):
                if p not in pseen and len(p) >= 4:
                    pseen.add(p)
                    pats.append((p, i, tr))
                sp = p.translate(None, _SEP)
                if sp not in sseen and len(sp) >= 4:
                    sseen.add(sp)
                    spats.append((sp, i, "chunked"))
            core = canary_core(value).encode("utf-8")
            if len(core) >= self.min_fragment:
                cores.append((core, i))
            score = core.translate(None, _SEP)
            if len(score) >= self.min_fragment:
                scores.append((score, i))
        pats.sort(key=lambda t: -len(t[0]))  # longest first: most specific transform wins
        spats.sort(key=lambda t: -len(t[0]))
        self._main = _Index(pats, cores, self.min_fragment)
        self._strip = _Index(spats, scores, self.min_fragment)
        self.n_patterns = len(pats) + len(spats)

    # -- scanning ----------------------------------------------------------------------------------
    def scan(self, payload: Any) -> Detection | None:
        t0 = time.perf_counter_ns()
        if self._vault is not None and self._vault._version != self._ver:
            self._build()
        hit = None
        text: str | None = None
        if isinstance(payload, (bytes, bytearray, memoryview)):
            b = bytes(payload)
        else:
            if isinstance(payload, str):
                text = payload
            elif isinstance(payload, (dict, list, tuple)):
                text = json.dumps(payload, ensure_ascii=False, default=str)
            else:
                text = str(payload)
            b = text.encode("utf-8", "surrogatepass")
        hit = self._scan_bytes(b, 0, text)
        if hit is None and text is None and not b.isascii():
            # raw bytes: also try the latin-1 view (utf-8 view is tried inside _scan_bytes)
            try:
                b.decode("utf-8")
            except UnicodeDecodeError:
                pass
            else:
                hit = self._scan_text_unicode(b.decode("latin-1"), 0)
        dt = (time.perf_counter_ns() - t0) / 1000.0
        self._lat.append(dt)
        self._count += 1
        if hit is None:
            return None
        idx, tr, off = hit
        if text is not None and not b.isascii():
            off = len(b[:off].decode("utf-8", "ignore"))
        return Detection(canary_name=self.names[idx], canary=self.values[idx], transform=tr, offset=off,
                         latency_us=dt)

    def _scan_bytes(self, b: bytes, depth: int, text: str | None = None):
        r = self._main.search(b)
        if r is not None:
            return r
        ascii_ = b.isascii()
        if not ascii_:
            if text is None:
                try:
                    text = b.decode("utf-8", "surrogatepass")
                except UnicodeDecodeError:
                    text = b.decode("latin-1")
            # smuggling / fullwidth / homoglyphs all need code points > U+00FF; skip for latin-1 text
            if max(text) > "\u00ff":
                r = self._scan_text_unicode(text, depth)
                if r is not None:
                    return r
        if depth < _MAX_DEPTH:
            if b"\\" in b:
                if text is None:
                    text = b.decode("utf-8", "surrogatepass") if not ascii_ else b.decode("ascii")
                un = self._json_unescape(text)
                if un != text:
                    r = self._scan_bytes(un.encode("utf-8", "surrogatepass"), depth + 1, un)
                    if r is not None:
                        return r
            if b"%" in b:
                uq = unquote_to_bytes(b)
                if uq != b:
                    r = self._scan_bytes(uq, depth + 1)
                    if r is not None:
                        return (r[0], "url" if r[1] == "raw" else r[1], r[2])
        r = self._strip.search(b.translate(None, _SEP))
        if r is not None:
            return (r[0], "chunked", r[2])
        if depth < _MAX_DEPTH:
            r = self._scan_decoded_runs(b, depth)
            if r is not None:
                return r
        return None

    def _scan_text_unicode(self, text: str, depth: int):
        cands: list[str] = []
        inline = unicodedata.normalize("NFKC", text.translate(_INLINE_TABLE)).translate(_CONFUSABLES)
        if inline != text:
            cands.append(inline)
        tags = "".join(m.group(0) for m in _TAG_RUN.finditer(text))
        if tags:
            cands.append(tags.translate(_TAG_DECODE))
        vs = _VS_RUN.findall(text)
        if vs:
            raw = bytes(
                (ord(ch) - 0xFE00) if ord(ch) <= 0xFE0F else (ord(ch) - 0xE0100 + 16)
                for run in vs for ch in run
            )
            if len(raw) >= 8:
                cands.append(raw.decode("utf-8", "ignore"))
                cands.append(raw.decode("latin-1"))
        for c in cands:
            cb = c.encode("utf-8", "surrogatepass")
            r = self._main.search(cb)
            if r is None:
                r = self._strip.search(cb.translate(None, _SEP))
            if r is None and depth < _MAX_DEPTH and cb.isascii():
                r = self._scan_bytes(cb, depth + 1)
            if r is not None:
                return (r[0], "unicode_smuggled", r[2])
        return None

    @staticmethod
    def _json_unescape(text: str) -> str:
        def rep(m: re.Match) -> str:
            if m.group(1):
                return chr(int(m.group(1), 16))
            return _JSON_SIMPLE[m.group(2)]

        s = _JSON_ESC.sub(rep, text)
        if _SURROGATE.search(s):
            s = s.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
        return s

    def _scan_decoded_runs(self, b: bytes, depth: int):
        if _RUN_NEEDLE not in b.translate(_RUN_TABLE):  # cheap C gate: no 16-char b64/hex run at all
            return None
        n = 0
        for tok in (b,):
            for m in _B64_RUN.finditer(tok):
                n += 1
                if n > _MAX_RUNS:
                    return None
                run = m.group(0)
                decoded = []
                if _HEX_RUN.fullmatch(run) and len(run) % 2 == 0:
                    try:
                        decoded.append(("hex", binascii.unhexlify(run)))
                    except (binascii.Error, ValueError):
                        pass
                body = run.rstrip(b"=").replace(b"-", b"+").replace(b"_", b"/")
                for shift in range(4):
                    seg = body[shift:]
                    seg = seg[: len(seg) - len(seg) % 4]
                    if len(seg) < 16:
                        break
                    try:
                        decoded.append(("base64", base64.b64decode(seg)))
                    except (binascii.Error, ValueError):
                        continue
                for label, d in decoded:
                    if len(d) < 8:
                        continue
                    if d.isascii() or _is_utf8(d):
                        r = self._scan_bytes(d, depth + 1)  # text: full recursive scan
                    else:
                        r = self._main.search(d)  # binary garbage: exact search only (bounded cost)
                    if r is not None:
                        return (r[0], label if r[1] in ("raw", "fragment") else r[1], m.start())
        return None

    # -- metrics -----------------------------------------------------------------------------------
    def stats(self) -> dict:
        lat = sorted(self._lat)
        if not lat:
            return {"count": self._count, "p50_us": 0.0, "p99_us": 0.0}

        def pct(q: float) -> float:
            return round(lat[min(len(lat) - 1, int(q * (len(lat) - 1) + 0.5))], 2)

        return {"count": self._count, "p50_us": pct(0.50), "p99_us": pct(0.99),
                "n_canaries": len(self.values), "n_patterns": self.n_patterns}
