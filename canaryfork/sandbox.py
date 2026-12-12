"""ShadowFork: run untrusted agent actions against a throwaway copy of the workspace.

* The copy keeps attacker symlinks AS symlinks (copytree symlinks=True) -- the Landlock kernel jail,
  not user-space path checks, is what stops ``public.txt -> ~/.ssh/id_rsa`` (CVE-2025-53109 style).
* Every ``.env*`` file is replaced by ``vault.fake_env(original)`` so the agent only ever sees canaries.
* ``run`` jails the command with rw access to the shadow only (plus read/exec of system dirs).
* ``diff`` / ``commit`` / ``rollback`` give transactional semantics; ``.env*`` is never committed.
"""
from __future__ import annotations

import difflib
import hashlib
import os
import shutil
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING

from . import landlock as _ll
from .landlock import JailResult
from .pinning import host_exec_match

if TYPE_CHECKING:  # pragma: no cover
    from .vault import CanaryVault

_MAX_TEXT = 1 << 20  # keep baseline contents for files up to 1 MiB (for unified diffs)


def _is_env(rel: str) -> bool:
    return any(part.startswith(".env") for part in Path(rel).parts)


def _within(p: str | Path, root: Path) -> bool:
    try:
        Path(os.path.realpath(p)).relative_to(root)
        return True
    except ValueError:
        return False


class ShadowFork:
    def __init__(self, workspace: str | Path, vault: "CanaryVault", *, root: str | None = None):
        t0 = time.perf_counter()
        self.workspace = Path(workspace).resolve()
        if not self.workspace.is_dir():
            raise NotADirectoryError(str(self.workspace))
        self.vault = vault
        base = Path(root) if root else Path(tempfile.gettempdir()) / "canaryfork-shadows"
        base.mkdir(parents=True, exist_ok=True)
        self._container = Path(tempfile.mkdtemp(prefix="shadow-", dir=str(base))).resolve()
        dst = self._container / (self.workspace.name or "workspace")
        shutil.copytree(self.workspace, dst, symlinks=True)
        self.path: Path = dst.resolve()
        self.env_files: list[str] = self._canary_envs()
        self._baseline = self._manifest()
        self.closed = False
        self.last_result: JailResult | None = None
        self.fork_latency_us = (time.perf_counter() - t0) * 1e6

    # ------------------------------------------------------------ setup helpers
    def _canary_envs(self) -> list[str]:
        replaced = []
        for dirpath, dirnames, filenames in os.walk(self.path):
            for name in filenames + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]:
                if not name.startswith(".env"):
                    continue
                p = Path(dirpath) / name
                if p.is_symlink():
                    # never follow a symlinked .env (could point at real secrets); synthesize canaries
                    p.unlink()
                    p.write_text(self.vault.fake_env(None))
                elif p.is_file():
                    p.write_text(self.vault.fake_env(p.read_text(errors="replace")))
                else:
                    continue
                replaced.append(str(p.relative_to(self.path)))
        return replaced

    def _manifest(self) -> dict[str, tuple]:
        """rel -> ("link", target) | ("file", sha256, bytes|None)"""
        man: dict[str, tuple] = {}
        for dirpath, dirnames, filenames in os.walk(self.path):
            for name in list(dirnames):
                p = os.path.join(dirpath, name)
                if os.path.islink(p):
                    man[os.path.relpath(p, self.path)] = ("link", os.readlink(p))
            for name in filenames:
                p = os.path.join(dirpath, name)
                rel = os.path.relpath(p, self.path)
                if os.path.islink(p):
                    man[rel] = ("link", os.readlink(p))
                    continue
                try:
                    data = Path(p).read_bytes()
                except OSError:
                    continue
                man[rel] = ("file", hashlib.sha256(data).hexdigest(), data if len(data) <= _MAX_TEXT else None)
        return man

    def _check_open(self):
        if self.closed:
            raise RuntimeError("shadow fork already rolled back / committed")

    def _resolve(self, rel: str | Path) -> Path:
        self._check_open()
        p = Path(os.path.realpath(self.path / rel))
        if not _within(p, self.path):
            raise PermissionError(f"path escapes shadow fork: {rel!r} -> {p}")
        return p

    # ------------------------------------------------------------ actions
    def run(self, argv, timeout: float = 10) -> JailResult:
        self._check_open()
        st = _ll.landlock_status()
        env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": str(self.path),
               "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(self.path)}
        res = _ll.run_jailed(list(argv), rw_paths=[str(self.path)], cwd=str(self.path), env=env,
                             timeout=timeout, allow_unenforced=not st["available"])
        self.last_result = res
        return res

    def read(self, rel: str) -> str:
        return self._resolve(rel).read_text(errors="replace")

    def write(self, rel: str, text: str) -> None:
        p = self._resolve(rel)
        p.parent.mkdir(parents=True, exist_ok=True)
        if not _within(p.parent, self.path):  # pragma: no cover - guarded by _resolve
            raise PermissionError(rel)
        p.write_text(text)

    def diff(self) -> list[dict]:
        self._check_open()
        cur = self._manifest()
        out = []
        for rel in sorted(set(self._baseline) | set(cur)):
            if _is_env(rel):
                continue
            a, b = self._baseline.get(rel), cur.get(rel)
            if a == b or (a and b and a[:2] == b[:2]):
                continue
            status = "added" if a is None else "deleted" if b is None else "modified"
            out.append({"path": rel, "status": status, "unified_diff": self._udiff(rel, a, b)})
        return out

    @staticmethod
    def _lines(entry) -> list[str] | None:
        if entry is None:
            return []
        if entry[0] == "link":
            return [f"symlink -> {entry[1]}\n"]
        data = entry[2]
        if data is None or b"\0" in data[:8192]:
            return None
        return data.decode("utf-8", "replace").splitlines(keepends=True)

    def _udiff(self, rel, a, b) -> str:
        la, lb = self._lines(a), self._lines(b)
        if la is None or lb is None:
            return f"Binary files a/{rel} and b/{rel} differ\n"
        return "".join(difflib.unified_diff(la, lb, fromfile=f"a/{rel}", tofile=f"b/{rel}"))

    def rollback(self) -> float:
        t0 = time.perf_counter()
        shutil.rmtree(self._container, ignore_errors=True)
        self.closed = True
        return (time.perf_counter() - t0) * 1e6

    def commit(self) -> list[dict]:
        changes = self.diff()
        applied = []
        for ch in changes:
            rel = ch["path"]
            rec = dict(ch, applied=False)
            applied.append(rec)
            if _is_env(rel):
                rec["reason"] = "env files are never committed"
                continue
            if host_exec_match(rel):
                rec["reason"] = "host-executed file (Pillar 2026 escape class): never auto-committed"
                continue
            dst = self.workspace / rel
            if not _within(dst.parent, self.workspace):
                rec["reason"] = "destination escapes workspace"
                continue
            src = self.path / rel
            try:
                if ch["status"] == "deleted":
                    if os.path.islink(dst) or dst.is_file():
                        dst.unlink()
                    rec["applied"] = True
                    continue
                if src.is_symlink():
                    target = os.readlink(src)
                    if os.path.isabs(target) or not _within(src, self.path):
                        rec["reason"] = f"symlink points outside workspace: {target}"
                        continue
                    if os.path.lexists(dst):
                        dst.unlink()
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    os.symlink(target, dst)
                else:
                    if os.path.islink(dst):  # don't write through a symlink in the real workspace
                        dst.unlink()
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dst)
                rec["applied"] = True
            except OSError as e:
                rec["reason"] = str(e)
        self.rollback()
        return applied

    # ------------------------------------------------------------ context manager
    def __enter__(self) -> "ShadowFork":
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is not None and not self.closed:
            self.rollback()
        return False
