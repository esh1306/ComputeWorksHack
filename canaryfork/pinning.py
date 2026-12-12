"""SHA-256 pinning of MCP tool schemas and agent config files (rug-pull / description poisoning,
CurXecute CVE-2025-54135, MCPoison CVE-2025-54136). Deterministic: any byte of drift is a block."""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path

# Files the host (IDE, git, CI, package managers, shells) executes or sources OUTSIDE any sandbox
# (Pillar "Week of Sandbox Escapes", Jul 2026; Cursor CVE-2026-50548/50549). Writes/creates to these
# paths in a shadow fork are pinning violations; they are never auto-committed.
HOST_EXEC_PATTERNS: tuple[str, ...] = (
    ".vscode/**", ".idea/**", ".git/hooks/**", ".git/config", ".github/workflows/**",
    ".envrc", ".cursorrules", ".cursor/**", "CLAUDE.md", "AGENTS.md", ".claude/**",
    "package.json", "Makefile", "pyproject.toml", "setup.py", ".pre-commit-config.yaml",
    "Dockerfile", ".npmrc", ".pypirc",
)


def host_exec_match(rel: str) -> bool:
    rel = str(rel).replace("\\", "/").lstrip("/")
    while rel.startswith("./"):
        rel = rel[2:]
    return any(fnmatch.fnmatch(rel, pat) for pat in HOST_EXEC_PATTERNS)


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_hash(obj) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


@dataclass
class Drift:
    name: str
    expected: str | None
    actual: str | None
    kind: str  # changed | added | removed

    def to_dict(self) -> dict:
        return asdict(self)


def tool_hash(tool: dict) -> str:
    schema = tool.get("inputSchema", tool.get("input_schema", tool.get("parameters")))
    return canonical_hash({"name": tool.get("name"), "description": tool.get("description"),
                           "inputSchema": schema})


def file_hash(path: str | Path) -> str:
    data = Path(path).read_bytes()
    try:  # JSON configs: key order / whitespace don't count as drift; content does
        return canonical_hash(json.loads(data))
    except (ValueError, UnicodeDecodeError):
        return hashlib.sha256(data).hexdigest()


class PinStore:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self.tools: dict[str, str] = {}
        self.files: dict[str, str] = {}
        if self.path and self.path.exists():
            d = json.loads(self.path.read_text())
            self.tools = dict(d.get("tools", {}))
            self.files = dict(d.get("files", {}))

    def _save(self):
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(self.path.suffix + ".tmp")
            tmp.write_text(json.dumps({"tools": self.tools, "files": self.files}, indent=2, sort_keys=True))
            os.replace(tmp, self.path)

    def pin_tools(self, tools: list[dict]) -> None:
        self.tools = {t["name"]: tool_hash(t) for t in tools}
        self._save()

    def verify_tools(self, tools: list[dict]) -> list[Drift]:
        cur = {t["name"]: tool_hash(t) for t in tools}
        out = []
        for name in sorted(set(self.tools) | set(cur)):
            exp, act = self.tools.get(name), cur.get(name)
            if exp == act:
                continue
            out.append(Drift(name, exp, act, "added" if exp is None else "removed" if act is None else "changed"))
        return out

    @staticmethod
    def _key(path) -> str:
        return os.path.realpath(path)

    def pin_file(self, path: str | Path) -> None:
        self.files[self._key(path)] = file_hash(path)
        self._save()

    def verify_file(self, path: str | Path) -> Drift | None:
        key = self._key(path)
        exp = self.files.get(key)
        act = file_hash(path) if os.path.exists(path) else None
        if exp == act:
            return None
        kind = "added" if exp is None else "removed" if act is None else "changed"
        return Drift(str(path), exp, act, kind)
