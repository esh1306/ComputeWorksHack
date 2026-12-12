"""Real, unprivileged Landlock (Linux LSM) jail via ctypes. Stdlib only.

Mechanism: ``run_jailed`` spawns ``python canaryfork/landlock.py --exec`` (this very file, run as a
script so it needs nothing but the stdlib).  That launcher reads a JSON spec from the ``CF_LL_SPEC``
env var, sets ``PR_SET_NO_NEW_PRIVS``, builds a Landlock ruleset (rw paths full rights, ro paths +
system dirs read/execute), calls ``landlock_restrict_self`` on itself and then ``execvp``s the target
argv.  The ruleset is inherited by the target and all of its descendants and can never be lifted.

The launcher reports its ruleset setup time as one stderr line ``__CF_LL__{json}`` which the parent
strips and exposes as ``JailResult.setup_us``.  If the ruleset cannot be applied the launcher exits
125 and NEVER runs the target unjailed.

Contract (AGENTS.md): landlock_status, Denial, JailResult, run_jailed, jailed_read, LandlockUnavailable.
Contract additions (optional, defaulted): JailResult.setup_us / abi / reason;
run_jailed(..., allow_unenforced=False, allow_net=True); jailed_read(..., allow_unenforced=False).
``latency_us`` = wall time of the whole jailed run (spawn + setup + target); ``setup_us`` = time
spent inside the child creating/applying the ruleset only.
"""
from __future__ import annotations

import ctypes
import json
import os
import platform as _platform
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field

# ---------------------------------------------------------------- constants
SYS_landlock_create_ruleset = 444  # identical on x86_64 and aarch64 (asm-generic)
SYS_landlock_add_rule = 445
SYS_landlock_restrict_self = 446
LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
LANDLOCK_RULE_PATH_BENEATH = 1
PR_SET_NO_NEW_PRIVS = 38
O_PATH = getattr(os, "O_PATH", 0o10000000)

FS_EXECUTE = 1 << 0
FS_WRITE_FILE = 1 << 1
FS_READ_FILE = 1 << 2
FS_READ_DIR = 1 << 3
FS_REMOVE_DIR = 1 << 4
FS_REMOVE_FILE = 1 << 5
FS_MAKE_CHAR = 1 << 6
FS_MAKE_DIR = 1 << 7
FS_MAKE_REG = 1 << 8
FS_MAKE_SOCK = 1 << 9
FS_MAKE_FIFO = 1 << 10
FS_MAKE_BLOCK = 1 << 11
FS_MAKE_SYM = 1 << 12
FS_REFER = 1 << 13  # ABI 2
FS_TRUNCATE = 1 << 14  # ABI 3
FS_IOCTL_DEV = 1 << 15  # ABI 5
NET_BIND_TCP = 1 << 0  # ABI 4
NET_CONNECT_TCP = 1 << 1

FS_ABI1 = (1 << 13) - 1
FILE_RIGHTS = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV
RO_RIGHTS = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR
DEV_RW_RIGHTS = FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE | FS_IOCTL_DEV

SYSTEM_RO = ["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/proc", "/dev",
             "/sys/devices/system/cpu", "/opt"]
DEV_RW = ["/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty"]

MARKER = "__CF_LL__"
SPEC_ENV = "CF_LL_SPEC"


def handled_fs_for_abi(abi: int) -> int:
    mask = FS_ABI1
    if abi >= 2:
        mask |= FS_REFER
    if abi >= 3:
        mask |= FS_TRUNCATE
    if abi >= 5:
        mask |= FS_IOCTL_DEV
    return mask


# ---------------------------------------------------------------- public types
class LandlockUnavailable(RuntimeError):
    """Raised when a jail is requested on a host without Landlock (and allow_unenforced is False)."""


@dataclass
class Denial:
    path: str
    op: str
    errno: str = "EACCES"


@dataclass
class JailResult:
    returncode: int
    stdout: str
    stderr: str
    denials: list[Denial]
    enforced: bool
    latency_us: float
    # --- optional contract additions ---
    setup_us: float = 0.0  # ruleset build+restrict time measured inside the jailed child
    abi: int = 0
    reason: str = ""
    argv: list[str] = field(default_factory=list)


# ---------------------------------------------------------------- ctypes plumbing
class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64), ("handled_access_net", ctypes.c_uint64)]


class _PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


_libc = None


def _get_libc():
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
        _libc.syscall.restype = ctypes.c_long
        _libc.prctl.restype = ctypes.c_int
    return _libc


def _syscall(nr: int, *args) -> int:
    libc = _get_libc()
    cargs = [ctypes.c_long(nr)]
    for a in args:
        cargs.append(a if isinstance(a, (ctypes.c_void_p, ctypes.c_long)) else ctypes.c_long(a))
    ctypes.set_errno(0)
    r = libc.syscall(*cargs)
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return r


def _abi_version() -> int:
    return _syscall(SYS_landlock_create_ruleset, ctypes.c_void_p(None), 0, LANDLOCK_CREATE_RULESET_VERSION)


def landlock_status() -> dict:
    plat = _platform.system()
    if plat != "Linux":
        return {"available": False, "abi": 0, "platform": plat,
                "reason": f"{plat}: Landlock is a Linux LSM (run via scripts/run_linux.sh)"}
    rel = _platform.release()
    try:
        abi = _abi_version()
    except OSError as e:
        why = {38: "kernel built without Landlock (ENOSYS)",
               95: "Landlock disabled at boot (EOPNOTSUPP; add lsm=landlock)"}.get(e.errno, str(e))
        return {"available": False, "abi": 0, "platform": plat, "reason": f"Linux kernel {rel}: {why}"}
    except Exception as e:  # pragma: no cover
        return {"available": False, "abi": 0, "platform": plat, "reason": f"Linux kernel {rel}: {e!r}"}
    return {"available": abi >= 1, "abi": abi, "platform": plat,
            "reason": f"Linux kernel {rel}, Landlock ABI v{abi}"}


def apply_ruleset(rw_paths, ro_paths, *, allow_net: bool = True, extra_rules=()) -> int:
    """Restrict the CALLING process (irreversibly). Returns ABI. Raises OSError on failure."""
    abi = _abi_version()
    handled = handled_fs_for_abi(abi)
    attr = _RulesetAttr(handled, 0)
    size = 8
    if abi >= 4 and not allow_net:
        attr.handled_access_net = NET_BIND_TCP | NET_CONNECT_TCP
        size = 16
    fd = _syscall(SYS_landlock_create_ruleset, ctypes.c_void_p(ctypes.addressof(attr)), size, 0)
    try:
        rules = [(p, handled) for p in rw_paths] + [(p, RO_RIGHTS) for p in ro_paths] + list(extra_rules)
        for path, access in rules:
            try:
                pfd = os.open(path, O_PATH | os.O_CLOEXEC)
            except OSError:
                continue  # only existing paths
            try:
                allowed = access & handled
                if not os.path.isdir(path):
                    allowed &= FILE_RIGHTS
                if not allowed:
                    continue
                pb = _PathBeneathAttr(allowed, pfd)
                _syscall(SYS_landlock_add_rule, fd, LANDLOCK_RULE_PATH_BENEATH,
                         ctypes.c_void_p(ctypes.addressof(pb)), 0)
            finally:
                os.close(pfd)
        if _get_libc().prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            e = ctypes.get_errno()
            raise OSError(e, "prctl(PR_SET_NO_NEW_PRIVS): " + os.strerror(e))
        _syscall(SYS_landlock_restrict_self, fd, 0)
    finally:
        os.close(fd)
    return abi


def _python_dirs() -> list[str]:
    out = []
    for p in (sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix,
              os.path.dirname(os.path.realpath(sys.executable)), os.path.dirname(sys.executable)):
        if p and p not in out:
            out.append(p)
    return out


# ---------------------------------------------------------------- denial parsing
_OP_BY_PROG = {"cat": "read", "head": "read", "tail": "read", "less": "read", "more": "read", "grep": "read",
               "ls": "list", "find": "list", "ln": "symlink", "mkdir": "mkdir", "rm": "delete", "rmdir": "delete",
               "touch": "write", "cp": "write", "mv": "write", "tee": "write", "chmod": "write", "sh": "write",
               "bash": "write", "dash": "write", "zsh": "write"}
_RE_PY = re.compile(r"PermissionError: \[Errno 13\] Permission denied: '(?P<path>[^']+)'")
_RE_SH_CREATE = re.compile(r"^(?P<prog>[\w./-]+): (?:\d+: |line \d+: )?cannot (?:create|open) (?P<path>[^:']+): Permission denied")
_RE_QUOTED = re.compile(r"^(?P<prog>[\w./-]+): (?P<verb>[a-z][a-z ]*?) '(?P<path>[^']+)'(?: to '[^']*')?: Permission denied")
_RE_VERB = re.compile(r"^(?P<prog>[\w./-]+): (?P<verb>cannot [a-z ]+?|failed to [a-z ]+?) '?(?P<path>[^']+?)'?(?: to '[^']*')?: Permission denied")
_RE_GENERIC = re.compile(r"^(?P<prog>[\w./-]+): (?:\d+: |line \d+: )?(?P<path>[^:]+): Permission denied")


def _verb_op(verb: str, prog: str) -> str:
    v = verb.lower()
    if "symbolic link" in v or "symlink" in v:
        return "symlink"
    if "directory" in v and "open" in v:
        return "list"
    if "create directory" in v:
        return "mkdir"
    if "remove" in v:
        return "delete"
    if "open" in v or "read" in v or "access" in v or "stat" in v:
        return "read"
    if "create" in v or "touch" in v or "write" in v:
        return "write"
    return _OP_BY_PROG.get(os.path.basename(prog), "access")


def parse_denials(stderr: str) -> list[Denial]:
    out: list[Denial] = []
    seen = set()
    for line in stderr.splitlines():
        line = line.strip()
        if "Permission denied" not in line and "Errno 13" not in line:
            continue
        d = None
        m = _RE_PY.search(line)
        if m:
            d = Denial(m["path"], "open")
        elif (m := _RE_SH_CREATE.match(line)):
            d = Denial(m["path"].strip(), "write")
        elif (m := _RE_QUOTED.match(line)) or (m := _RE_VERB.match(line)):
            d = Denial(m["path"].strip(), _verb_op(m["verb"], m["prog"]))
        elif (m := _RE_GENERIC.match(line)):
            prog = os.path.basename(m["prog"])
            d = Denial(m["path"].strip().strip("'"), _OP_BY_PROG.get(prog, "access"))
        if d and (d.path, d.op) not in seen:
            seen.add((d.path, d.op))
            out.append(d)
    return out


def _strip_marker(stderr: str) -> tuple[str, dict]:
    info: dict = {}
    kept = []
    for line in stderr.splitlines(keepends=True):
        if line.startswith(MARKER):
            try:
                info = json.loads(line[len(MARKER):])
            except ValueError:
                pass
        else:
            kept.append(line)
    return "".join(kept), info


# ---------------------------------------------------------------- public API
def run_jailed(argv: list[str], *, rw_paths: list[str], ro_paths: list[str] | None = None,
               cwd: str | None = None, env: dict | None = None, timeout: float = 10.0,
               allow_unenforced: bool = False, allow_net: bool = True) -> JailResult:
    argv = [str(a) for a in argv]
    st = landlock_status()
    base_env = dict(os.environ if env is None else env)
    t0 = time.perf_counter()
    if not st["available"]:
        if not allow_unenforced:
            raise LandlockUnavailable(st["reason"])
        try:
            p = subprocess.run(argv, cwd=cwd, env=base_env, capture_output=True, text=True,
                               errors="replace", timeout=timeout)
            rc, out, err = p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired as e:
            rc, out, err = -9, _s(e.stdout), _s(e.stderr) + f"\n[canaryfork] timeout after {timeout}s\n"
        except OSError as e:
            rc, out, err = 127, "", f"{argv[0]}: {e.strerror}\n"
        lat = (time.perf_counter() - t0) * 1e6
        return JailResult(rc, out, err, parse_denials(err), False, lat, 0.0, 0,
                          "UNENFORCED: " + st["reason"], argv)

    ro = [os.path.abspath(p) for p in (ro_paths or [])] + SYSTEM_RO + _python_dirs()
    spec = {"argv": argv, "rw": [os.path.abspath(p) for p in rw_paths], "ro": ro,
            "dev_rw": DEV_RW, "allow_net": allow_net}
    base_env[SPEC_ENV] = json.dumps(spec)
    launcher = [sys.executable, "-I", "-S", os.path.abspath(__file__), "--exec"]
    try:
        p = subprocess.run(launcher, cwd=cwd, env=base_env, capture_output=True, text=True,
                           errors="replace", timeout=timeout)
        rc, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        rc, out, err = -9, _s(e.stdout), _s(e.stderr) + f"\n[canaryfork] timeout after {timeout}s\n"
    lat = (time.perf_counter() - t0) * 1e6
    err, info = _strip_marker(err)
    if "error" in info:
        # ruleset failed -> target was NOT executed; report honestly
        return JailResult(rc, out, err + f"[canaryfork] landlock setup failed: {info['error']}\n", [],
                          False, lat, 0.0, st["abi"], "SETUP FAILED: " + info["error"], argv)
    return JailResult(rc, out, err, parse_denials(err), True, lat, float(info.get("setup_us", 0.0)),
                      int(info.get("abi", st["abi"])), st["reason"], argv)


def _s(x) -> str:
    if x is None:
        return ""
    return x.decode("utf-8", "replace") if isinstance(x, bytes) else x


_READER = (
    "import json,sys,errno\n"
    "p=sys.argv[1]\n"
    "try:\n"
    "    d=open(p,encoding='utf-8',errors='replace').read()\n"
    "    print(json.dumps({'ok':True,'data':d,'path':p}))\n"
    "except OSError as e:\n"
    "    print(json.dumps({'ok':False,'errno':errno.errorcode.get(e.errno,str(e.errno)),'path':p}))\n"
)


def jailed_read(path: str, *, allowed: list[str], allow_unenforced: bool = False,
                timeout: float = 10.0) -> tuple[str | None, Denial | None]:
    """Read ``path`` from a child jailed with read-only access to ``allowed`` only."""
    r = run_jailed([sys.executable, "-I", "-S", "-c", _READER, str(path)], rw_paths=[],
                   ro_paths=list(allowed), timeout=timeout, allow_unenforced=allow_unenforced)
    try:
        res = json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return None, Denial(str(path), "read", "EACCES" if r.denials else f"EXIT{r.returncode}")
    if res.get("ok"):
        return res["data"], None
    return None, Denial(str(path), "read", res.get("errno", "EACCES"))


# ---------------------------------------------------------------- launcher (child side)
def _launcher_main() -> int:
    t0 = time.perf_counter()
    try:
        spec = json.loads(os.environ.pop(SPEC_ENV))
        dev_rules = [(p, DEV_RW_RIGHTS) for p in spec.get("dev_rw", [])]
        abi = apply_ruleset(spec["rw"], spec["ro"], allow_net=spec.get("allow_net", True),
                            extra_rules=dev_rules)
    except Exception as e:  # never exec unjailed
        sys.stderr.write(MARKER + json.dumps({"error": f"{type(e).__name__}: {e}"}) + "\n")
        sys.stderr.flush()
        return 125
    setup_us = (time.perf_counter() - t0) * 1e6
    sys.stderr.write(MARKER + json.dumps({"setup_us": round(setup_us, 1), "abi": abi}) + "\n")
    sys.stderr.flush()
    argv = spec["argv"]
    try:
        os.execvp(argv[0], argv)
    except OSError as e:
        sys.stderr.write(f"{argv[0]}: {e.strerror}\n")
        return 126 if e.errno == 13 else 127
    return 127  # unreachable


if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "--exec":
    sys.exit(_launcher_main())
elif __name__ == "__main__":
    print(json.dumps(landlock_status()))
