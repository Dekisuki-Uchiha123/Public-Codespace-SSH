#!/usr/bin/env python3
"""Public Codespace SSH — a password-protected web console into your Codespace.

What it does
------------
* First run asks you to create a password and stores only a salted scrypt hash
  in ~/.config/public-codespace-ssh/auth.json (chmod 600).
* Serves a blank, terminal-style console on 0.0.0.0:PORT (default 2222).
  - Graphical browsers: xterm.js terminal over a WebSocket connected to a real
    PTY shell (bash -l) running inside the Codespace.
  - Text-based browsers (lynx, w3m, links, elinks, curl): the same login form
    works without JavaScript and gives a plain HTML console (server-rendered
    <pre> transcript + one-line command form backed by a persistent bash).
* Inside GitHub Codespaces it prints the public URL
  https://<CODESPACE_NAME>-<PORT>.app.github.dev/ and makes the port public via
  `gh codespace ports visibility <PORT>:public`.

Zero third-party Python dependencies (standard library only).
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import errno
import fcntl
import getpass
import hashlib
import hmac
import html
import json
import os
import pty
import re
import secrets
import shutil
import signal
import struct
import subprocess
import sys
import termios
import time
import traceback
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

APP_NAME = "public-codespace-ssh"
VERSION = "1.0.0"
ROOT_DIR = Path(__file__).resolve().parent
PUBLIC_DIR = ROOT_DIR / "public"
AUTH_FILENAME = "auth.json"
COOKIE_NAME = "pcs_session"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

# scrypt parameters for new password hashes (RFC 7914). ~120 ms on a Codespace CPU.
SCRYPT_N = 1 << 15  # 32768
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SCRYPT_SALT_LEN = 16
SCRYPT_MAXMEM = 64 * 1024 * 1024
MIN_PASSWORD_LEN = 8

MAX_HEADER_BYTES = 32 * 1024
MAX_BODY_BYTES = 64 * 1024
MAX_WS_PAYLOAD = 64 * 1024


# --------------------------------------------------------------------------
# Small utilities
# --------------------------------------------------------------------------

def _env_int(name: str, default: int, lo: Optional[int] = None, hi: Optional[int] = None) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    if lo is not None:
        value = max(lo, value)
    if hi is not None:
        value = min(hi, value)
    return value


def _env_float(name: str, default: float, lo: Optional[float] = None) -> float:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    if lo is not None:
        value = max(lo, value)
    return value


def state_dir() -> Path:
    override = os.environ.get("PCS_STATE_DIR")
    if override:
        return Path(override).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".config"
    return base / APP_NAME


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _current_user() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return os.environ.get("USER") or "user"


# --------------------------------------------------------------------------
# Password hashing (scrypt) and storage
# --------------------------------------------------------------------------

def hash_password(password: str) -> dict:
    salt = secrets.token_bytes(SCRYPT_SALT_LEN)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        maxmem=SCRYPT_MAXMEM,
        dklen=SCRYPT_DKLEN,
    )
    return {
        "version": 1,
        "kdf": "scrypt",
        "n": SCRYPT_N,
        "r": SCRYPT_R,
        "p": SCRYPT_P,
        "salt": base64.b64encode(salt).decode("ascii"),
        "hash": base64.b64encode(dk).decode("ascii"),
        "created": _now_iso(),
    }


def verify_password_hash(password: str, record: dict) -> bool:
    try:
        if not isinstance(record, dict) or record.get("kdf") != "scrypt":
            return False
        salt = base64.b64decode(record["salt"])
        expected = base64.b64decode(record["hash"])
        n = int(record.get("n", SCRYPT_N))
        r = int(record.get("r", SCRYPT_R))
        p = int(record.get("p", SCRYPT_P))
        if not (1 <= n <= (1 << 20) and 1 <= r <= 32 and 1 <= p <= 16):
            return False
        if not (8 <= len(salt) <= 64) or not (16 <= len(expected) <= 64):
            return False
        maxmem = max(SCRYPT_MAXMEM, 256 * n * r)
        dk = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            maxmem=maxmem,
            dklen=len(expected),
        )
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


def load_auth_file(path: Path) -> Optional[dict]:
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError:
        return None
    try:
        record = json.loads(raw)
    except (ValueError, TypeError):
        return None
    if not isinstance(record, dict):
        return None
    if record.get("kdf") != "scrypt":
        return None
    if not record.get("salt") or not record.get("hash"):
        return None
    return record


def save_password(password: str) -> Path:
    directory = state_dir()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    with contextlib.suppress(OSError):
        os.chmod(directory, 0o700)
    path = directory / AUTH_FILENAME
    record = hash_password(password)
    data = json.dumps(record, indent=2, sort_keys=True) + "\n"
    tmp = directory / (AUTH_FILENAME + ".tmp-" + secrets.token_hex(4))
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp), str(path))
    finally:
        with contextlib.suppress(OSError):
            if tmp.exists():
                tmp.unlink()
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)
    return path


def prompt_new_password() -> str:
    while True:
        try:
            first = getpass.getpass("Create a password for the public console: ")
        except (EOFError, KeyboardInterrupt):
            raise SystemExit("\nAborted.")
        if len(first) < MIN_PASSWORD_LEN:
            print(f"Password must be at least {MIN_PASSWORD_LEN} characters. Try again.", file=sys.stderr)
            continue
        if len(first) > 1024:
            print("Password is too long (max 1024 characters). Try again.", file=sys.stderr)
            continue
        try:
            second = getpass.getpass("Confirm password: ")
        except (EOFError, KeyboardInterrupt):
            raise SystemExit("\nAborted.")
        if first != second:
            print("Passwords did not match. Try again.", file=sys.stderr)
            continue
        return first


def ensure_password(if_configured: bool = False) -> Optional[dict]:
    """Make sure a password exists. Returns the auth record, or None if
    if_configured is True and nothing is configured."""
    path = state_dir() / AUTH_FILENAME
    record = load_auth_file(path)
    if record is not None:
        return record
    if path.exists() and record is None:
        print(f"Warning: {path} exists but could not be read; it will be replaced.", file=sys.stderr)
    env_password = os.environ.get("PCS_PASSWORD")
    if env_password:
        if len(env_password) < MIN_PASSWORD_LEN:
            print(f"PCS_PASSWORD must be at least {MIN_PASSWORD_LEN} characters.", file=sys.stderr)
            raise SystemExit(1)
        save_password(env_password)
        print(f"Password saved (salted scrypt hash) to {path}")
        return load_auth_file(path)
    if if_configured:
        return None
    if not sys.stdin.isatty():
        print(
            "No password has been configured yet.\n"
            "Run ./start.sh from an interactive terminal to create one, or set PCS_PASSWORD.",
            file=sys.stderr,
        )
        raise SystemExit(1)
    print(f"First-time setup: no password is stored yet ({path}).")
    password = prompt_new_password()
    save_password(password)
    print(f"Password saved (salted scrypt hash, chmod 600) to {path}\n")
    return load_auth_file(path)


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

@dataclass
class Config:
    host: str
    port: int
    workdir: str
    shell: str
    session_ttl: float = 12 * 3600
    text_timeout: float = 30.0
    max_output: int = 128 * 1024
    max_sessions: int = 32
    cookie_secure: str = "auto"  # auto | always | never
    max_fails_per_ip: int = 5
    fail_window: float = 300.0
    lockout: float = 60.0
    max_lockout: float = 3600.0
    max_fails_global: int = 30
    global_lockout: float = 60.0
    allowed_origins: Tuple[str, ...] = ()  # extra Origin hosts allowed (reverse proxies)


def build_config(args: argparse.Namespace) -> Config:
    port = args.port
    if port is None:
        port = _env_int("PCS_PORT", 0, 1, 65535) or _env_int("PORT", 0, 1, 65535) or 2222
    host = args.host or os.environ.get("PCS_HOST") or "0.0.0.0"
    workdir = os.path.abspath(args.workdir or os.environ.get("PCS_WORKDIR") or os.getcwd())
    shell = os.environ.get("SHELL") or ""
    if not shell or not os.path.isfile(shell) or not os.access(shell, os.X_OK):
        shell = "/bin/bash" if os.path.exists("/bin/bash") else (shutil.which("bash") or "/bin/sh")
    return Config(
        host=host,
        port=port,
        workdir=workdir,
        shell=shell,
        session_ttl=_env_float("PCS_SESSION_TTL", 12 * 3600, 60.0),
        text_timeout=_env_float("PCS_TEXT_TIMEOUT", 30.0, 1.0),
        max_output=_env_int("PCS_MAX_OUTPUT", 128 * 1024, 4096, 4 * 1024 * 1024),
        max_sessions=_env_int("PCS_MAX_SESSIONS", 32, 1, 512),
        cookie_secure=(os.environ.get("PCS_COOKIE_SECURE") or "auto").lower(),
        max_fails_per_ip=_env_int("PCS_MAX_FAILS_PER_IP", 5, 1, 1000),
        fail_window=_env_float("PCS_FAIL_WINDOW", 300.0, 1.0),
        lockout=_env_float("PCS_LOCKOUT", 60.0, 1.0),
        max_lockout=_env_float("PCS_MAX_LOCKOUT", 3600.0, 1.0),
        max_fails_global=_env_int("PCS_MAX_FAILS_GLOBAL", 30, 1, 100000),
        global_lockout=_env_float("PCS_GLOBAL_LOCKOUT", 60.0, 1.0),
        allowed_origins=tuple(
            item.strip().lower()
            for item in (os.environ.get("PCS_ALLOWED_ORIGINS") or "").split(",")
            if item.strip()
        ),
    )


# --------------------------------------------------------------------------
# Rate limiting for password attempts
# --------------------------------------------------------------------------

class RateLimiter:
    def __init__(self, config: Config):
        self.cfg = config
        self.per_key: Dict[str, dict] = {}
        self.global_fails: List[float] = []
        self.global_until: float = 0.0

    def retry_after(self, key: str) -> float:
        now = time.monotonic()
        if now < self.global_until:
            return self.global_until - now
        entry = self.per_key.get(key)
        if entry and now < entry["until"]:
            return entry["until"] - now
        return 0.0

    def failure(self, key: str) -> None:
        now = time.monotonic()
        entry = self.per_key.setdefault(key, {"fails": [], "until": 0.0, "strikes": 0})
        entry["fails"] = [t for t in entry["fails"] if now - t < self.cfg.fail_window]
        entry["fails"].append(now)
        if len(entry["fails"]) >= self.cfg.max_fails_per_ip:
            entry["strikes"] += 1
            duration = min(self.cfg.lockout * (2 ** (entry["strikes"] - 1)), self.cfg.max_lockout)
            entry["until"] = now + duration
            entry["fails"].clear()
        self.global_fails = [t for t in self.global_fails if now - t < self.cfg.fail_window]
        self.global_fails.append(now)
        if len(self.global_fails) >= self.cfg.max_fails_global:
            self.global_until = now + self.cfg.global_lockout
            self.global_fails.clear()
        if len(self.per_key) > 5000:
            # prune stale entries so the dict cannot grow without bound
            cutoff = now - self.cfg.fail_window
            for k in list(self.per_key.keys()):
                e = self.per_key[k]
                if e["until"] < now and (not e["fails"] or e["fails"][-1] < cutoff):
                    self.per_key.pop(k, None)

    def success(self, key: str) -> None:
        entry = self.per_key.get(key)
        if entry is not None:
            entry["fails"].clear()
            entry["strikes"] = 0


# --------------------------------------------------------------------------
# Text-browser shell (persistent bash over pipes, marker-delimited)
# --------------------------------------------------------------------------

_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]"
    r"|\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|[PX^_][^\x1b]*\x1b\\"
    r"|[@-Z\\-_])"
)


def clean_output(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _ANSI_ESCAPE_RE.sub("", text)
    out = []
    for ch in text:
        code = ord(ch)
        if ch == "\n" or ch == "\t":
            out.append(ch)
        elif code >= 32 and code != 127:
            out.append(ch)
    return "".join(out)


class TextShell:
    """A persistent non-interactive bash process driven by commands + markers."""

    def __init__(self, config: Config):
        self.config = config
        self.cwd = config.workdir
        self.proc: Optional[asyncio.subprocess.Process] = None
        self.pending = b""

    def _environment(self) -> Dict[str, str]:
        env = os.environ.copy()
        env.update(
            {
                "TERM": "dumb",
                "NO_COLOR": "1",
                "PAGER": "cat",
                "GIT_PAGER": "cat",
                "GIT_TERMINAL_PROMPT": "0",
                "GH_PROMPT_DISABLED": "1",
                "PS1": "",
                "PS2": "",
                "PWD": self.cwd,
            }
        )
        env.pop("BASH_ENV", None)
        env.pop("ENV", None)
        return env

    async def _terminate(self, proc: asyncio.subprocess.Process) -> None:
        if proc.returncode is None:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, signal.SIGKILL)
            with contextlib.suppress(Exception):
                await asyncio.wait_for(proc.wait(), timeout=2.0)
        with contextlib.suppress(Exception):
            transport = getattr(proc, "_transport", None)
            if transport is not None:
                transport.close()

    async def start(self) -> None:
        if self.proc is not None:
            old = self.proc
            self.proc = None
            await self._terminate(old)
        cwd = self.cwd if os.path.isdir(self.cwd) else self.config.workdir
        self.cwd = cwd
        self.proc = await asyncio.create_subprocess_exec(
            "/bin/bash",
            "--noprofile",
            "--norc",
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            cwd=cwd,
            env=self._environment(),
            start_new_session=True,
        )
        self.pending = b""

    async def close(self) -> None:
        proc = self.proc
        self.proc = None
        if proc is not None:
            await self._terminate(proc)

    async def _kill_and_restart(self) -> None:
        await self.close()
        await self.start()

    async def _syntax_error(self, command: str) -> Optional[str]:
        try:
            check = await asyncio.create_subprocess_exec(
                "/bin/bash",
                "-n",
                "-c",
                command,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
            _, err = await asyncio.wait_for(check.communicate(), timeout=5.0)
        except Exception:
            return None
        if check.returncode != 0:
            return err.decode("utf-8", "replace") or "bash: syntax error\n"
        if b"here-document" in err:
            return "bash: unterminated here-document (text mode runs one-line commands only)\n"
        return None

    async def run(self, command: str, timeout: float) -> Tuple[str, int]:
        syntax_err = await self._syntax_error(command)
        if syntax_err is not None:
            text = clean_output(syntax_err)
            if not text.endswith("\n"):
                text += "\n"
            return text, 2

        if self.proc is None or self.proc.returncode is not None:
            await self.start()
        proc = self.proc
        assert proc is not None and proc.stdin is not None and proc.stdout is not None

        marker = "__PCS_" + secrets.token_hex(12) + "__"
        script = (
            "{\n"
            + command
            + "\n\n} < /dev/null\n"
            + "__pcs_ec=$?\n"
            + f"builtin printf '\\n%s %s %s\\n' '{marker}' \"$__pcs_ec\" \"$PWD\"\n"
        )

        try:
            proc.stdin.write(script.encode("utf-8"))
            await asyncio.wait_for(proc.stdin.drain(), timeout=5.0)
        except (BrokenPipeError, ConnectionResetError, asyncio.TimeoutError):
            await self._kill_and_restart()
            return "[the shell had exited — a fresh shell was started; retry the command]\n", 1

        data = self.pending
        self.pending = b""
        needle = ("\n" + marker + " ").encode("ascii")
        deadline = time.monotonic() + timeout
        found: Optional[Tuple[int, int]] = None
        timed_out = False
        too_large = False
        eof = False

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            try:
                chunk = await asyncio.wait_for(proc.stdout.read(8192), timeout=remaining)
            except asyncio.TimeoutError:
                timed_out = True
                break
            except Exception:
                chunk = b""
            if not chunk:
                eof = True
                break
            data += chunk
            if len(data) > self.config.max_output:
                too_large = True
                break
            idx = data.find(needle)
            if idx != -1:
                nl = data.find(b"\n", idx + len(needle))
                if nl != -1:
                    found = (idx, nl)
                    break

        if found is None:
            raw = data[: self.config.max_output]
            text = clean_output(raw.decode("utf-8", "replace"))
            if text and not text.endswith("\n"):
                text += "\n"
            if eof:
                code: Optional[int] = None
                with contextlib.suppress(Exception):
                    code = await asyncio.wait_for(proc.wait(), timeout=2.0)
                self.proc = None
                await self._terminate(proc)
                await self.start()
                suffix = f" with status {code}" if code is not None else ""
                return text + f"[shell exited{suffix} — started a fresh shell]\n", (
                    code if isinstance(code, int) else 0
                )
            if too_large:
                await self._kill_and_restart()
                return text + "\n[output too large — command aborted; shell restarted]\n", 124
            # must be a timeout
            await self._kill_and_restart()
            return (
                text
                + f"\n[timed out after {timeout:g}s — command aborted; shell restarted in {self.cwd}]\n",
                124,
            )

        idx, nl = found
        output_bytes = data[:idx]
        self.pending = data[nl + 1 :]
        marker_line = data[idx + 1 : nl].decode("utf-8", "replace")
        rest = marker_line[len(marker) + 1 :]
        ec_str, _, pwd_str = rest.partition(" ")
        try:
            exit_code = int(ec_str)
        except ValueError:
            exit_code = 0
        pwd_str = pwd_str.strip()
        if pwd_str.startswith("/") and os.path.isdir(pwd_str):
            self.cwd = pwd_str
        text = clean_output(output_bytes.decode("utf-8", "replace"))
        return text, exit_code


# --------------------------------------------------------------------------
# Sessions and transcript helpers
# --------------------------------------------------------------------------

@dataclass
class Session:
    token: str
    csrf: str
    created: float
    last_seen: float
    ip: str
    transcript: List[str] = field(default_factory=list)
    transcript_size: int = 0
    text_shell: Optional[TextShell] = None
    cmd_lock: asyncio.Lock = field(default_factory=asyncio.Lock)


def append_transcript(session: Session, text: str) -> None:
    if not text:
        return
    session.transcript.append(text)
    session.transcript_size += len(text)
    while session.transcript_size > 96000 and len(session.transcript) > 2:
        removed = session.transcript.pop(0)
        session.transcript_size -= len(removed)
    if session.transcript_size > 200000:
        joined = "".join(session.transcript)[-120000:]
        session.transcript = ["[earlier output trimmed]\n", joined]
        session.transcript_size = sum(len(part) for part in session.transcript)


def prompt_prefix(cwd: str) -> str:
    user = _current_user()
    home = os.path.expanduser("~")
    display = cwd
    if home and home != "/" and (cwd == home or cwd.startswith(home + os.sep)):
        display = "~" + cwd[len(home):]
    return f"{user}@codespace:{display}$ "


# --------------------------------------------------------------------------
# Minimal HTTP layer
# --------------------------------------------------------------------------

class HttpError(Exception):
    def __init__(self, status: int, message: str = ""):
        super().__init__(message)
        self.status = status
        self.message = message


WS_PROTOCOL_ERROR = "ws-protocol-error"


class WsProtocolError(Exception):
    pass


@dataclass
class Request:
    method: str
    target: str
    version: str
    headers: Dict[str, str]
    body: bytes
    peer_ip: str
    scheme: str
    host: str
    path: str
    query: str
    cookies: Dict[str, str]

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def form(self) -> Dict[str, str]:
        try:
            parsed = urllib.parse.parse_qs(self.body.decode("utf-8", "replace"), keep_blank_values=True)
        except Exception:
            return {}
        return {k: v[0] for k, v in parsed.items() if v}


async def read_request(reader: asyncio.StreamReader, peer_ip: str) -> Optional[Request]:
    try:
        request_line = await asyncio.wait_for(reader.readline(), timeout=20.0)
    except (asyncio.TimeoutError, ConnectionError, OSError):
        return None
    if not request_line:
        return None
    if len(request_line) > 8192:
        raise HttpError(414, "Request line too long")
    try:
        line_text = request_line.decode("latin-1").rstrip("\r\n")
    except Exception:
        raise HttpError(400, "Bad request line")
    parts = line_text.split(" ")
    if len(parts) != 3:
        raise HttpError(400, "Bad request line")
    method, target, version = parts
    if version not in ("HTTP/1.1", "HTTP/1.0"):
        raise HttpError(505, "HTTP version not supported")

    headers: Dict[str, str] = {}
    total = len(request_line)
    while True:
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=20.0)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            raise HttpError(400, "Bad headers")
        total += len(line)
        if total > MAX_HEADER_BYTES:
            raise HttpError(431, "Headers too large")
        if line in (b"\r\n", b"\n", b""):
            break
        if b":" not in line:
            raise HttpError(400, "Bad header line")
        raw_key, raw_val = line.decode("latin-1").split(":", 1)
        key = raw_key.strip().lower()
        val = raw_val.strip()
        if not key:
            raise HttpError(400, "Bad header line")
        if key in headers:
            headers[key] = headers[key] + ", " + val
        else:
            headers[key] = val

    if "transfer-encoding" in headers and "chunked" in headers["transfer-encoding"].lower():
        raise HttpError(501, "Chunked request bodies are not supported")

    body = b""
    if "content-length" in headers:
        try:
            length = int(headers["content-length"])
        except ValueError:
            raise HttpError(400, "Bad Content-Length")
        if length < 0:
            raise HttpError(400, "Bad Content-Length")
        if length > MAX_BODY_BYTES:
            raise HttpError(413, "Request body too large")
        if length:
            try:
                body = await asyncio.wait_for(reader.readexactly(length), timeout=20.0)
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError, OSError):
                raise HttpError(400, "Incomplete request body")

    if target.startswith("http://") or target.startswith("https://"):
        split = urllib.parse.urlsplit(target)
        raw_path = split.path or "/"
        query = split.query
    else:
        split = urllib.parse.urlsplit(target)
        raw_path = split.path or "/"
        query = split.query
    path = urllib.parse.unquote(raw_path)

    cookies: Dict[str, str] = {}
    raw_cookie = headers.get("cookie", "")
    for piece in raw_cookie.split(";"):
        if "=" in piece:
            ck, cv = piece.split("=", 1)
            ck = ck.strip()
            if ck:
                cookies[ck] = cv.strip()

    host = headers.get("host", "")
    proto = headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    scheme = proto if proto in ("http", "https") else "http"

    return Request(
        method=method.upper(),
        target=target,
        version=version,
        headers=headers,
        body=body,
        peer_ip=peer_ip,
        scheme=scheme,
        host=host,
        path=path,
        query=query,
        cookies=cookies,
    )


STATUS_REASONS = {
    200: "OK",
    204: "No Content",
    303: "See Other",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    408: "Request Timeout",
    413: "Payload Too Large",
    414: "URI Too Long",
    426: "Upgrade Required",
    429: "Too Many Requests",
    431: "Request Header Fields Too Large",
    500: "Internal Server Error",
    501: "Not Implemented",
    505: "HTTP Version Not Supported",
}

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "X-Robots-Tag": "noindex, nofollow",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self' ws: wss:; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'"
    ),
}


async def send_response(
    writer: asyncio.StreamWriter,
    status: int,
    headers: Optional[Dict[str, str]] = None,
    body: bytes = b"",
) -> None:
    hdrs = dict(SECURITY_HEADERS)
    if headers:
        hdrs.update(headers)
    hdrs.setdefault("Content-Length", str(len(body)))
    hdrs.setdefault("Connection", "close")
    reason = STATUS_REASONS.get(status, "OK")
    lines = [f"HTTP/1.1 {status} {reason}"]
    for k, v in hdrs.items():
        lines.append(f"{k}: {v}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")
    try:
        writer.write(head if getattr(writer, "pcs_head_only", False) else head + body)
        await writer.drain()
    except (ConnectionError, OSError, RuntimeError):
        pass


async def close_writer(writer: asyncio.StreamWriter) -> None:
    with contextlib.suppress(Exception):
        writer.close()
    with contextlib.suppress(Exception):
        await writer.wait_closed()


# --------------------------------------------------------------------------
# WebSocket (RFC 6455) helpers
# --------------------------------------------------------------------------

def ws_accept_key(key: str) -> str:
    digest = hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def make_ws_frame(opcode: int, payload: bytes = b"") -> bytes:
    header = bytearray()
    header.append(0x80 | opcode)
    n = len(payload)
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", n))
    return bytes(header) + payload


async def read_ws_frame(reader: asyncio.StreamReader) -> Optional[Tuple[int, bytes]]:
    """Read one complete client frame (reassembling fragments). Returns
    (opcode, payload) or None on EOF."""
    frag_opcode: Optional[int] = None
    fragments: List[bytes] = []
    frag_size = 0
    while True:
        try:
            hdr = await reader.readexactly(2)
        except asyncio.IncompleteReadError as exc:
            if not exc.partial and not fragments:
                return None
            return None
        b1, b2 = hdr[0], hdr[1]
        fin = bool(b1 & 0x80)
        opcode = b1 & 0x0F
        if b1 & 0x70:
            raise WsProtocolError("reserved bits set")
        masked = bool(b2 & 0x80)
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack("!H", await reader.readexactly(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", await reader.readexactly(8))[0]
        if not masked:
            raise WsProtocolError("client frame must be masked")
        if length > MAX_WS_PAYLOAD:
            raise WsProtocolError("payload too large")
        mask = await reader.readexactly(4)
        payload = bytearray(await reader.readexactly(length))
        for i in range(length):
            payload[i] ^= mask[i & 3]
        data = bytes(payload)
        if opcode >= 0x8:
            if not fin or length > 125:
                raise WsProtocolError("bad control frame")
            return opcode, data
        if opcode == 0x0:
            if frag_opcode is None:
                raise WsProtocolError("unexpected continuation frame")
            fragments.append(data)
            frag_size += len(data)
            if frag_size > MAX_WS_PAYLOAD:
                raise WsProtocolError("message too large")
            if fin:
                return frag_opcode, b"".join(fragments)
        else:
            if frag_opcode is not None:
                raise WsProtocolError("interleaved data frames")
            if fin:
                return opcode, data
            frag_opcode = opcode
            fragments = [data]
            frag_size = len(data)


# --------------------------------------------------------------------------
# HTML pages
# --------------------------------------------------------------------------

def render_login_page(error: str = "") -> str:
    error_html = html.escape(error) if error else ""
    return (
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="robots" content="noindex, nofollow">\n'
        "<title>console</title>\n"
        '<link rel="stylesheet" href="/assets/style.css">\n'
        "</head>\n"
        '<body class="login">\n'
        '<main class="screen">\n'
        '<form id="login-form" method="post" action="/login" autocomplete="off">\n'
        '<label class="prompt" for="password">password:</label>\n'
        '<input id="password" name="password" type="password" autofocus required '
        'autocomplete="current-password" autocapitalize="off" autocorrect="off" spellcheck="false">\n'
        '<button type="submit">enter</button>\n'
        f'<div class="error" role="alert">{error_html}</div>\n'
        "</form>\n"
        '<noscript><p class="hint">No JavaScript? This form still works — you will get the text console.</p></noscript>\n'
        "</main>\n"
        '<script src="/assets/app.js"></script>\n'
        "</body>\n"
        "</html>\n"
    )


def render_terminal_page() -> str:
    return (
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="robots" content="noindex, nofollow">\n'
        "<title>console</title>\n"
        '<link rel="stylesheet" href="/assets/xterm.css">\n'
        '<link rel="stylesheet" href="/assets/style.css">\n'
        "</head>\n"
        '<body class="terminal">\n'
        '<div id="terminal"></div>\n'
        '<noscript><p class="noscript">JavaScript is off. <a href="/console">Open the text console</a>.</p></noscript>\n'
        '<script src="/assets/xterm.js"></script>\n'
        '<script src="/assets/addon-fit.js"></script>\n'
        '<script src="/assets/app.js"></script>\n'
        "</body>\n"
        "</html>\n"
    )


def render_text_console_page(session: Session) -> str:
    transcript = html.escape("".join(session.transcript))
    csrf = html.escape(session.csrf)
    return (
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="robots" content="noindex, nofollow">\n'
        "<title>console</title>\n"
        '<link rel="stylesheet" href="/assets/style.css">\n'
        "</head>\n"
        '<body class="text">\n'
        f'<pre class="log" aria-live="polite">{transcript}</pre>\n'
        '<form class="cmd" method="post" action="/console" autocomplete="off">\n'
        f'<input type="hidden" name="csrf" value="{csrf}">\n'
        '<label for="cmd" aria-label="Command">$</label>\n'
        '<input id="cmd" name="cmd" type="text" autofocus autocomplete="off" '
        'autocapitalize="off" autocorrect="off" spellcheck="false">\n'
        '<button type="submit">run</button>\n'
        "</form>\n"
        '<form class="logout" method="post" action="/logout">\n'
        f'<input type="hidden" name="csrf" value="{csrf}">\n'
        '<button type="submit">log out</button>\n'
        "</form>\n"
        "</body>\n"
        "</html>\n"
    )


# --------------------------------------------------------------------------
# Application
# --------------------------------------------------------------------------

ASSET_TYPES = {
    "xterm.js": "text/javascript; charset=utf-8",
    "xterm.css": "text/css; charset=utf-8",
    "addon-fit.js": "text/javascript; charset=utf-8",
    "app.js": "text/javascript; charset=utf-8",
    "style.css": "text/css; charset=utf-8",
    "LICENSE.xterm.js.txt": "text/plain; charset=utf-8",
    "LICENSE.addon-fit.txt": "text/plain; charset=utf-8",
}


class App:
    def __init__(self, config: Config):
        self.config = config
        self.sessions: Dict[str, Session] = {}
        self.limiter = RateLimiter(config)
        self.verify_sem = asyncio.Semaphore(2)
        self.assets: Dict[str, bytes] = {}
        assets_dir = PUBLIC_DIR / "assets"
        for name in ASSET_TYPES:
            path = assets_dir / name
            if not path.is_file():
                raise FileNotFoundError(f"Required static asset missing: {path}")
            self.assets[name] = path.read_bytes()

    # ----- session helpers -----

    def ip_key(self, req: Request) -> str:
        xff = req.header("x-forwarded-for")
        if xff:
            parts = [piece.strip() for piece in xff.split(",") if piece.strip()]
            if parts:
                return parts[-1][:128]
        return (req.peer_ip or "unknown")[:128]

    def cookie_secure(self, req: Request) -> bool:
        mode = self.config.cookie_secure or "auto"
        if mode == "always":
            return True
        if mode == "never":
            return False
        if req.scheme == "https":
            return True
        origin = req.header("origin")
        if origin:
            try:
                if urllib.parse.urlsplit(origin).scheme.lower() == "https":
                    return True
            except ValueError:
                pass
        if req.host.lower().endswith(".app.github.dev"):
            return True
        forwarded_proto = req.header("x-forwarded-proto").split(",")[0].strip().lower()
        if forwarded_proto == "https":
            return True
        if req.header("x-forwarded-host").lower().split(",")[0].strip().endswith(".app.github.dev"):
            return True
        expected = codespace_public_url(self.config.port)
        if expected:
            expected_host = urllib.parse.urlsplit(expected).hostname or ""
            req_host = req.host.lower().split(":", 1)[0]
            if expected_host and req_host == expected_host.lower():
                return True
        return False

    def make_cookie(self, token: str, req: Request, clear: bool = False) -> str:
        parts = [
            f"{COOKIE_NAME}={'' if clear else token}",
            "Path=/",
            "HttpOnly",
            "SameSite=Lax",
            "Max-Age=0" if clear else f"Max-Age={int(self.config.session_ttl)}",
        ]
        if self.cookie_secure(req):
            parts.append("Secure")
        return "; ".join(parts)

    def get_session(self, req: Request) -> Optional[Session]:
        token = req.cookies.get(COOKIE_NAME)
        if not token:
            return None
        session = self.sessions.get(token)
        if session is None:
            return None
        now = time.time()
        if now - session.last_seen > self.config.session_ttl:
            self.drop_session_sync(token)
            return None
        session.last_seen = now
        return session

    def create_session(self, ip: str) -> Session:
        self.purge_sessions()
        if len(self.sessions) >= self.config.max_sessions:
            oldest = min(self.sessions.values(), key=lambda s: s.last_seen)
            self.drop_session_sync(oldest.token)
        token = secrets.token_urlsafe(32)
        now = time.time()
        session = Session(token=token, csrf=secrets.token_urlsafe(24), created=now, last_seen=now, ip=ip)
        self.sessions[token] = session
        return session

    def drop_session_sync(self, token: str) -> None:
        session = self.sessions.pop(token, None)
        if session is not None and session.text_shell is not None:
            shell = session.text_shell
            session.text_shell = None
            try:
                asyncio.get_running_loop().create_task(shell.close())
            except RuntimeError:
                pass

    async def destroy_session(self, token: str) -> None:
        session = self.sessions.pop(token, None)
        if session is not None and session.text_shell is not None:
            shell = session.text_shell
            session.text_shell = None
            with contextlib.suppress(Exception):
                await shell.close()

    def purge_sessions(self) -> None:
        now = time.time()
        expired = [t for t, s in self.sessions.items() if now - s.last_seen > self.config.session_ttl]
        for token in expired:
            self.drop_session_sync(token)

    async def shutdown(self) -> None:
        for session in list(self.sessions.values()):
            if session.text_shell is not None:
                with contextlib.suppress(Exception):
                    await session.text_shell.close()
        self.sessions.clear()

    # ----- request helpers -----

    def origin_ok(self, req: Request) -> bool:
        origin = req.header("origin")
        if not origin:
            return True
        try:
            split = urllib.parse.urlsplit(origin)
        except ValueError:
            return False
        if split.scheme not in ("http", "https") or not split.netloc:
            return False
        origin_netloc = split.netloc.lower()
        host = req.host.lower()
        if origin_netloc == host:
            return True
        forwarded_host = req.header("x-forwarded-host").split(",")[0].strip().lower()
        if forwarded_host and origin_netloc == forwarded_host:
            return True
        origin_host = origin_netloc.split(":", 1)[0]
        for allowed in self.config.allowed_origins:
            allowed_netloc = allowed.split("://", 1)[-1].split("/", 1)[0]
            if origin_netloc == allowed_netloc or origin_host == allowed_netloc.split(":", 1)[0]:
                return True
        # Behind the GitHub Codespaces port proxy the Host header may be
        # rewritten. In that case accept the browser Origin only when it is
        # this codespace's own forwarded port hostname.
        expected = codespace_public_url(self.config.port)
        if expected:
            expected_host = urllib.parse.urlsplit(expected).hostname or ""
            if expected_host and origin_netloc.split(":", 1)[0] == expected_host.lower():
                return True
        return False

    async def check_password(self, password: str) -> bool:
        if not isinstance(password, str) or not password or len(password) > 1024:
            return False
        auth_path = state_dir() / AUTH_FILENAME
        loop = asyncio.get_running_loop()

        def _work() -> bool:
            record = load_auth_file(auth_path)
            if record is None:
                return False
            return verify_password_hash(password, record)

        async with self.verify_sem:
            return await loop.run_in_executor(None, _work)

    # ----- dispatch -----

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        peer_ip = peer[0] if isinstance(peer, tuple) and peer else "unknown"
        upgraded = False
        try:
            try:
                req = await read_request(reader, peer_ip)
            except HttpError as exc:
                await send_response(
                    writer,
                    exc.status,
                    {"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"},
                    (exc.message or "Bad Request").encode("utf-8"),
                )
                return
            if req is None:
                return
            if req.method == "HEAD":
                writer.pcs_head_only = True
            if req.path == "/ws":
                upgraded = await self.handle_ws_upgrade(req, reader, writer)
                return
            await self.dispatch(req, writer)
        except HttpError as exc:
            await send_response(
                writer,
                exc.status,
                {"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"},
                (exc.message or STATUS_REASONS.get(exc.status, "Error")).encode("utf-8"),
            )
        except Exception:
            traceback.print_exc()
            with contextlib.suppress(Exception):
                await send_response(
                    writer,
                    500,
                    {"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"},
                    b"Internal Server Error",
                )
        finally:
            if not upgraded:
                await close_writer(writer)

    async def dispatch(self, req: Request, writer: asyncio.StreamWriter) -> None:
        path = req.path
        method = req.method

        if path == "/healthz":
            if method not in ("GET", "HEAD"):
                raise HttpError(405, "Method Not Allowed")
            await send_response(
                writer, 200, {"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"}, b"ok\n"
            )
            return

        if path == "/robots.txt":
            if method not in ("GET", "HEAD"):
                raise HttpError(405, "Method Not Allowed")
            await send_response(
                writer,
                200,
                {"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "public, max-age=3600"},
                b"User-agent: *\nDisallow: /\n",
            )
            return

        if path.startswith("/assets/"):
            if method not in ("GET", "HEAD"):
                raise HttpError(405, "Method Not Allowed")
            name = path[len("/assets/") :]
            if name not in self.assets:
                raise HttpError(404, "Not Found")
            await send_response(
                writer,
                200,
                {
                    "Content-Type": ASSET_TYPES[name],
                    "Cache-Control": "public, max-age=86400",
                },
                self.assets[name],
            )
            return

        if path == "/":
            if method not in ("GET", "HEAD"):
                raise HttpError(405, "Method Not Allowed")
            session = self.get_session(req)
            if session is not None:
                body = render_terminal_page()
            else:
                body = render_login_page()
            await send_response(
                writer,
                200,
                {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store"},
                body.encode("utf-8"),
            )
            return

        if path == "/login":
            if method != "POST":
                raise HttpError(405, "Method Not Allowed")
            await self.handle_login_form(req, writer)
            return

        if path == "/api/login":
            if method != "POST":
                raise HttpError(405, "Method Not Allowed")
            await self.handle_login_api(req, writer)
            return

        if path == "/logout":
            if method != "POST":
                raise HttpError(405, "Method Not Allowed")
            await self.handle_logout(req, writer)
            return

        if path == "/console":
            if method == "GET" or method == "HEAD":
                session = self.get_session(req)
                if session is None:
                    await send_response(writer, 303, {"Location": "/", "Cache-Control": "no-store"})
                    return
                body = render_text_console_page(session)
                await send_response(
                    writer,
                    200,
                    {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store"},
                    body.encode("utf-8"),
                )
                return
            if method == "POST":
                await self.handle_console_post(req, writer)
                return
            raise HttpError(405, "Method Not Allowed")

        if path == "/ws":
            raise HttpError(426, "WebSocket upgrade required")

        raise HttpError(404, "Not Found")

    # ----- login / logout -----

    async def handle_login_form(self, req: Request, writer: asyncio.StreamWriter) -> None:
        if not self.origin_ok(req):
            raise HttpError(403, "Cross-origin request refused")
        form = req.form()
        password = form.get("password", "")
        key = self.ip_key(req)
        wait = self.limiter.retry_after(key)
        if wait > 0:
            body = render_login_page(f"Too many attempts. Try again in {int(wait) + 1}s.")
            await send_response(
                writer,
                429,
                {
                    "Content-Type": "text/html; charset=utf-8",
                    "Cache-Control": "no-store",
                    "Retry-After": str(int(wait) + 1),
                },
                body.encode("utf-8"),
            )
            return
        ok = await self.check_password(password)
        if not ok:
            self.limiter.failure(key)
            body = render_login_page("Access denied.")
            await send_response(
                writer,
                401,
                {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store"},
                body.encode("utf-8"),
            )
            return
        self.limiter.success(key)
        session = self.create_session(key)
        await send_response(
            writer,
            303,
            {
                "Location": "/console",
                "Set-Cookie": self.make_cookie(session.token, req),
                "Cache-Control": "no-store",
            },
        )

    async def handle_login_api(self, req: Request, writer: asyncio.StreamWriter) -> None:
        if not self.origin_ok(req):
            await send_json(writer, 403, {"ok": False, "error": "Cross-origin request refused."})
            return
        try:
            payload = json.loads(req.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            await send_json(writer, 400, {"ok": False, "error": "Invalid request."})
            return
        if not isinstance(payload, dict):
            await send_json(writer, 400, {"ok": False, "error": "Invalid request."})
            return
        password = payload.get("password", "")
        if not isinstance(password, str):
            password = ""
        key = self.ip_key(req)
        wait = self.limiter.retry_after(key)
        if wait > 0:
            await send_json(
                writer,
                429,
                {"ok": False, "error": f"Too many attempts. Try again in {int(wait) + 1}s."},
                extra_headers={"Retry-After": str(int(wait) + 1)},
            )
            return
        ok = await self.check_password(password)
        if not ok:
            self.limiter.failure(key)
            await send_json(writer, 401, {"ok": False, "error": "Access denied."})
            return
        self.limiter.success(key)
        session = self.create_session(key)
        await send_json(
            writer,
            200,
            {"ok": True},
            extra_headers={"Set-Cookie": self.make_cookie(session.token, req)},
        )

    async def handle_logout(self, req: Request, writer: asyncio.StreamWriter) -> None:
        if not self.origin_ok(req):
            raise HttpError(403, "Cross-origin request refused")
        session = self.get_session(req)
        if session is not None:
            form = req.form()
            csrf = form.get("csrf", "")
            if csrf and not hmac.compare_digest(csrf.encode("utf-8"), session.csrf.encode("utf-8")):
                raise HttpError(403, "Bad CSRF token")
            token = session.token
            await self.destroy_session(token)
        await send_response(
            writer,
            303,
            {
                "Location": "/",
                "Set-Cookie": self.make_cookie("", req, clear=True),
                "Cache-Control": "no-store",
            },
        )

    # ----- text console -----

    async def handle_console_post(self, req: Request, writer: asyncio.StreamWriter) -> None:
        if not self.origin_ok(req):
            raise HttpError(403, "Cross-origin request refused")
        session = self.get_session(req)
        if session is None:
            await send_response(writer, 303, {"Location": "/", "Cache-Control": "no-store"})
            return
        form = req.form()
        csrf = form.get("csrf", "")
        if not csrf or not hmac.compare_digest(csrf.encode("utf-8"), session.csrf.encode("utf-8")):
            raise HttpError(403, "Bad CSRF token")
        cmd = form.get("cmd", "")
        if len(cmd) > 4096 or "\x00" in cmd:
            append_transcript(session, "[command rejected: too long or contains NUL]\n")
            await send_response(writer, 303, {"Location": "/console", "Cache-Control": "no-store"})
            return
        stripped = cmd.strip()
        if not stripped:
            await send_response(writer, 303, {"Location": "/console", "Cache-Control": "no-store"})
            return
        if stripped in ("exit", "logout"):
            token = session.token
            await self.destroy_session(token)
            await send_response(
                writer,
                303,
                {
                    "Location": "/",
                    "Set-Cookie": self.make_cookie("", req, clear=True),
                    "Cache-Control": "no-store",
                },
            )
            return
        if stripped in ("clear", "cls"):
            session.transcript.clear()
            session.transcript_size = 0
            await send_response(writer, 303, {"Location": "/console", "Cache-Control": "no-store"})
            return

        async with session.cmd_lock:
            if session.text_shell is None:
                session.text_shell = TextShell(self.config)
            shell = session.text_shell
            cwd_before = shell.cwd
            append_transcript(session, prompt_prefix(cwd_before) + cmd + "\n")
            try:
                output, code = await shell.run(cmd, self.config.text_timeout)
            except Exception:
                traceback.print_exc()
                output, code = "[internal error while running the command]\n", 1
            if output:
                if not output.endswith("\n"):
                    output += "\n"
                append_transcript(session, output)
            if code != 0:
                append_transcript(session, f"[exit status {code}]\n")

        await send_response(writer, 303, {"Location": "/console", "Cache-Control": "no-store"})

    # ----- WebSocket terminal -----

    async def handle_ws_upgrade(
        self, req: Request, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        session = self.get_session(req)
        if session is None:
            await send_response(
                writer,
                401,
                {"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"},
                b"Unauthorized",
            )
            return False
        if not self.origin_ok(req):
            await send_response(
                writer,
                403,
                {"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"},
                b"Forbidden",
            )
            return False
        if req.method != "GET":
            await send_response(writer, 405, {"Content-Type": "text/plain; charset=utf-8"}, b"Method Not Allowed")
            return False
        upgrade = req.header("upgrade").lower()
        key = req.header("sec-websocket-key")
        version = req.header("sec-websocket-version")
        if upgrade != "websocket" or not key or version != "13":
            await send_response(
                writer,
                400,
                {"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"},
                b"Bad WebSocket handshake",
            )
            return False
        if len(key) > 128:
            await send_response(writer, 400, {"Content-Type": "text/plain; charset=utf-8"}, b"Bad key")
            return False

        # Spawn the PTY shell before completing the handshake so that fork
        # failures can still be reported as a normal HTTP error.
        cols, rows = 100, 30
        query = urllib.parse.parse_qs(req.query)
        try:
            cols = max(10, min(500, int(query.get("cols", ["100"])[0])))
            rows = max(4, min(200, int(query.get("rows", ["30"])[0])))
        except (ValueError, IndexError):
            pass

        config = self.config
        env = os.environ.copy()
        env["TERM"] = "xterm-256color"
        env.setdefault("COLORTERM", "truecolor")
        env.setdefault("LANG", "C.UTF-8")
        env["PWD"] = config.workdir

        try:
            pid, master_fd = pty.fork()
        except OSError:
            await send_response(
                writer,
                500,
                {"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"},
                b"Could not start terminal",
            )
            return False
        if pid == 0:  # child
            try:
                os.chdir(config.workdir)
                shell = config.shell
                os.execvpe(shell, [shell, "-l"], env)
            except Exception:
                pass
            os._exit(127)

        try:
            fcntl.ioctl(master_fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        except OSError:
            pass

        handshake = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {ws_accept_key(key)}\r\n"
            "\r\n"
        )
        try:
            writer.write(handshake.encode("ascii"))
            await writer.drain()
        except (ConnectionError, OSError, RuntimeError):
            with contextlib.suppress(OSError):
                os.close(master_fd)
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(pid, signal.SIGKILL)
            await reap_child(pid)
            return True

        session.last_seen = time.time()
        await self.run_pty_session(reader, writer, session, pid, master_fd)
        return True

    async def run_pty_session(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session: Session,
        pid: int,
        master_fd: int,
    ) -> None:
        loop = asyncio.get_running_loop()
        out_queue: "asyncio.Queue[Optional[Tuple[int, bytes]]]" = asyncio.Queue()
        pty_eof = asyncio.Event()
        queued_bytes = 0
        MAX_QUEUED_BYTES = 2 * 1024 * 1024

        def enqueue(item: Optional[Tuple[int, bytes]], count: bool = True) -> None:
            nonlocal queued_bytes
            if item is not None and count:
                queued_bytes += len(item[1])
            out_queue.put_nowait(item)

        def on_pty_readable() -> None:
            nonlocal queued_bytes
            try:
                data = os.read(master_fd, 65536)
            except OSError:
                data = b""
            if not data:
                with contextlib.suppress(Exception):
                    loop.remove_reader(master_fd)
                pty_eof.set()
                return
            if queued_bytes > MAX_QUEUED_BYTES:
                # Client is not draining; drop the connection rather than
                # buffering without bound.
                with contextlib.suppress(Exception):
                    loop.remove_reader(master_fd)
                pty_eof.set()
                return
            queued_bytes += len(data)
            out_queue.put_nowait((0x2, data))

        def write_pty(data: bytes) -> None:
            if not data:
                return
            try:
                os.write(master_fd, data[:65536])
            except OSError:
                pass

        def resize_pty(cols: int, rows: int) -> None:
            cols = max(10, min(500, cols))
            rows = max(4, min(200, rows))
            try:
                fcntl.ioctl(master_fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
            except OSError:
                pass

        async def writer_loop() -> None:
            nonlocal queued_bytes
            try:
                while True:
                    item = await out_queue.get()
                    if item is None:
                        return
                    opcode, payload = item
                    queued_bytes = max(0, queued_bytes - len(payload))
                    writer.write(make_ws_frame(opcode, payload))
                    await writer.drain()
            except (ConnectionError, OSError, RuntimeError):
                return

        async def client_loop() -> str:
            try:
                while True:
                    frame = await read_ws_frame(reader)
                    if frame is None:
                        return "eof"
                    opcode, payload = frame
                    if opcode == 0x8:
                        return "close"
                    if opcode == 0x9:
                        out_queue.put_nowait((0xA, payload[:125]))
                        continue
                    if opcode == 0xA:
                        continue
                    if opcode == 0x1:
                        try:
                            msg = json.loads(payload.decode("utf-8"))
                        except (ValueError, UnicodeDecodeError):
                            continue
                        if not isinstance(msg, dict):
                            continue
                        kind = msg.get("t")
                        if kind == "i":
                            data_in = msg.get("d")
                            if isinstance(data_in, str):
                                raw = data_in.encode("utf-8", "ignore")
                                if len(raw) <= 65536:
                                    write_pty(raw)
                                    session.last_seen = time.time()
                        elif kind == "r":
                            try:
                                resize_pty(int(msg.get("c", 0)), int(msg.get("r", 0)))
                            except (TypeError, ValueError):
                                pass
                    elif opcode == 0x2:
                        write_pty(payload)
                        session.last_seen = time.time()
            except (asyncio.IncompleteReadError, ConnectionError, OSError, WsProtocolError):
                return "error"

        async def ping_loop() -> None:
            with contextlib.suppress(asyncio.CancelledError):
                while True:
                    await asyncio.sleep(25.0)
                    out_queue.put_nowait((0x9, b""))

        loop.add_reader(master_fd, on_pty_readable)
        sender = asyncio.create_task(writer_loop())
        receiver = asyncio.create_task(client_loop())
        eof_waiter = asyncio.create_task(pty_eof.wait())
        pinger = asyncio.create_task(ping_loop())
        tasks = {sender, receiver, eof_waiter, pinger}
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            if eof_waiter in done:
                code = await reap_child(pid)
                # Flush output that is already queued, then tell the client.
                deadline = time.monotonic() + 1.0
                while not out_queue.empty() and time.monotonic() < deadline:
                    await asyncio.sleep(0.02)
                out_queue.put_nowait((0x1, json.dumps({"t": "exit", "code": code}).encode("utf-8")))
                out_queue.put_nowait((0x8, struct.pack("!H", 1000)))
                out_queue.put_nowait(None)
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(sender, timeout=2.0)
        finally:
            with contextlib.suppress(Exception):
                loop.remove_reader(master_fd)
            for task in tasks:
                task.cancel()
            with contextlib.suppress(Exception):
                await asyncio.gather(*tasks, return_exceptions=True)
            with contextlib.suppress(OSError):
                os.close(master_fd)
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(pid, signal.SIGHUP)
            await reap_child(pid, kill=True)
            await close_writer(writer)


async def reap_child(pid: int, kill: bool = False) -> Optional[int]:
    if kill:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(pid, signal.SIGKILL)
    for _ in range(40):
        try:
            wpid, status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return None
        if wpid == pid:
            try:
                return os.waitstatus_to_exitcode(status)
            except ValueError:
                return None
        await asyncio.sleep(0.05)
    return None


async def send_json(
    writer: asyncio.StreamWriter,
    status: int,
    payload: dict,
    extra_headers: Optional[Dict[str, str]] = None,
) -> None:
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
    }
    if extra_headers:
        headers.update(extra_headers)
    body = (json.dumps(payload) + "\n").encode("utf-8")
    await send_response(writer, status, headers, body)


# --------------------------------------------------------------------------
# GitHub Codespaces integration
# --------------------------------------------------------------------------

def codespace_public_url(port: int) -> Optional[str]:
    name = (os.environ.get("CODESPACE_NAME") or "").strip()
    if not name:
        return None
    domain = (os.environ.get("GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN") or "app.github.dev").strip()
    domain = domain or "app.github.dev"
    return f"https://{name}-{port}.{domain}/"


def healthz_ok(port: int, host: str = "127.0.0.1", timeout: float = 1.0) -> bool:
    try:
        with urllib.request.urlopen(f"http://{host}:{port}/healthz", timeout=timeout) as resp:
            return resp.status == 200 and resp.read(16).startswith(b"ok")
    except Exception:
        return False


async def _check_public_url(url: str) -> bool:
    def _probe() -> bool:
        try:
            request = urllib.request.Request(url, method="GET", headers={"User-Agent": f"public-codespace-ssh/{VERSION}"})
            with urllib.request.urlopen(request, timeout=8) as resp:
                return 200 <= resp.status < 400
        except Exception:
            return False

    loop = asyncio.get_running_loop()
    for attempt in range(4):
        if await loop.run_in_executor(None, _probe):
            return True
        if attempt < 3:
            await asyncio.sleep(2.0)
    return False


def log_line(message: str) -> None:
    print(message, flush=True)


async def expose_public(config: Config) -> None:
    """Make the port public inside GitHub Codespaces and verify the URL."""
    url = codespace_public_url(config.port)
    if url is None:
        log_line(
            f"Not running inside GitHub Codespaces: open http://localhost:{config.port}/ "
            "(forward the port yourself to expose it on the internet)."
        )
        return
    log_line(f"Codespace public URL: {url}")
    if os.environ.get("PCS_SKIP_VISIBILITY") == "1":
        return

    name = os.environ.get("CODESPACE_NAME", "").strip()
    gh = shutil.which("gh")
    ok = False
    last_error = ""
    if gh:
        env = os.environ.copy()
        if not env.get("GH_TOKEN") and env.get("GITHUB_TOKEN"):
            env["GH_TOKEN"] = env["GITHUB_TOKEN"]
        env["GH_PROMPT_DISABLED"] = "1"
        cmd = [gh, "codespace", "ports", "visibility", f"{config.port}:public", "-c", name]
        attempts = 10
        for attempt in range(1, attempts + 1):
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT,
                    env=env,
                )
                out, _ = await asyncio.wait_for(proc.communicate(), timeout=30.0)
                if proc.returncode == 0:
                    ok = True
                    break
                last_error = out.decode("utf-8", "replace").strip().replace("\n", " ")[:300]
                # The port may not be registered by the forwarder yet, so retry.
                log_line(f"Waiting for the forwarded port to appear... (attempt {attempt}/{attempts})")
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                last_error = str(exc)
            if attempt < attempts:
                await asyncio.sleep(2.0)
    else:
        last_error = "gh (GitHub CLI) was not found on PATH"

    if ok:
        log_line(f"Port {config.port} visibility set to public.")
        if await _check_public_url(url):
            log_line(f"Verified: {url} is reachable from the public internet.")
        else:
            log_line("Note: the public URL did not answer yet — give it a few seconds, then refresh.")
        log_line("Share the URL and password with the people who should get shell access.")
        log_line(
            "Note: the Codespace stays reachable only while it is running (idle timeout, default 30 min; "
            "raise it up to 240 min in GitHub Settings -> Codespaces)."
        )
    else:
        log_line("Could not set the port to public automatically.")
        if last_error:
            log_line(f"  Last error: {last_error}")
        log_line("  Manual fix (either one):")
        log_line(f"    - In the editor's Ports tab: right-click port {config.port} -> Port Visibility -> Public")
        log_line(
            f"    - Or in a terminal: gh codespace ports visibility {config.port}:public -c \"$CODESPACE_NAME\""
        )


# --------------------------------------------------------------------------
# Startup / CLI
# --------------------------------------------------------------------------

def print_banner(config: Config, auth_configured: bool) -> None:
    log_line("")
    log_line(f"Public Codespace SSH v{VERSION}")
    log_line("--------------------------------")
    log_line(f"  Local URL : http://localhost:{config.port}/")
    url = codespace_public_url(config.port)
    if url:
        log_line(f"  Public URL: {url}  (making port public...)")
    log_line(f"  Workdir   : {config.workdir}")
    if auth_configured:
        try:
            shown = state_dir() / AUTH_FILENAME
        except Exception:
            shown = AUTH_FILENAME
        log_line(f"  Password  : configured (scrypt hash in {shown})")
    log_line("  Stop      : Ctrl+C")
    log_line("")


def run_set_password() -> int:
    env_password = os.environ.get("PCS_PASSWORD")
    if env_password:
        if len(env_password) < MIN_PASSWORD_LEN:
            print(f"PCS_PASSWORD must be at least {MIN_PASSWORD_LEN} characters.", file=sys.stderr)
            return 1
        password = env_password
    else:
        if not sys.stdin.isatty():
            print(
                "Run --set-password from an interactive terminal, or set PCS_PASSWORD.",
                file=sys.stderr,
            )
            return 1
        password = prompt_new_password()
    path = save_password(password)
    print(f"Password updated ({path}). New logins use the new password; restart the server to end existing sessions.")
    return 0


def run_background(args: argparse.Namespace, config: Config) -> int:
    directory = state_dir()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    log_path = directory / "server.log"
    pid_path = directory / "server.pid"
    if healthz_ok(config.port):
        print(f"Already running on port {config.port}. Log: {log_path}")
        return 0
    auth_path = directory / AUTH_FILENAME
    if load_auth_file(auth_path) is None and not os.environ.get("PCS_PASSWORD"):
        if args.if_configured:
            return 0
        print("No password is configured yet. Run ./start.sh in a terminal first.", file=sys.stderr)
        return 1
    child_args = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--port",
        str(config.port),
        "--host",
        config.host,
        "--workdir",
        config.workdir,
    ]
    env = os.environ.copy()
    with open(log_path, "ab") as log_file:
        proc = subprocess.Popen(
            child_args,
            stdin=subprocess.DEVNULL,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            cwd=str(ROOT_DIR),
            env=env,
        )
    try:
        pid_path.write_text(str(proc.pid), encoding="utf-8")
    except OSError:
        pass
    print(f"Started in the background (pid {proc.pid}). Log: {log_path}")
    return 0


async def run_server(config: Config) -> int:
    app = App(config)
    try:
        server = await asyncio.start_server(app.handle_client, config.host, config.port, reuse_address=True)
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            if healthz_ok(config.port):
                print(f"Public Codespace SSH is already running on port {config.port}.")
                url = codespace_public_url(config.port)
                if url:
                    print(f"Public URL: {url}")
                return 0
            print(f"Error: port {config.port} is already in use by another program.", file=sys.stderr)
            print("Pick another port with: ./start.sh --port 8022", file=sys.stderr)
            return 1
        print(f"Error: could not listen on {config.host}:{config.port}: {exc}", file=sys.stderr)
        return 1

    print_banner(config, True)

    directory = state_dir()
    pid_path = directory / "server.pid"
    with contextlib.suppress(OSError):
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        pid_path.write_text(str(os.getpid()), encoding="utf-8")

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(sig, stop_event.set)

    # Run the Codespaces visibility setup as a task, but never let it crash
    # the server or leak a traceback on shutdown.
    async def _expose_guard() -> None:
        try:
            await expose_public(config)
        except asyncio.CancelledError:
            raise
        except Exception:
            traceback.print_exc()

    expose_task = asyncio.create_task(_expose_guard())
    try:
        await stop_event.wait()
    finally:
        expose_task.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await expose_task
        server.close()
        with contextlib.suppress(Exception):
            await server.wait_closed()
        await app.shutdown()
        with contextlib.suppress(OSError):
            if pid_path.exists() and pid_path.read_text(encoding="utf-8").strip() == str(os.getpid()):
                pid_path.unlink()
    print("\nStopped.", flush=True)
    return 0


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="public-codespace-ssh",
        description="Password-protected public web console into your GitHub Codespace "
        "(xterm.js terminal + text-browser fallback).",
    )
    parser.add_argument("--port", type=int, default=None, help="Port to listen on (default: 2222, env PCS_PORT/PORT)")
    parser.add_argument("--host", default=None, help="Bind address (default: 0.0.0.0)")
    parser.add_argument("--workdir", default=None, help="Directory the shells start in (default: current directory)")
    parser.add_argument("--set-password", action="store_true", help="Change the console password and exit")
    parser.add_argument("--background", action="store_true", help="Start detached in the background")
    parser.add_argument("--if-configured", action="store_true", help="With --background: do nothing if no password exists")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    if args.set_password:
        return run_set_password()
    config = build_config(args)
    if config.port < 1 or config.port > 65535:
        print("Error: --port must be between 1 and 65535.", file=sys.stderr)
        return 1
    if args.background:
        return run_background(args, config)
    try:
        record = ensure_password(if_configured=args.if_configured)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1
    if record is None:
        return 0
    try:
        return asyncio.run(run_server(config))
    except KeyboardInterrupt:
        print("\nStopped.", flush=True)
        return 0
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
