#!/usr/bin/env python3
"""End-to-end tests for Public Codespace SSH (stdlib only, no pytest needed).

Run:  python3 tests/test_server.py
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SERVER = REPO / "server.py"
PASSWORD = "correct horse battery staple"

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Http:
    def __init__(self, base: str):
        self.base = base
        self.opener = urllib.request.build_opener(NoRedirect)

    def request(self, method, path, headers=None, data=None, body=None):
        hdrs = dict(headers or {})
        if body is not None:
            data = body.encode("utf-8") if isinstance(body, str) else body
            hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
        req = urllib.request.Request(self.base + path, data=data, headers=hdrs, method=method)
        try:
            with self.opener.open(req, timeout=10) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers), err.read()

    def get(self, path, headers=None):
        return self.request("GET", path, headers=headers)

    def post_form(self, path, fields, headers=None):
        hdrs = dict(headers or {})
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        return self.request("POST", path, headers=hdrs, body=urllib.parse.urlencode(fields))

    def post_json(self, path, payload, headers=None):
        hdrs = dict(headers or {})
        hdrs["Content-Type"] = "application/json"
        return self.request("POST", path, headers=hdrs, body=json.dumps(payload))


class RawWs:
    """Minimal RFC 6455 client for tests."""

    def __init__(self, host, port, path, headers=None, timeout=5.0):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host}:{port}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
        ]
        for k, v in (headers or {}).items():
            lines.append(f"{k}: {v}")
        self.sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        self.buf = b""
        while b"\r\n\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            self.buf += chunk
        head, _, rest = self.buf.partition(b"\r\n\r\n")
        self.handshake = head.decode("latin-1")
        self.buf = rest
        self.status = int(self.handshake.split(" ")[1]) if self.handshake else 0
        if self.status == 101:
            expected = base64.b64encode(
                hashlib.sha1((key + WS_GUID).encode()).digest()
            ).decode()
            assert f"Sec-WebSocket-Accept: {expected}" in self.handshake, self.handshake

    def send_frame(self, opcode, payload=b""):
        mask = os.urandom(4)
        header = bytearray([0x80 | opcode])
        n = len(payload)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", n))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", n))
        header.extend(mask)
        self.sock.sendall(bytes(header) + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

    def send_json(self, obj):
        self.send_frame(0x1, json.dumps(obj).encode())

    def _need(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError
            self.buf += chunk

    def recv_frame(self):
        self._need(2)
        b1, b2 = self.buf[0], self.buf[1]
        opcode = b1 & 0x0F
        n = b2 & 0x7F
        pos = 2
        if n == 126:
            self._need(4)
            n = struct.unpack("!H", self.buf[2:4])[0]
            pos = 4
        elif n == 127:
            self._need(10)
            n = struct.unpack("!Q", self.buf[2:10])[0]
            pos = 10
        self._need(pos + n)
        payload = self.buf[pos : pos + n]
        self.buf = self.buf[pos + n :]
        return opcode, payload

    def recv_until(self, predicate, timeout=8.0):
        deadline = time.time() + timeout
        text = b""
        texts = []
        while time.time() < deadline:
            self.sock.settimeout(max(0.05, deadline - time.time()))
            try:
                opcode, payload = self.recv_frame()
            except (socket.timeout, EOFError):
                break
            if opcode == 0x2:
                text += payload
                if predicate(text):
                    return text, texts
            elif opcode == 0x1:
                texts.append(payload.decode("utf-8", "replace"))
            elif opcode == 0x8:
                break
            elif opcode == 0x9:
                self.send_frame(0xA, payload)
        return text, texts

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class ServerCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pcs-test-")
        cls.state = Path(cls.tmp) / "state"
        cls.state.mkdir()
        cls.port = free_port()
        env = os.environ.copy()
        env.update(
            {
                "PCS_STATE_DIR": str(cls.state),
                "PCS_PASSWORD": PASSWORD,
                "PCS_SKIP_VISIBILITY": "1",
                "PCS_TEXT_TIMEOUT": "4",
                "PCS_LOCKOUT": "1",
                "PCS_MAX_FAILS_PER_IP": "4",
                "CODESPACE_NAME": "",
            }
        )
        env.pop("CODESPACE_NAME", None)
        cls.log = open(Path(cls.tmp) / "server.log", "wb")
        cls.proc = subprocess.Popen(
            [sys.executable, str(SERVER), "--port", str(cls.port), "--host", "127.0.0.1", "--workdir", cls.tmp],
            stdout=cls.log,
            stderr=subprocess.STDOUT,
            env=env,
            cwd=str(REPO),
        )
        cls.http = Http(f"http://127.0.0.1:{cls.port}")
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                status, _, _ = cls.http.get("/healthz")
                if status == 200:
                    break
            except Exception:
                pass
            if cls.proc.poll() is not None:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("server did not start:\n" + cls.logs())

    @classmethod
    def logs(cls):
        try:
            cls.log.flush()
            return (Path(cls.tmp) / "server.log").read_text(errors="replace")
        except Exception:
            return ""

    @classmethod
    def tearDownClass(cls):
        if cls.proc.poll() is None:
            cls.proc.terminate()
            try:
                cls.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                cls.proc.kill()
        cls.log.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def login_api(self, ip="10.0.0.1", password=PASSWORD):
        status, headers, body = self.http.post_json(
            "/api/login", {"password": password}, headers={"X-Forwarded-For": ip}
        )
        return status, headers, body

    def cookie_from(self, headers):
        raw = headers.get("Set-Cookie", "")
        self.assertIn("pcs_session=", raw)
        return raw.split(";", 1)[0]

    def authed_cookie(self, ip="10.9.9.9"):
        status, headers, _ = self.login_api(ip=ip)
        self.assertEqual(status, 200)
        return self.cookie_from(headers)

    # ------------------------------------------------------------------

    def test_01_password_file_is_scrypt_and_private(self):
        auth = self.state / "auth.json"
        self.assertTrue(auth.exists(), self.logs())
        record = json.loads(auth.read_text())
        self.assertEqual(record["kdf"], "scrypt")
        self.assertEqual(record["n"], 32768)
        self.assertEqual(record["r"], 8)
        self.assertEqual(record["p"], 1)
        self.assertNotIn(PASSWORD, auth.read_text())
        self.assertEqual(os.stat(auth).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.state).st_mode & 0o777, 0o700)

    def test_02_login_page_and_headers(self):
        status, headers, body = self.http.get("/")
        self.assertEqual(status, 200)
        text = body.decode()
        self.assertIn("password:", text)
        self.assertIn('type="password"', text)
        self.assertIn('action="/login"', text)
        self.assertNotIn("xterm.js", text)
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertIn("default-src 'self'", headers.get("Content-Security-Policy", ""))
        self.assertEqual(headers.get("Cache-Control"), "no-store")

    def test_03_static_assets(self):
        status, headers, body = self.http.get("/assets/app.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", headers.get("Content-Type", ""))
        self.assertGreater(len(body), 1000)
        for name in ("xterm.js", "xterm.css", "addon-fit.js", "style.css"):
            status, _, body = self.http.get("/assets/" + name)
            self.assertEqual(status, 200, name)
            self.assertGreater(len(body), 500, name)
        for path in ("/assets/nope.js", "/assets/../server.py", "/assets/%2e%2e/server.py", "/server.py"):
            status, _, _ = self.http.get(path)
            self.assertEqual(status, 404, path)

    def test_04_healthz_robots(self):
        status, _, body = self.http.get("/healthz")
        self.assertEqual((status, body), (200, b"ok\n"))
        status, _, body = self.http.get("/robots.txt")
        self.assertEqual(status, 200)
        self.assertIn(b"Disallow: /", body)

    def test_05_ws_requires_session(self):
        ws = RawWs("127.0.0.1", self.port, "/ws")
        self.assertEqual(ws.status, 401)
        ws.close()
        ws = RawWs("127.0.0.1", self.port, "/ws", headers={"Cookie": "pcs_session=bogus"})
        self.assertEqual(ws.status, 401)
        ws.close()

    def test_06_wrong_password_and_rate_limit(self):
        ip = "10.1.1.1"
        for _ in range(4):
            status, headers, body = self.login_api(ip=ip, password="wrong-password")
            self.assertEqual(status, 401)
            self.assertEqual(json.loads(body)["ok"], False)
        status, headers, body = self.login_api(ip=ip, password="wrong-password")
        self.assertEqual(status, 429)
        self.assertIn("Retry-After", headers)
        # the lockout is short in tests; after it expires a good password works
        time.sleep(1.2)
        status, _, _ = self.login_api(ip=ip)
        self.assertEqual(status, 200)

    def test_07_login_api_success_cookie_flags(self):
        status, headers, body = self.http.post_json(
            "/api/login",
            {"password": PASSWORD},
            headers={"X-Forwarded-For": "10.2.2.2", "X-Forwarded-Proto": "https"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"ok": True})
        raw = headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", raw)
        self.assertIn("SameSite=Lax", raw)
        self.assertIn("Secure", raw)
        self.assertIn("Max-Age=43200", raw)
        cookie = raw.split(";", 1)[0]
        status, headers, body = self.http.get("/", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        text = body.decode()
        self.assertIn("xterm.js", text)
        self.assertIn("/assets/app.js", text)
        self.assertNotIn('name="password"', text)

    def test_08_cors_preflight_refused(self):
        status, headers, body = self.http.post_json(
            "/api/login",
            {"password": PASSWORD},
            headers={"Origin": "https://evil.example", "X-Forwarded-For": "10.3.3.3"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body)["ok"], False)
        status, headers, body = self.http.post_form(
            "/login",
            {"password": PASSWORD},
            headers={"Origin": "https://evil.example", "X-Forwarded-For": "10.3.3.3"},
        )
        self.assertEqual(status, 403)

    def test_09_text_console_flow(self):
        ip = "10.4.4.4"
        status, headers, body = self.http.post_form(
            "/login", {"password": PASSWORD}, headers={"X-Forwarded-For": ip}
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers.get("Location"), "/console")
        cookie = self.cookie_from(headers)

        status, headers, body = self.http.get("/console", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        page = body.decode()
        self.assertIn('name="cmd"', page)
        self.assertIn("pre class=\"log\"", page)
        # csrf extraction
        import re

        m = re.search(r'name="csrf" value="([^"]+)"', page)
        self.assertIsNotNone(m)
        csrf = m.group(1)

        # bad csrf rejected
        status, _, _ = self.http.post_form(
            "/console", {"csrf": "bad", "cmd": "echo hi"}, headers={"Cookie": cookie}
        )
        self.assertEqual(status, 403)

        def run(cmd):
            status, _, _ = self.http.post_form(
                "/console", {"csrf": csrf, "cmd": cmd}, headers={"Cookie": cookie}
            )
            self.assertEqual(status, 303)
            status, _, body = self.http.get("/console", headers={"Cookie": cookie})
            self.assertEqual(status, 200)
            return body.decode()

        page = run('echo "hello-<world>-&"')
        self.assertIn("hello-&lt;world&gt;-&amp;", page)
        page = run("export PCS_TEST_VAR=xyz")
        page = run("echo $PCS_TEST_VAR")
        self.assertIn("xyz", page)
        page = run("pwd")
        self.assertIn(self.tmp, page)
        page = run("cd /tmp")
        page = run("pwd")
        self.assertIn("codespace:/tmp$", page)
        # syntax error is reported, shell keeps working
        page = run('echo "unterminated')
        self.assertIn("unexpected EOF", page)
        page = run("echo still-alive")
        self.assertIn("still-alive", page)
        # non-zero exit status shown
        page = run("return 7 2>/dev/null || (exit 7)")
        self.assertIn("[exit status 7]", page)
        # clear
        page = run("clear")
        self.assertNotIn("still-alive", page)
        # logout removes the session
        status, headers, _ = self.http.post_form(
            "/logout", {"csrf": csrf}, headers={"Cookie": cookie}
        )
        self.assertEqual(status, 303)
        self.assertIn("Max-Age=0", headers.get("Set-Cookie", ""))
        status, headers, _ = self.http.get("/console", headers={"Cookie": cookie})
        self.assertEqual(status, 303)

    def test_10_text_console_timeout_restarts_shell(self):
        ip = "10.5.5.5"
        status, headers, _ = self.http.post_form(
            "/login", {"password": PASSWORD}, headers={"X-Forwarded-For": ip}
        )
        cookie = self.cookie_from(headers)
        _, _, body = self.http.get("/console", headers={"Cookie": cookie})
        import re

        csrf = re.search(r'name="csrf" value="([^"]+)"', body.decode()).group(1)
        _, _, _ = self.http.post_form(
            "/console", {"csrf": csrf, "cmd": "sleep 30"}, headers={"Cookie": cookie}
        )
        _, _, body = self.http.get("/console", headers={"Cookie": cookie})
        text = body.decode()
        self.assertIn("timed out", text)
        _, _, _ = self.http.post_form(
            "/console", {"csrf": csrf, "cmd": "echo fresh-shell"}, headers={"Cookie": cookie}
        )
        _, _, body = self.http.get("/console", headers={"Cookie": cookie})
        self.assertIn("fresh-shell", body.decode())

    def test_11_websocket_terminal_roundtrip(self):
        cookie = self.authed_cookie(ip="10.6.6.6")
        ws = RawWs("127.0.0.1", self.port, "/ws?cols=100&rows=30", headers={"Cookie": cookie})
        self.assertEqual(ws.status, 101, ws.handshake)

        # Wait for the shell to render a prompt, then type a command.
        ws.recv_until(lambda b: b"$" in b or b"#" in b, timeout=8)
        ws.send_json({"t": "i", "d": "echo WS_HELLO_$((6*7))\n"})
        data, _ = ws.recv_until(lambda b: b"WS_HELLO_42" in b, timeout=8)
        self.assertIn(b"WS_HELLO_42", data)

        # Resize propagates to the PTY (SIGWINCH).
        ws.send_json({"t": "r", "c": 121, "r": 41})
        time.sleep(0.2)
        ws.send_json({"t": "i", "d": "stty size\n"})
        data, _ = ws.recv_until(lambda b: b"41 121" in b, timeout=8)
        self.assertIn(b"41 121", data)

        # Binary frames are written as raw bytes to the shell.
        ws.send_frame(0x2, b"echo FROM_BINARY\n")
        data, _ = ws.recv_until(lambda b: b"FROM_BINARY" in b, timeout=8)
        self.assertIn(b"FROM_BINARY", data)

        # Ctrl+C interrupts a foreground command.
        ws.send_json({"t": "i", "d": "sleep 30\n"})
        time.sleep(0.4)
        ws.send_frame(0x2, b"\x03")
        time.sleep(0.3)
        ws.send_json({"t": "i", "d": "echo AFTER_INTERRUPT\n"})
        data, _ = ws.recv_until(lambda b: b"AFTER_INTERRUPT" in b, timeout=8)
        self.assertIn(b"AFTER_INTERRUPT", data)

        # Exiting the shell sends a JSON exit notice then a close frame.
        ws.send_json({"t": "i", "d": "exit 3\n"})
        data, texts = ws.recv_until(lambda b: False, timeout=3)
        joined = "\n".join(texts)
        self.assertIn('"t": "exit"', joined.replace('":"', '": "').replace('{"t": "exit", "code": 3}', '{"t": "exit", "code": 3}'))
        self.assertTrue(any('"code"' in t for t in texts), texts)
        ws.close()

    def test_12_ws_origin_check(self):
        cookie = self.authed_cookie(ip="10.7.7.7")
        ws = RawWs(
            "127.0.0.1",
            self.port,
            "/ws",
            headers={"Cookie": cookie, "Origin": "https://evil.example"},
        )
        self.assertEqual(ws.status, 403)
        ws.close()

    def test_13_ws_bad_handshake(self):
        cookie = self.authed_cookie(ip="10.8.8.8")
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(
                (
                    f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
                    f"Cookie: {cookie}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    "Sec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 8\r\n\r\n"
                ).encode()
            )
            data = s.recv(4096)
        self.assertTrue(data.startswith(b"HTTP/1.1 400"), data)

    def test_14_oversized_and_malformed_requests(self):
        # unknown method/path
        status, _, _ = self.http.get("/does-not-exist")
        self.assertEqual(status, 404)
        status, _, _ = self.http.request("PUT", "/")
        self.assertEqual(status, 405)
        status, _, _ = self.http.get("/login")
        self.assertEqual(status, 405)
        # huge body rejected
        status, _, _ = self.http.request(
            "POST",
            "/login",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=b"password=" + b"a" * 70000,
        )
        self.assertEqual(status, 413)
        # raw garbage does not crash the server
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(b"NOT HTTP AT ALL\r\n\r\n")
            data = s.recv(4096)
        self.assertTrue(data.startswith(b"HTTP/1.1 400"), data)
        status, _, _ = self.http.get("/healthz")
        self.assertEqual(status, 200)

    def test_16_codespace_origin_with_rewritten_host(self):
        # In a Codespace the proxy may pass the browser Origin while rewriting
        # Host; the server should still accept the codespace's own origin.
        env = os.environ.copy()
        env.update(
            {
                "PCS_STATE_DIR": self.state,
                "PCS_PASSWORD": PASSWORD,
                "PCS_SKIP_VISIBILITY": "1",
                "CODESPACE_NAME": "demo-cs-1234",
                "GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN": "app.github.dev",
            }
        )
        port = free_port()
        log = open(Path(self.tmp) / "server2.log", "wb")
        proc = subprocess.Popen(
            [sys.executable, str(SERVER), "--port", str(port), "--host", "127.0.0.1", "--workdir", self.tmp],
            stdout=log,
            stderr=subprocess.STDOUT,
            env=env,
            cwd=str(REPO),
        )
        try:
            http = Http(f"http://127.0.0.1:{port}")
            deadline = time.time() + 10
            while time.time() < deadline:
                try:
                    if http.get("/healthz")[0] == 200:
                        break
                except Exception:
                    time.sleep(0.1)
            origin = f"https://demo-cs-1234-{port}.app.github.dev"
            # Simulate the proxy rewriting Host to something else.
            status, headers, body = http.post_json(
                "/api/login",
                {"password": PASSWORD},
                headers={"Origin": origin, "Host": "localhost:1234", "X-Forwarded-For": "10.11.11.11"},
            )
            self.assertEqual(status, 200, body)
            self.assertIn("Secure", headers.get("Set-Cookie", ""))
            # Any other origin is still refused.
            status, _, _ = http.post_json(
                "/api/login",
                {"password": PASSWORD},
                headers={"Origin": "https://evil.example", "Host": "localhost:1234", "X-Forwarded-For": "10.11.11.12"},
            )
            self.assertEqual(status, 403)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            log.close()

    def test_18_allowed_origins_env(self):
        env = os.environ.copy()
        env.update(
            {
                "PCS_STATE_DIR": self.state,
                "PCS_PASSWORD": PASSWORD,
                "PCS_SKIP_VISIBILITY": "1",
                "PCS_ALLOWED_ORIGINS": "https://preview.example.test, other.proxy.test",
            }
        )
        port = free_port()
        log = open(Path(self.tmp) / "server3.log", "wb")
        proc = subprocess.Popen(
            [sys.executable, str(SERVER), "--port", str(port), "--host", "127.0.0.1", "--workdir", self.tmp],
            stdout=log,
            stderr=subprocess.STDOUT,
            env=env,
            cwd=str(REPO),
        )
        try:
            http = Http(f"http://127.0.0.1:{port}")
            deadline = time.time() + 10
            while time.time() < deadline:
                try:
                    if http.get("/healthz")[0] == 200:
                        break
                except Exception:
                    time.sleep(0.1)
            status, _, _ = http.post_json(
                "/api/login",
                {"password": PASSWORD},
                headers={"Origin": "https://preview.example.test", "X-Forwarded-For": "10.12.12.1"},
            )
            self.assertEqual(status, 200)
            status, _, _ = http.post_json(
                "/api/login",
                {"password": PASSWORD},
                headers={"Origin": "http://other.proxy.test:8443", "X-Forwarded-For": "10.12.12.2"},
            )
            self.assertEqual(status, 200)
            status, _, _ = http.post_json(
                "/api/login",
                {"password": PASSWORD},
                headers={"Origin": "https://evil.example", "X-Forwarded-For": "10.12.12.3"},
            )
            self.assertEqual(status, 403)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            log.close()

    def test_17_head_requests_have_no_body(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(
                f"HEAD / HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nConnection: close\r\n\r\n".encode()
            )
            chunks = []
            while True:
                d = s.recv(65536)
                if not d:
                    break
                chunks.append(d)
        raw = b"".join(chunks)
        head, _, body = raw.partition(b"\r\n\r\n")
        self.assertTrue(head.startswith(b"HTTP/1.1 200"), head[:80])
        self.assertEqual(body, b"")
        self.assertIn(b"Content-Length:", head)

    def test_15_cookie_secure_for_codespace_host(self):
        status, headers, _ = self.http.post_json(
            "/api/login",
            {"password": PASSWORD},
            headers={"X-Forwarded-For": "10.10.10.10", "Host": "demo-2222.app.github.dev"},
        )
        self.assertEqual(status, 200)
        self.assertIn("Secure", headers.get("Set-Cookie", ""))


if __name__ == "__main__":
    unittest.main(verbosity=2)
