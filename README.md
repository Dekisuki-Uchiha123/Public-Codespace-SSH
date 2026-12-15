# Public-Codespace-SSH

A tiny, dependency-free web server that turns a GitHub Codespace into a **public,
password-protected web console** — a blank terminal screen that asks for a password
and then drops you into a shell inside the Codespace.

- Works in **normal graphical browsers** (Chrome, Firefox, Safari, Edge, mobile) using
  [xterm.js](https://xtermjs.org/) over a WebSocket connected to a real PTY shell.
- Works in **text-based browsers** too (`lynx`, `w3m`, `links`, `elinks`, even plain
  `curl`) — no JavaScript required. The login form is a normal HTML form and the console
  is a server-rendered transcript with a one-line command box backed by a persistent bash.

---

## 1. Simple step-by-step process

You need a GitHub account (the free tier includes Codespaces).

### Step 1 — Open the repo in a Codespace

Click the green **Code** button on GitHub → **Codespaces** tab → **Create codespace on main**.

Or from the GitHub CLI on your computer:

```bash
gh codespace create --repo Dekisuki-Uchiha123/Public-Codespace-SSH --branch main
gh codespace code --repo Dekisuki-Uchiha123/Public-Codespace-SSH   # or open it in the browser
```

You can also use the dashboard: <https://github.com/codespaces/new>

### Step 2 — Run the script

In the Codespace terminal:

```bash
./start.sh
```

The first time, it asks you to create a password (typed twice, never echoed, at least
8 characters). Only a salted **scrypt** hash is stored, in
`~/.config/public-codespace-ssh/auth.json` (mode `600`). The plain password is never
written to disk or logged.

> Prefer not to type it interactively? `PCS_PASSWORD='your-password' ./start.sh` works too.

### Step 3 — It makes port 2222 public

The script prints something like:

```
Codespace public URL: https://your-codespace-name-2222.app.github.dev/
Port 2222 visibility set to public.
Verified: https://your-codespace-name-2222.app.github.dev/ is reachable from the public internet.
```

Under the hood it runs:

```bash
gh codespace ports visibility 2222:public -c "$CODESPACE_NAME"
```

If that fails (for example, your organization forbids public ports), it prints the
manual fix: in the editor's **Ports** tab, right-click port **2222** → **Port Visibility**
→ **Public**.

### Step 4 — Share the URL and the password

Anyone who opens the URL sees a blank black screen with just:

```
password: _
```

Enter the password → you are inside the Codespace's shell (in graphical browsers) or in
the text console (in text-based browsers).

### Step 5 — Stop it when you are done

Press `Ctrl+C` in the terminal running the server (or `./stop.sh` if you started it with
`./start.sh --background`).

That's it. Restarting the Codespace later: if a password already exists, the included
`.devcontainer/devcontainer.json` runs `./start.sh --background --if-configured`
automatically on every start, so the console comes back up (and re-marks the port public).

---

## 2. Text-based browsers (lynx, w3m, links, elinks, curl)

Just open the same URL in the text browser. There is no JavaScript requirement:

1. `GET /` returns the same `password:` form.
2. Submitting it (`POST /login`) sets an `HttpOnly` cookie and redirects to `/console`.
3. `/console` shows the transcript and a one-line `$` command box. Each command is
   executed by a persistent `/bin/bash` process on the server; the output is cleaned of
   ANSI escape codes and HTML-escaped before being rendered.
4. `cd`, `export`, pipes, redirections, substitutions and multi-word quoted arguments all
   persist between commands. `clear` wipes the transcript, `exit` logs out.
5. Each command has a timeout (`PCS_TEXT_TIMEOUT`, default 30 s); a hung command kills
   and restarts the text shell, and the page tells you so.

Example with only `curl`:

```bash
URL="https://your-codespace-name-2222.app.github.dev"
curl -c jar -d "password=YOUR-PASSWORD" "$URL/login" -L   # logs in, shows the console page
# grab the csrf token from the page, then:
curl -b jar -d "csrf=TOKEN" --data-urlencode "cmd=ls -la" "$URL/console" -L
```

Text mode is line-oriented (no full-screen TUI programs like `vim` or `htop`); use a
graphical browser when you need a real terminal.

---

## 3. The exact point-to-point chain and software used

There is no third-party service in the middle: the browser talks HTTPS to GitHub's
Codespaces port-forwarding proxy, which tunnels to the Python server inside the
Codespace, which talks to a PTY shell.

```
┌──────────────────────┐  HTTPS (TLS) + WebSocket (wss://)   ┌─────────────────────────────┐
│ Browser (graphical)  │ ───────────────────────────────────▶ │ GitHub Codespaces           │
│  xterm.js 6.0.0      │    https://<CODESPACE_NAME>-2222    │ port-forwarding proxy       │
│  + addon-fit 0.11.0  │        .app.github.dev              │ (TLS terminates here)       │
└──────────────────────┘                                     └──────────────┬──────────────┘
                                                                            │ dev tunnel (forwarded port 2222)
┌──────────────────────┐  HTTPS POST /login + /console       ┌──────────────▼──────────────┐
│ Text browser         │ ───────────────────────────────────▶ │ server.py  (Python 3 stdlib)│
│ (lynx / w3m / curl)  │                                      │ asyncio TCP server 0.0.0.0  │
└──────────────────────┘                                      │ :2222                       │
                                                              │  ├─ HTTP layer (hand-written)│
                                                              │  ├─ WebSocket (RFC 6455)    │
                                                              │  ├─ scrypt password check   │
                                                              │  ├─ pty.fork() → bash -l     │
                                                              │  └─ text mode: bash subproc │
                                                              └─────────────────────────────┘
```

**Step by step, point to point:**

| # | Hop | What handles it | Software / spec | Link |
|---|-----|-----------------|-----------------|------|
| 1 | Codespace provisioning | GitHub Codespaces container from `.devcontainer/devcontainer.json` (`mcr.microsoft.com/devcontainers/universal:2-linux`) | GitHub Codespaces, Dev Containers spec | <https://docs.github.com/en/codespaces>, <https://containers.dev/implementors/json_reference/> |
| 2 | Public HTTPS endpoint | Codespaces port forwarding: `https://<CODESPACE_NAME>-<PORT>.app.github.dev` (+ WebSocket over TLS on port 443) | GitHub Codespaces port forwarding | <https://docs.github.com/en/codespaces/developing-in-a-codespace/forwarding-ports-in-your-codespace> |
| 3 | Making the port public | `gh codespace ports visibility 2222:public -c "$CODESPACE_NAME"` (or Ports tab). Uses the Dev Tunnels API underneath | GitHub CLI (`gh`), Microsoft Dev Tunnels | <https://cli.github.com/manual/gh_codespace_ports_visibility>, <https://github.com/microsoft/dev-tunnels> |
| 4 | Codespace environment variables | `CODESPACE_NAME`, `GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN`, `GITHUB_TOKEN` | GitHub Codespaces default env vars | <https://docs.github.com/en/codespaces/developing-in-a-codespace/default-environment-variables-for-your-codespace> |
| 5 | Web server / auth / session | `server.py` — Python 3 standard library only (`asyncio`, `hashlib.scrypt`, `hmac`, `secrets`, `pty`, `termios`, `json`, `html`) | Python 3.9+ | <https://docs.python.org/3/library/asyncio.html>, <https://docs.python.org/3/library/hashlib.html#hashlib.scrypt> |
| 6 | Password hashing | scrypt (N=32768, r=8, p=1, 16-byte salt, 32-byte hash), constant-time compare | RFC 7914 / OpenSSL via `hashlib` | <https://www.rfc-editor.org/rfc/rfc7914> |
| 7 | Graphical terminal transport | WebSocket, hand-rolled RFC 6455 server (`/ws`): JSON text frames `{"t":"i","d":...}` for input, `{"t":"r","c":..,"r":..}` for resize, binary frames for output, ping/pong | RFC 6455 | <https://datatracker.ietf.org/doc/html/rfc6455> |
| 8 | Graphical terminal UI | xterm.js **6.0.0** + `@xterm/addon-fit` **0.11.0** (MIT), vendored in `public/assets/` (no `npm install` needed) | xterm.js | <https://github.com/xtermjs/xterm.js>, <https://www.npmjs.com/package/@xterm/xterm/v/6.0.0>, <https://www.npmjs.com/package/@xterm/addon-fit/v/0.11.0> |
| 9 | Shell inside the Codespace (graphical) | `pty.fork()` → `bash -l` with `TERM=xterm-256color`; resize via `ioctl(TIOCSWINSZ)` | Linux PTY, GNU bash | <https://docs.python.org/3/library/pty.html>, <https://www.gnu.org/software/bash/> |
| 10 | Shell inside the Codespace (text browsers) | Persistent `/bin/bash --noprofile --norc` subprocess driven by marker-delimited commands; output sanitized server-side | GNU bash, Python `asyncio.subprocess` | <https://docs.python.org/3/library/asyncio-subprocess.html> |
| 11 | TLS for self-hosted use (optional) | Not needed in Codespaces (GitHub's proxy terminates TLS). Outside Codespaces put any HTTPS reverse proxy/tunnel in front, e.g. Cloudflare Tunnel or Caddy | — | <https://github.com/cloudflare/cloudflared>, <https://caddyserver.com/> |

### Exact vendored software (pinned)

| Package | Version | License | Source archive | Files used |
|---------|---------|---------|----------------|------------|
| `@xterm/xterm` | 6.0.0 | MIT | <https://registry.npmjs.org/@xterm/xterm/-/xterm-6.0.0.tgz> | `lib/xterm.js` → `public/assets/xterm.js`, `css/xterm.css` → `public/assets/xterm.css` |
| `@xterm/addon-fit` | 0.11.0 | MIT | <https://registry.npmjs.org/@xterm/addon-fit/-/addon-fit-0.11.0.tgz> | `lib/addon-fit.js` → `public/assets/addon-fit.js` |

License texts are kept next to the files: `public/assets/LICENSE.xterm.js.txt` and
`public/assets/LICENSE.addon-fit.txt`.

Everything else — HTTP/1.1 parsing, WebSocket framing, cookies, CSRF, rate limiting,
scrypt verification, PTY handling, HTML rendering — is plain Python 3 standard library,
so there are **zero third-party runtime dependencies** and nothing to install.

---

## 4. What is in this repository

| File | Purpose |
|------|---------|
| `start.sh` | Launcher: `./start.sh` (asks for a password on first run), `./start.sh --background`, `--port N`, `--help` |
| `stop.sh` | Stops a background server started with `./start.sh --background` |
| `set-password.sh` | Changes the console password (`./set-password.sh`; restart the server to end existing sessions) |
| `server.py` | The whole server: HTTP, WebSocket, sessions, auth, PTY, text console, Codespaces visibility setup |
| `public/assets/app.js` | Client script: login (fetch with form fallback), xterm.js + WebSocket terminal, text-console enhancements |
| `public/assets/style.css` | Styles for the blank console, terminal and text console |
| `public/assets/xterm.js`, `xterm.css`, `addon-fit.js` | Vendored xterm.js 6.0.0 + addon-fit 0.11.0 (MIT) |
| `.devcontainer/devcontainer.json` | Forwards port 2222 and auto-restarts the console on Codespace start if a password exists |
| `tests/test_server.py` | 17 end-to-end tests using only the Python standard library: `python3 tests/test_server.py` |

---

## 5. Configuration

All optional; defaults work in a Codespace.

| Variable | Default | Meaning |
|----------|---------|---------|
| `PCS_PORT` / `PORT` / `--port` | `2222` | Port the server listens on |
| `PCS_HOST` / `--host` | `0.0.0.0` | Bind address |
| `PCS_WORKDIR` / `--workdir` | current directory | Directory shells start in |
| `PCS_STATE_DIR` | `~/.config/public-codespace-ssh` | Where `auth.json`, `server.log`, `server.pid` live |
| `PCS_PASSWORD` | — | Non-interactive password setup (first run) |
| `PCS_SESSION_TTL` | `43200` | Login session lifetime in seconds |
| `PCS_TEXT_TIMEOUT` | `30` | Per-command timeout in text-browser mode (seconds) |
| `PCS_MAX_SESSIONS` | `32` | Maximum concurrent authenticated sessions |
| `PCS_SKIP_VISIBILITY` | — | Set to `1` to skip calling `gh codespace ports visibility` |
| `PCS_COOKIE_SECURE` | `auto` | `auto`, `always`, or `never` for the `Secure` cookie flag |
| `PCS_ALLOWED_ORIGINS` | — | Comma-separated extra Origin hosts to accept (for running behind a reverse proxy that rewrites `Host`) |
| `PCS_MAX_FAILS_PER_IP` / `PCS_LOCKOUT` | `5` / `60` | Failed logins from one IP before a temporary lockout (doubles each time) |
| `PCS_MAX_FAILS_GLOBAL` | `30` | Failed logins from all IPs before a short global pause |
| `PCS_FAIL_WINDOW` | `300` | Window (seconds) in which failures are counted |

---

## 6. Security notes

- The site is **public only in the sense of network reachability**: every route except
  `/`, `/login`, `/api/login`, `/assets/*`, `/healthz` and `/robots.txt` requires a valid
  session cookie (`HttpOnly`, `SameSite=Lax`, `Secure` automatically behind the
  `*.app.github.dev` HTTPS proxy).
- Passwords are stored only as salted scrypt hashes (`auth.json`, mode `600`, directory `700`).
  They are never logged, never sent back, and never stored in the page.
- Login attempts are rate-limited per IP and globally; failed attempts return a generic
  "Access denied."
- State-changing requests check `Origin` (when sent), and the form-based text console
  requires a per-session CSRF token.
- Security headers on every response: `Content-Security-Policy` (self-only scripts),
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `X-Robots-Tag: noindex, nofollow`, `Cache-Control: no-store` on dynamic content.
- Mark the port **Private** again and stop the server when you no longer need it:
  `./stop.sh`, and in the Ports tab right-click 2222 → Port Visibility → Private.
  A Codespace restart resets port visibility to private until `postStartCommand` runs again.
- Anyone with the URL *and* the password gets a shell in your Codespace with the access
  your Codespace token has. Treat the password like an SSH key, and remember Codespaces
  may enforce organization policies about public ports.
- See GitHub's security overview: <https://docs.github.com/en/codespaces/reference/security-in-github-codespaces>

---

## 6a. Sharing with other people (how access works)

**Visitors do not need a GitHub account, a Codespace, or `gh`.** Only you (the owner) run
the Codespace. Everyone else just opens the public URL:

1. You run `./start.sh` in your Codespace. It marks port 2222 **public**
   (`gh codespace ports visibility 2222:public`), which turns
   `https://<your-codespace-name>-2222.app.github.dev/` into a normal public HTTPS site.
   GitHub's docs: *"After you make a port public, anyone who knows the URL and port number
   can view the running application without needing to authenticate."*
2. You send those people the URL and the password you created. They open the URL in any
   browser (or a text browser) and get the password prompt — no GitHub login involved.
3. Our server is the gatekeeper: nothing (shell, `/console`, `/ws`) is served without the
   password, and failed logins are rate-limited.

**But the availability limits are on *your* side, not theirs:**

| Limit | Detail | What to do |
|-------|--------|------------|
| Idle timeout | A Codespace stops after **30 minutes** without activity by default. Visits to the web page alone do *not* count as activity unless they produce terminal output; typing in the console does. | Raise **Settings → Codespaces → Default idle timeout** up to **240 minutes** (4 h), or create it with `gh codespace create --idle-timeout 240m` |
| Max lifetime | Even with activity, a Codespace is shut down after **12 hours**; after that it must be restarted (starting it again re-marks the port public via `devcontainer.json`). | Share the URL again after a restart — the URL stays the same, the password stays the same |
| Free quota | GitHub Free includes **120 core-hours/month** on a 2-core machine (about 60 running hours) + 15 GB-month storage; only the Codespace owner's quota is used | Stop the Codespace (`./stop.sh` / stop it in the UI) when nobody needs it |
| Stopping it | Stopping the Codespace or making the port private cuts everyone off immediately | Ports tab → right-click 2222 → **Port Visibility → Private** |
| Org policy | Organization-owned codespaces can be forbidden from making ports public | Use a personal account, or a tunnel (below) |

**If the codespace must run somewhere other than Codespaces** (no idle timeout, no port
policy), the same `server.py` works on any Linux box/VPS: run `./start.sh --port 2222`
and put any HTTPS tunnel or reverse proxy in front of it (Cloudflare Tunnel, Caddy, etc.).
Note that in that case the person hosting it *is* the one giving shell access to that
machine — same security rules apply (strong password, stop when done).

## 7. Troubleshooting

| Symptom | Fix |
|---------|-----|
| `Could not set the port to public automatically` | In the editor open the **Ports** tab, right-click port `2222` → **Port Visibility** → **Public**. Or run `gh codespace ports visibility 2222:public -c "$CODESPACE_NAME"`. |
| Page shows "Connection closed" | The session expired or the server restarted — click **Reload** and log in again. |
| `port 2222 is already in use` | Run `./start.sh --port 8022` (the Ports tab will show the new port; share the matching URL). |
| Forgot the password | Delete `~/.config/public-codespace-ssh/auth.json` and run `./start.sh` again, or run `./set-password.sh` if you are at the terminal. |
| Text console says a shell restarted | A command timed out or killed the shell; the next command starts a fresh bash in the same directory. |
| Browser console error about CSP / script | Use the vendored files in `public/assets/` (do not add external CDN scripts); the CSP only allows same-origin scripts. |

`/healthz` returns `ok` when the server is up (it never reveals anything else).

---

## 8. Running the tests

```bash
python3 tests/test_server.py
```

The suite starts real server processes, logs in, drives the text console, opens a raw
RFC 6455 WebSocket, resizes the PTY, sends `Ctrl+C`, checks rate limiting, CSRF, CORS,
headers, static asset containment and Codespaces proxy headers. No third-party packages
are required.
