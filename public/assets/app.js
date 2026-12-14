/* Public Codespace SSH — client-side behaviour (no dependencies beyond /assets/xterm.js) */
(function () {
  "use strict";

  var body = document.body;
  if (!body) return;

  /* ------------------------------------------------------------------ */
  /* Login screen                                                        */
  /* ------------------------------------------------------------------ */

  function initLogin() {
    var form = document.getElementById("login-form");
    var input = document.getElementById("password");
    var errorBox = form ? form.querySelector(".error") : null;
    if (!form || !input) return;

    input.focus();

    function showError(message) {
      if (errorBox) errorBox.textContent = message || "Access denied.";
      form.classList.remove("shake");
      // force reflow so the animation can replay
      void form.offsetWidth;
      form.classList.add("shake");
      input.select();
      input.focus();
    }

    function submitViaFetch(password) {
      return fetch("/api/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: password })
      })
        .then(function (response) {
          return response.json().then(
            function (data) { return { response: response, data: data }; },
            function () { return { response: response, data: null }; }
          );
        })
        .then(function (result) {
          if (result.response.ok && result.data && result.data.ok) {
            window.location.replace("/");
            return;
          }
          var message = (result.data && result.data.error) || "Access denied.";
          showError(message);
        })
        .catch(function () {
          // Network failure: fall back to a normal form POST.
          form.submit();
        });
    }

    form.addEventListener("submit", function (event) {
      if (typeof window.fetch !== "function") return; // let the plain form POST run
      event.preventDefault();
      var password = input.value;
      if (!password) {
        showError("Enter the password.");
        return;
      }
      if (errorBox) errorBox.textContent = "";
      input.disabled = true;
      submitViaFetch(password).then(function () {
        input.disabled = false;
        input.focus();
      });
    });
  }

  /* ------------------------------------------------------------------ */
  /* Graphical terminal (xterm.js over WebSocket)                        */
  /* ------------------------------------------------------------------ */

  function initTerminal() {
    var container = document.getElementById("terminal");
    if (!container || typeof window.Terminal !== "function") return;

    var overlay = null;

    function showOverlay(title, detail, buttonLabel, action) {
      hideOverlay();
      overlay = document.createElement("div");
      overlay.className = "overlay";
      var t = document.createElement("div");
      t.className = "overlay-title";
      t.textContent = title;
      overlay.appendChild(t);
      if (detail) {
        var d = document.createElement("div");
        d.className = "overlay-detail";
        d.textContent = detail;
        overlay.appendChild(d);
      }
      if (buttonLabel && action) {
        var b = document.createElement("button");
        b.type = "button";
        b.textContent = buttonLabel;
        b.addEventListener("click", action);
        overlay.appendChild(b);
      }
      document.body.appendChild(overlay);
    }

    function hideOverlay() {
      if (overlay && overlay.parentNode) overlay.parentNode.removeChild(overlay);
      overlay = null;
    }

    function boot() {
      var term = new window.Terminal({
        cursorBlink: true,
        cursorStyle: "block",
        fontFamily:
          'ui-monospace, "Cascadia Mono", "SFMono-Regular", Menlo, Consolas, ' +
          '"Liberation Mono", "DejaVu Sans Mono", monospace',
        fontSize: 15,
        lineHeight: 1.15,
        scrollback: 5000,
        allowProposedApi: false,
        theme: {
          background: "#0b0e11",
          foreground: "#d5dde5",
          cursor: "#d5dde5",
          cursorAccent: "#0b0e11",
          selectionBackground: "#264f78"
        }
      });

      var fit = null;
      if (window.FitAddon && typeof window.FitAddon.FitAddon === "function") {
        fit = new window.FitAddon.FitAddon();
        term.loadAddon(fit);
      }

      term.open(container);
      function doFit() {
        if (!fit) return;
        try { fit.fit(); } catch (err) { /* ignore */ }
      }
      doFit();
      term.focus();

      var send = function (obj) {
        if (ws && ws.readyState === 1) {
          try { ws.send(JSON.stringify(obj)); } catch (err) { /* ignore */ }
        }
      };

      var protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
      var url =
        protocol + "//" + window.location.host + "/ws?cols=" +
        encodeURIComponent(term.cols) + "&rows=" + encodeURIComponent(term.rows);

      var ws;
      try {
        ws = new WebSocket(url);
      } catch (err) {
        showOverlay("Connection failed", String(err), "Reload", function () { location.reload(); });
        return;
      }
      ws.binaryType = "arraybuffer";

      var closed = false;
      var exited = false;

      ws.onopen = function () {
        doFit();
        send({ t: "r", c: term.cols, r: term.rows });
        term.focus();
      };

      ws.onmessage = function (event) {
        if (typeof event.data === "string") {
          var msg = null;
          try { msg = JSON.parse(event.data); } catch (err) { msg = null; }
          if (msg && msg.t === "exit") {
            exited = true;
            var code = typeof msg.code === "number" ? msg.code : 0;
            showOverlay(
              "Shell exited (status " + code + ")",
              "",
              "Start a new session",
              function () { location.reload(); }
            );
          }
          return;
        }
        // Binary frame: raw terminal output (UTF-8 decoded by xterm.js)
        term.write(new Uint8Array(event.data));
      };

      ws.onclose = function () {
        if (closed) return;
        closed = true;
        term.blur();
        if (exited) return;
        showOverlay(
          "Connection closed",
          "The session may have expired.",
          "Reload",
          function () { location.reload(); }
        );
      };

      ws.onerror = function () {
        // onclose always follows; nothing else to do here.
      };

      term.onData(function (data) {
        send({ t: "i", d: data });
      });

      term.onResize(function (size) {
        send({ t: "r", c: size.cols, r: size.rows });
      });

      if (window.ResizeObserver) {
        var pending = null;
        var observer = new ResizeObserver(function () {
          if (pending) return;
          pending = window.requestAnimationFrame(function () {
            pending = null;
            doFit();
          });
        });
        observer.observe(container);
      } else {
        window.addEventListener("resize", function () {
          window.clearTimeout(window.__pcsResizeTimer);
          window.__pcsResizeTimer = window.setTimeout(doFit, 80);
        });
      }

      // Tapping the terminal on mobile should bring up the keyboard.
      container.addEventListener("click", function () { term.focus(); });
    }

    boot();
  }

  /* ------------------------------------------------------------------ */
  /* Text console enhancements (graphical browsers only; text browsers   */
  /* simply ignore this script)                                          */
  /* ------------------------------------------------------------------ */

  function initTextConsole() {
    var log = document.querySelector("pre.log");
    var input = document.getElementById("cmd");
    if (log) {
      window.scrollTo(0, document.body.scrollHeight);
    }
    if (input) {
      input.focus();
      var historyKey = "pcs_history";
      var history = [];
      try {
        history = JSON.parse(window.sessionStorage.getItem(historyKey) || "[]");
        if (!Array.isArray(history)) history = [];
      } catch (err) { history = []; }
      var pos = history.length;

      input.addEventListener("keydown", function (event) {
        if (event.key === "ArrowUp") {
          if (pos > 0) {
            pos -= 1;
            input.value = history[pos];
            event.preventDefault();
          }
        } else if (event.key === "ArrowDown") {
          if (pos < history.length - 1) {
            pos += 1;
            input.value = history[pos];
            event.preventDefault();
          } else {
            pos = history.length;
            input.value = "";
            event.preventDefault();
          }
        }
      });

      var form = input.form;
      if (form) {
        form.addEventListener("submit", function () {
          var value = input.value.trim();
          if (value) {
            history.push(value);
            if (history.length > 200) history.shift();
            try { window.sessionStorage.setItem(historyKey, JSON.stringify(history)); } catch (err) { /* ignore */ }
          }
        });
      }
    }
  }

  if (body.classList.contains("login")) {
    initLogin();
  } else if (body.classList.contains("terminal")) {
    initTerminal();
  } else if (body.classList.contains("text")) {
    initTextConsole();
  }
})();
