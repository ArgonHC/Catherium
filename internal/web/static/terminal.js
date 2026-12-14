// Catherium web terminal: xterm.js on a WebSocket. Binary frames carry
// terminal data in both directions; text frames carry resize requests.
(function () {
  "use strict";
  document.addEventListener("DOMContentLoaded", function () {
    var box = document.getElementById("terminal");
    if (!box || !box.getAttribute("data-ticket")) { return; }
    var term = new window.Terminal({ cursorBlink: true, fontSize: 14, scrollback: 5000,
      fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" });
    var fit = new window.FitAddon.FitAddon();
    term.loadAddon(fit);
    term.open(box);
    fit.fit();
    var status = document.getElementById("terminal-status");
    var setStatus = function (t, cls) { if (status) { status.textContent = t; status.className = "badge " + cls; } };
    var url = (location.protocol === "https:" ? "wss://" : "ws://") + location.host + box.getAttribute("data-ws") +
      "?t=" + encodeURIComponent(box.getAttribute("data-ticket"));
    box.removeAttribute("data-ticket");
    var ws = new WebSocket(url);
    ws.binaryType = "arraybuffer";
    var enc = new TextEncoder();
    var sendSize = function () {
      if (ws.readyState === 1) { ws.send(JSON.stringify({ cols: term.cols, rows: term.rows })); }
    };
    ws.onopen = function () { setStatus("connected", "ok"); sendSize(); term.focus(); };
    ws.onmessage = function (e) { term.write(new Uint8Array(e.data)); };
    ws.onclose = function () {
      setStatus("disconnected", "neutral");
      term.write("\r\n\x1b[90m[connection closed]\x1b[0m\r\n");
      var again = document.getElementById("terminal-again"); if (again) { again.hidden = false; }
    };
    term.onData(function (d) { if (ws.readyState === 1) { ws.send(enc.encode(d)); } });
    term.onBinary(function (d) {
      if (ws.readyState !== 1) { return; }
      var b = new Uint8Array(d.length); for (var i = 0; i < d.length; i++) { b[i] = d.charCodeAt(i) & 255; } ws.send(b);
    });
    term.onResize(sendSize);
    window.addEventListener("resize", function () { fit.fit(); });
  });
})();
