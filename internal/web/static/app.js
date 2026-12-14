// Catherium UI: progressive enhancement only. Every page works without JavaScript;
// with it, the dashboard updates live and copy buttons work.
(function () {
  "use strict";
  var root = document.documentElement;
  function storedTheme() { try { return localStorage.getItem("catherium-theme"); } catch (e) { return null; } }
  function applyTheme(t) { if (t === "light" || t === "dark") { root.setAttribute("data-theme", t); } else { root.removeAttribute("data-theme"); } }
  applyTheme(storedTheme());

  function setMeter(el, pct) {
    var fill = el.querySelector(".fill");
    var val = el.querySelector(".val");
    if (pct === null || pct === undefined || isNaN(pct)) {
      if (fill) { fill.style.width = "0"; }
      if (val) { val.textContent = "—"; }
      return;
    }
    pct = Math.max(0, Math.min(100, pct));
    if (fill) {
      fill.style.width = pct.toFixed(1) + "%";
      fill.className = "fill" + (pct >= 90 ? " bad" : pct >= 75 ? " warn" : "");
    }
    if (val) { val.textContent = Math.round(pct) + " %"; }
  }

  function text(row, key, value) {
    var el = row.querySelector("[data-k=" + key + "]");
    if (el) { el.textContent = value || "—"; }
  }

  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("[data-theme-toggle]").forEach(function (b) {
      b.addEventListener("click", function () {
        var cur = root.getAttribute("data-theme") || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
        var next = cur === "dark" ? "light" : "dark";
        applyTheme(next);
        try { localStorage.setItem("catherium-theme", next); } catch (e) {}
      });
    });
    document.querySelectorAll("form[data-confirm]").forEach(function (f) {
      f.addEventListener("submit", function (ev) { if (!window.confirm(f.getAttribute("data-confirm"))) { ev.preventDefault(); } });
    });
    document.querySelectorAll("[data-copy]").forEach(function (b) {
      b.addEventListener("click", function () {
        var el = document.querySelector(b.getAttribute("data-copy"));
        if (!el || !navigator.clipboard) { return; }
        navigator.clipboard.writeText(el.textContent.replace(/\s+$/, "") + "\n").then(function () {
          var old = b.textContent; b.textContent = "Copied"; setTimeout(function () { b.textContent = old; }, 1500);
        });
      });
    });
    document.querySelectorAll(".meter[data-pct]").forEach(function (m) {
      var v = m.getAttribute("data-pct");
      setMeter(m, v === "" ? null : parseFloat(v));
    });
    // Authentication method: show only the matching secret field.
    var auth = document.querySelector("select[name=auth]");
    if (auth) {
      var sync = function () {
        document.querySelectorAll("[data-auth]").forEach(function (el) {
          el.hidden = el.getAttribute("data-auth").split(" ").indexOf(auth.value) < 0;
        });
      };
      auth.addEventListener("change", sync);
      sync();
    }
    // Generic toggles: data-show="field=value1 value2" shows an element only
    // while the named control has one of the values (checkboxes: on/off).
    var shown = document.querySelectorAll("[data-show]");
    if (shown.length) {
      var val = function (name) {
        var el = document.querySelector("[name='" + name + "']");
        if (!el) { return ""; }
        if (el.type === "checkbox") { return el.checked ? "on" : "off"; }
        if (el.type === "radio") {
          var on = document.querySelector("[name='" + name + "']:checked");
          return on ? on.value : "";
        }
        return el.value;
      };
      var syncShow = function () {
        shown.forEach(function (el) {
          var spec = el.getAttribute("data-show").split("=");
          var vis = spec[1].split(" ").indexOf(val(spec[0])) >= 0;
          var parent = el.closest("[data-show]:not([data-show='" + el.getAttribute("data-show") + "'])");
          el.hidden = !vis;
          if (parent && parent.hidden) { el.hidden = true; }
        });
      };
      document.querySelectorAll("input[type=checkbox], input[type=radio], select").forEach(function (c) { c.addEventListener("change", syncShow); });
      syncShow();
    }
    // Chart crosshair: one tooltip lists every series at the nearest time.
    document.querySelectorAll("figure.chart[data-chart]").forEach(function (fig) {
      var d;
      try { d = JSON.parse(fig.getAttribute("data-chart")); } catch (e) { return; }
      if (!d.t || !d.t.length) { return; }
      var svg = fig.querySelector("svg"), line = fig.querySelector(".xh"), tip = fig.querySelector(".tip");
      var fmt = function (v) {
        if (v === null || v === undefined) { return "—"; }
        switch (d.u) {
          case "pct": return Math.round(v) + " %";
          case "c": return Math.round(v) + " °C";
          case "rpm": return Math.round(v) + " rpm";
          case "s": return (Math.abs(v) < 1 ? Math.round(v * 1000) + " ms" : v.toFixed(1) + " s");
          case "bps":
            var u = ["B", "KiB", "MiB", "GiB", "TiB"], i = 0;
            while (Math.abs(v) >= 1024 && i < u.length - 1) { v /= 1024; i++; }
            return (i ? v.toFixed(1) : Math.round(v)) + " " + u[i] + "/s";
        }
        return v.toFixed(2);
      };
      var hide = function () { line.setAttribute("visibility", "hidden"); tip.hidden = true; };
      svg.addEventListener("pointerleave", hide);
      svg.addEventListener("pointermove", function (ev) {
        var r = svg.getBoundingClientRect();
        var vx = (ev.clientX - r.left) / r.width * d.w;
        if (vx < d.l || vx > d.r) { hide(); return; }
        var best = 0;
        for (var i = 1; i < d.x.length; i++) { if (Math.abs(d.x[i] - vx) < Math.abs(d.x[best] - vx)) { best = i; } }
        line.setAttribute("x1", d.x[best]); line.setAttribute("x2", d.x[best]); line.setAttribute("visibility", "visible");
        while (tip.firstChild) { tip.removeChild(tip.firstChild); }
        var t = document.createElement("div"); t.className = "t"; t.textContent = d.lb[best]; tip.appendChild(t);
        d.s.forEach(function (s, k) {
          var row = document.createElement("div");
          var key = document.createElement("i"); key.className = "s" + (k + 1); row.appendChild(key);
          var val = document.createElement("strong"); val.textContent = fmt(s.v[best]); row.appendChild(val);
          row.appendChild(document.createTextNode(s.n));
          tip.appendChild(row);
        });
        tip.hidden = false;
        var px = d.x[best] / d.w * r.width;
        var left = px + 12;
        if (left + tip.offsetWidth > r.width) { left = px - tip.offsetWidth - 12; }
        tip.style.left = Math.max(0, left) + "px";
      });
    });
    // Job run page: reload while the run is in progress, keep the scroll
    // position and show the newest output of running systems.
    var refresh = document.querySelector("[data-refresh]");
    var key = "catherium-scroll:" + location.pathname;
    try {
      var y = sessionStorage.getItem(key);
      if (y !== null) { sessionStorage.removeItem(key); window.scrollTo(0, parseInt(y, 10) || 0); }
    } catch (e) { /* storage unavailable */ }
    document.querySelectorAll("details.result[open] pre.job-output").forEach(function (p) { p.scrollTop = p.scrollHeight; });
    if (refresh) {
      setTimeout(function () {
        if (document.hidden) { document.addEventListener("visibilitychange", function () { location.reload(); }, { once: true }); return; }
        try { sessionStorage.setItem(key, String(window.scrollY)); } catch (e) { /* ignore */ }
        location.reload();
      }, (parseInt(refresh.getAttribute("data-refresh"), 10) || 3) * 1000);
    }
    // Live dashboard via Server-Sent Events.
    var table = document.querySelector("table[data-live]");
    if (table && window.EventSource) {
      var es = new EventSource("/events");
      es.addEventListener("dashboard", function (ev) {
        var rows;
        try { rows = JSON.parse(ev.data); } catch (e) { return; }
        rows.forEach(function (r) {
          var tr = table.querySelector("tr[data-id='" + r.id + "']");
          if (!tr) { return; }
          var dot = tr.querySelector(".dot");
          if (dot) { dot.className = "dot " + r.status; }
          text(tr, "label", r.label);
          var cpu = tr.querySelector(".meter[data-m=cpu]"); if (cpu) { setMeter(cpu, r.cpu); }
          var mem = tr.querySelector(".meter[data-m=mem]"); if (mem) { setMeter(mem, r.load ? r.mem : null); }
          var disk = tr.querySelector(".meter[data-m=disk]"); if (disk) { setMeter(disk, r.load ? r.disk : null); }
          text(tr, "load", r.load); text(tr, "net", r.net); text(tr, "uptime", r.uptime);
          var off = tr.querySelector("[data-k=offset]");
          if (off) { off.textContent = r.offset || "—"; off.className = "badge " + (r.off_class || "neutral"); }
        });
        var stamp = document.querySelector("[data-updated]");
        if (stamp) { stamp.textContent = "updated " + new Date().toLocaleTimeString(); }
      });
      es.onerror = function () {
        var stamp = document.querySelector("[data-updated]");
        if (stamp) { stamp.textContent = "live updates paused, retrying …"; }
      };
    }
    // Syslog live view: fetch new rows (rendered and escaped by the server).
    var logTable = document.getElementById("syslog-table"), live = document.getElementById("syslog-live");
    if (logTable && live) {
      var newest = logTable.getAttribute("data-newest") || "0", busy = false, started = Date.now();
      var poll = function () {
        if (!live.checked || busy || document.hidden) { return; }
        if (Date.now() - started > 30 * 60 * 1000) { live.checked = false; return; } // keep idle sessions expiring
        busy = true;
        fetch("/syslog/rows?" + logTable.getAttribute("data-query") + "&after=" + encodeURIComponent(newest), { credentials: "same-origin" })
          .then(function (r) {
            if (!r.ok) { throw new Error(r.status); }
            var n = r.headers.get("X-Newest");
            return r.text().then(function (html) {
              if (n && html.trim()) {
                newest = n;
                var body = logTable.tBodies[0];
                body.insertAdjacentHTML("afterbegin", html);
                while (body.rows.length > 1000) { body.deleteRow(-1); }
                logTable.hidden = false;
                var empty = document.getElementById("syslog-empty"); if (empty) { empty.hidden = true; }
              }
            });
          })
          .catch(function () { live.checked = false; })
          .then(function () { busy = false; });
      };
      live.addEventListener("change", function () { started = Date.now(); poll(); });
      setInterval(poll, 3000);
    }
  });
})();
