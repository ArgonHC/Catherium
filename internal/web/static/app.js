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
  });
})();
