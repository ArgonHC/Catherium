// Catherium passkeys (WebAuthn). Forms with data-passkey="login|reauth|register"
// stay hidden unless the browser supports passkeys. Each ceremony asks the
// server for options (POST <action>/options) and posts the result to <action>.
(function () {
  "use strict";
  if (!window.PublicKeyCredential || !navigator.credentials) { return; }

  function b64ToBuf(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) { s += "="; }
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) { out[i] = bin.charCodeAt(i); }
    return out.buffer;
  }
  function bufToB64(buf) {
    var b = new Uint8Array(buf), s = "";
    for (var i = 0; i < b.length; i++) { s += String.fromCharCode(b[i]); }
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function post(url, params) {
    return fetch(url, { method: "POST", body: new URLSearchParams(params), credentials: "same-origin" })
      .then(function (res) {
        return res.json().catch(function () { return { error: "Unexpected answer from the server (" + res.status + ")." }; })
          .then(function (j) { j.ok = res.ok; return j; });
      });
  }
  function fields(form) {
    var p = {};
    form.querySelectorAll("input[name]").forEach(function (i) { p[i.name] = i.value; });
    return p;
  }

  function run(form) {
    var kind = form.getAttribute("data-passkey");
    var action = form.getAttribute("action");
    var msg = form.querySelector("[data-passkey-msg]") || (form.parentNode && form.parentNode.querySelector("[data-passkey-msg]"));
    var btn = form.querySelector("button");
    function say(t) { if (msg) { msg.textContent = t || ""; } }
    var base = fields(form);
    btn.disabled = true;
    say("Waiting for your passkey …");
    post(action + "/options", { csrf: base.csrf }).then(function (opt) {
      if (!opt.ok) { if (opt.redirect) { location.href = opt.redirect; } throw new Error(opt.error); }
      opt.challenge = b64ToBuf(opt.challenge);
      if (kind === "register") {
        opt.user.id = b64ToBuf(opt.user.id);
        opt.excludeCredentials.forEach(function (c) { c.id = b64ToBuf(c.id); });
        return navigator.credentials.create({ publicKey: opt }).then(function (cred) {
          var p = Object.assign({}, base);
          p.clientDataJSON = bufToB64(cred.response.clientDataJSON);
          p.attestationObject = bufToB64(cred.response.attestationObject);
          return post(action, p);
        });
      }
      opt.allowCredentials.forEach(function (c) { c.id = b64ToBuf(c.id); });
      return navigator.credentials.get({ publicKey: opt }).then(function (cred) {
        var p = Object.assign({}, base);
        p.id = bufToB64(cred.rawId);
        p.clientDataJSON = bufToB64(cred.response.clientDataJSON);
        p.authenticatorData = bufToB64(cred.response.authenticatorData);
        p.signature = bufToB64(cred.response.signature);
        if (cred.response.userHandle) { p.userHandle = bufToB64(cred.response.userHandle); }
        return post(action, p);
      });
    }).then(function (res) {
      if (!res.ok) { throw new Error(res.error); }
      var u = new URL(res.redirect || "/", location.href);
      if (u.pathname === location.pathname && u.search === location.search) {
        location.hash = u.hash;
        location.reload();
      } else {
        location.href = u.href;
      }
    }).catch(function (e) {
      btn.disabled = false;
      if (e && e.name === "NotAllowedError") { say("Cancelled or timed out."); return; }
      if (e && e.name === "InvalidStateError") { say("This device already has a passkey for your account."); return; }
      say((e && e.message) || "The passkey did not work.");
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("form[data-passkey]").forEach(function (f) {
      f.hidden = false;
      f.addEventListener("submit", function (ev) { ev.preventDefault(); run(f); });
    });
  });
})();
