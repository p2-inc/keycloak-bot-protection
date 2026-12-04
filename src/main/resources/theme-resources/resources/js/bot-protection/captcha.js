/*
 * Renders the CAPTCHA widget into the page's login-actions form. Configuration comes from this
 * script's own query string, which the server builds. Works with any theme whose template renders
 * the server-side "scripts" list (Keycloak's base and keycloak.v2 login themes do).
 */
(function () {
  "use strict";
  var self = document.currentScript;
  if (!self) return;
  var params = new URL(self.src, window.location.href).searchParams;
  var vendor = params.get("vendor");
  var siteKey = params.get("sitekey");
  var action = params.get("action");
  var field = params.get("field");

  function loadScript(src, onload) {
    var s = document.createElement("script");
    s.src = src;
    s.async = true;
    s.defer = true;
    if (onload) s.onload = onload;
    document.head.appendChild(s);
  }

  function findForm() {
    var preferred = ["kc-form-login", "kc-register-form", "kc-reset-password-form", "kc-bp-captcha-form"];
    for (var i = 0; i < preferred.length; i++) {
      var f = document.getElementById(preferred[i]);
      if (f) return f;
    }
    var forms = document.querySelectorAll("form");
    for (var j = 0; j < forms.length; j++) {
      var form = forms[j];
      if (form.id === "webauth") continue;
      if ((form.getAttribute("action") || "").indexOf("login-actions") !== -1) return form;
    }
    return null;
  }

  function insertContainer(form) {
    var container = document.createElement("div");
    container.className = "bp-captcha";
    container.style.margin = "0 0 1rem 0";
    var submit = form.querySelector("[type=submit]");
    var anchor = submit;
    // Place the widget before the submit button's own group, when it has one.
    while (anchor && anchor.parentElement && anchor.parentElement !== form && anchor.parentElement.children.length === 1) {
      anchor = anchor.parentElement;
    }
    if (anchor && anchor.parentElement) anchor.parentElement.insertBefore(container, anchor);
    else form.appendChild(container);
    return container;
  }

  function turnstile(form) {
    var container = insertContainer(form);
    loadScript("https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit", function () {
      window.turnstile.render(container, {
        sitekey: siteKey,
        action: action,
        "response-field-name": field
      });
    });
  }

  // Runs before the form submits: fills the hidden token field through produce(callback), then
  // submits for real. A cancel button skips it.
  function beforeSubmit(form, hidden, produce) {
    form.addEventListener("submit", function (e) {
      if (hidden.value || (e.submitter && e.submitter.name === "cancel")) return;
      e.preventDefault();
      produce(function (token) {
        hidden.value = token;
        HTMLFormElement.prototype.submit.call(form);
      });
    });
  }

  function hiddenField(form) {
    var hidden = document.createElement("input");
    hidden.type = "hidden";
    hidden.name = field;
    form.appendChild(hidden);
    return hidden;
  }

  function recaptchaEnterprise(form) {
    var hidden = hiddenField(form);
    loadScript("https://www.google.com/recaptcha/enterprise.js?render=" + encodeURIComponent(siteKey));
    beforeSubmit(form, hidden, function (done) {
      window.grecaptcha.enterprise.ready(function () {
        window.grecaptcha.enterprise.execute(siteKey, { action: action }).then(done);
      });
    });
  }

  function recaptchaV3(form) {
    var hidden = hiddenField(form);
    loadScript("https://www.google.com/recaptcha/api.js?render=" + encodeURIComponent(siteKey));
    beforeSubmit(form, hidden, function (done) {
      window.grecaptcha.ready(function () {
        window.grecaptcha.execute(siteKey, { action: action }).then(done);
      });
    });
  }

  function hcaptcha(form) {
    var container = insertContainer(form);
    // hCaptcha always posts its token as h-captcha-response, which is the field the server reads.
    window.bpHcaptchaLoaded = function () {
      window.hcaptcha.render(container, { sitekey: siteKey });
    };
    loadScript("https://js.hcaptcha.com/1/api.js?render=explicit&onload=bpHcaptchaLoaded");
  }

  // ALTCHA proof of work: fetch a signed challenge, find the number whose hash with the salt
  // matches, and post the solution. Starts on page load so it is usually done before submit.
  function altcha(form) {
    var hidden = hiddenField(form);
    var path = params.get("challenge");
    if (!path || !window.fetch) return;
    if (!window.crypto || !window.crypto.subtle) {
      // Web Crypto exists only in secure contexts: HTTPS, or http://localhost.
      console.warn("bot-protection: ALTCHA needs a secure context (HTTPS); cannot solve the challenge");
      return;
    }
    var pending = null;
    var solvedUntil = 0;

    function hex(buffer) {
      var bytes = new Uint8Array(buffer);
      var out = "";
      for (var i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? "0" : "") + bytes[i].toString(16);
      return out;
    }

    function expiresOf(salt) {
      var m = /[?&]expires=(\d+)/.exec(salt);
      return m ? parseInt(m[1], 10) * 1000 : 0;
    }

    async function solve() {
      var started = Date.now();
      var res = await fetch(path + (path.indexOf("?") === -1 ? "?" : "&") + "action=" + encodeURIComponent(action || ""), {
        credentials: "same-origin",
        cache: "no-store"
      });
      if (!res.ok) throw new Error("challenge request failed: " + res.status);
      var c = await res.json();
      // The server picks the algorithm (SHA-512 by default, or SHA-256); Web Crypto has both.
      if (c.algorithm !== "SHA-512" && c.algorithm !== "SHA-256") throw new Error("unsupported algorithm");
      var encoder = new TextEncoder();
      for (var n = 0; n <= c.maxnumber; n++) {
        var digest = hex(await window.crypto.subtle.digest(c.algorithm, encoder.encode(c.salt + n)));
        if (digest === c.challenge) {
          solvedUntil = expiresOf(c.salt);
          return btoa(JSON.stringify({
            algorithm: c.algorithm,
            challenge: c.challenge,
            number: n,
            salt: c.salt,
            signature: c.signature,
            took: Date.now() - started
          }));
        }
      }
      throw new Error("no solution");
    }

    function start() {
      pending = solve().then(function (payload) {
        hidden.value = payload;
        return payload;
      });
      pending.catch(function () { pending = null; });
      return pending;
    }

    start();
    form.addEventListener("submit", function (e) {
      if (e.submitter && e.submitter.name === "cancel") return;
      if (hidden.value && Date.now() < solvedUntil - 5000) return;
      e.preventDefault();
      // A solution about to expire is replaced; the server rejects expired ones.
      if (hidden.value) {
        hidden.value = "";
        pending = null;
      }
      (pending || start()).then(function () {
        HTMLFormElement.prototype.submit.call(form);
      });
    });
  }

  function init() {
    var form = findForm();
    if (!form) return;
    if (vendor === "turnstile") turnstile(form);
    else if (vendor === "recaptcha-enterprise") recaptchaEnterprise(form);
    else if (vendor === "recaptcha-v3") recaptchaV3(form);
    else if (vendor === "hcaptcha") hcaptcha(form);
    else if (vendor === "altcha") altcha(form);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
