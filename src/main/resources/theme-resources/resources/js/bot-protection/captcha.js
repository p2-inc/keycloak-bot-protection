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

  function recaptchaEnterprise(form) {
    var hidden = document.createElement("input");
    hidden.type = "hidden";
    hidden.name = field;
    form.appendChild(hidden);
    loadScript("https://www.google.com/recaptcha/enterprise.js?render=" + encodeURIComponent(siteKey));
    form.addEventListener("submit", function (e) {
      if (hidden.value || (e.submitter && e.submitter.name === "cancel")) return;
      e.preventDefault();
      window.grecaptcha.enterprise.ready(function () {
        window.grecaptcha.enterprise.execute(siteKey, { action: action }).then(function (token) {
          hidden.value = token;
          HTMLFormElement.prototype.submit.call(form);
        });
      });
    });
  }

  function init() {
    var form = findForm();
    if (!form) return;
    if (vendor === "turnstile") turnstile(form);
    else if (vendor === "recaptcha-enterprise") recaptchaEnterprise(form);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
