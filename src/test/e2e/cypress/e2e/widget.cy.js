// The widget script (captcha.js) in a real browser, on Keycloak's keycloak.v2 login theme.
//
// Third-party vendor scripts are replaced with fakes that hand captcha.js a known token, and the
// vendor stand-in on the server side accepts only that token. A completed login therefore proves
// the script loaded the vendor, passed it the site key and action, and got the token into the
// submitted form. ALTCHA needs no third party, so it runs for real: the browser fetches a
// challenge from Keycloak and solves the proof of work.
//
// CaptchaWidgetCypressTest creates the realms (bp-cy-<vendor>, bp-cy-step) before this runs.

const CLIENT = "test-app";
const CALLBACK = "http://app.test/callback";
const PASSWORD = "correct-horse";
const SITE_KEY = "cy-site-key";

function authUrl(realm) {
  return (
    `realms/${realm}/protocol/openid-connect/auth?client_id=${CLIENT}` +
    `&redirect_uri=${encodeURIComponent(CALLBACK)}&response_type=code&scope=openid`
  );
}

function script(body) {
  return { statusCode: 200, headers: { "content-type": "application/javascript" }, body };
}

// Each fake records what captcha.js passed it in window.bpFake.
const FAKES = {
  turnstile: script(`
    window.turnstile = {
      render: function (el, o) {
        window.bpFake = { sitekey: o.sitekey, action: o.action };
        var i = document.createElement("input");
        i.type = "hidden";
        i.name = o["response-field-name"];
        i.value = "cy-turnstile-token";
        el.appendChild(i);
      }
    };`),
  "recaptcha-v3": script(`
    window.grecaptcha = {
      ready: function (cb) { cb(); },
      execute: function (key, o) {
        window.bpFake = { sitekey: key, action: o.action };
        return Promise.resolve("cy-recaptcha-v3-token");
      }
    };`),
  "recaptcha-enterprise": script(`
    window.grecaptcha = { enterprise: {
      ready: function (cb) { cb(); },
      execute: function (key, o) {
        window.bpFake = { sitekey: key, action: o.action };
        return Promise.resolve("cy-recaptcha-enterprise-token");
      }
    } };`),
  hcaptcha: script(`
    window.hcaptcha = {
      render: function (el, o) {
        window.bpFake = { sitekey: o.sitekey };
        var t = document.createElement("textarea");
        t.name = "h-captcha-response";
        t.style.display = "none";
        t.value = "cy-hcaptcha-token";
        el.appendChild(t);
      }
    };
    window[new URL(document.currentScript.src).searchParams.get("onload")]();`),
};

beforeEach(() => {
  cy.intercept("GET", "https://challenges.cloudflare.com/turnstile/v0/api.js*", FAKES.turnstile);
  cy.intercept("GET", "https://www.google.com/recaptcha/api.js*", FAKES["recaptcha-v3"]);
  cy.intercept("GET", "https://www.google.com/recaptcha/enterprise.js*", FAKES["recaptcha-enterprise"]);
  cy.intercept("GET", "https://js.hcaptcha.com/1/api.js*", FAKES.hcaptcha);
  cy.intercept("GET", `${CALLBACK}*`, {
    statusCode: 200,
    headers: { "content-type": "text/html" },
    body: "<html><body><h1>signed in</h1></body></html>",
  }).as("callback");
});

function signIn() {
  cy.get("#username").type("alice");
  cy.get("#password").type(PASSWORD, { log: false });
  cy.get("#kc-login").click();
}

function expectSignedIn() {
  cy.wait("@callback").its("request.url").should("contain", "code=");
}

function expectSolved(field) {
  cy.get(`input[name="${field}"]`, { timeout: 30000 }).should(($i) => expect($i.val()).to.not.be.empty);
}

describe("login form", () => {
  ["turnstile", "hcaptcha"].forEach((vendor) => {
    it(`${vendor}: renders the widget, and its token signs in`, () => {
      cy.visit(authUrl(`bp-cy-${vendor}`));
      cy.get("#kc-form-login .bp-captcha").should("exist");
      cy.window().its("bpFake.sitekey").should("eq", SITE_KEY);
      if (vendor === "turnstile") cy.window().its("bpFake.action").should("eq", "login");
      signIn();
      expectSignedIn();
    });
  });

  ["recaptcha-v3", "recaptcha-enterprise"].forEach((vendor) => {
    it(`${vendor}: fetches a token on submit, and it signs in`, () => {
      cy.visit(authUrl(`bp-cy-${vendor}`));
      signIn();
      expectSignedIn();
    });
  });

  it("altcha: solves the proof of work in the browser and signs in", () => {
    cy.visit(authUrl("bp-cy-altcha"));
    expectSolved("altcha");
    signIn();
    expectSignedIn();
  });
});

describe("registration form", () => {
  it("turnstile: the register page carries the widget, and registering works", () => {
    cy.visit(authUrl("bp-cy-turnstile"));
    cy.get("a[href*='login-actions/registration']").click();
    cy.get("#kc-register-form .bp-captcha").should("exist");
    cy.window().its("bpFake.action").should("eq", "register");
    cy.get("#firstName").type("New");
    cy.get("#lastName").type("User");
    cy.get("#email").type("new.user@example.test");
    cy.get("#username").type("new-user");
    cy.get("#password").type("a-strong-password-1", { log: false });
    cy.get("#password-confirm").type("a-strong-password-1", { log: false });
    cy.get("#kc-register-form [type=submit]").click();
    expectSignedIn();
  });
});

describe("CAPTCHA step page", () => {
  it("altcha: the bp-captcha page solves, continues, and the login completes", () => {
    cy.visit(authUrl("bp-cy-step"));
    cy.get("#kc-bp-captcha-form").should("exist");
    expectSolved("altcha");
    cy.get("#kc-bp-captcha-form [type=submit]").click();
    signIn();
    expectSignedIn();
  });
});
