package io.phasetwo.keycloak.botprotection.auth;

import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.http.HttpResponse;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.keycloak.representations.idm.RealmRepresentation;

/** The standalone CAPTCHA page, in front of the login form and in the reset-credentials flow. */
@EnabledIfSystemProperty(named = "include.integration", matches = "true")
class CaptchaStepTest extends FlowTestSupport {

  static final String BROWSER = "bp-step-browser";
  static final String RESET = "bp-step-reset";

  @Override
  void customizeRealm(RealmRepresentation rep) {
    rep.setResetPasswordAllowed(true);
  }

  void protectBrowserFlow() {
    createFlow(BROWSER, CaptchaStepAuthenticatorFactory.PROVIDER_ID, "auth-username-password-form");
    updateRealm(r -> r.setBrowserFlow(BROWSER));
  }

  @Test
  void stepPageCarriesWidgetAndBlocksTokenlessSubmission() throws Exception {
    protectBrowserFlow();
    BrowserLogin browser = browser();
    HttpResponse<String> page = browser.start();
    assertEquals(200, page.statusCode());
    assertThat(page.body(), containsString("kc-bp-captcha-form"));
    assertThat(page.body(), containsString("captcha.js?vendor=turnstile"));
    assertThat(page.body(), containsString("action=verify"));

    HttpResponse<String> again = browser.submit(page, Map.of("continue", "Continue"));
    assertEquals(200, again.statusCode());
    assertThat(again.body(), containsString(CAPTCHA_ERROR));
    assertThat(again.body(), containsString("kc-bp-captcha-form"));
    vendor.verify(0, postRequestedFor(urlEqualTo(SITEVERIFY)));
  }

  @Test
  void validTokenContinuesToTheNextStep() throws Exception {
    protectBrowserFlow();
    vendorAccepts();
    BrowserLogin browser = browser();
    HttpResponse<String> loginPage =
        browser.submit(browser.start(), Map.of(TOKEN_FIELD, "tok", "continue", "Continue"));
    assertEquals(200, loginPage.statusCode());
    assertThat(loginPage.body(), containsString("name=\"password\""));
    assertThat(loginPage.body(), not(containsString("kc-bp-captcha-form")));
    HttpResponse<String> done =
        browser.submit(loginPage, Map.of("username", "alice", "password", PASSWORD));
    assertTrue(BrowserLogin.redirectedToClient(done), "expected redirect, got " + done);
  }

  @Test
  void missingConfigFailsClosed() throws Exception {
    protectBrowserFlow();
    deleteVendorConfig();
    HttpResponse<String> page = browser().start();
    assertEquals(503, page.statusCode());
    assertThat(page.body(), not(containsString("kc-bp-captcha-form")));
  }

  @Test
  void resetCredentialsAsksForCaptchaBeforeChoosingUser() throws Exception {
    createFlow(
        RESET,
        CaptchaStepAuthenticatorFactory.PROVIDER_ID,
        "reset-credentials-choose-user",
        "reset-credential-email",
        "reset-password");
    updateRealm(r -> r.setResetCredentialsFlow(RESET));

    BrowserLogin browser = browser();
    HttpResponse<String> step = browser.follow(browser.start(), "login-actions/reset-credentials");
    assertEquals(200, step.statusCode());
    assertThat(step.body(), containsString("kc-bp-captcha-form"));

    HttpResponse<String> blocked = browser.submit(step, Map.of("continue", "Continue"));
    assertThat(blocked.body(), containsString(CAPTCHA_ERROR));
    assertThat(events("RESET_PASSWORD_ERROR").get(0).get("error"), is("captcha_missing"));

    vendorAccepts();
    HttpResponse<String> chooser =
        browser.submit(blocked, Map.of(TOKEN_FIELD, "tok", "continue", "Continue"));
    assertEquals(200, chooser.statusCode());
    assertThat(chooser.body(), containsString("kc-reset-password-form"));
  }
}
