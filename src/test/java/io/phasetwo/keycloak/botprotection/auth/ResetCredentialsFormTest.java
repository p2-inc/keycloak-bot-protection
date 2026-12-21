package io.phasetwo.keycloak.botprotection.auth;

import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import jakarta.mail.internet.MimeMessage;
import java.net.URI;
import java.net.http.HttpResponse;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.keycloak.representations.idm.RealmRepresentation;

/**
 * The forgot-password (Choose User) form with the CAPTCHA inline, in a reset-credentials flow that
 * sends real email.
 */
@EnabledIfSystemProperty(named = "include.integration", matches = "true")
class ResetCredentialsFormTest extends FlowTestSupport {

  static final String RESET = "bp-reset-form";
  static final String USERNAME_FIRST = "bp-reset-username-first";
  static final String EMAIL_SENT = "You should receive an email shortly";
  static final String RESET_FORM = "kc-reset-password-form";

  @Override
  void customizeRealm(RealmRepresentation rep) {
    rep.setResetPasswordAllowed(true);
    rep.setSmtpServer(
        Map.of(
            "host", "host.testcontainers.internal",
            "port", Integer.toString(mail.getSmtp().getPort()),
            "from", "noreply@example.test"));
  }

  @BeforeEach
  void bindResetFlow() throws Exception {
    mail.purgeEmailFromAllMailboxes();
    createFlow(
        RESET,
        BotProtectionResetCredentialsFormFactory.PROVIDER_ID,
        SendThrottleAuthenticatorFactory.PROVIDER_ID,
        "reset-credential-email",
        "reset-password");
    updateRealm(r -> r.setResetCredentialsFlow(RESET));
  }

  /** Opens the forgot-password page from the login page in a fresh browser. */
  HttpResponse<String> openResetForm(BrowserLogin browser) throws Exception {
    HttpResponse<String> page = browser.follow(browser.start(), "login-actions/reset-credentials");
    assertEquals(200, page.statusCode(), page.body());
    return page;
  }

  HttpResponse<String> submit(
      BrowserLogin browser, HttpResponse<String> page, String username, String token)
      throws Exception {
    Map<String, String> fields = new HashMap<>(Map.of("username", username));
    if (token != null) fields.put(TOKEN_FIELD, token);
    HttpResponse<String> response = browser.submit(page, fields);
    if (response.statusCode() == 302) {
      response = browser.open(URI.create(response.headers().firstValue("Location").orElseThrow()));
    }
    return response;
  }

  static void assertCarriesWidget(HttpResponse<String> page) {
    assertThat(page.body(), containsString(RESET_FORM));
    assertThat(page.body(), containsString("captcha.js?vendor=turnstile"));
    assertThat(page.body(), containsString("action=reset"));
  }

  int emails() {
    return mail.getReceivedMessages().length;
  }

  List<Map<String, Object>> resetErrors(String error) {
    return events("RESET_PASSWORD_ERROR").stream()
        .filter(e -> error.equals(e.get("error")))
        .toList();
  }

  @Test
  void resetFormCarriesTheWidget() throws Exception {
    assertCarriesWidget(openResetForm(browser()));
  }

  @Test
  void tokenlessSubmissionIsBlockedBeforeTheUserLookup() throws Exception {
    Map<String, String> labels =
        Map.of("realm", TEST_REALM, "path", "reset", "verdict", "BLOCK", "reason", "MISSING");
    double before = metric("keycloak_bot_protection_verdicts_total", labels);
    for (String username : List.of("alice", "nobody")) {
      BrowserLogin browser = browser();
      HttpResponse<String> blocked = submit(browser, openResetForm(browser), username, null);
      assertEquals(200, blocked.statusCode());
      assertThat(blocked.body(), containsString(CAPTCHA_ERROR));
      assertThat(blocked.body(), not(containsString(EMAIL_SENT)));
      // The re-rendered form carries a fresh widget, so the next attempt can succeed.
      assertCarriesWidget(blocked);
    }
    assertEquals(0, emails());
    vendor.verify(0, postRequestedFor(urlEqualTo(SITEVERIFY)));
    assertEquals(2, resetErrors("captcha_missing").size());
    // Choose User never ran: it records unknown usernames as user_not_found.
    assertEquals(0, resetErrors("user_not_found").size());
    assertEquals(before + 2, metric("keycloak_bot_protection_verdicts_total", labels));
  }

  @Test
  void invalidTokenIsBlocked() throws Exception {
    vendor.stubFor(
        post(urlEqualTo(SITEVERIFY))
            .willReturn(
                okJson("{\"success\":false,\"error-codes\":[\"invalid-input-response\"]}")));
    BrowserLogin browser = browser();
    HttpResponse<String> blocked = submit(browser, openResetForm(browser), "alice", "forged");
    assertThat(blocked.body(), containsString(CAPTCHA_ERROR));
    assertCarriesWidget(blocked);
    assertEquals(0, emails());
    assertThat(resetErrors("captcha_invalid").size(), is(1));
  }

  @Test
  void validTokenSendsTheResetEmailAndTheLinkWorks() throws Exception {
    vendorAccepts();
    BrowserLogin browser = browser();
    HttpResponse<String> sent = submit(browser, openResetForm(browser), "alice", "tok");
    assertThat(sent.body(), containsString(EMAIL_SENT));
    assertEquals(1, emails());
    Map<String, String> details = details(events("SEND_RESET_PASSWORD").get(0));
    assertThat(details.get("bp_verdict"), is("PASS"));

    // The return trip through the emailed link skips Choose User, so it asks for no CAPTCHA, even
    // after the vendor configuration is gone: the user is already known.
    deleteVendorConfig();
    String link = SendThrottleTest.resetLink((MimeMessage) mail.getReceivedMessages()[0]);
    HttpResponse<String> page = browser().open(URI.create(link));
    assertEquals(200, page.statusCode(), page.body());
    assertThat(page.body(), containsString("password-new"));
  }

  @Test
  void blockedAttemptCanBeRetriedOnTheSamePage() throws Exception {
    BrowserLogin browser = browser();
    HttpResponse<String> blocked = submit(browser, openResetForm(browser), "alice", null);
    assertThat(blocked.body(), containsString(CAPTCHA_ERROR));
    vendorAccepts();
    HttpResponse<String> sent = submit(browser, blocked, "alice", "tok");
    assertThat(sent.body(), containsString(EMAIL_SENT));
    assertEquals(1, emails());
  }

  @Test
  void missingConfigFailsClosed() throws Exception {
    deleteVendorConfig();
    BrowserLogin browser = browser();
    HttpResponse<String> page = browser.follow(browser.start(), "login-actions/reset-credentials");
    assertEquals(503, page.statusCode());
    assertThat(page.body(), not(containsString(RESET_FORM)));
    assertEquals(0, emails());
  }

  /** Forgot password from the password step of a username-first flow: the user is already set. */
  HttpResponse<String> openResetFormForKnownUser(BrowserLogin browser) throws Exception {
    createFlow(USERNAME_FIRST, "auth-username-form", "auth-password-form");
    updateRealm(r -> r.setBrowserFlow(USERNAME_FIRST));
    HttpResponse<String> passwordPage =
        browser.submit(browser.start(), Map.of("username", "alice"));
    assertEquals(200, passwordPage.statusCode(), passwordPage.body());
    assertThat(passwordPage.body(), containsString("name=\"password\""));
    HttpResponse<String> page = browser.follow(passwordPage, "login-actions/reset-credentials");
    assertEquals(200, page.statusCode(), page.body());
    return page;
  }

  @Test
  void knownUserStillGetsTheCaptcha() throws Exception {
    BrowserLogin browser = browser();
    HttpResponse<String> page = openResetFormForKnownUser(browser);
    assertCarriesWidget(page);

    HttpResponse<String> blocked = submit(browser, page, "alice", null);
    assertThat(blocked.body(), containsString(CAPTCHA_ERROR));
    assertCarriesWidget(blocked);
    assertEquals(0, emails());

    vendorAccepts();
    HttpResponse<String> sent = submit(browser, blocked, "alice", "tok");
    assertThat(sent.body(), containsString(EMAIL_SENT));
    assertEquals(1, emails());
  }

  @Test
  void knownUserWithoutConfigFailsClosedAtSubmission() throws Exception {
    BrowserLogin browser = browser();
    deleteVendorConfig();
    // The page renders, since Choose User may skip itself for a known user, but nothing is sent.
    HttpResponse<String> page = openResetFormForKnownUser(browser);
    assertThat(page.body(), containsString(RESET_FORM));
    assertThat(page.body(), not(containsString("captcha.js")));
    HttpResponse<String> response = browser.submit(page, Map.of("username", "alice"));
    assertEquals(503, response.statusCode());
    assertEquals(0, emails());
    assertTrue(resetErrors("captcha_not_configured").size() >= 1);
  }
}
