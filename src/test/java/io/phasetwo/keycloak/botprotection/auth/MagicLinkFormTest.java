package io.phasetwo.keycloak.botprotection.auth;

import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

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
 * The keycloak-magic-link Magic Link form with the CAPTCHA inline, against a real SMTP server. The
 * integration-tests profile puts keycloak-magic-link into the test server only; with {@code
 * -Dinclude.magic-link=false} the not-installed path is tested instead.
 */
@EnabledIfSystemProperty(named = "include.integration", matches = "true")
class MagicLinkFormTest extends FlowTestSupport {

  static final String FLOW = "bp-magic-link";
  static final String CHECK_EMAIL = "Check your email";

  @Override
  void customizeRealm(RealmRepresentation rep) {
    rep.setLoginWithEmailAllowed(true);
    rep.setSmtpServer(
        Map.of(
            "host", "host.testcontainers.internal",
            "port", Integer.toString(mail.getSmtp().getPort()),
            "from", "noreply@example.test"));
  }

  @BeforeEach
  void purgeMail() throws Exception {
    mail.purgeEmailFromAllMailboxes();
  }

  void bindFlow(String... providers) {
    createFlow(FLOW, providers);
    updateRealm(r -> r.setBrowserFlow(FLOW));
  }

  HttpResponse<String> submit(
      BrowserLogin browser, HttpResponse<String> page, String username, String token)
      throws Exception {
    Map<String, String> fields = new HashMap<>(Map.of("username", username));
    if (token != null) fields.put(TOKEN_FIELD, token);
    return browser.submit(page, fields);
  }

  static void assertCarriesWidget(HttpResponse<String> page) {
    assertThat(page.body(), containsString("name=\"username\""));
    assertThat(page.body(), containsString("captcha.js?vendor=turnstile"));
    assertThat(page.body(), containsString("action=magic-link"));
  }

  int emails() {
    return mail.getReceivedMessages().length;
  }

  List<Map<String, Object>> loginErrors(String error) {
    return events("LOGIN_ERROR").stream().filter(e -> error.equals(e.get("error"))).toList();
  }

  @Test
  void tokenlessSubmissionSendsNothing() throws Exception {
    assumeTrue(MAGIC_LINK_INSTALLED, "keycloak-magic-link is not in the test server");
    bindFlow(BotProtectionMagicLinkFormFactory.PROVIDER_ID);
    Map<String, String> labels =
        Map.of("realm", TEST_REALM, "path", "magic-link", "verdict", "BLOCK", "reason", "MISSING");
    double before = metric("keycloak_bot_protection_verdicts_total", labels);
    for (String username : List.of("alice@example.test", "nobody@example.test")) {
      BrowserLogin browser = browser();
      HttpResponse<String> page = browser.start();
      assertEquals(200, page.statusCode(), page.body());
      assertCarriesWidget(page);
      HttpResponse<String> blocked = submit(browser, page, username, null);
      assertEquals(200, blocked.statusCode());
      assertThat(blocked.body(), containsString(CAPTCHA_ERROR));
      assertThat(blocked.body(), not(containsString(CHECK_EMAIL)));
      assertCarriesWidget(blocked);
    }
    assertEquals(0, emails());
    vendor.verify(0, postRequestedFor(urlEqualTo(SITEVERIFY)));
    assertEquals(2, loginErrors("captcha_missing").size());
    assertEquals(before + 2, metric("keycloak_bot_protection_verdicts_total", labels));
  }

  @Test
  void validTokenSendsTheMagicLinkAndTheLinkSignsIn() throws Exception {
    assumeTrue(MAGIC_LINK_INSTALLED, "keycloak-magic-link is not in the test server");
    bindFlow(BotProtectionMagicLinkFormFactory.PROVIDER_ID);
    BrowserLogin browser = browser();
    HttpResponse<String> blocked = submit(browser, browser.start(), "alice@example.test", null);
    assertThat(blocked.body(), containsString(CAPTCHA_ERROR));
    vendorAccepts();
    HttpResponse<String> sent = submit(browser, blocked, "alice@example.test", "tok");
    assertEquals(200, sent.statusCode(), sent.body());
    assertThat(sent.body(), containsString(CHECK_EMAIL));
    assertEquals(1, emails());

    String link = SendThrottleTest.resetLink((MimeMessage) mail.getReceivedMessages()[0]);
    HttpResponse<String> done = browser.open(URI.create(link));
    assertTrue(BrowserLogin.redirectedToClient(done), "expected redirect, got " + done.body());
  }

  @Test
  void usernameFromAnUncheckedEarlierStepStillNeedsTheCaptcha() throws Exception {
    assumeTrue(MAGIC_LINK_INSTALLED, "keycloak-magic-link is not in the test server");
    // Keycloak's plain Username Form sets the attempted username, which the magic-link form would
    // otherwise use to send at once.
    bindFlow("auth-username-form", BotProtectionMagicLinkFormFactory.PROVIDER_ID);
    BrowserLogin browser = browser();
    HttpResponse<String> page = browser.submit(browser.start(), Map.of("username", "alice"));
    assertEquals(200, page.statusCode(), page.body());
    assertCarriesWidget(page);
    assertEquals(0, emails());

    HttpResponse<String> blocked = browser.submit(page, Map.of());
    assertThat(blocked.body(), containsString(CAPTCHA_ERROR));
    assertCarriesWidget(blocked);
    assertEquals(0, emails());

    vendorAccepts();
    HttpResponse<String> sent = browser.submit(blocked, Map.of(TOKEN_FIELD, "tok"));
    assertThat(sent.body(), containsString(CHECK_EMAIL));
    assertEquals(1, emails());
  }

  @Test
  void usernameFromACaptchaCheckedEarlierStepSendsAtOnce() throws Exception {
    assumeTrue(MAGIC_LINK_INSTALLED, "keycloak-magic-link is not in the test server");
    bindFlow(
        BotProtectionUsernameFormFactory.PROVIDER_ID,
        BotProtectionMagicLinkFormFactory.PROVIDER_ID);
    vendorAccepts();
    BrowserLogin browser = browser();
    HttpResponse<String> sent =
        browser.submit(browser.start(), Map.of("username", "alice", TOKEN_FIELD, "tok"));
    assertEquals(200, sent.statusCode(), sent.body());
    assertThat(sent.body(), containsString(CHECK_EMAIL));
    assertEquals(1, emails());
    vendor.verify(1, postRequestedFor(urlEqualTo(SITEVERIFY)));
  }

  /** Opens the waiting page's own URL again, as a browser refresh does. */
  static HttpResponse<String> refresh(BrowserLogin browser, HttpResponse<String> page)
      throws Exception {
    return browser.open(page.uri().resolve(BrowserLogin.formAction(page.body())));
  }

  @Test
  void refreshAfterASendDoesNotSendAgain() throws Exception {
    assumeTrue(MAGIC_LINK_INSTALLED, "keycloak-magic-link is not in the test server");
    bindFlow(
        BotProtectionUsernameFormFactory.PROVIDER_ID,
        BotProtectionMagicLinkFormFactory.PROVIDER_ID);
    vendorAccepts();
    BrowserLogin browser = browser();
    HttpResponse<String> sent =
        browser.submit(browser.start(), Map.of("username", "alice", TOKEN_FIELD, "tok"));
    assertThat(sent.body(), containsString(CHECK_EMAIL));
    assertEquals(1, emails());

    for (int i = 0; i < 2; i++) {
      HttpResponse<String> again = refresh(browser, sent);
      assertEquals(200, again.statusCode(), again.body());
      assertThat(again.body(), not(containsString(CHECK_EMAIL)));
      assertCarriesWidget(again);
    }
    assertEquals(1, emails());
  }

  @Test
  void resendNeedsANewCaptcha() throws Exception {
    assumeTrue(MAGIC_LINK_INSTALLED, "keycloak-magic-link is not in the test server");
    bindFlow(BotProtectionMagicLinkFormFactory.PROVIDER_ID);
    vendorAccepts();
    BrowserLogin browser = browser();
    HttpResponse<String> sent = submit(browser, browser.start(), "alice@example.test", "tok");
    assertThat(sent.body(), containsString(CHECK_EMAIL));
    // The waiting page carries the widget, which captcha.js puts in its Resend form.
    assertThat(sent.body(), containsString("captcha.js?vendor=turnstile"));
    assertEquals(1, emails());

    // Resend with a token from the waiting page sends again.
    HttpResponse<String> resent = browser.submit(sent, Map.of(TOKEN_FIELD, "tok"));
    assertEquals(200, resent.statusCode(), resent.body());
    assertThat(resent.body(), containsString(CHECK_EMAIL));
    assertEquals(2, emails());

    // Resend without a token: not sent; back to the username form with the widget, from where the
    // link can be requested again.
    HttpResponse<String> blocked = browser.submit(resent, Map.of());
    assertThat(blocked.body(), containsString(CAPTCHA_ERROR));
    assertCarriesWidget(blocked);
    assertEquals(2, emails());
    HttpResponse<String> again = submit(browser, blocked, "alice@example.test", "tok");
    assertThat(again.body(), containsString(CHECK_EMAIL));
    assertEquals(3, emails());
  }

  @Test
  void captchaStepAllowsOneSendForTheUsernameEnteredAfterIt() throws Exception {
    assumeTrue(MAGIC_LINK_INSTALLED, "keycloak-magic-link is not in the test server");
    bindFlow(
        CaptchaStepAuthenticatorFactory.PROVIDER_ID,
        "auth-username-form",
        BotProtectionMagicLinkFormFactory.PROVIDER_ID);
    vendorAccepts();
    BrowserLogin browser = browser();
    HttpResponse<String> usernamePage =
        browser.submit(browser.start(), Map.of(TOKEN_FIELD, "tok", "continue", "Continue"));
    HttpResponse<String> sent = browser.submit(usernamePage, Map.of("username", "alice"));
    assertThat(sent.body(), containsString(CHECK_EMAIL));
    assertEquals(1, emails());
    HttpResponse<String> again = refresh(browser, sent);
    assertCarriesWidget(again);
    assertEquals(1, emails());
  }

  @Test
  void missingVendorConfigFailsClosed() throws Exception {
    assumeTrue(MAGIC_LINK_INSTALLED, "keycloak-magic-link is not in the test server");
    bindFlow(BotProtectionMagicLinkFormFactory.PROVIDER_ID);
    deleteVendorConfig();
    HttpResponse<String> page = browser().start();
    assertEquals(503, page.statusCode());
    assertThat(page.body(), not(containsString("name=\"username\"")));
    assertEquals(0, emails());
  }

  @Test
  void withoutMagicLinkInstalledTheStepFailsClosed() throws Exception {
    assumeFalse(MAGIC_LINK_INSTALLED, "keycloak-magic-link is in the test server");
    bindFlow(BotProtectionMagicLinkFormFactory.PROVIDER_ID);
    HttpResponse<String> page = browser().start();
    assertEquals(503, page.statusCode());
    assertThat(page.body(), not(containsString("name=\"username\"")));
    assertThat(loginErrors(UnavailableStep.EVENT_ERROR).size(), is(1));
  }
}
