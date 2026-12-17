package io.phasetwo.keycloak.botprotection.auth;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.containing;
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

import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/** The browser username/password path, driven the way a scripted attacker drives it. */
@EnabledIfSystemProperty(named = "include.integration", matches = "true")
class UsernamePasswordFormTest extends FlowTestSupport {

  static final String FLOW = "bp-browser";
  static final String WIDGET_SCRIPT = "/js/bot-protection/captcha.js?vendor=turnstile";

  @BeforeEach
  void bindFlow() {
    createFlow(FLOW, BotProtectionUsernamePasswordFormFactory.PROVIDER_ID);
    updateRealm(r -> r.setBrowserFlow(FLOW));
  }

  void setExecutionConfig(Map<String, String> config) {
    setExecutionConfig(FLOW, BotProtectionUsernamePasswordFormFactory.PROVIDER_ID, config);
  }

  HttpResponse<String> login(String password, String token) throws Exception {
    BrowserLogin browser = browser();
    HttpResponse<String> page = browser.start();
    assertEquals(200, page.statusCode(), page.body());
    Map<String, String> fields =
        token == null
            ? Map.of("username", "alice", "password", password)
            : Map.of("username", "alice", "password", password, TOKEN_FIELD, token);
    return browser.submit(page, fields);
  }

  @Test
  void loginPageLoadsWidgetAndAllowsVendorFrames() throws Exception {
    HttpResponse<String> page = browser().start();
    assertThat(page.body(), containsString("/js/bot-protection/captcha.js?vendor=turnstile"));
    assertThat(page.body(), containsString("sitekey=test-site-key"));
    String csp = page.headers().firstValue("Content-Security-Policy").orElse("");
    assertThat(csp, containsString("https://challenges.cloudflare.com"));
  }

  @Test
  void tokenlessPostWithCorrectPasswordIsBlocked() throws Exception {
    Map<String, String> labels =
        Map.of("realm", TEST_REALM, "path", "login", "verdict", "BLOCK", "reason", "MISSING");
    double before = metric("keycloak_bot_protection_verdicts_total", labels);
    HttpResponse<String> response = login(PASSWORD, null);
    assertEquals(200, response.statusCode());
    assertThat(response.body(), containsString(CAPTCHA_ERROR));
    assertThat(response.body(), containsString(WIDGET_SCRIPT));
    assertTrue(!BrowserLogin.redirectedToClient(response));
    vendor.verify(0, postRequestedFor(urlEqualTo(SITEVERIFY)));

    List<Map<String, Object>> errors = events("LOGIN_ERROR");
    assertThat(errors.get(0).get("error"), is("captcha_missing"));
    assertThat(details(errors.get(0)).get("bp_verdict"), is("BLOCK"));
    assertEquals(before + 1, metric("keycloak_bot_protection_verdicts_total", labels));
  }

  @Test
  void fakePasskeyFieldsDoNotBypassTheCaptcha() throws Exception {
    BrowserLogin browser = browser();
    HttpResponse<String> page = browser.start();
    HttpResponse<String> response =
        browser.submit(
            page, Map.of("username", "alice", "password", PASSWORD, "authenticatorData", "x"));
    assertEquals(200, response.statusCode());
    assertTrue(!BrowserLogin.redirectedToClient(response));
    assertThat(events("LOGIN_ERROR").get(0).get("error"), is("captcha_missing"));
  }

  @Test
  void blockedAttemptsDoNotCountTowardLockout() throws Exception {
    for (int i = 0; i < 4; i++) login("wrong-password", null);
    assertEquals(0, bruteForceFailures());
    vendorAccepts();
    assertTrue(BrowserLogin.redirectedToClient(login(PASSWORD, "tok")));
  }

  @Test
  void validTokenAndPasswordLogsIn() throws Exception {
    vendorAccepts();
    Map<String, String> labels =
        Map.of("realm", TEST_REALM, "vendor", "turnstile", "status", "VALID");
    double timedBefore = metric("keycloak_bot_protection_verify_seconds_count", labels);
    HttpResponse<String> response = login(PASSWORD, "tok");
    assertTrue(BrowserLogin.redirectedToClient(response), "expected redirect, got " + response);
    vendor.verify(
        postRequestedFor(urlEqualTo(SITEVERIFY))
            .withRequestBody(containing("secret=test-secret"))
            .withRequestBody(containing("response=tok")));
    Map<String, String> details = details(events("LOGIN").get(0));
    assertThat(details.get("bp_verdict"), is("PASS"));
    assertThat(details.get("bp_vendor"), is("turnstile"));
    assertEquals(timedBefore + 1, metric("keycloak_bot_protection_verify_seconds_count", labels));
  }

  @Test
  void validTokenWithWrongPasswordFailsAsUsual() throws Exception {
    vendorAccepts();
    HttpResponse<String> response = login("wrong-password", "tok");
    assertEquals(200, response.statusCode());
    assertThat(response.body(), not(containsString(CAPTCHA_ERROR)));
    assertThat(events("LOGIN_ERROR").get(0).get("error"), is("invalid_user_credentials"));
    assertEquals(1, bruteForceFailures());
    assertThat(response.body(), containsString(WIDGET_SCRIPT));
  }

  @Test
  void retryAfterWrongPasswordLogsInFromTheReRenderedForm() throws Exception {
    vendorAccepts();
    BrowserLogin browser = browser();
    HttpResponse<String> retry =
        browser.submit(
            browser.start(),
            Map.of("username", "alice", "password", "wrong-password", TOKEN_FIELD, "tok"));
    assertEquals(200, retry.statusCode());
    assertThat(retry.body(), containsString(WIDGET_SCRIPT));
    String csp = retry.headers().firstValue("Content-Security-Policy").orElse("");
    assertThat(csp, containsString("https://challenges.cloudflare.com"));

    HttpResponse<String> done =
        browser.submit(
            retry, Map.of("username", "alice", "password", PASSWORD, TOKEN_FIELD, "tok"));
    assertTrue(BrowserLogin.redirectedToClient(done), "expected redirect, got " + done);
  }

  @Test
  void unknownUserReRenderKeepsTheWidget() throws Exception {
    vendorAccepts();
    BrowserLogin browser = browser();
    HttpResponse<String> response =
        browser.submit(
            browser.start(),
            Map.of("username", "nobody", "password", PASSWORD, TOKEN_FIELD, "tok"));
    assertEquals(200, response.statusCode());
    assertThat(events("LOGIN_ERROR").get(0).get("error"), is("user_not_found"));
    assertThat(response.body(), containsString(WIDGET_SCRIPT));
  }

  @Test
  void rejectedTokenIsBlocked() throws Exception {
    vendor.stubFor(
        post(urlEqualTo(SITEVERIFY))
            .willReturn(
                okJson("{\"success\":false,\"error-codes\":[\"invalid-input-response\"]}")));
    HttpResponse<String> response = login(PASSWORD, "forged");
    assertEquals(200, response.statusCode());
    assertTrue(!BrowserLogin.redirectedToClient(response));
    assertThat(events("LOGIN_ERROR").get(0).get("error"), is("captcha_invalid"));
  }

  @Test
  void vendorOutageIsFlaggedAndLoginContinues() throws Exception {
    vendor.stubFor(post(urlEqualTo(SITEVERIFY)).willReturn(aResponse().withStatus(503)));
    HttpResponse<String> response = login(PASSWORD, "tok");
    assertTrue(BrowserLogin.redirectedToClient(response), "expected redirect, got " + response);
    Map<String, String> details = details(events("LOGIN").get(0));
    assertThat(details.get("bp_verdict"), is("FLAG"));
    assertThat(details.get("bp_reason"), is("VENDOR_ERROR"));
  }

  @Test
  void monitorModeLetsTokenlessLoginThroughAndRecordsIt() throws Exception {
    setExecutionConfig(Map.of(ExecutionConfig.MODE, "monitor"));
    HttpResponse<String> response = login(PASSWORD, null);
    assertTrue(BrowserLogin.redirectedToClient(response), "expected redirect, got " + response);
    Map<String, String> details = details(events("LOGIN").get(0));
    assertThat(details.get("bp_verdict"), is("FLAG"));
    assertThat(details.get("bp_would_block"), is("true"));
    assertThat(details.get("bp_mode"), is("MONITOR"));
  }

  @Test
  void missingVendorConfigFailsClosed() throws Exception {
    deleteVendorConfig();
    HttpResponse<String> page = browser().start();
    assertEquals(503, page.statusCode());
    assertThat(page.body(), containsString("temporarily unavailable"));
    assertThat(page.body(), not(containsString("login-actions/authenticate")));
  }

  @Test
  void missingVendorConfigFailsClosedInMonitorModeToo() throws Exception {
    setExecutionConfig(Map.of(ExecutionConfig.MODE, "monitor"));
    deleteVendorConfig();
    assertEquals(503, browser().start().statusCode());
  }
}
