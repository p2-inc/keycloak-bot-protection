package io.phasetwo.keycloak.botprotection.auth;

import static com.github.tomakehurst.wiremock.client.WireMock.containing;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.http.HttpResponse;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/** reCAPTCHA v3 and hCaptcha end to end through the username/password form (ALTCHA: AltchaTest). */
@EnabledIfSystemProperty(named = "include.integration", matches = "true")
class VendorsTest extends FlowTestSupport {

  static final String FLOW = "bp-vendors";

  @BeforeEach
  void bindFlow() {
    createFlow(FLOW, BotProtectionUsernamePasswordFormFactory.PROVIDER_ID);
    updateRealm(r -> r.setBrowserFlow(FLOW));
  }

  /** Loads the login page, checks the widget loader, and submits the given token field. */
  HttpResponse<String> login(String vendorId, String field, String token) throws Exception {
    BrowserLogin browser = browser();
    HttpResponse<String> page = browser.start();
    assertThat(page.body(), containsString("captcha.js?vendor=" + vendorId));
    Map<String, String> fields = new LinkedHashMap<>();
    fields.put("username", "alice");
    fields.put("password", PASSWORD);
    if (token != null) fields.put(field, token);
    return browser.submit(page, fields);
  }

  @Test
  void recaptchaV3() throws Exception {
    assertEquals(204, putVendorConfig("recaptcha-v3", Map.of("site-key", "k", "secret", "s")));
    vendor.stubFor(
        post(urlEqualTo("/recaptcha-v3/siteverify"))
            .willReturn(okJson("{\"success\":true,\"score\":0.9,\"action\":\"login\"}")));

    assertFalse(BrowserLogin.redirectedToClient(login("recaptcha-v3", null, null)));
    assertTrue(
        BrowserLogin.redirectedToClient(login("recaptcha-v3", "g-recaptcha-response", "tok")));
    vendor.verify(
        postRequestedFor(urlEqualTo("/recaptcha-v3/siteverify"))
            .withRequestBody(containing("response=tok")));
    assertThat(details(events("LOGIN").get(0)).get("bp_score"), is("0.9"));
  }

  @Test
  void recaptchaV3WrongActionIsBlocked() throws Exception {
    assertEquals(204, putVendorConfig("recaptcha-v3", Map.of("site-key", "k", "secret", "s")));
    vendor.stubFor(
        post(urlEqualTo("/recaptcha-v3/siteverify"))
            .willReturn(okJson("{\"success\":true,\"score\":0.9,\"action\":\"register\"}")));
    assertFalse(
        BrowserLogin.redirectedToClient(login("recaptcha-v3", "g-recaptcha-response", "tok")));
    assertThat(events("LOGIN_ERROR").get(0).get("error"), is("captcha_mismatch"));
  }

  @Test
  void hcaptcha() throws Exception {
    assertEquals(204, putVendorConfig("hcaptcha", Map.of("site-key", "k", "secret", "s")));
    vendor.stubFor(
        post(urlEqualTo("/hcaptcha/siteverify")).willReturn(okJson("{\"success\":true}")));

    assertFalse(BrowserLogin.redirectedToClient(login("hcaptcha", null, null)));
    assertTrue(BrowserLogin.redirectedToClient(login("hcaptcha", "h-captcha-response", "tok")));
    vendor.verify(
        postRequestedFor(urlEqualTo("/hcaptcha/siteverify"))
            .withRequestBody(containing("sitekey=k")));
  }
}
