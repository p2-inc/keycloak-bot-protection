package io.phasetwo.keycloak.botprotection.auth;

import static com.github.tomakehurst.wiremock.client.WireMock.containing;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.restassured.http.ContentType;
import io.restassured.path.json.JsonPath;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/** reCAPTCHA v3, hCaptcha and ALTCHA end to end through the username/password form. */
@EnabledIfSystemProperty(named = "include.integration", matches = "true")
class VendorsTest extends FlowTestSupport {

  static final String FLOW = "bp-vendors";

  @BeforeEach
  void bindFlow() {
    createFlow(FLOW, BotProtectionUsernamePasswordFormFactory.PROVIDER_ID);
    updateRealm(r -> r.setBrowserFlow(FLOW));
  }

  int putConfig(String vendorId, Map<String, String> config) {
    return given()
        .auth()
        .oauth2(getAdminAccessToken())
        .contentType(ContentType.JSON)
        .body(Map.of("vendor", vendorId, "config", config))
        .put(getAuthUrl() + "/admin/realms/" + TEST_REALM + "/bot-protection/config")
        .statusCode();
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
    assertEquals(204, putConfig("recaptcha-v3", Map.of("site-key", "k", "secret", "s")));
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
    assertEquals(204, putConfig("recaptcha-v3", Map.of("site-key", "k", "secret", "s")));
    vendor.stubFor(
        post(urlEqualTo("/recaptcha-v3/siteverify"))
            .willReturn(okJson("{\"success\":true,\"score\":0.9,\"action\":\"register\"}")));
    assertFalse(
        BrowserLogin.redirectedToClient(login("recaptcha-v3", "g-recaptcha-response", "tok")));
    assertThat(events("LOGIN_ERROR").get(0).get("error"), is("captcha_mismatch"));
  }

  @Test
  void hcaptcha() throws Exception {
    assertEquals(204, putConfig("hcaptcha", Map.of("site-key", "k", "secret", "s")));
    vendor.stubFor(
        post(urlEqualTo("/hcaptcha/siteverify")).willReturn(okJson("{\"success\":true}")));

    assertFalse(BrowserLogin.redirectedToClient(login("hcaptcha", null, null)));
    assertTrue(BrowserLogin.redirectedToClient(login("hcaptcha", "h-captcha-response", "tok")));
    vendor.verify(
        postRequestedFor(urlEqualTo("/hcaptcha/siteverify"))
            .withRequestBody(containing("sitekey=k")));
  }

  String challengeUrl() {
    return getAuthUrl() + "/realms/" + TEST_REALM + "/bot-protection/altcha/challenge";
  }

  /** Fetches a challenge and solves it as the widget does. */
  String solveAltcha(String action) throws Exception {
    JsonPath c =
        given()
            .queryParam("action", action)
            .get(challengeUrl())
            .then()
            .statusCode(200)
            .extract()
            .jsonPath();
    String salt = c.getString("salt");
    String challenge = c.getString("challenge");
    int max = c.getInt("maxnumber");
    MessageDigest sha = MessageDigest.getInstance("SHA-256");
    for (int n = 0; n <= max; n++) {
      String hash =
          HexFormat.of().formatHex(sha.digest((salt + n).getBytes(StandardCharsets.UTF_8)));
      if (hash.equals(challenge)) {
        String json =
            String.format(
                "{\"algorithm\":\"SHA-256\",\"challenge\":\"%s\",\"number\":%d,\"salt\":\"%s\","
                    + "\"signature\":\"%s\"}",
                challenge, n, salt, c.getString("signature"));
        return Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));
      }
    }
    throw new AssertionError("challenge not solvable");
  }

  @Test
  void altchaGeneratesItsKeyAndAcceptsEachSolutionOnce() throws Exception {
    assertEquals(204, putConfig("altcha", Map.of()));
    String masked =
        given()
            .auth()
            .oauth2(getAdminAccessToken())
            .get(getAuthUrl() + "/admin/realms/" + TEST_REALM + "/bot-protection/config")
            .jsonPath()
            .getString("config.hmac-key");
    assertEquals("**secret**", masked);

    HttpResponse<String> page = browser().start();
    assertThat(page.body(), containsString("challenge=%2Fauth%2Frealms%2F" + TEST_REALM));

    assertFalse(BrowserLogin.redirectedToClient(login("altcha", null, null)));
    String token = solveAltcha("login");
    assertTrue(BrowserLogin.redirectedToClient(login("altcha", "altcha", token)));
    // The same solution from another browser is a replay.
    assertFalse(BrowserLogin.redirectedToClient(login("altcha", "altcha", token)));
    assertThat(events("LOGIN_ERROR").get(0).get("error"), is("captcha_invalid"));
  }

  @Test
  void altchaSolutionForAnotherActionIsBlocked() throws Exception {
    assertEquals(204, putConfig("altcha", Map.of()));
    assertFalse(
        BrowserLogin.redirectedToClient(login("altcha", "altcha", solveAltcha("register"))));
    assertThat(events("LOGIN_ERROR").get(0).get("error"), is("captcha_mismatch"));
  }

  @Test
  void altchaChallengeEndpointIsClosedForOtherVendors() {
    // FlowTestSupport configures Turnstile.
    given().get(challengeUrl()).then().statusCode(404);
  }
}
