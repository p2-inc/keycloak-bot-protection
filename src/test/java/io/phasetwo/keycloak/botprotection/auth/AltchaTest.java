package io.phasetwo.keycloak.botprotection.auth;

import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.endsWith;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.restassured.http.ContentType;
import io.restassured.path.json.JsonPath;
import io.restassured.response.Response;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/** ALTCHA end to end: the challenge endpoint, signing keys, and the username/password form. */
@EnabledIfSystemProperty(named = "include.integration", matches = "true")
class AltchaTest extends FlowTestSupport {

  static final String FLOW = "bp-altcha";
  static final String LEGACY_ATTRIBUTE = "_providerConfig.bot-protection.hmac-key";

  @BeforeEach
  void bindFlow() {
    createFlow(FLOW, BotProtectionUsernamePasswordFormFactory.PROVIDER_ID);
    updateRealm(r -> r.setBrowserFlow(FLOW));
  }

  String challengeUrl() {
    return getAuthUrl() + "/realms/" + TEST_REALM + "/bot-protection/altcha/challenge";
  }

  Response fetch(String action) {
    var request = given();
    if (action != null) request = request.queryParam("action", action);
    return request.get(challengeUrl());
  }

  JsonPath challenge(String action) {
    return fetch(action).then().statusCode(200).extract().jsonPath();
  }

  /** Solves a challenge as the widget does. */
  static String solve(JsonPath c) throws Exception {
    return solve(c, c.getString("salt"));
  }

  /** Solves a challenge and submits it with the given salt in place of the real one. */
  static String solve(JsonPath c, String submittedSalt) throws Exception {
    String algorithm = c.getString("algorithm");
    String salt = c.getString("salt");
    String challenge = c.getString("challenge");
    int max = c.getInt("maxnumber");
    MessageDigest digest = MessageDigest.getInstance(algorithm);
    for (int n = 0; n <= max; n++) {
      String hash =
          HexFormat.of().formatHex(digest.digest((salt + n).getBytes(StandardCharsets.UTF_8)));
      if (hash.equals(challenge)) {
        String json =
            String.format(
                "{\"algorithm\":\"%s\",\"challenge\":\"%s\",\"number\":%d,\"salt\":\"%s\","
                    + "\"signature\":\"%s\"}",
                algorithm, challenge, n, submittedSalt, c.getString("signature"));
        return Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));
      }
    }
    throw new AssertionError("challenge not solvable");
  }

  HttpResponse<String> login(String token) throws Exception {
    BrowserLogin browser = browser();
    HttpResponse<String> page = browser.start();
    assertThat(page.body(), containsString("captcha.js?vendor=altcha"));
    Map<String, String> fields = new LinkedHashMap<>();
    fields.put("username", "alice");
    fields.put("password", PASSWORD);
    if (token != null) fields.put("altcha", token);
    return browser.submit(page, fields);
  }

  Map<String, String> salt(JsonPath c) {
    Map<String, String> params = new HashMap<>();
    String salt = c.getString("salt");
    for (String pair : salt.substring(salt.indexOf('?') + 1).split("&")) {
      int eq = pair.indexOf('=');
      params.put(pair.substring(0, eq), pair.substring(eq + 1));
    }
    return params;
  }

  String activeHs512Kid() {
    return given()
        .auth()
        .oauth2(getAdminAccessToken())
        .get(getAuthUrl() + "/admin/realms/" + TEST_REALM + "/keys")
        .jsonPath()
        .getString("active.HS512");
  }

  JsonPath storedConfig() {
    return given()
        .auth()
        .oauth2(getAdminAccessToken())
        .get(getAuthUrl() + "/admin/realms/" + TEST_REALM + "/bot-protection/config")
        .jsonPath();
  }

  @Test
  void needsNoKeyOfItsOwnAndAcceptsEachSolutionOnce() throws Exception {
    assertEquals(204, putVendorConfig("altcha", Map.of()));
    assertNull(storedConfig().getString("config.hmac-key"));

    HttpResponse<String> page = browser().start();
    assertThat(page.body(), containsString("challenge=%2Fauth%2Frealms%2F" + TEST_REALM));

    assertFalse(BrowserLogin.redirectedToClient(login(null)));
    String token = solve(challenge("login"));
    assertTrue(BrowserLogin.redirectedToClient(login(token)));
    // The same solution from another browser is a replay.
    assertFalse(BrowserLogin.redirectedToClient(login(token)));
    assertThat(events("LOGIN_ERROR").get(0).get("error"), is("captcha_invalid"));
  }

  @Test
  void solutionForAnotherActionIsBlocked() throws Exception {
    assertEquals(204, putVendorConfig("altcha", Map.of()));
    assertFalse(BrowserLogin.redirectedToClient(login(solve(challenge("register")))));
    assertThat(events("LOGIN_ERROR").get(0).get("error"), is("captcha_mismatch"));
  }

  @Test
  void endpointIsClosedForOtherVendors() {
    // FlowTestSupport configures Turnstile.
    fetch("login").then().statusCode(404);
  }

  @Test
  void endpointRequiresAKnownAction() {
    assertEquals(204, putVendorConfig("altcha", Map.of()));
    for (String bad : new String[] {null, "", " ", "unknown", "x".repeat(65)}) {
      Response r = fetch(bad);
      assertEquals(400, r.statusCode(), "action " + bad);
      assertEquals("invalid_action", r.jsonPath().getString("error"));
    }
    for (String known : List.of("login", "username", "reset", "verify", "register")) {
      assertEquals(known, salt(challenge(known)).get("action"));
    }
    // A step's configured action is known too.
    setExecutionConfig(
        FLOW,
        BotProtectionUsernamePasswordFormFactory.PROVIDER_ID,
        Map.of(ExecutionConfig.ACTION, "partner_login"));
    assertEquals("partner_login", salt(challenge("partner_login")).get("action"));
  }

  @Test
  void challengeIsSha512AndSignedWithTheRealmHs512Key() {
    assertEquals(204, putVendorConfig("altcha", Map.of()));
    JsonPath c = challenge("login");
    assertEquals("SHA-512", c.getString("algorithm"));
    assertEquals(128, c.getString("challenge").length());
    assertEquals(128, c.getString("signature").length());
    assertThat(c.getString("salt"), endsWith("&"));
    Map<String, String> params = salt(c);
    assertEquals("SHA-512", params.get("alg"));
    assertEquals(activeHs512Kid(), params.get("kid"));
    long expires = Long.parseLong(params.get("expires"));
    long now = System.currentTimeMillis() / 1000;
    assertTrue(expires > now && expires <= now + 600 + 5, "expires " + expires);
  }

  @Test
  void rotatingTheRealmKeyKeepsIssuedChallengesValid() throws Exception {
    assertEquals(204, putVendorConfig("altcha", Map.of()));
    JsonPath before = challenge("login");
    String oldKid = salt(before).get("kid");

    String realmId = realm().toRepresentation().getId();
    given()
        .auth()
        .oauth2(getAdminAccessToken())
        .contentType(ContentType.JSON)
        .body(
            Map.of(
                "name", "rotated-hs512",
                "providerId", "hmac-generated",
                "providerType", "org.keycloak.keys.KeyProvider",
                "parentId", realmId,
                "config",
                    Map.of(
                        "priority", List.of("1000"),
                        "algorithm", List.of("HS512"),
                        "active", List.of("true"),
                        "enabled", List.of("true"))))
        .post(getAuthUrl() + "/admin/realms/" + TEST_REALM + "/components")
        .then()
        .statusCode(201);

    String newKid = activeHs512Kid();
    assertNotEquals(oldKid, newKid);
    assertEquals(newKid, salt(challenge("login")).get("kid"));
    // The challenge signed with the now-passive key still verifies.
    assertTrue(BrowserLogin.redirectedToClient(login(solve(before))));
  }

  @Test
  void issuanceIsRateLimitedPerClientAddress() {
    assertEquals(204, putVendorConfig("altcha", Map.of("challenge-rate-limit", "2")));
    fetch("login").then().statusCode(200);
    fetch("login").then().statusCode(200);
    Response limited = fetch("login");
    assertEquals(429, limited.statusCode());
    assertEquals("60", limited.header("Retry-After"));
    assertEquals("rate_limited", limited.jsonPath().getString("error"));
  }

  @Test
  void sha256AndDifficultyAreRealmOptions() throws Exception {
    assertEquals(
        204,
        putVendorConfig(
            "altcha",
            Map.of("algorithm", "SHA-256", "max-number", "2000", "expires-seconds", "120")));
    JsonPath c = challenge("login");
    assertEquals("SHA-256", c.getString("algorithm"));
    assertEquals(2000, c.getInt("maxnumber"));
    long expires = Long.parseLong(salt(c).get("expires"));
    assertTrue(expires <= System.currentTimeMillis() / 1000 + 120 + 5);
    assertTrue(BrowserLogin.redirectedToClient(login(solve(c))));

    assertEquals(400, putVendorConfig("altcha", Map.of("algorithm", "SHA-1")));
    assertEquals(400, putVendorConfig("altcha", Map.of("max-number", "100")));
    assertEquals(400, putVendorConfig("altcha", Map.of("expires-seconds", "86400")));
  }

  /** Regression: an expiry beyond {@code Instant.MAX} used to answer 500. */
  @Test
  void oversizedExpiryIsAnOrdinaryCaptchaFailure() throws Exception {
    assertEquals(204, putVendorConfig("altcha", Map.of()));
    JsonPath c = challenge("login");
    String salt = c.getString("salt").replaceFirst("expires=\\d+", "expires=99999999999999999999");
    HttpResponse<String> response = login(solve(c, salt));
    assertEquals(200, response.statusCode());
    assertFalse(BrowserLogin.redirectedToClient(response));
    assertThat(events("LOGIN_ERROR").get(0).get("error"), is("captcha_invalid"));
  }

  /** Regression: digits moved from the number onto the end of the salt. */
  @Test
  void splicedSaltIsRejected() throws Exception {
    assertEquals(204, putVendorConfig("altcha", Map.of()));
    JsonPath c = challenge("login");
    String token = solve(c);
    String json = new String(Base64.getDecoder().decode(token), StandardCharsets.UTF_8);
    String number = json.replaceAll(".*\"number\":(\\d+).*", "$1");
    if (number.length() > 1 && number.charAt(1) != '0') {
      String spliced =
          json.replace("\"number\":" + number, "\"number\":" + number.substring(1))
              .replace(c.getString("salt"), c.getString("salt") + number.charAt(0));
      HttpResponse<String> response =
          login(Base64.getEncoder().encodeToString(spliced.getBytes(StandardCharsets.UTF_8)));
      assertFalse(BrowserLogin.redirectedToClient(response));
      assertThat(events("LOGIN_ERROR").get(0).get("error"), is("captcha_invalid"));
    }
    assertTrue(BrowserLogin.redirectedToClient(login(token)));
  }

  @Test
  void legacyHmacKeyIsRefusedAndCleanedUp() {
    assertEquals(400, putVendorConfig("altcha", Map.of("hmac-key", "x".repeat(40))));
    updateRealm(r -> r.getAttributes().put(LEGACY_ATTRIBUTE, "x".repeat(40)));
    assertEquals("x".repeat(40), realm().toRepresentation().getAttributes().get(LEGACY_ATTRIBUTE));
    assertThat(storedConfig().prettify(), not(containsString("hmac-key")));

    assertEquals(204, putVendorConfig("altcha", Map.of()));
    assertNull(realm().toRepresentation().getAttributes().get(LEGACY_ATTRIBUTE));
  }
}
