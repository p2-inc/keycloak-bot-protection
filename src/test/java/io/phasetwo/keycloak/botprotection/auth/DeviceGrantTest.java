package io.phasetwo.keycloak.botprotection.auth;

import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.restassured.path.json.JsonPath;
import io.restassured.response.Response;
import java.net.URI;
import java.net.http.HttpResponse;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.keycloak.representations.idm.ClientRepresentation;

/**
 * The device grant. Its verification page runs the browser flow, so a CAPTCHA step in that flow
 * covers it; the user code alone gets no further.
 */
@EnabledIfSystemProperty(named = "include.integration", matches = "true")
class DeviceGrantTest extends FlowTestSupport {

  static final String FLOW = "bp-device-browser";
  static final String DEVICE_CLIENT = "device-app";
  static final String DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";

  @BeforeEach
  void setUp() {
    ClientRepresentation client = new ClientRepresentation();
    client.setClientId(DEVICE_CLIENT);
    client.setPublicClient(true);
    client.setStandardFlowEnabled(false);
    client.setAttributes(Map.of("oauth2.device.authorization.grant.enabled", "true"));
    realm().clients().create(client).close();
    createFlow(FLOW, CaptchaStepAuthenticatorFactory.PROVIDER_ID, "auth-username-password-form");
    updateRealm(r -> r.setBrowserFlow(FLOW));
  }

  String realmUrl() {
    return getAuthUrl() + "/realms/" + TEST_REALM + "/protocol/openid-connect";
  }

  JsonPath authorizeDevice() {
    return given()
        .formParam("client_id", DEVICE_CLIENT)
        .post(realmUrl() + "/auth/device")
        .then()
        .statusCode(200)
        .extract()
        .jsonPath();
  }

  Response pollToken(String deviceCode) {
    return given()
        .formParam("grant_type", DEVICE_GRANT)
        .formParam("client_id", DEVICE_CLIENT)
        .formParam("device_code", deviceCode)
        .post(realmUrl() + "/token");
  }

  static String location(HttpResponse<String> response) {
    assertEquals(302, response.statusCode(), response.body());
    return response.headers().firstValue("Location").orElseThrow();
  }

  @Test
  void verificationPageAsksForCaptchaAndBlocksTokenlessSubmission() throws Exception {
    JsonPath device = authorizeDevice();
    BrowserLogin browser = browser();
    HttpResponse<String> page =
        browser.open(URI.create(device.getString("verification_uri_complete")));
    assertEquals(200, page.statusCode(), page.body());
    assertThat(page.body(), containsString("kc-bp-captcha-form"));

    HttpResponse<String> again = browser.submit(page, Map.of("continue", "Continue"));
    assertThat(again.body(), containsString(CAPTCHA_ERROR));
    assertThat(again.body(), not(containsString("name=\"password\"")));
    vendor.verify(0, postRequestedFor(urlEqualTo(SITEVERIFY)));
    assertEquals(
        "authorization_pending",
        pollToken(device.getString("device_code")).jsonPath().get("error"));
  }

  @Test
  void validTokenThenLoginApprovesTheDevice() throws Exception {
    vendorAccepts();
    JsonPath device = authorizeDevice();
    BrowserLogin browser = browser();
    HttpResponse<String> page =
        browser.open(URI.create(device.getString("verification_uri_complete")));
    HttpResponse<String> loginPage =
        browser.submit(page, Map.of(TOKEN_FIELD, "tok", "continue", "Continue"));
    assertThat(loginPage.body(), containsString("name=\"password\""));
    // The device grant always asks for consent; accepting it approves the device.
    HttpResponse<String> consent =
        browser.submit(loginPage, Map.of("username", "alice", "password", PASSWORD));
    consent = browser.open(consent.uri().resolve(location(consent)));
    Matcher code = Pattern.compile("name=\"code\" value=\"([^\"]+)\"").matcher(consent.body());
    assertTrue(code.find(), consent.body());
    HttpResponse<String> accepted =
        browser.submit(consent, Map.of("code", code.group(1), "accept", "Yes"));
    browser.open(accepted.uri().resolve(location(accepted)));

    Response token = pollToken(device.getString("device_code"));
    assertEquals(200, token.statusCode(), token.asString());
  }
}
