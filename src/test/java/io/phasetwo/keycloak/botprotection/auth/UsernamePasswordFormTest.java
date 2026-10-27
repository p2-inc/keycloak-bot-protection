package io.phasetwo.keycloak.botprotection.auth;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.containing;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.phasetwo.keycloak.botprotection.AbstractTestBase;
import io.restassured.http.ContentType;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.keycloak.admin.client.CreatedResponseUtil;
import org.keycloak.admin.client.resource.AuthenticationManagementResource;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.representations.idm.AuthenticationExecutionInfoRepresentation;
import org.keycloak.representations.idm.AuthenticationFlowRepresentation;
import org.keycloak.representations.idm.AuthenticatorConfigRepresentation;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.UserRepresentation;

/** The browser username/password path, driven the way a scripted attacker drives it. */
@EnabledIfSystemProperty(named = "include.integration", matches = "true")
class UsernamePasswordFormTest extends AbstractTestBase {

  static final String TEST_REALM = "bp-login";
  static final String CLIENT = "test-app";
  static final String FLOW = "bp-browser";
  static final String PASSWORD = "correct-horse";
  static final String SITEVERIFY = "/turnstile/siteverify";
  static final String TOKEN_FIELD = "cf-turnstile-response";

  String userId;

  @BeforeEach
  void setUp() {
    vendor.resetAll();
    RealmRepresentation rep = new RealmRepresentation();
    rep.setRealm(TEST_REALM);
    rep.setEnabled(true);
    rep.setEventsEnabled(true);
    rep.setBruteForceProtected(true);
    rep.setFailureFactor(3);
    keycloak.realms().create(rep);

    ClientRepresentation client = new ClientRepresentation();
    client.setClientId(CLIENT);
    client.setPublicClient(true);
    client.setStandardFlowEnabled(true);
    client.setRedirectUris(List.of(BrowserLogin.REDIRECT_URI));
    realm().clients().create(client).close();

    UserRepresentation user = new UserRepresentation();
    user.setUsername("alice");
    user.setEmail("alice@example.test");
    user.setFirstName("Alice");
    user.setLastName("Test");
    user.setEmailVerified(true);
    user.setEnabled(true);
    CredentialRepresentation credential = new CredentialRepresentation();
    credential.setType(CredentialRepresentation.PASSWORD);
    credential.setValue(PASSWORD);
    credential.setTemporary(false);
    user.setCredentials(List.of(credential));
    userId = CreatedResponseUtil.getCreatedId(realm().users().create(user));

    AuthenticationManagementResource flows = realm().flows();
    AuthenticationFlowRepresentation flow = new AuthenticationFlowRepresentation();
    flow.setAlias(FLOW);
    flow.setProviderId("basic-flow");
    flow.setTopLevel(true);
    flow.setBuiltIn(false);
    flows.createFlow(flow).close();
    flows.addExecution(
        FLOW, Map.of("provider", BotProtectionUsernamePasswordFormFactory.PROVIDER_ID));
    AuthenticationExecutionInfoRepresentation execution = flows.getExecutions(FLOW).get(0);
    execution.setRequirement("REQUIRED");
    flows.updateExecutions(FLOW, execution);

    RealmRepresentation update = realm().toRepresentation();
    update.setBrowserFlow(FLOW);
    realm().update(update);

    configureTurnstile();
  }

  @AfterEach
  void deleteRealm() {
    keycloak.realm(TEST_REALM).remove();
  }

  RealmResource realm() {
    return keycloak.realm(TEST_REALM);
  }

  void configureTurnstile() {
    int status =
        given()
            .auth()
            .oauth2(getAdminAccessToken())
            .contentType(ContentType.JSON)
            .body(
                Map.of(
                    "vendor",
                    "turnstile",
                    "config",
                    Map.of("site-key", "test-site-key", "secret", "test-secret")))
            .put(getAuthUrl() + "/admin/realms/" + TEST_REALM + "/bot-protection/config")
            .statusCode();
    assertEquals(204, status);
  }

  void setExecutionConfig(Map<String, String> config) {
    AuthenticationExecutionInfoRepresentation execution =
        realm().flows().getExecutions(FLOW).get(0);
    AuthenticatorConfigRepresentation rep = new AuthenticatorConfigRepresentation();
    rep.setAlias("bp-test-config");
    rep.setConfig(config);
    realm().flows().newExecutionConfig(execution.getId(), rep).close();
  }

  void vendorAccepts() {
    vendor.stubFor(post(urlEqualTo(SITEVERIFY)).willReturn(okJson("{\"success\":true}")));
  }

  BrowserLogin browser() {
    return new BrowserLogin(getAuthUrl(), TEST_REALM, CLIENT);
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

  List<Map<String, Object>> events(String type) {
    return given()
        .auth()
        .oauth2(getAdminAccessToken())
        .queryParam("type", type)
        .get(getAuthUrl() + "/admin/realms/" + TEST_REALM + "/events")
        .jsonPath()
        .getList("$");
  }

  @SuppressWarnings("unchecked")
  static Map<String, String> details(Map<String, Object> event) {
    return (Map<String, String>) event.get("details");
  }

  int bruteForceFailures() {
    return given()
        .auth()
        .oauth2(getAdminAccessToken())
        .get(
            getAuthUrl()
                + "/admin/realms/"
                + TEST_REALM
                + "/attack-detection/brute-force/users/"
                + userId)
        .jsonPath()
        .getInt("numFailures");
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
    HttpResponse<String> response = login(PASSWORD, null);
    assertEquals(200, response.statusCode());
    assertThat(response.body(), containsString("Please complete the verification"));
    assertTrue(!BrowserLogin.redirectedToClient(response));
    vendor.verify(0, postRequestedFor(urlEqualTo(SITEVERIFY)));

    List<Map<String, Object>> errors = events("LOGIN_ERROR");
    assertThat(errors.get(0).get("error"), is("captcha_missing"));
    assertThat(details(errors.get(0)).get("bp_verdict"), is("BLOCK"));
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
    HttpResponse<String> response = login(PASSWORD, "tok");
    assertTrue(BrowserLogin.redirectedToClient(response), "expected redirect, got " + response);
    vendor.verify(
        postRequestedFor(urlEqualTo(SITEVERIFY))
            .withRequestBody(containing("secret=test-secret"))
            .withRequestBody(containing("response=tok")));
    Map<String, String> details = details(events("LOGIN").get(0));
    assertThat(details.get("bp_verdict"), is("PASS"));
    assertThat(details.get("bp_vendor"), is("turnstile"));
  }

  @Test
  void validTokenWithWrongPasswordFailsAsUsual() throws Exception {
    vendorAccepts();
    HttpResponse<String> response = login("wrong-password", "tok");
    assertEquals(200, response.statusCode());
    assertThat(response.body(), not(containsString("Please complete the verification")));
    assertThat(events("LOGIN_ERROR").get(0).get("error"), is("invalid_user_credentials"));
    assertEquals(1, bruteForceFailures());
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
    given()
        .auth()
        .oauth2(getAdminAccessToken())
        .delete(getAuthUrl() + "/admin/realms/" + TEST_REALM + "/bot-protection/config");
    HttpResponse<String> page = browser().start();
    assertEquals(503, page.statusCode());
    assertThat(page.body(), containsString("temporarily unavailable"));
    assertThat(page.body(), not(containsString("login-actions/authenticate")));
  }

  @Test
  void missingVendorConfigFailsClosedInMonitorModeToo() throws Exception {
    setExecutionConfig(Map.of(ExecutionConfig.MODE, "monitor"));
    given()
        .auth()
        .oauth2(getAdminAccessToken())
        .delete(getAuthUrl() + "/admin/realms/" + TEST_REALM + "/bot-protection/config");
    assertEquals(503, browser().start().statusCode());
  }
}
