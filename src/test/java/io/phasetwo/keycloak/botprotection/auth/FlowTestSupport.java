package io.phasetwo.keycloak.botprotection.auth;

import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;

import io.phasetwo.keycloak.botprotection.AbstractTestBase;
import io.restassured.http.ContentType;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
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

/**
 * Per-test realm with a public client, user {@code alice}, events and brute-force detection on,
 * and Turnstile configured against the WireMock vendor.
 */
abstract class FlowTestSupport extends AbstractTestBase {

  static final String TEST_REALM = "bp-flow";
  static final String CLIENT = "test-app";
  static final String PASSWORD = "correct-horse";
  static final String SITEVERIFY = "/turnstile/siteverify";
  static final String TOKEN_FIELD = "cf-turnstile-response";
  static final String CAPTCHA_ERROR = "Please complete the verification";

  String userId;

  /** Lets a test class adjust the realm before it is created. */
  void customizeRealm(RealmRepresentation rep) {}

  @BeforeEach
  void createRealm() {
    vendor.resetAll();
    RealmRepresentation rep = new RealmRepresentation();
    rep.setRealm(TEST_REALM);
    rep.setEnabled(true);
    rep.setEventsEnabled(true);
    rep.setBruteForceProtected(true);
    rep.setFailureFactor(3);
    customizeRealm(rep);
    keycloak.realms().create(rep);

    ClientRepresentation client = new ClientRepresentation();
    client.setClientId(CLIENT);
    client.setPublicClient(true);
    client.setStandardFlowEnabled(true);
    client.setRedirectUris(List.of(BrowserLogin.REDIRECT_URI));
    realm().clients().create(client).close();

    userId = createUser("alice");
    configureTurnstile();
  }

  @AfterEach
  void deleteRealm() {
    keycloak.realm(TEST_REALM).remove();
  }

  RealmResource realm() {
    return keycloak.realm(TEST_REALM);
  }

  String createUser(String username) {
    UserRepresentation user = new UserRepresentation();
    user.setUsername(username);
    user.setEmail(username + "@example.test");
    user.setFirstName("First");
    user.setLastName("Last");
    user.setEmailVerified(true);
    user.setEnabled(true);
    CredentialRepresentation credential = new CredentialRepresentation();
    credential.setType(CredentialRepresentation.PASSWORD);
    credential.setValue(PASSWORD);
    credential.setTemporary(false);
    user.setCredentials(List.of(credential));
    return CreatedResponseUtil.getCreatedId(realm().users().create(user));
  }

  /** Creates a top-level flow whose executions are the given providers, all REQUIRED. */
  void createFlow(String alias, String... providers) {
    AuthenticationManagementResource flows = realm().flows();
    AuthenticationFlowRepresentation flow = new AuthenticationFlowRepresentation();
    flow.setAlias(alias);
    flow.setProviderId("basic-flow");
    flow.setTopLevel(true);
    flow.setBuiltIn(false);
    flows.createFlow(flow).close();
    for (String provider : providers) flows.addExecution(alias, Map.of("provider", provider));
    for (AuthenticationExecutionInfoRepresentation execution : flows.getExecutions(alias)) {
      execution.setRequirement("REQUIRED");
      flows.updateExecutions(alias, execution);
    }
  }

  void updateRealm(java.util.function.Consumer<RealmRepresentation> change) {
    RealmRepresentation rep = realm().toRepresentation();
    change.accept(rep);
    realm().update(rep);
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

  void deleteVendorConfig() {
    given()
        .auth()
        .oauth2(getAdminAccessToken())
        .delete(getAuthUrl() + "/admin/realms/" + TEST_REALM + "/bot-protection/config");
  }

  void setExecutionConfig(String flowAlias, String providerId, Map<String, String> config) {
    AuthenticationExecutionInfoRepresentation execution =
        realm().flows().getExecutions(flowAlias).stream()
            .filter(e -> providerId.equals(e.getProviderId()))
            .findFirst()
            .orElseThrow();
    AuthenticatorConfigRepresentation rep = new AuthenticatorConfigRepresentation();
    rep.setAlias("bp-test-config-" + providerId);
    rep.setConfig(config);
    realm().flows().newExecutionConfig(execution.getId(), rep).close();
  }

  void vendorAccepts() {
    vendor.stubFor(post(urlEqualTo(SITEVERIFY)).willReturn(okJson("{\"success\":true}")));
  }

  BrowserLogin browser() {
    return new BrowserLogin(getAuthUrl(), TEST_REALM, CLIENT);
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
}
