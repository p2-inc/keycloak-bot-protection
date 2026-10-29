package io.phasetwo.keycloak.botprotection.web;

import static com.github.tomakehurst.wiremock.client.WireMock.containing;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathMatching;
import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.tomakehurst.wiremock.client.MappingBuilder;
import io.github.wimdeblauwe.testcontainers.cypress.CypressContainer;
import io.github.wimdeblauwe.testcontainers.cypress.CypressTest;
import io.github.wimdeblauwe.testcontainers.cypress.CypressTestResults;
import io.github.wimdeblauwe.testcontainers.cypress.CypressTestSuite;
import io.phasetwo.keycloak.botprotection.AbstractTestBase;
import io.phasetwo.keycloak.botprotection.auth.BotProtectionUsernamePasswordFormFactory;
import io.phasetwo.keycloak.botprotection.auth.CaptchaRegistrationFormActionFactory;
import io.phasetwo.keycloak.botprotection.auth.CaptchaStepAuthenticatorFactory;
import io.restassured.http.ContentType;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DynamicContainer;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.keycloak.admin.client.resource.AuthenticationManagementResource;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.representations.idm.AuthenticationExecutionInfoRepresentation;
import org.keycloak.representations.idm.AuthenticationFlowRepresentation;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.testcontainers.Testcontainers;

/**
 * Runs {@code src/test/e2e/cypress/e2e/widget.cy.js} in the {@code cypress/included} container
 * against the shared Keycloak container: the widget script in a real browser, on the default
 * keycloak.v2 login theme. Each Cypress test becomes a JUnit test.
 *
 * <p>The spec replaces the third-party vendor scripts with fakes that yield a known token per
 * vendor. The vendor stand-in accepts only that token and rejects anything else, so a login that
 * completes proves the token travelled from the widget through the form to the server.
 */
@EnabledIfSystemProperty(named = "include.cypress", matches = "true")
class CaptchaWidgetCypressTest extends AbstractTestBase {

  static final String CLIENT = "test-app";
  static final String CALLBACK = "http://app.test/callback";
  static final String PASSWORD = "correct-horse";
  static final String SITE_KEY = "cy-site-key";
  static final String FLOW = "bp-cy-browser";
  static final String STEP_REALM = "bp-cy-step";

  /** Vendor id to its config. */
  static final Map<String, Map<String, String>> VENDORS = new LinkedHashMap<>();

  static {
    VENDORS.put("turnstile", Map.of("site-key", SITE_KEY, "secret", "s"));
    VENDORS.put("recaptcha-v3", Map.of("site-key", SITE_KEY, "secret", "s"));
    VENDORS.put(
        "recaptcha-enterprise", Map.of("site-key", SITE_KEY, "project-id", "p", "api-key", "k"));
    VENDORS.put("hcaptcha", Map.of("site-key", SITE_KEY, "secret", "s"));
    VENDORS.put("altcha", Map.of());
  }

  @TestFactory
  List<DynamicContainer> widget() throws Exception {
    stubVendors();
    List<String> realms = new ArrayList<>();
    try {
      for (Map.Entry<String, Map<String, String>> vendor : VENDORS.entrySet()) {
        String name = "bp-cy-" + vendor.getKey();
        realms.add(name);
        createRealm(name, vendor.getKey(), vendor.getValue());
        bindBrowserFlow(name, BotProtectionUsernamePasswordFormFactory.PROVIDER_ID);
      }
      bindRegistration("bp-cy-turnstile");
      realms.add(STEP_REALM);
      createRealm(STEP_REALM, "altcha", Map.of());
      bindBrowserFlow(
          STEP_REALM, CaptchaStepAuthenticatorFactory.PROVIDER_ID, "auth-username-password-form");

      Testcontainers.exposeHostPorts(container.getHttpPort());
      String origin = "http://host.testcontainers.internal:" + container.getHttpPort();
      try (CypressContainer cypress =
          new CypressContainer()
              .withBaseUrl(origin + "/auth/")
              .withSpec("cypress/e2e/widget.cy.js")
              .withBrowser("electron")
              // Plain HTTP on a host other than localhost is not a secure context, and ALTCHA's
              // solver needs Web Crypto, which only secure contexts have.
              .withEnv(
                  "ELECTRON_EXTRA_LAUNCH_ARGS",
                  "--unsafely-treat-insecure-origin-as-secure=" + origin)
              .withMaximumTotalTestDuration(Duration.ofMinutes(10))) {
        cypress.start();
        return toDynamicTests(cypress.getTestResults());
      }
    } finally {
      for (String realm : realms) keycloak.realm(realm).remove();
    }
  }

  /** Accepts only each vendor's fake token; everything else is rejected, never an outage. */
  static void stubVendors() {
    vendor.resetAll();
    siteverify("/turnstile/siteverify", "cy-turnstile-token", "{\"success\":true}");
    siteverify(
        "/recaptcha-v3/siteverify",
        "cy-recaptcha-v3-token",
        "{\"success\":true,\"score\":0.9,\"action\":\"login\"}");
    siteverify("/hcaptcha/siteverify", "cy-hcaptcha-token", "{\"success\":true}");
    MappingBuilder assessments = post(urlPathMatching("/recaptcha/v1/projects/.*/assessments"));
    vendor.stubFor(
        assessments
            .atPriority(10)
            .willReturn(
                okJson("{\"tokenProperties\":{\"valid\":false,\"invalidReason\":\"MALFORMED\"}}")));
    vendor.stubFor(
        post(urlPathMatching("/recaptcha/v1/projects/.*/assessments"))
            .atPriority(1)
            .withRequestBody(containing("cy-recaptcha-enterprise-token"))
            .willReturn(
                okJson(
                    "{\"tokenProperties\":{\"valid\":true,\"action\":\"login\"},"
                        + "\"riskAnalysis\":{\"score\":0.9}}")));
  }

  static void siteverify(String path, String token, String success) {
    vendor.stubFor(
        post(urlEqualTo(path))
            .atPriority(10)
            .willReturn(
                okJson("{\"success\":false,\"error-codes\":[\"invalid-input-response\"]}")));
    vendor.stubFor(
        post(urlEqualTo(path))
            .atPriority(1)
            .withRequestBody(containing("response=" + token))
            .willReturn(okJson(success)));
  }

  static void createRealm(String name, String vendorId, Map<String, String> config) {
    RealmRepresentation rep = new RealmRepresentation();
    rep.setRealm(name);
    rep.setEnabled(true);
    rep.setRegistrationAllowed(true);
    keycloak.realms().create(rep);
    RealmResource realm = keycloak.realm(name);

    ClientRepresentation client = new ClientRepresentation();
    client.setClientId(CLIENT);
    client.setPublicClient(true);
    client.setStandardFlowEnabled(true);
    client.setRedirectUris(List.of(CALLBACK));
    realm.clients().create(client).close();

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
    realm.users().create(user).close();

    int status =
        given()
            .auth()
            .oauth2(getAdminAccessToken())
            .contentType(ContentType.JSON)
            .body(Map.of("vendor", vendorId, "config", config))
            .put(getAuthUrl() + "/admin/realms/" + name + "/bot-protection/config")
            .statusCode();
    assertEquals(204, status, "vendor config for " + name);
  }

  /** A browser flow of the given providers, all REQUIRED, bound as the realm default. */
  static void bindBrowserFlow(String realmName, String... providers) {
    RealmResource realm = keycloak.realm(realmName);
    AuthenticationManagementResource flows = realm.flows();
    AuthenticationFlowRepresentation flow = new AuthenticationFlowRepresentation();
    flow.setAlias(FLOW);
    flow.setProviderId("basic-flow");
    flow.setTopLevel(true);
    flow.setBuiltIn(false);
    flows.createFlow(flow).close();
    for (String provider : providers) flows.addExecution(FLOW, Map.of("provider", provider));
    for (AuthenticationExecutionInfoRepresentation e : flows.getExecutions(FLOW)) {
      e.setRequirement("REQUIRED");
      flows.updateExecutions(FLOW, e);
    }
    RealmRepresentation rep = realm.toRepresentation();
    rep.setBrowserFlow(FLOW);
    realm.update(rep);
  }

  /** A copy of the built-in registration flow with the CAPTCHA form action added. */
  static void bindRegistration(String realmName) {
    RealmResource realm = keycloak.realm(realmName);
    AuthenticationManagementResource flows = realm.flows();
    String alias = "bp-cy-registration";
    flows.copy("registration", Map.of("newName", alias)).close();
    String formFlow =
        flows.getExecutions(alias).stream()
            .filter(e -> Boolean.TRUE.equals(e.getAuthenticationFlow()))
            .findFirst()
            .orElseThrow()
            .getDisplayName();
    flows.addExecution(
        formFlow, Map.of("provider", CaptchaRegistrationFormActionFactory.PROVIDER_ID));
    AuthenticationExecutionInfoRepresentation ours =
        flows.getExecutions(alias).stream()
            .filter(e -> CaptchaRegistrationFormActionFactory.PROVIDER_ID.equals(e.getProviderId()))
            .findFirst()
            .orElseThrow();
    ours.setRequirement("REQUIRED");
    flows.updateExecutions(alias, ours);
    RealmRepresentation rep = realm.toRepresentation();
    rep.setRegistrationFlow(alias);
    realm.update(rep);
  }

  static List<DynamicContainer> toDynamicTests(CypressTestResults results) {
    assertTrue(results.getNumberOfTests() > 0, "Cypress ran no tests: " + results);
    List<DynamicContainer> containers = new ArrayList<>();
    for (CypressTestSuite suite : results.getSuites()) {
      List<DynamicTest> tests = new ArrayList<>();
      for (CypressTest test : suite.getTests()) {
        tests.add(
            DynamicTest.dynamicTest(
                test.getDescription(),
                () ->
                    assertTrue(
                        test.isSuccess(), test.getErrorMessage() + "\n" + test.getStackTrace())));
      }
      containers.add(DynamicContainer.dynamicContainer(suite.getTitle(), tests));
    }
    return containers;
  }
}
