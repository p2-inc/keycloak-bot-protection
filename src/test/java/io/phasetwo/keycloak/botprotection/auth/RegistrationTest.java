package io.phasetwo.keycloak.botprotection.auth;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.http.HttpResponse;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.keycloak.admin.client.resource.AuthenticationManagementResource;
import org.keycloak.representations.idm.AuthenticationExecutionInfoRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;

/** CAPTCHA as a registration form action. */
@EnabledIfSystemProperty(named = "include.integration", matches = "true")
class RegistrationTest extends FlowTestSupport {

  static final String FLOW = "bp-registration";

  @Override
  void customizeRealm(RealmRepresentation rep) {
    rep.setRegistrationAllowed(true);
  }

  @BeforeEach
  void bindRegistrationFlow() {
    AuthenticationManagementResource flows = realm().flows();
    flows.copy("registration", Map.of("newName", FLOW)).close();
    String formFlow =
        flows.getExecutions(FLOW).stream()
            .filter(e -> Boolean.TRUE.equals(e.getAuthenticationFlow()))
            .findFirst()
            .orElseThrow()
            .getDisplayName();
    flows.addExecution(
        formFlow, Map.of("provider", CaptchaRegistrationFormActionFactory.PROVIDER_ID));
    AuthenticationExecutionInfoRepresentation ours =
        flows.getExecutions(FLOW).stream()
            .filter(e -> CaptchaRegistrationFormActionFactory.PROVIDER_ID.equals(e.getProviderId()))
            .findFirst()
            .orElseThrow();
    ours.setRequirement("REQUIRED");
    flows.updateExecutions(FLOW, ours);
    updateRealm(r -> r.setRegistrationFlow(FLOW));
  }

  Map<String, String> registration(String username, String token) {
    Map<String, String> fields =
        new java.util.HashMap<>(
            Map.of(
                "firstName", "New",
                "lastName", "User",
                "email", username + "@example.test",
                "username", username,
                "password", "a-strong-password-1",
                "password-confirm", "a-strong-password-1"));
    if (token != null) fields.put(TOKEN_FIELD, token);
    return fields;
  }

  HttpResponse<String> registerPage(BrowserLogin browser) throws Exception {
    HttpResponse<String> page = browser.follow(browser.start(), "login-actions/registration");
    assertEquals(200, page.statusCode());
    return page;
  }

  @Test
  void registrationPageCarriesWidget() throws Exception {
    HttpResponse<String> page = registerPage(browser());
    assertThat(page.body(), containsString("captcha.js?vendor=turnstile"));
    assertThat(page.body(), containsString("action=register"));
  }

  @Test
  void tokenlessRegistrationCreatesNoUser() throws Exception {
    BrowserLogin browser = browser();
    HttpResponse<String> response =
        browser.submit(registerPage(browser), registration("bob", null));
    assertEquals(200, response.statusCode());
    assertThat(response.body(), containsString(CAPTCHA_ERROR));
    assertThat(realm().users().search("bob", true), empty());
    assertThat(events("REGISTER_ERROR").get(0).get("error"), is("captcha_missing"));
  }

  @Test
  void blockedRegistrationDoesNotRevealExistingUsernames() throws Exception {
    BrowserLogin browser = browser();
    HttpResponse<String> response =
        browser.submit(registerPage(browser), registration("alice", null));
    assertThat(response.body(), containsString(CAPTCHA_ERROR));
    assertThat(response.body(), not(containsString("already exists")));
  }

  @Test
  void validTokenWithTakenUsernameShowsKeycloaksOwnError() throws Exception {
    vendorAccepts();
    BrowserLogin browser = browser();
    HttpResponse<String> response =
        browser.submit(registerPage(browser), registration("alice", "tok"));
    assertEquals(200, response.statusCode());
    assertThat(response.body(), containsString("already exists"));
    assertThat(response.body(), not(containsString(CAPTCHA_ERROR)));
  }

  @Test
  void validTokenRegisters() throws Exception {
    vendorAccepts();
    BrowserLogin browser = browser();
    HttpResponse<String> response =
        browser.submit(registerPage(browser), registration("carol", "tok"));
    assertTrue(BrowserLogin.redirectedToClient(response), "expected redirect, got " + response);
    assertThat(realm().users().search("carol", true), hasSize(1));
  }
}
