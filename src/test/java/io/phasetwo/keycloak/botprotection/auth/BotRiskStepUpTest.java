package io.phasetwo.keycloak.botprotection.auth;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.http.HttpResponse;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.keycloak.admin.client.resource.AuthenticationManagementResource;
import org.keycloak.representations.idm.AuthenticationExecutionInfoRepresentation;
import org.keycloak.representations.idm.AuthenticatorConfigRepresentation;

/**
 * {@code ext-condition-bot-risk} after the CAPTCHA form, guarding a conditional sub-flow. The
 * sub-flow holds Keycloak's Deny Access authenticator in place of an OTP step, so "the condition
 * matched" shows up as a denied login.
 */
@EnabledIfSystemProperty(named = "include.integration", matches = "true")
class BotRiskStepUpTest extends FlowTestSupport {

  static final String FLOW = "bp-step-up";
  static final String SUB_FLOW = "bp-step-up-risky";

  @BeforeEach
  void bindFlow() {
    createFlow(FLOW, BotProtectionUsernamePasswordFormFactory.PROVIDER_ID);
    AuthenticationManagementResource flows = realm().flows();
    flows.addExecutionFlow(
        FLOW,
        Map.of("alias", SUB_FLOW, "type", "basic-flow", "provider", "registration-page-form"));
    flows.addExecution(SUB_FLOW, Map.of("provider", BotRiskConditionFactory.PROVIDER_ID));
    flows.addExecution(SUB_FLOW, Map.of("provider", "deny-access-authenticator"));
    for (AuthenticationExecutionInfoRepresentation e : flows.getExecutions(FLOW)) {
      e.setRequirement(SUB_FLOW.equals(e.getDisplayName()) ? "CONDITIONAL" : "REQUIRED");
      flows.updateExecutions(FLOW, e);
    }
    updateRealm(r -> r.setBrowserFlow(FLOW));
  }

  void configureCondition(Map<String, String> config) {
    AuthenticationExecutionInfoRepresentation condition =
        realm().flows().getExecutions(FLOW).stream()
            .filter(e -> BotRiskConditionFactory.PROVIDER_ID.equals(e.getProviderId()))
            .findFirst()
            .orElseThrow();
    AuthenticatorConfigRepresentation rep = new AuthenticatorConfigRepresentation();
    rep.setAlias("bp-test-condition");
    rep.setConfig(config);
    realm().flows().newExecutionConfig(condition.getId(), rep).close();
  }

  HttpResponse<String> login(String field, String token) throws Exception {
    BrowserLogin browser = browser();
    HttpResponse<String> page = browser.start();
    Map<String, String> fields = new HashMap<>(Map.of("username", "alice", "password", PASSWORD));
    if (token != null) fields.put(field, token);
    return browser.submit(page, fields);
  }

  @Test
  void cleanLoginSkipsTheSubFlow() throws Exception {
    vendorAccepts();
    assertTrue(BrowserLogin.redirectedToClient(login(TOKEN_FIELD, "tok")));
  }

  @Test
  void flaggedLoginRunsTheSubFlow() throws Exception {
    vendor.stubFor(post(urlEqualTo(SITEVERIFY)).willReturn(aResponse().withStatus(503)));
    HttpResponse<String> response = login(TOKEN_FIELD, "tok");
    assertFalse(BrowserLogin.redirectedToClient(response));
    // The CAPTCHA passed alice on to the password check, so the denial is the sub-flow's.
    assertEquals("access_denied", events("LOGIN_ERROR").get(0).get("error"));
  }

  @Test
  void aLaterCleanCheckDoesNotClearAFlag() throws Exception {
    vendor.stubFor(post(urlEqualTo(SITEVERIFY)).willReturn(aResponse().withStatus(503)));
    BrowserLogin browser = browser();
    HttpResponse<String> page = browser.start();
    // Flagged, then the wrong password re-renders the form in the same authentication session.
    page =
        browser.submit(page, Map.of("username", "alice", "password", "wrong", TOKEN_FIELD, "tok"));
    assertEquals(200, page.statusCode());

    vendor.resetAll();
    vendorAccepts();
    HttpResponse<String> response =
        browser.submit(page, Map.of("username", "alice", "password", PASSWORD, TOKEN_FIELD, "tok"));
    assertFalse(BrowserLogin.redirectedToClient(response));
    assertEquals("access_denied", events("LOGIN_ERROR").get(0).get("error"));
  }

  @Test
  void monitorModeFlagsTokenlessLoginsForTheSubFlow() throws Exception {
    setExecutionConfig(
        FLOW,
        BotProtectionUsernamePasswordFormFactory.PROVIDER_ID,
        Map.of(ExecutionConfig.MODE, "monitor"));
    assertFalse(BrowserLogin.redirectedToClient(login(TOKEN_FIELD, null)));
    assertEquals("access_denied", events("LOGIN_ERROR").get(0).get("error"));
  }

  @Test
  void scoreBelowTheConditionThresholdRunsTheSubFlow() throws Exception {
    assertEquals(204, putVendorConfig("recaptcha-v3", Map.of("site-key", "k", "secret", "s")));
    vendor.stubFor(
        post(urlEqualTo("/recaptcha-v3/siteverify"))
            .willReturn(okJson("{\"success\":true,\"score\":0.6,\"action\":\"login\"}")));
    // 0.6 passes the form's default flag threshold (0.5).
    assertTrue(BrowserLogin.redirectedToClient(login("g-recaptcha-response", "tok")));

    configureCondition(Map.of(BotRiskCondition.SCORE_BELOW, "0.7"));
    assertFalse(BrowserLogin.redirectedToClient(login("g-recaptcha-response", "tok")));
  }
}
