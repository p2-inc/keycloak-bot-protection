package io.phasetwo.keycloak.botprotection.auth;

import static com.github.tomakehurst.wiremock.client.WireMock.containing;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.http.HttpResponse;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/** A vendor secret stored as a vault reference, resolved through the server's file vault. */
@EnabledIfSystemProperty(named = "include.integration", matches = "true")
class VaultSecretTest extends FlowTestSupport {

  static final String FLOW = "bp-vault-browser";

  @BeforeEach
  void bindFlow() {
    createFlow(FLOW, BotProtectionUsernamePasswordFormFactory.PROVIDER_ID);
    updateRealm(r -> r.setBrowserFlow(FLOW));
  }

  HttpResponse<String> login() throws Exception {
    BrowserLogin browser = browser();
    return browser.submit(
        browser.start(), Map.of("username", "alice", "password", PASSWORD, TOKEN_FIELD, "tok"));
  }

  @Test
  void referenceIsResolvedWhenTheTokenIsVerified() throws Exception {
    assertEquals(
        204,
        putVendorConfig(
            "turnstile",
            Map.of("site-key", "test-site-key", "secret", "${vault.turnstile-secret}")));
    vendorAccepts();
    HttpResponse<String> response = login();
    assertTrue(BrowserLogin.redirectedToClient(response), "expected redirect, got " + response);
    vendor.verify(
        postRequestedFor(urlEqualTo(SITEVERIFY))
            .withRequestBody(containing("secret=" + VAULT_SECRET)));

    String stored =
        given()
            .auth()
            .oauth2(getAdminAccessToken())
            .get(getAuthUrl() + "/admin/realms/" + TEST_REALM + "/bot-protection/config")
            .jsonPath()
            .getString("config.secret");
    assertThat(stored, is("${vault.turnstile-secret}"));
  }

  @Test
  void unresolvedReferenceFailsClosed() throws Exception {
    assertEquals(
        204,
        putVendorConfig(
            "turnstile", Map.of("site-key", "test-site-key", "secret", "${vault.no-such-secret}")));
    vendorAccepts();
    HttpResponse<String> page = browser().start();
    assertEquals(503, page.statusCode());
    vendor.verify(0, postRequestedFor(urlEqualTo(SITEVERIFY)));
  }
}
