package io.phasetwo.keycloak.botprotection.auth;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.phasetwo.keycloak.botprotection.auth.directgrant.DirectGrantGateExecutor;
import io.phasetwo.keycloak.botprotection.auth.directgrant.DirectGrantGateExecutorFactory;
import io.phasetwo.keycloak.botprotection.auth.directgrant.DirectGrantRoleGateAuthenticator;
import io.phasetwo.keycloak.botprotection.auth.directgrant.DirectGrantRoleGateAuthenticatorFactory;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;

/**
 * The direct-grant gate (client-policy executor) and role gate (authenticator), driven through real
 * password-grant requests.
 */
@EnabledIfSystemProperty(named = "include.integration", matches = "true")
class DirectGrantTest extends FlowTestSupport {

  static final String BACKEND = "backend";
  static final String OTHER = "other";
  static final String ROLE = "api-user";
  static final String FLOW = "bp-direct-grant";
  static final String DENIED = DirectGrantGateExecutor.DENIED;

  @BeforeEach
  void createClientsAndRole() {
    for (String clientId : List.of(BACKEND, OTHER)) {
      ClientRepresentation client = new ClientRepresentation();
      client.setClientId(clientId);
      client.setPublicClient(true);
      client.setDirectAccessGrantsEnabled(true);
      realm().clients().create(client).close();
    }
    realm().roles().create(new RoleRepresentation(ROLE, null, false));
  }

  Response token(String clientId, String username, String password) {
    return given()
        .contentType(ContentType.URLENC)
        .formParam("grant_type", "password")
        .formParam("client_id", clientId)
        .formParam("username", username)
        .formParam("password", password)
        .post(getAuthUrl() + "/realms/" + TEST_REALM + "/protocol/openid-connect/token");
  }

  int putExecutorConfig(Map<String, Object> configuration) {
    return given()
        .auth()
        .oauth2(getAdminAccessToken())
        .contentType(ContentType.JSON)
        .body(
            Map.of(
                "profiles",
                List.of(
                    Map.of(
                        "name",
                        "bp-gate",
                        "executors",
                        List.of(
                            Map.of(
                                "executor",
                                DirectGrantGateExecutorFactory.PROVIDER_ID,
                                "configuration",
                                configuration))))))
        .put(getAuthUrl() + "/admin/realms/" + TEST_REALM + "/client-policies/profiles")
        .statusCode();
  }

  /** Applies the gate to every client through an "any client" policy. */
  void gate(Map<String, Object> configuration) {
    assertEquals(204, putExecutorConfig(configuration));
    int status =
        given()
            .auth()
            .oauth2(getAdminAccessToken())
            .contentType(ContentType.JSON)
            .body(
                Map.of(
                    "policies",
                    List.of(
                        Map.of(
                            "name",
                            "bp-gate",
                            "enabled",
                            true,
                            "conditions",
                            List.of(Map.of("condition", "any-client", "configuration", Map.of())),
                            "profiles",
                            List.of("bp-gate")))))
            .put(getAuthUrl() + "/admin/realms/" + TEST_REALM + "/client-policies/policies")
            .statusCode();
    assertEquals(204, status);
  }

  void assertGateDenied(Response response) {
    assertEquals(400, response.statusCode(), response.asString());
    assertEquals("unauthorized_client", response.jsonPath().getString("error"));
    assertEquals(DENIED, response.jsonPath().getString("error_description"));
  }

  List<Map<String, Object>> gateDenials() {
    return events("LOGIN_ERROR").stream()
        .filter(e -> details(e) != null && details(e).containsValue(DENIED))
        .toList();
  }

  // --- client-policy executor ---

  @Test
  void withNoAllowlistEveryPasswordGrantIsDenied() {
    Map<String, String> labels =
        Map.of("realm", TEST_REALM, "gate", "client_policy", "reason", "deny", "mode", "ENFORCE");
    double before = metric("keycloak_bot_protection_direct_grant_denied_total", labels);
    gate(Map.of());
    assertGateDenied(token(BACKEND, "alice", PASSWORD));
    assertGateDenied(token(OTHER, "alice", PASSWORD));
    List<Map<String, Object>> denials = gateDenials();
    assertEquals(2, denials.size());
    assertEquals("unauthorized_client", denials.get(0).get("error"));
    assertEquals(before + 2, metric("keycloak_bot_protection_direct_grant_denied_total", labels));
  }

  @Test
  void deniedBeforeThePasswordIsChecked() {
    gate(Map.of());
    // A wrong password gets the gate's answer, not invalid_grant, and counts for nothing.
    assertGateDenied(token(BACKEND, "alice", "wrong"));
    assertGateDenied(token(BACKEND, "nobody", "wrong"));
    assertEquals(0, bruteForceFailures());
  }

  @Test
  void clientAllowlist() {
    gate(Map.of(DirectGrantGateExecutorFactory.ALLOWED_CLIENTS, List.of(BACKEND)));
    assertEquals(200, token(BACKEND, "alice", PASSWORD).statusCode());
    assertGateDenied(token(OTHER, "alice", PASSWORD));
  }

  @Test
  void cidrAllowlist() {
    gate(Map.of(DirectGrantGateExecutorFactory.ALLOWED_CIDRS, List.of("192.0.2.0/24")));
    assertGateDenied(token(BACKEND, "alice", PASSWORD));

    gate(Map.of(DirectGrantGateExecutorFactory.ALLOWED_CIDRS, List.of("0.0.0.0/0", "::/0")));
    assertEquals(200, token(BACKEND, "alice", PASSWORD).statusCode());
  }

  @Test
  void clientAndCidrMustBothMatch() {
    gate(
        Map.of(
            DirectGrantGateExecutorFactory.ALLOWED_CLIENTS,
            List.of(BACKEND),
            DirectGrantGateExecutorFactory.ALLOWED_CIDRS,
            List.of("192.0.2.0/24")));
    assertGateDenied(token(BACKEND, "alice", PASSWORD));
  }

  @Test
  void perClientFlowOverrideIsStillGated() {
    String builtIn =
        realm().flows().getFlows().stream()
            .filter(f -> "direct grant".equals(f.getAlias()))
            .findFirst()
            .orElseThrow()
            .getId();
    ClientRepresentation other = realm().clients().findByClientId(OTHER).get(0);
    other.setAuthenticationFlowBindingOverrides(Map.of("direct_grant", builtIn));
    realm().clients().get(other.getId()).update(other);

    gate(Map.of(DirectGrantGateExecutorFactory.ALLOWED_CLIENTS, List.of(BACKEND)));
    assertGateDenied(token(OTHER, "alice", PASSWORD));
  }

  @Test
  void monitorModeAllows() {
    gate(Map.of(DirectGrantGateExecutorFactory.MODE, "monitor"));
    assertEquals(200, token(BACKEND, "alice", PASSWORD).statusCode());
    assertEquals(0, gateDenials().size());
  }

  @Test
  void invalidCidrIsRejectedOnSave() {
    assertEquals(
        400,
        putExecutorConfig(Map.of(DirectGrantGateExecutorFactory.ALLOWED_CIDRS, List.of("office"))));
    assertEquals(400, putExecutorConfig(Map.of(DirectGrantGateExecutorFactory.MODE, "audit")));
  }

  // --- role gate authenticator ---

  void roleGateFlow(Map<String, String> config) {
    createFlow(
        FLOW,
        "direct-grant-validate-username",
        DirectGrantRoleGateAuthenticatorFactory.PROVIDER_ID,
        "direct-grant-validate-password");
    setExecutionConfig(FLOW, DirectGrantRoleGateAuthenticatorFactory.PROVIDER_ID, config);
    updateRealm(r -> r.setDirectGrantFlow(FLOW));
  }

  void grantRole() {
    realm()
        .users()
        .get(userId)
        .roles()
        .realmLevel()
        .add(List.of(realm().roles().get(ROLE).toRepresentation()));
  }

  @Test
  void roleGateAllowsUsersWithTheRole() {
    roleGateFlow(Map.of(DirectGrantRoleGateAuthenticator.ROLE, ROLE));
    grantRole();
    assertEquals(200, token(BACKEND, "alice", PASSWORD).statusCode());
  }

  @Test
  void roleGateDeniesOthersLikeAWrongPassword() {
    roleGateFlow(Map.of(DirectGrantRoleGateAuthenticator.ROLE, ROLE));
    Map<String, String> labels = Map.of("realm", TEST_REALM, "gate", "role", "mode", "ENFORCE");
    double before = metric("keycloak_bot_protection_direct_grant_denied_total", labels);

    Response denied = token(BACKEND, "alice", PASSWORD);
    Response unknown = token(BACKEND, "nobody", PASSWORD);
    assertEquals(unknown.statusCode(), denied.statusCode());
    assertEquals(unknown.asString(), denied.asString());
    assertEquals("invalid_grant", denied.jsonPath().getString("error"));

    assertEquals(0, bruteForceFailures());
    Map<String, Object> event =
        events("LOGIN_ERROR").stream()
            .filter(e -> DENIED.equals(e.get("error")))
            .findFirst()
            .orElseThrow();
    assertEquals(userId, event.get("userId"));
    assertEquals("role", details(event).get("bp_reason"));
    // The unknown user stops at Username Validation, before the gate.
    assertEquals(before + 1, metric("keycloak_bot_protection_direct_grant_denied_total", labels));
  }

  @Test
  void roleGateMonitorModeRecordsAndAllows() {
    roleGateFlow(
        Map.of(
            DirectGrantRoleGateAuthenticator.ROLE,
            ROLE,
            DirectGrantRoleGateAuthenticator.MODE,
            "monitor"));
    assertEquals(200, token(BACKEND, "alice", PASSWORD).statusCode());
    Map<String, Object> login = events("LOGIN").get(0);
    assertEquals("true", details(login).get("bp_would_block"));
    assertEquals("role", details(login).get("bp_reason"));
  }

  @Test
  void roleGateWithUnknownRoleFailsClosed() {
    roleGateFlow(
        Map.of(
            DirectGrantRoleGateAuthenticator.ROLE,
            "no-such-role",
            DirectGrantRoleGateAuthenticator.MODE,
            "monitor"));
    grantRole();
    Response response = token(BACKEND, "alice", PASSWORD);
    assertEquals(503, response.statusCode());
    assertTrue(
        events("LOGIN_ERROR").stream()
            .anyMatch(e -> "not_configured".equals(details(e).get("bp_reason"))));
  }
}
