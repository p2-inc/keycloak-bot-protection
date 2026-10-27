package io.phasetwo.keycloak.botprotection.auth.directgrant;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class DirectGrantRoleGateAuthenticatorTest {

  @Test
  void wrongPasswordStatusFollowsTheServerVersion() {
    assertEquals(401, DirectGrantRoleGateAuthenticator.wrongPasswordStatus("26.0.8"));
    assertEquals(401, DirectGrantRoleGateAuthenticator.wrongPasswordStatus("26.5.3"));
    assertEquals(400, DirectGrantRoleGateAuthenticator.wrongPasswordStatus("26.6.0"));
    assertEquals(400, DirectGrantRoleGateAuthenticator.wrongPasswordStatus("26.8.1"));
    assertEquals(400, DirectGrantRoleGateAuthenticator.wrongPasswordStatus("999.0.0-SNAPSHOT"));
    assertEquals(400, DirectGrantRoleGateAuthenticator.wrongPasswordStatus("unknown"));
  }
}
