package io.phasetwo.keycloak.botprotection.auth;

import static io.phasetwo.keycloak.botprotection.auth.AbstractCaptchaForm.isPasskeySubmission;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import org.junit.jupiter.api.Test;

class PasskeySubmissionTest {

  static MultivaluedMap<String, String> form(String... pairs) {
    MultivaluedMap<String, String> m = new MultivaluedHashMap<>();
    for (int i = 0; i < pairs.length; i += 2) m.add(pairs[i], pairs[i + 1]);
    return m;
  }

  @Test
  void webauthnFieldsWithoutPasswordBypass() {
    assertTrue(isPasskeySubmission(form("authenticatorData", "x", "signature", "y")));
    assertTrue(isPasskeySubmission(form("error", "NotAllowedError")));
    assertTrue(isPasskeySubmission(form("authenticatorData", "x", "password", "")));
  }

  @Test
  void anyPasswordDisablesTheBypass() {
    assertFalse(isPasskeySubmission(form("authenticatorData", "x", "password", "guess")));
    assertFalse(isPasskeySubmission(form("error", "e", "username", "u", "password", "guess")));
  }

  @Test
  void anyUsernameDisablesTheBypass() {
    assertFalse(isPasskeySubmission(form("authenticatorData", "x", "username", "alice")));
  }

  @Test
  void ordinaryLoginIsNotAPasskeySubmission() {
    assertFalse(isPasskeySubmission(form("username", "u", "password", "p")));
    assertFalse(isPasskeySubmission(form()));
  }
}
