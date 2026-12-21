package io.phasetwo.keycloak.botprotection.auth;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import org.junit.jupiter.api.Test;
import org.keycloak.models.UserModel;

/** Which one-time passes allow Magic Link with CAPTCHA to send on render. */
class MagicLinkPassTest {

  static UserModel user(String username, String email) {
    return (UserModel)
        Proxy.newProxyInstance(
            UserModel.class.getClassLoader(),
            new Class<?>[] {UserModel.class},
            (proxy, method, args) ->
                switch (method.getName()) {
                  case "getUsername" -> username;
                  case "getEmail" -> email;
                  default -> null;
                });
  }

  @Test
  void noPassNeverCovers() {
    assertFalse(MagicLinkPass.covers(null, user("alice", "alice@example.test"), "alice"));
    assertFalse(MagicLinkPass.covers(null, null, "alice"));
  }

  @Test
  void passForOneUsernameDoesNotCoverAnother() {
    assertFalse(MagicLinkPass.covers("bob", null, "alice"));
    assertFalse(MagicLinkPass.covers("bob", user("alice", "alice@example.test"), "bob"));
  }

  @Test
  void passCoversTheRecipientByUsernameOrEmailIgnoringCase() {
    assertTrue(MagicLinkPass.covers("alice", user("alice", "alice@example.test"), null));
    assertTrue(
        MagicLinkPass.covers("alice@example.test", user("alice", "Alice@Example.test"), null));
    assertTrue(MagicLinkPass.covers(MagicLinkPass.normalize(" Alice "), null, "alice"));
  }

  @Test
  void wildcardFromTheCaptchaStepCoversAnyOneSubject() {
    assertTrue(MagicLinkPass.covers(MagicLinkPass.ANY, null, "alice"));
  }
}
