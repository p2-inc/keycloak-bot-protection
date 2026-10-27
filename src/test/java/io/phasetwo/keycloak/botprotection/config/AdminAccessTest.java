package io.phasetwo.keycloak.botprotection.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import jakarta.ws.rs.ForbiddenException;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class AdminAccessTest {

  /** Stand-ins for Keycloak's public evaluator interfaces. */
  public interface RealmChecks {
    void requireViewRealm();

    void requireManageRealm();
  }

  public interface Evaluator {
    RealmChecks realm();
  }

  public interface ChildEvaluator extends Evaluator {}

  /** Non-public implementations, as Keycloak's are; calls must go through the interfaces. */
  private static final class Checks implements RealmChecks {
    final List<String> calls = new ArrayList<>();
    boolean deny;

    @Override
    public void requireViewRealm() {
      calls.add("view");
    }

    @Override
    public void requireManageRealm() {
      if (deny) throw new ForbiddenException();
      calls.add("manage");
    }
  }

  private static final class Impl implements ChildEvaluator {
    final Checks checks = new Checks();

    @Override
    public RealmChecks realm() {
      return checks;
    }
  }

  @Test
  void callsChecksThroughInheritedInterfaces() {
    Impl impl = new Impl();
    AdminAccess access = AdminAccess.of(impl);
    access.requireViewRealm();
    access.requireManageRealm();
    assertEquals(List.of("view", "manage"), impl.checks.calls);
  }

  @Test
  void rethrowsKeycloakExceptionsUnwrapped() {
    Impl impl = new Impl();
    impl.checks.deny = true;
    assertThrows(ForbiddenException.class, () -> AdminAccess.of(impl).requireManageRealm());
  }

  @Test
  void failsClearlyWhenMethodIsMissing() {
    assertThrows(IllegalStateException.class, () -> AdminAccess.of(new Object()));
  }
}
