package io.phasetwo.keycloak.botprotection.auth.directgrant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

/** The allow decision; the request plumbing is covered by {@code DirectGrantGateTest}. */
class DirectGrantGateExecutorTest {

  static DirectGrantGateExecutor executor(List<String> clients, List<String> cidrs) {
    DirectGrantGateExecutor.Configuration config = new DirectGrantGateExecutor.Configuration();
    config.setAllowedClients(clients);
    config.setAllowedCidrs(cidrs);
    DirectGrantGateExecutor executor = new DirectGrantGateExecutor(null);
    executor.setupConfiguration(config);
    return executor;
  }

  @Test
  void noListsDeniesEverything() {
    assertEquals("deny", executor(null, null).denial("backend", "10.0.0.1"));
    assertEquals("deny", executor(List.of(" "), List.of()).denial("backend", "10.0.0.1"));
  }

  @Test
  void clientAllowlist() {
    DirectGrantGateExecutor executor = executor(List.of("backend"), null);
    assertNull(executor.denial("backend", "203.0.113.1"));
    assertEquals("client", executor.denial("admin-cli", "203.0.113.1"));
    assertEquals("client", executor.denial(null, "203.0.113.1"));
  }

  @Test
  void cidrAllowlist() {
    DirectGrantGateExecutor executor = executor(null, List.of("10.0.0.0/8", "2001:db8::/32"));
    assertNull(executor.denial("any", "10.9.9.9"));
    assertNull(executor.denial("any", "2001:db8::5"));
    assertEquals("ip", executor.denial("any", "203.0.113.1"));
    assertEquals("ip", executor.denial("any", null));
  }

  @Test
  void bothListsMustMatch() {
    DirectGrantGateExecutor executor = executor(List.of("backend"), List.of("10.0.0.0/8"));
    assertNull(executor.denial("backend", "10.0.0.1"));
    assertEquals("ip", executor.denial("backend", "203.0.113.1"));
    assertEquals("client", executor.denial("admin-cli", "10.0.0.1"));
  }

  @Test
  void invalidEntryMatchesNothing() {
    DirectGrantGateExecutor executor = executor(null, List.of("not-a-range"));
    assertEquals("ip", executor.denial("any", "10.0.0.1"));
  }

  @Test
  void configValidation() {
    DirectGrantGateExecutor.Configuration config = new DirectGrantGateExecutor.Configuration();
    assertTrue(config.validateConfig());
    config.setMode("monitor");
    config.setAllowedCidrs(List.of("10.0.0.0/8"));
    assertTrue(config.validateConfig());
    config.setAllowedCidrs(List.of("10.0.0.0/8", "office"));
    assertFalse(config.validateConfig());
    config.setAllowedCidrs(null);
    config.setMode("audit");
    assertFalse(config.validateConfig());
  }
}
