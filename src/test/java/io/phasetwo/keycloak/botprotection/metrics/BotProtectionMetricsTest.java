package io.phasetwo.keycloak.botprotection.metrics;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.phasetwo.keycloak.botprotection.policy.Decision;
import io.phasetwo.keycloak.botprotection.policy.Reason;
import io.phasetwo.keycloak.botprotection.policy.Verdict;
import io.phasetwo.keycloak.botprotection.verifier.VerificationResult;
import io.phasetwo.keycloak.botprotection.verifier.VerificationStatus;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

class BotProtectionMetricsTest {

  final SimpleMeterRegistry registry = new SimpleMeterRegistry();
  final BotProtectionMetrics metrics = new BotProtectionMetrics(registry);

  static Verdict verdict(Decision decision, Reason reason, VerificationStatus status, long ms) {
    return new Verdict(
        decision,
        reason,
        false,
        VerificationResult.builder().status(status).latencyMillis(ms).build());
  }

  @Test
  void countsVerdictsByLabelsAndTimesVendorCalls() {
    metrics.verdict(
        "r",
        "turnstile",
        "login",
        verdict(Decision.PASS, Reason.OK, VerificationStatus.VALID, 120));
    metrics.verdict(
        "r", "turnstile", "login", verdict(Decision.PASS, Reason.OK, VerificationStatus.VALID, 80));
    metrics.verdict(
        "r",
        "turnstile",
        "login",
        verdict(Decision.BLOCK, Reason.MISSING, VerificationStatus.MISSING, 0));

    assertEquals(
        2,
        registry
            .get(BotProtectionMetrics.VERDICTS)
            .tags("realm", "r", "vendor", "turnstile", "path", "login", "verdict", "PASS")
            .counter()
            .count());
    assertEquals(
        1,
        registry
            .get(BotProtectionMetrics.VERDICTS)
            .tags("verdict", "BLOCK", "reason", "MISSING")
            .counter()
            .count());
    // The missing token never reached the vendor, so only the two real calls are timed.
    var timer = registry.get(BotProtectionMetrics.VERIFY).tags("status", "VALID").timer();
    assertEquals(2, timer.count());
    assertEquals(200, timer.totalTime(TimeUnit.MILLISECONDS), 0.001);
    assertNull(registry.find(BotProtectionMetrics.VERIFY).tags("status", "MISSING").timer());
  }

  @Test
  void unconfiguredVendorIsLabeledNone() {
    metrics.verdict(
        "r",
        null,
        "register",
        verdict(Decision.BLOCK, Reason.NOT_CONFIGURED, VerificationStatus.MISCONFIGURED, 0));
    assertEquals(
        1,
        registry
            .get(BotProtectionMetrics.VERDICTS)
            .tags("vendor", "none", "reason", "NOT_CONFIGURED")
            .counter()
            .count());
    assertNull(registry.find(BotProtectionMetrics.VERIFY).timer());
  }

  @Test
  void directGrantAndThrottleCountersCarryTheMode() {
    metrics.directGrantDenied("r", "client_policy", "deny", false);
    metrics.directGrantDenied("r", "role", "role", true);
    metrics.sendThrottled("r", "ip", false);
    assertEquals(
        1,
        registry
            .get(BotProtectionMetrics.DIRECT_GRANT_DENIED)
            .tags("gate", "client_policy", "reason", "deny", "mode", "ENFORCE")
            .counter()
            .count());
    assertEquals(
        1,
        registry
            .get(BotProtectionMetrics.DIRECT_GRANT_DENIED)
            .tags("gate", "role", "mode", "MONITOR")
            .counter()
            .count());
    assertEquals(
        1,
        registry
            .get(BotProtectionMetrics.SEND_THROTTLED)
            .tags("limit", "ip", "mode", "ENFORCE")
            .counter()
            .count());
  }
}
