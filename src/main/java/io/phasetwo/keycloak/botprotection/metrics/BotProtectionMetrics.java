package io.phasetwo.keycloak.botprotection.metrics;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Metrics;
import io.micrometer.core.instrument.Timer;
import io.phasetwo.keycloak.botprotection.policy.Verdict;
import io.phasetwo.keycloak.botprotection.verifier.VerificationResult;
import io.phasetwo.keycloak.botprotection.verifier.VerificationStatus;
import java.time.Duration;

/**
 * Micrometer meters for every decision. They go to Micrometer's global registry, which Keycloak's
 * Quarkus runtime backs with its Prometheus registry, so they appear on the management interface's
 * {@code /metrics} when the server runs with {@code metrics-enabled=true} and cost almost nothing
 * otherwise.
 *
 * <p>Label values are bounded: realm names, provider ids, and enum names.
 */
public final class BotProtectionMetrics {

  static final String VERDICTS = "keycloak.bot.protection.verdicts";
  static final String VERIFY = "keycloak.bot.protection.verify";
  static final String DIRECT_GRANT_DENIED = "keycloak.bot.protection.direct.grant.denied";
  static final String SEND_THROTTLED = "keycloak.bot.protection.send.throttled";

  private static final Duration[] VERIFY_BUCKETS = {
    Duration.ofMillis(100),
    Duration.ofMillis(250),
    Duration.ofMillis(500),
    Duration.ofSeconds(1),
    Duration.ofSeconds(2),
    Duration.ofSeconds(3),
    Duration.ofSeconds(5)
  };

  private static final BotProtectionMetrics GLOBAL =
      new BotProtectionMetrics(Metrics.globalRegistry);

  private final MeterRegistry registry;

  BotProtectionMetrics(MeterRegistry registry) {
    this.registry = registry;
  }

  /**
   * Returns the instance backed by Micrometer's global registry.
   *
   * @return the shared instance
   */
  public static BotProtectionMetrics get() {
    return GLOBAL;
  }

  /**
   * Counts a CAPTCHA verdict and, when the vendor was asked, times the verification.
   *
   * @param realm the realm name
   * @param vendor the vendor id, or null when none is configured
   * @param path the protected step, which is the step's default action (never the configured
   *     one, so the set stays fixed): {@code login}, {@code username}, {@code reset}, {@code
   *     magic-link}, {@code verify} or {@code register}
   * @param verdict the verdict
   */
  public void verdict(String realm, String vendor, String path, Verdict verdict) {
    String vendorTag = vendor == null ? "none" : vendor;
    Counter.builder(VERDICTS)
        .description("CAPTCHA verdicts by realm, vendor, step, decision and reason")
        .tag("realm", realm)
        .tag("vendor", vendorTag)
        .tag("path", path)
        .tag("verdict", verdict.decision().name())
        .tag("reason", verdict.reason().name())
        .register(registry)
        .increment();
    VerificationResult result = verdict.result();
    if (result.getStatus() == VerificationStatus.MISSING
        || result.getStatus() == VerificationStatus.MISCONFIGURED) {
      return;
    }
    Timer.builder(VERIFY)
        .description("Time spent verifying a CAPTCHA token with the vendor")
        .tag("realm", realm)
        .tag("vendor", vendorTag)
        .tag("status", result.getStatus().name())
        .serviceLevelObjectives(VERIFY_BUCKETS)
        .register(registry)
        .record(Duration.ofMillis(result.getLatencyMillis()));
  }

  /**
   * Counts a password grant the direct-grant gates denied, or would have denied in monitor mode.
   *
   * @param realm the realm name
   * @param gate {@code client_policy} or {@code role}
   * @param reason why: {@code deny}, {@code client}, {@code ip}, {@code role} or {@code
   *     not_configured}
   * @param monitor true when only recorded, not denied
   */
  public void directGrantDenied(String realm, String gate, String reason, boolean monitor) {
    Counter.builder(DIRECT_GRANT_DENIED)
        .description("Password grants denied (or, in monitor mode, that would have been)")
        .tag("realm", realm)
        .tag("gate", gate)
        .tag("reason", reason)
        .tag("mode", mode(monitor))
        .register(registry)
        .increment();
  }

  /**
   * Counts an email send the throttle stopped, or would have stopped in monitor mode.
   *
   * @param realm the realm name
   * @param limit {@code user} or {@code ip}
   * @param monitor true when only recorded, not stopped
   */
  public void sendThrottled(String realm, String limit, boolean monitor) {
    Counter.builder(SEND_THROTTLED)
        .description("Email sends throttled (or, in monitor mode, that would have been)")
        .tag("realm", realm)
        .tag("limit", limit)
        .tag("mode", mode(monitor))
        .register(registry)
        .increment();
  }

  private static String mode(boolean monitor) {
    return monitor ? "MONITOR" : "ENFORCE";
  }
}
