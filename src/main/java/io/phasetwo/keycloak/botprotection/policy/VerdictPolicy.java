package io.phasetwo.keycloak.botprotection.policy;

import io.phasetwo.keycloak.botprotection.verifier.VerificationResult;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/**
 * Turns a vendor result into a decision. Configuration errors always block, in every mode: a realm
 * must never silently fall back to an unprotected form.
 */
public class VerdictPolicy {

  private final Clock clock;

  public VerdictPolicy() {
    this(Clock.systemUTC());
  }

  public VerdictPolicy(Clock clock) {
    this.clock = clock;
  }

  /**
   * Decides.
   *
   * @param result the vendor result
   * @param config the execution's policy settings
   * @return the verdict
   */
  public Verdict decide(VerificationResult result, PolicyConfig config) {
    Verdict raw = evaluate(result, config);
    if (config.getMode() == Mode.MONITOR
        && raw.decision() == Decision.BLOCK
        && raw.reason() != Reason.NOT_CONFIGURED) {
      return new Verdict(Decision.FLAG, raw.reason(), true, result);
    }
    return raw;
  }

  private Verdict evaluate(VerificationResult result, PolicyConfig config) {
    switch (result.getStatus()) {
      case MISCONFIGURED:
        return block(Reason.NOT_CONFIGURED, result);
      case MISSING:
        return block(Reason.MISSING, result);
      case INVALID:
        return block(Reason.INVALID, result);
      case ERROR:
        return switch (config.getVendorErrorPolicy()) {
          case PASS -> new Verdict(Decision.PASS, Reason.VENDOR_ERROR, false, result);
          case FLAG -> new Verdict(Decision.FLAG, Reason.VENDOR_ERROR, false, result);
          case BLOCK -> block(Reason.VENDOR_ERROR, result);
        };
      case VALID:
        break;
      default:
        throw new IllegalStateException("Unknown status " + result.getStatus());
    }

    // Vendors that do not report an action or hostname return null; only compare what we got,
    // except for vendors that bind an action into every token, where a missing one is a mismatch.
    if (config.getExpectedAction() != null
        && (result.getAction() != null || result.isActionBound())
        && !config.getExpectedAction().equals(result.getAction())) {
      return block(Reason.ACTION_MISMATCH, result);
    }
    if (!config.getExpectedHostnames().isEmpty()
        && result.getHostname() != null
        && !config.getExpectedHostnames().contains(result.getHostname())) {
      return block(Reason.HOSTNAME_MISMATCH, result);
    }
    Instant solvedAt = result.getChallengeTimestamp();
    if (solvedAt != null
        && Duration.between(solvedAt, clock.instant()).compareTo(config.getMaxTokenAge()) > 0) {
      return block(Reason.TOKEN_TOO_OLD, result);
    }

    Double score = result.getScore();
    if (score != null) {
      if (score < config.getBlockThreshold()) return block(Reason.LOW_SCORE, result);
      if (score < config.getFlagThreshold()) {
        return new Verdict(Decision.FLAG, Reason.LOW_SCORE, false, result);
      }
    }
    return new Verdict(Decision.PASS, Reason.OK, false, result);
  }

  private static Verdict block(Reason reason, VerificationResult result) {
    return new Verdict(Decision.BLOCK, reason, false, result);
  }
}
