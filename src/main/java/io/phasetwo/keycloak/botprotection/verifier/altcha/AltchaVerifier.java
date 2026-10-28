package io.phasetwo.keycloak.botprotection.verifier.altcha;

import io.phasetwo.keycloak.botprotection.verifier.CaptchaVerifierProvider;
import io.phasetwo.keycloak.botprotection.verifier.VendorConfig;
import io.phasetwo.keycloak.botprotection.verifier.VerificationRequest;
import io.phasetwo.keycloak.botprotection.verifier.VerificationResult;
import io.phasetwo.keycloak.botprotection.verifier.VerificationStatus;
import io.phasetwo.keycloak.botprotection.verifier.WidgetSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

/**
 * ALTCHA: a self-hosted proof of work, verified locally with no vendor call. The challenge comes
 * from {@code GET /realms/{realm}/bot-protection/altcha/challenge}; each solution is accepted once
 * (replay protection through the bot-protection store). There is no score, action is bound into the
 * challenge, and there is no hostname.
 *
 * <p>Proof of work makes each attempt cost CPU and stops scripts that never run the page's
 * JavaScript; it does not tell humans from bots the way a risk-scoring vendor does.
 */
public class AltchaVerifier implements CaptchaVerifierProvider {

  public static final String VENDOR = "altcha";
  public static final String CONF_HMAC_KEY = "hmac-key";
  static final String FIELD_NAME = "altcha";

  /** Records that a solved challenge was used; returns false when it already was. */
  @FunctionalInterface
  public interface ReplayGuard {
    /**
     * Marks the key used.
     *
     * @param key the challenge
     * @param ttl how long to remember it
     * @return true on first use
     */
    boolean firstUse(String key, Duration ttl);
  }

  private final ReplayGuard replay;
  private final Supplier<String> challengePath;
  private final Duration ttl;
  private final int maxNumber;
  private final Clock clock;

  public AltchaVerifier(
      ReplayGuard replay,
      Supplier<String> challengePath,
      Duration ttl,
      int maxNumber,
      Clock clock) {
    this.replay = replay;
    this.challengePath = challengePath;
    this.ttl = ttl;
    this.maxNumber = maxNumber;
    this.clock = clock;
  }

  @Override
  public String vendor() {
    return VENDOR;
  }

  @Override
  public WidgetSpec widget(VendorConfig config, String action) {
    String path = challengePath.get();
    Map<String, String> params = new LinkedHashMap<>();
    if (path != null) params.put("challenge", path);
    return WidgetSpec.builder()
        .vendor(VENDOR)
        .action(action)
        .fieldName(FIELD_NAME)
        .params(params)
        .build();
  }

  @Override
  public VendorConfig complete(VendorConfig config) {
    if (config.get(CONF_HMAC_KEY) != null) return config;
    Map<String, String> values = new LinkedHashMap<>(config.values());
    values.put(CONF_HMAC_KEY, AltchaChallenges.newKey());
    return new VendorConfig(config.vendor(), values);
  }

  @Override
  public List<String> validate(VendorConfig config) {
    List<String> problems = new ArrayList<>();
    String key = config.get(CONF_HMAC_KEY);
    if (key == null) problems.add("ALTCHA requires hmac-key");
    else if (!key.startsWith("${vault.") && key.length() < 32) {
      problems.add("ALTCHA hmac-key must be at least 32 characters");
    }
    return problems;
  }

  /**
   * Issues a new challenge for the widget.
   *
   * @param config the realm's resolved vendor configuration
   * @param action the page's action, bound into the challenge
   * @return the challenge
   */
  public AltchaChallenges.Challenge challenge(VendorConfig config, String action) {
    return AltchaChallenges.create(
        config.get(CONF_HMAC_KEY), maxNumber, clock.instant().plus(ttl), action);
  }

  @Override
  public VerificationResult verify(VendorConfig config, VerificationRequest request) {
    long start = System.nanoTime();
    String key = config.get(CONF_HMAC_KEY);
    if (key == null) return status(VerificationStatus.MISCONFIGURED, start);
    if (request.getToken() == null || request.getToken().isBlank()) {
      return status(VerificationStatus.MISSING, start);
    }
    Instant now = clock.instant();
    AltchaChallenges.Solved solved = AltchaChallenges.check(key, request.getToken(), now);
    if (solved == null) return status(VerificationStatus.INVALID, start);
    Duration remaining = Duration.between(now, solved.expires());
    if (!replay.firstUse(solved.challenge(), remaining)) {
      return VerificationResult.builder()
          .status(VerificationStatus.INVALID)
          .vendorErrorCodes(List.of("already-used"))
          .latencyMillis(elapsed(start))
          .build();
    }
    return VerificationResult.builder()
        .status(VerificationStatus.VALID)
        .action(solved.action())
        .latencyMillis(elapsed(start))
        .build();
  }

  private static VerificationResult status(VerificationStatus status, long start) {
    return VerificationResult.builder().status(status).latencyMillis(elapsed(start)).build();
  }

  private static long elapsed(long startNanos) {
    return (System.nanoTime() - startNanos) / 1_000_000;
  }

  @Override
  public void close() {}
}
