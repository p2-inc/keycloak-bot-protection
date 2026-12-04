package io.phasetwo.keycloak.botprotection.verifier.altcha;

import io.phasetwo.keycloak.botprotection.verifier.VendorConfig;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * ALTCHA's tunables. The server options give the defaults; a realm's vendor configuration can
 * override each within the allowed range.
 *
 * @param algorithm the proof-of-work hash: {@code SHA-512} (default) or {@code SHA-256}
 * @param maxNumber difficulty: the secret number is drawn from {@code [0, maxNumber]}
 * @param ttl how long a challenge can be solved and submitted
 * @param rateLimit challenges one client address may fetch per minute per realm; 0 disables
 */
public record AltchaSettings(String algorithm, int maxNumber, Duration ttl, int rateLimit) {

  /** Realm key overriding {@link #algorithm()}. */
  public static final String CONF_ALGORITHM = "algorithm";

  /** Realm key overriding {@link #maxNumber()}. */
  public static final String CONF_MAX_NUMBER = "max-number";

  /** Realm key overriding {@link #ttl()}, in seconds. */
  public static final String CONF_EXPIRES_SECONDS = "expires-seconds";

  /** Realm key overriding {@link #rateLimit()}. */
  public static final String CONF_RATE_LIMIT = "challenge-rate-limit";

  public static final String DEFAULT_ALGORITHM = AltchaChallenges.SHA_512;
  public static final int DEFAULT_MAX_NUMBER = 100_000;
  public static final int MIN_MAX_NUMBER = 1_000;
  public static final int MAX_MAX_NUMBER = 10_000_000;
  public static final int DEFAULT_EXPIRES_SECONDS = 600;
  public static final int MIN_EXPIRES_SECONDS = 30;
  public static final int MAX_EXPIRES_SECONDS = 3600;
  public static final int DEFAULT_RATE_LIMIT = 60;
  public static final int MAX_RATE_LIMIT = 600;

  /** Built-in defaults. */
  public static final AltchaSettings DEFAULTS =
      new AltchaSettings(
          DEFAULT_ALGORITHM,
          DEFAULT_MAX_NUMBER,
          Duration.ofSeconds(DEFAULT_EXPIRES_SECONDS),
          DEFAULT_RATE_LIMIT);

  /**
   * Returns these settings with the realm's overrides applied. Call {@link #problems} first; an
   * invalid override here falls back to the default.
   *
   * @param config the realm's vendor configuration
   * @return the effective settings
   */
  public AltchaSettings withOverrides(VendorConfig config) {
    String alg = config.get(CONF_ALGORITHM);
    return new AltchaSettings(
        alg != null && AltchaChallenges.ALGORITHMS.contains(alg) ? alg : algorithm,
        intOr(config.get(CONF_MAX_NUMBER), MIN_MAX_NUMBER, MAX_MAX_NUMBER, maxNumber),
        Duration.ofSeconds(
            intOr(
                config.get(CONF_EXPIRES_SECONDS),
                MIN_EXPIRES_SECONDS,
                MAX_EXPIRES_SECONDS,
                (int) ttl.toSeconds())),
        intOr(config.get(CONF_RATE_LIMIT), 0, MAX_RATE_LIMIT, rateLimit));
  }

  /**
   * Checks a realm's overrides.
   *
   * @param config the realm's vendor configuration
   * @return problems found, empty when all overrides are in range
   */
  public static List<String> problems(VendorConfig config) {
    List<String> problems = new ArrayList<>();
    String alg = config.get(CONF_ALGORITHM);
    if (alg != null && !AltchaChallenges.ALGORITHMS.contains(alg)) {
      problems.add("ALTCHA algorithm must be SHA-512 or SHA-256");
    }
    range(problems, config, CONF_MAX_NUMBER, MIN_MAX_NUMBER, MAX_MAX_NUMBER);
    range(problems, config, CONF_EXPIRES_SECONDS, MIN_EXPIRES_SECONDS, MAX_EXPIRES_SECONDS);
    range(problems, config, CONF_RATE_LIMIT, 0, MAX_RATE_LIMIT);
    return problems;
  }

  /**
   * Clamps a server option into its allowed range.
   *
   * @param value the configured value
   * @param min the minimum
   * @param max the maximum
   * @return the clamped value
   */
  public static int clamp(int value, int min, int max) {
    return Math.max(min, Math.min(max, value));
  }

  private static void range(
      List<String> problems, VendorConfig config, String key, int min, int max) {
    String v = config.get(key);
    if (v != null && parse(v, min, max) == null) {
      problems.add(key + " must be a whole number from " + min + " to " + max);
    }
  }

  private static int intOr(String value, int min, int max, int fallback) {
    Integer parsed = value == null ? null : parse(value, min, max);
    return parsed == null ? fallback : parsed;
  }

  private static Integer parse(String value, int min, int max) {
    if (!value.matches("0|[1-9][0-9]{0,8}")) return null;
    int n = Integer.parseInt(value);
    return n < min || n > max ? null : n;
  }
}
