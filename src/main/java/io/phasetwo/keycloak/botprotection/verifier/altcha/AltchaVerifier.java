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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

/**
 * ALTCHA: a self-hosted proof of work, verified locally with no vendor call. There is no score and
 * no hostname; the action is always bound into the challenge.
 *
 * <p>Proof of work makes each attempt cost CPU and stops scripts that never run the page's
 * JavaScript; it does not tell humans from bots the way a risk-scoring vendor does.
 *
 * <h2>Browser login pages</h2>
 *
 * The page fetches a challenge from {@code GET /realms/{realm}/bot-protection/altcha/challenge}
 * ({@link AltchaChallengeResource}) and the authenticators call {@link #verify(VendorConfig,
 * VerificationRequest)}. Both use {@link AltchaBinding#NONE}.
 *
 * <h2>Issuing challenges from other code</h2>
 *
 * A module that carries the challenge in its own protocol, such as a native login API, gets this
 * provider with {@code session.getProvider(CaptchaVerifierProvider.class, AltchaVerifier.VENDOR)},
 * the realm's configuration with {@code RealmVendorConfig.resolve(session, realm)}, and then:
 *
 * <ol>
 *   <li>optionally {@link #tryIssue(VendorConfig, String)} to apply the realm's issuance limit;
 *   <li>{@link #challenge(VendorConfig, String, AltchaBinding)} with the protected step's action
 *       and a binding to its transaction, e.g. {@code AltchaBinding.of("native-auth",
 *       authSessionId, clientId)};
 *   <li>{@link #verify(VendorConfig, VerificationRequest, AltchaBinding)} with the same binding and
 *       the expected action, then {@code VerdictPolicy} to decide.
 * </ol>
 *
 * A solution verifies only with the binding its challenge was issued with: one issued for another
 * session or client, or for the browser pages, is {@code INVALID}. Each solution is accepted once,
 * through the cluster-wide store, until its challenge expires. The current realm is taken from the
 * session's context.
 */
public class AltchaVerifier implements CaptchaVerifierProvider {

  public static final String VENDOR = "altcha";
  static final String FIELD_NAME = "altcha";

  /** Issuance limit window. */
  public static final Duration RATE_WINDOW = Duration.ofMinutes(1);

  /** Records that a solved challenge was used; returns false when it already was. */
  @FunctionalInterface
  public interface ReplayGuard {
    /**
     * Marks the key used. Must fail closed: return false when the use cannot be recorded.
     *
     * @param key the algorithm and challenge
     * @param ttl how long to remember it
     * @return true on first use
     */
    boolean firstUse(String key, Duration ttl);
  }

  /** Counts challenge issuance. */
  @FunctionalInterface
  public interface RateLimiter {
    /**
     * Takes one of {@code limit} slots for the key in the window.
     *
     * @param key the client key
     * @param limit slots per window
     * @param window the window
     * @return true when a slot was taken
     */
    boolean tryAcquire(String key, int limit, Duration window);
  }

  private final ReplayGuard replay;
  private final RateLimiter limiter;
  private final AltchaKeys keys;
  private final Supplier<String> challengePath;
  private final AltchaSettings defaults;
  private final Clock clock;

  public AltchaVerifier(
      ReplayGuard replay,
      RateLimiter limiter,
      AltchaKeys keys,
      Supplier<String> challengePath,
      AltchaSettings defaults,
      Clock clock) {
    this.replay = replay;
    this.limiter = limiter;
    this.keys = keys;
    this.challengePath = challengePath;
    this.defaults = defaults;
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

  /** ALTCHA needs no keys of its own: it signs with the realm's HS512 key. */
  @Override
  public List<String> validate(VendorConfig config) {
    return AltchaSettings.problems(config);
  }

  /**
   * Returns the effective settings for a realm.
   *
   * @param config the realm's vendor configuration
   * @return the server defaults with the realm's overrides
   */
  public AltchaSettings settings(VendorConfig config) {
    return defaults.withOverrides(config);
  }

  /**
   * Applies the realm's issuance limit ({@code challenge-rate-limit} per {@link #RATE_WINDOW}).
   *
   * @param config the realm's vendor configuration
   * @param clientKey who is asking, e.g. the client address; namespaced by realm by the caller's
   *     store wiring
   * @return true when a challenge may be issued
   */
  public boolean tryIssue(VendorConfig config, String clientKey) {
    int limit = settings(config).rateLimit();
    return limit <= 0 || limiter.tryAcquire(clientKey, limit, RATE_WINDOW);
  }

  /**
   * Issues a challenge for the browser login pages.
   *
   * @param config the realm's resolved vendor configuration
   * @param action the page's action, bound into the challenge; required
   * @return the challenge
   */
  public AltchaChallenge challenge(VendorConfig config, String action) {
    return challenge(config, action, AltchaBinding.NONE);
  }

  /**
   * Issues a challenge bound to an action and a caller-supplied context. The challenge expires
   * after the realm's lifetime and is signed with the realm's active HS512 key.
   *
   * @param config the realm's resolved vendor configuration
   * @param action the protected step's action; required, at most 64 characters
   * @param binding the context the solution must be verified with
   * @return the challenge
   * @throws IllegalArgumentException when the action is missing or too long
   * @throws IllegalStateException when the realm has no usable HS512 key
   */
  public AltchaChallenge challenge(VendorConfig config, String action, AltchaBinding binding) {
    if (action == null
        || action.isBlank()
        || action.length() > AltchaChallenges.MAX_ACTION_LENGTH) {
      throw new IllegalArgumentException("ALTCHA challenges need an action of 1 to 64 characters");
    }
    AltchaSettings s = settings(config);
    AltchaKeys.Key key =
        keys.active().orElseThrow(() -> new IllegalStateException("realm has no HS512 key"));
    return AltchaChallenges.create(
        key, s.algorithm(), s.maxNumber(), clock.instant().plus(s.ttl()), action, binding);
  }

  @Override
  public VerificationResult verify(VendorConfig config, VerificationRequest request) {
    return verify(config, request, AltchaBinding.NONE);
  }

  /**
   * Verifies a solution against the context its challenge must have been issued for. The result
   * carries the solved action with {@code actionBound} set, so {@code VerdictPolicy} blocks it
   * unless it equals the expected action.
   *
   * @param config the realm's resolved vendor configuration
   * @param request the token and the expected action
   * @param binding the same binding the challenge was issued with
   * @return the result; never throws for bad input
   */
  public VerificationResult verify(
      VendorConfig config, VerificationRequest request, AltchaBinding binding) {
    long start = System.nanoTime();
    if (!validate(config).isEmpty()) return status(VerificationStatus.MISCONFIGURED, start);
    if (request.getToken() == null || request.getToken().isBlank()) {
      return status(VerificationStatus.MISSING, start);
    }
    AltchaSettings s = settings(config);
    Instant now = clock.instant();
    AltchaChallenges.Outcome outcome =
        AltchaChallenges.check(request.getToken(), now, s.algorithm(), s.ttl(), keys, binding);
    if (outcome.solved() == null) return invalid(outcome.error(), start);
    AltchaChallenges.Solved solved = outcome.solved();
    if (!replay.firstUse(
        solved.algorithm() + ":" + solved.challenge(), Duration.between(now, solved.expires()))) {
      return invalid("already-used", start);
    }
    return VerificationResult.builder()
        .status(VerificationStatus.VALID)
        .action(solved.action())
        .actionBound(true)
        .latencyMillis(elapsed(start))
        .build();
  }

  private static VerificationResult invalid(String code, long start) {
    return VerificationResult.builder()
        .status(VerificationStatus.INVALID)
        .vendorErrorCodes(List.of(code))
        .actionBound(true)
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
