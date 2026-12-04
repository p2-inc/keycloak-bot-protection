package io.phasetwo.keycloak.botprotection.verifier.altcha;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.phasetwo.keycloak.botprotection.policy.Decision;
import io.phasetwo.keycloak.botprotection.policy.PolicyConfig;
import io.phasetwo.keycloak.botprotection.policy.Reason;
import io.phasetwo.keycloak.botprotection.policy.VerdictPolicy;
import io.phasetwo.keycloak.botprotection.verifier.VendorConfig;
import io.phasetwo.keycloak.botprotection.verifier.VerificationRequest;
import io.phasetwo.keycloak.botprotection.verifier.VerificationResult;
import io.phasetwo.keycloak.botprotection.verifier.VerificationStatus;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;

class AltchaVerifierTest {

  static final VendorConfig CONFIG = new VendorConfig("altcha", Map.of("max-number", "5000"));
  static final Instant NOW = Instant.parse("2026-10-27T12:00:00Z");

  final Set<String> used = new HashSet<>();
  final List<String> issued = new java.util.ArrayList<>();
  final FakeKeys keys = new FakeKeys();

  /** Realm keys: kid to secret, plus which one is active; absent kids are disabled or deleted. */
  static class FakeKeys implements AltchaKeys {
    final Map<String, byte[]> enabled = new HashMap<>();
    String active;

    FakeKeys() {
      add("k1");
    }

    void add(String kid) {
      enabled.put(kid, ("secret-of-" + kid).getBytes(StandardCharsets.UTF_8));
      active = kid;
    }

    @Override
    public Optional<Key> active() {
      return active == null ? Optional.empty() : byKid(active);
    }

    @Override
    public Optional<Key> byKid(String kid) {
      byte[] secret = enabled.get(kid);
      return secret == null ? Optional.empty() : Optional.of(new Key(kid, secret));
    }
  }

  AltchaVerifier verifier(Instant now) {
    return new AltchaVerifier(
        (key, ttl) -> used.add(key),
        (key, limit, window) -> {
          issued.add(key);
          return issued.stream().filter(key::equals).count() <= limit;
        },
        keys,
        () -> "/auth/realms/r/bot-protection/altcha/challenge",
        AltchaSettings.DEFAULTS,
        Clock.fixed(now, ZoneOffset.UTC));
  }

  /** Solves a challenge the way the browser does and returns the payload. */
  static String solve(AltchaChallenge c) {
    return payload(c, number(c), c.signature());
  }

  static long number(AltchaChallenge c) {
    for (int n = 0; n <= c.maxnumber(); n++) {
      if (AltchaChallenges.hash(c.algorithm(), c.salt() + n).equals(c.challenge())) return n;
    }
    throw new AssertionError("unsolvable");
  }

  static String payload(AltchaChallenge c, long number, String signature) {
    return payload(c.algorithm(), c.challenge(), Long.toString(number), c.salt(), signature);
  }

  static String payload(
      String algorithm, String challenge, String rawNumber, String salt, String signature) {
    String json =
        String.format(
            "{\"algorithm\":\"%s\",\"challenge\":\"%s\",\"number\":%s,\"salt\":\"%s\","
                + "\"signature\":\"%s\",\"took\":12}",
            algorithm, challenge, rawNumber, salt, signature);
    return Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));
  }

  static VerificationRequest request(String token) {
    return VerificationRequest.builder().token(token).expectedAction("login").build();
  }

  VerificationResult verify(AltchaVerifier verifier, String token) {
    return verifier.verify(CONFIG, request(token));
  }

  static String code(VerificationResult r) {
    return r.getVendorErrorCodes().isEmpty() ? null : r.getVendorErrorCodes().get(0);
  }

  @Test
  void solvedChallengeIsValidOnceAndCarriesTheAction() {
    AltchaVerifier verifier = verifier(NOW);
    String token = solve(verifier.challenge(CONFIG, "login"));
    VerificationResult first = verify(verifier, token);
    assertEquals(VerificationStatus.VALID, first.getStatus());
    assertEquals("login", first.getAction());
    assertTrue(first.isActionBound());
    assertNull(first.getScore());

    VerificationResult replay = verify(verifier, token);
    assertEquals(VerificationStatus.INVALID, replay.getStatus());
    assertEquals("already-used", code(replay));
  }

  @Test
  void sha512IsTheDefaultAndSaltIsTerminated() {
    AltchaChallenge c = verifier(NOW).challenge(CONFIG, "login");
    assertEquals("SHA-512", c.algorithm());
    assertEquals(128, c.challenge().length());
    assertEquals(128, c.signature().length(), "HMAC-SHA-512");
    assertEquals(5000, c.maxnumber());
    assertTrue(c.salt().endsWith("&"), c.salt());
    Map<String, String> params = AltchaChallenges.params(c.salt());
    assertEquals("SHA-512", params.get("alg"));
    assertEquals("k1", params.get("kid"));
    assertEquals("login", params.get("action"));
    assertEquals("5000", params.get("max"));
    assertEquals(
        NOW.plus(Duration.ofMinutes(10)).getEpochSecond(), Long.parseLong(params.get("expires")));
  }

  @Test
  void sha256IsAvailableAsARealmOption() {
    VendorConfig sha256 =
        new VendorConfig("altcha", Map.of("algorithm", "SHA-256", "max-number", "2000"));
    AltchaVerifier verifier = verifier(NOW);
    AltchaChallenge c = verifier.challenge(sha256, "login");
    assertEquals("SHA-256", c.algorithm());
    assertEquals(64, c.challenge().length());
    assertEquals(128, c.signature().length(), "the signature stays HMAC-SHA-512");
    String token = solve(c);
    // A realm set to SHA-512 does not accept the weaker algorithm.
    assertEquals("wrong-algorithm", code(verify(verifier, token)));
    assertEquals(VerificationStatus.VALID, verifier.verify(sha256, request(token)).getStatus());
  }

  @Test
  void algorithmCannotBeDowngradedInThePayload() {
    AltchaVerifier verifier = verifier(NOW);
    AltchaChallenge c = verifier.challenge(CONFIG, "login");
    long n = number(c);
    String downgraded = c.salt().replace("alg=SHA-512", "alg=SHA-256");
    VendorConfig sha256 = new VendorConfig("altcha", Map.of("algorithm", "SHA-256"));
    // Claiming SHA-256 for a SHA-512 challenge, with or without rewriting the salt.
    assertEquals(
        VerificationStatus.INVALID,
        verifier
            .verify(
                sha256, request(payload("SHA-256", c.challenge(), "" + n, c.salt(), c.signature())))
            .getStatus());
    assertEquals(
        VerificationStatus.INVALID,
        verifier
            .verify(
                sha256,
                request(payload("SHA-256", c.challenge(), "" + n, downgraded, c.signature())))
            .getStatus());
  }

  /**
   * Regression: the hash covers {@code salt + number} with no separator, so a solver could move the
   * number's leading digits onto the end of the salt. With an unterminated salt ending in the
   * {@code expires} digits, that multiplied the expiry by ten per digit.
   */
  @Test
  void movingDigitsOfTheNumberIntoTheSaltIsRejected() {
    AltchaVerifier verifier = verifier(NOW);
    AltchaChallenge c = null;
    long n = 0;
    while (n < 10) { // need a number with at least two digits
      c = verifier.challenge(CONFIG, "login");
      n = number(c);
    }
    String digits = Long.toString(n);
    String splicedSalt = c.salt() + digits.charAt(0);
    String splicedNumber = digits.substring(1);
    // The hash still matches: this is the same string split differently.
    assertEquals(c.challenge(), AltchaChallenges.hash(c.algorithm(), splicedSalt + splicedNumber));
    if (splicedNumber.startsWith("0")) splicedNumber = splicedNumber.replaceFirst("^0+(?=.)", "");
    VerificationResult r =
        verify(
            verifier,
            payload(c.algorithm(), c.challenge(), splicedNumber, splicedSalt, c.signature()));
    assertEquals(VerificationStatus.INVALID, r.getStatus());
    assertTrue(used.isEmpty(), "nothing is recorded for a rejected solution");
    // The untouched solution still works.
    assertEquals(VerificationStatus.VALID, verify(verifier, solve(c)).getStatus());
  }

  /** Regression for the old salt shape: no terminator, so the expiry was the salt's last param. */
  @Test
  void unterminatedSaltIsRejected() {
    AltchaVerifier verifier = verifier(NOW);
    AltchaChallenge c = verifier.challenge(CONFIG, "login");
    String unterminated = c.salt().substring(0, c.salt().length() - 1);
    assertEquals(
        "malformed",
        code(
            verify(
                verifier,
                payload(
                    c.algorithm(), c.challenge(), "" + number(c), unterminated, c.signature()))));
  }

  @Test
  void expiryBeyondTheLifetimeIsRejectedEvenWhenSigned() {
    // A challenge issued with a far expiry (as a spliced one would carry) and correctly signed.
    AltchaChallenge far =
        AltchaChallenges.create(
            keys.active().orElseThrow(),
            "SHA-512",
            5000,
            NOW.plus(Duration.ofDays(3650)),
            "login",
            AltchaBinding.NONE);
    assertEquals("expires-too-late", code(verify(verifier(NOW), solve(far))));
    // Within the lifetime plus the allowed clock skew is fine.
    AltchaChallenge skewed =
        AltchaChallenges.create(
            keys.active().orElseThrow(),
            "SHA-512",
            5000,
            NOW.plus(Duration.ofMinutes(10)).plusSeconds(20),
            "login",
            AltchaBinding.NONE);
    assertEquals(VerificationStatus.VALID, verify(verifier(NOW), solve(skewed)).getStatus());
  }

  /** Regression: an expiry past {@code Instant.MAX} threw DateTimeException, a 500. */
  @Test
  void hugeExpiryIsAnOrdinaryFailure() {
    AltchaVerifier verifier = verifier(NOW);
    AltchaChallenge c = verifier.challenge(CONFIG, "login");
    for (String expires : List.of("99999999999999999", "9223372036854775807", "1e9", "-5", "")) {
      String salt = c.salt().replaceFirst("expires=\\d+", "expires=" + expires);
      VerificationResult r =
          verify(
              verifier, payload(c.algorithm(), c.challenge(), "" + number(c), salt, c.signature()));
      assertEquals(VerificationStatus.INVALID, r.getStatus(), expires);
    }
    // Directly through the protocol class too.
    String salt = c.salt().replaceFirst("expires=\\d+", "expires=31556889864403200");
    assertNotNull(
        AltchaChallenges.check(
                payload(c.algorithm(), c.challenge(), "1", salt, c.signature()),
                NOW,
                "SHA-512",
                Duration.ofMinutes(10),
                keys,
                AltchaBinding.NONE)
            .error());
  }

  @Test
  void numberMustBeACanonicalIntegerWithinRange() {
    AltchaVerifier verifier = verifier(NOW);
    AltchaChallenge c = verifier.challenge(CONFIG, "login");
    long n = number(c);
    for (String bad :
        List.of(
            "-" + n,
            n + ".0",
            "\"" + n + "\"",
            "1e3",
            "5001",
            "99999999999999999999999",
            "null",
            "true")) {
      VerificationResult r =
          verify(verifier, payload(c.algorithm(), c.challenge(), bad, c.salt(), c.signature()));
      assertEquals(VerificationStatus.INVALID, r.getStatus(), bad);
    }
    assertEquals(VerificationStatus.VALID, verify(verifier, solve(c)).getStatus());
  }

  @Test
  void wrongNumberForgedSignatureAndOtherKeyAreInvalid() {
    AltchaVerifier verifier = verifier(NOW);
    AltchaChallenge c = verifier.challenge(CONFIG, "login");
    long n = number(c);
    assertEquals(
        "wrong-number", code(verify(verifier, payload(c, n == 0 ? 1 : n - 1, c.signature()))));
    assertEquals(
        "bad-signature",
        code(verify(verifier, payload(c, n, c.signature().replace('a', 'b').replace('0', '1')))));
    // A key the realm does not have, e.g. another realm's.
    String otherKid = c.salt().replace("kid=k1", "kid=other");
    assertEquals(
        "unknown-key",
        code(
            verify(
                verifier, payload(c.algorithm(), c.challenge(), "" + n, otherKid, c.signature()))));
  }

  @Test
  void tamperedActionIsInvalid() {
    AltchaVerifier verifier = verifier(NOW);
    AltchaChallenge c = verifier.challenge(CONFIG, "register");
    String token = solve(c);
    String json = new String(Base64.getDecoder().decode(token), StandardCharsets.UTF_8);
    String forged = json.replace("action=register", "action=login");
    assertEquals(
        VerificationStatus.INVALID,
        verify(
                verifier,
                Base64.getEncoder().encodeToString(forged.getBytes(StandardCharsets.UTF_8)))
            .getStatus());
  }

  @Test
  void challengesAlwaysCarryAnAction() {
    AltchaVerifier verifier = verifier(NOW);
    assertThrows(IllegalArgumentException.class, () -> verifier.challenge(CONFIG, null));
    assertThrows(IllegalArgumentException.class, () -> verifier.challenge(CONFIG, " "));
    assertThrows(IllegalArgumentException.class, () -> verifier.challenge(CONFIG, "a".repeat(65)));
  }

  @Test
  void policyBlocksAnotherActionAndAMissingOne() {
    VerdictPolicy policy = new VerdictPolicy(Clock.fixed(NOW, ZoneOffset.UTC));
    PolicyConfig login = PolicyConfig.builder().expectedAction("login").build();
    AltchaVerifier verifier = verifier(NOW);
    VerificationResult register = verify(verifier, solve(verifier.challenge(CONFIG, "register")));
    assertEquals(Reason.ACTION_MISMATCH, policy.decide(register, login).reason());
    VerificationResult noAction =
        VerificationResult.builder().status(VerificationStatus.VALID).actionBound(true).build();
    assertEquals(Decision.BLOCK, policy.decide(noAction, login).decision());
    assertEquals(Reason.ACTION_MISMATCH, policy.decide(noAction, login).reason());
  }

  @Test
  void expiredChallengeIsInvalid() {
    String token = solve(verifier(NOW).challenge(CONFIG, "login"));
    assertEquals("expired", code(verify(verifier(NOW.plus(Duration.ofMinutes(11))), token)));
  }

  @Test
  void realmLifetimeAndDifficultyApply() {
    VendorConfig short60 =
        new VendorConfig("altcha", Map.of("expires-seconds", "60", "max-number", "1000"));
    AltchaVerifier verifier = verifier(NOW);
    AltchaChallenge c = verifier.challenge(short60, "login");
    assertEquals(1000, c.maxnumber());
    String token = solve(c);
    assertEquals("expired", code(verifier(NOW.plusSeconds(61)).verify(short60, request(token))));
    // A challenge issued under a longer lifetime is refused once the realm shortens it.
    String longToken = solve(verifier.challenge(CONFIG, "login"));
    assertEquals("expires-too-late", code(verifier.verify(short60, request(longToken))));
  }

  @Test
  void rotatedKeysKeepVerifyingUntilDisabled() {
    AltchaVerifier verifier = verifier(NOW);
    AltchaChallenge before = verifier.challenge(CONFIG, "login");
    keys.add("k2"); // new active key, k1 now passive
    AltchaChallenge after = verifier.challenge(CONFIG, "login");
    assertEquals("k2", AltchaChallenges.params(after.salt()).get("kid"));
    assertEquals(VerificationStatus.VALID, verify(verifier, solve(before)).getStatus());
    assertEquals(VerificationStatus.VALID, verify(verifier, solve(after)).getStatus());

    AltchaChallenge another = null;
    keys.active = "k1";
    another = verifier.challenge(CONFIG, "login");
    keys.active = "k2";
    keys.enabled.remove("k1"); // disabled or deleted
    assertEquals("unknown-key", code(verify(verifier, solve(another))));
  }

  @Test
  void noKeyMeansNoChallenge() {
    keys.active = null;
    assertThrows(IllegalStateException.class, () -> verifier(NOW).challenge(CONFIG, "login"));
  }

  @Test
  void bindingMustMatch() {
    AltchaVerifier verifier = verifier(NOW);
    AltchaBinding a = AltchaBinding.of("native-auth", "session-a", "client-1");
    AltchaBinding b = AltchaBinding.of("native-auth", "session-b", "client-1");
    AltchaChallenge c = verifier.challenge(CONFIG, "login", a);
    String token = solve(c);
    assertEquals("bad-signature", code(verifier.verify(CONFIG, request(token), b)));
    assertEquals("bad-signature", code(verifier.verify(CONFIG, request(token))));
    assertTrue(used.isEmpty());
    VerificationResult ok = verifier.verify(CONFIG, request(token), a);
    assertEquals(VerificationStatus.VALID, ok.getStatus());
    assertEquals("login", ok.getAction());

    // And a browser challenge does not verify in a bound context.
    String browser = solve(verifier.challenge(CONFIG, "login"));
    assertEquals("bad-signature", code(verifier.verify(CONFIG, request(browser), a)));
  }

  @Test
  void bindingPartsAreUnambiguous() {
    assertFalse(AltchaBinding.of("ab", "c").equals(AltchaBinding.of("a", "bc")));
    assertFalse(
        AltchaBinding.of("ab", "c").encoded().equals(AltchaBinding.of("a", "bc").encoded()));
    assertThrows(IllegalArgumentException.class, AltchaBinding::of);
    assertThrows(NullPointerException.class, () -> AltchaBinding.of("a", null));
  }

  @Test
  void garbageMissingAndMisconfigured() {
    AltchaVerifier verifier = verifier(NOW);
    assertEquals(VerificationStatus.INVALID, verify(verifier, "not base64 !").getStatus());
    assertEquals(VerificationStatus.INVALID, verify(verifier, "e30=").getStatus());
    assertEquals(VerificationStatus.INVALID, verify(verifier, "W10=").getStatus());
    assertEquals(VerificationStatus.MISSING, verify(verifier, " ").getStatus());
    assertEquals(
        VerificationStatus.MISCONFIGURED,
        verifier
            .verify(
                new VendorConfig("altcha", Map.of("algorithm", "MD5")),
                VerificationRequest.builder().token("x").build())
            .getStatus());
  }

  @Test
  void validateChecksTheRealmOverrides() {
    AltchaVerifier verifier = verifier(NOW);
    assertTrue(verifier.validate(new VendorConfig("altcha", Map.of())).isEmpty());
    assertTrue(
        verifier
            .validate(
                new VendorConfig(
                    "altcha",
                    Map.of(
                        "algorithm", "SHA-256",
                        "max-number", "10000000",
                        "expires-seconds", "30",
                        "challenge-rate-limit", "0")))
            .isEmpty());
    assertEquals(
        4,
        verifier
            .validate(
                new VendorConfig(
                    "altcha",
                    Map.of(
                        "algorithm", "SHA-1",
                        "max-number", "999",
                        "expires-seconds", "3601",
                        "challenge-rate-limit", "-1")))
            .size());
    assertEquals(
        1,
        verifier.validate(new VendorConfig("altcha", Map.of("max-number", "2147483647"))).size());
  }

  @Test
  void issuanceIsLimitedPerClient() {
    AltchaVerifier verifier = verifier(NOW);
    VendorConfig two = new VendorConfig("altcha", Map.of("challenge-rate-limit", "2"));
    assertTrue(verifier.tryIssue(two, "10.0.0.1"));
    assertTrue(verifier.tryIssue(two, "10.0.0.1"));
    assertFalse(verifier.tryIssue(two, "10.0.0.1"));
    assertTrue(verifier.tryIssue(two, "10.0.0.2"));
    VendorConfig off = new VendorConfig("altcha", Map.of("challenge-rate-limit", "0"));
    issued.clear();
    for (int i = 0; i < 100; i++) assertTrue(verifier.tryIssue(off, "10.0.0.1"));
    assertTrue(issued.isEmpty(), "a disabled limit touches no store");
  }

  @Test
  void widgetPassesTheChallengePath() {
    assertEquals(
        "/auth/realms/r/bot-protection/altcha/challenge",
        verifier(NOW).widget(CONFIG, "login").getParams().get("challenge"));
  }
}
